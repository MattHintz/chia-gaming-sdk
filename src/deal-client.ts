import type {
  CipherCardV1,
  Hash256,
  MentalPokerDealEvidenceV1,
  MentalPokerDealProgressV1,
  MentalPokerDealRequestV1,
  MentalPokerCheckpointBodyV1,
  MentalPokerCheckpointShareV1,
  MentalPokerOpeningEvidenceV1,
  MentalPokerPartialDecryptionMessageV1,
  MentalPokerPartialDisclosureV1,
  MentalPokerPrivateCardReceiptV1,
  MentalPokerPrivateCardRecoveryV1,
  MentalPokerPrivateCardRevealV1,
  MentalPokerPublicCardRevealV1,
  MentalPokerTerminalDealEvidenceV1,
  PartialDecryptionV1,
  MentalPokerStateSignatureV1,
  Seat,
  Sha256Hex,
} from "./types";
import { canonicalJson, hashCanonical, verifyOpeningEvidence } from "./transcript";
import {
  buildDealEvidence,
  buildHoldemDealRequests,
  buildTerminalDealEvidence,
  parsePartialFromJson,
  privateCardCommitment,
  verifyPartialMessage,
  verifyPrivateReceipt,
  verifyPrivateReveal,
  verifyPublicReveal,
  type MentalPokerDealCryptoAdapterV1,
} from "./deal";
import {
  MentalPokerProtocolError,
  assertCardIndex,
  assertCipherCard,
  assertHash256,
  assertPartialDecryption,
  assertSeat,
} from "./validation";
import { mentalPokerCheckpointHash } from "./checkpoint";

export interface MentalPokerDealCoordinatorOptionsV1 {
  opening: MentalPokerOpeningEvidenceV1;
  finalDeck: readonly CipherCardV1[];
  holeIndex: number;
  buttonSeat: Seat;
  seat: Seat;
  /** Retained only in this ephemeral coordinator. Never send or persist it. */
  secretScalar: string;
  crypto: MentalPokerDealCryptoAdapterV1;
  randomBytes: (length: number) => Uint8Array;
  sha256Hex: Sha256Hex;
}

/**
 * Per-hole, transport-neutral deal coordinator.
 *
 * It never sends data itself. The host relays returned partials/receipts, feeds peer artifacts
 * back through the accept methods, and binds the resulting evidence root into its channel state.
 */
export class MentalPokerDealCoordinatorV1 {
  private readonly opening: MentalPokerOpeningEvidenceV1;
  private finalDeck: CipherCardV1[];
  private readonly seat: Seat;
  private secretScalar: string | null;
  private readonly crypto: MentalPokerDealCryptoAdapterV1;
  private readonly randomBytes: (length: number) => Uint8Array;
  private readonly sha256Hex: Sha256Hex;
  private readonly dealRequests: MentalPokerDealRequestV1[];
  private readonly partials = new Map<Hash256, Map<Seat, MentalPokerPartialDecryptionMessageV1>>();
  private readonly receipts = new Map<Hash256, MentalPokerPrivateCardReceiptV1>();
  private readonly recoveries = new Map<Hash256, MentalPokerPrivateCardRecoveryV1>();
  private readonly publicReveals = new Map<Hash256, MentalPokerPublicCardRevealV1>();
  private readonly privateReveals = new Map<Hash256, MentalPokerPrivateCardRevealV1>();
  private readonly knownCards = new Map<Hash256, number>();
  private destroyed = false;

  constructor(options: MentalPokerDealCoordinatorOptionsV1) {
    if (!verifyOpeningEvidence(options.opening, options.sha256Hex)) throw new Error("opening transcript root is invalid");
    if (options.opening.dealAuthority !== "mental-poker-encrypted-deck") {
      throw new Error("cannot deal from an opening that retained legacy server authority");
    }
    assertSeat(options.seat, "seat");
    assertSeat(options.buttonSeat, "buttonSeat");
    if (options.finalDeck.length !== 52) throw new Error("final encrypted deck must contain exactly 52 cards");
    options.finalDeck.forEach((card, index) => assertCipherCard(card, `finalDeck[${index}]`));
    const root = options.crypto.deck_root_json(JSON.stringify(options.finalDeck));
    assertHash256(root, "final encrypted deck root");
    if (root !== options.opening.finalDeckRoot) throw new Error("final encrypted deck does not match opening evidence");
    this.opening = options.opening;
    this.finalDeck = options.finalDeck.slice();
    this.seat = options.seat;
    this.secretScalar = options.secretScalar;
    this.crypto = options.crypto;
    this.randomBytes = options.randomBytes;
    this.sha256Hex = options.sha256Hex;
    this.dealRequests = buildHoldemDealRequests(
      options.opening,
      this.finalDeck,
      options.holeIndex,
      options.buttonSeat,
      options.sha256Hex,
    );
  }

  requests(): MentalPokerDealRequestV1[] {
    this.assertAlive();
    return this.dealRequests.map((request) => ({ ...request }));
  }

  request(sequence: number): MentalPokerDealRequestV1 {
    this.assertAlive();
    if (!Number.isSafeInteger(sequence) || sequence < 0 || sequence >= this.dealRequests.length) {
      throw new Error("deal request sequence is invalid");
    }
    return { ...this.dealRequests[sequence] };
  }

  /** Create and locally accept this player's share for a canonical request. */
  createPartial(
    sequence: number,
    disclosure: MentalPokerPartialDisclosureV1 = "deal",
  ): MentalPokerPartialDecryptionMessageV1 {
    this.assertAlive();
    const request = this.dealRequests[sequence];
    if (!request) throw new Error("deal request sequence is invalid");
    if (request.visibility === "private") {
      if (disclosure === "deal" && this.seat === request.ownerSeat) {
        throw new Error("private-card owner must not publish their own share before terminal reveal");
      }
      if (disclosure === "terminal" && this.seat !== request.ownerSeat) {
        throw new Error("only the private-card owner adds the terminal share");
      }
    } else if (disclosure !== "deal") {
      throw new Error("public board shares use deal disclosure");
    }
    const secret = this.required(this.secretScalar, "deal coordinator secret was destroyed");
    const card = this.finalDeck[request.cardPosition];
    const partial = parsePartialFromJson(this.crypto.create_partial_decryption_json(
      request.dealContextHash,
      this.seat,
      request.cardPosition,
      JSON.stringify(card),
      secret,
      this.randomScalar(),
    ));
    assertPartialDecryption(
      partial,
      request.dealContextHash,
      this.seat,
      request.cardPosition,
      this.opening.playerPublicKeys[this.seat],
      card.c0,
    );
    if (!this.crypto.verify_partial_decryption_json(JSON.stringify(partial))) {
      throw new Error("crypto adapter produced an invalid partial-decryption proof");
    }
    const withoutHash = {
      type: "MentalPokerPartialDecryptionMessageV1" as const,
      version: 1 as const,
      matchId: request.matchId,
      holeIndex: request.holeIndex,
      requestHash: request.requestHash,
      playerSeat: this.seat,
      recipientSeat: request.visibility === "private" && disclosure === "deal" ? request.ownerSeat : null,
      disclosure,
      partial,
    };
    const message: MentalPokerPartialDecryptionMessageV1 = {
      ...withoutHash,
      messageHash: hashCanonical(withoutHash, this.sha256Hex),
    };
    this.acceptPartial(message);
    return message;
  }

  acceptPartial(message: MentalPokerPartialDecryptionMessageV1): "accepted" | "duplicate" {
    this.assertAlive();
    const request = this.requestByHash(message.requestHash);
    const card = this.finalDeck[request.cardPosition];
    if (!verifyPartialMessage(message, request, card, this.opening.playerPublicKeys, this.crypto, this.sha256Hex)) {
      throw new Error("partial-decryption message failed canonical or curve-proof verification");
    }
    const bySeat = this.partials.get(request.requestHash) ?? new Map<Seat, MentalPokerPartialDecryptionMessageV1>();
    const existing = bySeat.get(message.playerSeat);
    if (existing) {
      if (canonicalJson(existing) !== canonicalJson(message)) {
        throw new MentalPokerProtocolError("REPLAY", "player replayed a different share for the same card");
      }
      return "duplicate";
    }
    bySeat.set(message.playerSeat, message);
    this.partials.set(request.requestHash, bySeat);
    return "accepted";
  }

  missingShareSeats(sequence: number): Seat[] {
    this.assertAlive();
    const request = this.dealRequests[sequence];
    if (!request) throw new Error("deal request sequence is invalid");
    const received = this.partials.get(request.requestHash);
    if (request.visibility === "private") {
      const opponent = (1 - request.ownerSeat!) as Seat;
      return received?.has(opponent) ? [] : [opponent];
    }
    return ([0, 1] as Seat[]).filter((seat) => !received?.has(seat));
  }

  /** Snapshot the exact missing-share condition for inclusion in a co-signed channel state. */
  progress(sequence: number): MentalPokerDealProgressV1 {
    this.assertAlive();
    const request = this.dealRequests[sequence];
    if (!request) throw new Error("deal request sequence is invalid");
    const requiredShareSeats = request.visibility === "private"
      ? [(1 - request.ownerSeat!) as Seat]
      : [0, 1] as Seat[];
    const bySeat = this.partials.get(request.requestHash);
    const receivedShares = requiredShareSeats
      .filter((seat) => bySeat?.has(seat))
      .map((playerSeat) => ({ playerSeat, messageHash: bySeat!.get(playerSeat)!.messageHash }));
    const missingShareSeats = requiredShareSeats.filter((seat) => !bySeat?.has(seat));
    const privateReceiptHash = this.receipts.get(request.requestHash)?.receiptHash ?? null;
    const publicRevealHash = this.publicReveals.get(request.requestHash)?.revealHash ?? null;
    const withoutHash = {
      type: "MentalPokerDealProgressV1" as const,
      version: 1 as const,
      matchId: request.matchId,
      holeIndex: request.holeIndex,
      dealContextHash: request.dealContextHash,
      sequence: request.sequence,
      requestHash: request.requestHash,
      status: missingShareSeats.length > 0
        ? "waiting-for-shares" as const
        : (privateReceiptHash !== null || publicRevealHash !== null ? "card-recovered" as const : "shares-verified" as const),
      requiredShareSeats,
      receivedShares,
      missingShareSeats,
      privateReceiptHash,
      publicRevealHash,
    };
    return { ...withoutHash, progressHash: hashCanonical(withoutHash, this.sha256Hex) };
  }

  /** Recover one locally owned private card and create its salted public receipt. */
  recoverPrivateCard(sequence: number): MentalPokerPrivateCardRecoveryV1 {
    this.assertAlive();
    const request = this.dealRequests[sequence];
    if (!request || request.visibility !== "private" || request.ownerSeat !== this.seat) {
      throw new Error("this client does not own the requested private card");
    }
    const cached = this.recoveries.get(request.requestHash);
    if (cached) return cached;
    const opponent = (1 - this.seat) as Seat;
    const partial = this.partials.get(request.requestHash)?.get(opponent);
    if (!partial) throw new Error("opponent partial decryption is missing");
    const cardIndex = this.crypto.decrypt_private_card_for_owner_json(
      JSON.stringify(this.finalDeck[request.cardPosition]),
      JSON.stringify(partial.partial),
      JSON.stringify(this.opening.playerPublicKeys),
      this.seat,
      this.required(this.secretScalar, "deal coordinator secret was destroyed"),
      request.dealContextHash,
      request.cardPosition,
    );
    assertCardIndex(cardIndex);
    this.recordKnownCard(request.requestHash, cardIndex);
    const commitmentSalt = this.randomHash();
    const cardCommitment = privateCardCommitment(request.requestHash, cardIndex, commitmentSalt, this.sha256Hex);
    const receiptWithoutHash = {
      type: "MentalPokerPrivateCardReceiptV1" as const,
      version: 1 as const,
      matchId: request.matchId,
      holeIndex: request.holeIndex,
      requestHash: request.requestHash,
      ownerSeat: this.seat,
      cardCommitment,
    };
    const receipt: MentalPokerPrivateCardReceiptV1 = {
      ...receiptWithoutHash,
      receiptHash: hashCanonical(receiptWithoutHash, this.sha256Hex),
    };
    const recovery = { requestHash: request.requestHash, cardIndex, commitmentSalt, receipt };
    this.recoveries.set(request.requestHash, recovery);
    this.receipts.set(request.requestHash, receipt);
    return recovery;
  }

  acceptPrivateReceipt(receipt: MentalPokerPrivateCardReceiptV1): "accepted" | "duplicate" {
    this.assertAlive();
    const request = this.requestByHash(receipt.requestHash);
    if (!verifyPrivateReceipt(receipt, request, this.sha256Hex)) throw new Error("private-card receipt is invalid");
    const existing = this.receipts.get(receipt.requestHash);
    if (existing) {
      if (canonicalJson(existing) !== canonicalJson(receipt)) {
        throw new MentalPokerProtocolError("REPLAY", "owner replayed a different private-card receipt");
      }
      return "duplicate";
    }
    this.receipts.set(receipt.requestHash, receipt);
    return "accepted";
  }

  revealPublicCard(sequence: number): MentalPokerPublicCardRevealV1 {
    this.assertAlive();
    const request = this.dealRequests[sequence];
    if (!request || request.visibility !== "public") throw new Error("requested card is not public");
    const cached = this.publicReveals.get(request.requestHash);
    if (cached) return cached;
    const partials = this.orderedPartials(request, false);
    const cardIndex = this.crypto.decrypt_card_json(
      JSON.stringify(this.finalDeck[request.cardPosition]),
      JSON.stringify(partials.map((message) => message.partial)),
      JSON.stringify(this.opening.playerPublicKeys),
      request.dealContextHash,
      request.cardPosition,
    );
    assertCardIndex(cardIndex);
    this.recordKnownCard(request.requestHash, cardIndex);
    const withoutHash = {
      type: "MentalPokerPublicCardRevealV1" as const,
      version: 1 as const,
      matchId: request.matchId,
      holeIndex: request.holeIndex,
      requestHash: request.requestHash,
      cardIndex,
      partials,
    };
    const reveal: MentalPokerPublicCardRevealV1 = {
      ...withoutHash,
      revealHash: hashCanonical(withoutHash, this.sha256Hex),
    };
    this.publicReveals.set(request.requestHash, reveal);
    return reveal;
  }

  acceptPublicReveal(reveal: MentalPokerPublicCardRevealV1): "accepted" | "duplicate" {
    this.assertAlive();
    const request = this.requestByHash(reveal.requestHash);
    if (!verifyPublicReveal(
      reveal,
      request,
      this.finalDeck[request.cardPosition],
      this.opening,
      this.crypto,
      this.sha256Hex,
    )) throw new Error("public-card reveal is invalid");
    const existing = this.publicReveals.get(reveal.requestHash);
    if (existing) {
      if (canonicalJson(existing) !== canonicalJson(reveal)) {
        throw new MentalPokerProtocolError("REPLAY", "public card was replayed with different evidence");
      }
      return "duplicate";
    }
    this.recordKnownCard(reveal.requestHash, reveal.cardIndex);
    for (const partial of reveal.partials) this.acceptPartial(partial);
    this.publicReveals.set(reveal.requestHash, reveal);
    return "accepted";
  }

  /** Add the owner's terminal share and open a previously committed private card. */
  revealPrivateCard(sequence: number): MentalPokerPrivateCardRevealV1 {
    this.assertAlive();
    const request = this.dealRequests[sequence];
    if (!request || request.visibility !== "private" || request.ownerSeat !== this.seat) {
      throw new Error("this client cannot reveal the requested private card");
    }
    const cached = this.privateReveals.get(request.requestHash);
    if (cached) return cached;
    const recovery = this.recoveries.get(request.requestHash);
    if (!recovery) throw new Error("private card must be recovered and committed before terminal reveal");
    if (!this.partials.get(request.requestHash)?.has(this.seat)) this.createPartial(sequence, "terminal");
    const partials = this.orderedPartials(request, true);
    const withoutHash = {
      type: "MentalPokerPrivateCardRevealV1" as const,
      version: 1 as const,
      matchId: request.matchId,
      holeIndex: request.holeIndex,
      requestHash: request.requestHash,
      ownerSeat: this.seat,
      cardIndex: recovery.cardIndex,
      commitmentSalt: recovery.commitmentSalt,
      receipt: recovery.receipt,
      partials,
    };
    const reveal: MentalPokerPrivateCardRevealV1 = {
      ...withoutHash,
      revealHash: hashCanonical(withoutHash, this.sha256Hex),
    };
    if (!verifyPrivateReveal(
      reveal,
      request,
      this.finalDeck[request.cardPosition],
      this.opening,
      this.crypto,
      this.sha256Hex,
    )) throw new Error("locally produced private-card reveal failed verification");
    this.privateReveals.set(request.requestHash, reveal);
    return reveal;
  }

  acceptPrivateReveal(reveal: MentalPokerPrivateCardRevealV1): "accepted" | "duplicate" {
    this.assertAlive();
    const request = this.requestByHash(reveal.requestHash);
    if (!verifyPrivateReveal(
      reveal,
      request,
      this.finalDeck[request.cardPosition],
      this.opening,
      this.crypto,
      this.sha256Hex,
    )) throw new Error("private-card terminal reveal is invalid");
    const existing = this.privateReveals.get(reveal.requestHash);
    if (existing) {
      if (canonicalJson(existing) !== canonicalJson(reveal)) {
        throw new MentalPokerProtocolError("REPLAY", "private card was replayed with different terminal evidence");
      }
      return "duplicate";
    }
    this.acceptPrivateReceipt(reveal.receipt);
    for (const partial of reveal.partials) this.acceptPartial(partial);
    this.recordKnownCard(reveal.requestHash, reveal.cardIndex);
    this.privateReveals.set(reveal.requestHash, reveal);
    return "accepted";
  }

  evidence(): MentalPokerDealEvidenceV1 {
    this.assertAlive();
    return buildDealEvidence(
      this.opening,
      this.dealRequests,
      Array.from(this.receipts.values()),
      Array.from(this.publicReveals.values()),
      this.sha256Hex,
    );
  }

  terminalEvidence(): MentalPokerTerminalDealEvidenceV1 {
    this.assertAlive();
    return buildTerminalDealEvidence(this.evidence(), Array.from(this.privateReveals.values()), this.sha256Hex);
  }

  /** Sign one canonical deal/action checkpoint with this hole's frozen encryption key. */
  signCheckpoint(checkpoint: MentalPokerCheckpointBodyV1): MentalPokerCheckpointShareV1 {
    this.assertAlive();
    if (checkpoint.matchId !== this.opening.matchId || checkpoint.holeIndex !== this.dealRequests[0].holeIndex ||
        checkpoint.dealContextHash !== this.dealRequests[0].dealContextHash) {
      throw new Error("checkpoint changed the frozen deal binding");
    }
    const checkpointHash = mentalPokerCheckpointHash(checkpoint, this.sha256Hex);
    const signature = JSON.parse(this.crypto.create_state_signature_json(
      this.opening.contextHash,
      this.seat,
      checkpointHash,
      this.required(this.secretScalar, "deal coordinator secret was destroyed"),
      this.randomScalar(),
    )) as MentalPokerStateSignatureV1;
    if (!this.crypto.verify_state_signature_json(
      JSON.stringify(signature),
      this.opening.contextHash,
      this.seat,
      checkpointHash,
      JSON.stringify(this.opening.playerPublicKeys[this.seat]),
    )) throw new Error("crypto adapter produced an invalid checkpoint signature");
    return {
      type: "MentalPokerCheckpointShareV1",
      version: 1,
      checkpoint,
      checkpointHash,
      playerSeat: this.seat,
      signature,
    };
  }

  destroy(): void {
    this.destroyed = true;
    this.secretScalar = null;
    this.finalDeck = [];
    this.partials.clear();
    this.recoveries.clear();
    this.knownCards.clear();
  }

  private orderedPartials(
    request: MentalPokerDealRequestV1,
    terminalPrivate: boolean,
  ): [MentalPokerPartialDecryptionMessageV1, MentalPokerPartialDecryptionMessageV1] {
    const bySeat = this.partials.get(request.requestHash);
    const seat0 = bySeat?.get(0);
    const seat1 = bySeat?.get(1);
    if (!seat0 || !seat1) throw new Error("both player partial decryptions are required");
    if (request.visibility === "private" && !terminalPrivate) throw new Error("private card cannot be publicly decrypted before terminal reveal");
    return [seat0, seat1];
  }

  private requestByHash(hash: Hash256): MentalPokerDealRequestV1 {
    const request = this.dealRequests.find((candidate) => candidate.requestHash === hash);
    if (!request) throw new Error("deal artifact references an unknown request");
    return request;
  }

  private recordKnownCard(requestHash: Hash256, cardIndex: number): void {
    const existing = this.knownCards.get(requestHash);
    if (existing !== undefined && existing !== cardIndex) {
      throw new MentalPokerProtocolError("REPLAY", "the same request decrypted to two card values");
    }
    for (const [otherRequest, otherCard] of this.knownCards) {
      if (otherRequest !== requestHash && otherCard === cardIndex) {
        throw new Error("encrypted deal decrypted duplicate canonical cards");
      }
    }
    this.knownCards.set(requestHash, cardIndex);
  }

  private randomScalar(): string {
    for (;;) {
      const bytes = this.randomBytes(32);
      if (bytes.length !== 32) throw new Error("secure random source returned the wrong length");
      bytes[31] = 0;
      if (bytes.some((value) => value !== 0)) return `0x${this.hex(bytes)}`;
    }
  }

  private randomHash(): Hash256 {
    for (;;) {
      const bytes = this.randomBytes(32);
      if (bytes.length !== 32) throw new Error("secure random source returned the wrong length");
      if (bytes.some((value) => value !== 0)) return `0x${this.hex(bytes)}`;
    }
  }

  private assertAlive(): void {
    if (this.destroyed) throw new Error("deal coordinator was destroyed");
  }

  private required<T>(value: T | null, message: string): T {
    if (value === null) throw new Error(message);
    return value;
  }

  private hex(bytes: Uint8Array): string {
    return Array.from(bytes, (value) => value.toString(16).padStart(2, "0")).join("");
  }
}
