import type {
  CipherCardV1,
  Hash256,
  MentalPokerDealEvidenceV1,
  MentalPokerDealProgressV1,
  MentalPokerDealRequestV1,
  MentalPokerDealSlotV1,
  MentalPokerOpeningEvidenceV1,
  MentalPokerPartialDecryptionMessageV1,
  MentalPokerPrivateCardReceiptV1,
  MentalPokerPrivateCardRevealV1,
  MentalPokerPublicCardRevealV1,
  MentalPokerTerminalDealEvidenceV1,
  PartialDecryptionV1,
  Seat,
  Sha256Hex,
} from "./types";
import { canonicalJson, hashCanonical, verifyOpeningEvidence } from "./transcript";
import {
  MentalPokerProtocolError,
  assertCardIndex,
  assertCipherCard,
  assertDealRequestShape,
  assertHash256,
  assertHoleIndex,
  assertPartialDecryption,
  assertPartialMessageShape,
  assertSeat,
} from "./validation";

export interface MentalPokerDealCryptoAdapterV1 {
  deck_root_json(deckJson: string): string;
  create_partial_decryption_json(
    contextHash: string,
    playerSeat: number,
    cardPosition: number,
    cardJson: string,
    secretScalar: string,
    proofNonce: string,
  ): string;
  verify_partial_decryption_json(partialJson: string): boolean;
  decrypt_card_json(
    cardJson: string,
    partialsJson: string,
    playerPublicKeysJson: string,
    expectedContextHash: string,
    expectedCardPosition: number,
  ): number;
  decrypt_private_card_for_owner_json(
    cardJson: string,
    opponentPartialJson: string,
    playerPublicKeysJson: string,
    ownerSeat: number,
    ownerSecretScalar: string,
    expectedContextHash: string,
    expectedCardPosition: number,
  ): number;
  create_state_signature_json(
    contextHash: string,
    playerSeat: number,
    messageHash: string,
    secretScalar: string,
    signatureNonce: string,
  ): string;
  verify_state_signature_json(
    signatureJson: string,
    expectedContextHash: string,
    expectedPlayerSeat: number,
    expectedMessageHash: string,
    expectedPublicKeyJson: string,
  ): boolean;
}

/**
 * Canonical heads-up Hold'em positions. The non-button receives the first card, dealing alternates,
 * and positions 4, 8, and 10 remain encrypted burn cards.
 */
export function holdemDealSlots(buttonSeat: Seat): MentalPokerDealSlotV1[] {
  assertSeat(buttonSeat, "buttonSeat");
  const first = (1 - buttonSeat) as Seat;
  return [
    { sequence: 0, cardPosition: 0, visibility: "private", ownerSeat: first, purpose: "hole" },
    { sequence: 1, cardPosition: 1, visibility: "private", ownerSeat: buttonSeat, purpose: "hole" },
    { sequence: 2, cardPosition: 2, visibility: "private", ownerSeat: first, purpose: "hole" },
    { sequence: 3, cardPosition: 3, visibility: "private", ownerSeat: buttonSeat, purpose: "hole" },
    { sequence: 4, cardPosition: 5, visibility: "public", ownerSeat: null, purpose: "flop" },
    { sequence: 5, cardPosition: 6, visibility: "public", ownerSeat: null, purpose: "flop" },
    { sequence: 6, cardPosition: 7, visibility: "public", ownerSeat: null, purpose: "flop" },
    { sequence: 7, cardPosition: 9, visibility: "public", ownerSeat: null, purpose: "turn" },
    { sequence: 8, cardPosition: 11, visibility: "public", ownerSeat: null, purpose: "river" },
  ];
}

export function mentalPokerDealContextHash(
  opening: MentalPokerOpeningEvidenceV1,
  holeIndex: number,
  buttonSeat: Seat,
  sha256Hex: Sha256Hex,
): Hash256 {
  assertHoleIndex(holeIndex);
  assertSeat(buttonSeat, "buttonSeat");
  return hashCanonical({
    type: "MentalPokerDealContextV1",
    version: 1,
    matchId: opening.matchId,
    holeIndex,
    buttonSeat,
    openingTranscriptRoot: opening.transcriptRoot,
    finalDeckRoot: opening.finalDeckRoot,
  }, sha256Hex);
}

export function buildHoldemDealRequests(
  opening: MentalPokerOpeningEvidenceV1,
  finalDeck: readonly CipherCardV1[],
  holeIndex: number,
  buttonSeat: Seat,
  sha256Hex: Sha256Hex,
): MentalPokerDealRequestV1[] {
  if (!verifyOpeningEvidence(opening, sha256Hex)) throw new Error("opening transcript root is invalid");
  if (opening.dealAuthority !== "mental-poker-encrypted-deck") {
    throw new Error("opening did not authorize the mental-poker encrypted deck as dealer");
  }
  if (finalDeck.length !== 52) throw new Error("final encrypted deck must contain exactly 52 cards");
  finalDeck.forEach((card, index) => assertCipherCard(card, `finalDeck[${index}]`));
  assertHoleIndex(holeIndex);
  assertSeat(buttonSeat, "buttonSeat");
  const dealContextHash = mentalPokerDealContextHash(opening, holeIndex, buttonSeat, sha256Hex);
  let previousRequestHash = opening.transcriptRoot;
  return holdemDealSlots(buttonSeat).map((slot) => {
    const withoutHash = {
      type: "MentalPokerDealRequestV1" as const,
      version: 1 as const,
      matchId: opening.matchId,
      holeIndex,
      buttonSeat,
      openingTranscriptRoot: opening.transcriptRoot,
      finalDeckRoot: opening.finalDeckRoot,
      dealContextHash,
      ...slot,
      encryptedCardHash: hashCanonical(finalDeck[slot.cardPosition], sha256Hex),
      previousRequestHash,
    };
    const request: MentalPokerDealRequestV1 = {
      ...withoutHash,
      requestHash: hashCanonical(withoutHash, sha256Hex),
    };
    previousRequestHash = request.requestHash;
    return request;
  });
}

export function verifyDealRequest(
  request: MentalPokerDealRequestV1,
  expected: MentalPokerDealRequestV1,
  sha256Hex: Sha256Hex,
): boolean {
  try {
    assertDealRequestShape(request);
    const { requestHash, ...withoutHash } = request;
    return requestHash === hashCanonical(withoutHash, sha256Hex) && canonicalJson(request) === canonicalJson(expected);
  } catch {
    return false;
  }
}

export function verifyPartialMessage(
  message: MentalPokerPartialDecryptionMessageV1,
  request: MentalPokerDealRequestV1,
  card: CipherCardV1,
  publicKeys: readonly [MentalPokerOpeningEvidenceV1["playerPublicKeys"][0], MentalPokerOpeningEvidenceV1["playerPublicKeys"][1]],
  crypto: Pick<MentalPokerDealCryptoAdapterV1, "verify_partial_decryption_json">,
  sha256Hex: Sha256Hex,
): boolean {
  try {
    assertPartialMessageShape(message);
    if (message.matchId !== request.matchId || message.holeIndex !== request.holeIndex ||
        message.requestHash !== request.requestHash) return false;
    const expectedRecipient = request.visibility === "private" && message.disclosure === "deal"
      ? request.ownerSeat
      : null;
    if (message.recipientSeat !== expectedRecipient) return false;
    if (request.visibility === "private") {
      if (message.disclosure === "deal" && message.playerSeat === request.ownerSeat) return false;
      if (message.disclosure === "terminal" && message.playerSeat !== request.ownerSeat) return false;
    } else if (message.disclosure !== "deal") {
      return false;
    }
    assertPartialDecryption(
      message.partial,
      request.dealContextHash,
      message.playerSeat,
      request.cardPosition,
      publicKeys[message.playerSeat],
      card.c0,
    );
    const { messageHash, ...withoutHash } = message;
    return messageHash === hashCanonical(withoutHash, sha256Hex) &&
      crypto.verify_partial_decryption_json(JSON.stringify(message.partial));
  } catch {
    return false;
  }
}

export function privateCardCommitment(
  requestHash: Hash256,
  cardIndex: number,
  commitmentSalt: Hash256,
  sha256Hex: Sha256Hex,
): Hash256 {
  assertHash256(requestHash, "requestHash");
  assertCardIndex(cardIndex);
  assertHash256(commitmentSalt, "commitmentSalt");
  return hashCanonical({
    type: "MentalPokerPrivateCardCommitmentV1",
    version: 1,
    requestHash,
    cardIndex,
    commitmentSalt,
  }, sha256Hex);
}

export function verifyDealProgress(
  progress: MentalPokerDealProgressV1,
  request: MentalPokerDealRequestV1,
  sha256Hex: Sha256Hex,
): boolean {
  try {
    if (progress.type !== "MentalPokerDealProgressV1" || progress.version !== 1 ||
        progress.matchId !== request.matchId || progress.holeIndex !== request.holeIndex ||
        progress.dealContextHash !== request.dealContextHash || progress.sequence !== request.sequence ||
        progress.requestHash !== request.requestHash) return false;
    const required = request.visibility === "private" ? [(1 - request.ownerSeat!) as Seat] : [0, 1] as Seat[];
    if (canonicalJson(progress.requiredShareSeats) !== canonicalJson(required) ||
        new Set(progress.receivedShares.map((value) => value.playerSeat)).size !== progress.receivedShares.length) return false;
    for (const received of progress.receivedShares) {
      assertSeat(received.playerSeat, "received playerSeat");
      assertHash256(received.messageHash, "received messageHash");
      if (!required.includes(received.playerSeat)) return false;
    }
    const receivedSeats = new Set(progress.receivedShares.map((value) => value.playerSeat));
    const missing = required.filter((seat) => !receivedSeats.has(seat));
    if (canonicalJson(progress.missingShareSeats) !== canonicalJson(missing)) return false;
    if (progress.privateReceiptHash !== null) assertHash256(progress.privateReceiptHash, "privateReceiptHash");
    if (progress.publicRevealHash !== null) assertHash256(progress.publicRevealHash, "publicRevealHash");
    if (request.visibility === "private" && progress.publicRevealHash !== null) return false;
    if (request.visibility === "public" && progress.privateReceiptHash !== null) return false;
    const expectedStatus = missing.length > 0
      ? "waiting-for-shares"
      : (progress.privateReceiptHash !== null || progress.publicRevealHash !== null ? "card-recovered" : "shares-verified");
    const { progressHash, ...withoutHash } = progress;
    return progress.status === expectedStatus && progressHash === hashCanonical(withoutHash, sha256Hex);
  } catch {
    return false;
  }
}

export function verifyPrivateReceipt(
  receipt: MentalPokerPrivateCardReceiptV1,
  request: MentalPokerDealRequestV1,
  sha256Hex: Sha256Hex,
): boolean {
  try {
    if (receipt.type !== "MentalPokerPrivateCardReceiptV1" || receipt.version !== 1 ||
        receipt.matchId !== request.matchId || receipt.holeIndex !== request.holeIndex ||
        receipt.requestHash !== request.requestHash || request.visibility !== "private" ||
        receipt.ownerSeat !== request.ownerSeat) return false;
    assertHash256(receipt.cardCommitment, "cardCommitment");
    assertHash256(receipt.receiptHash, "receiptHash");
    const { receiptHash, ...withoutHash } = receipt;
    return receiptHash === hashCanonical(withoutHash, sha256Hex);
  } catch {
    return false;
  }
}

export function verifyPublicReveal(
  reveal: MentalPokerPublicCardRevealV1,
  request: MentalPokerDealRequestV1,
  card: CipherCardV1,
  opening: MentalPokerOpeningEvidenceV1,
  crypto: MentalPokerDealCryptoAdapterV1,
  sha256Hex: Sha256Hex,
): boolean {
  try {
    if (reveal.type !== "MentalPokerPublicCardRevealV1" || reveal.version !== 1 ||
        reveal.matchId !== request.matchId || reveal.holeIndex !== request.holeIndex ||
        reveal.requestHash !== request.requestHash || request.visibility !== "public") return false;
    assertCardIndex(reveal.cardIndex);
    if (!Array.isArray(reveal.partials) || reveal.partials.length !== 2 ||
        reveal.partials[0].playerSeat !== 0 || reveal.partials[1].playerSeat !== 1 ||
        !verifyPartialMessage(reveal.partials[0], request, card, opening.playerPublicKeys, crypto, sha256Hex) ||
        !verifyPartialMessage(reveal.partials[1], request, card, opening.playerPublicKeys, crypto, sha256Hex)) return false;
    const recovered = crypto.decrypt_card_json(
      JSON.stringify(card),
      JSON.stringify(reveal.partials.map((message) => message.partial)),
      JSON.stringify(opening.playerPublicKeys),
      request.dealContextHash,
      request.cardPosition,
    );
    const { revealHash, ...withoutHash } = reveal;
    return recovered === reveal.cardIndex && revealHash === hashCanonical(withoutHash, sha256Hex);
  } catch {
    return false;
  }
}

export function verifyPrivateReveal(
  reveal: MentalPokerPrivateCardRevealV1,
  request: MentalPokerDealRequestV1,
  card: CipherCardV1,
  opening: MentalPokerOpeningEvidenceV1,
  crypto: MentalPokerDealCryptoAdapterV1,
  sha256Hex: Sha256Hex,
): boolean {
  try {
    if (reveal.type !== "MentalPokerPrivateCardRevealV1" || reveal.version !== 1 ||
        reveal.matchId !== request.matchId || reveal.holeIndex !== request.holeIndex ||
        reveal.requestHash !== request.requestHash || request.visibility !== "private" ||
        reveal.ownerSeat !== request.ownerSeat || !verifyPrivateReceipt(reveal.receipt, request, sha256Hex)) return false;
    assertCardIndex(reveal.cardIndex);
    assertHash256(reveal.commitmentSalt, "commitmentSalt");
    if (privateCardCommitment(request.requestHash, reveal.cardIndex, reveal.commitmentSalt, sha256Hex) !==
        reveal.receipt.cardCommitment) return false;
    if (!Array.isArray(reveal.partials) || reveal.partials.length !== 2 ||
        reveal.partials[0].playerSeat !== 0 || reveal.partials[1].playerSeat !== 1 ||
        !verifyPartialMessage(reveal.partials[0], request, card, opening.playerPublicKeys, crypto, sha256Hex) ||
        !verifyPartialMessage(reveal.partials[1], request, card, opening.playerPublicKeys, crypto, sha256Hex)) return false;
    const recovered = crypto.decrypt_card_json(
      JSON.stringify(card),
      JSON.stringify(reveal.partials.map((message) => message.partial)),
      JSON.stringify(opening.playerPublicKeys),
      request.dealContextHash,
      request.cardPosition,
    );
    const { revealHash, ...withoutHash } = reveal;
    return recovered === reveal.cardIndex && revealHash === hashCanonical(withoutHash, sha256Hex);
  } catch {
    return false;
  }
}

export function buildDealEvidence(
  opening: MentalPokerOpeningEvidenceV1,
  requests: MentalPokerDealRequestV1[],
  privateReceipts: MentalPokerPrivateCardReceiptV1[],
  publicReveals: MentalPokerPublicCardRevealV1[],
  sha256Hex: Sha256Hex,
): MentalPokerDealEvidenceV1 {
  if (requests.length !== 9) throw new Error("canonical Hold'em deal evidence requires nine visible-card requests");
  const sortedReceipts = privateReceipts.slice().sort((a, b) => requestSequence(requests, a.requestHash) - requestSequence(requests, b.requestHash));
  const sortedReveals = publicReveals.slice().sort((a, b) => requestSequence(requests, a.requestHash) - requestSequence(requests, b.requestHash));
  if (new Set(sortedReceipts.map((value) => value.requestHash)).size !== sortedReceipts.length ||
      new Set(sortedReveals.map((value) => value.requestHash)).size !== sortedReveals.length) {
    throw new MentalPokerProtocolError("REPLAY", "deal evidence contains a duplicate request");
  }
  for (const receipt of sortedReceipts) {
    const request = requestByHash(requests, receipt.requestHash);
    if (!verifyPrivateReceipt(receipt, request, sha256Hex)) throw new Error("deal evidence contains an invalid private-card receipt");
  }
  for (const reveal of sortedReveals) {
    const request = requestByHash(requests, reveal.requestHash);
    if (request.visibility !== "public") throw new Error("deal evidence reveal targets a private request");
  }
  const privateComplete = sortedReceipts.length === 4;
  const publicComplete = sortedReveals.length === 5;
  const withoutRoot = {
    type: "MentalPokerDealEvidenceV1" as const,
    version: 1 as const,
    matchId: opening.matchId,
    holeIndex: requests[0].holeIndex,
    buttonSeat: requests[0].buttonSeat,
    openingTranscriptRoot: opening.transcriptRoot,
    finalDeckRoot: opening.finalDeckRoot,
    dealContextHash: requests[0].dealContextHash,
    status: privateComplete && publicComplete ? "board-complete" as const : "in-progress" as const,
    requests,
    privateReceipts: sortedReceipts,
    publicReveals: sortedReveals,
  };
  return { ...withoutRoot, transcriptRoot: hashCanonical(withoutRoot, sha256Hex) };
}

export function verifyDealEvidence(evidence: MentalPokerDealEvidenceV1, sha256Hex: Sha256Hex): boolean {
  try {
    const { transcriptRoot, ...withoutRoot } = evidence;
    if (evidence.type !== "MentalPokerDealEvidenceV1" || evidence.version !== 1 ||
        transcriptRoot !== hashCanonical(withoutRoot, sha256Hex) || evidence.requests.length !== 9) return false;
    assertHoleIndex(evidence.holeIndex);
    assertSeat(evidence.buttonSeat, "buttonSeat");
    for (const field of ["openingTranscriptRoot", "finalDeckRoot", "dealContextHash"] as const) {
      assertHash256(evidence[field], field);
    }
    const slots = holdemDealSlots(evidence.buttonSeat);
    let previousRequestHash = evidence.openingTranscriptRoot;
    for (let sequence = 0; sequence < evidence.requests.length; sequence++) {
      const request = evidence.requests[sequence];
      const slot = slots[sequence];
      assertDealRequestShape(request);
      const { requestHash, ...requestWithoutHash } = request;
      if (request.matchId !== evidence.matchId || request.holeIndex !== evidence.holeIndex ||
          request.buttonSeat !== evidence.buttonSeat || request.openingTranscriptRoot !== evidence.openingTranscriptRoot ||
          request.finalDeckRoot !== evidence.finalDeckRoot || request.dealContextHash !== evidence.dealContextHash ||
          request.previousRequestHash !== previousRequestHash || requestHash !== hashCanonical(requestWithoutHash, sha256Hex) ||
          canonicalJson({
            sequence: request.sequence,
            cardPosition: request.cardPosition,
            visibility: request.visibility,
            ownerSeat: request.ownerSeat,
            purpose: request.purpose,
          }) !== canonicalJson(slot)) return false;
      previousRequestHash = requestHash;
    }
    if (new Set(evidence.privateReceipts.map((value) => value.requestHash)).size !== evidence.privateReceipts.length ||
        new Set(evidence.publicReveals.map((value) => value.requestHash)).size !== evidence.publicReveals.length) return false;
    for (const receipt of evidence.privateReceipts) {
      if (!verifyPrivateReceipt(receipt, requestByHash(evidence.requests, receipt.requestHash), sha256Hex)) return false;
    }
    for (const reveal of evidence.publicReveals) {
      const request = requestByHash(evidence.requests, reveal.requestHash);
      const { revealHash, ...revealWithoutHash } = reveal;
      if (reveal.type !== "MentalPokerPublicCardRevealV1" || reveal.version !== 1 ||
          reveal.matchId !== evidence.matchId || reveal.holeIndex !== evidence.holeIndex || request.visibility !== "public" ||
          revealHash !== hashCanonical(revealWithoutHash, sha256Hex) || !structuralPartials(reveal.partials, request, sha256Hex)) return false;
      assertCardIndex(reveal.cardIndex);
    }
    const complete = evidence.privateReceipts.length === 4 && evidence.publicReveals.length === 5;
    return evidence.status === (complete ? "board-complete" : "in-progress");
  } catch {
    return false;
  }
}

/**
 * Full independent replay of a deal transcript: opening binding, deck root, request chain,
 * private receipts, every public share proof, recovered card values, and duplicate-card checks.
 */
export function verifyDealEvidenceCryptographically(
  evidence: MentalPokerDealEvidenceV1,
  opening: MentalPokerOpeningEvidenceV1,
  finalDeck: readonly CipherCardV1[],
  crypto: MentalPokerDealCryptoAdapterV1,
  sha256Hex: Sha256Hex,
): boolean {
  try {
    if (!verifyOpeningEvidence(opening, sha256Hex) || !verifyDealEvidence(evidence, sha256Hex) ||
        evidence.matchId !== opening.matchId || evidence.openingTranscriptRoot !== opening.transcriptRoot ||
        evidence.finalDeckRoot !== opening.finalDeckRoot || finalDeck.length !== 52) return false;
    finalDeck.forEach((card, index) => assertCipherCard(card, `finalDeck[${index}]`));
    if (crypto.deck_root_json(JSON.stringify(finalDeck)) !== opening.finalDeckRoot) return false;
    const expected = buildHoldemDealRequests(opening, finalDeck, evidence.holeIndex, evidence.buttonSeat, sha256Hex);
    if (canonicalJson(evidence.requests) !== canonicalJson(expected) ||
        evidence.dealContextHash !== expected[0].dealContextHash) return false;
    if (new Set(evidence.privateReceipts.map((value) => value.requestHash)).size !== evidence.privateReceipts.length ||
        new Set(evidence.publicReveals.map((value) => value.requestHash)).size !== evidence.publicReveals.length) return false;
    for (const receipt of evidence.privateReceipts) {
      const request = requestByHash(expected, receipt.requestHash);
      if (!verifyPrivateReceipt(receipt, request, sha256Hex)) return false;
    }
    const publicCards = new Set<number>();
    for (const reveal of evidence.publicReveals) {
      const request = requestByHash(expected, reveal.requestHash);
      if (!verifyPublicReveal(reveal, request, finalDeck[request.cardPosition], opening, crypto, sha256Hex) ||
          publicCards.has(reveal.cardIndex)) return false;
      publicCards.add(reveal.cardIndex);
    }
    const complete = evidence.privateReceipts.length === 4 && evidence.publicReveals.length === 5;
    return evidence.status === (complete ? "board-complete" : "in-progress");
  } catch {
    return false;
  }
}

export function buildTerminalDealEvidence(
  dealEvidence: MentalPokerDealEvidenceV1,
  privateReveals: MentalPokerPrivateCardRevealV1[],
  sha256Hex: Sha256Hex,
): MentalPokerTerminalDealEvidenceV1 {
  if (!verifyDealEvidence(dealEvidence, sha256Hex) || dealEvidence.status !== "board-complete") {
    throw new Error("terminal deal evidence requires a complete verified board transcript");
  }
  const sorted = privateReveals.slice().sort(
    (a, b) => requestSequence(dealEvidence.requests, a.requestHash) - requestSequence(dealEvidence.requests, b.requestHash),
  );
  if (sorted.length !== 4 || new Set(sorted.map((value) => value.requestHash)).size !== 4) {
    throw new Error("terminal deal evidence requires four unique private-card reveals");
  }
  const withoutRoot = {
    type: "MentalPokerTerminalDealEvidenceV1" as const,
    version: 1 as const,
    dealEvidence,
    privateReveals: sorted,
  };
  return { ...withoutRoot, terminalRoot: hashCanonical(withoutRoot, sha256Hex) };
}

export function verifyTerminalDealEvidence(evidence: MentalPokerTerminalDealEvidenceV1, sha256Hex: Sha256Hex): boolean {
  try {
    const { terminalRoot, ...withoutRoot } = evidence;
    if (evidence.type !== "MentalPokerTerminalDealEvidenceV1" || evidence.version !== 1 ||
        !verifyDealEvidence(evidence.dealEvidence, sha256Hex) || evidence.dealEvidence.status !== "board-complete" ||
        evidence.privateReveals.length !== 4 || terminalRoot !== hashCanonical(withoutRoot, sha256Hex) ||
        new Set(evidence.privateReveals.map((value) => value.requestHash)).size !== 4) return false;
    for (const reveal of evidence.privateReveals) {
      const request = requestByHash(evidence.dealEvidence.requests, reveal.requestHash);
      const receipt = evidence.dealEvidence.privateReceipts.find((candidate) => candidate.requestHash === reveal.requestHash);
      const { revealHash, ...revealWithoutHash } = reveal;
      if (reveal.type !== "MentalPokerPrivateCardRevealV1" || reveal.version !== 1 || request.visibility !== "private" ||
          reveal.ownerSeat !== request.ownerSeat || !receipt || canonicalJson(receipt) !== canonicalJson(reveal.receipt) ||
          privateCardCommitment(request.requestHash, reveal.cardIndex, reveal.commitmentSalt, sha256Hex) !== receipt.cardCommitment ||
          revealHash !== hashCanonical(revealWithoutHash, sha256Hex) || !structuralPartials(reveal.partials, request, sha256Hex)) return false;
    }
    return true;
  } catch {
    return false;
  }
}

/** Full replay of all nine visible cards, including salted private-card receipt openings. */
export function verifyTerminalDealEvidenceCryptographically(
  evidence: MentalPokerTerminalDealEvidenceV1,
  opening: MentalPokerOpeningEvidenceV1,
  finalDeck: readonly CipherCardV1[],
  crypto: MentalPokerDealCryptoAdapterV1,
  sha256Hex: Sha256Hex,
): boolean {
  try {
    if (!verifyTerminalDealEvidence(evidence, sha256Hex) ||
        !verifyDealEvidenceCryptographically(evidence.dealEvidence, opening, finalDeck, crypto, sha256Hex) ||
        evidence.dealEvidence.status !== "board-complete" || evidence.privateReveals.length !== 4) return false;
    const privateHashes = new Set<Hash256>();
    const cards = new Set(evidence.dealEvidence.publicReveals.map((reveal) => reveal.cardIndex));
    for (const reveal of evidence.privateReveals) {
      const request = requestByHash(evidence.dealEvidence.requests, reveal.requestHash);
      const receipt = evidence.dealEvidence.privateReceipts.find((candidate) => candidate.requestHash === reveal.requestHash);
      if (!receipt || canonicalJson(receipt) !== canonicalJson(reveal.receipt) ||
          privateHashes.has(reveal.requestHash) || cards.has(reveal.cardIndex) ||
          !verifyPrivateReveal(reveal, request, finalDeck[request.cardPosition], opening, crypto, sha256Hex)) return false;
      privateHashes.add(reveal.requestHash);
      cards.add(reveal.cardIndex);
    }
    return privateHashes.size === 4 && cards.size === 9;
  } catch {
    return false;
  }
}

export function parsePartialFromJson(json: string): PartialDecryptionV1 {
  const value: unknown = JSON.parse(json);
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error("partial decryption is not an object");
  return value as PartialDecryptionV1;
}

function requestByHash(requests: MentalPokerDealRequestV1[], hash: Hash256): MentalPokerDealRequestV1 {
  const request = requests.find((candidate) => candidate.requestHash === hash);
  if (!request) throw new Error("deal artifact references an unknown request");
  return request;
}

function requestSequence(requests: MentalPokerDealRequestV1[], hash: Hash256): number {
  return requestByHash(requests, hash).sequence;
}

function structuralPartials(
  partials: [MentalPokerPartialDecryptionMessageV1, MentalPokerPartialDecryptionMessageV1],
  request: MentalPokerDealRequestV1,
  sha256Hex: Sha256Hex,
): boolean {
  try {
    if (!Array.isArray(partials) || partials.length !== 2 || partials[0].playerSeat !== 0 || partials[1].playerSeat !== 1) {
      return false;
    }
    for (const message of partials) {
      assertPartialMessageShape(message);
      const { messageHash, ...withoutHash } = message;
      if (message.matchId !== request.matchId || message.holeIndex !== request.holeIndex ||
          message.requestHash !== request.requestHash || messageHash !== hashCanonical(withoutHash, sha256Hex)) return false;
      if (request.visibility === "public") {
        if (message.disclosure !== "deal" || message.recipientSeat !== null) return false;
      } else if (message.playerSeat === request.ownerSeat) {
        if (message.disclosure !== "terminal" || message.recipientSeat !== null) return false;
      } else if (message.disclosure !== "deal" || message.recipientSeat !== request.ownerSeat) {
        return false;
      }
    }
    return true;
  } catch {
    return false;
  }
}
