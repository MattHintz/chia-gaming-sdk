import {
  MENTAL_POKER_CHUNK_COUNT,
  MENTAL_POKER_DECK_SIZE,
  MENTAL_POKER_MAX_CARDS_PER_CHUNK,
  type CipherCardV1,
  type CurvePointV1,
  type EncryptionKeyPossessionV1,
  type Hash256,
  type MentalPokerDeckChunkEventV1,
  type MentalPokerDeckChunkV1,
  type MentalPokerKeySubmissionV1,
  type MentalPokerOpeningAckV1,
  type MentalPokerOpeningEventV1,
  type MentalPokerOpeningEvidenceV1,
  type OpeningProofMode,
  type DealAuthority,
  type Seat,
} from "./types";
import { DeckChunkAssembler, canonicalJson, hashCanonical, verifyOpeningEvidence } from "./transcript";
import {
  assertCipherCard,
  assertCurvePoint,
  assertDistinctPublicKeys,
  assertHash256,
  parseDeckChunk,
  parseKeySubmission,
} from "./validation";
import { MentalPokerDealCoordinatorV1 } from "./deal-client";
import type { MentalPokerDealCryptoAdapterV1 } from "./deal";

export interface MentalPokerCryptoAdapterV1 extends MentalPokerDealCryptoAdapterV1 {
  canonical_deck_json(): string;
  public_key_json(secretScalar: string): string;
  aggregate_public_keys_json(keysJson: string): string;
  create_key_possession_proof_json(
    contextHash: string,
    playerSeat: number,
    secretScalar: string,
    proofNonce: string,
  ): string;
  verify_key_possession_proof_json(
    proofJson: string,
    expectedContextHash: string,
    expectedPlayerSeat: number,
    expectedPublicKeyJson: string,
  ): boolean;
  rerandomize_and_permute_json(deckJson: string, aggregatePublicKeyJson: string, witnessJson: string): string;
}

export interface MentalPokerOpeningTransportV1 {
  sendKey(message: MentalPokerKeySubmissionV1): Promise<void>;
  sendDeckChunk(message: MentalPokerDeckChunkV1): Promise<void>;
  sendAcknowledgement(message: MentalPokerOpeningAckV1): Promise<void>;
}

export interface MentalPokerOpeningCoordinatorOptionsV1 {
  crypto: MentalPokerCryptoAdapterV1;
  transport: MentalPokerOpeningTransportV1;
  /** A cryptographically secure byte source supplied by the host environment. */
  randomBytes: (length: number) => Uint8Array;
  sha256Hex: (canonicalUtf8: string) => string;
  onStatus?: (status: MentalPokerOpeningStatusV1) => void;
}

export interface MentalPokerOpeningStatusV1 {
  phase: "idle" | "key" | "shuffle" | "verify" | "ready" | "rejected";
  matchId: string | null;
  contextHash: Hash256 | null;
  seat: Seat | null;
  evidence: MentalPokerOpeningEvidenceV1 | null;
  error: string | null;
}

interface ShuffleWitnessV1 {
  permutation: number[];
  rerandomizers: string[];
}

/**
 * One player's transport-neutral encrypted-deck opening coordinator.
 *
 * Secret scalars and permutation witnesses are private fields, are never returned by this API,
 * and never cross the supplied transport. The coordinator validates every peer key and assembled
 * deck with the injected curve implementation before acknowledging the final root.
 */
export class MentalPokerOpeningCoordinatorV1 {
  private readonly crypto: MentalPokerCryptoAdapterV1;
  private readonly transport: MentalPokerOpeningTransportV1;
  private readonly randomBytes: (length: number) => Uint8Array;
  private readonly sha256Hex: (canonicalUtf8: string) => string;
  private readonly onStatus?: (status: MentalPokerOpeningStatusV1) => void;
  private matchId: string | null = null;
  private contextHash: Hash256 | null = null;
  private seat: Seat | null = null;
  private proofMode: OpeningProofMode | null = null;
  private dealAuthority: DealAuthority | null = null;
  private secretScalar: string | null = null;
  private keySubmission: MentalPokerKeySubmissionV1 | null = null;
  private keys: [MentalPokerKeySubmissionV1, MentalPokerKeySubmissionV1] | null = null;
  private aggregatePublicKey: CurvePointV1 | null = null;
  private assemblers: [DeckChunkAssembler, DeckChunkAssembler] = [new DeckChunkAssembler(0), new DeckChunkAssembler(1)];
  private localShuffles: [MentalPokerDeckChunkV1[] | null, MentalPokerDeckChunkV1[] | null] = [null, null];
  private acknowledgedRoot: Hash256 | null = null;
  private readyEvidence: MentalPokerOpeningEvidenceV1 | null = null;
  private queue: Promise<void> = Promise.resolve();
  private destroyed = false;

  constructor(options: MentalPokerOpeningCoordinatorOptionsV1) {
    this.crypto = options.crypto;
    this.transport = options.transport;
    this.randomBytes = options.randomBytes;
    this.sha256Hex = options.sha256Hex;
    this.onStatus = options.onStatus;
  }

  /** Serialize event handling so ordered relay messages cannot race expensive WASM operations. */
  handle(event: MentalPokerOpeningEventV1): Promise<void> {
    const run = this.queue.then(() => this.handleOne(event));
    this.queue = run.catch(() => undefined);
    return run.catch((error: unknown) => {
      const message = error instanceof Error ? error.message : "mental-poker opening failed";
      this.emit("rejected", null, message);
      throw error;
    });
  }

  /** Drop all retained player material and ignore subsequent relay events. */
  destroy(): void {
    this.destroyed = true;
    this.secretScalar = null;
    this.keySubmission = null;
    this.keys = null;
    this.aggregatePublicKey = null;
    this.proofMode = null;
    this.dealAuthority = null;
    this.localShuffles = [null, null];
    this.acknowledgedRoot = null;
    this.readyEvidence = null;
  }

  /**
   * Seal this completed per-hole opening into an authoritative deal coordinator without exposing
   * the player's encryption secret or the final encrypted deck through the public API.
   */
  createDealCoordinator(holeIndex: number, buttonSeat: Seat): MentalPokerDealCoordinatorV1 {
    if (this.destroyed) throw new Error("mental-poker opening was destroyed");
    const opening = this.required(this.readyEvidence, "mental-poker opening is not ready to deal");
    const seat = this.required(this.seat, "opening seat is missing");
    const secretScalar = this.required(this.secretScalar, "opening secret is missing");
    return new MentalPokerDealCoordinatorV1({
      opening,
      finalDeck: this.finalDeckForDeal(),
      holeIndex,
      buttonSeat,
      seat,
      secretScalar,
      crypto: this.crypto,
      randomBytes: this.randomBytes,
      sha256Hex: this.sha256Hex,
    });
  }

  private async handleOne(event: MentalPokerOpeningEventV1): Promise<void> {
    if (this.destroyed) return;
    if (event.type === "MentalPokerDeckChunkV1") {
      await this.handleDeckChunk(event);
      return;
    }
    if (event.phase === "key_required") {
      if (event.deckSize !== 52 || event.maxCardsPerChunk !== MENTAL_POKER_MAX_CARDS_PER_CHUNK) {
        throw new Error("relay proposed unsupported mental-poker deck framing");
      }
      if (event.proofMode !== "well_formed_only") {
        throw new Error("official Groth16 opening requires a verifier adapter; refusing development fallback");
      }
      this.bindOrReset(event.matchId, event.contextHash, event.yourSeat, event.proofMode, event.dealAuthority);
      if (event.keyAccepted && !this.keySubmission) {
        throw new Error("relay froze a key whose private scalar is unavailable locally; opening must restart");
      }
      if (!event.keyAccepted) await this.submitKey();
      this.emit("key", null, null);
      return;
    }
    this.assertBound(event.matchId, event.contextHash, event.yourSeat);
    if (event.phase === "rejected") {
      this.emit("rejected", null, `${event.code}: ${event.message}`);
      return;
    }
    if (event.proofMode !== this.proofMode || event.dealAuthority !== this.dealAuthority) {
      throw new Error("relay changed the frozen opening proof mode or deal authority");
    }
    if (event.phase === "keys_ready") {
      this.validateKeys(event.keys);
      if (this.seat === 0) await this.submitShuffle(0, this.canonicalDeck());
      this.emit("shuffle", null, null);
    } else if (event.phase === "deck_complete") {
      if (event.playerSeat !== event.shuffleNumber) throw new Error("deck completion player and shuffle disagree");
      await this.handleDeckComplete(event.playerSeat, event.inputDeckRoot, event.outputDeckRoot);
    } else if (event.phase === "ready") {
      if (!verifyOpeningEvidence(event.evidence, this.sha256Hex)) {
        throw new Error("opening evidence transcript root is invalid");
      }
      this.validateReadyEvidence(event.evidence);
      this.readyEvidence = event.evidence;
      this.emit("ready", event.evidence, null);
    }
  }

  private bindOrReset(
    matchId: string,
    contextHash: Hash256,
    seat: Seat,
    proofMode: OpeningProofMode,
    dealAuthority: DealAuthority,
  ): void {
    if (this.matchId === matchId && this.contextHash === contextHash && this.seat === seat &&
        this.proofMode === proofMode && this.dealAuthority === dealAuthority) return;
    this.matchId = matchId;
    this.contextHash = contextHash;
    this.seat = seat;
    this.proofMode = proofMode;
    this.dealAuthority = dealAuthority;
    this.secretScalar = null;
    this.keySubmission = null;
    this.keys = null;
    this.aggregatePublicKey = null;
    this.assemblers = [new DeckChunkAssembler(0), new DeckChunkAssembler(1)];
    this.localShuffles = [null, null];
    this.acknowledgedRoot = null;
    this.readyEvidence = null;
  }

  private assertBound(matchId: string, contextHash: Hash256, seat: Seat): void {
    if (this.matchId !== matchId || this.contextHash !== contextHash || this.seat !== seat) {
      throw new Error("mental-poker event changed the frozen match context or seat");
    }
  }

  private async submitKey(): Promise<void> {
    const matchId = this.required(this.matchId, "opening match is missing");
    const contextHash = this.required(this.contextHash, "opening context is missing");
    const seat = this.required(this.seat, "opening seat is missing");
    if (!this.keySubmission) {
      this.secretScalar = this.randomScalar();
      const proofNonce = this.randomScalar();
      const publicKey = this.parseCurvePoint(this.crypto.public_key_json(this.secretScalar), "local public key");
      const proof = this.parse<EncryptionKeyPossessionV1>(this.crypto.create_key_possession_proof_json(
        contextHash,
        seat,
        this.secretScalar,
        proofNonce,
      ));
      const submission: MentalPokerKeySubmissionV1 = {
        type: "MentalPokerKeySubmissionV1",
        version: 1,
        matchId,
        contextHash,
        playerSeat: seat,
        publicKey,
        proof,
      };
      this.keySubmission = parseKeySubmission(submission, matchId, contextHash, seat);
      if (!this.crypto.verify_key_possession_proof_json(
        JSON.stringify(proof),
        contextHash,
        seat,
        JSON.stringify(publicKey),
      )) throw new Error("crypto adapter produced an invalid local key-possession proof");
    }
    await this.transport.sendKey(this.keySubmission);
  }

  private validateKeys(keys: [MentalPokerKeySubmissionV1, MentalPokerKeySubmissionV1]): void {
    const contextHash = this.required(this.contextHash, "opening context is missing");
    const matchId = this.required(this.matchId, "opening match is missing");
    const seat = this.required(this.seat, "opening seat is missing");
    if (keys[0].playerSeat !== 0 || keys[1].playerSeat !== 1) throw new Error("key order is invalid");
    assertDistinctPublicKeys(keys);
    for (let playerSeat = 0 as Seat; playerSeat < 2; playerSeat = (playerSeat + 1) as Seat) {
      const key = parseKeySubmission(keys[playerSeat], matchId, contextHash, playerSeat);
      if (!this.crypto.verify_key_possession_proof_json(
        JSON.stringify(key.proof),
        contextHash,
        playerSeat,
        JSON.stringify(key.publicKey),
      )) throw new Error(`seat ${playerSeat} encryption-key proof is invalid`);
    }
    if (!this.keySubmission || canonicalJson(keys[seat]) !== canonicalJson(this.keySubmission)) {
      throw new Error("relay substituted this player's encryption key");
    }
    this.keys = keys;
    this.aggregatePublicKey = this.parseCurvePoint(
      this.crypto.aggregate_public_keys_json(JSON.stringify([keys[0].publicKey, keys[1].publicKey])),
      "aggregate public key",
    );
  }

  private canonicalDeck(): CipherCardV1[] {
    return this.parseDeck(this.crypto.canonical_deck_json(), "canonical deck");
  }

  private async submitShuffle(shuffleNumber: Seat, inputDeck: CipherCardV1[]): Promise<void> {
    const matchId = this.required(this.matchId, "opening match is missing");
    const contextHash = this.required(this.contextHash, "opening context is missing");
    const aggregate = this.required(this.aggregatePublicKey, "aggregate encryption key is missing");
    if (!this.localShuffles[shuffleNumber]) {
      const inputDeckRoot = this.crypto.deck_root_json(JSON.stringify(inputDeck));
      assertHash256(inputDeckRoot, "input deck root");
      const witness: ShuffleWitnessV1 = {
        permutation: this.randomPermutation(),
        rerandomizers: Array.from({ length: 52 }, () => this.randomScalar()),
      };
      const output = this.parseDeck(this.crypto.rerandomize_and_permute_json(
        JSON.stringify(inputDeck),
        JSON.stringify(aggregate),
        JSON.stringify(witness),
      ), "shuffled deck");
      const outputDeckRoot = this.crypto.deck_root_json(JSON.stringify(output));
      assertHash256(outputDeckRoot, "output deck root");
      this.localShuffles[shuffleNumber] = Array.from({ length: MENTAL_POKER_CHUNK_COUNT }, (_, chunkIndex) => ({
        type: "MentalPokerDeckChunkV1" as const,
        version: 1 as const,
        matchId,
        contextHash,
        playerSeat: shuffleNumber,
        shuffleNumber,
        chunkIndex,
        chunkCount: MENTAL_POKER_CHUNK_COUNT,
        cardStart: chunkIndex * MENTAL_POKER_MAX_CARDS_PER_CHUNK,
        cards: output.slice(
          chunkIndex * MENTAL_POKER_MAX_CARDS_PER_CHUNK,
          (chunkIndex + 1) * MENTAL_POKER_MAX_CARDS_PER_CHUNK,
        ),
        inputDeckRoot,
        outputDeckRoot,
      }));
    }
    for (const chunk of this.localShuffles[shuffleNumber] as MentalPokerDeckChunkV1[]) {
      await this.transport.sendDeckChunk(chunk);
    }
  }

  private async handleDeckChunk(event: MentalPokerDeckChunkEventV1): Promise<void> {
    this.assertBound(event.matchId, event.contextHash, event.yourSeat);
    if (!Number.isSafeInteger(event.relaySequence) || event.relaySequence < 1) {
      throw new Error("encrypted-deck relay sequence is invalid");
    }
    const seat = this.required(this.seat, "opening seat is missing");
    // The server may echo our own chunks and replay all chunks after reconnect. Our local copy is
    // already the stronger source for our own shuffle; only the opponent's deck is assembled here.
    if (event.playerSeat === seat) return;
    const base = parseDeckChunk({
      type: event.type,
      version: event.version,
      matchId: event.matchId,
      contextHash: event.contextHash,
      playerSeat: event.playerSeat,
      shuffleNumber: event.shuffleNumber,
      chunkIndex: event.chunkIndex,
      chunkCount: event.chunkCount,
      cardStart: event.cardStart,
      cards: event.cards,
      inputDeckRoot: event.inputDeckRoot,
      outputDeckRoot: event.outputDeckRoot,
    }, event.matchId, event.contextHash, event.shuffleNumber, event.shuffleNumber);
    const assembler = this.assemblers[event.shuffleNumber];
    assembler.add(base);
    if (!assembler.complete) return;
    const assembled = assembler.assemble();
    if (this.crypto.deck_root_json(JSON.stringify(assembled.cards)) !== assembled.outputDeckRoot) {
      throw new Error(`shuffle ${event.shuffleNumber} encrypted-deck root is invalid`);
    }
    if (event.shuffleNumber === 0) {
      const canonicalRoot = this.crypto.deck_root_json(this.crypto.canonical_deck_json());
      if (assembled.inputDeckRoot !== canonicalRoot) throw new Error("first shuffle did not start at the canonical deck");
      if (seat !== 1) throw new Error("first shuffle was relayed to the wrong seat");
      await this.submitShuffle(1, assembled.cards);
    } else {
      if (seat !== 0) throw new Error("second shuffle was relayed to the wrong seat");
      const first = this.required(this.localShuffles[0], "local first shuffle is missing");
      if (assembled.inputDeckRoot !== first[0].outputDeckRoot) throw new Error("second shuffle root chain is discontinuous");
      await this.acknowledge(assembled.outputDeckRoot);
    }
    this.emit("verify", null, null);
  }

  private async handleDeckComplete(playerSeat: Seat, inputRoot: Hash256, outputRoot: Hash256): Promise<void> {
    const seat = this.required(this.seat, "opening seat is missing");
    if (playerSeat === seat) {
      const local = this.required(this.localShuffles[playerSeat], "relay completed a shuffle this client did not submit");
      if (local[0].inputDeckRoot !== inputRoot || local[0].outputDeckRoot !== outputRoot) {
        throw new Error("relay changed the local shuffle roots");
      }
      if (playerSeat === 1) await this.acknowledge(outputRoot);
    } else {
      const assembled = this.assemblers[playerSeat];
      if (!assembled.complete) throw new Error("relay declared an incomplete opponent shuffle complete");
      const roots = assembled.assemble();
      if (roots.inputDeckRoot !== inputRoot || roots.outputDeckRoot !== outputRoot) {
        throw new Error("relay changed the opponent shuffle roots");
      }
    }
    this.emit(playerSeat === 1 ? "verify" : "shuffle", null, null);
  }

  private rootsFor(shuffleNumber: Seat): { inputDeckRoot: Hash256; outputDeckRoot: Hash256 } {
    const local = this.localShuffles[shuffleNumber];
    if (local) return { inputDeckRoot: local[0].inputDeckRoot, outputDeckRoot: local[0].outputDeckRoot };
    const assembled = this.assemblers[shuffleNumber];
    if (!assembled.complete) throw new Error(`shuffle ${shuffleNumber} is not locally complete`);
    const roots = assembled.assemble();
    return { inputDeckRoot: roots.inputDeckRoot, outputDeckRoot: roots.outputDeckRoot };
  }

  private finalDeckForDeal(): CipherCardV1[] {
    const seat = this.required(this.seat, "opening seat is missing");
    if (seat === 1) {
      const chunks = this.required(this.localShuffles[1], "local final shuffle is missing");
      const cards: CipherCardV1[] = [];
      for (const chunk of chunks) cards.push(...chunk.cards);
      if (cards.length !== MENTAL_POKER_DECK_SIZE) throw new Error("local final encrypted deck is incomplete");
      return cards;
    }
    const assembler = this.assemblers[1];
    if (!assembler.complete) throw new Error("opponent final encrypted deck is incomplete");
    return assembler.assemble().cards;
  }

  private validateReadyEvidence(evidence: MentalPokerOpeningEvidenceV1): void {
    const contextHash = this.required(this.contextHash, "opening context is missing");
    const matchId = this.required(this.matchId, "opening match is missing");
    const keys = this.required(this.keys, "opening keys are missing");
    const acknowledgedRoot = this.required(this.acknowledgedRoot, "final deck was not acknowledged");
    const proofMode = this.required(this.proofMode, "opening proof mode is missing");
    const dealAuthority = this.required(this.dealAuthority, "opening deal authority is missing");
    const first = this.rootsFor(0);
    const second = this.rootsFor(1);
    if (evidence.matchId !== matchId || evidence.contextHash !== contextHash ||
        evidence.proofMode !== proofMode || evidence.dealAuthority !== dealAuthority ||
        evidence.finalDeckRoot !== acknowledgedRoot) {
      throw new Error("opening evidence changed the frozen match binding");
    }
    if (canonicalJson(evidence.playerPublicKeys) !== canonicalJson([keys[0].publicKey, keys[1].publicKey])) {
      throw new Error("opening evidence substituted a player encryption key");
    }
    if (canonicalJson(evidence.keyPossessionProofs) !== canonicalJson([keys[0].proof, keys[1].proof])) {
      throw new Error("opening evidence substituted a key-possession proof");
    }
    const proofHashes = [
      hashCanonical(keys[0].proof, this.sha256Hex),
      hashCanonical(keys[1].proof, this.sha256Hex),
    ];
    if (canonicalJson(evidence.keyProofHashes) !== canonicalJson(proofHashes)) {
      throw new Error("opening evidence substituted a key-possession proof");
    }
    if (evidence.canonicalDeckRoot !== first.inputDeckRoot ||
        evidence.shuffles[0].playerSeat !== 0 || evidence.shuffles[0].shuffleNumber !== 0 ||
        evidence.shuffles[0].inputDeckRoot !== first.inputDeckRoot ||
        evidence.shuffles[0].outputDeckRoot !== first.outputDeckRoot ||
        evidence.shuffles[1].playerSeat !== 1 || evidence.shuffles[1].shuffleNumber !== 1 ||
        evidence.shuffles[1].inputDeckRoot !== second.inputDeckRoot ||
        evidence.shuffles[1].outputDeckRoot !== second.outputDeckRoot ||
        evidence.acknowledgedBy[0] !== 0 || evidence.acknowledgedBy[1] !== 1) {
      throw new Error("opening evidence changed the locally verified shuffle chain");
    }
  }

  private async acknowledge(finalDeckRoot: Hash256): Promise<void> {
    const matchId = this.required(this.matchId, "opening match is missing");
    const contextHash = this.required(this.contextHash, "opening context is missing");
    const seat = this.required(this.seat, "opening seat is missing");
    this.acknowledgedRoot = finalDeckRoot;
    await this.transport.sendAcknowledgement({
      type: "MentalPokerOpeningAckV1",
      version: 1,
      matchId,
      contextHash,
      playerSeat: seat,
      finalDeckRoot,
      verification: "well_formed_only",
    });
  }

  private randomScalar(): string {
    for (;;) {
      const bytes = this.randomBytes(32);
      if (bytes.length !== 32) throw new Error("secure random source returned the wrong length");
      // Scalars are little-endian. Clearing the most-significant byte yields a canonical nonzero
      // Bandersnatch scalar while retaining 248 bits of entropy.
      bytes[31] = 0;
      if (bytes.some((value) => value !== 0)) return `0x${this.hex(bytes)}`;
    }
  }

  private randomPermutation(): number[] {
    const values = Array.from({ length: 52 }, (_, index) => index);
    for (let index = 51; index > 0; index--) {
      const modulus = index + 1;
      const ceiling = Math.floor(256 / modulus) * modulus;
      let sample = 256;
      while (sample >= ceiling) sample = this.randomByte();
      const swap = sample % modulus;
      const current = values[index];
      values[index] = values[swap] as number;
      values[swap] = current as number;
    }
    return values;
  }

  private parse<T>(json: string): T {
    return JSON.parse(json) as T;
  }

  private parseCurvePoint(json: string, name: string): CurvePointV1 {
    const point = this.parse<unknown>(json);
    assertCurvePoint(point, name);
    return point;
  }

  private parseDeck(json: string, name: string): CipherCardV1[] {
    const deck = this.parse<unknown>(json);
    if (!Array.isArray(deck) || deck.length !== MENTAL_POKER_DECK_SIZE) {
      throw new Error(`${name} must contain exactly ${MENTAL_POKER_DECK_SIZE} encrypted cards`);
    }
    deck.forEach((card, index) => assertCipherCard(card, `${name}[${index}]`));
    return deck;
  }

  private randomByte(): number {
    const bytes = this.randomBytes(1);
    if (bytes.length !== 1) throw new Error("secure random source returned the wrong length");
    return bytes[0] as number;
  }

  private required<T>(value: T | null, message: string): T {
    if (value === null) throw new Error(message);
    return value;
  }

  private hex(bytes: Uint8Array): string {
    return Array.from(bytes, (value) => value.toString(16).padStart(2, "0")).join("");
  }

  private emit(
    phase: MentalPokerOpeningStatusV1["phase"],
    evidence: MentalPokerOpeningEvidenceV1 | null,
    error: string | null,
  ): void {
    this.onStatus?.({ phase, matchId: this.matchId, contextHash: this.contextHash, seat: this.seat, evidence, error });
  }
}

/** Independently replay both public key-possession proofs from a terminal evidence package. */
export function verifyOpeningKeyPossessionEvidence(
  evidence: MentalPokerOpeningEvidenceV1,
  crypto: Pick<MentalPokerCryptoAdapterV1, "verify_key_possession_proof_json">,
  sha256Hex: (canonicalUtf8: string) => string,
): boolean {
  try {
    for (const seat of [0, 1] as const) {
      const proof = evidence.keyPossessionProofs[seat];
      if (proof.contextHash !== evidence.contextHash || proof.playerSeat !== seat ||
          canonicalJson(proof.publicKey) !== canonicalJson(evidence.playerPublicKeys[seat]) ||
          hashCanonical(proof, sha256Hex) !== evidence.keyProofHashes[seat] ||
          !crypto.verify_key_possession_proof_json(
            JSON.stringify(proof),
            evidence.contextHash,
            seat,
            JSON.stringify(evidence.playerPublicKeys[seat]),
          )) return false;
    }
    return true;
  } catch {
    return false;
  }
}
