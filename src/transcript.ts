import type {
  Hash256,
  MentalPokerDeckChunkV1,
  MentalPokerOpeningEvidenceV1,
  OpeningTranscriptInputV1,
  Sha256Hex,
  ShuffleNumber,
} from "./types";
import { MENTAL_POKER_CHUNK_COUNT, MENTAL_POKER_DECK_SIZE } from "./types";
import { MentalPokerProtocolError, assertCipherCard, assertHash256 } from "./validation";

export function canonicalJson(value: unknown): string {
  if (value === null || typeof value === "string" || typeof value === "boolean") return JSON.stringify(value);
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value)) throw new TypeError("canonical protocol numbers must be safe integers");
    return String(value);
  }
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  if (typeof value === "object") {
    const object = value as Record<string, unknown>;
    const keys = Object.keys(object).filter((key) => object[key] !== undefined).sort();
    return `{${keys.map((key) => `${JSON.stringify(key)}:${canonicalJson(object[key])}`).join(",")}}`;
  }
  throw new TypeError("unsupported value in canonical protocol encoding");
}

export function hashCanonical(value: unknown, sha256Hex: Sha256Hex): Hash256 {
  const digest = sha256Hex(canonicalJson(value));
  const normalized = digest.startsWith("0x") ? digest : `0x${digest}`;
  assertHash256(normalized, "canonical hash");
  return normalized as Hash256;
}

export class DeckChunkAssembler {
  private readonly chunks: Array<MentalPokerDeckChunkV1 | undefined> = new Array(MENTAL_POKER_CHUNK_COUNT);

  constructor(readonly shuffleNumber: ShuffleNumber) {}

  add(chunk: MentalPokerDeckChunkV1): "accepted" | "duplicate" {
    if (chunk.shuffleNumber !== this.shuffleNumber) {
      throw new MentalPokerProtocolError("OUT_OF_ORDER", "chunk belongs to another shuffle");
    }
    const existing = this.chunks[chunk.chunkIndex];
    if (existing) {
      if (canonicalJson(existing) !== canonicalJson(chunk)) {
        throw new MentalPokerProtocolError("REPLAY", "chunk index was replayed with different bytes");
      }
      return "duplicate";
    }
    this.chunks[chunk.chunkIndex] = chunk;
    return "accepted";
  }

  get complete(): boolean {
    // Array#every skips sparse holes, so `new Array(13)` would otherwise report complete after
    // receiving only one indexed chunk. Inspect every canonical index explicitly.
    for (let index = 0; index < MENTAL_POKER_CHUNK_COUNT; index++) {
      if (!this.chunks[index]) return false;
    }
    return true;
  }

  assemble(): { cards: MentalPokerDeckChunkV1["cards"]; inputDeckRoot: Hash256; outputDeckRoot: Hash256 } {
    if (!this.complete) throw new MentalPokerProtocolError("OUT_OF_ORDER", "encrypted deck is incomplete");
    const chunks = this.chunks as MentalPokerDeckChunkV1[];
    const first = chunks[0];
    for (const chunk of chunks) {
      if (chunk.inputDeckRoot !== first.inputDeckRoot || chunk.outputDeckRoot !== first.outputDeckRoot) {
        throw new MentalPokerProtocolError("REPLAY", "deck chunks disagree on committed roots");
      }
    }
    const cards: MentalPokerDeckChunkV1["cards"] = [];
    for (const chunk of chunks) cards.push(...chunk.cards);
    if (cards.length !== MENTAL_POKER_DECK_SIZE) {
      throw new MentalPokerProtocolError("INVALID_MESSAGE", "assembled deck is not 52 cards");
    }
    cards.forEach((card, index) => assertCipherCard(card, `assembledDeck[${index}]`));
    return { cards, inputDeckRoot: first.inputDeckRoot, outputDeckRoot: first.outputDeckRoot };
  }
}

export function buildOpeningEvidence(
  input: OpeningTranscriptInputV1,
  sha256Hex: Sha256Hex,
): MentalPokerOpeningEvidenceV1 {
  if (input.keys[0].playerSeat !== 0 || input.keys[1].playerSeat !== 1) {
    throw new MentalPokerProtocolError("WRONG_SEAT", "keys must be in canonical seat order");
  }
  if (input.acknowledgements[0].playerSeat !== 0 || input.acknowledgements[1].playerSeat !== 1) {
    throw new MentalPokerProtocolError("WRONG_SEAT", "acknowledgements must be in canonical seat order");
  }
  if (input.shuffles[0].playerSeat !== 0 || input.shuffles[0].shuffleNumber !== 0 ||
      input.shuffles[1].playerSeat !== 1 || input.shuffles[1].shuffleNumber !== 1) {
    throw new MentalPokerProtocolError("OUT_OF_ORDER", "shuffles must be seat 0 then seat 1");
  }
  if (input.shuffles[0].inputDeckRoot !== input.canonicalDeckRoot ||
      input.shuffles[1].inputDeckRoot !== input.shuffles[0].outputDeckRoot) {
    throw new MentalPokerProtocolError("OUT_OF_ORDER", "shuffle root chain is discontinuous");
  }
  const finalDeckRoot = input.shuffles[1].outputDeckRoot;
  if (input.acknowledgements.some((ack) => ack.finalDeckRoot !== finalDeckRoot)) {
    throw new MentalPokerProtocolError("INVALID_MESSAGE", "acknowledgements do not commit to the final deck");
  }
  if (input.proofMode === "groth16_verified" && input.acknowledgements.some((ack) => ack.verification !== "groth16_verified")) {
    throw new MentalPokerProtocolError("PROOF_REQUIRED", "official transcript lacks bilateral Groth16 verification");
  }

  const withoutRoot = {
    type: "MentalPokerOpeningEvidenceV1" as const,
    version: 1 as const,
    matchId: input.matchId,
    contextHash: input.contextHash,
    status: input.proofMode === "groth16_verified" ? "official" as const : "development-preflight" as const,
    proofMode: input.proofMode,
    dealAuthority: input.dealAuthority,
    playerPublicKeys: [input.keys[0].publicKey, input.keys[1].publicKey] as [typeof input.keys[0]["publicKey"], typeof input.keys[1]["publicKey"]],
    keyPossessionProofs: [input.keys[0].proof, input.keys[1].proof] as [typeof input.keys[0]["proof"], typeof input.keys[1]["proof"]],
    keyProofHashes: input.keyProofHashes,
    canonicalDeckRoot: input.canonicalDeckRoot,
    shuffles: input.shuffles,
    finalDeckRoot,
    acknowledgedBy: [0, 1] as [0, 1],
  };
  return { ...withoutRoot, transcriptRoot: hashCanonical(withoutRoot, sha256Hex) };
}

/** Recompute the public transcript root without trusting the relay that supplied the evidence. */
export function verifyOpeningEvidence(
  evidence: MentalPokerOpeningEvidenceV1,
  sha256Hex: Sha256Hex,
): boolean {
  const { transcriptRoot, ...withoutRoot } = evidence;
  try {
    return hashCanonical(withoutRoot, sha256Hex) === transcriptRoot;
  } catch {
    return false;
  }
}
