import {
  MENTAL_POKER_CHUNK_COUNT,
  MENTAL_POKER_DECK_SIZE,
  MENTAL_POKER_MAX_CARDS_PER_CHUNK,
  type CipherCardV1,
  type CurvePointV1,
  type EncryptionKeyPossessionV1,
  type Hash256,
  type MentalPokerDeckChunkV1,
  type MentalPokerKeySubmissionV1,
  type MentalPokerOpeningAckV1,
  type Seat,
} from "./types";

const HEX_32 = /^0x[0-9a-f]{64}$/;
const MATCH_ID = /^[A-Za-z0-9_.:-]{1,160}$/;

export class MentalPokerProtocolError extends Error {
  constructor(
    readonly code: "INVALID_MESSAGE" | "WRONG_CONTEXT" | "WRONG_SEAT" | "REPLAY" | "OUT_OF_ORDER" | "PROOF_REQUIRED",
    message: string,
  ) {
    super(message);
    this.name = "MentalPokerProtocolError";
  }
}

function fail(message: string): never {
  throw new MentalPokerProtocolError("INVALID_MESSAGE", message);
}

function object(value: unknown, name: string): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) fail(`${name} must be an object`);
  return value as Record<string, unknown>;
}

function exactKeys(value: Record<string, unknown>, expected: readonly string[], name: string): void {
  const actual = Object.keys(value).sort();
  const wanted = expected.slice().sort();
  if (actual.length !== wanted.length || actual.some((key, index) => key !== wanted[index])) {
    fail(`${name} has unknown or missing fields`);
  }
}

export function assertHash256(value: unknown, name = "hash"): asserts value is Hash256 {
  if (typeof value !== "string" || !HEX_32.test(value) || /^0x0{64}$/.test(value)) {
    fail(`${name} must be a nonzero canonical 32-byte hash`);
  }
}

export function assertSeat(value: unknown, name = "seat"): asserts value is Seat {
  if (value !== 0 && value !== 1) fail(`${name} must be seat 0 or 1`);
}

export function assertMatchId(value: unknown): asserts value is string {
  if (typeof value !== "string" || !MATCH_ID.test(value)) fail("matchId is invalid");
}

export function assertCurvePoint(value: unknown, name = "point"): asserts value is CurvePointV1 {
  const point = object(value, name);
  exactKeys(point, ["x", "y"], name);
  if (typeof point.x !== "string" || !HEX_32.test(point.x)) fail(`${name}.x is not canonical`);
  if (typeof point.y !== "string" || !HEX_32.test(point.y)) fail(`${name}.y is not canonical`);
}

export function assertCipherCard(value: unknown, name = "card"): asserts value is CipherCardV1 {
  const card = object(value, name);
  exactKeys(card, ["c0", "c1"], name);
  assertCurvePoint(card.c0, `${name}.c0`);
  assertCurvePoint(card.c1, `${name}.c1`);
}

export function assertKeyPossessionProof(
  value: unknown,
  expectedContext: Hash256,
  expectedSeat: Seat,
  expectedPublicKey: CurvePointV1,
): asserts value is EncryptionKeyPossessionV1 {
  const proof = object(value, "proof");
  exactKeys(proof, ["type", "contextHash", "playerSeat", "publicKey", "commitment", "response"], "proof");
  if (proof.type !== "EncryptionKeyPossessionV1") fail("proof type is unsupported");
  if (proof.contextHash !== expectedContext) throw new MentalPokerProtocolError("WRONG_CONTEXT", "proof context is stale");
  if (proof.playerSeat !== expectedSeat) throw new MentalPokerProtocolError("WRONG_SEAT", "proof seat is wrong");
  assertCurvePoint(proof.publicKey, "proof.publicKey");
  // Canonical wire objects may be reconstructed by Goja/browser runtimes with a different
  // property insertion order. Compare the actual affine coordinates, never serialization order.
  if (proof.publicKey.x !== expectedPublicKey.x || proof.publicKey.y !== expectedPublicKey.y) {
    fail("proof public key does not match submission");
  }
  assertCurvePoint(proof.commitment, "proof.commitment");
  if (typeof proof.response !== "string" || !HEX_32.test(proof.response)) fail("proof response is not canonical");
}

export function parseKeySubmission(
  value: unknown,
  expectedMatchId: string,
  expectedContext: Hash256,
  expectedSeat: Seat,
): MentalPokerKeySubmissionV1 {
  const message = object(value, "key submission");
  exactKeys(message, ["type", "version", "matchId", "contextHash", "playerSeat", "publicKey", "proof"], "key submission");
  if (message.type !== "MentalPokerKeySubmissionV1" || message.version !== 1) fail("key submission version is unsupported");
  assertMatchId(message.matchId);
  if (message.matchId !== expectedMatchId) fail("key submission matchId is wrong");
  if (message.contextHash !== expectedContext) throw new MentalPokerProtocolError("WRONG_CONTEXT", "key submission context is stale");
  if (message.playerSeat !== expectedSeat) throw new MentalPokerProtocolError("WRONG_SEAT", "key submission seat is wrong");
  assertCurvePoint(message.publicKey, "publicKey");
  assertKeyPossessionProof(message.proof, expectedContext, expectedSeat, message.publicKey);
  return message as unknown as MentalPokerKeySubmissionV1;
}

export function parseDeckChunk(
  value: unknown,
  expectedMatchId: string,
  expectedContext: Hash256,
  expectedSeat: Seat,
  expectedShuffle: 0 | 1,
): MentalPokerDeckChunkV1 {
  const message = object(value, "deck chunk");
  exactKeys(message, [
    "type", "version", "matchId", "contextHash", "playerSeat", "shuffleNumber",
    "chunkIndex", "chunkCount", "cardStart", "cards", "inputDeckRoot", "outputDeckRoot",
  ], "deck chunk");
  if (message.type !== "MentalPokerDeckChunkV1" || message.version !== 1) fail("deck chunk version is unsupported");
  if (message.matchId !== expectedMatchId) fail("deck chunk matchId is wrong");
  if (message.contextHash !== expectedContext) throw new MentalPokerProtocolError("WRONG_CONTEXT", "deck chunk context is stale");
  if (message.playerSeat !== expectedSeat) throw new MentalPokerProtocolError("WRONG_SEAT", "deck chunk seat is wrong");
  if (message.shuffleNumber !== expectedShuffle) throw new MentalPokerProtocolError("OUT_OF_ORDER", "deck chunk shuffle is out of order");
  if (message.chunkCount !== MENTAL_POKER_CHUNK_COUNT) fail("deck chunk count is not canonical");
  if (!Number.isInteger(message.chunkIndex) || (message.chunkIndex as number) < 0 || (message.chunkIndex as number) >= MENTAL_POKER_CHUNK_COUNT) fail("deck chunk index is invalid");
  const chunkIndex = message.chunkIndex as number;
  if (message.cardStart !== chunkIndex * MENTAL_POKER_MAX_CARDS_PER_CHUNK) fail("deck chunk cardStart is noncanonical");
  if (!Array.isArray(message.cards) || message.cards.length !== MENTAL_POKER_MAX_CARDS_PER_CHUNK) fail("deck chunk must contain exactly four cards");
  if ((message.cardStart as number) + message.cards.length > MENTAL_POKER_DECK_SIZE) fail("deck chunk exceeds deck size");
  message.cards.forEach((card, index) => assertCipherCard(card, `cards[${index}]`));
  assertHash256(message.inputDeckRoot, "inputDeckRoot");
  assertHash256(message.outputDeckRoot, "outputDeckRoot");
  return message as unknown as MentalPokerDeckChunkV1;
}

export function parseOpeningAck(
  value: unknown,
  expectedMatchId: string,
  expectedContext: Hash256,
  expectedSeat: Seat,
  expectedFinalDeckRoot: Hash256,
  requiredProofMode: "well_formed_only" | "groth16_verified",
): MentalPokerOpeningAckV1 {
  const message = object(value, "opening acknowledgement");
  exactKeys(message, ["type", "version", "matchId", "contextHash", "playerSeat", "finalDeckRoot", "verification"], "opening acknowledgement");
  if (message.type !== "MentalPokerOpeningAckV1" || message.version !== 1) fail("opening acknowledgement version is unsupported");
  if (message.matchId !== expectedMatchId) fail("opening acknowledgement matchId is wrong");
  if (message.contextHash !== expectedContext) throw new MentalPokerProtocolError("WRONG_CONTEXT", "opening acknowledgement context is stale");
  if (message.playerSeat !== expectedSeat) throw new MentalPokerProtocolError("WRONG_SEAT", "opening acknowledgement seat is wrong");
  if (message.finalDeckRoot !== expectedFinalDeckRoot) fail("opening acknowledgement deck root is wrong");
  if (message.verification !== "well_formed_only" && message.verification !== "groth16_verified") fail("opening acknowledgement proof mode is invalid");
  if (requiredProofMode === "groth16_verified" && message.verification !== "groth16_verified") {
    throw new MentalPokerProtocolError("PROOF_REQUIRED", "official opening requires Groth16 verification");
  }
  return message as unknown as MentalPokerOpeningAckV1;
}

export function assertDistinctPublicKeys(keys: readonly [MentalPokerKeySubmissionV1, MentalPokerKeySubmissionV1]): void {
  if (keys[0].publicKey.x === keys[1].publicKey.x && keys[0].publicKey.y === keys[1].publicKey.y) {
    fail("player encryption keys must be distinct");
  }
}
