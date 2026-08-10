import type {
  Hash256,
  MentalPokerCheckpointBodyV1,
  MentalPokerCheckpointShareV1,
  MentalPokerCoSignedCheckpointV1,
  MentalPokerOpeningEvidenceV1,
  MentalPokerStateSignatureV1,
  MentalPokerTimeoutHandoffV1,
  Seat,
  Sha256Hex,
} from "./types";
import type { MentalPokerDealCryptoAdapterV1 } from "./deal";
import { canonicalJson, hashCanonical } from "./transcript";
import { assertCurvePoint, assertHash256, assertHoleIndex, assertMatchId, assertSeat } from "./validation";

const SCALAR = /^0x[0-9a-f]{64}$/;
const KINDS = new Set([
  "opening", "private-deal", "flop", "turn", "river", "action", "fold", "showdown",
]);

export function validateCheckpointBody(body: MentalPokerCheckpointBodyV1): void {
  if (body.type !== "MentalPokerCheckpointV1" || body.version !== 1) {
    throw new Error("checkpoint version is unsupported");
  }
  assertMatchId(body.matchId);
  assertHoleIndex(body.holeIndex);
  assertHash256(body.dealContextHash, "dealContextHash");
  assertHash256(body.previousCheckpointHash, "previousCheckpointHash");
  assertHash256(body.artifactRoot, "artifactRoot");
  if (!Number.isSafeInteger(body.stateNumber) || body.stateNumber < 0) {
    throw new Error("checkpoint state number is invalid");
  }
  if (!KINDS.has(body.kind)) throw new Error("checkpoint kind is invalid");
  if (body.actorSeat !== null) assertSeat(body.actorSeat, "actorSeat");
  if ((body.kind === "action" || body.kind === "fold") && body.actorSeat === null) {
    throw new Error("action checkpoint requires an actor");
  }
  if (body.kind !== "action" && body.kind !== "fold" && body.actorSeat !== null) {
    throw new Error("non-action checkpoint cannot name an actor");
  }
  if (body.channelTimeoutBlocks !== 15) throw new Error("checkpoint changed the Chia Gaming timeout");
}

export function mentalPokerCheckpointHash(
  body: MentalPokerCheckpointBodyV1,
  sha256Hex: Sha256Hex,
): Hash256 {
  validateCheckpointBody(body);
  return hashCanonical(body, sha256Hex);
}

export function validateCheckpointTransition(
  previous: MentalPokerCoSignedCheckpointV1,
  next: MentalPokerCheckpointBodyV1,
): void {
  validateCheckpointBody(next);
  if (next.matchId !== previous.matchId || next.holeIndex !== previous.holeIndex ||
      next.dealContextHash !== previous.dealContextHash) {
    throw new Error("checkpoint changed its frozen per-hole binding");
  }
  if (next.stateNumber !== previous.stateNumber + 1) throw new Error("checkpoint state must increase by one");
  if (next.previousCheckpointHash !== previous.checkpointHash) throw new Error("checkpoint predecessor is stale");
}

function assertStateSignature(
  signature: MentalPokerStateSignatureV1,
  opening: MentalPokerOpeningEvidenceV1,
  playerSeat: Seat,
  checkpointHash: Hash256,
): void {
  if (signature.type !== "MentalPokerStateSignatureV1" ||
      signature.contextHash !== opening.contextHash || signature.playerSeat !== playerSeat ||
      signature.messageHash !== checkpointHash) {
    throw new Error("checkpoint signature binding is invalid");
  }
  assertCurvePoint(signature.publicKey, "signature.publicKey");
  assertCurvePoint(signature.commitment, "signature.commitment");
  if (canonicalJson(signature.publicKey) !== canonicalJson(opening.playerPublicKeys[playerSeat])) {
    throw new Error("checkpoint signature substituted the frozen player key");
  }
  if (!SCALAR.test(signature.response)) throw new Error("checkpoint signature response is malformed");
}

export function verifyCheckpointShare(
  share: MentalPokerCheckpointShareV1,
  opening: MentalPokerOpeningEvidenceV1,
  crypto: Pick<MentalPokerDealCryptoAdapterV1, "verify_state_signature_json">,
  sha256Hex: Sha256Hex,
): boolean {
  try {
    if (share.type !== "MentalPokerCheckpointShareV1" || share.version !== 1) return false;
    assertSeat(share.playerSeat, "playerSeat");
    const expectedHash = mentalPokerCheckpointHash(share.checkpoint, sha256Hex);
    if (share.checkpointHash !== expectedHash || share.checkpoint.matchId !== opening.matchId) return false;
    assertStateSignature(share.signature, opening, share.playerSeat, expectedHash);
    return crypto.verify_state_signature_json(
      JSON.stringify(share.signature),
      opening.contextHash,
      share.playerSeat,
      expectedHash,
      JSON.stringify(opening.playerPublicKeys[share.playerSeat]),
    );
  } catch {
    return false;
  }
}

export function assembleCoSignedCheckpoint(
  left: MentalPokerCheckpointShareV1,
  right: MentalPokerCheckpointShareV1,
  opening: MentalPokerOpeningEvidenceV1,
  crypto: Pick<MentalPokerDealCryptoAdapterV1, "verify_state_signature_json">,
  sha256Hex: Sha256Hex,
): MentalPokerCoSignedCheckpointV1 {
  if (!verifyCheckpointShare(left, opening, crypto, sha256Hex) ||
      !verifyCheckpointShare(right, opening, crypto, sha256Hex)) {
    throw new Error("checkpoint contains an invalid player signature");
  }
  if (left.playerSeat === right.playerSeat) throw new Error("checkpoint requires both player signatures");
  if (left.checkpointHash !== right.checkpointHash || canonicalJson(left.checkpoint) !== canonicalJson(right.checkpoint)) {
    throw new Error("players signed conflicting checkpoints");
  }
  const bySeat = [left, right].sort((a, b) => a.playerSeat - b.playerSeat);
  return {
    ...left.checkpoint,
    checkpointHash: left.checkpointHash,
    signatures: [bySeat[0].signature, bySeat[1].signature],
  };
}

export function verifyCoSignedCheckpoint(
  checkpoint: MentalPokerCoSignedCheckpointV1,
  opening: MentalPokerOpeningEvidenceV1,
  crypto: Pick<MentalPokerDealCryptoAdapterV1, "verify_state_signature_json">,
  sha256Hex: Sha256Hex,
): boolean {
  try {
    const { checkpointHash, signatures, ...body } = checkpoint;
    return checkpointHash === mentalPokerCheckpointHash(body, sha256Hex) &&
      signatures.length === 2 &&
      ([0, 1] as Seat[]).every((playerSeat) => verifyCheckpointShare({
        type: "MentalPokerCheckpointShareV1",
        version: 1,
        checkpoint: body,
        checkpointHash,
        playerSeat,
        signature: signatures[playerSeat],
      }, opening, crypto, sha256Hex));
  } catch {
    return false;
  }
}

export function buildTimeoutHandoff(
  latestCheckpoint: MentalPokerCoSignedCheckpointV1,
  blockedRequestHash: Hash256,
  missingShareSeats: Seat[],
  sha256Hex: Sha256Hex,
): MentalPokerTimeoutHandoffV1 {
  assertHash256(blockedRequestHash, "blockedRequestHash");
  if (missingShareSeats.length < 1 || missingShareSeats.length > 2 ||
      new Set(missingShareSeats).size !== missingShareSeats.length) {
    throw new Error("withholding handoff must identify one or two distinct missing seats");
  }
  missingShareSeats.forEach((seat) => assertSeat(seat, "missingShareSeat"));
  const withoutHash = {
    type: "MentalPokerTimeoutHandoffV1" as const,
    version: 1 as const,
    matchId: latestCheckpoint.matchId,
    holeIndex: latestCheckpoint.holeIndex,
    dealContextHash: latestCheckpoint.dealContextHash,
    latestCheckpoint,
    blockedRequestHash,
    missingShareSeats: missingShareSeats.slice().sort() as Seat[],
    reconnectGraceSeconds: 120 as const,
    channelTimeoutBlocks: 15 as const,
  };
  return { ...withoutHash, handoffHash: hashCanonical(withoutHash, sha256Hex) };
}
