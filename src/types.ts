export const MENTAL_POKER_OPENING_VERSION = 1 as const;
export const MENTAL_POKER_DECK_SIZE = 52 as const;
export const MENTAL_POKER_MAX_CARDS_PER_CHUNK = 4 as const;
export const MENTAL_POKER_CHUNK_COUNT = 13 as const;

/** Suggested application opcodes. Transports may map these to another framed channel. */
export const MENTAL_POKER_OPCODES = Object.freeze({
  event: 7,
  key: 13,
  deckChunk: 14,
  acknowledgement: 15,
} as const);

export type Seat = 0 | 1;
export type ShuffleNumber = 0 | 1;
export type Hash256 = `0x${string}`;
export type ScalarHex = `0x${string}`;

export interface CurvePointV1 {
  x: ScalarHex;
  y: ScalarHex;
}

export interface CipherCardV1 {
  c0: CurvePointV1;
  c1: CurvePointV1;
}

export interface EncryptionKeyPossessionV1 {
  type: "EncryptionKeyPossessionV1";
  contextHash: Hash256;
  playerSeat: Seat;
  publicKey: CurvePointV1;
  commitment: CurvePointV1;
  response: ScalarHex;
}

export type OpeningProofMode = "well_formed_only" | "groth16_verified";
export type DealAuthority = "legacy-server-commit-reveal" | "mental-poker-encrypted-deck";

export interface MentalPokerOpeningRequiredV1 {
  type: "MentalPokerOpeningEventV1";
  version: 1;
  phase: "key_required";
  matchId: string;
  contextHash: Hash256;
  yourSeat: Seat;
  /** True after the relay has frozen this seat's exact key submission for this context. */
  keyAccepted: boolean;
  proofMode: OpeningProofMode;
  dealAuthority: DealAuthority;
  deckSize: 52;
  maxCardsPerChunk: 4;
}

export interface MentalPokerKeySubmissionV1 {
  type: "MentalPokerKeySubmissionV1";
  version: 1;
  matchId: string;
  contextHash: Hash256;
  playerSeat: Seat;
  publicKey: CurvePointV1;
  proof: EncryptionKeyPossessionV1;
}

export interface MentalPokerKeysReadyV1 {
  type: "MentalPokerOpeningEventV1";
  version: 1;
  phase: "keys_ready";
  matchId: string;
  contextHash: Hash256;
  yourSeat: Seat;
  proofMode: OpeningProofMode;
  dealAuthority: DealAuthority;
  keys: [MentalPokerKeySubmissionV1, MentalPokerKeySubmissionV1];
}

export interface MentalPokerDeckChunkV1 {
  type: "MentalPokerDeckChunkV1";
  version: 1;
  matchId: string;
  contextHash: Hash256;
  playerSeat: Seat;
  shuffleNumber: ShuffleNumber;
  chunkIndex: number;
  chunkCount: 13;
  cardStart: number;
  cards: CipherCardV1[];
  inputDeckRoot: Hash256;
  outputDeckRoot: Hash256;
}

export interface MentalPokerDeckChunkEventV1 extends MentalPokerDeckChunkV1 {
  relaySequence: number;
  yourSeat: Seat;
}

export interface MentalPokerDeckCompleteV1 {
  type: "MentalPokerOpeningEventV1";
  version: 1;
  phase: "deck_complete";
  matchId: string;
  contextHash: Hash256;
  yourSeat: Seat;
  proofMode: OpeningProofMode;
  dealAuthority: DealAuthority;
  playerSeat: Seat;
  shuffleNumber: ShuffleNumber;
  inputDeckRoot: Hash256;
  outputDeckRoot: Hash256;
}

export interface MentalPokerOpeningAckV1 {
  type: "MentalPokerOpeningAckV1";
  version: 1;
  matchId: string;
  contextHash: Hash256;
  playerSeat: Seat;
  finalDeckRoot: Hash256;
  verification: OpeningProofMode;
}

export interface ShuffleCommitmentV1 {
  playerSeat: Seat;
  shuffleNumber: ShuffleNumber;
  inputDeckRoot: Hash256;
  outputDeckRoot: Hash256;
  proofMode: OpeningProofMode;
}

export interface MentalPokerOpeningEvidenceV1 {
  type: "MentalPokerOpeningEvidenceV1";
  version: 1;
  matchId: string;
  contextHash: Hash256;
  status: "development-preflight" | "official";
  proofMode: OpeningProofMode;
  dealAuthority: DealAuthority;
  playerPublicKeys: [CurvePointV1, CurvePointV1];
  /** Public Schnorr proofs needed for independent replay verification; contains no secret scalar. */
  keyPossessionProofs: [EncryptionKeyPossessionV1, EncryptionKeyPossessionV1];
  keyProofHashes: [Hash256, Hash256];
  canonicalDeckRoot: Hash256;
  shuffles: [ShuffleCommitmentV1, ShuffleCommitmentV1];
  finalDeckRoot: Hash256;
  acknowledgedBy: [Seat, Seat];
  transcriptRoot: Hash256;
}

export interface MentalPokerOpeningReadyV1 {
  type: "MentalPokerOpeningEventV1";
  version: 1;
  phase: "ready";
  matchId: string;
  contextHash: Hash256;
  yourSeat: Seat;
  proofMode: OpeningProofMode;
  dealAuthority: DealAuthority;
  evidence: MentalPokerOpeningEvidenceV1;
}

export interface MentalPokerOpeningRejectedV1 {
  type: "MentalPokerOpeningEventV1";
  version: 1;
  phase: "rejected";
  matchId: string;
  contextHash: Hash256;
  yourSeat: Seat;
  code:
    | "INVALID_MESSAGE"
    | "WRONG_CONTEXT"
    | "WRONG_SEAT"
    | "REPLAY"
    | "OUT_OF_ORDER"
    | "PROOF_REQUIRED";
  message: string;
}

export type MentalPokerOpeningEventV1 =
  | MentalPokerOpeningRequiredV1
  | MentalPokerKeysReadyV1
  | MentalPokerDeckChunkEventV1
  | MentalPokerDeckCompleteV1
  | MentalPokerOpeningReadyV1
  | MentalPokerOpeningRejectedV1;

export interface OpeningTranscriptInputV1 {
  matchId: string;
  contextHash: Hash256;
  proofMode: OpeningProofMode;
  dealAuthority: DealAuthority;
  keys: [MentalPokerKeySubmissionV1, MentalPokerKeySubmissionV1];
  keyProofHashes: [Hash256, Hash256];
  canonicalDeckRoot: Hash256;
  shuffles: [ShuffleCommitmentV1, ShuffleCommitmentV1];
  acknowledgements: [MentalPokerOpeningAckV1, MentalPokerOpeningAckV1];
}

export type Sha256Hex = (canonicalUtf8: string) => string;
