export const MENTAL_POKER_OPENING_VERSION = 1 as const;
export const MENTAL_POKER_DECK_SIZE = 52 as const;
export const MENTAL_POKER_MAX_CARDS_PER_CHUNK = 4 as const;
export const MENTAL_POKER_CHUNK_COUNT = 13 as const;
export const MENTAL_POKER_HOLDEM_DEALT_CARD_COUNT = 9 as const;

/** Suggested application opcodes. Transports may map these to another framed channel. */
export const MENTAL_POKER_OPCODES = Object.freeze({
  event: 7,
  key: 13,
  deckChunk: 14,
  acknowledgement: 15,
  dealPartial: 16,
  privateReceipt: 17,
  dealEvent: 18,
  publicReveal: 19,
  privateReveal: 32,
  checkpointShare: 33,
  checkpointAcknowledgement: 34,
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

export interface ChaumPedersenProofV1 {
  a: CurvePointV1;
  b: CurvePointV1;
  z: ScalarHex;
}

/** A card-bound, context-bound proof that one frozen player key produced this share. */
export interface PartialDecryptionV1 {
  type: "PartialDecryptionV1";
  contextHash: Hash256;
  playerSeat: Seat;
  cardPosition: number;
  publicKey: CurvePointV1;
  ciphertextC0: CurvePointV1;
  share: CurvePointV1;
  proof: ChaumPedersenProofV1;
}

export interface EncryptionKeyPossessionV1 {
  type: "EncryptionKeyPossessionV1";
  contextHash: Hash256;
  playerSeat: Seat;
  publicKey: CurvePointV1;
  commitment: CurvePointV1;
  response: ScalarHex;
}

/** Schnorr signature by one frozen per-hole encryption key over a canonical checkpoint hash. */
export interface MentalPokerStateSignatureV1 {
  type: "MentalPokerStateSignatureV1";
  contextHash: Hash256;
  playerSeat: Seat;
  messageHash: Hash256;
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

export type MentalPokerCardVisibilityV1 = "private" | "public";
export type MentalPokerCardPurposeV1 = "hole" | "flop" | "turn" | "river";

/**
 * One visible card in the canonical heads-up Hold'em deal plan. Positions 4, 8, and 10 are
 * deliberately absent: they are the encrypted burn cards before flop, turn, and river.
 */
export interface MentalPokerDealSlotV1 {
  sequence: number;
  cardPosition: number;
  visibility: MentalPokerCardVisibilityV1;
  ownerSeat: Seat | null;
  purpose: MentalPokerCardPurposeV1;
}

export interface MentalPokerDealRequestV1 extends MentalPokerDealSlotV1 {
  type: "MentalPokerDealRequestV1";
  version: 1;
  matchId: string;
  holeIndex: number;
  buttonSeat: Seat;
  openingTranscriptRoot: Hash256;
  finalDeckRoot: Hash256;
  dealContextHash: Hash256;
  encryptedCardHash: Hash256;
  previousRequestHash: Hash256;
  requestHash: Hash256;
}

export type MentalPokerPartialDisclosureV1 = "deal" | "terminal";

/**
 * A relay-safe wrapper around a Chaum-Pedersen partial decryption. Private deal shares have one
 * recipient; terminal shares and public-board shares are broadcastable.
 */
export interface MentalPokerPartialDecryptionMessageV1 {
  type: "MentalPokerPartialDecryptionMessageV1";
  version: 1;
  matchId: string;
  holeIndex: number;
  requestHash: Hash256;
  playerSeat: Seat;
  recipientSeat: Seat | null;
  disclosure: MentalPokerPartialDisclosureV1;
  partial: PartialDecryptionV1;
  messageHash: Hash256;
}

/** Public commitment that an owner recovered one private card without revealing its value. */
export interface MentalPokerPrivateCardReceiptV1 {
  type: "MentalPokerPrivateCardReceiptV1";
  version: 1;
  matchId: string;
  holeIndex: number;
  requestHash: Hash256;
  ownerSeat: Seat;
  cardCommitment: Hash256;
  receiptHash: Hash256;
}

/** Local-only material. Publishing the salt before terminal reveal would disclose the card. */
export interface MentalPokerPrivateCardRecoveryV1 {
  requestHash: Hash256;
  cardIndex: number;
  commitmentSalt: Hash256;
  receipt: MentalPokerPrivateCardReceiptV1;
}

/** Canonical progress snapshot intended to be co-signed inside the Chia Gaming channel state. */
export interface MentalPokerDealProgressV1 {
  type: "MentalPokerDealProgressV1";
  version: 1;
  matchId: string;
  holeIndex: number;
  dealContextHash: Hash256;
  sequence: number;
  requestHash: Hash256;
  status: "waiting-for-shares" | "shares-verified" | "card-recovered";
  requiredShareSeats: Seat[];
  receivedShares: Array<{ playerSeat: Seat; messageHash: Hash256 }>;
  missingShareSeats: Seat[];
  privateReceiptHash: Hash256 | null;
  publicRevealHash: Hash256 | null;
  progressHash: Hash256;
}

export interface MentalPokerPublicCardRevealV1 {
  type: "MentalPokerPublicCardRevealV1";
  version: 1;
  matchId: string;
  holeIndex: number;
  requestHash: Hash256;
  cardIndex: number;
  partials: [MentalPokerPartialDecryptionMessageV1, MentalPokerPartialDecryptionMessageV1];
  revealHash: Hash256;
}

/** Terminal opening of a previously committed private card. */
export interface MentalPokerPrivateCardRevealV1 {
  type: "MentalPokerPrivateCardRevealV1";
  version: 1;
  matchId: string;
  holeIndex: number;
  requestHash: Hash256;
  ownerSeat: Seat;
  cardIndex: number;
  commitmentSalt: Hash256;
  receipt: MentalPokerPrivateCardReceiptV1;
  partials: [MentalPokerPartialDecryptionMessageV1, MentalPokerPartialDecryptionMessageV1];
  revealHash: Hash256;
}

export interface MentalPokerDealEvidenceV1 {
  type: "MentalPokerDealEvidenceV1";
  version: 1;
  matchId: string;
  holeIndex: number;
  buttonSeat: Seat;
  openingTranscriptRoot: Hash256;
  finalDeckRoot: Hash256;
  dealContextHash: Hash256;
  status: "in-progress" | "board-complete";
  requests: MentalPokerDealRequestV1[];
  privateReceipts: MentalPokerPrivateCardReceiptV1[];
  publicReveals: MentalPokerPublicCardRevealV1[];
  transcriptRoot: Hash256;
}

export interface MentalPokerTerminalDealEvidenceV1 {
  type: "MentalPokerTerminalDealEvidenceV1";
  version: 1;
  dealEvidence: MentalPokerDealEvidenceV1;
  privateReveals: MentalPokerPrivateCardRevealV1[];
  terminalRoot: Hash256;
}

export type MentalPokerCheckpointKindV1 =
  | "opening"
  | "private-deal"
  | "flop"
  | "turn"
  | "river"
  | "action"
  | "fold"
  | "showdown";

/**
 * Minimal, transport-neutral state that both per-hole key holders sign before a relay advances.
 * Chia Gaming remains the channel authority: this root is carried by the corresponding BLS-signed
 * ChannelStateV1 rather than replacing its signatures, unroll, referee, or timeout lifecycle.
 */
export interface MentalPokerCheckpointBodyV1 {
  type: "MentalPokerCheckpointV1";
  version: 1;
  matchId: string;
  holeIndex: number;
  dealContextHash: Hash256;
  stateNumber: number;
  previousCheckpointHash: Hash256;
  kind: MentalPokerCheckpointKindV1;
  artifactRoot: Hash256;
  actorSeat: Seat | null;
  channelTimeoutBlocks: 15;
}

export interface MentalPokerCheckpointShareV1 {
  type: "MentalPokerCheckpointShareV1";
  version: 1;
  checkpoint: MentalPokerCheckpointBodyV1;
  checkpointHash: Hash256;
  playerSeat: Seat;
  signature: MentalPokerStateSignatureV1;
}

export interface MentalPokerCoSignedCheckpointV1 extends MentalPokerCheckpointBodyV1 {
  checkpointHash: Hash256;
  signatures: [MentalPokerStateSignatureV1, MentalPokerStateSignatureV1];
}

/** Relay acknowledgement sent only after a client verifies both checkpoint signatures locally. */
export interface MentalPokerCheckpointAckV1 {
  type: "MentalPokerCheckpointAckV1";
  version: 1;
  matchId: string;
  holeIndex: number;
  dealContextHash: Hash256;
  checkpointHash: Hash256;
  playerSeat: Seat;
}

/** Exact evidence handed to Chia Gaming unroll/timeout after the signed reconnect grace expires. */
export interface MentalPokerTimeoutHandoffV1 {
  type: "MentalPokerTimeoutHandoffV1";
  version: 1;
  matchId: string;
  holeIndex: number;
  dealContextHash: Hash256;
  latestCheckpoint: MentalPokerCoSignedCheckpointV1;
  blockedRequestHash: Hash256;
  missingShareSeats: Seat[];
  reconnectGraceSeconds: 120;
  channelTimeoutBlocks: 15;
  handoffHash: Hash256;
}

export type MentalPokerDealCommandV1 =
  | {
      type: "MentalPokerDealEventV1";
      version: 1;
      phase: "private-required" | "flop-required" | "turn-required" | "river-required" | "terminal-required";
      matchId: string;
      holeIndex: number;
      buttonSeat: Seat;
      dealContextHash: Hash256;
      yourSeat: Seat;
      sequences: number[];
    }
  | {
      type: "MentalPokerDealEventV1";
      version: 1;
      phase: "checkpoint-required";
      matchId: string;
      holeIndex: number;
      buttonSeat: Seat;
      dealContextHash: Hash256;
      yourSeat: Seat;
      checkpoint: MentalPokerCheckpointBodyV1;
      /** Opaque host-game evidence whose canonical hash must equal action/fold artifactRoot. */
      gameEvidence?: unknown;
    }
  | {
      type: "MentalPokerDealEventV1";
      version: 1;
      phase: "checkpoint-committed";
      matchId: string;
      holeIndex: number;
      buttonSeat: Seat;
      dealContextHash: Hash256;
      yourSeat: Seat;
      checkpoint: MentalPokerCoSignedCheckpointV1;
    }
  | {
      type: "MentalPokerDealEventV1";
      version: 1;
      phase: "withholding";
      matchId: string;
      holeIndex: number;
      buttonSeat: Seat;
      dealContextHash: Hash256;
      yourSeat: Seat;
      handoff: MentalPokerTimeoutHandoffV1;
    };

export type MentalPokerDealWireArtifactV1 =
  | MentalPokerPartialDecryptionMessageV1
  | MentalPokerPrivateCardReceiptV1
  | MentalPokerPublicCardRevealV1
  | MentalPokerPrivateCardRevealV1
  | MentalPokerCheckpointShareV1;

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
