import type {
  Hash256,
  MentalPokerCheckpointBodyV1,
  MentalPokerCheckpointAckV1,
  MentalPokerCheckpointShareV1,
  MentalPokerCoSignedCheckpointV1,
  MentalPokerDealCommandV1,
  MentalPokerDealWireArtifactV1,
  MentalPokerOpeningEvidenceV1,
  MentalPokerPartialDecryptionMessageV1,
  MentalPokerPrivateCardReceiptV1,
  MentalPokerPrivateCardRevealV1,
  MentalPokerPublicCardRevealV1,
  MentalPokerTimeoutHandoffV1,
  Seat,
  Sha256Hex,
} from "./types";
import type { MentalPokerDealCryptoAdapterV1 } from "./deal";
import { MentalPokerDealCoordinatorV1 } from "./deal-client";
import { validateCheckpointTransition, verifyCoSignedCheckpoint } from "./checkpoint";

export interface MentalPokerLiveDealTransportV1 {
  sendPartial(message: MentalPokerPartialDecryptionMessageV1): Promise<void>;
  sendPrivateReceipt(message: MentalPokerPrivateCardReceiptV1): Promise<void>;
  sendPublicReveal(message: MentalPokerPublicCardRevealV1): Promise<void>;
  sendPrivateReveal(message: MentalPokerPrivateCardRevealV1): Promise<void>;
  sendCheckpointShare(message: MentalPokerCheckpointShareV1): Promise<void>;
  /** Confirms that this client cryptographically verified the relay's co-signed checkpoint. */
  sendCheckpointAcknowledgement(message: MentalPokerCheckpointAckV1): Promise<void>;
}

export interface MentalPokerLiveDealCoordinatorOptionsV1 {
  opening: MentalPokerOpeningEvidenceV1;
  deal: MentalPokerDealCoordinatorV1;
  seat: Seat;
  crypto: MentalPokerDealCryptoAdapterV1;
  sha256Hex: Sha256Hex;
  transport: MentalPokerLiveDealTransportV1;
  /** Host validation for action/fold checkpoints, which are game-specific rather than card-specific. */
  validateGameCheckpoint?: (checkpoint: MentalPokerCheckpointBodyV1, evidence?: unknown) => boolean;
  onPrivateCard?: (sequence: number, cardIndex: number) => void;
  onPublicCard?: (sequence: number, cardIndex: number) => void;
  onCheckpoint?: (checkpoint: MentalPokerCoSignedCheckpointV1) => void;
  onWithholding?: (handoff: MentalPokerTimeoutHandoffV1) => void;
}

/**
 * Drives one client's side of the live per-hole deal without knowing anything about Nakama.
 * Every peer artifact is verified by MentalPokerDealCoordinatorV1 before it affects callbacks,
 * and every relay advance requires a checkpoint signed by both frozen per-hole keys.
 */
export class MentalPokerLiveDealCoordinatorV1 {
  private readonly options: MentalPokerLiveDealCoordinatorOptionsV1;
  private readonly sentPartials = new Set<string>();
  private readonly sentReceipts = new Set<Hash256>();
  private readonly sentPublicReveals = new Set<Hash256>();
  private readonly sentPrivateReveals = new Set<Hash256>();
  private readonly sentCheckpoints = new Set<Hash256>();
  private readonly reportedPrivateCards = new Set<Hash256>();
  private readonly reportedPublicCards = new Set<Hash256>();
  private latestCheckpoint: MentalPokerCoSignedCheckpointV1 | null = null;
  private queue: Promise<void> = Promise.resolve();
  private destroyed = false;

  constructor(options: MentalPokerLiveDealCoordinatorOptionsV1) {
    this.options = options;
    const first = options.deal.request(0);
    if (first.matchId !== options.opening.matchId || first.openingTranscriptRoot !== options.opening.transcriptRoot) {
      throw new Error("live deal does not extend the supplied opening");
    }
  }

  handle(message: MentalPokerDealCommandV1 | MentalPokerDealWireArtifactV1): Promise<void> {
    const run = this.queue.then(() => this.handleOne(message));
    this.queue = run.catch(() => undefined);
    return run;
  }

  currentCheckpoint(): MentalPokerCoSignedCheckpointV1 | null {
    return this.latestCheckpoint;
  }

  destroy(): void {
    this.destroyed = true;
    this.options.deal.destroy();
  }

  private async handleOne(message: MentalPokerDealCommandV1 | MentalPokerDealWireArtifactV1): Promise<void> {
    if (this.destroyed) return;
    if (message.type === "MentalPokerDealEventV1") {
      await this.handleCommand(message);
    } else if (message.type === "MentalPokerPartialDecryptionMessageV1") {
      await this.handlePartial(message);
    } else if (message.type === "MentalPokerPrivateCardReceiptV1") {
      this.options.deal.acceptPrivateReceipt(message);
    } else if (message.type === "MentalPokerPublicCardRevealV1") {
      this.acceptPublicReveal(message);
    } else if (message.type === "MentalPokerPrivateCardRevealV1") {
      this.options.deal.acceptPrivateReveal(message);
    } else if (message.type === "MentalPokerCheckpointShareV1") {
      throw new Error("individual peer checkpoint shares are relay-only; wait for the co-signed checkpoint");
    }
  }

  private async handleCommand(command: MentalPokerDealCommandV1): Promise<void> {
    this.assertCommandBinding(command);
    if (command.phase === "private-required") {
      this.assertSequences(command.sequences, [0, 1, 2, 3]);
      for (const sequence of command.sequences) {
        const request = this.options.deal.request(sequence);
        if (request.ownerSeat !== this.options.seat) await this.sendPartial(sequence, "deal");
      }
    } else if (command.phase === "flop-required") {
      this.assertSequences(command.sequences, [4, 5, 6]);
      for (const sequence of command.sequences) await this.sendPartial(sequence, "deal");
    } else if (command.phase === "turn-required") {
      this.assertSequences(command.sequences, [7]);
      await this.sendPartial(7, "deal");
    } else if (command.phase === "river-required") {
      this.assertSequences(command.sequences, [8]);
      await this.sendPartial(8, "deal");
    } else if (command.phase === "terminal-required") {
      this.assertSequences(command.sequences, [0, 1, 2, 3]);
      for (const sequence of command.sequences) {
        if (this.options.deal.request(sequence).ownerSeat === this.options.seat) {
          const reveal = this.options.deal.revealPrivateCard(sequence);
          if (!this.sentPrivateReveals.has(reveal.requestHash)) {
            this.sentPrivateReveals.add(reveal.requestHash);
            await this.options.transport.sendPrivateReveal(reveal);
          }
        }
      }
    } else if (command.phase === "checkpoint-required") {
      await this.signCheckpoint(command.checkpoint, command.gameEvidence);
    } else if (command.phase === "checkpoint-committed") {
      if (!verifyCoSignedCheckpoint(command.checkpoint, this.options.opening, this.options.crypto, this.options.sha256Hex)) {
        throw new Error("relay supplied an invalid co-signed checkpoint");
      }
      if (this.latestCheckpoint?.checkpointHash === command.checkpoint.checkpointHash) {
        await this.acknowledgeCheckpoint(command.checkpoint);
        return;
      }
      if (this.latestCheckpoint) validateCheckpointTransition(this.latestCheckpoint, command.checkpoint);
      this.latestCheckpoint = command.checkpoint;
      this.options.onCheckpoint?.(command.checkpoint);
      await this.acknowledgeCheckpoint(command.checkpoint);
    } else if (command.phase === "withholding") {
      if (!this.latestCheckpoint || command.handoff.latestCheckpoint.checkpointHash !== this.latestCheckpoint.checkpointHash) {
        throw new Error("withholding handoff does not extend the latest co-signed checkpoint");
      }
      this.options.onWithholding?.(command.handoff);
    }
  }

  private async handlePartial(message: MentalPokerPartialDecryptionMessageV1): Promise<void> {
    this.options.deal.acceptPartial(message);
    const request = this.options.deal.requests().find((candidate) => candidate.requestHash === message.requestHash);
    if (!request) throw new Error("partial references an unknown deal request");
    if (request.visibility === "private" && message.disclosure === "deal" && request.ownerSeat === this.options.seat) {
      const recovery = this.options.deal.recoverPrivateCard(request.sequence);
      if (!this.reportedPrivateCards.has(request.requestHash)) {
        this.reportedPrivateCards.add(request.requestHash);
        this.options.onPrivateCard?.(request.sequence, recovery.cardIndex);
      }
      if (!this.sentReceipts.has(request.requestHash)) {
        this.sentReceipts.add(request.requestHash);
        await this.options.transport.sendPrivateReceipt(recovery.receipt);
      }
      return;
    }
    if (request.visibility === "public" && this.options.deal.missingShareSeats(request.sequence).length === 0) {
      const reveal = this.options.deal.revealPublicCard(request.sequence);
      this.acceptPublicReveal(reveal);
      if (!this.sentPublicReveals.has(request.requestHash)) {
        this.sentPublicReveals.add(request.requestHash);
        await this.options.transport.sendPublicReveal(reveal);
      }
    }
  }

  private acceptPublicReveal(reveal: MentalPokerPublicCardRevealV1): void {
    this.options.deal.acceptPublicReveal(reveal);
    const request = this.options.deal.requests().find((candidate) => candidate.requestHash === reveal.requestHash);
    if (!request) throw new Error("public reveal references an unknown request");
    if (!this.reportedPublicCards.has(request.requestHash)) {
      this.reportedPublicCards.add(request.requestHash);
      this.options.onPublicCard?.(request.sequence, reveal.cardIndex);
    }
  }

  private async sendPartial(sequence: number, disclosure: "deal" | "terminal"): Promise<void> {
    const request = this.options.deal.request(sequence);
    const key = `${request.requestHash}:${disclosure}`;
    if (this.sentPartials.has(key)) return;
    const partial = this.options.deal.createPartial(sequence, disclosure);
    this.sentPartials.add(key);
    await this.options.transport.sendPartial(partial);
  }

  private async signCheckpoint(checkpoint: MentalPokerCheckpointBodyV1, gameEvidence?: unknown): Promise<void> {
    const expectedRoot = checkpoint.kind === "opening"
      ? this.options.opening.transcriptRoot
      : checkpoint.kind === "showdown"
      ? this.options.deal.terminalEvidence().terminalRoot
      : checkpoint.kind === "action" || checkpoint.kind === "fold"
        ? null
        : this.options.deal.evidence().transcriptRoot;
    if (expectedRoot === null) {
      if (!this.options.validateGameCheckpoint?.(checkpoint, gameEvidence)) {
        throw new Error("game checkpoint failed host legality validation");
      }
    } else if (checkpoint.artifactRoot !== expectedRoot) {
      throw new Error("checkpoint artifact root differs from locally verified deal evidence");
    }
    if (this.latestCheckpoint) validateCheckpointTransition(this.latestCheckpoint, checkpoint);
    else if (checkpoint.stateNumber !== 0 || checkpoint.previousCheckpointHash !== this.options.opening.transcriptRoot) {
      throw new Error("first checkpoint does not extend the opening transcript");
    }
    const share = this.options.deal.signCheckpoint(checkpoint);
    if (this.sentCheckpoints.has(share.checkpointHash)) return;
    this.sentCheckpoints.add(share.checkpointHash);
    await this.options.transport.sendCheckpointShare(share);
  }

  private async acknowledgeCheckpoint(checkpoint: MentalPokerCoSignedCheckpointV1): Promise<void> {
    await this.options.transport.sendCheckpointAcknowledgement({
      type: "MentalPokerCheckpointAckV1",
      version: 1,
      matchId: checkpoint.matchId,
      holeIndex: checkpoint.holeIndex,
      dealContextHash: checkpoint.dealContextHash,
      checkpointHash: checkpoint.checkpointHash,
      playerSeat: this.options.seat,
    });
  }

  private assertCommandBinding(command: MentalPokerDealCommandV1): void {
    const request = this.options.deal.request(0);
    if (command.matchId !== request.matchId || command.holeIndex !== request.holeIndex ||
        command.buttonSeat !== request.buttonSeat || command.dealContextHash !== request.dealContextHash ||
        command.yourSeat !== this.options.seat) {
      throw new Error("deal command changed the frozen per-hole binding");
    }
  }

  private assertSequences(actual: number[], expected: number[]): void {
    if (actual.length !== expected.length || actual.some((value, index) => value !== expected[index])) {
      throw new Error("deal command requested a noncanonical card sequence");
    }
  }
}
