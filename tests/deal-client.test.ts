import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  MentalPokerDealCoordinatorV1,
  MentalPokerLiveDealCoordinatorV1,
  assembleCoSignedCheckpoint,
  buildDealEvidence,
  buildTimeoutHandoff,
  buildOpeningEvidence,
  canonicalJson,
  hashCanonical,
  holdemDealSlots,
  verifyDealEvidence,
  verifyDealEvidenceCryptographically,
  verifyDealProgress,
  verifyCoSignedCheckpoint,
  validateCheckpointTransition,
  verifyTerminalDealEvidence,
  verifyTerminalDealEvidenceCryptographically,
  type CipherCardV1,
  type CurvePointV1,
  type Hash256,
  type MentalPokerOpeningAckV1,
  type MentalPokerCheckpointBodyV1,
  type MentalPokerCheckpointShareV1,
  type MentalPokerDealCommandV1,
  type MentalPokerDealWireArtifactV1,
  type MentalPokerPartialDecryptionMessageV1,
  type PartialDecryptionV1,
  type Seat,
} from "../src";

const h = (value: string): Hash256 => `0x${createHash("sha256").update(value).digest("hex")}`;
const sha = (value: string) => createHash("sha256").update(value).digest("hex");
const point = (value: string): CurvePointV1 => ({ x: h(`${value}:x`), y: h(`${value}:y`) });
const secret = [h("secret:0"), h("secret:1")] as const;
const publicKeys = [point(`key:${secret[0]}`), point(`key:${secret[1]}`)] as [CurvePointV1, CurvePointV1];
const finalDeck: CipherCardV1[] = Array.from({ length: 52 }, (_, index) => ({
  c0: point(`cipher:${index}:c0`),
  c1: point(`cipher:${index}:c1`),
}));

function cardIndex(card: CipherCardV1): number {
  const index = finalDeck.findIndex((candidate) => canonicalJson(candidate) === canonicalJson(card));
  if (index < 0) throw new Error("unknown test card");
  return index;
}

function proofResponse(partial: Omit<PartialDecryptionV1, "proof">): Hash256 {
  return h(canonicalJson(partial));
}

function cryptoAdapter() {
  const verify = (partial: PartialDecryptionV1): boolean => {
    const { proof, ...statement } = partial;
    return proof.z === proofResponse(statement) &&
      canonicalJson(proof.a) === canonicalJson(point(`a:${proof.z}`)) &&
      canonicalJson(proof.b) === canonicalJson(point(`b:${proof.z}`));
  };
  const verifyStateSignature = (signature: {
    type: string; contextHash: string; playerSeat: number; messageHash: string;
    publicKey: CurvePointV1; commitment: CurvePointV1; response: string;
  }): boolean => signature.type === "MentalPokerStateSignatureV1" &&
    signature.response === h(canonicalJson({
      contextHash: signature.contextHash,
      playerSeat: signature.playerSeat,
      messageHash: signature.messageHash,
      publicKey: signature.publicKey,
      commitment: signature.commitment,
    }));
  return {
    deck_root_json: (deckJson: string) => h(canonicalJson(JSON.parse(deckJson))),
    create_partial_decryption_json: (
      contextHash: string,
      playerSeat: number,
      cardPosition: number,
      cardJson: string,
      playerSecret: string,
    ) => {
      const card = JSON.parse(cardJson) as CipherCardV1;
      const statement = {
        type: "PartialDecryptionV1" as const,
        contextHash: contextHash as Hash256,
        playerSeat: playerSeat as Seat,
        cardPosition,
        publicKey: point(`key:${playerSecret}`),
        ciphertextC0: card.c0,
        share: point(`share:${contextHash}:${playerSeat}:${cardPosition}:${playerSecret}`),
      };
      const z = proofResponse(statement);
      return JSON.stringify({ ...statement, proof: { a: point(`a:${z}`), b: point(`b:${z}`), z } });
    },
    verify_partial_decryption_json: (partialJson: string) => verify(JSON.parse(partialJson)),
    create_state_signature_json: (
      contextHash: string,
      playerSeat: number,
      messageHash: string,
      playerSecret: string,
      signatureNonce: string,
    ) => {
      const publicKey = point(`key:${playerSecret}`);
      const commitment = point(`signature:${signatureNonce}`);
      const response = h(canonicalJson({ contextHash, playerSeat, messageHash, publicKey, commitment }));
      return JSON.stringify({
        type: "MentalPokerStateSignatureV1", contextHash, playerSeat, messageHash,
        publicKey, commitment, response,
      });
    },
    verify_state_signature_json: (
      signatureJson: string,
      expectedContextHash: string,
      expectedPlayerSeat: number,
      expectedMessageHash: string,
      expectedPublicKeyJson: string,
    ) => {
      const signature = JSON.parse(signatureJson);
      return signature.contextHash === expectedContextHash &&
        signature.playerSeat === expectedPlayerSeat && signature.messageHash === expectedMessageHash &&
        canonicalJson(signature.publicKey) === canonicalJson(JSON.parse(expectedPublicKeyJson)) &&
        verifyStateSignature(signature);
    },
    decrypt_card_json: (
      cardJson: string,
      partialsJson: string,
      _keysJson: string,
      contextHash: string,
      position: number,
    ) => {
      const partials = JSON.parse(partialsJson) as PartialDecryptionV1[];
      if (partials.length !== 2 || partials[0].playerSeat !== 0 || partials[1].playerSeat !== 1 ||
          partials.some((partial) => !verify(partial) || partial.contextHash !== contextHash || partial.cardPosition !== position)) {
        throw new Error("invalid test partials");
      }
      return cardIndex(JSON.parse(cardJson));
    },
    decrypt_private_card_for_owner_json: (
      cardJson: string,
      opponentJson: string,
      keysJson: string,
      ownerSeat: number,
      ownerSecret: string,
      contextHash: string,
      position: number,
    ) => {
      const opponent = JSON.parse(opponentJson) as PartialDecryptionV1;
      const keys = JSON.parse(keysJson) as CurvePointV1[];
      if (!verify(opponent) || opponent.playerSeat === ownerSeat || opponent.contextHash !== contextHash ||
          opponent.cardPosition !== position || canonicalJson(keys[ownerSeat]) !== canonicalJson(point(`key:${ownerSecret}`))) {
        throw new Error("invalid private-card proof");
      }
      return cardIndex(JSON.parse(cardJson));
    },
  };
}

const crypto = cryptoAdapter();
const matchId = "deal.test-1";
const openingContext = h("opening-context");
const finalDeckRoot = crypto.deck_root_json(JSON.stringify(finalDeck)) as Hash256;

function acknowledgement(seat: Seat): MentalPokerOpeningAckV1 {
  return {
    type: "MentalPokerOpeningAckV1",
    version: 1,
    matchId,
    contextHash: openingContext,
    playerSeat: seat,
    finalDeckRoot,
    verification: "well_formed_only",
  };
}

function opening() {
  const keys = ([0, 1] as Seat[]).map((seat) => ({
    type: "MentalPokerKeySubmissionV1" as const,
    version: 1 as const,
    matchId,
    contextHash: openingContext,
    playerSeat: seat,
    publicKey: publicKeys[seat],
    proof: {
      type: "EncryptionKeyPossessionV1" as const,
      contextHash: openingContext,
      playerSeat: seat,
      publicKey: publicKeys[seat],
      commitment: point(`key-proof:${seat}`),
      response: h(`key-response:${seat}`),
    },
  })) as [ReturnType<typeof keyAt>, ReturnType<typeof keyAt>];
  const canonicalDeckRoot = h("canonical-deck");
  const firstRoot = h("first-shuffle");
  return buildOpeningEvidence({
    matchId,
    contextHash: openingContext,
    proofMode: "well_formed_only",
    dealAuthority: "mental-poker-encrypted-deck",
    keys,
    keyProofHashes: [hashCanonical(keys[0].proof, sha), hashCanonical(keys[1].proof, sha)],
    canonicalDeckRoot,
    shuffles: [
      { playerSeat: 0, shuffleNumber: 0, inputDeckRoot: canonicalDeckRoot, outputDeckRoot: firstRoot, proofMode: "well_formed_only" },
      { playerSeat: 1, shuffleNumber: 1, inputDeckRoot: firstRoot, outputDeckRoot: finalDeckRoot, proofMode: "well_formed_only" },
    ],
    acknowledgements: [acknowledgement(0), acknowledgement(1)],
  }, sha);
}

function keyAt(seat: Seat) {
  return {
    type: "MentalPokerKeySubmissionV1" as const,
    version: 1 as const,
    matchId,
    contextHash: openingContext,
    playerSeat: seat,
    publicKey: publicKeys[seat],
    proof: {
      type: "EncryptionKeyPossessionV1" as const,
      contextHash: openingContext,
      playerSeat: seat,
      publicKey: publicKeys[seat],
      commitment: point(`key-proof:${seat}`),
      response: h(`key-response:${seat}`),
    },
  };
}

function coordinator(seat: Seat, randomOffset: number) {
  let counter = randomOffset;
  return new MentalPokerDealCoordinatorV1({
    opening: opening(),
    finalDeck,
    holeIndex: 3,
    buttonSeat: 0,
    seat,
    secretScalar: secret[seat],
    crypto,
    sha256Hex: sha,
    randomBytes: (length) => new Uint8Array(length).fill(++counter),
  });
}

function rehash(message: MentalPokerPartialDecryptionMessageV1): MentalPokerPartialDecryptionMessageV1 {
  const { messageHash: _old, ...body } = message;
  return { ...body, messageHash: hashCanonical(body, sha) };
}

describe("canonical heads-up Hold'em deal", () => {
  it("alternates private cards and leaves all three burn positions encrypted", () => {
    expect(holdemDealSlots(0).map((slot) => [slot.cardPosition, slot.ownerSeat, slot.purpose])).toEqual([
      [0, 1, "hole"], [1, 0, "hole"], [2, 1, "hole"], [3, 0, "hole"],
      [5, null, "flop"], [6, null, "flop"], [7, null, "flop"], [9, null, "turn"], [11, null, "river"],
    ]);
  });

  it("privately deals, publicly runs the board, and converges on terminal evidence", () => {
    const players = [coordinator(0, 10), coordinator(1, 100)];
    expect(players[0].requests()).toEqual(players[1].requests());
    expect(players[0].requests()[0].dealContextHash).not.toBe(openingContext);

    for (let sequence = 0; sequence < 4; sequence++) {
      const request = players[0].request(sequence);
      const owner = request.ownerSeat!;
      const opponent = (1 - owner) as Seat;
      const share = players[opponent].createPartial(sequence);
      players[owner].acceptPartial(share);
      const recovery = players[owner].recoverPrivateCard(sequence);
      expect(recovery.cardIndex).toBe(request.cardPosition);
      players[opponent].acceptPrivateReceipt(recovery.receipt);
      expect(JSON.stringify(recovery.receipt)).not.toContain("commitmentSalt");
      expect(JSON.stringify(recovery.receipt)).not.toContain("cardIndex");
    }

    for (let sequence = 4; sequence < 9; sequence++) {
      const shares = [players[0].createPartial(sequence), players[1].createPartial(sequence)] as const;
      players[0].acceptPartial(shares[1]);
      players[1].acceptPartial(shares[0]);
      const reveal = players[0].revealPublicCard(sequence);
      players[1].acceptPublicReveal(reveal);
      expect(reveal.cardIndex).toBe(players[0].request(sequence).cardPosition);
    }

    const evidence0 = players[0].evidence();
    const evidence1 = players[1].evidence();
    expect(evidence0.status).toBe("board-complete");
    expect(evidence0.transcriptRoot).toBe(evidence1.transcriptRoot);
    expect(verifyDealEvidence(evidence0, sha)).toBe(true);
    expect(verifyDealEvidenceCryptographically(evidence0, opening(), finalDeck, crypto, sha)).toBe(true);

    const originalReveal = evidence0.publicReveals[0];
    const forgedBody = { ...originalReveal, cardIndex: (originalReveal.cardIndex + 1) % 52 };
    const { revealHash: _oldRevealHash, ...forgedWithoutHash } = forgedBody;
    const forgedReveal = { ...forgedWithoutHash, revealHash: hashCanonical(forgedWithoutHash, sha) };
    const forgedEvidence = buildDealEvidence(
      opening(), evidence0.requests, evidence0.privateReceipts,
      [forgedReveal, ...evidence0.publicReveals.slice(1)], sha,
    );
    expect(verifyDealEvidence(forgedEvidence, sha)).toBe(true);
    expect(verifyDealEvidenceCryptographically(forgedEvidence, opening(), finalDeck, crypto, sha)).toBe(false);

    for (let sequence = 0; sequence < 4; sequence++) {
      const owner = players[0].request(sequence).ownerSeat!;
      const other = (1 - owner) as Seat;
      players[other].acceptPrivateReveal(players[owner].revealPrivateCard(sequence));
    }
    const terminal0 = players[0].terminalEvidence();
    const terminal1 = players[1].terminalEvidence();
    expect(terminal0.terminalRoot).toBe(terminal1.terminalRoot);
    expect(verifyTerminalDealEvidence(terminal0, sha)).toBe(true);
    expect(verifyTerminalDealEvidenceCryptographically(terminal0, opening(), finalDeck, crypto, sha)).toBe(true);
    expect(terminal0.privateReveals.map((reveal) => reveal.cardIndex)).toEqual([0, 1, 2, 3]);
  });

  it("fails closed on malformed proofs, wrong contexts, conflicts, and withheld shares", () => {
    const sender = coordinator(0, 30);
    const owner = coordinator(1, 130);
    expect(owner.missingShareSeats(0)).toEqual([0]);
    expect(owner.progress(0).status).toBe("waiting-for-shares");
    expect(verifyDealProgress(owner.progress(0), owner.request(0), sha)).toBe(true);
    const valid = sender.createPartial(0);
    const malformed = rehash({
      ...valid,
      partial: { ...valid.partial, proof: { ...valid.partial.proof, z: h("forged") } },
    });
    expect(() => owner.acceptPartial(malformed)).toThrow("curve-proof verification");
    const wrongContext = rehash({ ...valid, partial: { ...valid.partial, contextHash: h("another-hole") } });
    expect(() => owner.acceptPartial(wrongContext)).toThrow("curve-proof verification");
    expect(owner.acceptPartial(valid)).toBe("accepted");
    expect(owner.acceptPartial(valid)).toBe("duplicate");
    expect(owner.missingShareSeats(0)).toEqual([]);
    expect(owner.progress(0).status).toBe("shares-verified");
    owner.recoverPrivateCard(0);
    expect(owner.progress(0).status).toBe("card-recovered");
    const conflict = rehash({ ...valid, messageHash: valid.messageHash, partial: { ...valid.partial, share: point("conflict") } });
    expect(() => owner.acceptPartial(conflict)).toThrow("curve-proof verification");
  });

  it("rejects an encrypted deck that differs from the bilaterally acknowledged root", () => {
    const changed = finalDeck.slice();
    changed[0] = finalDeck[1];
    expect(() => new MentalPokerDealCoordinatorV1({
      opening: opening(), finalDeck: changed, holeIndex: 3, buttonSeat: 0, seat: 0,
      secretScalar: secret[0], crypto, sha256Hex: sha,
      randomBytes: (length) => new Uint8Array(length).fill(1),
    })).toThrow("does not match opening evidence");
  });

  it("co-signs monotonic deal/action checkpoints and produces a Chia timeout handoff", () => {
    const players = [coordinator(0, 60), coordinator(1, 160)];
    const request = players[0].request(0);
    const initial: MentalPokerCheckpointBodyV1 = {
      type: "MentalPokerCheckpointV1",
      version: 1,
      matchId,
      holeIndex: 3,
      dealContextHash: request.dealContextHash,
      stateNumber: 0,
      previousCheckpointHash: opening().transcriptRoot,
      kind: "private-deal",
      artifactRoot: players[0].evidence().transcriptRoot,
      actorSeat: null,
      channelTimeoutBlocks: 15,
    };
    const signed = assembleCoSignedCheckpoint(
      players[0].signCheckpoint(initial),
      players[1].signCheckpoint(initial),
      opening(),
      crypto,
      sha,
    );
    expect(verifyCoSignedCheckpoint(signed, opening(), crypto, sha)).toBe(true);

    const action: MentalPokerCheckpointBodyV1 = {
      ...initial,
      stateNumber: 1,
      previousCheckpointHash: signed.checkpointHash,
      kind: "action",
      artifactRoot: h("seat-0-check"),
      actorSeat: 0,
    };
    expect(() => validateCheckpointTransition(signed, action)).not.toThrow();
    expect(() => validateCheckpointTransition(signed, { ...action, stateNumber: 2 })).toThrow(/increase by one/);

    const handoff = buildTimeoutHandoff(signed, request.requestHash, [1], sha);
    expect(handoff.reconnectGraceSeconds).toBe(120);
    expect(handoff.channelTimeoutBlocks).toBe(15);
    expect(handoff.latestCheckpoint.checkpointHash).toBe(signed.checkpointHash);
    expect(() => buildTimeoutHandoff(signed, request.requestHash, [1, 1], sha)).toThrow(/distinct/);
  });

  it("drives a transport-neutral live private deal, public board, and terminal reveal", async () => {
    const deals = [coordinator(0, 70), coordinator(1, 170)] as const;
    const privateCards: number[][] = [[], []];
    const publicCards: number[][] = [[], []];
    const checkpointShares: MentalPokerCheckpointShareV1[] = [];
    const checkpointAcks: Array<{ playerSeat: Seat; checkpointHash: Hash256 }> = [];
    const wire: Array<{ to: Seat; message: MentalPokerDealWireArtifactV1 }> = [];
    let live!: [MentalPokerLiveDealCoordinatorV1, MentalPokerLiveDealCoordinatorV1];
    live = ([0, 1] as Seat[]).map((seat) => new MentalPokerLiveDealCoordinatorV1({
      opening: opening(),
      deal: deals[seat],
      seat,
      crypto,
      sha256Hex: sha,
      transport: {
        sendPartial: async (message) => { wire.push({ to: (1 - seat) as Seat, message }); },
        sendPrivateReceipt: async (message) => { wire.push({ to: (1 - seat) as Seat, message }); },
        sendPublicReveal: async (message) => { wire.push({ to: (1 - seat) as Seat, message }); },
        sendPrivateReveal: async (message) => { wire.push({ to: (1 - seat) as Seat, message }); },
        sendCheckpointShare: async (message) => { checkpointShares.push(message); },
        sendCheckpointAcknowledgement: async (message) => { checkpointAcks.push(message); },
      },
      validateGameCheckpoint: (checkpoint, evidence) =>
        checkpoint.artifactRoot === h(canonicalJson(evidence)),
      onPrivateCard: (_sequence, card) => { privateCards[seat].push(card); },
      onPublicCard: (_sequence, card) => { publicCards[seat].push(card); },
    })) as [MentalPokerLiveDealCoordinatorV1, MentalPokerLiveDealCoordinatorV1];
    const drain = async () => {
      while (wire.length > 0) {
        const next = wire.shift()!;
        await live[next.to].handle(next.message);
      }
    };

    const first = deals[0].request(0);
    const command = (
      yourSeat: Seat,
      phase: "private-required" | "flop-required" | "turn-required" | "river-required" | "terminal-required",
      sequences: number[],
    ): MentalPokerDealCommandV1 => ({
      type: "MentalPokerDealEventV1", version: 1, phase, matchId, holeIndex: 3, buttonSeat: 0,
      dealContextHash: first.dealContextHash, yourSeat, sequences,
    });

    const openingCheckpoint: MentalPokerCheckpointBodyV1 = {
      type: "MentalPokerCheckpointV1", version: 1, matchId, holeIndex: 3,
      dealContextHash: first.dealContextHash, stateNumber: 0,
      previousCheckpointHash: opening().transcriptRoot, kind: "opening",
      artifactRoot: opening().transcriptRoot, actorSeat: null, channelTimeoutBlocks: 15,
    };
    await Promise.all(([0, 1] as Seat[]).map((seat) => live[seat].handle({
      type: "MentalPokerDealEventV1", version: 1, phase: "checkpoint-required", matchId,
      holeIndex: 3, buttonSeat: 0, dealContextHash: first.dealContextHash, yourSeat: seat,
      checkpoint: openingCheckpoint,
    })));
    const openingCommitted = assembleCoSignedCheckpoint(
      checkpointShares[0], checkpointShares[1], opening(), crypto, sha,
    );
    await Promise.all(([0, 1] as Seat[]).map((seat) => live[seat].handle({
      type: "MentalPokerDealEventV1", version: 1, phase: "checkpoint-committed", matchId,
      holeIndex: 3, buttonSeat: 0, dealContextHash: first.dealContextHash, yourSeat: seat,
      checkpoint: openingCommitted,
    })));
    // Reconnect replay is idempotent and re-acknowledges the already verified checkpoint.
    await live[0].handle({
      type: "MentalPokerDealEventV1", version: 1, phase: "checkpoint-committed", matchId,
      holeIndex: 3, buttonSeat: 0, dealContextHash: first.dealContextHash, yourSeat: 0,
      checkpoint: openingCommitted,
    });
    expect(checkpointAcks).toHaveLength(3);
    checkpointShares.length = 0;

    await Promise.all([
      live[0].handle(command(0, "private-required", [0, 1, 2, 3])),
      live[1].handle(command(1, "private-required", [0, 1, 2, 3])),
    ]);
    await drain();
    expect(privateCards[0].slice().sort((a, b) => a - b)).toEqual([1, 3]);
    expect(privateCards[1].slice().sort((a, b) => a - b)).toEqual([0, 2]);
    expect(deals[0].evidence().transcriptRoot).toBe(deals[1].evidence().transcriptRoot);

    const privateCheckpoint: MentalPokerCheckpointBodyV1 = {
      type: "MentalPokerCheckpointV1", version: 1, matchId, holeIndex: 3,
      dealContextHash: first.dealContextHash, stateNumber: 1,
      previousCheckpointHash: openingCommitted.checkpointHash, kind: "private-deal",
      artifactRoot: deals[0].evidence().transcriptRoot, actorSeat: null, channelTimeoutBlocks: 15,
    };
    await Promise.all(([0, 1] as Seat[]).map((seat) => live[seat].handle({
      type: "MentalPokerDealEventV1", version: 1, phase: "checkpoint-required", matchId,
      holeIndex: 3, buttonSeat: 0, dealContextHash: first.dealContextHash, yourSeat: seat,
      checkpoint: privateCheckpoint,
    })));
    expect(checkpointShares).toHaveLength(2);
    const committed = assembleCoSignedCheckpoint(checkpointShares[0], checkpointShares[1], opening(), crypto, sha);
    await Promise.all(([0, 1] as Seat[]).map((seat) => live[seat].handle({
      type: "MentalPokerDealEventV1", version: 1, phase: "checkpoint-committed", matchId,
      holeIndex: 3, buttonSeat: 0, dealContextHash: first.dealContextHash, yourSeat: seat,
      checkpoint: committed,
    })));
    expect(checkpointAcks.slice(-2).map((ack) => ack.checkpointHash)).toEqual([
      committed.checkpointHash, committed.checkpointHash,
    ]);
    checkpointShares.length = 0;
    const actionEvidence = { type: "TestActionV1", seat: 0, kind: "check" };
    const actionCheckpoint: MentalPokerCheckpointBodyV1 = {
      ...privateCheckpoint,
      stateNumber: 2,
      previousCheckpointHash: committed.checkpointHash,
      kind: "action",
      artifactRoot: h(canonicalJson(actionEvidence)),
      actorSeat: 0,
    };
    await Promise.all(([0, 1] as Seat[]).map((seat) => live[seat].handle({
      type: "MentalPokerDealEventV1", version: 1, phase: "checkpoint-required", matchId,
      holeIndex: 3, buttonSeat: 0, dealContextHash: first.dealContextHash, yourSeat: seat,
      checkpoint: actionCheckpoint, gameEvidence: actionEvidence,
    })));
    expect(checkpointShares).toHaveLength(2);
    await expect(live[0].handle({
      type: "MentalPokerDealEventV1", version: 1, phase: "checkpoint-required", matchId,
      holeIndex: 3, buttonSeat: 0, dealContextHash: first.dealContextHash, yourSeat: 0,
      checkpoint: actionCheckpoint, gameEvidence: { ...actionEvidence, seat: 1 },
    })).rejects.toThrow(/host legality/);

    for (const [phase, sequences] of [
      ["flop-required", [4, 5, 6]], ["turn-required", [7]], ["river-required", [8]],
    ] as const) {
      await Promise.all(([0, 1] as Seat[]).map((seat) => live[seat].handle(command(seat, phase, [...sequences]))));
      await drain();
    }
    expect(publicCards[0].slice().sort((a, b) => a - b)).toEqual([5, 6, 7, 9, 11]);
    expect(publicCards[1].slice().sort((a, b) => a - b)).toEqual([5, 6, 7, 9, 11]);

    await Promise.all(([0, 1] as Seat[]).map((seat) =>
      live[seat].handle(command(seat, "terminal-required", [0, 1, 2, 3]))));
    await drain();
    expect(deals[0].terminalEvidence().terminalRoot).toBe(deals[1].terminalEvidence().terminalRoot);
  });
});
