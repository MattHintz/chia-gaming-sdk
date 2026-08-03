import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  MentalPokerDealCoordinatorV1,
  buildDealEvidence,
  buildOpeningEvidence,
  canonicalJson,
  hashCanonical,
  holdemDealSlots,
  verifyDealEvidence,
  verifyDealEvidenceCryptographically,
  verifyDealProgress,
  verifyTerminalDealEvidence,
  verifyTerminalDealEvidenceCryptographically,
  type CipherCardV1,
  type CurvePointV1,
  type Hash256,
  type MentalPokerOpeningAckV1,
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
});
