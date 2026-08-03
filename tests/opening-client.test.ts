import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  MentalPokerOpeningCoordinatorV1,
  buildOpeningEvidence,
  canonicalJson,
  hashCanonical,
  verifyOpeningKeyPossessionEvidence,
  type CipherCardV1,
  type CurvePointV1,
  type Hash256,
  type MentalPokerDeckChunkV1,
  type MentalPokerKeySubmissionV1,
  type MentalPokerOpeningAckV1,
  type MentalPokerOpeningEventV1,
} from "../src";

const h = (value: string): Hash256 => `0x${createHash("sha256").update(value).digest("hex")}`;
const point = (value: string): CurvePointV1 => ({ x: h(`${value}:x`), y: h(`${value}:y`) });
const matchId = "coordinator.test";
const contextHash = h("coordinator-context");

function canonicalDeck(): CipherCardV1[] {
  return Array.from({ length: 52 }, (_, index) => ({ c0: point(`c0:${index}`), c1: point(`c1:${index}`) }));
}

function cryptoAdapter() {
  return {
    canonical_deck_json: () => JSON.stringify(canonicalDeck()),
    public_key_json: (secret: string) => JSON.stringify(point(`key:${secret}`)),
    aggregate_public_keys_json: (keys: string) => JSON.stringify(point(`aggregate:${keys}`)),
    create_key_possession_proof_json: (context: string, seat: number, secret: string) => JSON.stringify({
      type: "EncryptionKeyPossessionV1", contextHash: context, playerSeat: seat,
      publicKey: point(`key:${secret}`), commitment: point(`commit:${seat}:${secret}`), response: h(`response:${seat}:${secret}`),
    }),
    verify_key_possession_proof_json: (proofJson: string, context: string, seat: number, publicKeyJson: string) => {
      const proof = JSON.parse(proofJson);
      return proof.contextHash === context && proof.playerSeat === seat && canonicalJson(proof.publicKey) === canonicalJson(JSON.parse(publicKeyJson));
    },
    rerandomize_and_permute_json: (deckJson: string) => JSON.stringify(JSON.parse(deckJson).slice().reverse()),
    deck_root_json: (deckJson: string) => h(canonicalJson(JSON.parse(deckJson))),
  };
}

function key(seat: 0 | 1, keyPoint = point(`opponent:${seat}`), nestedMatchId = matchId): MentalPokerKeySubmissionV1 {
  return {
    type: "MentalPokerKeySubmissionV1", version: 1, matchId: nestedMatchId, contextHash,
    playerSeat: seat, publicKey: keyPoint,
    proof: {
      type: "EncryptionKeyPossessionV1", contextHash, playerSeat: seat, publicKey: keyPoint,
      commitment: point(`opponent-commit:${seat}`), response: h(`opponent-response:${seat}`),
    },
  };
}

function required(
  yourSeat: 0 | 1,
  proofMode: "well_formed_only" | "groth16_verified" = "well_formed_only",
  dealAuthority: "legacy-server-commit-reveal" | "mental-poker-encrypted-deck" = "legacy-server-commit-reveal",
): MentalPokerOpeningEventV1 {
  return {
    type: "MentalPokerOpeningEventV1", version: 1, phase: "key_required", matchId, contextHash,
    yourSeat, keyAccepted: false, proofMode, dealAuthority, deckSize: 52, maxCardsPerChunk: 4,
  };
}

function harness() {
  const sentKeys: MentalPokerKeySubmissionV1[] = [];
  const sentChunks: MentalPokerDeckChunkV1[] = [];
  const sentAcks: MentalPokerOpeningAckV1[] = [];
  const statuses: string[] = [];
  let randomCounter = 0;
  const coordinator = new MentalPokerOpeningCoordinatorV1({
    crypto: cryptoAdapter(),
    sha256Hex: (value) => createHash("sha256").update(value).digest("hex"),
    randomBytes: (length) => new Uint8Array(length).fill(++randomCounter),
    transport: {
      sendKey: async (message) => { sentKeys.push(message); },
      sendDeckChunk: async (message) => { sentChunks.push(message); },
      sendAcknowledgement: async (message) => { sentAcks.push(message); },
    },
    onStatus: (status) => statuses.push(status.phase),
  });
  return { coordinator, sentKeys, sentChunks, sentAcks, statuses };
}

describe("transport-neutral opening coordinator", () => {
  it("fails closed when an official Groth16 verifier adapter is absent", async () => {
    const { coordinator } = harness();
    await expect(coordinator.handle(required(0, "groth16_verified"))).rejects.toThrow("requires a verifier adapter");
  });

  it("rejects a nested key submission bound to another match", async () => {
    const { coordinator, sentKeys } = harness();
    await coordinator.handle(required(0));
    await expect(coordinator.handle({
      type: "MentalPokerOpeningEventV1", version: 1, phase: "keys_ready", matchId, contextHash,
      yourSeat: 0, proofMode: "well_formed_only", dealAuthority: "legacy-server-commit-reveal",
      keys: [sentKeys[0], key(1, point("other"), "other.match")],
    })).rejects.toThrow("matchId is wrong");
  });

  it("strictly validates relayed chunk framing before curve work", async () => {
    const { coordinator, sentKeys } = harness();
    await coordinator.handle(required(0));
    await coordinator.handle({
      type: "MentalPokerOpeningEventV1", version: 1, phase: "keys_ready", matchId, contextHash,
      yourSeat: 0, proofMode: "well_formed_only", dealAuthority: "legacy-server-commit-reveal",
      keys: [sentKeys[0], key(1)],
    });
    const cards = canonicalDeck().slice(0, 4);
    await expect(coordinator.handle({
      type: "MentalPokerDeckChunkV1", version: 1, matchId, contextHash, yourSeat: 0,
      playerSeat: 1, shuffleNumber: 1, relaySequence: 1, chunkIndex: 0, chunkCount: 13,
      cardStart: 1, cards, inputDeckRoot: h("input"), outputDeckRoot: h("output"),
    })).rejects.toThrow("cardStart is noncanonical");
  });

  it("fails closed when a crypto adapter returns a noncanonical deck", async () => {
    const sentKeys: MentalPokerKeySubmissionV1[] = [];
    const coordinator = new MentalPokerOpeningCoordinatorV1({
      crypto: { ...cryptoAdapter(), canonical_deck_json: () => JSON.stringify(canonicalDeck().slice(0, 51)) },
      sha256Hex: (value) => createHash("sha256").update(value).digest("hex"),
      randomBytes: (length) => new Uint8Array(length).fill(7),
      transport: {
        sendKey: async (message) => { sentKeys.push(message); },
        sendDeckChunk: async () => undefined,
        sendAcknowledgement: async () => undefined,
      },
    });
    await coordinator.handle(required(0));
    await expect(coordinator.handle({
      type: "MentalPokerOpeningEventV1", version: 1, phase: "keys_ready", matchId, contextHash,
      yourSeat: 0, proofMode: "well_formed_only", dealAuthority: "legacy-server-commit-reveal",
      keys: [sentKeys[0], key(1)],
    })).rejects.toThrow("exactly 52 encrypted cards");
  });

  it("fails closed instead of looping when the random source returns a short buffer", async () => {
    const sentKeys: MentalPokerKeySubmissionV1[] = [];
    const coordinator = new MentalPokerOpeningCoordinatorV1({
      crypto: cryptoAdapter(),
      sha256Hex: (value) => createHash("sha256").update(value).digest("hex"),
      randomBytes: (length) => length === 1 ? new Uint8Array() : new Uint8Array(length).fill(9),
      transport: {
        sendKey: async (message) => { sentKeys.push(message); },
        sendDeckChunk: async () => undefined,
        sendAcknowledgement: async () => undefined,
      },
    });
    await coordinator.handle(required(0));
    await expect(coordinator.handle({
      type: "MentalPokerOpeningEventV1", version: 1, phase: "keys_ready", matchId, contextHash,
      yourSeat: 0, proofMode: "well_formed_only", dealAuthority: "legacy-server-commit-reveal",
      keys: [sentKeys[0], key(1)],
    })).rejects.toThrow("secure random source returned the wrong length");
  });

  it("accepts a valid bilateral transcript and rejects self-consistent substituted evidence", async () => {
    const { coordinator, sentKeys, sentChunks, sentAcks, statuses } = harness();
    await coordinator.handle(required(0, "well_formed_only", "mental-poker-encrypted-deck"));
    const keys = [sentKeys[0], key(1)] as [MentalPokerKeySubmissionV1, MentalPokerKeySubmissionV1];
    await coordinator.handle({
      type: "MentalPokerOpeningEventV1", version: 1, phase: "keys_ready", matchId, contextHash,
      yourSeat: 0, proofMode: "well_formed_only", dealAuthority: "mental-poker-encrypted-deck", keys,
    });
    expect(sentChunks).toHaveLength(13);
    const firstInput = sentChunks[0].inputDeckRoot;
    const firstOutput = sentChunks[0].outputDeckRoot;
    const secondDeck = canonicalDeck();
    const secondOutput = cryptoAdapter().deck_root_json(JSON.stringify(secondDeck)) as Hash256;
    for (let chunkIndex = 0; chunkIndex < 13; chunkIndex++) {
      await coordinator.handle({
        type: "MentalPokerDeckChunkV1", version: 1, matchId, contextHash, yourSeat: 0,
        playerSeat: 1, shuffleNumber: 1, relaySequence: chunkIndex + 1, chunkIndex, chunkCount: 13,
        cardStart: chunkIndex * 4, cards: secondDeck.slice(chunkIndex * 4, chunkIndex * 4 + 4),
        inputDeckRoot: firstOutput, outputDeckRoot: secondOutput,
      });
    }
    expect(sentAcks).toHaveLength(1);
    const acknowledgement1: MentalPokerOpeningAckV1 = { ...sentAcks[0], playerSeat: 1 };
    const evidence = buildOpeningEvidence({
      matchId, contextHash, proofMode: "well_formed_only", dealAuthority: "mental-poker-encrypted-deck",
      keys,
      keyProofHashes: [hashCanonical(keys[0].proof, (value) => createHash("sha256").update(value).digest("hex")),
        hashCanonical(keys[1].proof, (value) => createHash("sha256").update(value).digest("hex"))],
      canonicalDeckRoot: firstInput,
      shuffles: [
        { playerSeat: 0, shuffleNumber: 0, inputDeckRoot: firstInput, outputDeckRoot: firstOutput, proofMode: "well_formed_only" },
        { playerSeat: 1, shuffleNumber: 1, inputDeckRoot: firstOutput, outputDeckRoot: secondOutput, proofMode: "well_formed_only" },
      ],
      acknowledgements: [sentAcks[0], acknowledgement1],
    }, (value) => createHash("sha256").update(value).digest("hex"));
    await coordinator.handle({
      type: "MentalPokerOpeningEventV1", version: 1, phase: "ready", matchId, contextHash,
      yourSeat: 0, proofMode: "well_formed_only", dealAuthority: "mental-poker-encrypted-deck", evidence,
    });
    expect(statuses).toContain("ready");
    const deal = coordinator.createDealCoordinator(1, 0);
    expect(deal.requests()).toHaveLength(9);
    expect(deal.requests()[0].openingTranscriptRoot).toBe(evidence.transcriptRoot);
    expect(verifyOpeningKeyPossessionEvidence(evidence, cryptoAdapter(),
      (value) => createHash("sha256").update(value).digest("hex"))).toBe(true);

    const brokenProof = { ...evidence, keyPossessionProofs: [
      { ...evidence.keyPossessionProofs[0], response: h("broken-proof") },
      evidence.keyPossessionProofs[1],
    ] as typeof evidence.keyPossessionProofs };
    expect(verifyOpeningKeyPossessionEvidence(brokenProof, cryptoAdapter(),
      (value) => createHash("sha256").update(value).digest("hex"))).toBe(false);

    const substitutedWithoutRoot = { ...evidence, playerPublicKeys: [point("attacker"), evidence.playerPublicKeys[1]] };
    const { transcriptRoot: _oldRoot, ...body } = substitutedWithoutRoot;
    const substituted = { ...body, transcriptRoot: hashCanonical(body, (value) => createHash("sha256").update(value).digest("hex")) };
    await expect(coordinator.handle({
      type: "MentalPokerOpeningEventV1", version: 1, phase: "ready", matchId, contextHash,
      yourSeat: 0, proofMode: "well_formed_only", dealAuthority: "mental-poker-encrypted-deck", evidence: substituted,
    })).rejects.toThrow("substituted a player encryption key");
  });
});
