import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  DeckChunkAssembler,
  MentalPokerProtocolError,
  buildOpeningEvidence,
  canonicalJson,
  hashCanonical,
  parseDeckChunk,
  parseKeySubmission,
  parseOpeningAck,
  verifyOpeningEvidence,
  type CipherCardV1,
  type CurvePointV1,
  type Hash256,
  type MentalPokerDeckChunkV1,
  type MentalPokerKeySubmissionV1,
  type MentalPokerOpeningAckV1,
} from "../src";

const h = (tag: string): Hash256 => `0x${createHash("sha256").update(tag).digest("hex")}`;
const point = (tag: string): CurvePointV1 => ({ x: h(`${tag}:x`), y: h(`${tag}:y`) });
const card = (index: number): CipherCardV1 => ({ c0: point(`card:${index}:0`), c1: point(`card:${index}:1`) });
const matchId = "match.test-1";
const contextHash = h("context");

function key(seat: 0 | 1): MentalPokerKeySubmissionV1 {
  const publicKey = point(`key:${seat}`);
  return {
    type: "MentalPokerKeySubmissionV1",
    version: 1,
    matchId,
    contextHash,
    playerSeat: seat,
    publicKey,
    proof: {
      type: "EncryptionKeyPossessionV1",
      contextHash,
      playerSeat: seat,
      publicKey,
      commitment: point(`commitment:${seat}`),
      response: h(`response:${seat}`),
    },
  };
}

function chunks(shuffle: 0 | 1, inputDeckRoot: Hash256, outputDeckRoot: Hash256): MentalPokerDeckChunkV1[] {
  return Array.from({ length: 13 }, (_, chunkIndex) => ({
    type: "MentalPokerDeckChunkV1",
    version: 1,
    matchId,
    contextHash,
    playerSeat: shuffle,
    shuffleNumber: shuffle,
    chunkIndex,
    chunkCount: 13,
    cardStart: chunkIndex * 4,
    cards: Array.from({ length: 4 }, (_, offset) => card(chunkIndex * 4 + offset + shuffle * 100)),
    inputDeckRoot,
    outputDeckRoot,
  }));
}

function ack(seat: 0 | 1, root: Hash256): MentalPokerOpeningAckV1 {
  return {
    type: "MentalPokerOpeningAckV1",
    version: 1,
    matchId,
    contextHash,
    playerSeat: seat,
    finalDeckRoot: root,
    verification: "well_formed_only",
  };
}

describe("canonical transcript encoding", () => {
  it("sorts keys and produces a stable domain-friendly hash", () => {
    expect(canonicalJson({ z: [2, 1], a: true })).toBe('{"a":true,"z":[2,1]}');
    expect(hashCanonical({ z: [2, 1], a: true }, (value) => createHash("sha256").update(value).digest("hex")))
      .toBe(h('{"a":true,"z":[2,1]}'));
  });

  it("rejects floats, NaN, and unsupported values", () => {
    expect(() => canonicalJson({ n: 1.5 })).toThrow("safe integers");
    expect(() => canonicalJson({ n: Number.NaN })).toThrow("safe integers");
    expect(() => canonicalJson(Symbol("x"))).toThrow("unsupported");
  });
});

describe("strict opening messages", () => {
  it("accepts a context- and seat-bound key proof envelope", () => {
    expect(parseKeySubmission(key(0), matchId, contextHash, 0)).toEqual(key(0));
  });

  it("compares curve coordinates rather than object insertion order", () => {
    const message = key(0);
    const reordered = {
      ...message,
      proof: {
        ...message.proof,
        publicKey: { y: message.publicKey.y, x: message.publicKey.x },
      },
    };
    expect(parseKeySubmission(reordered, matchId, contextHash, 0).publicKey).toEqual(message.publicKey);
  });

  it("rejects stale contexts, wrong seats, and unknown fields", () => {
    expect(() => parseKeySubmission({ ...key(0), contextHash: h("stale") }, matchId, contextHash, 0))
      .toThrowError(MentalPokerProtocolError);
    expect(() => parseKeySubmission(key(0), matchId, contextHash, 1)).toThrow("seat is wrong");
    expect(() => parseKeySubmission({ ...key(0), injected: true }, matchId, contextHash, 0)).toThrow("unknown or missing");
  });

  it("enforces canonical four-card deck chunks", () => {
    const chunk = chunks(0, h("canonical"), h("shuffle-0"))[3];
    expect(parseDeckChunk(chunk, matchId, contextHash, 0, 0)).toEqual(chunk);
    expect(() => parseDeckChunk({ ...chunk, cards: chunk.cards.slice(0, 3) }, matchId, contextHash, 0, 0))
      .toThrow("exactly four");
    expect(() => parseDeckChunk({ ...chunk, chunkIndex: 4 }, matchId, contextHash, 0, 0))
      .toThrow("cardStart");
  });

  it("fails closed when an official opening lacks Groth16 verification", () => {
    expect(() => parseOpeningAck(ack(0, h("final")), matchId, contextHash, 0, h("final"), "groth16_verified"))
      .toThrow("requires Groth16");
  });
});

describe("ordered deck reassembly and evidence", () => {
  it("assembles 52 cards in order and permits byte-identical retransmission", () => {
    const assembler = new DeckChunkAssembler(0);
    const deckChunks = chunks(0, h("canonical"), h("shuffle-0"));
    assembler.add(deckChunks[12]);
    expect(assembler.complete).toBe(false);
    for (const chunk of deckChunks.slice(0, 12).reverse()) expect(assembler.add(chunk)).toBe("accepted");
    expect(assembler.add(deckChunks[0])).toBe("duplicate");
    expect(assembler.complete).toBe(true);
    expect(assembler.assemble().cards).toHaveLength(52);
  });

  it("rejects conflicting chunk replay", () => {
    const assembler = new DeckChunkAssembler(0);
    const chunk = chunks(0, h("canonical"), h("shuffle-0"))[0];
    assembler.add(chunk);
    expect(() => assembler.add({ ...chunk, outputDeckRoot: h("tampered") })).toThrow("different bytes");
  });

  it("builds deterministic, root-chained development evidence", () => {
    const keys = [key(0), key(1)] as const;
    const canonicalDeckRoot = h("canonical");
    const firstRoot = h("shuffle-0");
    const finalRoot = h("shuffle-1");
    const input = {
      matchId,
      contextHash,
      proofMode: "well_formed_only" as const,
      dealAuthority: "legacy-server-commit-reveal" as const,
      keys: [keys[0], keys[1]] as [MentalPokerKeySubmissionV1, MentalPokerKeySubmissionV1],
      keyProofHashes: [h("proof-0"), h("proof-1")] as [Hash256, Hash256],
      canonicalDeckRoot,
      shuffles: [
        { playerSeat: 0 as const, shuffleNumber: 0 as const, inputDeckRoot: canonicalDeckRoot, outputDeckRoot: firstRoot, proofMode: "well_formed_only" as const },
        { playerSeat: 1 as const, shuffleNumber: 1 as const, inputDeckRoot: firstRoot, outputDeckRoot: finalRoot, proofMode: "well_formed_only" as const },
      ] as const,
      acknowledgements: [ack(0, finalRoot), ack(1, finalRoot)] as [MentalPokerOpeningAckV1, MentalPokerOpeningAckV1],
    };
    const evidence = buildOpeningEvidence(input, (value) => createHash("sha256").update(value).digest("hex"));
    expect(evidence.status).toBe("development-preflight");
    expect(evidence.finalDeckRoot).toBe(finalRoot);
    expect(evidence.dealAuthority).toBe("legacy-server-commit-reveal");
    expect(evidence.keyPossessionProofs).toEqual([keys[0].proof, keys[1].proof]);
    expect(evidence.transcriptRoot).toMatch(/^0x[0-9a-f]{64}$/);
    expect(buildOpeningEvidence(input, (value) => createHash("sha256").update(value).digest("hex"))).toEqual(evidence);
    expect(verifyOpeningEvidence(evidence, (value) => createHash("sha256").update(value).digest("hex"))).toBe(true);
    expect(verifyOpeningEvidence({ ...evidence, finalDeckRoot: h("tampered") },
      (value) => createHash("sha256").update(value).digest("hex"))).toBe(false);
  });

  it("rejects a discontinuous shuffle root chain", () => {
    const finalRoot = h("final");
    expect(() => buildOpeningEvidence({
      matchId,
      contextHash,
      proofMode: "well_formed_only",
      dealAuthority: "legacy-server-commit-reveal",
      keys: [key(0), key(1)],
      keyProofHashes: [h("proof-0"), h("proof-1")],
      canonicalDeckRoot: h("canonical"),
      shuffles: [
        { playerSeat: 0, shuffleNumber: 0, inputDeckRoot: h("wrong"), outputDeckRoot: h("first"), proofMode: "well_formed_only" },
        { playerSeat: 1, shuffleNumber: 1, inputDeckRoot: h("first"), outputDeckRoot: finalRoot, proofMode: "well_formed_only" },
      ],
      acknowledgements: [ack(0, finalRoot), ack(1, finalRoot)],
    }, (value) => createHash("sha256").update(value).digest("hex"))).toThrow("discontinuous");
  });
});
