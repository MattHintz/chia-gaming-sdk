import { describe, expect, it } from "vitest";
import directSpendVector from "../vectors/direct-spend-lifecycle-v1.json";
import {
  validateChiaGamingDirectSpend,
  type ChiaGamingDirectSpendKindV1,
  type ChiaGamingDirectSpendV1,
} from "../src/index";

const REVISION = directSpendVector.chiaGamingRev;

function artifact(
  vector: (typeof directSpendVector.spends)[keyof typeof directSpendVector.spends],
): ChiaGamingDirectSpendV1 {
  return {
    type: "MaterializedChiaSpendV1",
    version: 1,
    chiaGamingRev: REVISION,
    kind: vector.kind as ChiaGamingDirectSpendKindV1,
    spendStateNumber: vector.spendStateNumber,
    unrollConditionsHash: vector.unrollConditionsHash as `0x${string}`,
    coinId: vector.coinId as `0x${string}`,
    parentCoinId: vector.parentCoinId as `0x${string}`,
    puzzleHash: vector.puzzleHash as `0x${string}`,
    amountMojos: 1,
    puzzleReveal: "0x01",
    solution: "0x80",
    aggregatedSignature: `0x${"11".repeat(96)}`,
    timeoutBlocks: vector.timeoutBlocks,
  };
}

function expectation(value: ChiaGamingDirectSpendV1) {
  return {
    chiaGamingRev: REVISION,
    kind: value.kind,
    spendStateNumber: value.spendStateNumber,
    amountMojos: 1,
    timeoutBlocks: 15,
  } as const;
}

describe("direct Chia Gaming spend wire", () => {
  it("accepts Rust's deterministic close, preemption, and timeout metadata", () => {
    for (const vector of Object.values(directSpendVector.spends)) {
      const spend = artifact(vector);
      expect(() => validateChiaGamingDirectSpend(spend, expectation(spend))).not.toThrow();
    }
  });

  it("rejects revision, path, sequence, amount, and timeout substitution", () => {
    const spend = artifact(directSpendVector.spends.preemptUnroll);
    expect(() =>
      validateChiaGamingDirectSpend(spend, { ...expectation(spend), chiaGamingRev: "0".repeat(40) }),
    ).toThrow(/revision/);
    expect(() =>
      validateChiaGamingDirectSpend({ ...spend, kind: "timeout-unroll" }, expectation(spend)),
    ).toThrow(/kind/);
    expect(() =>
      validateChiaGamingDirectSpend({ ...spend, spendStateNumber: 2 }, expectation(spend)),
    ).toThrow(/state number/);
    expect(() =>
      validateChiaGamingDirectSpend({ ...spend, amountMojos: 2 }, expectation(spend)),
    ).toThrow(/amount/);
    expect(() =>
      validateChiaGamingDirectSpend({ ...spend, timeoutBlocks: 15 }, expectation(spend)),
    ).toThrow(/timeout/);
  });

  it("does not pretend an application request hash is committed by the native spend", () => {
    const spend = artifact(directSpendVector.spends.channelToUnroll);
    expect(spend).not.toHaveProperty("requestHash");
    expect(spend).not.toHaveProperty("channelStateHash");
  });
});
