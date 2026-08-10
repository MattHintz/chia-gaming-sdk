import type { Hash256 } from "./types";

export type ChiaGamingDirectSpendKindV1 =
  | "channel-to-unroll"
  | "preempt-unroll"
  | "timeout-unroll";

/**
 * Portable full-node spend material produced by a pinned Chia Gaming adapter.
 * The SDK validates this wire record; it never constructs channel conditions.
 */
export interface ChiaGamingDirectSpendV1 {
  type: "MaterializedChiaSpendV1";
  version: 1;
  chiaGamingRev: string;
  kind: ChiaGamingDirectSpendKindV1;
  spendStateNumber: number;
  unrollConditionsHash: Hash256;
  coinId: Hash256;
  parentCoinId: Hash256;
  puzzleHash: Hash256;
  amountMojos: number;
  puzzleReveal: string;
  solution: string;
  aggregatedSignature: string;
  timeoutBlocks: number | null;
}

export interface ChiaGamingDirectSpendExpectationV1 {
  chiaGamingRev: string;
  kind: ChiaGamingDirectSpendKindV1;
  spendStateNumber: number;
  amountMojos: number;
  timeoutBlocks: number;
}

const HASH_256 = /^0x[0-9a-f]{64}$/u;
const REVISION = /^[0-9a-f]{40}$/u;

function isHexBytes(value: unknown, byteLength?: number): value is string {
  if (typeof value !== "string" || !/^0x(?:[0-9a-f]{2})+$/u.test(value)) return false;
  return byteLength === undefined || value.length === 2 + byteLength * 2;
}

/** Fail closed before a player or watchtower forwards Rust's artifact to a full node. */
export function validateChiaGamingDirectSpend(
  spend: ChiaGamingDirectSpendV1,
  expected: ChiaGamingDirectSpendExpectationV1,
): void {
  if (spend.type !== "MaterializedChiaSpendV1" || spend.version !== 1) {
    throw new Error("unsupported materialized Chia spend version");
  }
  if (!REVISION.test(expected.chiaGamingRev) || spend.chiaGamingRev !== expected.chiaGamingRev) {
    throw new Error("materialized Chia spend revision mismatch");
  }
  if (spend.kind !== expected.kind) throw new Error("materialized Chia spend kind mismatch");
  if (
    !Number.isSafeInteger(expected.spendStateNumber) ||
    expected.spendStateNumber < 0 ||
    spend.spendStateNumber !== expected.spendStateNumber
  ) {
    throw new Error("materialized Chia spend state number mismatch");
  }
  if (
    !Number.isSafeInteger(expected.amountMojos) ||
    expected.amountMojos < 0 ||
    spend.amountMojos !== expected.amountMojos
  ) {
    throw new Error("materialized Chia spend amount mismatch");
  }
  for (const hash of [spend.unrollConditionsHash, spend.coinId, spend.parentCoinId, spend.puzzleHash]) {
    if (!HASH_256.test(hash)) throw new Error("materialized Chia spend hash is malformed");
  }
  if (
    !isHexBytes(spend.puzzleReveal) ||
    !isHexBytes(spend.solution) ||
    !isHexBytes(spend.aggregatedSignature, 96)
  ) {
    throw new Error("materialized Chia spend encoding is malformed");
  }
  const expectedTimeout = expected.kind === "timeout-unroll" ? expected.timeoutBlocks : null;
  if (
    !Number.isSafeInteger(expected.timeoutBlocks) ||
    expected.timeoutBlocks <= 0 ||
    spend.timeoutBlocks !== expectedTimeout
  ) {
    throw new Error("materialized Chia spend timeout mismatch");
  }
}
