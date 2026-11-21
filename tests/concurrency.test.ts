import { describe, it } from "node:test";
import assert from "node:assert/strict";

import { mapWithConcurrency } from "../src/concurrency.ts";

const delay = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

describe("bounded concurrency", () => {
  it("returns results in input order even when tasks finish out of order", async () => {
    const results = await mapWithConcurrency([30, 5, 15], 2, async (ms) => {
      await delay(ms);
      return ms;
    });
    assert.deepStrictEqual(results, [30, 5, 15]);
  });

  it("never runs more than the requested number of tasks", async () => {
    let inFlight = 0;
    let peak = 0;
    await mapWithConcurrency(Array.from({ length: 10 }, (_, index) => index), 3, async (value) => {
      inFlight += 1;
      peak = Math.max(peak, inFlight);
      await delay(5);
      inFlight -= 1;
      return value;
    });
    assert.strictEqual(peak, 3);
  });

  it("handles an empty input", async () => {
    assert.deepStrictEqual(await mapWithConcurrency([], 4, async () => 1), []);
  });

  it("propagates a failure without waiting for every later item", async () => {
    let started = 0;
    await assert.rejects(
      mapWithConcurrency([1, 2, 3, 4, 5], 2, async (value) => {
        started += 1;
        if (value === 2) throw new Error("boom");
        await delay(10);
        return value;
      }),
      /boom/,
    );
    assert.ok(started < 5);
  });
});