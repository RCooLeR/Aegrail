import assert from "node:assert/strict";
import test from "node:test";
import { createRefreshScheduler } from "../src/dashboard/controllers/refreshScheduler.ts";

test("event bursts, polls and tab changes share the same full refresh", (t) => {
  t.mock.timers.enable({ apis: ["Date", "setTimeout"], now: 0 });
  const times = [];
  const scheduler = createRefreshScheduler(() => times.push(Date.now()), 15_000);
  for (let second = 0; second < 60; second++) {
    scheduler.request(750);
    if (second % 10 === 0) scheduler.request();
    t.mock.timers.tick(1000);
  }
  assert.deepEqual(times, [15_000, 30_000, 45_000, 60_000]);
});

test("hiding or leaving the dashboard cancels pending work", (t) => {
  t.mock.timers.enable({ apis: ["Date", "setTimeout"], now: 0 });
  let count = 0;
  const scheduler = createRefreshScheduler(() => count++, 15_000);
  scheduler.request(750);
  scheduler.cancel();
  t.mock.timers.tick(30_000);
  assert.equal(count, 0);
  scheduler.request();
  assert.equal(count, 1);
  t.mock.timers.tick(30_000);
  scheduler.request(750);
  t.mock.timers.tick(749);
  assert.equal(count, 1);
  t.mock.timers.tick(1);
  assert.equal(count, 2);
});
