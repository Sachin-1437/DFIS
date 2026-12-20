/**
 * Regression tests — Task 3.1.4: case isolation & race protection for the
 * forensic event timeline (pure helpers, no DOM required).
 *
 * Covers:
 *   - Case A → Case B transition (cross-case events are never attributed to B)
 *   - Out-of-order asynchronous responses (late Case A response discarded)
 *   - Component unmount during an outstanding request (disposed sequencer)
 *
 * Run: npm test   (node --test tests/*.test.mjs)
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  belongsToCase,
  filterTimelineForCase,
  createLoadSequencer,
} from "../src/utils/caseTimeline.js";

const caseAEvents = [
  { id: 1, case_id: 1, timestamp: "2026-03-12T08:57:00", event_type: "logon", description: "MARKER-A-1" },
  { id: 2, case_id: 1, timestamp: "2026-03-12T09:02:00", event_type: "url_visit", description: "MARKER-A-2" },
];

const caseBEvents = [
  { id: 10, case_id: 2, timestamp: "2026-04-01T10:00:00", event_type: "usb_connect", description: "MARKER-B-1" },
  { id: 11, case_id: 2, timestamp: "2026-04-01T10:05:00", event_type: "file_copy", description: "MARKER-B-2" },
];

test("Case A → Case B: only events attributed to the selected case are kept", () => {
  const forB = filterTimelineForCase([...caseAEvents, ...caseBEvents], 2);
  assert.deepEqual(
    forB.map((e) => e.description),
    ["MARKER-B-1", "MARKER-B-2"],
    "Case A events must not be attributed to Case B"
  );

  const forA = filterTimelineForCase([...caseAEvents, ...caseBEvents], 1);
  assert.deepEqual(
    forA.map((e) => e.description),
    ["MARKER-A-1", "MARKER-A-2"],
    "Case B events must not be attributed to Case A"
  );

  // Switching back to a previously selected case returns exactly its events.
  const backToA = filterTimelineForCase(caseAEvents, 1);
  assert.equal(backToA.length, 2);
});

test("a newly selected case never inherits the previous case's events", () => {
  // Simulates the state left behind by Case A while Case B is selected.
  const stale = filterTimelineForCase(caseAEvents, 2);
  assert.equal(stale.length, 0, "stale Case A timeline must render as empty");
});

test("events without case identity are retained (cannot be misattributed)", () => {
  const unattributed = [{ id: 99, description: "no case_id in payload" }];
  assert.equal(filterTimelineForCase(unattributed, 2).length, 1);
  assert.equal(belongsToCase(unattributed[0], 2), true);
});

test("tolerates malformed payloads", () => {
  assert.deepEqual(filterTimelineForCase(null, 1), []);
  assert.deepEqual(filterTimelineForCase(undefined, 1), []);
  assert.deepEqual(filterTimelineForCase("not-an-array", 1), []);
  assert.equal(belongsToCase(null, 1), false);
  // No case selected → everything is accepted (nothing can be misattributed).
  assert.equal(belongsToCase(caseAEvents[0], null), true);
  // Numeric string ids compare equal to numeric ids.
  assert.equal(belongsToCase({ case_id: "2" }, 2), true);
  assert.equal(belongsToCase({ case_id: "1" }, 2), false);
});

test("out-of-order responses: a late Case A response cannot overwrite Case B", () => {
  const seq = createLoadSequencer();

  // User selects Case A → request starts.
  const tokenA = seq.begin();
  assert.equal(seq.isCurrent(tokenA), true);

  // User selects Case B before A responds → B's request supersedes A's.
  const tokenB = seq.begin();
  assert.equal(seq.isCurrent(tokenA), false, "stale Case A response must be discarded");
  assert.equal(seq.isCurrent(tokenB), true, "Case B response must be applied");

  // Case A's response arrives last → still discarded.
  assert.equal(seq.isCurrent(tokenA), false);
});

test("invalidate() supersedes any in-flight request", () => {
  const seq = createLoadSequencer();
  const token = seq.begin();
  seq.invalidate();
  assert.equal(seq.isCurrent(token), false);
});

test("unmount during an outstanding request: disposed sequencer rejects late writes", () => {
  const seq = createLoadSequencer();
  const inflight = seq.begin();

  seq.dispose(); // component unmount cleanup

  assert.equal(seq.isCurrent(inflight), false, "no state update may happen after unmount");
  assert.equal(seq.begin(), -1, "no new load may start after unmount");
  assert.equal(seq.isCurrent(seq.begin()), false);
});
