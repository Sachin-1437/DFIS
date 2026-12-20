/**
 * Case-isolation helpers for the forensic event timeline.
 *
 * A digital forensic timeline must never display events that belong to a
 * different case — not even transiently while a newly selected case is still
 * loading. These helpers provide the two guarantees the workspace relies on:
 *
 *  1. Attribution  — `filterTimelineForCase` keeps only events whose payload
 *     identifies them as belonging to the requested case.
 *  2. Sequencing   — `createLoadSequencer` makes asynchronous case loads
 *     first-wins-last, so a slow response for a previously selected case can
 *     never overwrite the case the user selected afterwards, and nothing can
 *     write state after the consumer has been disposed (unmounted).
 *
 * Both helpers are framework-agnostic and side-effect free (except the
 * sequencer's internal counters) so they can be unit tested directly.
 */

/**
 * Does a single timeline event belong to `caseId`?
 *
 * Backend payloads produced by `_art_to_dict` always carry `case_id`. Events
 * that carry NO case identity are retained (they cannot be attributed to a
 * different case, and dropping them would silently lose forensic records);
 * events that carry a DIFFERENT case id are always rejected.
 *
 * @param {object|null|undefined} event timeline event
 * @param {number|string|null} caseId selected case id
 * @returns {boolean}
 */
export function belongsToCase(event, caseId) {
  if (!event) return false;
  if (caseId === null || caseId === undefined || caseId === "") return true;
  const eventCaseId = event.case_id;
  if (eventCaseId === null || eventCaseId === undefined || eventCaseId === "") return true;
  return Number(eventCaseId) === Number(caseId);
}

/**
 * Filter a timeline array down to the events of a single case.
 *
 * @param {unknown} events candidate events (array or anything else)
 * @param {number|string|null} caseId selected case id
 * @returns {object[]} events attributed to `caseId` (always an array)
 */
export function filterTimelineForCase(events, caseId) {
  if (!Array.isArray(events)) return [];
  return events.filter((event) => belongsToCase(event, caseId));
}

/**
 * Monotonic request sequencer for case-scoped asynchronous loads.
 *
 * Usage:
 *   const token = seq.begin();          // start load (supersedes older loads)
 *   ...await work...
 *   if (!seq.isCurrent(token)) return;  // a newer load started → discard result
 *
 * `invalidate()` supersedes in-flight loads without disposing the sequencer;
 * `dispose()` (component unmount) permanently invalidates every token so no
 * late response can trigger a state update after teardown.
 *
 * @returns {{begin: () => number, isCurrent: (token: number) => boolean,
 *            invalidate: () => void, dispose: () => void}}
 */
export function createLoadSequencer() {
  let current = 0;
  let disposed = false;

  return {
    begin() {
      if (disposed) return -1;
      current += 1;
      return current;
    },
    isCurrent(token) {
      return !disposed && typeof token === "number" && token === current;
    },
    invalidate() {
      current += 1;
    },
    dispose() {
      disposed = true;
      current += 1;
    },
  };
}
