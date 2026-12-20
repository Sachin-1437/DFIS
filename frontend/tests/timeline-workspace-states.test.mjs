/**
 * Regression tests — Task 3.1.4: VISUAL EVENT TIMELINE & CORRELATION LANES
 * loading / empty / error / case-isolation rendering states.
 *
 * The component is server-rendered with explicit props (the same props App.jsx
 * passes after a case selection) and asserted on its markup:
 *
 *   - Case A → Case B transition never renders Case A's events or lanes
 *   - loading state after case selection (with the selected case identity)
 *   - empty timeline for a newly selected case
 *   - failed timeline request → error state + retry, no stale data
 *   - filtering/search behaviour preserved for the selected case
 *
 * Tooling: node:test + esbuild (Vite transitive dep) + react-dom/server —
 * no new dependencies.
 *
 * Run: npm test   (node --test tests/*.test.mjs)
 */
import { test, before } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import esbuild from "esbuild";
import { renderToStaticMarkup } from "react-dom/server";

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, "..");
const outfile = path.join(
  root,
  "node_modules",
  ".cache",
  "dfis-test",
  "timeline-workspace.bundle.mjs"
);

let renderTimelineWorkspace = null;

const caseAEvents = [
  {
    id: 1,
    case_id: 1,
    timestamp: "2026-03-12T08:57:00",
    source_type: "windows_event",
    event_type: "logon",
    artifact_type: "Logon",
    description: "STALE-CASE-A-EVENT",
    user: "CORP\\j.patel",
    action: "Logon",
    target: "WORKSTATION-14",
  },
  {
    id: 2,
    case_id: 1,
    timestamp: "2026-03-12T09:02:00",
    source_type: "browser",
    event_type: "url_visit",
    artifact_type: "Browser History",
    description: "STALE-CASE-A-EVENT-2",
    user: "j.patel",
    action: "Visit",
    target: "https://example.test",
  },
];

const caseBEvents = [
  {
    id: 10,
    case_id: 2,
    timestamp: "2026-04-01T10:00:00",
    source_type: "filesystem",
    event_type: "file_copy",
    artifact_type: "File Copy",
    description: "CASE-B-EVENT-1",
    user: "analyst",
    action: "Copy",
    target: "C:\\staging\\artifact.bin",
  },
];

before(async () => {
  fs.mkdirSync(path.dirname(outfile), { recursive: true });
  await esbuild.build({
    entryPoints: [path.join(here, "fixtures", "timeline-entry.jsx")],
    bundle: true,
    format: "esm",
    outfile,
    // Keep React external so bundle and test share ONE React instance; MUI and
    // Emotion are bundled (their ESM builds use directory imports Node cannot
    // resolve) — the entry supplies the SSR-required Emotion cache from that
    // same bundled instance.
    external: ["react", "react-dom", "react/jsx-runtime", "react/jsx-dev-runtime"],
    // Node platform: Emotion must resolve its isomorphic (SSR-safe) build —
    // its browser build touches `document` at createCache() time.
    platform: "node",
    mainFields: ["module", "main"],
    jsx: "automatic",
    loader: { ".css": "empty" },
    logLevel: "silent",
  });
  const mod = await import(`${pathToFileURL(outfile).href}?v=${Date.now()}`);
  renderTimelineWorkspace = mod.renderTimelineWorkspace;
});

/** Render TimelineWorkspace with App.jsx's prop contract. */
function render(props = {}) {
  const defaults = {
    timeline: [],
    filteredTimeline: [],
    caseId: 2,
    caseNumber: "CASE-B",
    status: "ready",
    errorMessage: null,
    onRetry: () => {},
    search: "",
    setSearch: () => {},
    sourceFilter: "all",
    setSourceFilter: () => {},
    selectedEvent: null,
    setSelectedEvent: () => {},
    handleSelectEvent: () => {},
    tlRef: { current: null },
    tlInst: { current: null },
    tableContainerRef: { current: null },
    onOpenAcquire: () => {},
    onUploadFile: () => {},
    onOpenInspector: () => {},
  };
  // The entry wraps the component in Emotion's CacheProvider (MUI SSR needs an
  // explicit cache — emotion's implicit default only exists in browsers).
  return renderToStaticMarkup(renderTimelineWorkspace({ ...defaults, ...props }));
}

test("Case A → Case B: stale Case A events are never rendered for Case B", () => {
  // Even if the parent were to pass Case A's events while Case B is selected,
  // the component must not display them (defense in depth).
  const html = render({
    status: "ready",
    timeline: caseAEvents,
    filteredTimeline: caseAEvents,
    caseId: 2,
    caseNumber: "CASE-B",
  });

  assert.doesNotMatch(html, /STALE-CASE-A-EVENT/, "Case A events must not render");
  assert.doesNotMatch(html, /timeline-row-1"/, "Case A rows must not render");
  assert.match(html, /No timeline events for/, "empty state for the newly selected case");
  assert.match(html, /CASE-B/, "the selected case identity is displayed");
  assert.match(html, /All \(0\)/, "event counts must not include the previous case");
});

test("loading state after case selection: selected case identity, no stale rows", () => {
  const html = render({
    status: "loading",
    timeline: caseAEvents,
    filteredTimeline: caseAEvents,
    caseId: 2,
    caseNumber: "CASE-B",
  });

  assert.match(html, /data-testid="timeline-state-overlay"/, "state overlay visible while loading");
  assert.match(html, /Loading timeline for/, "loading indicator text");
  assert.match(html, /CASE-B/, "loading names the SELECTED case");
  assert.match(html, /events have been cleared/, "explicit isolation notice");
  assert.doesNotMatch(html, /STALE-CASE-A-EVENT/, "no stale rows while loading");
  assert.doesNotMatch(html, /timeline-row-/, "no event rows while loading");
});

test("Case B timeline renders when its data is ready", () => {
  const html = render({
    status: "ready",
    timeline: caseBEvents,
    filteredTimeline: caseBEvents,
    caseId: 2,
    caseNumber: "CASE-B",
  });

  assert.match(html, /CASE-B-EVENT-1/, "Case B event visible");
  assert.match(html, /id="timeline-row-10"/, "Case B row rendered");
  assert.doesNotMatch(html, /data-testid="timeline-state-overlay"/, "no state overlay when events exist");
  assert.doesNotMatch(html, /STALE-CASE-A-EVENT/, "no Case A leakage");
  assert.match(html, /All \(1\)/, "counts reflect Case B only");
});

test("empty Case B shows an empty state, not Case A's events", () => {
  const html = render({ status: "ready", timeline: [], filteredTimeline: [], caseId: 2, caseNumber: "CASE-B" });

  assert.match(html, /data-testid="timeline-state-overlay"/, "empty state overlay shown");
  assert.match(html, /No timeline events for/, "empty state text");
  assert.match(html, /CASE-B/, "empty state names the selected case");
  assert.doesNotMatch(html, /STALE-CASE-A-EVENT/, "no stale events in empty state");
  assert.match(html, /No timeline events recorded for/, "event log row shows the empty state");
});

test("failed timeline request shows an error state with retry, never stale data", () => {
  const html = render({
    status: "error",
    errorMessage: "Timeline request failed (HTTP 500).",
    timeline: caseAEvents,
    filteredTimeline: caseAEvents,
    caseId: 2,
    caseNumber: "CASE-B",
  });

  assert.match(html, /Timeline unavailable for/, "error heading");
  assert.match(html, /Timeline request failed \(HTTP 500\)\./, "error detail surfaced");
  assert.match(html, /data-testid="timeline-retry"/, "retry action offered");
  assert.doesNotMatch(html, /STALE-CASE-A-EVENT/, "error state never falls back to previous case data");
  const emptyRow = html.match(/<tr[^>]*data-testid="timeline-empty-row"[\s\S]*?<\/tr>/)?.[0] || "";
  assert.match(emptyRow, /Timeline request failed \(HTTP 500\)\./, "event log row shows the error");
});

test("filtering and search behaviour is preserved for the selected case", () => {
  // Selected case HAS events, but the active search/filter excludes them all.
  const html = render({
    status: "ready",
    timeline: caseBEvents,
    filteredTimeline: [],
    caseId: 2,
    caseNumber: "CASE-B",
  });

  assert.match(html, /No events match the current search or source filter./, "filtered-empty message");
  assert.doesNotMatch(html, /data-testid="timeline-state-overlay"/, "not an empty-case state when events exist");
  assert.match(html, /All \(1\)/, "unfiltered count still reflects Case B");
});
