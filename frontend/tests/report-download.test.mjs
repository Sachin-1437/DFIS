/**
 * Regression tests — Task 3.1.7: authenticated case report downloads.
 *
 * The endpoint `GET /api/cases/{id}/report` requires a Bearer token; the old
 * `<Button href=... target="_blank">` navigation could never send one. These
 * tests drive the real `downloadCaseReport()` helper (bundled from src/)
 * against a stubbed `fetch` inside jsdom:
 *
 *   1. authenticated download includes the Bearer token (and exact endpoint)
 *   2. successful PDF response triggers a Blob download (filename + revoke)
 *   3. HTTP401 → existing session-expiry behavior, no download
 *   4. HTTP403 → clear permission error, no download
 *   5. server/JSON errors are NOT downloaded as PDFs
 *   6. duplicate clicks share one in-flight request (no concurrency)
 *   7. existing report wiring intact (endpoint + App source contract)
 *
 * Tooling: node:test + esbuild + jsdom (devDependency). No production deps.
 *
 * Run: npm test   (node --test tests/*.test.mjs)
 */
import { test, before, beforeEach } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import esbuild from "esbuild";
import { JSDOM } from "jsdom";

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, "..");

// --- jsdom environment (set up BEFORE the bundle is imported) --------------
const dom = new JSDOM('<!doctype html><html><body></body></html>', { url: "http://localhost/" });
globalThis.window = dom.window;
globalThis.document = dom.window.document;
globalThis.HTMLElement = dom.window.HTMLElement;
globalThis.Node = dom.window.Node;
globalThis.sessionStorage = dom.window.sessionStorage;

// jsdom implements neither object URLs nor real anchor navigation — stub both.
const createdObjectUrls = [];
const revokedObjectUrls = [];
const anchorClicks = [];
let urlSequence = 0; // monotonic — object URLs stay unique across tests
function defineUrlMethod(name, impl) {
  try {
    URL[name] = impl;
  } catch {
    Object.defineProperty(URL, name, { value: impl, configurable: true, writable: true });
  }
}
defineUrlMethod("createObjectURL", (blob) => {
  const url = `blob:dfis-test-${(urlSequence += 1)}`;
  createdObjectUrls.push({ url, blob });
  return url;
});
defineUrlMethod("revokeObjectURL", (url) => {
  revokedObjectUrls.push(url);
});
const originalAnchorClick = dom.window.HTMLAnchorElement.prototype.click;
dom.window.HTMLAnchorElement.prototype.click = function click() {
  anchorClicks.push({
    href: this.getAttribute("href"),
    download: this.download,
    inDom: Boolean(this.parentNode),
  });
};

const outfile = path.join(root, "node_modules", ".cache", "dfis-test", "report-download.bundle.mjs");
let mod = null;
let fetchImpl = null;
const originalFetch = globalThis.fetch;

before(async () => {
  fs.mkdirSync(path.dirname(outfile), { recursive: true });
  await esbuild.build({
    entryPoints: [path.join(here, "fixtures", "report-download-entry.jsx")],
    bundle: true,
    format: "esm",
    outfile,
    external: ["react", "react-dom", "react/jsx-runtime", "react/jsx-dev-runtime"],
    platform: "node",
    mainFields: ["module", "main"],
    jsx: "automatic",
    loader: { ".css": "empty" },
    logLevel: "silent",
  });
  mod = await import(`${pathToFileURL(outfile).href}?v=${Date.now()}`);
  globalThis.fetch = (...args) => {
    if (!fetchImpl) throw new Error("fetch stub not configured for this test");
    return fetchImpl(...args);
  };
});

beforeEach(async () => {
  // Flush revoke timers scheduled by the previous test before resetting the
  // recorded calls (otherwise a stale revoke lands in the next test's list).
  await new Promise((r) => setTimeout(r, 10));
  createdObjectUrls.length = 0;
  revokedObjectUrls.length = 0;
  anchorClicks.length = 0;
  fetchImpl = null;
  mod.clearStoredToken();
  mod.registerUnauthorizedHandler(null);
});

/** Response factory matching the backend's FileResponse / error shapes. */
function pdfResponse({
  status = 200,
  contentType = "application/pdf",
  disposition = 'attachment; filename="CASE-DEMO_report.pdf"',
  body = "%PDF-1.4 simulated DFIS report",
} = {}) {
  const headers = { "content-type": contentType };
  if (disposition) headers["content-disposition"] = disposition;
  return new Response(body, { status, headers });
}

function jsonResponse(status, detail) {
  return new Response(JSON.stringify({ detail }), {
    status,
    headers: { "content-type": "application/json" },
  });
}

// ---------------------------------------------------------------------------
// 1. Bearer token on the request
// ---------------------------------------------------------------------------

test("authenticated report download includes the Bearer token", async () => {
  mod.setStoredToken("session-token-abc");
  const seen = [];
  fetchImpl = async (url, init) => {
    seen.push({ url, auth: new Headers(init.headers).get("Authorization") });
    return pdfResponse();
  };

  await mod.downloadCaseReport(7);

  assert.equal(seen.length, 1, "exactly one request");
  assert.equal(seen[0].url, "/api/cases/7/report", "exact report endpoint");
  assert.equal(seen[0].auth, "Bearer session-token-abc", "Authorization header present");
  assert.doesNotMatch(seen[0].url, /token/i, "token never appears in the URL");
});

// ---------------------------------------------------------------------------
// 2. Blob download with server-provided filename
// ---------------------------------------------------------------------------

test("successful PDF response triggers a Blob download and revokes the object URL", async () => {
  mod.setStoredToken("session-token-abc");
  fetchImpl = async () => pdfResponse();

  const result = await mod.downloadCaseReport(7, { revokeDelayMs: 0 });

  assert.equal(createdObjectUrls.length, 1, "object URL created from the response blob");
  assert.match(createdObjectUrls[0].blob.type || "", /application\/pdf/);
  assert.equal(anchorClicks.length, 1, "one download click");
  assert.equal(anchorClicks[0].download, "CASE-DEMO_report.pdf", "filename from Content-Disposition");
  assert.match(anchorClicks[0].href, /^blob:/, "blob URL used for the download");
  assert.equal(anchorClicks[0].inDom, true, "anchor attached before clicking");
  assert.equal(result.filename, "CASE-DEMO_report.pdf");
  assert.match(result.contentType, /application\/pdf/);

  // Object URL is revoked only AFTER the download was initiated.
  await new Promise((r) => setTimeout(r, 15));
  assert.deepEqual(revokedObjectUrls, [anchorClicks[0].href], "revoked after initiation");

  // Filename parsing helpers
  assert.equal(
    mod.filenameFromDisposition("attachment; filename*=UTF-8''CASE%201%20report.pdf"),
    "CASE 1 report.pdf"
  );
  assert.equal(mod.filenameFromDisposition(null), null);
});

// ---------------------------------------------------------------------------
// 3. HTTP401 — session expiry via the existing handler
// ---------------------------------------------------------------------------

test("HTTP401 is handled as an authentication failure, not a download", async () => {
  mod.setStoredToken("expired-token");
  let unauthorizedCalls = 0;
  mod.registerUnauthorizedHandler(() => {
    unauthorizedCalls += 1;
  });
  fetchImpl = async () => jsonResponse(401, "Authentication required: Please provide a valid Bearer token or X-DFIS-API-Key.");

  await assert.rejects(mod.downloadCaseReport(7), (err) => {
    assert.equal(err.status, 401);
    assert.equal(err.code, "unauthorized");
    return true;
  });

  assert.equal(unauthorizedCalls, 1, "existing session-expiry handler ran");
  assert.equal(mod.getStoredToken(), null, "stale token cleared by api()");
  assert.equal(anchorClicks.length, 0, "nothing downloaded");
  assert.equal(createdObjectUrls.length, 0, "no object URL created");
  assert.match(mod.reportErrorMessage({ status: 401 }), /session has expired/i);
});

// ---------------------------------------------------------------------------
// 4. HTTP403 — clear permission error
// ---------------------------------------------------------------------------

test("HTTP403 surfaces a permission error and downloads nothing", async () => {
  mod.setStoredToken("session-token-abc");
  let unauthorizedCalls = 0;
  mod.registerUnauthorizedHandler(() => {
    unauthorizedCalls += 1;
  });
  fetchImpl = async () => jsonResponse(403, "Case access denied for this identity.");

  await assert.rejects(mod.downloadCaseReport(7), (err) => {
    assert.equal(err.status, 403);
    assert.equal(err.code, "forbidden");
    assert.equal(err.message, "Case access denied for this identity.");
    return true;
  });

  assert.equal(unauthorizedCalls, 0, "403 must NOT trigger logout");
  assert.equal(anchorClicks.length, 0, "nothing downloaded");

  const message = mod.reportErrorMessage({ status: 403, code: "forbidden" }, "CASE-DEMO");
  assert.match(message, /permission/i, "clear permission wording");
  assert.match(message, /CASE-DEMO/, "names the selected case");
});

// ---------------------------------------------------------------------------
// 5. Server errors are never saved as PDFs
// ---------------------------------------------------------------------------

test("server errors and JSON payloads are not downloaded as PDF files", async () => {
  mod.setStoredToken("session-token-abc");

  // HTTP500 → typed error, no download
  fetchImpl = async () => jsonResponse(500, "Report generation failed.");
  await assert.rejects(mod.downloadCaseReport(7), (err) => {
    assert.equal(err.status, 500);
    assert.equal(err.code, "server");
    return true;
  });
  assert.equal(anchorClicks.length, 0, "500 not downloaded");
  assert.equal(createdObjectUrls.length, 0, "no object URL for 500");

  // Unexpected200 JSON (e.g. an error envelope) → not saved as a PDF either
  fetchImpl = async () => pdfResponse({ contentType: "application/json; charset=utf-8", body: '{"detail":"boom"}' });
  await assert.rejects(mod.downloadCaseReport(7), (err) => {
    assert.equal(err.code, "unexpected");
    return true;
  });
  assert.equal(anchorClicks.length, 0, "JSON body not saved as PDF");
  assert.equal(createdObjectUrls.length, 0, "no object URL for JSON body");
});

// ---------------------------------------------------------------------------
// 6. Duplicate clicks → one request
// ---------------------------------------------------------------------------

test("duplicate clicks share a single in-flight download request", async () => {
  mod.setStoredToken("session-token-abc");
  let fetchCalls = 0;
  let release = null;
  fetchImpl = () => {
    fetchCalls += 1;
    return new Promise((resolve) => {
      release = () => resolve(pdfResponse());
    });
  };

  const first = mod.downloadCaseReport(7);
  const second = mod.downloadCaseReport(7); // double click while in progress
  assert.equal(first, second, "second click receives the same promise");
  release();
  await first;
  await second;

  assert.equal(fetchCalls, 1, "only one network request for concurrent clicks");
  assert.equal(anchorClicks.length, 1, "only one download initiated");

  // After completion a NEW download is allowed again (fresh request).
  fetchImpl = async () => {
    fetchCalls += 1;
    return pdfResponse();
  };
  const p3 = mod.downloadCaseReport(7);
  assert.notEqual(p3, first, "completed download no longer shares the old promise");
  await p3;
  assert.equal(fetchCalls, 2, "sequential downloads still work");
});

// ---------------------------------------------------------------------------
// 7. Existing report generation / wiring intact
// ---------------------------------------------------------------------------

test("report wiring intact: App uses the authenticated handler, no raw href links", () => {
  const appSrc = fs.readFileSync(path.join(root, "src", "App.jsx"), "utf8");

  // The old unauthenticated navigation is gone…
  assert.doesNotMatch(
    appSrc,
    /href=\{`\/api\/cases\/\$\{active\}\/report`\}/,
    "no raw <a href> report links remain"
  );
  // …and both buttons route through the authenticated download handler.
  const handlerUses = appSrc.match(/onClick=\{handleDownloadReport\}/g) || [];
  assert.equal(handlerUses.length, 2, "both report buttons use handleDownloadReport");
  assert.match(appSrc, /reportErrorMessage\(err, headerCase\?\.case_number\)/, "errors mapped to user messages");
  assert.match(appSrc, /<Snackbar/, "error surfaced in a Snackbar");
  assert.match(appSrc, /disabled=\{reportDownload\.loading\}/, "buttons disabled while downloading");

  // Endpoint contract unchanged (same URL the backend already serves).
  const helperSrc = fs.readFileSync(path.join(root, "src", "utils", "reportDownload.js"), "utf8");
  assert.match(helperSrc, /`\/api\/cases\/\$\{caseId\}\/report`/);
  assert.match(helperSrc, /Authorization/, "token only via header (api helper)");
});
