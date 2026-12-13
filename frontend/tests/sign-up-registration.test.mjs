/**
 * Regression tests — Task 3.1.8: functional practitioner Sign Up form.
 *
 * The form itself already existed in SignUpView; it was gated behind
 * `authConfig.registration_enabled`, which mirrors the backend's
 * `GET /api/auth/config` (fail-closed unless DFIS_ENV is a recognized
 * non-production environment AND DFIS_REGISTRATION_ENABLED is truthy).
 * These tests drive the REAL SignUpView/AuthProvider (bundled from src/)
 * inside jsdom against a stubbed fetch:
 *
 *   1. registration-enabled config displays the complete form (5 fields)
 *   2. valid submission calls the existing POST /api/auth/register API
 *      (exact payload, no role field, no Authorization header)
 *   3. invalid input is rejected without any network request
 *   4. successful submission displays the pending-approval confirmation,
 *      offers the link back to Sign In, and creates NO session/token
 *   5. duplicate submissions are prevented while a request is in flight
 *   6. AuthContext forwards registration_enabled and fails closed on errors
 *
 * (Registration-DISPLAY-disabled provisioning view is covered by
 * sign-up-link.test.mjs; backend fail-closed production behaviour is
 * covered by backend/tests/test_auth_backend.py — both are run in `npm test`
 * / pytest respectively.)
 *
 * Run: npm test   (node --test tests/*.test.mjs)
 */
import { test, before, beforeEach, after } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import esbuild from "esbuild";
import React, { act } from "react";
import { createRoot } from "react-dom/client";
import { Simulate } from "react-dom/test-utils";
import { JSDOM } from "jsdom";

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, "..");

// --- jsdom environment (before the bundle is imported) ---------------------
const dom = new JSDOM('<!doctype html><html><body></body></html>', { url: "http://localhost/" });
globalThis.window = dom.window;
globalThis.document = dom.window.document;
globalThis.HTMLElement = dom.window.HTMLElement;
globalThis.Node = dom.window.Node;
globalThis.Event = dom.window.Event;
globalThis.localStorage = dom.window.localStorage;
globalThis.sessionStorage = dom.window.sessionStorage;
globalThis.IS_REACT_ACT_ENVIRONMENT = true;

const outfile = path.join(root, "node_modules", ".cache", "dfis-test", "sign-up-registration.bundle.mjs");
let mod = null;
let fetchImpl = null;
const fetchCalls = [];
const originalFetch = globalThis.fetch;

before(async () => {
  fs.mkdirSync(path.dirname(outfile), { recursive: true });
  await esbuild.build({
    entryPoints: [path.join(here, "fixtures", "auth-views-entry.jsx")],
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
  globalThis.fetch = (url, init) => {
    fetchCalls.push({ url: String(url), init });
    if (!fetchImpl) throw new Error("fetch stub not configured for this test");
    return fetchImpl(String(url), init);
  };
});

beforeEach(() => {
  fetchCalls.length = 0;
  fetchImpl = null;
  dom.window.sessionStorage.clear();
  dom.window.localStorage.clear();
});

after(() => {
  globalThis.fetch = originalFetch;
});

// --- helpers ---------------------------------------------------------------

function authValue({ registrationEnabled, refreshAuthConfig } = {}) {
  return {
    isDemoMode: false,
    presetUsers: [],
    login: async () => ({ success: true }),
    currentUser: null,
    refreshAuthConfig: refreshAuthConfig || (() => {}),
    authConfig: {
      demo_mode: false,
      registration_enabled: registrationEnabled === undefined ? true : registrationEnabled,
    },
  };
}

async function mountSignUp({ registrationEnabled = true, onNavigate = () => {} } = {}) {
  const container = dom.window.document.createElement("div");
  dom.window.document.body.appendChild(container);
  const root$ = createRoot(container);
  await act(async () => {
    root$.render(
      React.createElement(
        mod.AuthContext.Provider,
        { value: authValue({ registrationEnabled }) },
        React.createElement(mod.SignUpView, { onNavigate })
      )
    );
  });
  return {
    container,
    unmount: async () => {
      await act(async () => root$.unmount());
      container.remove();
    },
  };
}

function findInputByLabel(container, labelPattern) {
  const label = [...container.querySelectorAll("label")].find((l) =>
    labelPattern.test(l.textContent)
  );
  if (!label) return null;
  const id = label.getAttribute("for");
  return id ? container.ownerDocument.getElementById(id) : null;
}

function requireInput(container, labelPattern) {
  const input = findInputByLabel(container, labelPattern);
  assert.ok(input, `input for ${labelPattern} must be rendered`);
  return input;
}

async function setNativeValue(input, value) {
  // Keep the DOM node's value in sync (React's value tracker bypass)…
  const setter = Object.getOwnPropertyDescriptor(
    dom.window.HTMLInputElement.prototype,
    "value"
  ).set;
  setter.call(input, value);
  // …then drive React's onChange: jsdom-dispatched "input" events are not
  // picked up by React's delegated change handling for controlled inputs,
  // so invoke the handler through React's own event system (react-dom/test-utils).
  await act(async () => {
    Simulate.change(input, { target: { value } });
  });
}

function findButtonByText(container, text) {
  return [...container.querySelectorAll("button")].find((b) =>
    b.textContent.includes(text)
  );
}

async function fillValidForm(container) {
  await setNativeValue(requireInput(container, /FULL NAME/), "  Jane Analyst  ");
  await setNativeValue(requireInput(container, /DESIRED USERNAME/), "jane.analyst");
  await setNativeValue(requireInput(container, /OFFICIAL EMAIL ADDRESS/), "Jane.Analyst@Example.COM");
  await setNativeValue(requireInput(container, /PASSWORD \(MIN 12 CHARACTERS\)/), "Str0ngPassw0rd!23");
  await setNativeValue(requireInput(container, /CONFIRM PASSWORD/), "Str0ngPassw0rd!23");
}

async function clickSubmit(container) {
  const button = findButtonByText(container, "Submit Registration Request");
  assert.ok(button, "submit button must be rendered");
  await act(async () => {
    button.click();
  });
  return button;
}

function jsonResponse(status, body) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

// ---------------------------------------------------------------------------
// 1. Registration-enabled configuration displays the actual form
// ---------------------------------------------------------------------------

test("registration-enabled configuration displays the complete Sign Up form", async () => {
  const { container, unmount } = await mountSignUp({ registrationEnabled: true });
  try {
    requireInput(container, /FULL NAME/);
    requireInput(container, /DESIRED USERNAME/);
    requireInput(container, /OFFICIAL EMAIL ADDRESS/);
    requireInput(container, /PASSWORD \(MIN 12 CHARACTERS\)/);
    requireInput(container, /CONFIRM PASSWORD/);

    assert.ok(findButtonByText(container, "Submit Registration Request"), "submit action present");
    assert.match(container.textContent, /INITIAL ROLE: VIEWER/, "restricted default role shown");
    assert.match(container.textContent, /Already have an account\?/, "link back to Sign In context");
    assert.doesNotMatch(container.textContent, /public self-registration is disabled/i, "not the disabled notice");
    assert.doesNotMatch(container.textContent, /Practitioner Account Provisioning/, "not the provisioning view");
  } finally {
    await unmount();
  }
});

// ---------------------------------------------------------------------------
// 2. Valid submission calls the existing registration API
// ---------------------------------------------------------------------------

test("valid submission calls POST /api/auth/register with the expected payload", async () => {
  fetchImpl = async () => jsonResponse(202, { message: "pending", status: "pending_approval" });
  const { container, unmount } = await mountSignUp({ registrationEnabled: true });
  try {
    await fillValidForm(container);
    await clickSubmit(container);

    assert.equal(fetchCalls.length, 1, "exactly one request");
    const call = fetchCalls[0];
    assert.equal(call.url, "/api/auth/register", "existing endpoint used");
    assert.equal(call.init.method, "POST");
    const headers = new Headers(call.init.headers);
    assert.match(headers.get("content-type") || "", /application\/json/);
    assert.equal(headers.get("authorization"), null, "registration sends no auth header");

    const body = JSON.parse(call.init.body);
    assert.equal(body.full_name, "Jane Analyst", "trimmed");
    assert.equal(body.username, "jane.analyst");
    assert.equal(body.email, "jane.analyst@example.com", "lower-cased");
    assert.equal(body.password, "Str0ngPassw0rd!23");
    assert.equal(body.password_confirm, "Str0ngPassw0rd!23");
    // No privilege fields may ever be sent by the form.
    assert.equal("role" in body, false, "no role field");
    assert.equal("is_admin" in body, false, "no admin flag");
    assert.equal("is_active" in body, false, "no activation flag");
  } finally {
    await unmount();
  }
});

// ---------------------------------------------------------------------------
// 3. Invalid input is rejected
// ---------------------------------------------------------------------------

test("invalid input is rejected without any network request", async () => {
  fetchImpl = async () => jsonResponse(202, { status: "pending_approval" });
  const { container, unmount } = await mountSignUp({ registrationEnabled: true });
  try {
    // Empty submit → field-level errors, zero requests
    await clickSubmit(container);
    assert.equal(fetchCalls.length, 0, "no request for invalid input");
    for (const message of [
      "Full name is required.",
      "Username is required.",
      "Official email address is required.",
      "Password is required.",
      "Please confirm your password.",
    ]) {
      assert.match(container.textContent, new RegExp(message.replace(/\./g, "\\.")), message);
    }

    // Mismatched passwords → rejected before any request
    await fillValidForm(container);
    await setNativeValue(requireInput(container, /CONFIRM PASSWORD/), "DifferentPassw0rd!23");
    await clickSubmit(container);
    assert.equal(fetchCalls.length, 0, "no request when passwords mismatch");
    assert.match(container.textContent, /Passwords do not match\./);
  } finally {
    await unmount();
  }
});

// ---------------------------------------------------------------------------
// 4. Successful submission → pending approval, no auto-login
// ---------------------------------------------------------------------------

test("successful submission displays pending approval and creates no session", async () => {
  fetchImpl = async (url) => {
    if (url === "/api/auth/register") {
      return jsonResponse(202, {
        message: "Your registration request has been received.",
        status: "pending_approval",
      });
    }
    throw new Error(`unexpected endpoint: ${url}`);
  };
  const navigations = [];
  const { container, unmount } = await mountSignUp({
    registrationEnabled: true,
    onNavigate: (v) => navigations.push(v),
  });
  try {
    await fillValidForm(container);
    await clickSubmit(container);

    // Pending-approval confirmation (Phase 2/4)
    assert.match(container.textContent, /Registration request submitted/);
    assert.match(container.textContent, /inactive/i, "explains accounts start inactive");
    assert.match(container.textContent, /VIEWER/, "explains the restricted default role");
    assert.match(container.textContent, /administrator must verify and activate/i);
    assert.ok(container.querySelector('[role="status"]'), "accessible live status region");
    assert.equal(
      findButtonByText(container, "Submit Registration Request"),
      undefined,
      "form no longer shown after success"
    );

    // No automatic login / session creation
    assert.equal(
      fetchCalls.filter((c) => c.url.includes("/api/auth/login")).length,
      0,
      "login endpoint never called"
    );
    assert.equal(fetchCalls.length, 1, "only the register endpoint was called");
    assert.equal(dom.window.sessionStorage.getItem("dfis_session_token"), null, "no token stored");

    // Link back to Sign In works via SPA navigation
    const backButton = [...container.querySelectorAll("button")].find((b) =>
      /sign in/i.test(b.textContent)
    );
    assert.ok(backButton, "back-to-Sign-In control present");
    await act(async () => backButton.click());
    assert.deepEqual(navigations, ["signin"], "navigates back to sign in (SPA)");
  } finally {
    await unmount();
  }
});

// ---------------------------------------------------------------------------
// 5. Duplicate submissions prevented while in flight
// ---------------------------------------------------------------------------

test("duplicate submissions are prevented while a request is in flight", async () => {
  let release = null;
  fetchImpl = () =>
    new Promise((resolve) => {
      release = () => resolve(jsonResponse(202, { status: "pending_approval" }));
    });
  const { container, unmount } = await mountSignUp({ registrationEnabled: true });
  try {
    await fillValidForm(container);
    const button = await clickSubmit(container);

    assert.equal(button.disabled, true, "submit disabled while in flight");
    await act(async () => {
      button.click(); // second click during flight
    });
    assert.equal(fetchCalls.length, 1, "still only one request");

    await act(async () => {
      release();
      await Promise.resolve();
    });
    assert.match(container.textContent, /Registration request submitted/);
    assert.equal(fetchCalls.length, 1, "no extra request after completion");
  } finally {
    await unmount();
  }
});

// ---------------------------------------------------------------------------
// 6. AuthContext forwards config and fails closed
// ---------------------------------------------------------------------------

test("AuthContext forwards registration_enabled and fails closed on config errors", async () => {
  async function readAuthConfigWith(configFetcher) {
    fetchImpl = configFetcher;
    let captured = null;
    function Probe() {
      captured = React.useContext(mod.AuthContext);
      return null;
    }
    const container = dom.window.document.createElement("div");
    dom.window.document.body.appendChild(container);
    const root$ = createRoot(container);
    await act(async () => {
      root$.render(React.createElement(mod.AuthProvider, null, React.createElement(Probe)));
    });
    await act(async () => root$.unmount());
    container.remove();
    return captured.authConfig;
  }

  // (a) the backend's enabled value reaches the app
  const enabled = await readAuthConfigWith(async (url) => {
    assert.equal(url, "/api/auth/config");
    return jsonResponse(200, { demo_mode: false, registration_enabled: true });
  });
  assert.equal(enabled.registration_enabled, true, "enabled value forwarded");

  // (b) config endpoint failure → fail closed (form stays hidden)
  const failed = await readAuthConfigWith(async () => {
    throw new Error("network down");
  });
  assert.equal(failed.registration_enabled, false, "fails closed on error");

  // (c) explicit false from the backend stays false
  const disabled = await readAuthConfigWith(async () =>
    jsonResponse(200, { demo_mode: false, registration_enabled: false })
  );
  assert.equal(disabled.registration_enabled, false, "disabled value forwarded");
});
