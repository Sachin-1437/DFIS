/**
 * Regression tests — Task 3.1.5: Sign-in page "Sign Up" link.
 *
 * Covers:
 *   - Sign Up link visibility (label always "Sign Up", never
 *     "Account Provisioning Info" / "Register New Account")
 *   - Navigation to the existing registration screen
 *     (`onNavigate("signup")` → App routes currentView "signup" to SignUpView,
 *     SPA state change — no full-page reload)
 *   - Registration-disabled configuration stays respected
 *     (SignUpView renders the informational provisioning view, not the form)
 *   - Sign-in form itself still renders
 *
 * Tooling: node:test + esbuild (Vite transitive dep) + react-dom/server for
 * markup assertions + react-dom/client + jsdom (devDependency) for a real
 * click-through of the Sign Up link. No new production dependencies.
 *
 * Run: npm test   (node --test tests/*.test.mjs)
 */
import { test, before } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import esbuild from "esbuild";
import React, { act } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { createRoot } from "react-dom/client";
import { JSDOM } from "jsdom";

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, "..");

// --- Minimal DOM for client-side rendering/clicks -------------------------
// Set up BEFORE the component bundle is imported (emotion/MUI read
// `document`/`window` at module scope in browser-flavoured builds).
const dom = new JSDOM('<!doctype html><html><body></body></html>', { url: "http://localhost/" });
globalThis.window = dom.window;
globalThis.document = dom.window.document;
globalThis.HTMLElement = dom.window.HTMLElement;
globalThis.Node = dom.window.Node;
globalThis.Event = dom.window.Event;
globalThis.MouseEvent = dom.window.MouseEvent;
globalThis.IS_REACT_ACT_ENVIRONMENT = true;

const outfile = path.join(root, "node_modules", ".cache", "dfis-test", "auth-views.bundle.mjs");

let SignInView = null;
let SignUpView = null;
let AuthContext = null;

before(async () => {
  fs.mkdirSync(path.dirname(outfile), { recursive: true });
  await esbuild.build({
    entryPoints: [path.join(here, "fixtures", "auth-views-entry.jsx")],
    bundle: true,
    format: "esm",
    outfile,
    // Keep React external so bundle and test share ONE React instance; MUI and
    // Emotion are bundled (their ESM builds use directory imports Node cannot
    // resolve). platform "node" picks Emotion's SSR-safe build, which also
    // works against the jsdom document set up above.
    external: ["react", "react-dom", "react/jsx-runtime", "react/jsx-dev-runtime"],
    platform: "node",
    mainFields: ["module", "main"],
    jsx: "automatic",
    loader: { ".css": "empty" },
    logLevel: "silent",
  });
  const mod = await import(`${pathToFileURL(outfile).href}?v=${Date.now()}`);
  SignInView = mod.SignInView;
  SignUpView = mod.SignUpView;
  AuthContext = mod.AuthContext;
});

/** AuthContext value matching AuthContext.jsx's public shape. */
function authValue({ registrationEnabled } = {}) {
  return {
    isDemoMode: false,
    presetUsers: [],
    login: async () => ({ success: true }),
    currentUser: null,
    refreshAuthConfig: () => {},
    authConfig: {
      demo_mode: false,
      registration_enabled: registrationEnabled === undefined ? false : registrationEnabled,
    },
  };
}

function renderSignIn(onNavigate = () => {}, { registrationEnabled } = {}) {
  return renderToStaticMarkup(
    React.createElement(
      AuthContext.Provider,
      { value: authValue({ registrationEnabled }) },
      React.createElement(SignInView, { onNavigate })
    )
  );
}

function renderSignUp({ registrationEnabled } = {}) {
  return renderToStaticMarkup(
    React.createElement(
      AuthContext.Provider,
      { value: authValue({ registrationEnabled }) },
      React.createElement(SignUpView, { onNavigate: () => {} })
    )
  );
}

/** Mount SignInView into a fresh jsdom container (client render, real events). */
async function mountSignIn(onNavigate, { registrationEnabled } = {}) {
  const container = dom.window.document.createElement("div");
  dom.window.document.body.appendChild(container);
  const root$ = createRoot(container);
  await act(async () => {
    root$.render(
      React.createElement(
        AuthContext.Provider,
        { value: authValue({ registrationEnabled }) },
        React.createElement(SignInView, { onNavigate })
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

function findButtonByText(container, text) {
  return [...container.querySelectorAll("button")].find(
    (b) => b.textContent.trim() === text
  );
}

// ---------------------------------------------------------------------------
// 1. Sign Up link visibility
// ---------------------------------------------------------------------------

test("sign-in page shows a Sign Up link, never the Account Provisioning Info link", () => {
  const html = renderSignIn();

  assert.match(html, /Need an account\?/, "account prompt preserved");
  assert.match(html, /Sign Up/, "Sign Up link visible");
  assert.doesNotMatch(html, /Account Provisioning Info/, "old provisioning label gone");
  assert.doesNotMatch(html, /Register New Account/, "old enabled-state label gone");
  assert.match(html, /Sign In to Workstation/, "sign-in submit button unaffected");
});

test("Sign Up label does not depend on the registration configuration", () => {
  const enabled = renderSignIn(() => {}, { registrationEnabled: true });
  const disabled = renderSignIn(() => {}, { registrationEnabled: false });

  for (const html of [enabled, disabled]) {
    assert.match(html, /Sign Up/, "Sign Up shown in both configurations");
    assert.doesNotMatch(html, /Account Provisioning Info/);
  }
});

// ---------------------------------------------------------------------------
// 2. Navigation to the registration screen (real click, jsdom)
// ---------------------------------------------------------------------------

test("clicking Sign Up navigates to the registration screen without a page reload", async () => {
  const navigations = [];
  const { container, unmount } = await mountSignIn((view) => navigations.push(view), {
    registrationEnabled: false, // current deployment: registration disabled
  });

  try {
    const hrefBefore = dom.window.location.href;
    const signUpButton = findButtonByText(container, "Sign Up");
    assert.ok(signUpButton, "Sign Up button must be rendered");

    await act(async () => {
      signUpButton.click();
    });

    assert.deepEqual(navigations, ["signup"], 'navigates to the "signup" view');
    assert.equal(
      dom.window.location.href,
      hrefBefore,
      "SPA navigation — no full-page reload or URL change"
    );
  } finally {
    await unmount();
  }
});

test("App routes the signup view to the existing SignUpView (navigation contract)", () => {
  const appSrc = fs.readFileSync(path.join(root, "src", "App.jsx"), "utf8");
  const signInSrc = fs.readFileSync(path.join(root, "src", "auth", "SignInView.jsx"), "utf8");

  // SignInView asks the router for the signup view…
  assert.match(signInSrc, /onNavigate\("signup"\)/, "link calls onNavigate(\"signup\")");
  // …and App renders the EXISTING SignUpView for that view (no second flow).
  assert.match(
    appSrc,
    /currentView === "signup"[\s\S]{0,120}?<SignUpView/,
    "currentView \"signup\" renders SignUpView"
  );
  assert.match(
    appSrc,
    /<SignInView onNavigate=\{setCurrentView\} \/>/,
    "SignInView receives the SPA navigation function (no window.location)"
  );
});

// ---------------------------------------------------------------------------
// 3. Registration-disabled configuration remains respected
// ---------------------------------------------------------------------------

test("registration disabled: Sign Up opens the provisioning view, not a registration form", async () => {
  const navigations = [];
  const { container, unmount } = await mountSignIn((view) => navigations.push(view), {
    registrationEnabled: false,
  });

  try {
    const signUpButton = findButtonByText(container, "Sign Up");
    assert.ok(signUpButton, "Sign Up stays visible while registration is disabled");
    await act(async () => signUpButton.click());
    assert.deepEqual(navigations, ["signup"], "still navigates to the gated signup view");

    // The destination itself gates on configuration:
    const html = renderSignUp({ registrationEnabled: false });
    assert.match(html, /public self-registration is disabled in this environment/);
    assert.match(html, /Practitioner Account Provisioning/, "informational provisioning view");
    assert.doesNotMatch(html, /type="password"/, "no registration form fields exposed");
    assert.doesNotMatch(html, /Submit Registration Request/, "no registration submit action");
  } finally {
    await unmount();
  }
});

test("registration enabled: the existing registration form is reachable", () => {
  const html = renderSignUp({ registrationEnabled: true });

  assert.match(html, /Practitioner Registration/, "registration form rendered");
  assert.match(html, /type="password"/, "form fields present");
  assert.match(html, /Submit Registration Request/, "submit action present");
  assert.doesNotMatch(html, /public self-registration is disabled/, "no disabled notice");
});
