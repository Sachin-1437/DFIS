/**
 * Regression tests — Task 3.1.3: Home page authentication status & sign-in navigation.
 *
 * Root cause under test: Home.jsx must render its header navigation FROM the
 * shared AuthContext value (validated auth state), so it re-renders on login,
 * logout, session restore and 401 invalidation — never from a hard-coded flag
 * or from the mere presence of a token.
 *
 * Tooling (no new dependencies):
 *   - node:test            (Node.js built-in test runner)
 *   - esbuild              (transitive dependency of vite, used to transform JSX)
 *   - react-dom/server     (server-renders the component tree for assertions)
 *
 * Run: npm test   (alias for `node --test tests/`)
 */
import { test, before } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import esbuild from "esbuild";
import React from "react";
import { renderToStaticMarkup } from "react-dom/server";

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, "..");
const outfile = path.join(
  root,
  "node_modules",
  ".cache",
  "dfis-test",
  "home-auth-nav.bundle.mjs"
);

let Home = null;
let AuthContext = null;

/** Signed-out context value (what AuthProvider exposes after logout / failed restore). */
const SIGNED_OUT = {
  token: null,
  currentUser: null,
  isAuthenticated: false,
  isLoading: false,
  login: async () => ({ success: false, error: "not under test" }),
  logout: async () => {},
  refreshUser: async () => {},
  can: () => false,
  hasCaseAccess: () => false,
};

/** Authenticated context value (what AuthProvider exposes after a validated login). */
const SIGNED_IN = {
  ...SIGNED_OUT,
  token: "validated-session-token",
  isAuthenticated: true,
  currentUser: {
    id: 7,
    username: "examiner01",
    name: "A. Rao",
    full_name: "A. Rao",
    email: "examiner01@dfis.local",
    role: "EXAMINER",
    raw_role: "examiner",
    status: "ACTIVE",
    badge: "Lead Forensic Examiner",
    avatar: "R",
    assignedCases: ["CASE-DEMO"],
    permissions: { canCreateCase: true, canAcquire: true },
  },
};

before(async () => {
  fs.mkdirSync(path.dirname(outfile), { recursive: true });
  await esbuild.build({
    entryPoints: [path.join(here, "fixtures", "home-entry.jsx")],
    bundle: true,
    format: "esm",
    outfile,
    // Keep React external so the bundle and this test file share ONE React
    // instance (otherwise hooks break with "invalid hook call").
    external: ["react", "react-dom", "react/jsx-runtime", "react/jsx-dev-runtime"],
    jsx: "automatic",
    loader: { ".css": "empty" },
    logLevel: "silent",
  });
  const mod = await import(`${pathToFileURL(outfile).href}?v=${Date.now()}`);
  Home = mod.Home;
  AuthContext = mod.AuthContext;
});

function renderHome(contextValue) {
  return renderToStaticMarkup(
    React.createElement(
      AuthContext.Provider,
      { value: contextValue },
      React.createElement(Home, { onNavigate: () => {} })
    )
  );
}

test("signed out: home page shows the Sign in option and no identity", () => {
  const html = renderHome(SIGNED_OUT);

  assert.match(html, /class="header-signin"/, "Sign in action must be rendered");
  assert.match(html, />Sign in</, "Sign in label must be visible");
  assert.doesNotMatch(html, /header-session/, "no signed-in indicator while signed out");
  assert.doesNotMatch(html, /header-signout/, "no sign-out action while signed out");
  assert.doesNotMatch(html, /Signed in/, "no authenticated-state label while signed out");
});

test("authenticated: Sign in option is replaced by a visible signed-in indicator", () => {
  const html = renderHome(SIGNED_IN);

  assert.doesNotMatch(html, /header-signin/, "Sign in must not be visible when authenticated");
  assert.doesNotMatch(html, />Sign in</, "Sign in label must not be visible when authenticated");

  assert.match(html, /data-testid="home-session-indicator"/, "session indicator must render");
  assert.match(html, /class="header-session"/, "session indicator container must render");
  assert.match(html, />Signed in</, "authenticated-state label must be visible");
  assert.match(html, />A\. Rao</, "display name must be visible");
  assert.match(html, /EXAMINER/, "role badge must be visible");
  assert.match(html, /class="header-signout"/, "sign-out action must be available");
});

test("authentication is derived from validated state, not from token presence alone", () => {
  // A stored/validated token WITHOUT a validated user (e.g. restore in flight or
  // failed /api/auth/me) must NOT be presented as signed in.
  const html = renderHome({ ...SIGNED_OUT, token: "unvalidated-token", currentUser: null });

  assert.match(html, /class="header-signin"/, "Sign in must be shown without a validated user");
  assert.doesNotMatch(html, /header-session/, "no signed-in indicator without a validated user");
  assert.doesNotMatch(html, /Signed in/, "no authenticated-state label without a validated user");
});

test("logout: signed-out UI is restored and stale identity is cleared", () => {
  // Same component tree rendered after the context transitions authenticated -> signed out
  // (what AuthProvider does on logout / 401 invalidation): no manual reload involved.
  const signedInHtml = renderHome(SIGNED_IN);
  const afterLogoutHtml = renderHome(SIGNED_OUT);

  assert.match(signedInHtml, /A\. Rao/, "precondition: identity displayed while signed in");

  assert.match(afterLogoutHtml, /class="header-signin"/, "Sign in restored after logout");
  assert.doesNotMatch(afterLogoutHtml, /header-session/, "indicator removed after logout");
  assert.doesNotMatch(afterLogoutHtml, /A\. Rao/, "stale display name cleared after logout");
  assert.doesNotMatch(afterLogoutHtml, /EXAMINER/, "stale role cleared after logout");
});

test("signed-in indicator falls back to username when no display name exists", () => {
  const html = renderHome({
    ...SIGNED_IN,
    currentUser: { ...SIGNED_IN.currentUser, name: "", full_name: "" },
  });

  assert.match(html, /class="header-session"/, "indicator still rendered");
  assert.match(html, />examiner01</, "username shown as identity label");
  assert.doesNotMatch(html, /header-signin/, "Sign in still hidden");
});
