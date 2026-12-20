// Single bundle entry so tests import the SAME AuthContext instance that
// Home.jsx consumes (bundling both together guarantees one context object).
export { AuthContext, AuthProvider, useAuth } from "../../src/auth/AuthContext.jsx";
export { default as Home } from "../../src/Home.jsx";
