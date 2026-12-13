// Single bundle entry so tests import the SAME modules the app renders with
// (one shared React, one shared MUI/Emotion instance).
export { AuthContext, AuthProvider } from "../../src/auth/AuthContext.jsx";
export { default as SignInView } from "../../src/auth/SignInView.jsx";
export { default as SignUpView } from "../../src/auth/SignUpView.jsx";
