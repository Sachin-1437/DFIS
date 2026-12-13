// Single bundle entry so tests exercise the SAME modules the app runs with
// (one shared api() helper instance — token injection and401 handling included).
export {
  downloadCaseReport,
  reportErrorMessage,
  filenameFromDisposition,
} from "../../src/utils/reportDownload.js";
export {
  api,
  setStoredToken,
  getStoredToken,
  clearStoredToken,
  registerUnauthorizedHandler,
  TOKEN_STORAGE_KEY,
} from "../../src/utils/api.js";
