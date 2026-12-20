/**
 * Authenticated case-report download flow (fetch → Bearer → Blob → object URL).
 *
 * The report endpoint `GET /api/cases/{id}/report` requires an
 * `Authorization: Bearer <token>` (or `X-DFIS-API-Key`) header plus
 * case-level RBAC. A plain `<a href>` / `target="_blank"` navigation can
 * NEVER carry a request header, so raw links always received the backend's
 * 401 JSON body. This module performs the download through the established
 * `api()` helper (which injects the session token from sessionStorage and
 * runs the registered401 session-expiry handler) and saves the binary PDF
 * via a Blob object URL.
 *
 * Security posture (unchanged from the backend's perspective):
 *   - token travels ONLY in the Authorization header (never in the URL),
 *   - token storage stays in the existing sessionStorage-based helper,
 *   - error bodies (4xx/5xx JSON) are surfaced, never saved as a PDF.
 */
import { api } from "./api.js";

/** Module-level in-flight guard: duplicate clicks share ONE request. */
let inFlight = null;

/**
 * Extract the download filename from a Content-Disposition header.
 * Supports `filename="..."`, `filename*=UTF-8''...` and unquoted forms.
 *
 * @param {string|null} header raw Content-Disposition value
 * @returns {string|null}
 */
export function filenameFromDisposition(header) {
  if (!header || typeof header !== "string") return null;
  const star = /filename\*\s*=\s*UTF-8''([^;]+)/i.exec(header);
  if (star) {
    try {
      return decodeURIComponent(star[1].trim());
    } catch {
      /* fall through to plain filename */
    }
  }
  const plain = /filename\s*=\s*("?)([^";]+)\1/i.exec(header);
  if (plain) return plain[2].trim();
  return null;
}

/** Classify a rejected `api()` response/error into a typed download error. */
async function normalizeReportError(e) {
  if (e && typeof e.status === "number" && typeof e.json === "function") {
    let detail = null;
    try {
      const data = await e.json();
      detail = data && typeof data.detail === "string" ? data.detail : null;
    } catch {
      /* body was not JSON — use the status-based message */
    }
    const err = new Error(detail || `Report request failed (HTTP ${e.status}).`);
    err.status = e.status;
    err.code = e.status === 401 ? "unauthorized" : e.status === 403 ? "forbidden" : "server";
    return err;
  }
  const err = new Error((e && e.message) || "Network error while requesting the report.");
  err.status = 0;
  err.code = "network";
  return err;
}

/**
 * Download the PDF report for `caseId` as an authenticated user.
 *
 * @param {number|string} caseId selected case id
 * @param {{revokeDelayMs?: number}} [options] revoke delay (0 in tests)
 * @returns {Promise<{filename: string, size: number, contentType: string}>}
 * @throws typed error with `status` and `code`
 *         (`unauthorized` | `forbidden` | `server` | `unexpected` | `network`)
 */
export function downloadCaseReport(caseId, options = {}) {
  // Requirement: no concurrent duplicate downloads — a second click while a
  // request is in progress receives the SAME promise (one network call).
  if (inFlight) return inFlight;
  inFlight = runDownload(caseId, options).finally(() => {
    inFlight = null;
  });
  return inFlight;
}

async function runDownload(caseId, options) {
  let response;
  try {
    // `api()` attaches `Authorization: Bearer <session token>` and handles
    // HTTP401 session expiry via the registered unauthorized handler.
    response = await api(`/api/cases/${caseId}/report`);
  } catch (e) {
    throw await normalizeReportError(e);
  }

  // Never persist an error/JSON payload as if it were a PDF.
  const contentType = (response.headers.get("content-type") || "").toLowerCase();
  if (contentType.includes("application/json")) {
    const err = new Error("The server returned an unexpected response instead of a PDF report.");
    err.status = response.status;
    err.code = "unexpected";
    throw err;
  }

  const blob = await response.blob();
  const filename =
    filenameFromDisposition(response.headers.get("content-disposition")) ||
    `case-${caseId}-report.pdf`;

  const objectUrl = URL.createObjectURL(blob);
  try {
    const anchor = document.createElement("a");
    anchor.href = objectUrl;
    anchor.download = filename;
    anchor.rel = "noopener";
    anchor.style.display = "none";
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
  } catch (domError) {
    URL.revokeObjectURL(objectUrl);
    const err = new Error(
      (domError && domError.message) || "The downloaded report could not be saved."
    );
    err.status = 0;
    err.code = "download";
    throw err;
  }

  // Revoke only AFTER the download has been initiated (deferred so the
  // browser has started consuming the object URL).
  const revokeDelayMs = Number.isFinite(options.revokeDelayMs) ? options.revokeDelayMs : 0;
  setTimeout(() => URL.revokeObjectURL(objectUrl), revokeDelayMs);

  return { filename, size: blob.size, contentType: contentType || "application/pdf" };
}

/**
 * User-facing message for a failed report download (pure — unit tested).
 *
 * @param {{status?: number, code?: string, message?: string}|null} error
 * @param {string|null} [caseNumber] selected case number for context
 * @returns {string}
 */
export function reportErrorMessage(error, caseNumber) {
  const status = error && error.status;
  const caseLabel = caseNumber ? ` for ${caseNumber}` : "";
  if (status === 401) {
    return "Your session has expired. Please sign in again to download the report.";
  }
  if (status === 403) {
    return `You do not have permission to download the report${caseLabel}. Contact a laboratory administrator if you need access.`;
  }
  if (status === 404) {
    return `No report is available${caseLabel}.`;
  }
  if (error && error.message) return error.message;
  return "The report could not be downloaded. Please try again.";
}
