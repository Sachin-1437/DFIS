import React, { useEffect, useMemo, useRef, useState } from "react";
import {
  Alert,
  AppBar,
  Box,
  Button,
  Chip,
  CircularProgress,
  Divider,
  IconButton,
  LinearProgress,
  Paper,
  Snackbar,
  Stack,
  Tab,
  Table,
  TableBody,
  TableCell,
  TableContainer,
  TableHead,
  TableRow,
  Tabs,
  Toolbar,
  Tooltip,
  Typography,
} from "@mui/material";
import TimelineIcon from "@mui/icons-material/Timeline";
import HubIcon from "@mui/icons-material/Hub";
import FolderZipIcon from "@mui/icons-material/FolderZip";
import SecurityIcon from "@mui/icons-material/Security";
import FactCheckIcon from "@mui/icons-material/FactCheck";
import DescriptionIcon from "@mui/icons-material/Description";
import CheckCircleIcon from "@mui/icons-material/CheckCircle";
import WarningIcon from "@mui/icons-material/Warning";
import FingerprintIcon from "@mui/icons-material/Fingerprint";
import SmartToyIcon from "@mui/icons-material/SmartToy";
import SettingsIcon from "@mui/icons-material/Settings";
import ViewSidebarIcon from "@mui/icons-material/ViewSidebar";
import HistoryIcon from "@mui/icons-material/History";
import HomeIcon from "@mui/icons-material/Home";
import AdminPanelSettingsIcon from "@mui/icons-material/AdminPanelSettings";
import LockIcon from "@mui/icons-material/Lock";
import { DataSet } from "vis-data";
import { Timeline } from "vis-timeline";
import { Network } from "vis-network";
import "vis-timeline/styles/vis-timeline-graph2d.css";

import Home from "./Home.jsx";
import SignInView from "./auth/SignInView.jsx";
import SignUpView from "./auth/SignUpView.jsx";
import Sidebar from "./components/Sidebar.jsx";
import TimelineWorkspace from "./components/TimelineWorkspace.jsx";
import LocalAiCopilot from "./components/LocalAiCopilot.jsx";
import EventInspectorDrawer from "./components/EventInspectorDrawer.jsx";
import EvidenceStatusBadge from "./components/EvidenceStatusBadge.jsx";
import UserProfileMenu from "./auth/UserProfileMenu.jsx";
import LoginModal from "./auth/LoginModal.jsx";
import AuditTrailModal from "./auth/AuditTrailModal.jsx";
import UserManagementModal from "./auth/UserManagementModal.jsx";
import { useAuth } from "./auth/AuthContext.jsx";
import { NewCaseModal, IngestModal, AcquireModal, LlmConfigModal } from "./components/Modals.jsx";
import { escapeHtml, riskClass, sourceColor, formatClassification, parseForensicAnswer } from "./utils/forensicParser.js";
import { filterTimelineForCase, createLoadSequencer } from "./utils/caseTimeline.js";
import { downloadCaseReport, reportErrorMessage } from "./utils/reportDownload.js";
import { api } from "./utils/api.js";

async function queryLocalOllamaFromBrowser(baseUrl, model, messages, temperature = 0.1) {
  const cleanUrl = (baseUrl || "http://localhost:11434").replace(/\/+$/, "");
  const candidates = [cleanUrl];
  if (cleanUrl.includes("localhost")) {
    candidates.push(cleanUrl.replace("localhost", "127.0.0.1"));
  } else if (cleanUrl.includes("127.0.0.1")) {
    candidates.push(cleanUrl.replace("127.0.0.1", "localhost"));
  }

  let lastError = null;
  for (const url of candidates) {
    try {
      const resp = await fetch(`${url}/api/chat`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          model: model || "llama3.2:3b",
          messages: messages,
          stream: false,
          options: {
            temperature: temperature,
          },
        }),
      });
      if (resp.ok) {
        const data = await resp.json();
        const content = data?.message?.content?.trim();
        if (content) {
          return { success: true, content, model: data.model || model, url };
        }
      }
    } catch (err) {
      lastError = err;
    }
  }

  return { success: false, error: lastError ? String(lastError) : "Failed to connect to local Ollama" };
}

export default function App() {
  const {
    currentUser,
    isAuthenticated,
    isLoading,
    can,
    hasCaseAccess,
    addAuditLog,
    loginModalOpen,
    setLoginModalOpen,
    auditModalOpen,
    setAuditModalOpen,
    userMgmtModalOpen,
    setUserMgmtModalOpen,
  } = useAuth();

  // Navigation state: "landing" | "signin" | "signup" | "workspace"
  const [currentView, setCurrentView] = useState("landing");

  const [cases, setCases] = useState([]);
  const [active, setActive] = useState(null);
  const [detail, setDetail] = useState(null);
  const [timeline, setTimeline] = useState([]);
  // Case-scoped timeline load state for the CURRENT selection:
  //   idle → no case selected | loading → fetching | ready → data shown | error → fetch failed
  const [timelineStatus, setTimelineStatus] = useState("idle");
  const [timelineError, setTimelineError] = useState(null);
  // Authenticated PDF report download: in-progress flag + user-facing error
  // (loading state, duplicate-click guard and error surfacing).
  const [reportDownload, setReportDownload] = useState({ loading: false, error: null });
  const [evidenceList, setEvidenceList] = useState([]);
  const [graph, setGraph] = useState({ nodes: [], edges: [] });
  const [inv, setInv] = useState(null);
  const [recs, setRecs] = useState([]);
  const [tab, setTab] = useState(0);
  const [q, setQ] = useState("Generate the timeline of events that occurred in this investigation");
  const [answer, setAnswer] = useState("");
  const [answerMeta, setAnswerMeta] = useState(null);
  const [generator, setGenerator] = useState(null);
  const [chatViewMode, setChatViewMode] = useState("console");
  const [llmStatus, setLlmStatus] = useState(null);
  const [llmModal, setLlmModal] = useState(false);
  const [inspectorOpen, setInspectorOpen] = useState(false);
  const [llmConfig, setLlmConfig] = useState(() => {
    try {
      const saved = localStorage.getItem("dfis_llm_config");
      if (saved) return JSON.parse(saved);
    } catch {}
    return {
      model: "llama3.2:3b",
      base_url: "http://localhost:11434",
      temperature: 0.1,
    };
  });
  const [testingLlm, setTestingLlm] = useState(false);
  const [llmTestMsg, setLlmTestMsg] = useState(null);
  const [busy, setBusy] = useState(false);
  const [open, setOpen] = useState(false);
  const [ingestModal, setIngestModal] = useState(null);
  const [acquireModal, setAcquireModal] = useState(false);
  const [acquireMode, setAcquireMode] = useState("automated_collection");
  const [policy, setPolicy] = useState({
    collect_security_logs: true,
    collect_system_logs: true,
    collect_powershell_logs: true,
    collect_registry: true,
    collect_browser_history: true,
    collect_browser_downloads: true,
    collect_filesystem: true,
    collect_prefetch: true,
    collect_amcache: true,
    collect_network: true,
    collect_memory: false,
  });
  const [search, setSearch] = useState("");
  const [sourceFilter, setSourceFilter] = useState("all");
  const [selectedEvent, setSelectedEvent] = useState(null);
  const [form, setForm] = useState({
    case_number: "CASE-002",
    title: "Potential Insider Activity Investigation",
    investigator: currentUser?.name || "Forensic Examiner",
    description: "Automated artifact extraction from case evidence package.",
  });

  // Intelligent Progressive Reveal Sidebar State
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [sidebarPinned, setSidebarPinned] = useState(() => {
    try {
      const saved = localStorage.getItem("dfis_sidebar_pinned");
      if (saved) return JSON.parse(saved);
    } catch {}
    return false;
  });
  const [caseSearch, setCaseSearch] = useState("");
  const closeTimer = useRef(null);

  const openSidebar = () => {
    if (closeTimer.current) clearTimeout(closeTimer.current);
    setSidebarOpen(true);
  };

  const scheduleCloseSidebar = () => {
    if (sidebarPinned) return;
    if (closeTimer.current) clearTimeout(closeTimer.current);
    closeTimer.current = setTimeout(() => {
      setSidebarOpen(false);
    }, 700);
  };

  const togglePinSidebar = () => {
    setSidebarPinned((prev) => {
      const next = !prev;
      try {
        localStorage.setItem("dfis_sidebar_pinned", JSON.stringify(next));
      } catch {}
      return next;
    });
    setSidebarOpen(true);
  };

  // Keyboard shortcut Ctrl+B / Cmd+B for Sidebar
  useEffect(() => {
    const handleKeyDown = (e) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "b") {
        e.preventDefault();
        togglePinSidebar();
      }
    };
    window.addEventListener("keydown", handleKeyDown);
    return () => window.removeEventListener("keydown", handleKeyDown);
  }, [sidebarPinned]);

  const tlRef = useRef(null);
  const netRef = useRef(null);
  const tlInst = useRef(null);
  const netInst = useRef(null);
  const tableContainerRef = useRef(null);

  // Request sequencer for case-scoped loads (see utils/caseTimeline.js):
  // guarantees a late response from a previously selected case can never
  // overwrite the case that was selected afterwards.
  const loadSeqRef = useRef(null);
  if (!loadSeqRef.current) loadSeqRef.current = createLoadSequencer();

  // Cleanup on unmount: invalidate outstanding requests so no late response
  // can write state after the workspace has been torn down.
  useEffect(() => () => loadSeqRef.current.dispose(), []);

  const loadCases = async () => {
    try {
      const r = await api("/api/cases").then((x) => x.json());
      setCases(r || []);
      if (!active && r && r.length > 0) {
        // Pick first authorized case for this user
        const authorized = r.find((c) => hasCaseAccess(c.case_number)) || r[0];
        if (authorized) setActive(authorized.id);
      }
    } catch (e) {
      console.error("Failed to load cases:", e);
    }
  };

  const loadCase = async (id) => {
    if (!id) return;
    // Request sequencing: every load supersedes the in-flight one, so a late
    // response from a previously selected case can never overwrite this case.
    const seq = loadSeqRef.current.begin();
    if (seq < 0) return; // sequencer disposed (workspace unmounted)
    setBusy(true);
    try {
      const [d, tRes, evs, g, invr, recr] = await Promise.all([
        api(`/api/cases/${id}`).then((x) => x.json()).catch(() => null),
        // Timeline failures must surface as an explicit error state instead of
        // silently degrading to an empty list (which is indistinguishable from
        // a case that genuinely has no events).
        api(`/api/cases/${id}/timeline`)
          .then((x) => x.json())
          .then((data) => ({ ok: true, data }))
          .catch((err) => ({ ok: false, error: err })),
        api(`/api/cases/${id}/evidence`).then((x) => x.json()).catch(() => []),
        api(`/api/cases/${id}/graph`).then((x) => x.json()).catch(() => ({ nodes: [], edges: [] })),
        api(`/api/cases/${id}/investigation`).then((x) => x.json()).catch(() => null),
        api(`/api/cases/${id}/recommendations`).then((x) => x.json()).catch(() => []),
      ]);
      // A newer selection/load started while this one was in flight → discard
      // the whole response (out-of-order protection).
      if (!loadSeqRef.current.isCurrent(seq)) return;

      if (d) setDetail(d);
      if (tRes.ok) {
        // Defense in depth: only events attributed to this case are stored.
        setTimeline(filterTimelineForCase(Array.isArray(tRes.data) ? tRes.data : [], id));
        setTimelineStatus("ready");
        setTimelineError(null);
      } else {
        setTimeline([]);
        setTimelineStatus("error");
        setTimelineError(
          tRes.error?.message ||
            (typeof tRes.error?.status === "number"
              ? `Timeline request failed (HTTP ${tRes.error.status}).`
              : "Timeline request failed.")
        );
      }
      setEvidenceList(Array.isArray(evs) ? evs : []);
      setGraph(g || { nodes: [], edges: [] });
      setInv(invr);
      setRecs(Array.isArray(recr) ? recr : recr?.next_actions || []);
      setAnswer("");
      setGenerator(null);
      setAnswerMeta(null);
      setSelectedEvent(null);

      if (d?.case_number) {
        addAuditLog("CASE_ACCESSED", "CASE", d.case_number, `Loaded investigation workspace for ${d.title}`);
      }
    } catch (err) {
      if (!loadSeqRef.current.isCurrent(seq)) return;
      console.error("Failed to load case detail:", err);
      setTimeline([]);
      setTimelineStatus("error");
      setTimelineError(err?.message || "Failed to load the case timeline.");
    } finally {
      if (loadSeqRef.current.isCurrent(seq)) setBusy(false);
    }
  };

  const loadLlmStatus = async (customConfig) => {
    const cfg = customConfig || llmConfig;
    try {
      const res = await api(`/api/llm/status?base_url=${encodeURIComponent(cfg.base_url || "")}&model=${encodeURIComponent(cfg.model || "")}`).then((x) => x.json());
      setLlmStatus(res);
      return res;
    } catch {
      const fallbackStatus = { connected: false, model: cfg.model || "llama3.2:3b", mode: "offline_grounded_fallback" };
      setLlmStatus(fallbackStatus);
      return fallbackStatus;
    }
  };

  useEffect(() => {
    if (isAuthenticated) {
      loadCases();
      loadLlmStatus();
    } else {
      setCases([]);
      setActive(null);
      setDetail(null);
      setTimeline([]);
      setTimelineStatus("idle");
      setTimelineError(null);
      setLlmStatus(null);
    }
  }, [isAuthenticated]);

  // CASE SELECTION — immediate case isolation (Step 2)
  // `active` only changes when the user selects a different case, so every
  // piece of case-scoped state currently on screen belongs to the PREVIOUS
  // case. Drop all of it synchronously — before any network request starts —
  // then load the new case. The previous case's timeline can therefore never
  // be displayed (even transiently) under the new selection.
  useEffect(() => {
    if (!active) {
      setTimelineStatus("idle");
      setTimelineError(null);
      return;
    }
    setDetail(null);
    setTimeline([]);
    setEvidenceList([]);
    setGraph({ nodes: [], edges: [] });
    setInv(null);
    setRecs([]);
    setSelectedEvent(null);
    setAnswer("");
    setGenerator(null);
    setAnswerMeta(null);
    setSearch("");
    setTimelineStatus("loading");
    setTimelineError(null);

    loadCase(active);
  }, [active]);

  // Synchronized Selection Handler (Timeline ↔ Table ↔ AI Copilot)
  const handleSelectEvent = (event) => {
    if (!event) return;
    setSelectedEvent(event);
    if (event.timestamp && tlInst.current) {
      try {
        tlInst.current.setSelection(event.id);
        tlInst.current.moveTo(event.timestamp);
      } catch {}
    }
    const rowEl = document.getElementById(`timeline-row-${event.id}`);
    if (rowEl) {
      rowEl.scrollIntoView({ behavior: "smooth", block: "nearest" });
    }
    addAuditLog("EVENT_SELECTED", "ARTIFACT", `#${event.id}`, `${event.event_type} (${event.source_type})`);
  };

  // Vis Timeline initialization with Black & Emerald theme & Structured Lane Headers
  useEffect(() => {
    const canvasMounted = Boolean(tlRef.current) && tab === 0 && currentView === "workspace";
    if (!canvasMounted) {
      // Canvas not on screen (other tab / view): tear the instance down so no
      // previous case's markers or lanes can survive a case switch.
      if (tlInst.current) {
        try { tlInst.current.destroy(); } catch {}
        tlInst.current = null;
      }
      return;
    }
    try {
      // ALWAYS destroy the previous instance first — including when the newly
      // selected case has zero events — otherwise the previous case's markers
      // and correlation lanes stay on screen until the new data renders.
      if (tlInst.current) {
        try { tlInst.current.destroy(); } catch {}
        tlInst.current = null;
      }
      tlRef.current.replaceChildren();

      const filtered = filterTimelineForCase(timeline, active).filter((e) => e && e.timestamp);
      if (!filtered.length) return;

      const sourceLabels = {
        windows_event: "▣ WINDOWS LOGS",
        registry: "▣ REGISTRY HIVES",
        browser: "▣ BROWSER ACTIVITY",
        network: "▣ NETWORK TRAFFIC",
        filesystem: "▣ FILE SYSTEM",
        memory: "▣ MEMORY SNAPSHOT",
        correlated: "▣ CORRELATED CLUSTERS",
      };

      const uniqueSources = [...new Set(filtered.map((e) => e.source_type || "other"))];
      const groups = new DataSet(
        uniqueSources.map((src) => ({
          id: src,
          content: `<span style="color:#3dffae;font-weight:800;font-size:10px;letter-spacing:0.06em;">${sourceLabels[src] || src.toUpperCase()}</span>`,
          style: "color:#8fa89d;font-weight:700;font-size:11px;padding:6px 10px;background-color:#07140f;border-bottom:1px solid rgba(61, 255, 174, 0.08);",
        }))
      );

      const items = new DataSet(
        filtered.map((e) => {
          const shortTitle = escapeHtml(e.target || e.object || e.process || e.description || "").slice(0, 36);
          return {
            id: e.id,
            content: `<div class="tl-item-content"><span class="tl-tag ${e.source_type || "other"}">${e.event_type || "EVENT"}</span> <span class="tl-title">${shortTitle}</span></div>`,
            start: e.timestamp,
            group: e.source_type || "other",
            className: `tl-src-${e.source_type || "other"} ${e.source_type === "correlated" ? "tl-correlated" : riskClass(e)}`,
            title: `[${e.source_type || "unknown"}] ${e.event_type || ""}\n${e.description || ""}\nTime: ${e.timestamp || ""}`,
          };
        })
      );

      tlInst.current = new Timeline(tlRef.current, items, groups, {
        stack: true,
        stackSubgroups: true,
        orientation: "top",
        margin: { item: { horizontal: 8, vertical: 10 }, axis: 6 },
        zoomKey: "ctrlKey",
        minHeight: "300px",
        maxHeight: "440px",
        verticalScroll: true,
        showCurrentTime: false,
      });

      tlInst.current.on("select", (properties) => {
        const selectedId = properties.items[0];
        const match = (timeline || []).find((e) => e && e.id === selectedId);
        if (match) {
          handleSelectEvent(match);
        }
      });
    } catch (err) {
      console.warn("Timeline init error:", err);
    }
  }, [timeline, tab, currentView, active]);

  // Vis Network Graph initialization
  useEffect(() => {
    if (!netRef.current || tab !== 1 || currentView !== "workspace") return;
    try {
      if (netInst.current) {
        try { netInst.current.destroy(); } catch {}
      }
      netInst.current = new Network(
        netRef.current,
        { nodes: graph?.nodes || [], edges: graph?.edges || [] },
        {
          nodes: { shape: "dot", size: 14, font: { color: "#eefaf4", size: 12, face: "Inter" } },
          edges: { color: "rgba(61, 255, 174, 0.2)", font: { color: "#8fa89d", size: 10 }, arrows: "to" },
          physics: { stabilization: true },
        }
      );
    } catch (err) {
      console.warn("Network init error:", err);
    }
  }, [graph, tab, currentView]);

  const finding = detail?.findings?.[0];

  const upload = async (file) => {
    if (!can("canImport")) {
      alert("Permission denied: Examiner or Admin role required to import evidence packages.");
      return;
    }
    const fd = new FormData();
    fd.append("file", file);
    setBusy(true);
    try {
      const res = await api(`/api/cases/${active}/evidence`, { method: "POST", body: fd }).then((x) => x.json());
      setIngestModal(res);
      addAuditLog("EVIDENCE_IMPORTED", "PACKAGE", res.filename, `Imported ZIP container (SHA-256: ${res.sha256?.slice(0, 16)}...)`);
      await loadCases();
      await loadCase(active);
    } catch (err) {
      alert("Upload failed: " + err);
    } finally {
      setBusy(false);
    }
  };

  const acquireEvidence = async () => {
    if (!can("canAcquire")) {
      alert("Permission denied: Examiner or Admin role required to trigger endpoint evidence acquisition.");
      return;
    }
    setBusy(true);
    try {
      const res = await api(`/api/cases/${active}/acquire`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          mode: acquireMode,
          policy: policy,
          notes: `Authorized acquisition by ${currentUser?.name || detail?.investigator || "Examiner"}`,
        }),
      }).then((x) => x.json());
      setAcquireModal(false);
      setIngestModal({
        filename: res.package_filename,
        sha256: res.package_sha256,
        summary: res.report.ingestion_summary,
      });
      addAuditLog("EVIDENCE_ACQUIRED", "POLICY_AGENT", res.package_filename, `Acquisition mode: ${acquireMode}`);
      await loadCases();
      await loadCase(active);
    } catch (err) {
      alert("Acquisition failed: " + err);
    } finally {
      setBusy(false);
    }
  };

  const ask = async (customQ) => {
    const questionText = customQ || q;
    if (!questionText || !questionText.trim()) return;
    setBusy(true);
    addAuditLog("AI_QUERY_INITIATED", "AI_COPILOT", "llama3.2:3b", questionText);
    try {
      const r = await api(`/api/cases/${active}/chat`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          question: questionText,
          model: llmConfig.model,
          base_url: llmConfig.base_url,
          temperature: llmConfig.temperature,
        }),
      }).then((x) => x.json());

      let finalAnswer = r.answer;
      let finalGenerator = r.generator || null;
      let finalAnalysis = r.generated_analysis || null;

      // If backend was unable to reach user's local Ollama from cloud, try direct browser bridge
      if (r.generator?.fallback && r.prompt_messages && r.prompt_messages.length > 0) {
        try {
          const browserRes = await queryLocalOllamaFromBrowser(
            llmConfig.base_url,
            llmConfig.model,
            r.prompt_messages,
            llmConfig.temperature
          );
          if (browserRes.success && browserRes.content) {
            if (r.intent === "CASE_TIMELINE") {
              const tablePart = r.answer ? r.answer.split("### AI Investigation Summary")[0].trim() : "";
              finalAnswer = `${tablePart}\n\n### AI Investigation Summary & Sequence Analysis\n${browserRes.content}\n\n*General forensic knowledge is interpretive only and cannot be presented as case evidence.*\n*AI is an investigative assistant, not an evidence source.*`;
            } else if (r.intent === "CASE_SUMMARY") {
              const summaryPart = r.answer ? r.answer.split("### Executive AI Assessment")[0].trim() : "";
              finalAnswer = `${summaryPart}\n\n### Executive AI Assessment\n${browserRes.content}\n\n*General forensic knowledge is interpretive only and cannot be presented as case evidence.*\n*AI is an investigative assistant, not an evidence source.*`;
            } else {
              finalAnswer = browserRes.content;
            }

            finalGenerator = {
              type: "llm",
              provider: "ollama",
              model: browserRes.model || llmConfig.model,
              mode: "local_browser_ollama_bridge",
              fallback: false,
              verified: true,
              reason: null,
              provenance_id: r.generator?.provenance_id || `chat-${Date.now().toString(16)}`,
              request_id: r.generator?.request_id || `chat-${Date.now().toString(16)}`,
              generated_at: new Date().toISOString(),
            };

            if (r.intent === "CASE_QUERY" && r.forensic_state) {
              const parsedInterp = parseForensicAnswer(browserRes.content);
              finalAnalysis = parsedInterp.interpretationData || r.generated_analysis;
            }
          }
        } catch {}
      }

      setAnswer(finalAnswer);
      setGenerator(finalGenerator);
      setAnswerMeta({
        model: finalGenerator?.model || r.model || llmConfig.model,
        provider: finalGenerator?.provider || r.provider || "Ollama (Local LLM)",
        llm_mode: finalGenerator?.mode || r.llm_mode,
        is_local: true,
        query_type: r.query_type,
        intent: r.intent || (r.query_type === "general" ? "GENERAL" : r.query_type === "technical_forensic" ? "FORENSIC_KNOWLEDGE" : r.query_type === "case_guidance" ? "CASE_GUIDANCE" : "CASE_QUERY"),
        render_type: r.render_type || (r.intent === "CASE_QUERY" ? "forensic_structured" : r.intent === "CASE_TIMELINE" ? "timeline" : "markdown"),
        forensic_state: r.forensic_state || null,
        generated_analysis: finalAnalysis,
        concept_data: r.concept_data || null,
        timeline: r.timeline || null,
      });
    } catch (err) {
      alert("Chat request failed: " + err);
    } finally {
      setBusy(false);
    }
  };

  const createCase = async () => {
    if (!can("canCreateCase")) {
      alert("Permission denied: Examiner or Admin role required to create investigations.");
      return;
    }
    await api("/api/cases", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(form),
    });
    addAuditLog("CASE_CREATED", "CASE", form.case_number, `Created investigation: ${form.title}`);
    setOpen(false);
    await loadCases();
  };

  const updateRec = async (id, status) => {
    if (!can("canVerifyEvidence")) {
      alert("Permission denied: Examiner role required to verify investigative tasks.");
      return;
    }
    await api(`/api/cases/${active}/recommendations/${id}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ status }),
    });
    addAuditLog("TASK_STATUS_UPDATED", "CHECKLIST", `#${id}`, `Status updated to ${status}`);
    await loadCase(active);
  };

  const verifyEvidence = async (evId) => {
    setBusy(true);
    try {
      const res = await api(`/api/cases/${active}/verify/${evId}`, { method: "POST" }).then((x) => x.json());
      addAuditLog("EVIDENCE_HASH_VERIFIED", "EVIDENCE", `#${evId}`, res.ok ? "SHA-256 integrity check passed" : "Hash mismatch detected");
      await loadCase(active);
      alert(res.ok ? "SHA-256 verified successfully!" : "Integrity check failed: hash mismatch!");
    } finally {
      setBusy(false);
    }
  };

  const focusEvidence = (evId) => {
    if (!evId) return;
    const numericId = parseInt(evId, 10);
    const match = timeline.find((e) => e && (e.id === numericId || String(e.event_id) === String(evId)));
    if (match) {
      setTab(0);
      handleSelectEvent(match);
      setTimeout(() => {
        const rowEl = document.getElementById(`timeline-row-${match.id}`);
        if (rowEl) rowEl.scrollIntoView({ behavior: "smooth", block: "nearest" });
      }, 100);
    }
  };

  const filteredTimeline = useMemo(() => {
    return (timeline || []).filter((e) => {
      if (!e) return false;
      if (sourceFilter !== "all" && e.source_type !== sourceFilter) return false;
      if (search.trim()) {
        const s = search.toLowerCase();
        const blob = `${e.event_type || ""} ${e.artifact_type || ""} ${e.user || ""} ${e.process || ""} ${e.target || ""} ${e.object || ""} ${e.description || ""} ${e.source || ""} ${e.source_ip || ""} ${e.destination_ip || ""}`.toLowerCase();
        if (!blob.includes(s)) return false;
      }
      return true;
    });
  }, [timeline, sourceFilter, search]);

  // Case isolation filtering by RBAC
  const userAccessibleCases = useMemo(() => {
    return cases.filter((c) => hasCaseAccess(c.case_number));
  }, [cases, currentUser]);

  const filteredCases = useMemo(() => {
    if (!caseSearch.trim()) return userAccessibleCases;
    const cs = caseSearch.toLowerCase();
    return userAccessibleCases.filter(
      (c) =>
        c &&
        (c.case_number.toLowerCase().includes(cs) ||
          (c.title || "").toLowerCase().includes(cs) ||
          (c.investigator || "").toLowerCase().includes(cs))
    );
  }, [userAccessibleCases, caseSearch]);

  const risk = inv?.risk_score || finding?.risk_score || 0;

  // Case identity for the CURRENT selection. While the selected case is still
  // loading (detail === null) we fall back to the case-list summary of the
  // selected case, so the workspace header and guards always name the case the
  // user picked — never the previously selected one.
  const selectedCaseSummary = useMemo(
    () => cases.find((c) => c.id === active) || null,
    [cases, active]
  );
  const headerCase = detail && detail.id === active ? detail : selectedCaseSummary;

  // RBAC guard evaluated against the SELECTED case (same rule as before, but
  // no longer able to read a stale detail record from the previous case).
  const isCaseAuthorized = headerCase ? hasCaseAccess(headerCase.case_number) : true;
  const isAdmin = currentUser?.role === "ADMIN";

  // AUTHENTICATED REPORT DOWNLOAD (replaces the raw <a href> navigation that
  // could never carry the Authorization header and always received401).
  const handleDownloadReport = async () => {
    // Duplicate-click guard: ignore clicks while a download is in progress.
    if (reportDownload.loading || !active) return;
    setReportDownload({ loading: true, error: null });
    try {
      const result = await downloadCaseReport(active);
      // Audit entry is recorded only after a successful export (no false
      // "exported" records for failed/forbidden downloads).
      addAuditLog(
        "REPORT_EXPORTED",
        "REPORT",
        headerCase?.case_number,
        `Exported investigation report PDF (${result.filename})`
      );
      setReportDownload({ loading: false, error: null });
    } catch (err) {
      //401 → the api() helper already ran the session-expiry handler;
      //403 and server errors surface as a clear message (never as a PDF).
      setReportDownload({
        loading: false,
        error: reportErrorMessage(err, headerCase?.case_number),
      });
    }
  };

  // INITIAL AUTH LOADING SCREEN
  if (isLoading) {
    return (
      <Box
        sx={{
          minHeight: "100vh",
          bgcolor: "#020807",
          display: "flex",
          alignItems: "center",
          justifyContent: "center",
          flexDirection: "column",
          gap: 2,
        }}
      >
        <CircularProgress size={36} sx={{ color: "#3dffae" }} />
        <Typography sx={{ color: "#8fa89d", fontSize: 13, fontFamily: "JetBrains Mono" }}>
          Verifying Forensic Practitioner Session...
        </Typography>
      </Box>
    );
  }

  // VIEW ROUTING
  if (currentView === "landing") {
    return <Home onNavigate={setCurrentView} />;
  }

  if (currentView === "signin") {
    return <SignInView onNavigate={setCurrentView} />;
  }

  if (currentView === "signup") {
    return <SignUpView onNavigate={setCurrentView} />;
  }

  // Protected Workspace View: requires authenticated session
  if (!isAuthenticated) {
    return <SignInView onNavigate={setCurrentView} />;
  }

  return (
    <Box sx={{ display: "flex", flexDirection: "column", height: "100vh", bgcolor: "#020806", color: "#eefaf4", overflow: "hidden", position: "relative" }}>
      <style>{`
        /* Vis Timeline Black & Emerald Theme */
        .vis-timeline {
          border: 1px solid rgba(61, 255, 174, 0.12) !important;
          font-family: "Inter", -apple-system, BlinkMacSystemFont, sans-serif !important;
          background-color: #050f0b !important;
          border-radius: 10px !important;
          width: 100% !important;
          box-sizing: border-box !important;
        }
        .vis-panel.vis-center, .vis-panel.vis-left, .vis-panel.vis-right, .vis-panel.vis-top, .vis-panel.vis-bottom {
          background-color: #050f0b !important;
          border-color: rgba(61, 255, 174, 0.08) !important;
        }
        .vis-labelset .vis-label {
          color: #8fa89d !important;
          font-size: 11px !important;
          font-weight: 700 !important;
          border-bottom: 1px solid rgba(61, 255, 174, 0.08) !important;
          background-color: #08140f !important;
          padding: 6px 10px !important;
        }
        .vis-time-axis .vis-text {
          color: #52685e !important;
          font-family: "JetBrains Mono", "IBM Plex Mono", monospace !important;
          font-size: 10px !important;
        }
        .vis-time-axis .vis-grid.vis-minor {
          border-color: rgba(61, 255, 174, 0.04) !important;
        }
        .vis-time-axis .vis-grid.vis-major {
          border-color: rgba(61, 255, 174, 0.08) !important;
        }
        .vis-item {
          background-color: #0d1e16 !important;
          border: 1px solid rgba(61, 255, 174, 0.22) !important;
          color: #eefaf4 !important;
          border-radius: 6px !important;
          font-size: 11px !important;
          box-shadow: 0 2px 8px rgba(0,0,0,0.4) !important;
          transition: all 0.15s ease !important;
          cursor: pointer !important;
        }
        .vis-item.vis-selected {
          border-color: #3dffae !important;
          background-color: #12281e !important;
          box-shadow: 0 0 0 1px #3dffae, 0 0 18px rgba(61, 255, 174, 0.35) !important;
          z-index: 99 !important;
        }
        .vis-item.tl-src-windows_event {
          background-color: #071911 !important;
          border-color: #10b981 !important;
        }
        .vis-item.tl-src-registry {
          background-color: #081a13 !important;
          border-color: #059669 !important;
        }
        .vis-item.tl-src-browser {
          background-color: #0a1f17 !important;
          border-color: #34d399 !important;
        }
        .vis-item.tl-src-network {
          background-color: #0d261c !important;
          border-color: #6ee7b7 !important;
        }
        .vis-item.tl-src-filesystem {
          background-color: #0e2b1f !important;
          border-color: #3dffae !important;
        }
        .vis-item.tl-src-memory {
          background-color: #1f1807 !important;
          border-color: #f6b84a !important;
        }
        .vis-item.tl-src-correlated, .vis-item.hot, .vis-item.tl-correlated {
          background-color: #16261c !important;
          border-color: #a7f3d0 !important;
        }
        .tl-item-content {
          display: flex !important;
          align-items: center !important;
          gap: 6px !important;
          padding: 2px 6px !important;
          white-space: nowrap !important;
        }
        .tl-tag {
          font-size: 9px !important;
          font-weight: 800 !important;
          text-transform: uppercase !important;
          padding: 1px 5px !important;
          border-radius: 3px !important;
          background: rgba(61, 255, 174, 0.12) !important;
          color: #3dffae !important;
          letter-spacing: 0.4px !important;
        }
        .tl-title {
          color: #eefaf4 !important;
          font-weight: 600 !important;
          font-size: 11px !important;
        }
      `}</style>

      {/* TOP NAVIGATION BAR */}
      <AppBar
        position="static"
        sx={{
          height: 56,
          bgcolor: "#020806",
          borderBottom: "1px solid rgba(61, 255, 174, 0.14)",
          backdropFilter: "blur(12px)",
          flexShrink: 0,
        }}
        elevation={0}
      >
        <Toolbar variant="dense" sx={{ height: 56, minHeight: 56, px: 2, justifyContent: "space-between" }}>
          {/* Brand Logo & Sidebar Quick Toggle */}
          <Stack direction="row" spacing={1.2} alignItems="center">
            <Tooltip title={sidebarPinned ? "Sidebar is pinned open" : "Reveal investigations sidebar (Ctrl+B)"} arrow>
              <IconButton
                size="small"
                onClick={openSidebar}
                sx={{
                  color: sidebarOpen || sidebarPinned ? "#3dffae" : "#8fa89d",
                  border: "1px solid rgba(61, 255, 174, 0.15)",
                  bgcolor: "#08140f",
                  "&:hover": { color: "#3dffae", borderColor: "#3dffae", bgcolor: "rgba(61, 255, 174, 0.08)" },
                }}
              >
                <ViewSidebarIcon sx={{ fontSize: 16 }} />
              </IconButton>
            </Tooltip>

            <Box
              onClick={() => setCurrentView("landing")}
              sx={{
                width: 28,
                height: 28,
                borderRadius: "6px",
                bgcolor: "rgba(61, 255, 174, 0.1)",
                border: "1px solid rgba(61, 255, 174, 0.3)",
                display: "flex",
                alignItems: "center",
                justifyContent: "center",
                cursor: "pointer",
                transition: "all 0.15s ease",
                "&:hover": { borderColor: "#3dffae", boxShadow: "0 0 12px rgba(61, 255, 174, 0.4)" },
              }}
            >
              <FingerprintIcon sx={{ color: "#3dffae", fontSize: 17 }} />
            </Box>
            <Stack
              direction="row"
              spacing={0.6}
              alignItems="center"
              onClick={() => setCurrentView("landing")}
              sx={{ cursor: "pointer" }}
            >
              <Typography variant="h6" sx={{ fontWeight: 800, letterSpacing: "-0.02em", color: "#eefaf4", fontSize: 15 }}>
                DFIS
              </Typography>
              <Box sx={{ width: 6, height: 6, borderRadius: "50%", bgcolor: "#3dffae", boxShadow: "0 0 8px #3dffae" }} />
            </Stack>
            <Typography variant="caption" sx={{ color: "#8fa89d", fontSize: 10.5, letterSpacing: "0.03em", display: { xs: "none", sm: "block" } }}>
              Digital Forensics Intelligence System
            </Typography>
          </Stack>

          {/* Active Case Context Banner — always the SELECTED case's identity */}
          {headerCase && (
            <Stack direction="row" spacing={1.2} alignItems="center" sx={{ display: { xs: "none", md: "flex" } }}>
              <Chip
                size="small"
                label={headerCase.case_number}
                sx={{
                  fontFamily: "JetBrains Mono, monospace",
                  fontSize: 10.5,
                  fontWeight: 800,
                  bgcolor: "rgba(61, 255, 174, 0.1)",
                  color: "#3dffae",
                  border: "1px solid rgba(61, 255, 174, 0.25)",
                  height: 22,
                }}
              />
              <Typography variant="body2" sx={{ color: "#eefaf4", fontWeight: 700, fontSize: 12.5, maxWidth: 300, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                {headerCase.title}
              </Typography>
              <span style={{ color: "#2a4a3a" }}>•</span>
              <Typography variant="caption" sx={{ color: "#8fa89d", fontSize: 11, fontFamily: "JetBrains Mono" }}>
                {timelineStatus === "loading" ? "LOADING TIMELINE…" : `${timeline.length} ARTIFACTS`}
              </Typography>
              <span style={{ color: "#2a4a3a" }}>•</span>
              <Chip
                size="small"
                label={risk >= 40 ? "RISK: HIGH (Confidence: Medium)" : "RISK: LOW"}
                sx={{
                  height: 20,
                  fontSize: 9.5,
                  fontWeight: 800,
                  fontFamily: "JetBrains Mono, monospace",
                  bgcolor: risk >= 40 ? "rgba(255, 101, 101, 0.15)" : "rgba(61, 255, 174, 0.1)",
                  color: risk >= 40 ? "#ff6565" : "#3dffae",
                  border: `1px solid ${risk >= 40 ? "rgba(255, 101, 101, 0.3)" : "rgba(61, 255, 174, 0.2)"}`,
                }}
              />
            </Stack>
          )}

          {/* User Persona Profile & Actions */}
          <Stack direction="row" spacing={1} alignItems="center">
            {/* Quick Home Navigation Button */}
            <Tooltip title="Return to DFIS Landing Page" arrow>
              <IconButton
                size="small"
                onClick={() => setCurrentView("landing")}
                sx={{ color: "#8fa89d", border: "1px solid rgba(61, 255, 174, 0.12)", bgcolor: "#08140f", height: 28, width: 28, "&:hover": { color: "#3dffae", borderColor: "#3dffae" } }}
              >
                <HomeIcon sx={{ fontSize: 15 }} />
              </IconButton>
            </Tooltip>

            {/* User Profile & RBAC Switcher */}
            <UserProfileMenu onNavigateHome={() => setCurrentView("landing")} />

            <Chip
              icon={<SmartToyIcon sx={{ fontSize: "13px !important", color: llmStatus?.connected ? "#3dffae" : "#f6b84a" }} />}
              label={llmStatus?.connected ? "LOCAL AI READY" : "OFFLINE GROUNDED"}
              size="small"
              onClick={() => setLlmModal(true)}
              sx={{
                bgcolor: llmStatus?.connected ? "rgba(61, 255, 174, 0.08)" : "rgba(246, 184, 74, 0.08)",
                color: llmStatus?.connected ? "#3dffae" : "#f6b84a",
                border: `1px solid ${llmStatus?.connected ? "rgba(61, 255, 174, 0.25)" : "rgba(246, 184, 74, 0.25)"}`,
                fontWeight: 800,
                fontSize: 10.5,
                height: 24,
                cursor: "pointer",
                "&:hover": { bgcolor: "rgba(61, 255, 174, 0.15)" },
              }}
            />

            <IconButton
              size="small"
              onClick={() => setLlmModal(true)}
              title="Local LLM Settings"
              sx={{ color: "#8fa89d", border: "1px solid rgba(61, 255, 174, 0.12)", bgcolor: "#08140f", height: 28, width: 28, "&:hover": { color: "#3dffae", borderColor: "#3dffae" } }}
            >
              <SettingsIcon sx={{ fontSize: 15 }} />
            </IconButton>

            {active && (
              <Button
                variant="outlined"
                size="small"
                onClick={handleDownloadReport}
                disabled={reportDownload.loading}
                startIcon={
                  reportDownload.loading ? (
                    <CircularProgress size={12} sx={{ color: "#3dffae" }} />
                  ) : (
                    <DescriptionIcon sx={{ fontSize: 13 }} />
                  )
                }
                sx={{
                  borderColor: "rgba(61, 255, 174, 0.25)",
                  color: "#3dffae",
                  fontSize: 11,
                  fontWeight: 700,
                  height: 28,
                  px: 1.2,
                  "&:hover": { borderColor: "#3dffae", bgcolor: "rgba(61, 255, 174, 0.08)" },
                  "&.Mui-disabled": { borderColor: "rgba(61, 255, 174, 0.15)", color: "#52685e" },
                }}
              >
                {reportDownload.loading ? "Exporting…" : "Export PDF"}
              </Button>
            )}

            {can("canCreateCase") && (
              <Button
                variant="contained"
                size="small"
                onClick={() => setOpen(true)}
                sx={{
                  bgcolor: "#3dffae",
                  color: "#020806",
                  fontWeight: 800,
                  fontSize: 11,
                  height: 28,
                  px: 1.4,
                  "&:hover": { bgcolor: "#6dffc7", boxShadow: "0 0 15px rgba(61, 255, 174, 0.4)" },
                }}
              >
                + New Case
              </Button>
            )}
          </Stack>
        </Toolbar>
        {busy && <LinearProgress sx={{ bgcolor: "#020806", height: 2, "& .MuiLinearProgress-bar": { bgcolor: "#3dffae" } }} />}
      </AppBar>

      {/* WORKSPACE BODY */}
      <Box sx={{ flex: 1, display: "flex", position: "relative", overflow: "hidden", minHeight: 0 }}>

        {/* Sidebar */}
        <Sidebar
          sidebarOpen={sidebarOpen}
          sidebarPinned={sidebarPinned}
          openSidebar={openSidebar}
          scheduleCloseSidebar={scheduleCloseSidebar}
          togglePinSidebar={togglePinSidebar}
          filteredCases={filteredCases}
          active={active}
          setActive={setActive}
          setSidebarOpen={setSidebarOpen}
          caseSearch={caseSearch}
          setCaseSearch={setCaseSearch}
          setOpenNewCase={setOpen}
        />

        {/* UNIFIED FORENSIC WORKSPACE GRID */}
        <Box
          component="main"
          sx={{
            flex: 1,
            minWidth: 0,
            height: "100%",
            display: "grid",
            gridTemplateColumns: {
              xs: "1fr",
              lg: "minmax(0, 1fr) minmax(420px, 490px)",
              xl: "minmax(0, 1fr) minmax(460px, 530px)",
            },
            gap: "16px",
            p: { xs: 1.5, md: 2 },
            boxSizing: "border-box",
            overflow: "hidden",
            ml: sidebarPinned ? "280px" : 0,
            transition: "margin-left 320ms cubic-bezier(0.22, 1, 0.36, 1)",
          }}
        >
          {/* LEFT PANEL: TIMELINE & INVESTIGATION WORKSPACE */}
          <Paper
            className="timeline-workspace"
            sx={{
              display: "flex",
              flexDirection: "column",
              minWidth: 0,
              minHeight: 0,
              height: "100%",
              bgcolor: "#06100d",
              border: "1px solid rgba(61, 255, 174, 0.16)",
              borderRadius: "14px",
              overflow: "hidden",
              boxShadow: "0 10px 40px rgba(0,0,0,0.4)",
            }}
          >
            {/* Navigation Tabs Header */}
            <Box sx={{ flexShrink: 0, bgcolor: "#050f0b", borderBottom: "1px solid rgba(61, 255, 174, 0.1)" }}>
              <Tabs
                value={tab}
                onChange={(_, v) => setTab(v)}
                sx={{
                  minHeight: 44,
                  "& .MuiTab-root": {
                    textTransform: "none",
                    fontWeight: 600,
                    minHeight: 44,
                    py: 0,
                    fontSize: 12,
                    color: "#8fa89d",
                    "&.Mui-selected": { color: "#3dffae", fontWeight: 700 },
                  },
                  "& .MuiTabs-indicator": { bgcolor: "#3dffae", height: 2.5 },
                }}
              >
                <Tab icon={<TimelineIcon sx={{ fontSize: 15 }} />} iconPosition="start" label={timelineStatus === "loading" ? "Timeline (…)" : `Timeline (${timeline.length})`} />
                <Tab icon={<HubIcon sx={{ fontSize: 15 }} />} iconPosition="start" label="Graph" />
                <Tab icon={<FolderZipIcon sx={{ fontSize: 15 }} />} iconPosition="start" label={`Evidence (${evidenceList.length})`} />
                <Tab icon={<SecurityIcon sx={{ fontSize: 15 }} />} iconPosition="start" label="AI Investigation" />
                <Tab icon={<FactCheckIcon sx={{ fontSize: 15 }} />} iconPosition="start" label={`Tasks (${recs.length})`} />
                <Tab icon={<DescriptionIcon sx={{ fontSize: 15 }} />} iconPosition="start" label="Report" />
                <Tab icon={<HistoryIcon sx={{ fontSize: 15 }} />} iconPosition="start" label="Audit Trail" />
                {isAdmin && <Tab icon={<AdminPanelSettingsIcon sx={{ fontSize: 15 }} />} iconPosition="start" label="Users & Access" />}
              </Tabs>
            </Box>

            {/* Case Access Authorization Check */}
            {!isCaseAuthorized ? (
              <Box sx={{ p: 4, textAlign: "center", my: "auto" }}>
                <LockIcon sx={{ color: "#ff6565", fontSize: 44, mb: 1.5 }} />
                <Typography variant="h6" sx={{ color: "#ff6565", fontWeight: 800 }}>
                  Case Access Restricted
                </Typography>
                <Typography variant="body2" sx={{ color: "#8fa89d", maxWidth: 440, mx: "auto", mt: 1 }}>
                  Your persona (<b>{currentUser.name}</b> · <code>{currentUser.role}</code>) does not have authorization to examine investigation <b>{headerCase?.case_number}</b>.
                </Typography>
                <Button
                  variant="outlined"
                  onClick={() => {
                    const firstAuth = cases.find((c) => hasCaseAccess(c.case_number));
                    if (firstAuth) setActive(firstAuth.id);
                  }}
                  sx={{ mt: 2, borderColor: "#3dffae", color: "#3dffae" }}
                >
                  Switch to Authorized Case
                </Button>
              </Box>
            ) : (
              <>
                {/* TAB 0: UNIFIED CHRONOLOGICAL TIMELINE WORKSPACE */}
                {tab === 0 && (
                  <TimelineWorkspace
                    timeline={timeline}
                    filteredTimeline={filteredTimeline}
                    caseId={active}
                    caseNumber={headerCase?.case_number}
                    status={timelineStatus}
                    errorMessage={timelineError}
                    onRetry={() => loadCase(active)}
                    search={search}
                    setSearch={setSearch}
                    sourceFilter={sourceFilter}
                    setSourceFilter={setSourceFilter}
                    selectedEvent={selectedEvent}
                    setSelectedEvent={setSelectedEvent}
                    handleSelectEvent={handleSelectEvent}
                    tlRef={tlRef}
                    tlInst={tlInst}
                    tableContainerRef={tableContainerRef}
                    onOpenAcquire={() => setAcquireModal(true)}
                    onUploadFile={upload}
                    onOpenInspector={() => setInspectorOpen(true)}
                  />
                )}

                {/* TAB 1: RELATIONSHIP GRAPH */}
                {tab === 1 && (
                  <Box sx={{ p: 2, flex: 1, display: "flex", flexDirection: "column", minHeight: 0 }}>
                    <Typography variant="caption" sx={{ color: "#8fa89d", mb: 1, display: "block" }}>
                      Cross-artifact entity graph: linking actors, processes, files, USB media, and network destinations.
                    </Typography>
                    <Box ref={netRef} sx={{ flex: 1, bgcolor: "#050f0b", borderRadius: "10px", border: "1px solid rgba(61, 255, 174, 0.12)", minHeight: 380 }} />
                  </Box>
                )}

                {/* TAB 2: EVIDENCE & CUSTODY */}
                {tab === 2 && (
                  <Box sx={{ p: 2.5, flex: 1, overflowY: "auto" }}>
                    <Typography variant="subtitle1" sx={{ fontWeight: 700, color: "#eefaf4", mb: 1.5 }}>
                      Ingested Forensic Evidence Packages & Hash Verification
                    </Typography>
                    <TableContainer sx={{ mb: 3, border: "1px solid rgba(61, 255, 174, 0.12)", borderRadius: "10px" }}>
                      <Table size="small">
                        <TableHead>
                          <TableRow sx={{ "& th": { bgcolor: "#050f0b", color: "#8fa89d", fontWeight: 700, borderBottom: "1px solid rgba(61, 255, 174, 0.15)" } }}>
                            <TableCell>Evidence File</TableCell>
                            <TableCell>Detected Type</TableCell>
                            <TableCell>SHA-256 Digest</TableCell>
                            <TableCell>Size</TableCell>
                            <TableCell>Artifacts</TableCell>
                            <TableCell align="right">Integrity Check</TableCell>
                          </TableRow>
                        </TableHead>
                        <TableBody>
                          {evidenceList.map((ev) => (
                            <TableRow key={ev.id} hover sx={{ "& td": { borderColor: "rgba(61, 255, 174, 0.06)", py: 1.2 } }}>
                              <TableCell sx={{ fontWeight: 600, color: "#eefaf4" }}>{ev.filename}</TableCell>
                              <TableCell>
                                <Chip size="small" label={ev.detected_type || ev.source_type} sx={{ height: 20, fontSize: 10, bgcolor: "rgba(61, 255, 174, 0.08)", color: "#3dffae", border: "1px solid rgba(61, 255, 174, 0.2)" }} />
                              </TableCell>
                              <TableCell sx={{ fontFamily: "JetBrains Mono, monospace", fontSize: 11, color: "#3dffae" }}>
                                {ev.sha256}
                              </TableCell>
                              <TableCell sx={{ fontSize: 11, color: "#8fa89d" }}>{(ev.size_bytes / 1024).toFixed(1)} KB</TableCell>
                              <TableCell sx={{ fontWeight: 700, color: "#eefaf4" }}>{ev.artifact_count}</TableCell>
                              <TableCell align="right">
                                <Button
                                  size="small"
                                  variant="outlined"
                                  startIcon={ev.integrity_ok ? <CheckCircleIcon sx={{ color: "#3dffae", fontSize: 14 }} /> : <WarningIcon sx={{ color: "#ff6565", fontSize: 14 }} />}
                                  onClick={() => verifyEvidence(ev.id)}
                                  sx={{
                                    fontSize: 10.5,
                                    py: 0.2,
                                    borderColor: ev.integrity_ok ? "rgba(61, 255, 174, 0.3)" : "rgba(255, 101, 101, 0.3)",
                                    color: ev.integrity_ok ? "#3dffae" : "#ff6565",
                                  }}
                                >
                                  Verify
                                </Button>
                              </TableCell>
                            </TableRow>
                          ))}
                        </TableBody>
                      </Table>
                    </TableContainer>

                    {/* Chain of Custody Log */}
                    <Typography variant="subtitle2" sx={{ fontWeight: 700, color: "#eefaf4", mb: 1 }}>
                      Immutable Chain of Custody Audit Log
                    </Typography>
                    <Paper sx={{ maxHeight: 240, overflow: "auto", p: 1.5, bgcolor: "#050f0b", border: "1px solid rgba(61, 255, 174, 0.12)", borderRadius: "8px" }}>
                      {(detail?.custody || []).map((c, i) => (
                        <Typography key={i} variant="body2" sx={{ fontFamily: "JetBrains Mono, monospace", fontSize: 11.5, mb: 0.6, color: "#8fa89d" }}>
                          <span style={{ color: "#3dffae" }}>[{c.created_at?.replace("T", " ").slice(0, 19)}]</span> <b style={{ color: "#eefaf4" }}>{c.action}</b> by <i>{c.actor}</i> — {c.detail}
                        </Typography>
                      ))}
                    </Paper>
                  </Box>
                )}

                {/* TAB 3: AI INVESTIGATION & ATT&CK */}
                {tab === 3 && (
                  <Box sx={{ p: 2.5, flex: 1, overflowY: "auto" }}>
                    <Typography variant="subtitle1" sx={{ fontWeight: 700, color: "#3dffae" }}>
                      Incident Classification: {formatClassification(inv?.category || finding?.category, inv?.secondary)}
                    </Typography>
                    <Typography variant="caption" sx={{ color: "#8fa89d", display: "block", mb: 2 }}>
                      ATT&CK techniques and attack-chain stages are investigative hypotheses synthesized from multi-source correlations.
                    </Typography>

                    <Typography variant="subtitle2" sx={{ fontWeight: 700, mb: 1, color: "#eefaf4" }}>
                      Forensic Evidentiary State Breakdown
                    </Typography>
                    <TableContainer sx={{ border: "1px solid rgba(61, 255, 174, 0.12)", borderRadius: "10px", mb: 3 }}>
                      <Table size="small">
                        <TableHead>
                          <TableRow sx={{ "& th": { bgcolor: "#050f0b", color: "#8fa89d", fontWeight: 700, borderBottom: "1px solid rgba(61, 255, 174, 0.15)" } }}>
                            <TableCell>Forensic Assertion</TableCell>
                            <TableCell>State</TableCell>
                            <TableCell>Observation Rationale</TableCell>
                          </TableRow>
                        </TableHead>
                        <TableBody>
                          {(inv?.evidentiary_states || []).map((st, i) => (
                            <TableRow key={i} hover sx={{ "& td": { borderColor: "rgba(61, 255, 174, 0.06)", py: 1.2 } }}>
                              <TableCell sx={{ fontWeight: 700, color: "#eefaf4" }}>{st.finding}</TableCell>
                              <TableCell>
                                <EvidenceStatusBadge status={st.state} />
                              </TableCell>
                              <TableCell sx={{ color: "#8fa89d", fontSize: 12 }}>{st.detail}</TableCell>
                            </TableRow>
                          ))}
                        </TableBody>
                      </Table>
                    </TableContainer>
                  </Box>
                )}

                {/* TAB 4: TASKS */}
                {tab === 4 && (
                  <Box sx={{ p: 2.5, flex: 1, overflowY: "auto" }}>
                    <Typography variant="subtitle1" sx={{ fontWeight: 700, color: "#eefaf4", mb: 1 }}>
                      Examiner Verification Checklist & Investigation Tasks
                    </Typography>
                    <Typography variant="caption" sx={{ color: "#8fa89d", display: "block", mb: 2 }}>
                      Derived from active evidentiary gaps and missing artifact correlations.
                    </Typography>
                    <TableContainer sx={{ border: "1px solid rgba(61, 255, 174, 0.12)", borderRadius: "10px" }}>
                      <Table size="small">
                        <TableHead>
                          <TableRow sx={{ "& th": { bgcolor: "#050f0b", color: "#8fa89d", fontWeight: 700, borderBottom: "1px solid rgba(61, 255, 174, 0.15)" } }}>
                            <TableCell>Priority</TableCell>
                            <TableCell>Action Item</TableCell>
                            <TableCell>Forensic Reason</TableCell>
                            <TableCell>Status</TableCell>
                            <TableCell align="right">Controls</TableCell>
                          </TableRow>
                        </TableHead>
                        <TableBody>
                          {recs.map((r) => (
                            <TableRow key={r.id} hover sx={{ "& td": { borderColor: "rgba(61, 255, 174, 0.06)", py: 1.2 } }}>
                              <TableCell sx={{ fontFamily: "JetBrains Mono, monospace", color: "#3dffae", fontWeight: 700 }}>#{r.priority}</TableCell>
                              <TableCell sx={{ fontWeight: 700, color: "#eefaf4" }}>{r.action}</TableCell>
                              <TableCell sx={{ color: "#8fa89d", fontSize: 12 }}>{r.reason}</TableCell>
                              <TableCell>
                                <Chip
                                  size="small"
                                  label={r.status?.replace("_", " ")}
                                  sx={{
                                    height: 20,
                                    fontSize: 10,
                                    fontWeight: 700,
                                    bgcolor: r.status === "verified" ? "rgba(61, 255, 174, 0.15)" : "rgba(246, 184, 74, 0.1)",
                                    color: r.status === "verified" ? "#3dffae" : "#f6b84a",
                                    border: `1px solid ${r.status === "verified" ? "rgba(61, 255, 174, 0.3)" : "rgba(246, 184, 74, 0.3)"}`,
                                  }}
                                />
                              </TableCell>
                              <TableCell align="right">
                                <Button
                                  size="small"
                                  variant="outlined"
                                  onClick={() => updateRec(r.id, r.status === "verified" ? "pending_examiner_verification" : "verified")}
                                  sx={{ fontSize: 10, py: 0.2, borderColor: "rgba(61, 255, 174, 0.25)", color: "#3dffae" }}
                                >
                                  {r.status === "verified" ? "Re-open" : "Mark Verified"}
                                </Button>
                              </TableCell>
                            </TableRow>
                          ))}
                        </TableBody>
                      </Table>
                    </TableContainer>
                  </Box>
                )}

                {/* TAB 5: REPORT PREVIEW */}
                {tab === 5 && (
                  <Box sx={{ p: 2.5, flex: 1, overflowY: "auto" }}>
                    <Stack direction="row" justifyContent="space-between" alignItems="center" sx={{ mb: 2 }}>
                      <Typography variant="subtitle1" sx={{ fontWeight: 700, color: "#eefaf4" }}>Evidence-Linked Investigation Report</Typography>
                      <Button
                        variant="contained"
                        onClick={handleDownloadReport}
                        disabled={reportDownload.loading}
                        startIcon={
                          reportDownload.loading ? (
                            <CircularProgress size={14} sx={{ color: "#020806" }} />
                          ) : (
                            <DescriptionIcon sx={{ fontSize: 14 }} />
                          )
                        }
                        sx={{
                          bgcolor: "#3dffae",
                          color: "#020806",
                          fontWeight: 700,
                          "&.Mui-disabled": { bgcolor: "rgba(61, 255, 174, 0.2)", color: "#52685e" },
                        }}
                      >
                        {reportDownload.loading ? "Generating…" : "Download PDF Report"}
                      </Button>
                    </Stack>
                    <Paper sx={{ p: 2.5, bgcolor: "#050f0b", border: "1px solid rgba(61, 255, 174, 0.12)", borderRadius: "10px" }}>
                      <Typography variant="h6" sx={{ color: "#3dffae", fontWeight: 700 }}>{headerCase?.title}</Typography>
                      <Typography variant="body2" sx={{ color: "#8fa89d", my: 1, fontFamily: "JetBrains Mono, monospace", fontSize: 11.5 }}>
                        Case: {headerCase?.case_number} | Examiner: {headerCase?.investigator} | Status: {headerCase?.status}
                      </Typography>
                      <Divider sx={{ my: 1.5, borderColor: "rgba(61, 255, 174, 0.1)" }} />
                      <Typography variant="subtitle2" sx={{ fontWeight: 700, color: "#eefaf4" }}>Summary Finding:</Typography>
                      <Typography variant="body2" sx={{ color: "#8fa89d", mb: 2, fontSize: 13, lineHeight: 1.6 }}>
                        {finding?.body || "Investigation findings synthesized across all parsed artifact sources."}
                      </Typography>
                    </Paper>
                  </Box>
                )}

                {/* TAB 6: FORENSIC SECURITY AUDIT TRAIL */}
                {tab === 6 && (
                  <Box sx={{ p: 2.5, flex: 1, overflowY: "auto" }}>
                    <Stack direction="row" justifyContent="space-between" alignItems="center" sx={{ mb: 2 }}>
                      <Box>
                        <Typography variant="subtitle1" sx={{ fontWeight: 800, color: "#3dffae" }}>
                          Security Audit Trail & Session Log
                        </Typography>
                        <Typography variant="caption" sx={{ color: "#8fa89d", fontSize: 11 }}>
                          Immutable chain-of-custody and user action records for this forensic session
                        </Typography>
                      </Box>

                      <Button
                        size="small"
                        variant="outlined"
                        onClick={() => setAuditModalOpen(true)}
                        startIcon={<SecurityIcon sx={{ fontSize: 13 }} />}
                        sx={{ borderColor: "rgba(61, 255, 174, 0.3)", color: "#3dffae", fontSize: 11 }}
                      >
                        Open Full Audit Console
                      </Button>
                    </Stack>

                    <Paper sx={{ p: 2, bgcolor: "#050f0b", border: "1px solid rgba(61, 255, 174, 0.12)", borderRadius: "10px" }}>
                      <Typography variant="body2" sx={{ color: "#8fa89d", mb: 2 }}>
                        Every evidence access, timeline query, AI synthesis, and case modification is cryptographically associated with the active persona (<b>{currentUser.name}</b> · <code>{currentUser.role}</code>) and logged to the local audit vault.
                      </Typography>
                    </Paper>
                  </Box>
                )}

                {/* TAB 7: USER MANAGEMENT CONSOLE (ADMIN ONLY) */}
                {tab === 7 && isAdmin && (
                  <Box sx={{ p: 2.5, flex: 1, overflowY: "auto" }}>
                    <Stack direction="row" justifyContent="space-between" alignItems="center" sx={{ mb: 2 }}>
                      <Box>
                        <Typography variant="subtitle1" sx={{ fontWeight: 800, color: "#3dffae" }}>
                          Personnel Access & Case Scope Governance
                        </Typography>
                        <Typography variant="caption" sx={{ color: "#8fa89d", fontSize: 11 }}>
                          Manage forensic roles, activate accounts, and assign investigation permissions
                        </Typography>
                      </Box>

                      <Button
                        size="small"
                        variant="contained"
                        onClick={() => setUserMgmtModalOpen(true)}
                        startIcon={<AdminPanelSettingsIcon sx={{ fontSize: 14 }} />}
                        sx={{ bgcolor: "#3dffae", color: "#020806", fontWeight: 800, fontSize: 11 }}
                      >
                        Open User Management Console
                      </Button>
                    </Stack>
                  </Box>
                )}
              </>
            )}
          </Paper>

          {/* RIGHT PANEL: PERSISTENT LOCAL AI COPILOT WORKSPACE */}
          <LocalAiCopilot
            llmStatus={llmStatus}
            answer={answer}
            generator={generator}
            inv={inv}
            answerMeta={answerMeta}
            chatViewMode={chatViewMode}
            setChatViewMode={setChatViewMode}
            busy={busy}
            q={q}
            setQ={setQ}
            ask={ask}
            focusEvidence={focusEvidence}
            onOpenSettings={() => setLlmModal(true)}
            selectedEvent={selectedEvent}
            setSelectedEvent={setSelectedEvent}
            caseNumber={headerCase?.case_number}
            artifactCount={timeline.length}
          />

        </Box>

      </Box>

      {/* Artifact Inspector Drawer */}
      <EventInspectorDrawer
        open={inspectorOpen}
        onClose={() => setInspectorOpen(false)}
        event={selectedEvent}
        timeline={filteredTimeline}
        onSelectEvent={handleSelectEvent}
        onAskAi={(query) => {
          setQ(query);
          ask(query);
        }}
      />

      {/* Login / Authenticate Credentials Modal */}
      <LoginModal
        open={loginModalOpen}
        onClose={() => setLoginModalOpen(false)}
      />

      {/* Full Security Audit Trail Modal */}
      <AuditTrailModal
        open={auditModalOpen}
        onClose={() => setAuditModalOpen(false)}
      />

      {/* Full User & Role Management Console Modal (Admin) */}
      <UserManagementModal
        open={userMgmtModalOpen}
        onClose={() => setUserMgmtModalOpen(false)}
        availableCases={cases}
      />

      {/* Case Creation Dialog */}
      <NewCaseModal
        open={open}
        onClose={() => setOpen(false)}
        form={form}
        setForm={setForm}
        onCreate={createCase}
      />

      {/* Ingest Summary Dialog */}
      <IngestModal
        ingestModal={ingestModal}
        onClose={() => setIngestModal(null)}
      />

      {/* Evidence Acquisition Modal Dialog */}
      <AcquireModal
        open={acquireModal}
        onClose={() => setAcquireModal(false)}
        acquireMode={acquireMode}
        setAcquireMode={setAcquireMode}
        policy={policy}
        setPolicy={setPolicy}
        onExecute={acquireEvidence}
      />

      {/* Local LLM (llama3.2:3b) Configuration & Status Dialog */}
      <LlmConfigModal
        open={llmModal}
        onClose={() => setLlmModal(false)}
        llmConfig={llmConfig}
        setLlmConfig={setLlmConfig}
        llmStatus={llmStatus}
        setLlmStatus={setLlmStatus}
        testingLlm={testingLlm}
        setTestingLlm={setTestingLlm}
        llmTestMsg={llmTestMsg}
        setLlmTestMsg={setLlmTestMsg}
        api={api}
      />

      {/* Report download error surfacing (401 session expiry, 403 permission,
          server failures) — never rendered as a downloaded PDF. */}
      <Snackbar
        open={Boolean(reportDownload.error)}
        autoHideDuration={6000}
        onClose={() => setReportDownload((s) => ({ ...s, error: null }))}
        anchorOrigin={{ vertical: "bottom", horizontal: "center" }}
      >
        <Alert
          severity="error"
          variant="filled"
          onClose={() => setReportDownload((s) => ({ ...s, error: null }))}
          sx={{ width: "100%" }}
        >
          {reportDownload.error}
        </Alert>
      </Snackbar>
    </Box>
  );
}
