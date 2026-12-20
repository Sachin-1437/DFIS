import React, { createContext, useContext, useState, useEffect, useCallback } from "react";
import {
  getStoredToken,
  setStoredToken,
  clearStoredToken,
  registerUnauthorizedHandler,
} from "../utils/api.js";

// Standard preset demonstration personas for form prefill / development mode
export const DEFAULT_USERS = [
  {
    id: 1,
    username: "examiner01",
    name: "A. Rao",
    email: "examiner01@dfis.local",
    role: "EXAMINER",
    status: "ACTIVE",
    badge: "Lead Forensic Examiner",
    avatar: "R",
    assignedCases: ["CASE-DEMO", "CASE-001", "CASE-002", "CASE-003"],
  },
  {
    id: 2,
    username: "admin01",
    name: "Sarah Chen",
    email: "admin01@dfis.local",
    role: "ADMIN",
    status: "ACTIVE",
    badge: "System Administrator",
    avatar: "S",
    assignedCases: ["*"],
  },
  {
    id: 3,
    username: "analyst01",
    name: "Marcus Vance",
    email: "analyst01@dfis.local",
    role: "ANALYST",
    status: "ACTIVE",
    badge: "DFIR Forensic Analyst",
    avatar: "M",
    assignedCases: ["CASE-DEMO", "CASE-001"],
  },
  {
    id: 4,
    username: "viewer01",
    name: "Legal Counsel",
    email: "viewer01@dfis.local",
    role: "VIEWER",
    status: "ACTIVE",
    badge: "Audit & Compliance Reviewer",
    avatar: "L",
    assignedCases: ["CASE-DEMO"],
  },
];

const INITIAL_AUDIT_LOGS = [
  {
    id: "log_1",
    timestamp: "2026-09-20 03:32:24",
    actor: "examiner01 (A. Rao)",
    role: "EXAMINER",
    action: "CASE_INGESTION_INITIALIZED",
    resourceType: "CASE",
    resourceId: "CASE-DEMO",
    ipAddress: "127.0.0.1 (Local Workstation)",
    details: "Ingested evidence container CASE-DEMO.zip (SHA-256 verified)",
  },
  {
    id: "log_2",
    timestamp: "2026-09-20 03:40:00",
    actor: "examiner01 (A. Rao)",
    role: "EXAMINER",
    action: "EVIDENCE_VERIFIED",
    resourceType: "EVIDENCE",
    resourceId: "#1 (CASE-DEMO.zip)",
    ipAddress: "127.0.0.1 (Local Workstation)",
    details: "Integrity check passed: c86130316500e97ad8e48c14f2b20d26...",
  },
  {
    id: "log_3",
    timestamp: "2026-09-20 03:45:30",
    actor: "admin01 (Sarah Chen)",
    role: "ADMIN",
    action: "RBAC_POLICY_ENFORCED",
    resourceType: "SECURITY",
    resourceId: "AIR_GAP_POLICY",
    ipAddress: "127.0.0.1 (Local Workstation)",
    details: "Enforced role-based access control and case isolation",
  },
];

function formatUserProfile(user) {
  if (!user) return null;
  const roleUpper = (user.role || "VIEWER").toUpperCase();
  const displayName = user.full_name || user.username || "Practitioner";
  const avatarLetter = (displayName[0] || user.username?.[0] || "U").toUpperCase();

  let badge = "Forensic Practitioner";
  if (roleUpper === "ADMIN") badge = "System Administrator";
  else if (roleUpper === "EXAMINER") badge = "Lead Forensic Examiner";
  else if (roleUpper === "ANALYST") badge = "DFIR Forensic Analyst";
  else if (roleUpper === "VIEWER") badge = "Audit & Compliance Reviewer";

  return {
    ...user,
    id: user.id,
    username: user.username,
    email: user.email || `${user.username}@dfis.local`,
    name: displayName,
    full_name: displayName,
    role: roleUpper,
    raw_role: user.role?.toLowerCase(),
    status: user.is_active ? "ACTIVE" : "DISABLED",
    badge,
    avatar: avatarLetter,
    assignedCases: user.assigned_cases || (roleUpper === "ADMIN" ? ["*"] : ["CASE-DEMO", "CASE-001", "CASE-002", "CASE-003"]),
    permissions: {
      canCreateCase: roleUpper === "ADMIN" || roleUpper === "EXAMINER",
      canAcquire: roleUpper === "ADMIN" || roleUpper === "EXAMINER",
      canImport: roleUpper === "ADMIN" || roleUpper === "EXAMINER",
      canVerifyEvidence: roleUpper !== "VIEWER",
      canUseAi: true,
      canExportReport: true,
      canManageUsers: roleUpper === "ADMIN",
    },
  };
}

// Exported so regression tests can render the home navigation with an explicit
// authenticated / signed-out context value (same context the provider supplies).
export const AuthContext = createContext(null);

export function AuthProvider({ children }) {
  const [token, setToken] = useState(() => getStoredToken());
  const [currentUser, setCurrentUser] = useState(null);
  const [expiresAt, setExpiresAt] = useState(null);
  const [isLoading, setIsLoading] = useState(true);

  const [auditLogs, setAuditLogs] = useState(() => {
    try {
      const saved = localStorage.getItem("dfis_audit_logs");
      if (saved) return JSON.parse(saved);
    } catch {}
    return INITIAL_AUDIT_LOGS;
  });

  const [loginModalOpen, setLoginModalOpen] = useState(false);
  const [auditModalOpen, setAuditModalOpen] = useState(false);
  const [userMgmtModalOpen, setUserMgmtModalOpen] = useState(false);

  const [authConfig, setAuthConfig] = useState({
    demo_mode: false,
    registration_enabled: false,
  });

  const fetchAuthConfig = useCallback(async () => {
    try {
      const res = await fetch("/api/auth/config");
      if (res.ok) {
        const data = await res.json();
        if (data && typeof data === "object" && !Array.isArray(data)) {
          setAuthConfig({
            demo_mode: data.demo_mode === true,
            registration_enabled: data.registration_enabled === true,
          });
          return;
        }
      }
      // If response is not ok or payload is invalid, strictly fail closed
      setAuthConfig({ demo_mode: false, registration_enabled: false });
    } catch {
      // Fail closed on any network error, timeout, or malformed JSON
      setAuthConfig({ demo_mode: false, registration_enabled: false });
    }
  }, []);

  useEffect(() => {
    fetchAuthConfig();
  }, [fetchAuthConfig]);

  useEffect(() => {
    try {
      localStorage.setItem("dfis_audit_logs", JSON.stringify(auditLogs));
    } catch {}
  }, [auditLogs]);

  const addAuditLog = useCallback((action, resourceType, resourceId, details) => {
    const actorName = currentUser ? `${currentUser.username} (${currentUser.name})` : "System / Anonymous";
    const actorRole = currentUser ? currentUser.role : "ANONYMOUS";
    const newLog = {
      id: `log_${Date.now().toString(16)}`,
      timestamp: new Date().toISOString().replace("T", " ").slice(0, 19),
      actor: actorName,
      role: actorRole,
      action,
      resourceType,
      resourceId: String(resourceId || "—"),
      ipAddress: "127.0.0.1 (Local Workstation)",
      details: details || "Action verified by forensic audit engine",
    };
    setAuditLogs((prev) => [newLog, ...prev]);
  }, [currentUser]);

  // Session Restoration & Validation on Mount
  const restoreSession = useCallback(async () => {
    const stored = getStoredToken();
    if (!stored) {
      setToken(null);
      setCurrentUser(null);
      setIsLoading(false);
      return;
    }

    try {
      const res = await fetch("/api/auth/me", {
        headers: { Authorization: `Bearer ${stored}` },
      });
      if (res.ok) {
        const userProfile = await res.json();
        // Guard against race conditions: Only apply if session in storage hasn't been replaced
        if (getStoredToken() === stored) {
          setCurrentUser(formatUserProfile(userProfile));
          setToken(stored);
        }
      } else {
        // Token invalid or expired
        // Guard against race conditions: Only clear if session in storage is still the invalid one
        if (getStoredToken() === stored) {
          clearStoredToken();
          setToken(null);
          setCurrentUser(null);
        }
      }
    } catch (err) {
      console.warn("Session validation error:", err);
      // Keep state clear on network error with invalid token only if token unchanged
      if (getStoredToken() === stored) {
        clearStoredToken();
        setToken(null);
        setCurrentUser(null);
      }
    } finally {
      if (getStoredToken() === stored || !getStoredToken()) {
        setIsLoading(false);
      }
    }
  }, []);

  useEffect(() => {
    restoreSession();
  }, [restoreSession]);

  // Register 401 Unauthorized Interceptor handler
  useEffect(() => {
    registerUnauthorizedHandler(() => {
      setToken(null);
      setCurrentUser(null);
      setExpiresAt(null);
      setLoginModalOpen(true);
    });
  }, []);

  // Login via POST /api/auth/login
  const login = async (username, password) => {
    try {
      const cleanUsername = (username || "").trim();
      const cleanPassword = (password || "").trim();

      if (!cleanUsername || !cleanPassword) {
        return { success: false, error: "Please provide both username and password." };
      }

      const response = await fetch("/api/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          username: cleanUsername,
          password: cleanPassword,
        }),
      });

      if (!response.ok) {
        let errorDetail = "Invalid username or password.";
        try {
          const errData = await response.json();
          if (errData?.detail) errorDetail = errData.detail;
        } catch {}
        return { success: false, error: errorDetail };
      }

      const data = await response.json();
      setStoredToken(data.access_token);
      setToken(data.access_token);
      setExpiresAt(data.expires_at);

      const formatted = formatUserProfile(data.user);
      setCurrentUser(formatted);
      setIsLoading(false);
      setLoginModalOpen(false);

      addAuditLog(
        "LOGIN_SUCCESS",
        "AUTHENTICATION",
        formatted.username,
        `Authenticated via secure workstation session (${formatted.role})`
      );

      return { success: true, user: formatted };
    } catch (err) {
      console.error("Login request failed:", err);
      return { success: false, error: "Authentication server unreachable. Please try again." };
    }
  };

  // Logout via POST /api/auth/logout
  const logout = async () => {
    const activeToken = token || getStoredToken();
    const uname = currentUser?.username || "user";

    // 1. Clear local session state FIRST so the signed-out UI (e.g. the home
    //    page "Sign in" action) is restored immediately and cannot be left
    //    showing a stale identity while the revocation request is in flight.
    clearStoredToken();
    setToken(null);
    setCurrentUser(null);
    setExpiresAt(null);

    addAuditLog("LOGOUT", "AUTHENTICATION", uname, `User logged out of workstation session`);

    // 2. Best-effort backend revocation using the captured token. The local
    //    session is already cleared above regardless of the outcome.
    if (activeToken) {
      try {
        await fetch("/api/auth/logout", {
          method: "POST",
          headers: { Authorization: `Bearer ${activeToken}` },
        });
      } catch (err) {
        console.warn("Backend logout notification failed:", err);
      }
    }
  };

  const refreshUser = async () => {
    const stored = getStoredToken();
    if (!stored) return;
    try {
      const res = await fetch("/api/auth/me", {
        headers: { Authorization: `Bearer ${stored}` },
      });
      if (res.ok) {
        const userProfile = await res.json();
        if (getStoredToken() === stored) {
          setCurrentUser(formatUserProfile(userProfile));
        }
      }
    } catch {}
  };

  const can = (actionKey) => {
    if (currentUser?.role === "ADMIN") return true;
    return Boolean(currentUser?.permissions?.[actionKey]);
  };

  const hasCaseAccess = (caseNumber) => {
    if (!currentUser) return false;
    if (currentUser.role === "ADMIN") return true;
    if (currentUser.assignedCases?.includes("*")) return true;
    return Boolean(currentUser.assignedCases?.includes(caseNumber));
  };

  return (
    <AuthContext.Provider
      value={{
        token,
        currentUser,
        isAuthenticated: Boolean(token && currentUser),
        isLoading,
        login,
        logout,
        refreshUser,
        can,
        hasCaseAccess,
        auditLogs,
        addAuditLog,
        loginModalOpen,
        setLoginModalOpen,
        auditModalOpen,
        setAuditModalOpen,
        userMgmtModalOpen,
        setUserMgmtModalOpen,
        authConfig,
        refreshAuthConfig: fetchAuthConfig,
        isDemoMode: authConfig.demo_mode,
        presetUsers: authConfig.demo_mode ? DEFAULT_USERS : [],
        users: currentUser ? [currentUser] : (authConfig.demo_mode ? DEFAULT_USERS : []),
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  return useContext(AuthContext);
}
