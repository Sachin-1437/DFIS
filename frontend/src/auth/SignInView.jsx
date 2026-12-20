import React, { useState, useEffect } from "react";
import {
  Alert,
  Box,
  Button,
  Chip,
  CircularProgress,
  IconButton,
  InputAdornment,
  Paper,
  Stack,
  TextField,
  Typography,
} from "@mui/material";
import FingerprintIcon from "@mui/icons-material/Fingerprint";
import LockIcon from "@mui/icons-material/Lock";
import VisibilityIcon from "@mui/icons-material/Visibility";
import VisibilityOffIcon from "@mui/icons-material/VisibilityOff";
import SecurityIcon from "@mui/icons-material/Security";
import ArrowBackIcon from "@mui/icons-material/ArrowBack";
import ShieldCheckIcon from "@mui/icons-material/VerifiedUser";
import InfoOutlinedIcon from "@mui/icons-material/InfoOutlined";
import { useAuth } from "./AuthContext.jsx";

export default function SignInView({ onNavigate }) {
  const { isDemoMode, presetUsers, login, currentUser } = useAuth();
  const [selectedPreset, setSelectedPreset] = useState(currentUser || (isDemoMode && presetUsers?.length > 0 ? presetUsers[0] : null));
  const [username, setUsername] = useState(currentUser?.username || (isDemoMode && selectedPreset?.username ? selectedPreset.username : ""));
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [errorMessage, setErrorMessage] = useState("");
  const [usernameError, setUsernameError] = useState("");
  const [passwordError, setPasswordError] = useState("");
  const [isSubmitting, setIsSubmitting] = useState(false);

  useEffect(() => {
    if (isDemoMode && presetUsers && presetUsers.length > 0 && !selectedPreset) {
      const initial = presetUsers[0];
      setSelectedPreset(initial);
      setUsername((prev) => prev || initial.username);
    }
  }, [isDemoMode, presetUsers, selectedPreset]);

  const handleSelectPreset = (user) => {
    setSelectedPreset(user);
    setUsername(user.username || user.email);
    setPassword("");
    setErrorMessage("");
    setUsernameError("");
    setPasswordError("");
  };

  const validateForm = () => {
    let isValid = true;
    const cleanUser = username.trim();

    if (!cleanUser) {
      setUsernameError("Username or email is required.");
      isValid = false;
    } else {
      setUsernameError("");
    }

    if (!password) {
      setPasswordError("Password is required.");
      isValid = false;
    } else {
      setPasswordError("");
    }

    return isValid;
  };

  const handleLoginSubmit = async (e) => {
    e?.preventDefault();
    setErrorMessage("");

    if (!validateForm()) {
      return;
    }

    setIsSubmitting(true);
    try {
      const result = await login(username.trim(), password);
      if (result.success) {
        onNavigate("workspace");
      } else {
        setErrorMessage(result.error || "Invalid username or password.");
      }
    } catch {
      setErrorMessage("Authentication server unreachable. Please verify connection and try again.");
    } finally {
      setIsSubmitting(false);
    }
  };

  return (
    <Box
      sx={{
        minHeight: "100vh",
        bgcolor: "#020807",
        color: "#eefaf4",
        display: "flex",
        flexDirection: "column",
        position: "relative",
        overflow: "hidden",
      }}
    >
      {/* Ambient background glows */}
      <Box sx={{ position: "absolute", top: "15%", right: "10%", width: 400, height: 400, borderRadius: "50%", bgcolor: "rgba(61, 255, 174, 0.04)", filter: "blur(100px)", pointerEvents: "none" }} />
      <Box sx={{ position: "absolute", bottom: "10%", left: "10%", width: 400, height: 400, borderRadius: "50%", bgcolor: "rgba(0, 200, 140, 0.03)", filter: "blur(100px)", pointerEvents: "none" }} />

      {/* Top Header */}
      <Box
        component="header"
        sx={{
          p: { xs: "12px 20px", sm: "18px 36px" },
          borderBottom: "1px solid rgba(61, 255, 174, 0.14)",
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
          bgcolor: "rgba(2, 8, 7, 0.8)",
          backdropFilter: "blur(12px)",
        }}
      >
        <Button
          onClick={() => onNavigate("landing")}
          startIcon={<ArrowBackIcon sx={{ fontSize: 16 }} />}
          sx={{
            color: "#8fa89d",
            fontSize: 12.5,
            fontWeight: 700,
            textTransform: "none",
            "&:hover": { color: "#3dffae" },
            "&:focus-visible": { outline: "2px solid #3dffae" },
          }}
        >
          Return to DFIS Home
        </Button>

        <Stack direction="row" spacing={1} alignItems="center">
          <Box
            sx={{
              width: 28,
              height: 28,
              borderRadius: "6px",
              bgcolor: "rgba(61, 255, 174, 0.1)",
              border: "1px solid rgba(61, 255, 174, 0.3)",
              display: "flex",
              alignItems: "center",
              justifyContent: "center",
            }}
          >
            <FingerprintIcon sx={{ color: "#3dffae", fontSize: 17 }} />
          </Box>
          <Typography variant="h6" sx={{ fontWeight: 800, fontSize: 15, color: "#eefaf4" }}>
            DFIS
          </Typography>
        </Stack>
      </Box>

      {/* Main Form Center */}
      <Box
        component="main"
        sx={{
          flex: 1,
          display: "flex",
          alignItems: "center",
          justifyContent: "center",
          p: { xs: 2, sm: 3 },
          zIndex: 2,
        }}
      >
        <Paper
          elevation={0}
          sx={{
            width: "100%",
            maxWidth: 480,
            p: { xs: 2.5, sm: 3.5 },
            bgcolor: "#08140f",
            border: "1px solid rgba(61, 255, 174, 0.22)",
            borderRadius: "16px",
            boxShadow: "0 25px 80px rgba(0,0,0,0.6), 0 0 40px rgba(61, 255, 174, 0.06)",
          }}
        >
          {/* Header */}
          <Box sx={{ textAlign: "center", mb: 3 }}>
            <Box
              sx={{
                width: 44,
                height: 44,
                mx: "auto",
                mb: 1.5,
                borderRadius: "12px",
                bgcolor: "rgba(61, 255, 174, 0.1)",
                border: "1px solid rgba(61, 255, 174, 0.35)",
                display: "flex",
                alignItems: "center",
                justifyContent: "center",
                boxShadow: "0 0 20px rgba(61, 255, 174, 0.2)",
              }}
            >
              <ShieldCheckIcon sx={{ color: "#3dffae", fontSize: 24 }} />
            </Box>
            <Typography variant="h5" component="h1" sx={{ fontWeight: 800, color: "#eefaf4", letterSpacing: "-0.02em" }}>
              Sign In to DFIS
            </Typography>
            <Typography variant="body2" sx={{ color: "#8fa89d", fontSize: 12.5, mt: 0.4 }}>
              Digital Forensics Intelligence System • Secure Workstation
            </Typography>
          </Box>

          {/* Preset Persona Quick Selectors — Rendered ONLY when demo_mode is true */}
          {isDemoMode && presetUsers && presetUsers.length > 0 && (
            <>
              <Typography
                variant="caption"
                id="persona-selector-label"
                sx={{
                  color: "#52685e",
                  fontWeight: 800,
                  textTransform: "uppercase",
                  fontSize: 9.5,
                  letterSpacing: "0.08em",
                  display: "block",
                  mb: 1,
                }}
              >
                EVALUATION PERSONAS (DEMO MODE)
              </Typography>

              <Box
                role="group"
                aria-labelledby="persona-selector-label"
                sx={{
                  display: "grid",
                  gridTemplateColumns: { xs: "1fr", sm: "1fr 1fr" },
                  gap: 1,
                  mb: 2.5,
                }}
              >
                {presetUsers.map((user) => {
                  const isSelected = selectedPreset?.id === user.id;
                  return (
                    <Paper
                      key={user.id}
                      role="button"
                      tabIndex={isSubmitting ? -1 : 0}
                      aria-pressed={isSelected}
                      onClick={() => !isSubmitting && handleSelectPreset(user)}
                      onKeyDown={(e) => {
                        if (!isSubmitting && (e.key === "Enter" || e.key === " ")) {
                          e.preventDefault();
                          handleSelectPreset(user);
                        }
                      }}
                      sx={{
                        p: 1.2,
                        cursor: isSubmitting ? "not-allowed" : "pointer",
                        bgcolor: isSelected ? "rgba(61, 255, 174, 0.1)" : "#050f0b",
                        border: `1px solid ${isSelected ? "#3dffae" : "rgba(61, 255, 174, 0.12)"}`,
                        borderRadius: "8px",
                        transition: "all 0.15s ease",
                        opacity: isSubmitting ? 0.7 : 1,
                        "&:hover": { borderColor: isSubmitting ? undefined : "#3dffae" },
                        "&:focus-visible": { outline: "2px solid #3dffae" },
                      }}
                    >
                      <Stack direction="row" justifyContent="space-between" alignItems="center">
                        <Typography variant="subtitle2" sx={{ color: isSelected ? "#3dffae" : "#eefaf4", fontWeight: 800, fontSize: 12 }}>
                          {user.name}
                        </Typography>
                        <Chip
                          size="small"
                          label={user.role}
                          sx={{
                            height: 16,
                            fontSize: 8.5,
                            fontWeight: 800,
                            fontFamily: "JetBrains Mono",
                            bgcolor: isSelected ? "#3dffae" : "#0d1e16",
                            color: isSelected ? "#020806" : "#8fa89d",
                          }}
                        />
                      </Stack>
                      <Typography variant="caption" sx={{ color: "#8fa89d", fontSize: 10, display: "block", mt: 0.3 }}>
                        {user.badge}
                      </Typography>
                    </Paper>
                  );
                })}
              </Box>
            </>
          )}

          {/* Top-Level Authentication Error Alert */}
          {errorMessage && (
            <Alert
              severity="error"
              role="alert"
              sx={{
                mb: 2,
                bgcolor: "rgba(255, 101, 101, 0.12)",
                color: "#ff8585",
                border: "1px solid rgba(255, 101, 101, 0.3)",
                fontSize: 12,
                "& .MuiAlert-icon": { color: "#ff6565" },
              }}
            >
              {errorMessage}
            </Alert>
          )}

          {/* Form */}
          <Box
            component="form"
            onSubmit={handleLoginSubmit}
            noValidate
            aria-busy={isSubmitting}
            sx={{ display: "flex", flexDirection: "column", gap: 1.8 }}
          >
            <TextField
              fullWidth
              size="small"
              id="signin-username"
              name="username"
              label="USERNAME OR EMAIL"
              autoComplete="username"
              required
              value={username}
              disabled={isSubmitting}
              error={Boolean(usernameError)}
              helperText={usernameError}
              onChange={(e) => {
                setUsername(e.target.value);
                if (usernameError) setUsernameError("");
                if (errorMessage) setErrorMessage("");
              }}
              onBlur={() => {
                if (!username.trim()) setUsernameError("Username or email is required.");
              }}
              InputProps={{
                startAdornment: (
                  <InputAdornment position="start">
                    <SecurityIcon sx={{ color: usernameError ? "#ff6565" : "#52685e", fontSize: 16 }} />
                  </InputAdornment>
                ),
              }}
              sx={{
                bgcolor: "#050f0b",
                borderRadius: "8px",
                "& .MuiOutlinedInput-root": {
                  fontSize: 12.5,
                  fontFamily: "JetBrains Mono",
                  "& fieldset": { borderColor: usernameError ? "#ff6565" : "rgba(61, 255, 174, 0.15)" },
                  "&:hover fieldset": { borderColor: usernameError ? "#ff6565" : "#3dffae" },
                  "&.Mui-focused fieldset": { borderColor: usernameError ? "#ff6565" : "#3dffae" },
                },
                "& .MuiFormHelperText-root": {
                  color: "#ff8585",
                  fontSize: 10.5,
                  mt: 0.4,
                },
              }}
            />

            <TextField
              fullWidth
              size="small"
              id="signin-password"
              name="password"
              type={showPassword ? "text" : "password"}
              label="PASSWORD"
              autoComplete="current-password"
              required
              value={password}
              disabled={isSubmitting}
              placeholder="Enter password..."
              error={Boolean(passwordError)}
              helperText={passwordError}
              onChange={(e) => {
                setPassword(e.target.value);
                if (passwordError) setPasswordError("");
                if (errorMessage) setErrorMessage("");
              }}
              onBlur={() => {
                if (!password) setPasswordError("Password is required.");
              }}
              InputProps={{
                startAdornment: (
                  <InputAdornment position="start">
                    <LockIcon sx={{ color: passwordError ? "#ff6565" : "#52685e", fontSize: 16 }} />
                  </InputAdornment>
                ),
                endAdornment: (
                  <InputAdornment position="end">
                    <IconButton
                      size="small"
                      aria-label={showPassword ? "Hide password" : "Show password"}
                      onClick={() => setShowPassword(!showPassword)}
                      disabled={isSubmitting}
                      sx={{ color: "#52685e", "&:hover": { color: "#3dffae" } }}
                    >
                      {showPassword ? <VisibilityOffIcon sx={{ fontSize: 16 }} /> : <VisibilityIcon sx={{ fontSize: 16 }} />}
                    </IconButton>
                  </InputAdornment>
                ),
              }}
              sx={{
                bgcolor: "#050f0b",
                borderRadius: "8px",
                "& .MuiOutlinedInput-root": {
                  fontSize: 12.5,
                  fontFamily: "JetBrains Mono",
                  "& fieldset": { borderColor: passwordError ? "#ff6565" : "rgba(61, 255, 174, 0.15)" },
                  "&:hover fieldset": { borderColor: passwordError ? "#ff6565" : "#3dffae" },
                  "&.Mui-focused fieldset": { borderColor: passwordError ? "#ff6565" : "#3dffae" },
                },
                "& .MuiFormHelperText-root": {
                  color: "#ff8585",
                  fontSize: 10.5,
                  mt: 0.4,
                },
              }}
            />

            <Button
              type="submit"
              fullWidth
              variant="contained"
              disabled={isSubmitting}
              sx={{
                mt: 0.8,
                py: 1.2,
                bgcolor: "#3dffae",
                color: "#020806",
                fontWeight: 800,
                fontSize: 13,
                borderRadius: "8px",
                boxShadow: "0 0 20px rgba(61, 255, 174, 0.3)",
                transition: "all 0.15s ease",
                "&:hover": { bgcolor: "#6dffc7", boxShadow: "0 0 30px rgba(61, 255, 174, 0.5)" },
                "&:focus-visible": { outline: "2px solid #3dffae" },
                "&.Mui-disabled": { bgcolor: "rgba(61, 255, 174, 0.2)", color: "#52685e" },
              }}
            >
              {isSubmitting ? (
                <Stack direction="row" spacing={1} alignItems="center">
                  <CircularProgress size={16} sx={{ color: "#020806" }} />
                  <span>Authenticating...</span>
                </Stack>
              ) : (
                "Sign In to Workstation"
              )}
            </Button>
          </Box>

          <Stack direction="row" justifyContent="center" alignItems="center" spacing={1} sx={{ mt: 2.5, fontSize: 12, color: "#8fa89d" }}>
            <InfoOutlinedIcon sx={{ fontSize: 14, color: "#52685e" }} />
            <span>Need an account?</span>
            <button
              type="button"
              onClick={() => onNavigate("signup")}
              style={{
                background: "none",
                border: "none",
                color: "#3dffae",
                fontWeight: 700,
                cursor: "pointer",
                padding: 0,
                textDecoration: "underline",
              }}
            >
              Sign Up
            </button>
          </Stack>
        </Paper>
      </Box>
    </Box>
  );
}
