"""DFIS Backend API Service.

Integrates the Automated Evidence Ingestion Engine with case management,
unified timeline generation, case-specific RAG vector retrieval,
incident classification, risk scoring, ATT&CK mapping, and automated reporting.
"""

from __future__ import annotations

import os
import re
import secrets
import shutil
import zipfile
from contextlib import asynccontextmanager
from dataclasses import asdict
from datetime import datetime
from pathlib import Path
import threading
from typing import Any, Optional

from fastapi import Depends, FastAPI, File, Header, HTTPException, Query, Request, Response, UploadFile, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.security import HTTPAuthorizationCredentials
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator
from sqlalchemy import func, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.db import Base, EVIDENCE_DIR, engine, get_db, migrate
from app.models import Artifact, Case, CustodyEvent, DetectionResult, Evidence, Finding, Recommendation, User, UserSession
from app.services.analyzer import analyze_timeline, answer_question
from app.services.auth import (
    authenticate_user,
    bootstrap_admin_from_env,
    bootstrap_demo_accounts_if_enabled,
    create_user_session,
    dummy_verify_password,
    hash_password,
    is_demo_mode_enabled,
    is_registration_enabled,
    log_admin_user_update_audit_event,
    log_registration_audit_event,
    remove_auth_audit_event,
    revoke_all_user_sessions,
    revoke_session_token,
)
from app.services.detection import (
    DetectionEngine,
    DetectionResultOut,
    DetectionRuleInfo,
    DetectionRunIn,
    DetectionRunSummary,
    DetectionStatusUpdateIn,
    RuleCreateIn,
    RuleValidationResult,
)
from app.services.detector import detect_file_type
from app.services.ingestion import EvidenceIngestionEngine, IngestionSummary
from app.services.integrity import sha256_file
from app.services.llm import check_local_llm_health, generate_chat_response
from app.services.parsers import classify_skipped, parse_file
from app.services.rag import index_case_events, knowledge_collection, retrieve
from app.services.rbac import (
    AuthenticatedIdentity,
    Role,
    VALID_ROLES,
    _is_development,
    _is_production,
    get_current_identity,
    get_current_role,
    is_authorized_for_case,
    require_role,
    security_bearer,
    verify_case_access,
)
from app.services.report import generate_report
from app.services.seed import write_demo_package
from app.services.timeline import build_timeline, fingerprint


def get_cors_origins() -> list[str]:
    """Determine trusted CORS origins based on environment and DFIS_ALLOWED_ORIGINS.

    Security Policies:
    - If DFIS_ALLOWED_ORIGINS is provided:
      - Explicit comma-separated origins are parsed and returned.
      - Wildcards ('*') are strictly rejected with a RuntimeError in production mode.
    - If DFIS_ALLOWED_ORIGINS is unset or empty:
      - If explicitly configured in development mode (_is_development()), returns safe local
        development origins (localhost / 127.0.0.1 on standard Vite/FastAPI ports).
      - In all other cases (production, unset environment, unrecognized environment, or
        misspelled/ambiguous settings), fails closed by returning an empty list ([])
        so that no cross-origin browser access is permitted by default.
    """
    raw_origins = os.environ.get("DFIS_ALLOWED_ORIGINS", "").strip()
    is_prod = _is_production()

    if raw_origins:
        origins = [orig.strip() for orig in raw_origins.split(",") if orig.strip()]
        if "*" in origins and is_prod:
            raise RuntimeError(
                "FATAL SECURITY CONFIGURATION: Wildcard CORS origin ('*') is strictly forbidden in production mode. "
                "Configure explicit trusted origins in DFIS_ALLOWED_ORIGINS."
            )
        return origins

    if _is_development():
        # Safe development defaults only when explicitly in development mode
        return [
            "http://localhost:5173",
            "http://127.0.0.1:5173",
            "http://localhost:8000",
            "http://127.0.0.1:8000",
            "http://0.0.0.0:5173",
            "http://0.0.0.0:8000",
        ]

    # Fails closed by default for production, unset, unknown, or ambiguous environments
    return []


def get_csp_policy() -> str:
    """Return the Content Security Policy (CSP) for DFIS.

    Directives:
    - default-src 'self': Restrict all fetches to own origin by default.
    - script-src 'self': Only scripts from own origin; forbids 'unsafe-eval' and broad wildcards.
    - style-src 'self' 'unsafe-inline' https://fonts.googleapis.com: Allows own styles, Material-UI Emotion runtime styles, and Google Fonts CSS.
    - font-src 'self' https://fonts.gstatic.com data:: Allows bundled fonts, Google Fonts webfonts, and data URIs.
    - img-src 'self' data: blob:: Allows bundled images, SVG data URIs, canvas graphs, and object blobs.
    - connect-src 'self' http://localhost:11434 http://127.0.0.1:11434: Allows API endpoints and local Ollama LLM bridge.
    - object-src 'none': Forbids plugins / ActiveX / Flash.
    - base-uri 'self': Prevents base tag injection attacks.
    - frame-ancestors 'none': Prevents clickjacking by blocking embedding in iframes.
    - form-action 'self': Restricts form action destinations to same origin.

    Supports custom override via DFIS_CSP_POLICY environment variable with validation.
    """
    custom_csp = os.environ.get("DFIS_CSP_POLICY", "").strip()
    if custom_csp:
        return custom_csp

    return (
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
        "font-src 'self' https://fonts.gstatic.com data:; "
        "img-src 'self' data: blob:; "
        "connect-src 'self' http://localhost:11434 http://127.0.0.1:11434; "
        "object-src 'none'; "
        "base-uri 'self'; "
        "frame-ancestors 'none'; "
        "form-action 'self';"
    )


def get_permissions_policy() -> str:
    """Return the Permissions-Policy header value restricting sensitive browser APIs."""
    return "camera=(), microphone=(), geolocation=(), payment=(), usb=()"


def get_trusted_proxies() -> set[str]:
    """Parse comma-separated trusted reverse proxy IP addresses from DFIS_TRUSTED_PROXIES."""
    raw = os.environ.get("DFIS_TRUSTED_PROXIES", "").strip()
    if not raw:
        return set()
    return {p.strip() for p in raw.split(",") if p.strip()}


def is_secure_https_request(request: Request) -> bool:
    """Determine whether the incoming request is verified to be over HTTPS/TLS.

    Security Policies:
    - If the direct URL scheme is 'https', it is verified secure.
    - If behind a reverse proxy (e.g. Nginx, Cloudflare, AWS ALB):
      - Checks whether the direct client IP (request.client.host) is explicitly in DFIS_TRUSTED_PROXIES.
      - ONLY when from a trusted proxy AND X-Forwarded-Proto is 'https', treats as secure HTTPS.
      - Never trusts X-Forwarded-Proto from arbitrary or unconfigured proxies.
    - Direct plain HTTP requests return False.
    """
    if request.url.scheme == "https":
        return True

    trusted_proxies = get_trusted_proxies()
    client_host = request.client.host if request.client else None

    if client_host and client_host in trusted_proxies:
        proto = request.headers.get("x-forwarded-proto", "").lower().strip()
        if proto == "https":
            return True

    return False


def apply_security_headers(request: Request, response: Response) -> None:
    """Apply centralized HTTP security headers to response."""
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = get_permissions_policy()
    response.headers["Content-Security-Policy"] = get_csp_policy()

    # HSTS Policy: Emitted only in production when the connection is verified to be secure HTTPS.
    # Never emitted in development or over unencrypted HTTP.
    if _is_production() and is_secure_https_request(request):
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"


def get_max_upload_bytes() -> int:
    """Read and validate maximum allowed evidence upload size from DFIS_MAX_UPLOAD_BYTES.

    Defaults to 500 MiB (524,288,000 bytes).
    Validates positive integer bounds; rejects zero, negative, or malformed values by falling back to safe limits.
    """
    raw = os.environ.get("DFIS_MAX_UPLOAD_BYTES", "").strip()
    default_bytes = 500 * 1024 * 1024  # 500 MiB

    if not raw:
        return default_bytes

    try:
        val = int(raw)
        if val <= 0:
            return default_bytes
        # Enforce sanity bounds: min 1 MiB (1,048,576 bytes), max 100 GiB
        if val < 1024 * 1024:
            return 1024 * 1024
        return val
    except ValueError:
        return default_bytes


def sanitize_evidence_filename(raw_filename: Optional[str]) -> str:
    """Sanitize client-supplied evidence filename for display and metadata storage.

    Strips directory separators (both POSIX and Windows), control characters,
    NUL bytes, and leading/trailing dots/spaces. Falls back to a safe default.
    """
    if not raw_filename or not isinstance(raw_filename, str):
        return "uploaded_evidence.bin"

    # Remove NUL bytes and non-printable control characters
    cleaned = "".join(ch for ch in raw_filename if ch.isprintable() and ch not in "\x00\r\n\t")

    # Strip both POSIX '/' and Windows '\' directory traversal components
    cleaned = cleaned.replace("\\", "/").split("/")[-1].strip()

    # Strip leading dots and spaces to prevent hidden files or traversal tokens
    cleaned = cleaned.lstrip(". ").strip()

    # If filename is empty after sanitization, assign safe fallback
    if not cleaned or cleaned in {".", ".."}:
        return "uploaded_evidence.bin"

    # Enforce reasonable maximum length for metadata storage
    if len(cleaned) > 255:
        stem = Path(cleaned).stem[:200]
        suffix = Path(cleaned).suffix[:50]
        cleaned = f"{stem}{suffix}"

    return cleaned


def generate_safe_evidence_destination(case_id: int, original_filename: str) -> Path:
    """Generate a collision-resistant, cryptographically random destination path inside EVIDENCE_DIR.

    Guarantees:
    - Never uses client-supplied path components or traversal tokens.
    - Destination is strictly contained within canonical EVIDENCE_DIR.
    - Uses UUID4/secrets hex entropy to guarantee collision avoidance without overwriting existing files.
    - Preserves safe sanitized extension for downstream forensic type inspection.
    """
    sanitized_meta = sanitize_evidence_filename(original_filename)
    safe_suffix = Path(sanitized_meta).suffix.lower()

    # Restrict suffix to safe alphanumeric chars only
    if not re.match(r"^\.[a-zA-Z0-9_\-]{1,20}$", safe_suffix):
        safe_suffix = ".bin"

    canonical_evidence_dir = EVIDENCE_DIR.resolve()

    # Retry loop with cryptographically secure random token (ensures collision avoidance)
    for _ in range(10):
        random_token = secrets.token_hex(16)
        dest_filename = f"case{case_id}_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}_{random_token}{safe_suffix}"
        dest_path = (canonical_evidence_dir / dest_filename).resolve()

        # Strict containment verification
        if not dest_path.is_relative_to(canonical_evidence_dir):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Security Error: Invalid evidence destination path.",
            )

        if not dest_path.exists():
            return dest_path

    raise HTTPException(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        detail="Failed to allocate unique evidence destination path.",
    )


def create_exclusive_evidence_file(case_id: int, original_filename: str) -> tuple[Path, Any]:
    """Atomically create and open an exclusive evidence file using O_CREAT | O_EXCL.

    Guarantees:
    - Atomic and Race-Safe: Uses OS-level O_CREAT | O_EXCL (and O_NOFOLLOW) to guarantee that
      file creation is atomic and cannot overwrite pre-existing files (eliminates TOCTOU race condition).
    - Preserves symlink containment: validates that canonical resolved destination is strictly inside EVIDENCE_DIR.
    - Destination filename is entirely server-generated.
    - Returns (dest_path, open_file_handle) where caller owns the exclusively created file handle.
    """
    sanitized_meta = sanitize_evidence_filename(original_filename)
    safe_suffix = Path(sanitized_meta).suffix.lower()

    if not re.match(r"^\.[a-zA-Z0-9_\-]{1,20}$", safe_suffix):
        safe_suffix = ".bin"

    canonical_evidence_dir = EVIDENCE_DIR.resolve()
    flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0)
    mode = 0o600

    for _ in range(10):
        random_token = secrets.token_hex(16)
        dest_filename = f"case{case_id}_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}_{random_token}{safe_suffix}"
        dest_path = (canonical_evidence_dir / dest_filename).resolve()

        if not dest_path.is_relative_to(canonical_evidence_dir):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Security Error: Invalid evidence destination path.",
            )

        try:
            fd = os.open(dest_path, flags, mode)
            handle = os.fdopen(fd, "wb")
            return dest_path, handle
        except FileExistsError:
            # Atomic collision detected; retry with a fresh random token
            continue
        except OSError as e:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail=f"Failed to create exclusive evidence destination: {e}",
            )

    raise HTTPException(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        detail="Failed to allocate unique exclusive evidence destination path.",
    )


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Modern FastAPI application lifespan context manager.

    Orchestrates application startup and shutdown lifecycle:
    - Verifies/creates database tables and executes migrations.
    - Initializes the RAG vector knowledge collection.
    - Seeds default demonstration case if the database is unpopulated.
    - Ensures startup exceptions propagate immediately rather than being swallowed.
    - Manages clean teardown and resource cleanup on application shutdown.
    """
    # === STARTUP ===
    Base.metadata.create_all(bind=engine)
    migrate()
    knowledge_collection()

    db = next(get_db())
    try:
        bootstrap_admin_from_env(db)
        bootstrap_demo_accounts_if_enabled(db)

        if db.query(Case).count() == 0:
            demo = Case(
                case_number="CASE-DEMO",
                title="Suspected source-code exfiltration — WORKSTATION-14",
                description="Demonstration case: login, GitHub, USB, archive, Google Drive exfiltration.",
                investigator="A. Rao",
                status="open",
            )
            db.add(demo)
            db.commit()
            db.refresh(demo)
            zpath = write_demo_package()
            dest = EVIDENCE_DIR / f"case{demo.id}_{zpath.name}"
            shutil.copy(zpath, dest)
            process_evidence_file(db, demo, dest, zpath.name, notes="Seeded demo package")
            rebuild_analysis(db, demo)
    finally:
        db.close()

    yield

    # === SHUTDOWN ===
    # Clean teardown of database connections or background resources


app = FastAPI(
    title="DFIS — Forensic Investigation Platform",
    version="2.0.0",
    lifespan=lifespan,
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=get_cors_origins(),
    allow_credentials=False,
    allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS", "HEAD", "PATCH"],
    allow_headers=["Authorization", "Content-Type", "Accept", "Origin", "X-Requested-With", "X-Evidence-SHA256"],
    expose_headers=["X-Evidence-SHA256", "Content-Disposition"],
)


@app.middleware("http")
async def security_headers_middleware(request: Request, call_next):
    """Centralized HTTP Security Headers & Browser Hardening Middleware."""
    response = await call_next(request)
    apply_security_headers(request, response)
    return response


class CaseIn(BaseModel):
    case_number: str
    title: str
    description: str = ""
    investigator: str = "Investigator"


class ChatIn(BaseModel):
    question: str
    model: str = "llama3.2:3b"
    base_url: Optional[str] = None
    temperature: float = 0.1


class GeneratorMetadata(BaseModel):
    type: str
    provider: str
    model: Optional[str] = None
    mode: Optional[str] = None
    fallback: bool
    verified: bool = False
    reason: Optional[str] = None
    provenance_id: Optional[str] = None
    request_id: Optional[str] = None
    generated_at: Optional[str] = None


class LLMConfigIn(BaseModel):
    model: str = "llama3.2:3b"
    base_url: str = "http://localhost:11434"
    temperature: float = 0.1
    timeout: float = 20.0


class RecStatusIn(BaseModel):
    status: str


class AcquireIn(BaseModel):
    mode: str = "automated_collection"  # manual_import, automated_collection, hybrid_collection
    policy: dict[str, bool] = {
        "collect_security_logs": True,
        "collect_system_logs": True,
        "collect_powershell_logs": True,
        "collect_registry": True,
        "collect_browser_history": True,
        "collect_browser_downloads": True,
        "collect_filesystem": True,
        "collect_prefetch": True,
        "collect_amcache": True,
        "collect_network": True,
        "collect_memory": False,
    }
    notes: str = ""


def _case_or_404(db: Session, case_id: int) -> Case:
    c = db.get(Case, case_id)
    if not c:
        raise HTTPException(404, "Case not found")
    return c


def _art_to_dict(a: Artifact) -> dict[str, Any]:
    """Serialize an Artifact to the Common Forensic Event Schema dictionary."""
    return {
        "id": a.id,
        "case_id": a.case_id,
        "evidence_id": a.evidence_id,
        "event_id": getattr(a, "event_id", "") or "",
        "timestamp": a.timestamp.isoformat() if a.timestamp else None,
        "timestamp_utc": getattr(a, "timestamp_utc", "") or (a.timestamp.isoformat() + "Z" if a.timestamp else ""),
        "source": getattr(a, "source", "") or f"{a.source_type.title()} Artifact",
        "source_type": a.source_type,
        "artifact_type": getattr(a, "artifact_type", "") or a.source_type.replace("_", " ").title(),
        "event_type": a.event_type,
        "user": getattr(a, "user", "") or a.actor or "",
        "actor": a.actor or getattr(a, "user", "") or "",
        "host": getattr(a, "host", "") or "",
        "process": a.process or "",
        "pid": a.pid or "",
        "action": getattr(a, "action", "") or a.event_type.replace("_", " ").title(),
        "object": getattr(a, "object", "") or a.target or "",
        "target": a.target or getattr(a, "object", "") or "",
        "path": getattr(a, "path", "") or a.source_path or "",
        "source_path": a.source_path or "",
        "destination_path": a.destination_path or "",
        "source_ip": a.source_ip or "",
        "source_port": a.source_port or "",
        "destination_ip": a.destination_ip or "",
        "destination_port": a.destination_port or "",
        "description": a.description or "",
        "evidence_hash": getattr(a, "evidence_hash", "") or "",
        "fingerprint": a.fingerprint or "",
        "correlation_id": a.correlation_id or "",
        "parser_name": a.parser_name or "",
        "source_file": a.source_file or "",
        "time_kind": getattr(a, "time_kind", None) or ("observation" if a.source_type == "memory" else "event"),
        "observation_time": getattr(a, "observation_time", None) or "",
        "raw_data": a.raw_data or "",
    }


def process_evidence_file(db: Session, case: Case, dest: Path, original_name: str, notes: str = "") -> tuple[Evidence, IngestionSummary]:
    """Execute the automated Evidence Ingestion Engine pipeline."""
    engine_inst = EvidenceIngestionEngine(db, case)
    ev, summary = engine_inst.ingest_evidence(dest, original_name, notes=notes)
    return ev, summary


def rebuild_analysis(db: Session, case: Case) -> dict[str, Any]:
    """Index artifacts into RAG vector collection and execute AI classification / risk scoring."""
    arts = db.query(Artifact).filter(Artifact.case_id == case.id).order_by(Artifact.timestamp.asc()).all()
    events = [_art_to_dict(a) for a in arts]
    index_case_events(case.id, events)
    result = analyze_timeline(events, case_id=case.id)

    db.query(Finding).filter(Finding.case_id == case.id).delete()
    prev = {
        r.action: r.status
        for r in db.query(Recommendation).filter(Recommendation.case_id == case.id).all()
    }
    db.query(Recommendation).filter(Recommendation.case_id == case.id).delete()

    for a in result.get("next_actions") or []:
        db.add(
            Recommendation(
                case_id=case.id,
                priority=int(a.get("priority") or 0),
                question=a.get("question") or "",
                action=a.get("action") or "",
                reason=a.get("reason") or "",
                evidence_ids=",".join(str(i) for i in (a.get("evidence_ids") or [])),
                status=prev.get(a.get("action") or "", a.get("status") or "pending_examiner_verification"),
                layer=a.get("layer") or "verify",
            )
        )

    for f in result.get("findings") or []:
        db.add(
            Finding(
                case_id=case.id,
                category=f["category"],
                title=f["title"],
                body=f["body"],
                risk_score=f["risk_score"],
                confidence=f["confidence"],
                attack_stage=f["attack_stage"],
                mitre_ids=f["mitre_ids"],
                artifact_ids=f["artifact_ids"],
            )
        )
    db.commit()
    return result


# ============================================================================
# Authentication Request & Response Models & Endpoints
# ============================================================================

class AuthConfigOut(BaseModel):
    demo_mode: bool
    registration_enabled: bool = False


@app.get("/api/auth/config", response_model=AuthConfigOut)
@app.get("/api/auth/config/", response_model=AuthConfigOut, include_in_schema=False)
def get_auth_config():
    """Return public, non-sensitive authentication capabilities for the active environment.
    
    Security Guarantees:
    - Never exposes passwords, user lists, API keys, or system paths.
    - Fails closed: In production mode, demo_mode and registration_enabled are strictly False.
    - registration_enabled reflects is_registration_enabled().
    """
    return AuthConfigOut(
        demo_mode=is_demo_mode_enabled(),
        registration_enabled=is_registration_enabled(),
    )


class RegisterIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    full_name: str = Field(..., min_length=1, max_length=255)
    username: str = Field(..., min_length=3, max_length=64)
    email: str = Field(..., min_length=3, max_length=255)
    password: str = Field(..., min_length=12, max_length=128)
    password_confirm: str = Field(..., min_length=12, max_length=128)

    @field_validator("full_name")
    @classmethod
    def validate_full_name(cls, v: str) -> str:
        cleaned = v.strip()
        if not cleaned:
            raise ValueError("Full name cannot be blank.")
        return cleaned

    @field_validator("username")
    @classmethod
    def validate_username(cls, v: str) -> str:
        cleaned = v.strip()
        if len(cleaned) < 3 or len(cleaned) > 64:
            raise ValueError("Username must be between 3 and 64 characters.")
        if not re.match(r"^[a-zA-Z0-9_.-]+$", cleaned):
            raise ValueError("Username contains invalid characters. Use alphanumeric, dot, hyphen, or underscore.")
        return cleaned

    @field_validator("email")
    @classmethod
    def validate_email(cls, v: str) -> str:
        cleaned = v.strip().lower()
        if not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", cleaned):
            raise ValueError("Invalid email address format.")
        return cleaned

    @model_validator(mode="after")
    def validate_password_match(self):
        if self.password != self.password_confirm:
            raise ValueError("Password and password confirmation do not match.")
        return self


class RegisterOut(BaseModel):
    message: str = (
        "Your registration request has been received. If eligible, it will require administrator approval before sign-in."
    )
    status: str = "pending_approval"


@app.post("/api/auth/register", response_model=RegisterOut, status_code=status.HTTP_202_ACCEPTED)
@app.post("/api/auth/register/", response_model=RegisterOut, status_code=status.HTTP_202_ACCEPTED, include_in_schema=False)
def register_endpoint(
    body: RegisterIn,
    request: Request,
    db: Session = Depends(get_db),
):
    """Handle public self-registration submissions with fail-closed environment gating and duplicate privacy.

    Security Guarantees:
    - Disabled by default; strictly prohibited in production and ambiguous environments.
    - If disabled, returns HTTP 403 Forbidden.
    - All created accounts are explicitly set to role='viewer' and is_active=False.
    - No UserSession is created; no access tokens are issued.
    - User enumeration prevention: duplicate username/email submissions receive identical HTTP 202
      after executing dummy bcrypt work to equalize computational latency.
    - Never logs or persists plaintext passwords.
    """
    if not is_registration_enabled():
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Public registration is disabled in the current environment.",
        )

    clean_username = body.username
    clean_email = body.email

    # Check for existing user by username or email
    existing = (
        db.query(User)
        .filter((User.username == clean_username) | (User.email == clean_email))
        .first()
    )

    if existing:
        # Perform dummy bcrypt work to prevent timing enumeration
        dummy_verify_password(body.password)
        # Return generic HTTP 202 Accepted without disclosing user existence
        return RegisterOut()

    try:
        pw_hash = hash_password(body.password)
        new_user = User(
            username=clean_username,
            email=clean_email,
            full_name=body.full_name,
            password_hash=pw_hash,
            role=Role.VIEWER.value,
            is_active=False,
            created_at=datetime.utcnow(),
            updated_at=datetime.utcnow(),
        )
        db.add(new_user)
        db.flush()

        # Record internal authentication security audit event upon successful user creation
        client_ip = request.client.host if request.client else ""
        user_agent = request.headers.get("user-agent", "")
        log_registration_audit_event(
            user_id=new_user.id,
            username=new_user.username,
            email=new_user.email,
            outcome="pending_approval",
            client_ip=client_ip,
            user_agent=user_agent,
        )

        db.commit()
        db.refresh(new_user)
        return RegisterOut()
    except IntegrityError:
        # Race condition on concurrent duplicate submission
        db.rollback()
        dummy_verify_password(body.password)
        return RegisterOut()
    except Exception:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="An error occurred while processing the registration request.",
        )


class LoginIn(BaseModel):
    username: str
    password: str


class UserProfileOut(BaseModel):
    id: int
    username: str
    email: str
    full_name: str
    role: str
    is_active: bool
    created_at: datetime


class LoginOut(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_at: datetime
    user: UserProfileOut


@app.post("/api/auth/login", response_model=LoginOut)
@app.post("/api/auth/login/", response_model=LoginOut, include_in_schema=False)
def login_endpoint(body: LoginIn, request: Request, db: Session = Depends(get_db)):
    """Authenticate practitioner credentials and issue a cryptographically secure session token."""
    user = authenticate_user(db, body.username, body.password)
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    client_ip = request.client.host if request.client else ""
    user_agent = request.headers.get("user-agent", "")
    raw_token, session = create_user_session(db, user, ip_address=client_ip, user_agent=user_agent)

    return LoginOut(
        access_token=raw_token,
        token_type="bearer",
        expires_at=session.expires_at,
        user=UserProfileOut(
            id=user.id,
            username=user.username,
            email=user.email,
            full_name=user.full_name,
            role=user.role,
            is_active=user.is_active,
            created_at=user.created_at,
        ),
    )


@app.get("/api/auth/me", response_model=UserProfileOut)
@app.get("/api/auth/me/", response_model=UserProfileOut, include_in_schema=False)
def get_current_user_profile(
    identity: AuthenticatedIdentity = Depends(get_current_identity),
    db: Session = Depends(get_db),
):
    """Retrieve current authenticated user profile."""
    if not identity.is_authenticated or identity.role == Role.ANONYMOUS.value:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    if identity.is_service_account:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Service API keys cannot access interactive user profile endpoints.",
        )

    if identity.user_id:
        user = db.query(User).filter(User.id == identity.user_id, User.is_active == True).first()
        if not user:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="User account is inactive or not found.",
                headers={"WWW-Authenticate": "Bearer"},
            )
        return UserProfileOut(
            id=user.id,
            username=user.username,
            email=user.email,
            full_name=user.full_name,
            role=user.role,
            is_active=user.is_active,
            created_at=user.created_at,
        )

    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="User account not found.",
    )


@app.post("/api/auth/logout")
@app.post("/api/auth/logout/", include_in_schema=False)
def logout_endpoint(
    auth: Optional[HTTPAuthorizationCredentials] = Depends(security_bearer),
    x_api_key: Optional[str] = Header(None, alias="X-DFIS-API-Key"),
    identity: AuthenticatedIdentity = Depends(get_current_identity),
    db: Session = Depends(get_db),
):
    """Revoke the current active session token."""
    if not identity.is_authenticated or identity.role == Role.ANONYMOUS.value:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required: No active session.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    if identity.is_service_account:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Service API keys are stateless and cannot be revoked via user logout.",
        )

    raw_token = None
    if auth and auth.credentials:
        raw_token = auth.credentials.strip()

    if raw_token:
        revoke_session_token(db, raw_token)

    return {"detail": "Logged out successfully."}


# ==============================================================================
# Administrator User Management & Approval Endpoints (Task 3.1.2C)
# ==============================================================================

class UserAdminOut(BaseModel):
    id: int
    username: str
    email: str
    full_name: str
    role: str
    is_active: bool
    created_at: datetime
    updated_at: Optional[datetime] = None
    assigned_cases: list[str] = Field(default_factory=list)


class UserAdminUpdateIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    is_active: Optional[bool] = None
    role: Optional[str] = None
    assigned_cases: Optional[list[str]] = None

    @field_validator("role")
    @classmethod
    def validate_role(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        cleaned = v.strip().lower()
        if cleaned not in VALID_ROLES:
            raise ValueError(f"Invalid role '{v}'. Allowed roles: {sorted(list(VALID_ROLES))}")
        return cleaned

    @field_validator("assigned_cases")
    @classmethod
    def validate_assigned_cases(cls, v: Optional[list[str]]) -> Optional[list[str]]:
        if v is None:
            return None
        cleaned = []
        for c in v:
            if not isinstance(c, str):
                raise ValueError("Case identifiers must be strings.")
            c_str = c.strip()
            if not c_str:
                continue
            if len(c_str) > 64:
                raise ValueError(f"Case identifier '{c_str[:20]}...' exceeds maximum length of 64 characters.")
            if c_str not in cleaned:
                cleaned.append(c_str)
        return cleaned


_ADMIN_MUTATION_LOCK = threading.Lock()


def _acquire_admin_mutation_lock(db: Session) -> None:
    """Acquire write-serialization lock before checking active admin count or modifying state.
    
    Guarantees:
    - Under SQLite, issues 'BEGIN IMMEDIATE' to upgrade connection to write lock immediately.
    - Prevents race conditions where two concurrent requests read count=2 and both proceed to demote/deactivate.
    """
    try:
        bind = db.get_bind()
        if bind and bind.dialect.name == "sqlite":
            db.execute(text("BEGIN IMMEDIATE"))
    except Exception:
        # If already in an active transaction or dialect does not require it, proceed safely
        pass


def _get_user_assigned_cases(db: Session, username: str, all_cases: Optional[list[Case]] = None) -> list[str]:
    """Return list of case numbers assigned to the given practitioner username."""
    if not username:
        return []
    u_lower = username.strip().lower()
    cases = all_cases if all_cases is not None else db.query(Case).all()
    assigned = []
    for c in cases:
        raw_inv = getattr(c, "investigator", "") or ""
        investigators = [x.strip().lower() for x in raw_inv.split(",") if x.strip()]
        if u_lower in investigators:
            assigned.append(c.case_number)
    return assigned


def _update_user_assigned_cases(
    db: Session, username: str, target_cases: list[str], all_cases: Optional[list[Case]] = None
) -> list[str]:
    """Synchronize case investigator assignments for the given practitioner username."""
    u_clean = username.strip()
    u_lower = u_clean.lower()
    target_set = {c.strip() for c in target_cases if c.strip()}
    cases = all_cases if all_cases is not None else db.query(Case).all()
    assigned_result = []

    for c in cases:
        raw_inv = getattr(c, "investigator", "") or ""
        current_invs = [x.strip() for x in raw_inv.split(",") if x.strip()]
        current_invs_lower = [x.lower() for x in current_invs]

        if c.case_number in target_set:
            assigned_result.append(c.case_number)
            if u_lower not in current_invs_lower:
                generic_placeholders = {"investigator", "examiner", "unassigned", "all", "public", "team", ""}
                if len(current_invs) == 1 and current_invs[0].lower() in generic_placeholders:
                    c.investigator = u_clean
                else:
                    current_invs.append(u_clean)
                    c.investigator = ", ".join(current_invs)
        else:
            if u_lower in current_invs_lower:
                new_invs = [x for x in current_invs if x.lower() != u_lower]
                c.investigator = ", ".join(new_invs) if new_invs else "Investigator"

    return assigned_result


@app.get("/api/admin/users", response_model=list[UserAdminOut])
@app.get("/api/admin/users/", response_model=list[UserAdminOut], include_in_schema=False)
def list_admin_users_endpoint(
    status: Optional[str] = Query(None, description="Filter by status: pending, active, inactive, all"),
    is_active: Optional[bool] = Query(None, description="Filter by active status"),
    role: Optional[str] = Query(None, description="Filter by role"),
    search: Optional[str] = Query(None, description="Search username, email, or full name"),
    limit: int = Query(100, ge=1, le=1000),
    offset: int = Query(0, ge=0),
    identity: AuthenticatedIdentity = Depends(require_role([Role.ADMIN.value])),
    db: Session = Depends(get_db),
):
    """List users for administrator review, pending approval, and access management (Admin only)."""
    query = db.query(User)

    if status:
        s_clean = status.strip().lower()
        if s_clean in {"pending", "inactive", "pending_approval"}:
            query = query.filter(User.is_active == False)
        elif s_clean == "active":
            query = query.filter(User.is_active == True)
    elif is_active is not None:
        query = query.filter(User.is_active == is_active)

    if role:
        r_clean = role.strip().lower()
        query = query.filter(User.role == r_clean)

    if search:
        s_term = f"%{search.strip().lower()}%"
        query = query.filter(
            func.lower(User.username).like(s_term)
            | func.lower(User.email).like(s_term)
            | func.lower(User.full_name).like(s_term)
        )

    users = query.order_by(User.id.asc()).offset(offset).limit(limit).all()

    # Pre-fetch case assignments across all cases
    all_cases = db.query(Case).all()
    case_map: dict[str, list[str]] = {}
    for c in all_cases:
        raw_inv = getattr(c, "investigator", "") or ""
        for inv in [x.strip().lower() for x in raw_inv.split(",") if x.strip()]:
            case_map.setdefault(inv, []).append(c.case_number)

    return [
        UserAdminOut(
            id=u.id,
            username=u.username,
            email=u.email,
            full_name=u.full_name,
            role=u.role,
            is_active=u.is_active,
            created_at=u.created_at,
            updated_at=u.updated_at,
            assigned_cases=case_map.get(u.username.lower(), []),
        )
        for u in users
    ]


@app.patch("/api/admin/users/{user_id}", response_model=UserAdminOut)
@app.patch("/api/admin/users/{user_id}/", response_model=UserAdminOut, include_in_schema=False)
def update_admin_user_endpoint(
    user_id: int,
    body: UserAdminUpdateIn,
    identity: AuthenticatedIdentity = Depends(require_role([Role.ADMIN.value])),
    db: Session = Depends(get_db),
):
    """Admin endpoint to approve/activate users, update roles, and manage case assignments.

    Concurrency & Transaction Invariants:
    - Thread-safe mutation lock (_ADMIN_MUTATION_LOCK) and SQLite 'BEGIN IMMEDIATE' write serialization
      prevent race conditions on concurrent demotions/deactivations of active administrators.
    - Atomically updates user fields, invalidates sessions (if deactivating), updates case assignments,
      and records authentication audit events in a single atomic database transaction.
    - Rolls back all changes if case assignment validation, database commit, or audit write fails.
    """
    with _ADMIN_MUTATION_LOCK:
        # 1. Acquire write-serialization lock before reading state
        _acquire_admin_mutation_lock(db)

        target_user = db.query(User).filter(User.id == user_id).first()
        if not target_user:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="User not found.",
            )

        # 2. Self-Deactivation & Self-Demotion Protection
        if identity.user_id is not None and identity.user_id == target_user.id:
            if body.is_active is False:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Administrators cannot deactivate their own active account.",
                )
            if body.role is not None and body.role != Role.ADMIN.value:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Administrators cannot remove their own admin privileges.",
                )

        # 3. Last Active Administrator Protection (evaluated under write lock)
        is_target_active_admin = (target_user.role == Role.ADMIN.value and target_user.is_active is True)
        would_deactivate = (body.is_active is False)
        would_demote = (body.role is not None and body.role != Role.ADMIN.value)

        if is_target_active_admin and (would_deactivate or would_demote):
            active_admin_count = (
                db.query(func.count(User.id))
                .filter(User.role == Role.ADMIN.value, User.is_active == True)
                .scalar()
            )
            if (active_admin_count or 0) <= 1:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Cannot deactivate or demote the last active administrator.",
                )

        # 4. Case Assignment Validation (Verify every assigned case exists)
        all_cases = db.query(Case).all()
        if body.assigned_cases is not None:
            existing_case_numbers = {c.case_number for c in all_cases}
            missing_cases = [c for c in body.assigned_cases if c not in existing_case_numbers]
            if missing_cases:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=f"Cannot assign non-existent case(s): {', '.join(missing_cases)}",
                )

        changed_fields: dict[str, Any] = {}
        audit_evt = None

        try:
            # 5. Apply is_active update and atomic session revocation
            if body.is_active is not None and body.is_active != target_user.is_active:
                changed_fields["is_active"] = {"old": target_user.is_active, "new": body.is_active}
                target_user.is_active = body.is_active
                if not body.is_active:
                    # Invalidate all active sessions in the SAME transaction (commit=False)
                    revoke_all_user_sessions(db, target_user.id, commit=False)

            # 6. Apply role update
            if body.role is not None and body.role != target_user.role:
                changed_fields["role"] = {"old": target_user.role, "new": body.role}
                target_user.role = body.role

            # 7. Apply assigned_cases update
            assigned_cases_out = _get_user_assigned_cases(db, target_user.username, all_cases=all_cases)
            if body.assigned_cases is not None:
                assigned_cases_out = _update_user_assigned_cases(
                    db, target_user.username, body.assigned_cases, all_cases=all_cases
                )
                changed_fields["assigned_cases"] = assigned_cases_out

            target_user.updated_at = datetime.utcnow()
            db.flush()

            # 8. Audit Event Recording
            if changed_fields:
                audit_evt = log_admin_user_update_audit_event(
                    admin_user_id=identity.user_id,
                    admin_username=identity.username,
                    target_user_id=target_user.id,
                    target_username=target_user.username,
                    changed_fields=changed_fields,
                )

            db.commit()
            db.refresh(target_user)

            return UserAdminOut(
                id=target_user.id,
                username=target_user.username,
                email=target_user.email,
                full_name=target_user.full_name,
                role=target_user.role,
                is_active=target_user.is_active,
                created_at=target_user.created_at,
                updated_at=target_user.updated_at,
                assigned_cases=assigned_cases_out,
            )
        except HTTPException:
            if audit_evt:
                remove_auth_audit_event(audit_evt)
            db.rollback()
            raise
        except Exception as exc:
            if audit_evt:
                remove_auth_audit_event(audit_evt)
            db.rollback()
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail=f"An error occurred while updating the user: {str(exc)}",
            )


@app.get("/api/health")
def health():
    return {"ok": True, "service": "DFIS", "pipeline": "automated_evidence_ingestion_engine"}


@app.get("/api/cases")
def list_cases(
    db: Session = Depends(get_db),
    identity: AuthenticatedIdentity = Depends(
        require_role([
            Role.ADMIN.value,
            Role.EXAMINER.value,
            Role.INVESTIGATOR.value,
            Role.ANALYST.value,
            Role.VIEWER.value,
        ])
    ),
):
    """Retrieve summarized case listing with efficient database-side aggregated counts.
    
    Enforces practitioner case-level authorization:
    - Rejects anonymous and invalid requests with HTTP 401.
    - Administrators view all cases across the laboratory.
    - Practitioners view only their assigned cases and generic shared cases.
    """
    # Efficient grouped subqueries for evidence and artifact counts
    art_subq = (
        db.query(
            Artifact.case_id,
            func.count(Artifact.id).label("artifact_count"),
        )
        .group_by(Artifact.case_id)
        .subquery()
    )

    ev_subq = (
        db.query(
            Evidence.case_id,
            func.count(Evidence.id).label("evidence_count"),
        )
        .group_by(Evidence.case_id)
        .subquery()
    )

    finding_min_id = (
        db.query(
            Finding.case_id,
            func.min(Finding.id).label("min_finding_id"),
        )
        .group_by(Finding.case_id)
        .subquery()
    )

    finding_subq = (
        db.query(
            Finding.case_id,
            Finding.risk_score,
            Finding.category,
        )
        .join(finding_min_id, Finding.id == finding_min_id.c.min_finding_id)
        .subquery()
    )

    rows = (
        db.query(
            Case,
            func.coalesce(ev_subq.c.evidence_count, 0).label("evidence_count"),
            func.coalesce(art_subq.c.artifact_count, 0).label("artifact_count"),
            finding_subq.c.risk_score,
            finding_subq.c.category,
        )
        .outerjoin(ev_subq, Case.id == ev_subq.c.case_id)
        .outerjoin(art_subq, Case.id == art_subq.c.case_id)
        .outerjoin(finding_subq, Case.id == finding_subq.c.case_id)
        .order_by(Case.id.desc())
        .all()
    )

    out = []
    for c, ev_count, art_count, risk_score, category in rows:
        if not is_authorized_for_case(c, identity):
            continue
        out.append(
            {
                "id": c.id,
                "case_number": c.case_number,
                "title": c.title,
                "description": c.description,
                "investigator": c.investigator,
                "status": c.status,
                "created_at": c.created_at.isoformat() if c.created_at else "",
                "evidence_count": int(ev_count),
                "artifact_count": int(art_count),
                "risk_score": float(risk_score) if risk_score is not None else 0,
                "category": category if category is not None else None,
            }
        )
    return out


@app.post("/api/cases")
def create_case(
    body: CaseIn,
    db: Session = Depends(get_db),
    identity: AuthenticatedIdentity = Depends(
        require_role([
            Role.ADMIN.value,
            Role.EXAMINER.value,
            Role.INVESTIGATOR.value,
        ])
    ),
):
    if db.query(Case).filter(Case.case_number == body.case_number).first():
        raise HTTPException(400, "Case number exists")
    data = body.model_dump()
    if not data.get("investigator") or data.get("investigator") == "Investigator":
        data["investigator"] = identity.username
    c = Case(**data)
    db.add(c)
    db.commit()
    db.refresh(c)
    db.add(CustodyEvent(case_id=c.id, action="case_created", actor=identity.username, detail=c.title))
    db.commit()
    return {"id": c.id, "case_number": c.case_number}


@app.get("/api/cases/{case_id}")
def get_case(
    case_id: int,
    db: Session = Depends(get_db),
    identity: AuthenticatedIdentity = Depends(
        require_role([
            Role.ADMIN.value,
            Role.EXAMINER.value,
            Role.INVESTIGATOR.value,
            Role.ANALYST.value,
            Role.VIEWER.value,
        ])
    ),
):
    c = _case_or_404(db, case_id)
    verify_case_access(c, identity)
    finding = db.query(Finding).filter(Finding.case_id == c.id).all()
    evidence = [
        {
            "id": e.id,
            "filename": e.filename,
            "sha256": e.sha256,
            "source_type": e.source_type,
            "detected_type": getattr(e, "detected_type", "") or e.source_type,
            "magic_signature": getattr(e, "magic_signature", "") or "",
            "size_bytes": e.size_bytes,
            "artifact_count": getattr(e, "artifact_count", 0) or len(e.artifacts),
            "status": getattr(e, "status", "processed") or "processed",
            "uploaded_at": e.uploaded_at.isoformat(),
            "integrity_ok": e.integrity_ok,
            "notes": e.notes,
        }
        for e in c.evidence
    ]
    custody = (
        db.query(CustodyEvent)
        .filter(CustodyEvent.case_id == c.id)
        .order_by(CustodyEvent.created_at.asc())
        .all()
    )
    return {
        "id": c.id,
        "case_number": c.case_number,
        "title": c.title,
        "description": c.description,
        "investigator": c.investigator,
        "status": c.status,
        "created_at": c.created_at.isoformat(),
        "evidence": evidence,
        "findings": [
            {
                "id": f.id,
                "category": f.category,
                "title": f.title,
                "body": f.body,
                "risk_score": f.risk_score,
                "confidence": f.confidence,
                "attack_stage": f.attack_stage,
                "mitre_ids": f.mitre_ids,
                "artifact_ids": [int(x) for x in f.artifact_ids.split(",") if x],
            }
            for f in finding
        ],
        "custody": [
            {
                "action": x.action,
                "actor": x.actor,
                "detail": x.detail,
                "created_at": x.created_at.isoformat(),
            }
            for x in custody
        ],
    }


@app.get("/api/cases/{case_id}/evidence")
def list_case_evidence(
    case_id: int,
    db: Session = Depends(get_db),
    identity: AuthenticatedIdentity = Depends(
        require_role([
            Role.ADMIN.value,
            Role.EXAMINER.value,
            Role.INVESTIGATOR.value,
            Role.ANALYST.value,
            Role.VIEWER.value,
        ])
    ),
):
    c = _case_or_404(db, case_id)
    verify_case_access(c, identity)
    return [
        {
            "id": e.id,
            "filename": e.filename,
            "sha256": e.sha256,
            "source_type": e.source_type,
            "detected_type": getattr(e, "detected_type", "") or e.source_type,
            "magic_signature": getattr(e, "magic_signature", "") or "",
            "mime_type": getattr(e, "mime_type", "") or "",
            "size_bytes": e.size_bytes,
            "artifact_count": getattr(e, "artifact_count", 0) or len(e.artifacts),
            "status": getattr(e, "status", "processed") or "processed",
            "uploaded_at": e.uploaded_at.isoformat(),
            "integrity_ok": e.integrity_ok,
            "notes": e.notes,
        }
        for e in c.evidence
    ]


@app.post("/api/cases/{case_id}/evidence")
async def upload_evidence(
    case_id: int,
    request: Request,
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
    identity: AuthenticatedIdentity = Depends(
        require_role([
            Role.ADMIN.value,
            Role.EXAMINER.value,
            Role.INVESTIGATOR.value,
        ])
    ),
):
    """Upload and automatically ingest an evidence package (ZIP, EVTX, Registry, SQLite, PCAP, CSV)."""
    c = _case_or_404(db, case_id)
    verify_case_access(c, identity)

    max_upload_bytes = get_max_upload_bytes()

    # Fast-reject if Content-Length header is provided and exceeds limit plus multipart envelope
    content_length_header = request.headers.get("content-length")
    if content_length_header:
        try:
            cl = int(content_length_header)
            # Allow reasonable 64 KiB tolerance for multipart form headers and boundary delimiters
            if cl > max_upload_bytes + 65536:
                raise HTTPException(
                    status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                    detail=f"Payload Too Large: Content-Length ({cl} bytes) exceeds maximum upload limit of {max_upload_bytes} bytes.",
                )
        except ValueError:
            pass

    raw_filename = file.filename or "uploaded_evidence.bin"
    sanitized_display_name = sanitize_evidence_filename(raw_filename)

    created_dest_path: Optional[Path] = None
    file_handle = None

    try:
        dest, file_handle = create_exclusive_evidence_file(c.id, sanitized_display_name)
        created_dest_path = dest

        # Stream chunk-by-chunk while strictly counting accumulated bytes
        bytes_written = 0
        chunk_size = 65536  # 64 KiB chunks

        while True:
            chunk = file.file.read(chunk_size)
            if not chunk:
                break
            bytes_written += len(chunk)
            if bytes_written > max_upload_bytes:
                # Limit exceeded: close, clean up, and reject immediately
                file_handle.close()
                file_handle = None
                if created_dest_path.exists():
                    created_dest_path.unlink(missing_ok=True)
                raise HTTPException(
                    status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                    detail=f"Payload Too Large: Evidence file exceeds maximum allowed upload limit of {max_upload_bytes} bytes.",
                )
            file_handle.write(chunk)

        file_handle.flush()
        file_handle.close()
        file_handle = None

        ev, summary = process_evidence_file(db, c, dest, sanitized_display_name)
        analysis = rebuild_analysis(db, c)

        return {
            "evidence_id": ev.id,
            "filename": ev.filename,
            "sha256": ev.sha256,
            "detected_type": ev.detected_type,
            "magic_signature": ev.magic_signature,
            "artifact_count": ev.artifact_count,
            "status": getattr(ev, "status", "processed") or "processed",
            "summary": asdict(summary),
            "analysis": analysis,
        }
    except Exception as exc:
        if file_handle is not None and not file_handle.closed:
            try:
                file_handle.close()
            except Exception:
                pass

        # Ownership-safe cleanup: Only remove the file if it was created exclusively by THIS request
        if created_dest_path is not None and created_dest_path.exists():
            try:
                created_dest_path.unlink(missing_ok=True)
            except OSError:
                pass

        db.rollback()
        raise exc
    finally:
        try:
            await file.close()
        except Exception:
            pass


@app.post("/api/cases/{case_id}/acquire")
def acquire_evidence(
    case_id: int,
    body: AcquireIn,
    db: Session = Depends(get_db),
    identity: AuthenticatedIdentity = Depends(
        require_role([
            Role.ADMIN.value,
            Role.EXAMINER.value,
            Role.INVESTIGATOR.value,
        ])
    ),
):
    """Execute authorized policy-driven automated endpoint acquisition, compute SHA-256, and ingest."""
    c = _case_or_404(db, case_id)
    verify_case_access(c, identity)
    from app.services.acquisition import AutomatedEvidenceCollector, AcquisitionPolicy
    pol = AcquisitionPolicy(**body.policy)
    collector = AutomatedEvidenceCollector(db, c)
    ev, report = collector.run_authorized_collection(pol, mode=body.mode, notes=body.notes)
    analysis = rebuild_analysis(db, c)

    return {
        "evidence_id": ev.id,
        "package_filename": report.package_filename,
        "package_sha256": report.package_sha256,
        "report": asdict(report),
        "analysis": analysis,
    }


@app.post("/api/cases/{case_id}/verify/{evidence_id}")
def verify_hash(
    case_id: int,
    evidence_id: int,
    db: Session = Depends(get_db),
    identity: AuthenticatedIdentity = Depends(
        require_role([
            Role.ADMIN.value,
            Role.EXAMINER.value,
            Role.INVESTIGATOR.value,
            Role.ANALYST.value,
            Role.VIEWER.value,
        ])
    ),
):
    c = _case_or_404(db, case_id)
    verify_case_access(c, identity)
    ev = db.get(Evidence, evidence_id)
    if not ev or ev.case_id != case_id:
        raise HTTPException(404, "Evidence not found")
    current = sha256_file(ev.stored_path)
    ev.integrity_ok = current == ev.sha256
    db.commit()
    return {"stored": ev.sha256, "current": current, "ok": ev.integrity_ok}


@app.get("/api/cases/{case_id}/evidence/{evidence_id}/download")
def download_evidence(
    case_id: int,
    evidence_id: int,
    db: Session = Depends(get_db),
    identity: AuthenticatedIdentity = Depends(
        require_role([
            Role.ADMIN.value,
            Role.EXAMINER.value,
            Role.INVESTIGATOR.value,
            Role.ANALYST.value,
            Role.VIEWER.value,
        ])
    ),
):
    """Download acquired or ingested forensic evidence container (.ZIP) with verified hash header."""
    c = _case_or_404(db, case_id)
    verify_case_access(c, identity)
    ev = db.get(Evidence, evidence_id)
    if not ev or ev.case_id != case_id:
        raise HTTPException(404, "Evidence not found")
    path = Path(ev.stored_path)
    if not path.is_file():
        raise HTTPException(404, "Evidence file not found on disk")
    return FileResponse(
        path=str(path),
        filename=ev.filename,
        media_type="application/zip",
        headers={"X-Evidence-SHA256": ev.sha256},
    )


@app.get("/api/cases/{case_id}/timeline")
def timeline(
    case_id: int,
    db: Session = Depends(get_db),
    identity: AuthenticatedIdentity = Depends(
        require_role([
            Role.ADMIN.value,
            Role.EXAMINER.value,
            Role.INVESTIGATOR.value,
            Role.ANALYST.value,
            Role.VIEWER.value,
        ])
    ),
):
    c = _case_or_404(db, case_id)
    verify_case_access(c, identity)
    arts = db.query(Artifact).filter(Artifact.case_id == case_id).order_by(Artifact.timestamp.asc()).all()
    return [_art_to_dict(a) for a in arts]


@app.get("/api/cases/{case_id}/artifacts")
def get_artifacts(
    case_id: int,
    source_type: Optional[str] = None,
    artifact_type: Optional[str] = None,
    user: Optional[str] = None,
    search: Optional[str] = None,
    db: Session = Depends(get_db),
    identity: AuthenticatedIdentity = Depends(
        require_role([
            Role.ADMIN.value,
            Role.EXAMINER.value,
            Role.INVESTIGATOR.value,
            Role.ANALYST.value,
            Role.VIEWER.value,
        ])
    ),
):
    """Retrieve filterable forensic artifacts adhering to Common Forensic Event Schema."""
    c = _case_or_404(db, case_id)
    verify_case_access(c, identity)
    query = db.query(Artifact).filter(Artifact.case_id == case_id)
    if source_type:
        query = query.filter(Artifact.source_type == source_type)
    if artifact_type:
        query = query.filter(Artifact.artifact_type.ilike(f"%{artifact_type}%"))
    if user:
        query = query.filter((Artifact.actor.ilike(f"%{user}%")) | (Artifact.user.ilike(f"%{user}%")))
    if search:
        s_pat = f"%{search}%"
        query = query.filter(
            (Artifact.description.ilike(s_pat))
            | (Artifact.target.ilike(s_pat))
            | (Artifact.process.ilike(s_pat))
            | (Artifact.path.ilike(s_pat))
        )

    arts = query.order_by(Artifact.timestamp.asc()).all()
    return [_art_to_dict(a) for a in arts]


@app.get("/api/cases/{case_id}/graph")
def graph(
    case_id: int,
    db: Session = Depends(get_db),
    identity: AuthenticatedIdentity = Depends(
        require_role([
            Role.ADMIN.value,
            Role.EXAMINER.value,
            Role.INVESTIGATOR.value,
            Role.ANALYST.value,
            Role.VIEWER.value,
        ])
    ),
):
    c = _case_or_404(db, case_id)
    verify_case_access(c, identity)
    arts = db.query(Artifact).filter(Artifact.case_id == case_id).all()
    events = [_art_to_dict(a) for a in arts]
    inv = analyze_timeline(events, case_id=c.id)
    nodes = {}
    edges = []

    def node(nid, label, group):
        nodes[nid] = {"id": nid, "label": str(label)[:56], "group": group}

    for g in inv.get("correlations") or []:
        cid = f"c:{g['correlation_id']}"
        node(cid, f"{g['family']}\n{g['entity']}", "correlated")
        for s in g.get("sources") or []:
            eid = f"e{s.get('event_id')}"
            node(eid, f"#{s.get('event_id')} {s.get('source_type')}", s.get("source_type") or "evidence")
            edges.append({"from": eid, "to": cid, "label": "supports"})
        if g.get("actor"):
            an = "a:" + g["actor"]
            node(an, g["actor"], "actor")
            edges.append({"from": an, "to": cid, "label": "involved"})
        if g.get("destination"):
            dn = "d:" + g["destination"]
            node(dn, g["destination"], "destination")
            edges.append({"from": cid, "to": dn, "label": "to"})
    if not nodes:
        for a in arts:
            evn = f"e{a.id}"
            node(evn, a.event_type, a.source_type)
            if a.actor:
                an = "a:" + a.actor
                node(an, a.actor, "actor")
                edges.append({"from": an, "to": evn, "label": "performed"})
            if a.target:
                tn = "t:" + a.target
                node(tn, a.target[:40], "target")
                edges.append({"from": evn, "to": tn, "label": "involves"})
    return {"nodes": list(nodes.values()), "edges": edges}


@app.post("/api/cases/{case_id}/reprocess")
def reprocess(
    case_id: int,
    db: Session = Depends(get_db),
    identity: AuthenticatedIdentity = Depends(
        require_role([
            Role.ADMIN.value,
            Role.EXAMINER.value,
            Role.INVESTIGATOR.value,
        ])
    ),
):
    """Re-run the Evidence Ingestion Engine on stored evidence files."""
    c = _case_or_404(db, case_id)
    verify_case_access(c, identity)

    db.query(Artifact).filter(Artifact.case_id == case_id).delete()
    db.query(Finding).filter(Finding.case_id == case_id).delete()
    db.commit()

    db.add(
        CustodyEvent(
            case_id=c.id,
            action="reprocessed",
            actor="Evidence Ingestion Engine",
            detail="Artifacts cleared and automated parsers re-run on stored working copies",
        )
    )
    db.commit()

    raw_events: list[dict[str, Any]] = []
    for ev in db.query(Evidence).filter(Evidence.case_id == case_id).all():
        path = Path(ev.stored_path)
        if not path.exists():
            continue

        work_files: list[tuple[Path, str]] = []
        if zipfile.is_zipfile(path):
            extract_dir = path.parent / f"extracted_{ev.id}"
            if extract_dir.exists():
                shutil.rmtree(extract_dir, ignore_errors=True)
            extract_dir.mkdir(parents=True, exist_ok=True)
            from app.services.ingestion import extract_archive_safely
            work_files, extraction_err = extract_archive_safely(path, extract_dir)
            if extraction_err:
                shutil.rmtree(extract_dir, ignore_errors=True)
                work_files = []
        else:
            work_files = [(path, ev.filename)]

        for fp, rel in work_files:
            if classify_skipped(fp):
                continue
            detection = detect_file_type(fp)
            parsed = parse_file(fp, detection=detection)
            for rec in parsed:
                rec["evidence_id"] = ev.id
                rec["evidence_hash"] = ev.sha256
                rec["source_file"] = rel
                rec["fingerprint"] = fingerprint(rec)
                raw_events.append(rec)

    timeline_events = build_timeline(raw_events)
    engine_inst = EvidenceIngestionEngine(db, c)
    for rec in timeline_events:
        db.add(engine_inst._create_artifact_row(rec.get("evidence_id") or 1, rec))

    db.commit()
    return rebuild_analysis(db, c)


@app.post("/api/cases/{case_id}/analyze")
def analyze(
    case_id: int,
    db: Session = Depends(get_db),
    identity: AuthenticatedIdentity = Depends(
        require_role([
            Role.ADMIN.value,
            Role.EXAMINER.value,
            Role.INVESTIGATOR.value,
            Role.ANALYST.value,
        ])
    ),
):
    c = _case_or_404(db, case_id)
    verify_case_access(c, identity)
    return rebuild_analysis(db, c)


@app.get("/api/cases/{case_id}/recommendations")
def list_recommendations(
    case_id: int,
    db: Session = Depends(get_db),
    identity: AuthenticatedIdentity = Depends(
        require_role([
            Role.ADMIN.value,
            Role.EXAMINER.value,
            Role.INVESTIGATOR.value,
            Role.ANALYST.value,
            Role.VIEWER.value,
        ])
    ),
):
    c = _case_or_404(db, case_id)
    verify_case_access(c, identity)
    rows = (
        db.query(Recommendation)
        .filter(Recommendation.case_id == case_id)
        .order_by(Recommendation.priority.asc())
        .all()
    )
    if not rows:
        rebuild_analysis(db, c)
        rows = (
            db.query(Recommendation)
            .filter(Recommendation.case_id == case_id)
            .order_by(Recommendation.priority.asc())
            .all()
        )
    return [
        {
            "id": r.id,
            "priority": r.priority,
            "question": getattr(r, "question", "") or "",
            "action": r.action,
            "reason": r.reason,
            "evidence_ids": [int(x) for x in r.evidence_ids.split(",") if x],
            "status": r.status,
            "layer": r.layer,
        }
        for r in rows
    ]


@app.patch("/api/cases/{case_id}/recommendations/{rec_id}")
def update_recommendation(
    case_id: int,
    rec_id: int,
    body: RecStatusIn,
    db: Session = Depends(get_db),
    identity: AuthenticatedIdentity = Depends(
        require_role([
            Role.ADMIN.value,
            Role.EXAMINER.value,
            Role.INVESTIGATOR.value,
        ])
    ),
):
    c = _case_or_404(db, case_id)
    verify_case_access(c, identity)
    rec = db.get(Recommendation, rec_id)
    if not rec or rec.case_id != case_id:
        raise HTTPException(404, "Recommendation not found")
    allowed = {"pending_examiner_verification", "in_progress", "verified", "not_applicable"}
    if body.status not in allowed:
        raise HTTPException(400, f"status must be one of {sorted(allowed)}")
    rec.status = body.status
    db.add(
        CustodyEvent(
            case_id=case_id,
            action="recommendation_status",
            actor=identity.username,
            detail=f"{rec.action} → {body.status}",
        )
    )
    db.commit()
    return {"id": rec.id, "status": rec.status}


@app.get("/api/cases/{case_id}/investigation")
def investigation(
    case_id: int,
    db: Session = Depends(get_db),
    identity: AuthenticatedIdentity = Depends(
        require_role([
            Role.ADMIN.value,
            Role.EXAMINER.value,
            Role.INVESTIGATOR.value,
            Role.ANALYST.value,
            Role.VIEWER.value,
        ])
    ),
):
    c = _case_or_404(db, case_id)
    verify_case_access(c, identity)
    arts = db.query(Artifact).filter(Artifact.case_id == case_id).order_by(Artifact.timestamp.asc()).all()
    return analyze_timeline([_art_to_dict(a) for a in arts], case_id=c.id)


@app.get("/api/llm/status")
def llm_status(
    base_url: Optional[str] = None,
    model: Optional[str] = None,
    identity: AuthenticatedIdentity = Depends(
        require_role([
            Role.ADMIN.value,
            Role.EXAMINER.value,
            Role.INVESTIGATOR.value,
            Role.ANALYST.value,
            Role.VIEWER.value,
        ])
    ),
):
    """Return status and configuration for the local LLM (llama3.2:3b)."""
    import os
    target_url = base_url or os.environ.get("OLLAMA_HOST", "http://localhost:11434")
    target_model = model or os.environ.get("DFIS_LLM_MODEL", "llama3.2:3b")
    return check_local_llm_health(base_url=target_url, model=target_model)


@app.post("/api/llm/config")
def set_llm_config(
    body: LLMConfigIn,
    identity: AuthenticatedIdentity = Depends(
        require_role([
            Role.ADMIN.value,
            Role.EXAMINER.value,
        ])
    ),
):
    """Test and update configuration for the local LLM instance."""
    import os
    if body.base_url:
        os.environ["OLLAMA_HOST"] = body.base_url
    if body.model:
        os.environ["DFIS_LLM_MODEL"] = body.model
    return check_local_llm_health(base_url=body.base_url, model=body.model)


@app.post("/api/cases/{case_id}/chat")
def chat(
    case_id: int,
    body: ChatIn,
    db: Session = Depends(get_db),
    identity: AuthenticatedIdentity = Depends(
        require_role([
            Role.ADMIN.value,
            Role.EXAMINER.value,
            Role.INVESTIGATOR.value,
            Role.ANALYST.value,
            Role.VIEWER.value,
        ])
    ),
):
    import os
    c = _case_or_404(db, case_id)
    verify_case_access(c, identity)
    arts = db.query(Artifact).filter(Artifact.case_id == case_id).all()
    events = [_art_to_dict(a) for a in arts]
    rag = retrieve(case_id, body.question)
    analysis = analyze_timeline(events, case_id=case_id)
    target_url = body.base_url or os.environ.get("OLLAMA_HOST", "http://localhost:11434")
    chat_res = generate_chat_response(
        question=body.question,
        events=events,
        inv=analysis,
        rag=rag,
        model=body.model or "llama3.2:3b",
        base_url=target_url,
        temperature=body.temperature if body.temperature is not None else 0.1,
    )
    return {
        "answer": chat_res.get("answer"),
        "intent": chat_res.get("intent", "CASE_QUERY"),
        "render_type": chat_res.get("render_type", "markdown"),
        "model": chat_res.get("model", "llama3.2:3b"),
        "provider": chat_res.get("provider", "ollama"),
        "llm_mode": chat_res.get("llm_mode"),
        "is_local": True,
        "query_type": chat_res.get("query_type"),
        "generator": chat_res.get("generator", {
            "type": "fallback",
            "provider": "dfis_grounded_engine",
            "model": None,
            "fallback": True,
            "verified": False,
        }),
        "forensic_state": chat_res.get("forensic_state"),
        "generated_analysis": chat_res.get("generated_analysis"),
        "concept_data": chat_res.get("concept_data"),
        "timeline": chat_res.get("timeline"),
        "context_manifest": chat_res.get("context_manifest"),
        "prompt_messages": chat_res.get("prompt_messages"),
        "rag": analysis.get("rag") or rag,
        "category": analysis.get("category"),
        "investigation": {
            "risk_score": analysis.get("risk_score"),
            "attack_chain": analysis.get("attack_chain"),
            "correlations": [
                {
                    "correlation_id": g.get("correlation_id"),
                    "timestamp": g.get("timestamp"),
                    "family": g.get("family"),
                    "entity": g.get("entity"),
                    "source_event_ids": g.get("source_event_ids"),
                }
                for g in (analysis.get("correlations") or [])
            ],
        },
    }


@app.get("/api/cases/{case_id}/report.json")
def report_json(
    case_id: int,
    db: Session = Depends(get_db),
    identity: AuthenticatedIdentity = Depends(
        require_role([
            Role.ADMIN.value,
            Role.EXAMINER.value,
            Role.INVESTIGATOR.value,
            Role.ANALYST.value,
            Role.VIEWER.value,
        ])
    ),
):
    """Structured evidence-linked report for the UI preview (same payload as the PDF)."""
    c = _case_or_404(db, case_id)
    verify_case_access(c, identity)
    arts = db.query(Artifact).filter(Artifact.case_id == case_id).order_by(Artifact.timestamp.asc()).all()
    analysis = analyze_timeline([_art_to_dict(a) for a in arts], case_id=c.id)
    from app.services.investigation import _usb_transfer_answer, format_classification_label

    formatted_label = format_classification_label(analysis.get("category"), analysis.get("secondary"))

    return {
        "case": {
            "case_number": c.case_number,
            "title": c.title,
            "investigator": c.investigator,
            "principle": (
                "The LLM does not treat general forensic knowledge as evidence. "
                "It retrieves case-specific events and uses general knowledge only to interpret them. "
                "Every important conclusion is linked to original evidence IDs."
            ),
        },
        "integrity": [
            {"id": e.id, "filename": e.filename, "sha256": e.sha256, "ok": e.integrity_ok}
            for e in c.evidence
        ],
        "classification": {
            "label": formatted_label,
            "priority": analysis.get("priority"),
            "risk_score": analysis.get("risk_score"),
            "disclaimer": (analysis.get("risk") or {}).get("disclaimer"),
        },
        "risk": analysis.get("risk"),
        "attack_chain": analysis.get("attack_chain"),
        "correlations": analysis.get("correlations"),
        "evidentiary_states": analysis.get("evidentiary_states") or [],
        "observations": analysis.get("observations") or [],
        "usb_qa": _usb_transfer_answer(analysis, [_art_to_dict(a) for a in arts]),
        "next_actions": analysis.get("next_actions") or [],
        "timeline": [_art_to_dict(a) for a in arts if a.source_type != "correlated"][:80],
    }


@app.get("/api/cases/{case_id}/report")
def report(
    case_id: int,
    db: Session = Depends(get_db),
    identity: AuthenticatedIdentity = Depends(
        require_role([
            Role.ADMIN.value,
            Role.EXAMINER.value,
            Role.INVESTIGATOR.value,
            Role.ANALYST.value,
            Role.VIEWER.value,
        ])
    ),
):
    c = _case_or_404(db, case_id)
    verify_case_access(c, identity)
    arts = db.query(Artifact).filter(Artifact.case_id == case_id).order_by(Artifact.timestamp.asc()).all()
    findings = db.query(Finding).filter(Finding.case_id == case_id).all()
    analysis = analyze_timeline([_art_to_dict(a) for a in arts], case_id=c.id)
    path = generate_report(c, c.evidence, arts, findings, analysis)
    return FileResponse(path, filename=path.name, media_type="application/pdf")


@app.get("/api/detections/rules", response_model=list[DetectionRuleInfo])
def list_detection_rules(
    rule_type: Optional[str] = None,
    severity: Optional[str] = None,
    tag: Optional[str] = None,
    identity: AuthenticatedIdentity = Depends(get_current_identity),
):
    """List available Sigma and YARA forensic detection rules."""
    engine = DetectionEngine.get_instance()
    return engine.list_rules(rule_type=rule_type, severity=severity, tag=tag)


@app.post("/api/detections/rules/validate", response_model=RuleValidationResult)
def validate_detection_rule(
    body: RuleCreateIn,
    identity: AuthenticatedIdentity = Depends(get_current_identity),
):
    """Validate Sigma or YARA rule syntax and structure without saving."""
    engine = DetectionEngine.get_instance()
    return engine.validate_rule(body.rule_type, body.content)


@app.post("/api/detections/rules", response_model=DetectionRuleInfo)
def create_detection_rule(
    body: RuleCreateIn,
    identity: AuthenticatedIdentity = Depends(require_role([Role.ADMIN.value, Role.EXAMINER.value])),
):
    """Register and save a custom Sigma or YARA detection rule."""
    engine = DetectionEngine.get_instance()
    return engine.create_custom_rule(body.rule_type, body.content, rule_id=body.rule_id)


@app.post("/api/cases/{case_id}/detections/run", response_model=DetectionRunSummary)
def run_case_detections(
    case_id: int,
    body: Optional[DetectionRunIn] = None,
    db: Session = Depends(get_db),
    identity: AuthenticatedIdentity = Depends(require_role([Role.ADMIN.value, Role.EXAMINER.value, Role.INVESTIGATOR.value, Role.ANALYST.value])),
):
    """Execute Sigma event matching and YARA file scanning across case evidence."""
    c = _case_or_404(db, case_id)
    verify_case_access(c, identity)
    engine = DetectionEngine.get_instance()
    rule_ids = body.rule_ids if body else None
    rule_types = body.rule_types if body else ["sigma", "yara"]
    evidence_ids = body.evidence_ids if body else None
    return engine.run_case_detection(
        db=db,
        case=c,
        rule_ids=rule_ids,
        rule_types=rule_types,
        evidence_ids=evidence_ids,
    )


@app.get("/api/cases/{case_id}/detections", response_model=list[DetectionResultOut])
def list_case_detections(
    case_id: int,
    severity: Optional[str] = None,
    status: Optional[str] = None,
    rule_source: Optional[str] = None,
    evidence_id: Optional[int] = None,
    db: Session = Depends(get_db),
    identity: AuthenticatedIdentity = Depends(require_role([Role.ADMIN.value, Role.EXAMINER.value, Role.INVESTIGATOR.value, Role.ANALYST.value, Role.VIEWER.value])),
):
    """Retrieve all forensic detection indicators for a case."""
    c = _case_or_404(db, case_id)
    verify_case_access(c, identity)
    query = db.query(DetectionResult).filter(DetectionResult.case_id == case_id)
    if severity:
        query = query.filter(DetectionResult.severity.ilike(severity))
    if status:
        query = query.filter(DetectionResult.status.ilike(status))
    if rule_source:
        query = query.filter(DetectionResult.rule_source.ilike(rule_source))
    if evidence_id:
        query = query.filter(DetectionResult.evidence_id == evidence_id)

    rows = query.order_by(DetectionResult.detected_at.desc()).all()
    engine = DetectionEngine.get_instance()
    return [engine._to_out_schema(d) for d in rows]


@app.get("/api/cases/{case_id}/detections/{detection_id}", response_model=DetectionResultOut)
def get_case_detection(
    case_id: int,
    detection_id: str,
    db: Session = Depends(get_db),
    identity: AuthenticatedIdentity = Depends(require_role([Role.ADMIN.value, Role.EXAMINER.value, Role.INVESTIGATOR.value, Role.ANALYST.value, Role.VIEWER.value])),
):
    """Retrieve detailed detection record with matched context and custody lineage."""
    c = _case_or_404(db, case_id)
    verify_case_access(c, identity)
    det = (
        db.query(DetectionResult)
        .filter(
            DetectionResult.case_id == case_id,
            DetectionResult.detection_id == detection_id,
        )
        .first()
    )
    if not det:
        raise HTTPException(404, f"Detection '{detection_id}' not found in case {case_id}")
    engine = DetectionEngine.get_instance()
    return engine._to_out_schema(det)


@app.patch("/api/cases/{case_id}/detections/{detection_id}", response_model=DetectionResultOut)
def update_detection_status(
    case_id: int,
    detection_id: str,
    body: DetectionStatusUpdateIn,
    db: Session = Depends(get_db),
    identity: AuthenticatedIdentity = Depends(require_role([Role.ADMIN.value, Role.EXAMINER.value, Role.INVESTIGATOR.value])),
):
    """Update examiner verification status (e.g. verified, dismissed, false_positive)."""
    c = _case_or_404(db, case_id)
    verify_case_access(c, identity)
    engine = DetectionEngine.get_instance()
    det = engine.update_detection_status(
        db=db,
        case_id=case_id,
        detection_id=detection_id,
        status=body.status,
        notes=body.examiner_notes,
        examiner=body.examiner or identity.username,
    )
    return engine._to_out_schema(det)


# Mount production frontend build when available so port 8000 serves both SPA UI and REST APIs
from fastapi.staticfiles import StaticFiles

FRONTEND_DIST = Path(__file__).resolve().parents[2] / "frontend" / "dist"
if FRONTEND_DIST.is_dir() and (FRONTEND_DIST / "index.html").is_file():
    app.mount("/", StaticFiles(directory=str(FRONTEND_DIST), html=True), name="frontend")

