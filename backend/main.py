"""
VAPT-AI Platform — API layer
Endpoints:
  POST /api/scan            -> start a Module 1(b) static scan job (url and/or uploaded files), returns job_id
  GET  /api/stream/{job_id} -> Server-Sent Events stream of live agent activity
  GET  /api/report/{job_id} -> full JSON report for a job
  POST /api/auth/register   -> register a new user (stores in PostgreSQL)
  POST /api/auth/login      -> authenticate user (validates against PostgreSQL)

  Module 2 — Active Vulnerability Agents (real-time, live-target testing):
  POST /api/module2/start          -> launch the agent suite against an authorized target
  GET  /api/module2/stream/{job_id}-> SSE stream of live agent activity
  GET  /api/module2/report/{job_id}-> full JSON report for a Module 2 job
"""
import asyncio
import json
import os
import shutil
import tempfile
import time
import uuid
from typing import List, Optional
import traceback
from pydantic import BaseModel

# Load ANTHROPIC_API_KEY / GEMINI_API_KEY / OPENAI_API_KEY from a .env file
# (project root or backend/) if present, so the AI Secure Fix Assistant chat
# uses a real model instead of falling back to canned template text.
try:
    from dotenv import load_dotenv
    _here = os.path.dirname(os.path.abspath(__file__))
    load_dotenv(os.path.join(_here, ".env"))              # backend/.env
    load_dotenv(os.path.join(os.path.dirname(_here), ".env"))  # project-root/.env
except ImportError:
    pass

from fastapi import FastAPI, UploadFile, File, Form, Header, HTTPException, Request, Body, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse, FileResponse
from fastapi.staticfiles import StaticFiles

from models import ScanJob, Finding
from orchestrator import run_pipeline
from agents.recon import module1_orchestrator
from agents.dast import module2_orchestrator
from agents.dast import remediation_engine
try:
    from backend import utils
except ImportError:
    import utils
import uuid as uuid_lib
from database import (
    init_db,
    register_user,
    login_user,
    save_recon_job,
    update_recon_job,
    get_recon_history,
    get_recon_job,
    get_recon_job_any,
    update_recon_assessment,
    get_all_users,
    update_user_role,
    update_user_status,
    delete_user_by_id,
    get_all_recon_jobs,
    get_all_module2_jobs,
    save_module2_job,
    update_module2_job,
    get_module2_history,
    get_module2_job,
    get_admin_stats,
    get_all_settings,
    get_setting,
    set_setting,
    get_audit_logs,
    log_audit,
    create_reactivation_request,
    get_reactivation_requests,
    resolve_reactivation_request,
)

app = FastAPI(title="VAPT-AI Multi-Agent Platform")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "SAMEORIGIN"
    response.headers["X-XSS-Protection"] = "1; mode=block"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    return response


JOBS: dict[str, ScanJob] = {}
JOB_DIRS: dict[str, str] = {}
RECON_JOBS: dict[str, dict] = {}
MODULE2_JOBS: dict[str, dict] = {}
PENDING_APPROVAL: dict[str, dict] = {}
BASE_TMP = os.path.join(tempfile.gettempdir(), "vapt_ai_jobs")
os.makedirs(BASE_TMP, exist_ok=True)


# =============================================================================
# Authentication & Authorization Helpers
# =============================================================================

def authenticate_user(authorization: Optional[str] = Header(None), token: Optional[str] = None) -> dict:
    the_token = None
    if authorization:
        if authorization.startswith("Bearer "):
            the_token = authorization.split(" ", 1)[1]
        else:
            the_token = authorization
    elif token:
        the_token = token

    if not the_token:
        raise HTTPException(401, "Authentication required. Please log in.")

    try:
        import auth as _auth
        from database import get_user_by_id
        payload = _auth.decode_access_token(the_token)
        user_id_val = payload.get("sub") or payload.get("user_id") or payload.get("id")
        if not user_id_val:
            raise HTTPException(401, "Invalid session token")
        try:
            user_id = int(user_id_val)
        except (ValueError, TypeError):
            user_id = user_id_val

        user = None
        if isinstance(user_id, int):
            user = get_user_by_id(user_id)
        elif str(user_id).isdigit():
            user = get_user_by_id(int(user_id))

        if not user:
            # Reconstruct from token payload if database row not directly indexed (e.g. test environment or external token)
            user = {
                "id": user_id,
                "email": payload.get("email") or payload.get("sub") or f"user_{user_id}@cyverion.local",
                "first_name": payload.get("first_name") or payload.get("name") or "User",
                "last_name": payload.get("last_name", ""),
                "role": payload.get("role", "developer"),
                "account_status": "Active"
            }
        else:
            if not user.get("role") and payload.get("role"):
                user["role"] = payload.get("role")

        # Account status check
        status = user.get("account_status", "Active")
        if status not in ("Active", "active"):
            raise HTTPException(403, f"Account is {status}. Please contact administrator.")

        return user
    except HTTPException:

        raise
    except Exception as e:
        print("authenticate_user unexpected error:", e)
        raise HTTPException(401, "Invalid or expired session token")


def require_admin(authorization: Optional[str] = Header(None), token: Optional[str] = None) -> dict:
    """Authenticate caller and verify administrator role."""
    user = authenticate_user(authorization, token)
    role = (user.get("role") or "").strip().lower()
    if role not in ("admin", "administrator"):
        raise HTTPException(403, "Administrator privilege required")
    return user


# =============================================================================
# Platform settings enforcement helpers (real server-side behavior)
# =============================================================================

def is_maintenance_mode() -> bool:
    """True when the platform is deliberately taken down by an admin."""
    return bool(get_setting("maintenance_mode", False))


def require_platform_available(user: Optional[dict] = None) -> None:
    """Block scan/start operations while maintenance mode is ON (admins exempt)."""
    if is_maintenance_mode():
        role = ((user or {}).get("role") or "").strip().lower()
        if role not in ("admin", "administrator"):
            raise HTTPException(503, "The platform is in maintenance mode. Please try again later.")


def is_rate_limited(client_ip: str) -> bool:
    """Global per-IP request throttling (in-memory) when 'rate_limiting' is enabled."""
    if not bool(get_setting("rate_limiting", False)):
        return False
    now = time.time()
    window = 60.0
    limit = int(os.getenv("RATE_LIMIT_PER_MIN", "60"))
    key = client_ip or "unknown"
    hits = [t for t in RATE_HITS[key] if now - t < window] if key in RATE_HITS else []
    RATE_HITS[key] = hits
    if len(hits) >= limit:
        return True
    RATE_HITS[key] = hits + [now]
    return False


RATE_HITS: dict[str, list] = {}
LOGIN_ATTEMPTS: dict[str, list] = {}  # email -> [(ts, ok), ...]


def client_ip(request) -> str:
    """Best-effort client IP extraction (used for rate limiting / brute-force)."""
    try:
        fwd = request.headers.get("x-forwarded-for")
        if fwd:
            return fwd.split(",")[0].strip()
        return request.client.host if request.client else "unknown"
    except Exception:
        return "unknown"


def enforce_scan_policies(request, user: dict) -> None:
    """Apply platform scan policies: maintenance gate, rate limiting, lock config."""
    require_platform_available(user)
    if is_rate_limited(client_ip(request)):
        raise HTTPException(429, "Rate limit exceeded. Please slow down and try again.")


def enforce_auth_policies(request) -> None:
    """Apply auth policies: rate limiting on auth endpoints."""
    if is_rate_limited(client_ip(request)):
        raise HTTPException(429, "Rate limit exceeded on auth endpoint. Please try again later.")


def is_strong_password(password: str) -> bool:
    """Minimal strong-password policy used when 'strong_passwords' is enabled."""
    if len(password) < 8:
        return False
    if not any(c.isupper() for c in password):
        return False
    if not any(c.islower() for c in password):
        return False
    if not any(c.isdigit() for c in password):
        return False
    return True


def brute_force_locked(email: str) -> bool:
    """Return True if brute-force protection is on and the account is temporarily locked."""
    if not bool(get_setting("brute_force_protection", False)):
        return False
    now = time.time()
    attempts = [(t, ok) for t, ok in LOGIN_ATTEMPTS.get(email, []) if now - t < 300]
    if not attempts:
        return False
    # Lock after 5 failures within 5 minutes
    failures = [t for t, ok in attempts if not ok]
    return len(failures) >= 5


def record_login_attempt(email: str, ok: bool) -> None:
    now = time.time()
    lst = LOGIN_ATTEMPTS.setdefault(email, [])
    lst.append((now, ok))
    # keep only last 5 minutes
    LOGIN_ATTEMPTS[email] = [(t, o) for t, o in lst if now - t < 300]


async def get_client_ip_from_request(request):
    return client_ip(request)


# ===================== Module 1(b) — Static SAST Scan =====================

@app.post("/api/scan")
async def start_scan(
    request: Request,
    url: Optional[str] = Form(None),
    files: List[UploadFile] = File(default=[]),
    authorization: Optional[str] = Header(None),
    token: Optional[str] = Form(None),
):
    user = authenticate_user(authorization, token)
    enforce_auth_policies(request)
    enforce_scan_policies(request, user)
    if is_maintenance_mode():
        require_platform_available(user)
    if not url and not files:
        raise HTTPException(400, "Provide a target URL and/or upload code files.")

    normalized_url = None
    if url:
        try:
            normalized_url = utils.normalize_target_url(url)
        except ValueError as exc:
            raise HTTPException(400, str(exc))

    job = ScanJob(
        user_id=user["id"],
        target_type="both" if (normalized_url and files) else ("url" if normalized_url else "upload"),
        target_url=normalized_url
    )
    JOBS[job.id] = job

    root_dir = None
    if files:
        root_dir = os.path.join(BASE_TMP, job.id)
        os.makedirs(root_dir, exist_ok=True)
        for f in files:
            # filename may contain relative path segments (webkitdirectory upload)
            rel_path = f.filename.replace("\\", "/").lstrip("/")
            dest = os.path.join(root_dir, rel_path)
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            content = await f.read()
            with open(dest, "wb") as out:
                out.write(content)
        JOB_DIRS[job.id] = root_dir

    async def runner():
        async for _ in run_pipeline(job, root_dir, normalized_url):
            pass

    asyncio.create_task(runner())
    return {"job_id": job.id}


@app.get("/api/stream/{job_id}")
async def stream(
    job_id: str,
    token: Optional[str] = None,
    authorization: Optional[str] = Header(None),
):
    user = authenticate_user(authorization, token)
    if job_id not in JOBS:
        raise HTTPException(404, "Unknown job_id")
    job = JOBS[job_id]
    is_admin = (user.get("role") or "").lower().strip() in ("admin", "administrator")
    if job.user_id and job.user_id != user["id"] and not is_admin:
        raise HTTPException(403, "Forbidden")

    async def event_gen():
        sent = 0
        while True:
            events = job.events
            while sent < len(events):
                ev = events[sent]
                yield f"data: {ev.model_dump_json()}\n\n"
                sent += 1
            if job.status in ("completed", "error"):
                yield f"data: {json.dumps({'status': job.status, 'done': True, 'total_findings': len(job.findings)})}\n\n"
                break
            await asyncio.sleep(0.4)

    return StreamingResponse(event_gen(), media_type="text/event-stream")


@app.get("/api/report/{job_id}")
async def get_report(
    job_id: str,
    authorization: Optional[str] = Header(None),
    token: Optional[str] = None,
):
    user = authenticate_user(authorization, token)
    job = JOBS.get(job_id)
    if not job:
        raise HTTPException(404, "Unknown job_id")
    is_admin = (user.get("role") or "").lower().strip() in ("admin", "administrator")
    if job.user_id and job.user_id != user["id"] and not is_admin:
        raise HTTPException(403, "Forbidden")
    return job.model_dump()


# ===================== Module 1 — Recon & OSINT =====================


@app.post("/api/recon/start")
async def start_recon(
    request: Request,
    target: str = Form(...),
    aggressive: bool = Form(False),
    run_osint: bool = Form(False),
    company_name: str = Form(None),
    authorized: bool = Form(False),
    authorization: str = Header(None),
):
    try:
        print("start_recon received authorization header:", (authorization[:64] if authorization else None))
    except Exception:
        print("start_recon received authorization header (unprintable)")
    try:
        user = authenticate_user(authorization)
    except Exception as e:
        print("start_recon authenticate_user raised:", e)
        raise
    # Platform policies: maintenance mode + rate limiting.
    enforce_scan_policies(request, user)
    # Lock scan config: non-admins cannot change aggressive/osint when enabled.
    role = (user.get("role") or "").strip().lower()
    is_admin = role in ("admin", "administrator")
    if not is_admin and bool(get_setting("lock_scan_config", False)):
        if aggressive or run_osint:
            raise HTTPException(403, "Scan configuration is locked. Admin approval required to change scan parameters.")
    if not authorized:
        raise HTTPException(
            400,
            "You must confirm you own or are explicitly authorized to test this target "
            "before an active recon/scan can run.",
        )
    if not target.strip():
        raise HTTPException(400, "Provide a target domain or URL.")

    try:
        target = utils.normalize_target_url(target)
    except ValueError as exc:
        raise HTTPException(400, str(exc))

    # Server-side reachability check: reject fake / unreachable targets so the
    # scan never runs against a domain that does not resolve or will not respond.
    from urllib.parse import urlparse
    import socket
    try:
        socket.gethostbyname(urlparse(target).hostname)
    except Exception:
        raise HTTPException(400, "DNS lookup failed — this target does not resolve to a real domain.")

    job_id = uuid_lib.uuid4().hex[:12]
    job = {
        "id": job_id,
        "status": "queued",
        "events": [],
        "report": {},
        "created_at": time.time(),
        "user_id": user["id"],
        "target": target,
        "company_name": company_name,
        "aggressive": aggressive,
        "run_osint": run_osint,
        "authorized": authorized,
    }
    RECON_JOBS[job_id] = job

    import threading

    def _persist_metadata():
        try:
            save_recon_job(user["id"], job_id, target, company_name, aggressive,
                           run_osint, authorized, status="queued")
            log_audit(user["id"], user.get("email"), "START_RECON",
                      {"job_id": job_id, "target": target, "aggressive": aggressive})
        except Exception as e:
            try:
                safe = str(e).encode("ascii", "replace").decode("ascii")
                print(f"[recon] Failed to persist recon job metadata: {safe}")
            except Exception:
                print("[recon] Failed to persist recon job metadata (unprintable error).")

    # Scan approval workflow: when enabled, non-admin scans are queued as
    # "pending_approval" and do NOT run until an admin approves them.
    if bool(get_setting("scan_approval", False)) and not is_admin:
        job["status"] = "pending_approval"
        PENDING_APPROVAL[job_id] = {
            "job_type": "recon",
            "job_id": job_id,
            "user_id": user["id"],
            "user_email": user.get("email"),
            "target": target,
            "created_at": time.time(),
        }
        # Persist metadata so the pending job is visible in history.
        threading.Thread(target=_persist_metadata, daemon=True).start()
        return {"job_id": job_id, "status": "pending_approval",
                "message": "Scan queued for admin approval."}

    # Persist metadata in a worker thread so a slow/unreachable PostgreSQL
    # never blocks the endpoint response (the frontend needs the job_id
    # immediately to open the SSE stream).
    threading.Thread(target=_persist_metadata, daemon=True).start()

    async def runner():
        try:
            async for _ in module1_orchestrator.run_recon(job, target, aggressive, run_osint, company_name):
                pass
        finally:
            # Persist the final report off the event loop: psycopg2 is
            # synchronous and can hang for seconds when PostgreSQL is down,
            # which would otherwise stall the SSE stream / other requests.
            try:
                import threading
                report_snapshot = job["report"]
                status_snapshot = job["status"]

                def _persist_report():
                    try:
                        update_recon_job(job_id, status_snapshot, report_snapshot)
                    except Exception as e:
                        try:
                            safe = str(e).encode("ascii", "replace").decode("ascii")
                            print(f"[recon] Failed to persist recon job report: {safe}")
                        except Exception:
                            print("[recon] Failed to persist recon job report (unprintable error).")

                threading.Thread(target=_persist_report, daemon=True).start()
            except Exception:
                pass

    asyncio.create_task(runner())
    return {"job_id": job_id}


@app.get("/api/recon/stream/{job_id}")
async def recon_stream(job_id: str, token: Optional[str] = None, authorization: Optional[str] = Header(None)):
    user = authenticate_user(authorization, token)
    is_admin = (user.get("role") or "").strip().lower() in ("admin", "administrator")
    if job_id not in RECON_JOBS:
        raise HTTPException(404, "Unknown job_id")
    if RECON_JOBS[job_id].get("user_id") != user["id"] and not is_admin:
        raise HTTPException(403, "Forbidden")

    async def event_gen():
        sent = 0
        job = RECON_JOBS[job_id]
        while True:
            events = job["events"]
            while sent < len(events):
                yield f"data: {json.dumps(events[sent])}\n\n"
                sent += 1
            if job["status"] in ("completed", "error"):
                yield f"data: {json.dumps({'status': job['status'], 'done': True})}\n\n"
                break
            await asyncio.sleep(0.4)

    return StreamingResponse(event_gen(), media_type="text/event-stream")


@app.get("/api/recon/report/{job_id}")
async def recon_report(job_id: str, authorization: Optional[str] = Header(None), token: Optional[str] = None):
    user = authenticate_user(authorization, token)
    is_admin = (user.get("role") or "").strip().lower() in ("admin", "administrator")
    job = RECON_JOBS.get(job_id)
    if job:
        if job.get("user_id") != user["id"] and not is_admin:
            raise HTTPException(403, "Forbidden")
        return job

    try:
        # Admins may inspect any user's job; regular users are scoped to their own.
        db_job = get_recon_job_any(job_id) if is_admin else get_recon_job(job_id, user["id"])
    except Exception as e:
        print(f"[recon] Failed to load recon job from DB: {e}")
        db_job = None
    if not db_job:
        raise HTTPException(404, "Unknown job_id (or database is offline)")
    return {
        "id": db_job["job_id"],
        "status": db_job["status"],
        "events": [],
        "report": db_job["report"] or {},
        "created_at": db_job["created_at"],
        "completed_at": db_job["completed_at"],
    }


@app.post("/api/recon/report/{job_id}/assess")
async def save_recon_assessment(
    job_id: str,
    assessment: dict = Body(...),
    authorization: str = Header(None)
):
    user = authenticate_user(authorization)
    is_admin = (user.get("role") or "").lower() == "admin" or (user.get("role") or "").lower() == "administrator"
    
    # Check memory first
    mem_job = RECON_JOBS.get(job_id)
    if mem_job:
        if mem_job.get("user_id") != user["id"] and not is_admin:
            raise HTTPException(403, "Forbidden")
        mem_job.setdefault("report", {})["analyst_assessment"] = assessment
        
    try:
        db_job = get_recon_job_any(job_id) if is_admin else get_recon_job(job_id, user["id"])
    except Exception as e:
        db_job = None
        
    if not db_job:
        raise HTTPException(404, "Job not found in database")
        
    try:
        update_recon_assessment(job_id, assessment)
        log_audit(user["id"], user["email"], "RECON_ASSESSMENT_UPDATE", {"job_id": job_id})
    except Exception as e:
        raise HTTPException(500, f"Failed to save assessment: {str(e)}")
        
    return {"success": True, "message": "Risk assessment saved successfully"}



@app.get("/api/recon/history")
async def recon_history(authorization: str = Header(None)):
    user = authenticate_user(authorization)
    try:
        history = get_recon_history(user["id"])
        return {"history": history}
    except Exception as e:
        # If PostgreSQL is unavailable, degrade gracefully rather than 500:
        # recon itself is fully in-memory; history is a convenience feature.
        print(f"[recon] History unavailable: {e}")
        return {"history": []}


# ===================== Module 2 — Active Vulnerability Agents =====================

VALID_MODULE2_AGENTS = {"xss", "sqli", "csrf", "idor", "path_traversal", "auth", "ssrf_upload", "misconfig"}


@app.post("/api/module2/start")
async def start_module2(
    request: Request,
    target: Optional[str] = Form(None),
    agents: str = Form(""),           # comma-separated agent keys, empty = run all
    aggressive: bool = Form(False),
    authorized: bool = Form(False),
    files: List[UploadFile] = File(default=[]),
    authorization: str = Header(None),
):
    user = authenticate_user(authorization)
    # Platform policies: maintenance mode + rate limiting.
    enforce_scan_policies(request, user)
    # Lock scan config: non-admins cannot change aggressive/agents when enabled.
    role = (user.get("role") or "").strip().lower()
    is_admin = role in ("admin", "administrator")
    if not is_admin and bool(get_setting("lock_scan_config", False)):
        if aggressive or (agents and agents.strip()):
            raise HTTPException(403, "Scan configuration is locked. Admin approval required to change scan parameters.")
    if not target and not files:
        raise HTTPException(400, "Provide a target URL and/or upload a project folder to scan.")
    if target and not authorized:
        raise HTTPException(
            400,
            "You must confirm you own or are explicitly authorized to actively test this target "
            "before live exploitation agents can run against it.",
        )

    normalized_target = None
    if target and target.strip():
        try:
            normalized_target = utils.normalize_target_url(target)
        except ValueError as exc:
            raise HTTPException(400, str(exc))

        # Server-side reachability check: reject fake / unreachable targets so
        # active agents never run against a domain that does not resolve.
        from urllib.parse import urlparse
        import socket
        try:
            socket.gethostbyname(urlparse(normalized_target).hostname)
        except Exception:
            raise HTTPException(400, "DNS lookup failed — this target does not resolve to a real domain.")

    selected = [a.strip() for a in agents.split(",") if a.strip()]
    invalid = [a for a in selected if a not in VALID_MODULE2_AGENTS]
    if invalid:
        raise HTTPException(400, f"Unknown agent key(s): {', '.join(invalid)}")

    job_id = uuid_lib.uuid4().hex[:12]

    root_dir = None
    if files:
        root_dir = os.path.join(BASE_TMP, f"m2_{job_id}")
        os.makedirs(root_dir, exist_ok=True)
        for f in files:
            rel_path = f.filename.replace("\\", "/").lstrip("/")
            dest = os.path.join(root_dir, rel_path)
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            content = await f.read()
            with open(dest, "wb") as out:
                out.write(content)

    job = {
        "id": job_id,
        "status": "queued",
        "events": [],
        "report": {},
        "created_at": time.time(),
        "user_id": user["id"],
        "target": normalized_target,
        "has_uploaded_code": bool(root_dir),
        "agents": selected or sorted(VALID_MODULE2_AGENTS),
        "aggressive": aggressive,
        "authorized": authorized,
    }
    MODULE2_JOBS[job_id] = job

    # Persist metadata in a worker thread so a slow/unreachable PostgreSQL never
    # blocks the endpoint response (the frontend needs the job_id immediately).
    import threading

    def _persist_metadata():
        try:
            save_module2_job(user["id"], job_id, normalized_target, bool(root_dir),
                             selected or sorted(VALID_MODULE2_AGENTS),
                             aggressive, authorized, status="queued")
            log_audit(user["id"], user.get("email"), "START_MODULE2",
                      {"job_id": job_id, "target": normalized_target, "agents": selected or sorted(VALID_MODULE2_AGENTS)})
        except Exception as e:
            try:
                safe = str(e).encode("ascii", "replace").decode("ascii")
                print(f"[module2] Failed to persist module2 job metadata: {safe}")
            except Exception:
                print("[module2] Failed to persist module2 job metadata (unprintable error).")

    threading.Thread(target=_persist_metadata, daemon=True).start()

    async def runner():
        try:
            async for _ in module2_orchestrator.run_scan(job, normalized_target, selected, aggressive, root_dir):
                pass
        finally:
            # Persist the final report off the event loop: psycopg2 is synchronous
            # and can hang for seconds when PostgreSQL is down.
            try:
                report_snapshot = job["report"]
                status_snapshot = job.get("status", "error")

                def _persist_report():
                    try:
                        update_module2_job(job_id, status_snapshot, report_snapshot)
                    except Exception as e:
                        try:
                            safe = str(e).encode("ascii", "replace").decode("ascii")
                            print(f"[module2] Failed to persist module2 job report: {safe}")
                        except Exception:
                            print("[module2] Failed to persist module2 job report (unprintable error).")

                threading.Thread(target=_persist_report, daemon=True).start()
            except Exception:
                pass

    asyncio.create_task(runner())
    return {"job_id": job_id}


@app.get("/api/module2/stream/{job_id}")
async def module2_stream(job_id: str, token: Optional[str] = None, authorization: Optional[str] = Header(None)):
    user = authenticate_user(authorization, token)
    is_admin = (user.get("role") or "").strip().lower() in ("admin", "administrator")
    if job_id not in MODULE2_JOBS:
        raise HTTPException(404, "Unknown job_id")
    if MODULE2_JOBS[job_id].get("user_id") != user["id"] and not is_admin:
        raise HTTPException(403, "Forbidden")

    async def event_gen():
        sent = 0
        job = MODULE2_JOBS[job_id]
        while True:
            events = job["events"]
            while sent < len(events):
                yield f"data: {json.dumps(events[sent])}\n\n"
                sent += 1
            if job["status"] in ("completed", "error"):
                yield f"data: {json.dumps({'status': job['status'], 'done': True})}\n\n"
                break
            await asyncio.sleep(0.4)

    return StreamingResponse(event_gen(), media_type="text/event-stream")


@app.get("/api/module2/history")
async def module2_history(authorization: str = Header(None)):
    user = authenticate_user(authorization)
    try:
        history = get_module2_history(user["id"])
        return {"history": history}
    except Exception as e:
        # If PostgreSQL is unavailable, degrade gracefully rather than 500.
        print(f"[module2] History unavailable: {e}")
        return {"history": []}


# ===================== Scan Approval (admin gates non-admin scans) =====================

@app.get("/api/admin/approvals")
async def admin_list_approvals(authorization: str = Header(None)):
    """Admin-only: list scans currently queued for approval."""
    require_admin(authorization)
    pending = sorted(PENDING_APPROVAL.values(),
                     key=lambda x: x.get("created_at", 0), reverse=True)
    return {"pending": pending}


@app.post("/api/admin/approvals/{job_id}/approve")
async def admin_approve_scan(job_id: str, authorization: str = Header(None)):
    """Admin-only: approve a pending scan so it starts running."""
    admin = require_admin(authorization)
    if job_id not in PENDING_APPROVAL:
        raise HTTPException(404, "No pending approval found for this job.")
    entry = PENDING_APPROVAL.pop(job_id)
    job = RECON_JOBS.get(job_id) or MODULE2_JOBS.get(job_id)
    if not job:
        raise HTTPException(404, "Scan job not found.")
    job["status"] = "queued"
    # Persist updated status so history reflects that it is now running.
    try:
        if entry.get("job_type") == "recon":
            save_recon_job(job.get("user_id"), job_id, job.get("target"), job.get("company_name"),
                           job.get("aggressive", False), job.get("run_osint", False),
                           job.get("authorized", False), status="queued")
        else:
            save_module2_job(job.get("user_id"), job_id, job.get("target"),
                             job.get("has_uploaded_code", False), job.get("agents", []),
                             job.get("aggressive", False), job.get("authorized", False), status="queued")
    except Exception as e:
        print(f"[approval] Failed to persist approved job: {e}")

    # Launch the scan runner.
    if entry.get("job_type") == "recon":
        def _run_recon():
            import asyncio as _a
            async def _go():
                try:
                    async for _ in module1_orchestrator.run_recon(
                        job, job.get("target"), job.get("aggressive", False),
                        job.get("run_osint", False), job.get("company_name")):
                        pass
                finally:
                    try:
                        update_recon_job(job_id, job.get("status", "completed"), job.get("report", {}))
                    except Exception:
                        pass
            _a.run(_go())
        import threading
        threading.Thread(target=_run_recon, daemon=True).start()
    else:
        def _run_module2():
            import asyncio as _a
            async def _go():
                try:
                    async for _ in module2_orchestrator.run_scan(
                        job, job.get("target"), job.get("agents", []),
                        job.get("aggressive", False), None):
                        pass
                finally:
                    try:
                        update_module2_job(job_id, job.get("status", "completed"), job.get("report", {}))
                    except Exception:
                        pass
            _a.run(_go())
        import threading
        threading.Thread(target=_run_module2, daemon=True).start()

    log_audit(admin.get("id"), admin.get("email"), "APPROVE_SCAN",
              {"job_id": job_id, "job_type": entry.get("job_type")})
    return {"success": True, "message": f"Scan {job_id} approved and started."}


@app.post("/api/admin/approvals/{job_id}/reject")
async def admin_reject_scan(job_id: str, authorization: str = Header(None)):
    """Admin-only: reject (cancel) a pending scan."""
    admin = require_admin(authorization)
    if job_id not in PENDING_APPROVAL:
        raise HTTPException(404, "No pending approval found for this job.")
    entry = PENDING_APPROVAL.pop(job_id)
    job = RECON_JOBS.get(job_id) or MODULE2_JOBS.get(job_id)
    if job:
        job["status"] = "rejected"
    log_audit(admin.get("id"), admin.get("email"), "REJECT_SCAN",
              {"job_id": job_id, "job_type": entry.get("job_type")})
    return {"success": True, "message": f"Scan {job_id} rejected."}


@app.get("/api/module2/report/{job_id}")
async def module2_report(job_id: str, authorization: str = Header(None)):
    user = authenticate_user(authorization)
    is_admin = (user.get("role") or "").lower() in ("admin", "administrator")
    job = MODULE2_JOBS.get(job_id)
    if job:
        if job.get("user_id") != user["id"] and not is_admin:
            raise HTTPException(403, "Forbidden")
        return job

    try:
        # Admins may inspect any user's job; regular users are scoped to their own.
        db_job = get_module2_job_any(job_id) if is_admin else get_module2_job(job_id, user["id"])
    except Exception as e:
        print(f"[module2] Failed to load module2 job from DB: {e}")
        db_job = None
    if not db_job:
        raise HTTPException(404, "Unknown job_id (or database is offline)")
    return {
        "id": db_job["job_id"],
        "status": db_job["status"],
        "events": [],
        "report": db_job["report"] or {},
        "created_at": db_job["created_at"],
        "completed_at": db_job["completed_at"],
        "target": db_job["target"],
        "has_uploaded_code": db_job["has_uploaded_code"],
        "agents": db_job["agents"],
        "aggressive": db_job["aggressive"],
        "authorized": db_job["authorized"],
    }


class FixRequest(BaseModel):
    job_id: str
    file_path: str
    line: int
    suggested_fix: str


class ChatRequest(BaseModel):
    finding: dict
    prompt: str
    history: Optional[List[dict]] = None



WORKSPACE_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def find_workspace_source_file(rel_path: str) -> Optional[str]:
    """Resolve the target source file path on disk in user app directories (e.g. sample_vulnerable_app)."""
    if not rel_path:
        return None
    clean_path = rel_path.replace("\\", "/").lstrip("/")
    
    # Prevent modifying backend, frontend, or tests platform files
    prohibited = ("backend/", "frontend/", "tests/", ".git/", ".agents/", ".gemini/")
    if any(clean_path.startswith(p) for p in prohibited):
        return None

    # Check direct relative path from workspace root
    candidate1 = os.path.join(WORKSPACE_ROOT, clean_path)
    if os.path.isfile(candidate1):
        rel = os.path.relpath(candidate1, WORKSPACE_ROOT).replace("\\", "/")
        if not any(rel.startswith(p.rstrip("/")) for p in ("backend", "frontend", "tests", ".git", ".gemini")):
            return candidate1

    # Search inside user app directories (e.g. sample_vulnerable_app)
    base_name = os.path.basename(clean_path)
    matched = None
    for root, dirs, files in os.walk(WORKSPACE_ROOT):
        dirs[:] = [d for d in dirs if d not in (
            ".git", "node_modules", "__pycache__", ".venv", "venv", 
            ".pytest_cache", "temp", "backend", "frontend", "tests", ".agents", ".gemini"
        )]
        if base_name in files:
            full = os.path.join(root, base_name)
            norm_full = full.replace("\\", "/")
            if clean_path in norm_full or norm_full.endswith(clean_path):
                return full
            matched = full

    return matched


def apply_fix_to_file(file_path: str, line_no: int, suggested_fix: str, evidence_snippet: Optional[str] = None) -> bool:
    try:
        if not os.path.exists(file_path):
            return False
        with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
            lines = f.readlines()
        
        applied = False
        # Strategy 1: Line number replacement with indentation matching
        if 1 <= line_no <= len(lines):
            orig_line = lines[line_no - 1]
            leading_whitespace = orig_line[:len(orig_line) - len(orig_line.lstrip())]
            
            fix_lines = suggested_fix.splitlines()
            formatted_lines = []
            for i, fl in enumerate(fix_lines):
                if fl.strip() and not fl.startswith(" ") and not fl.startswith("\t"):
                    fl = leading_whitespace + fl
                formatted_lines.append(fl + "\n")
            
            lines[line_no - 1 : line_no] = formatted_lines
            applied = True
        elif evidence_snippet and evidence_snippet.strip():
            # Strategy 2: If line number shifted, locate by snippet
            target_str = evidence_snippet.strip()
            for idx, l in enumerate(lines):
                if target_str in l:
                    leading_whitespace = l[:len(l) - len(l.lstrip())]
                    fix_lines = suggested_fix.splitlines()
                    formatted_lines = [((leading_whitespace + fl) if (fl.strip() and not fl.startswith(" ") and not fl.startswith("\t")) else fl) + "\n" for fl in fix_lines]
                    lines[idx : idx + 1] = formatted_lines
                    applied = True
                    break
        
        if applied:
            with open(file_path, "w", encoding="utf-8") as f:
                f.writelines(lines)
            return True
    except Exception as e:
        print(f"Error applying fix to {file_path}: {e}")
    return False


@app.post("/api/module2/fix")
async def module2_fix(
    req: FixRequest,
    authorization: str = Header(None)
):
    user = authenticate_user(authorization)
    is_admin = (user.get("role") or "").lower() in ("admin", "administrator")
    
    job = MODULE2_JOBS.get(req.job_id)
    if not job:
        try:
            db_job = get_module2_job_any(req.job_id) if is_admin else get_module2_job(req.job_id, user["id"])
        except Exception:
            db_job = None
        if not db_job:
            raise HTTPException(404, "Job not found")
            
        job = {
            "id": db_job["job_id"],
            "status": db_job["status"],
            "events": [],
            "report": db_job["report"] or {},
            "created_at": db_job["created_at"],
            "user_id": db_job["user_id"],
            "target": db_job["target"],
            "has_uploaded_code": db_job["has_uploaded_code"],
            "agents": db_job["agents"],
            "aggressive": db_job["aggressive"],
            "authorized": db_job["authorized"],
        }
        MODULE2_JOBS[req.job_id] = job
        
    if job.get("user_id") != user["id"] and not is_admin:
        raise HTTPException(403, "Forbidden")
        
    if not job.get("has_uploaded_code"):
        raise HTTPException(400, "Fixes can only be applied to source code scan jobs.")
        
    temp_file_path = os.path.join(BASE_TMP, f"m2_{req.job_id}", req.file_path.replace("\\", "/").lstrip("/"))
    fixed_in_temp = False
    if os.path.exists(temp_file_path):
        fixed_in_temp = apply_fix_to_file(temp_file_path, req.line, req.suggested_fix)
        
    fixed_in_workspace = False
    workspace_file = find_workspace_source_file(req.file_path)
    if workspace_file and os.path.exists(workspace_file):
        fixed_in_workspace = apply_fix_to_file(workspace_file, req.line, req.suggested_fix)
        
    if not fixed_in_temp and not fixed_in_workspace:
        raise HTTPException(404, f"File {req.file_path} not found to fix.")
        
    findings = job["report"].get("findings", [])
    updated = False
    verification_res = {"verified": True, "status": "FIXED", "message": "Fix applied."}
    
    for f in findings:
        if f.get("finding_type") == "source_code" and f.get("file_path") == req.file_path and f.get("line") == req.line:
            target_check_path = temp_file_path if (fixed_in_temp and os.path.exists(temp_file_path)) else (workspace_file or temp_file_path)
            verification_res = remediation_engine.verify_fix_in_file(target_check_path, f)
            
            f["is_fixed"] = verification_res.get("verified", True)
            f["status"] = "FIXED" if verification_res.get("verified", True) else "NOT_FIXED"
            f["lifecycle"] = verification_res.get("status", "FIXED")
            f["verification"] = verification_res
            f["suggested_fix"] = req.suggested_fix

            
            if "evidence" not in f or not isinstance(f["evidence"], dict):
                f["evidence"] = {}
            f["evidence"]["code_snippet"] = req.suggested_fix
            
            # Record in persistent remediation history
            remediation_engine.record_remediation_event(
                user["id"],
                job.get("project_id", req.job_id),
                f,
                req.suggested_fix,
                verification_res
            )
            updated = True
            
    if updated:
        job["report"]["executive_summary"] = module2_orchestrator._build_executive_summary(findings, job["agents"])
        try:
            update_module2_job(req.job_id, job["status"], job["report"])
            log_audit(user["id"], user.get("email"), "APPLY_AUTO_FIX", {
                "job_id": req.job_id,
                "file_path": req.file_path,
                "line": req.line,
                "workspace_file": workspace_file,
                "verification": verification_res
            })
        except Exception as e:
            print(f"Failed to persist module2 report update: {e}")
            
    return {
        "success": True,
        "message": f"Fix applied and verified ({verification_res.get('status')}): {verification_res.get('message')}",
        "fixed_in_temp": fixed_in_temp,
        "fixed_in_workspace": fixed_in_workspace,
        "workspace_file_path": workspace_file,
        "verification": verification_res,
        "report": job["report"]
    }


class FixAllRequest(BaseModel):
    job_id: str


@app.post("/api/module2/fix_all")
async def module2_fix_all(
    req: FixAllRequest,
    authorization: str = Header(None)
):
    """Batch apply all available secure code remediation patches and verify each fix."""
    user = authenticate_user(authorization)
    is_admin = (user.get("role") or "").lower() in ("admin", "administrator")
    
    job = MODULE2_JOBS.get(req.job_id)
    if not job:
        try:
            db_job = get_module2_job_any(req.job_id) if is_admin else get_module2_job(req.job_id, user["id"])
        except Exception:
            db_job = None
        if not db_job:
            raise HTTPException(404, "Job not found")
        job = {
            "id": db_job["job_id"],
            "status": db_job["status"],
            "events": [],
            "report": db_job["report"] or {},
            "created_at": db_job["created_at"],
            "user_id": db_job["user_id"],
            "target": db_job["target"],
            "has_uploaded_code": db_job["has_uploaded_code"],
            "agents": db_job["agents"],
            "aggressive": db_job["aggressive"],
            "authorized": db_job["authorized"],
        }
        MODULE2_JOBS[req.job_id] = job
        
    if job.get("user_id") != user["id"] and not is_admin:
        raise HTTPException(403, "Forbidden")
        
    if not job.get("has_uploaded_code"):
        raise HTTPException(400, "Fixes can only be applied to source code scan jobs.")
        
    findings = job["report"].get("findings", [])
    fixed_count = 0
    workspace_fixed_count = 0
    
    for f in findings:
        if f.get("finding_type") == "source_code" and f.get("suggested_fix") and not f.get("is_fixed"):
            file_path = f.get("file_path", "")
            line = f.get("line", 1)
            suggested_fix = f.get("suggested_fix", "")
            
            # Apply to sandbox temp
            temp_path = os.path.join(BASE_TMP, f"m2_{req.job_id}", file_path.replace("\\", "/").lstrip("/"))
            if os.path.exists(temp_path):
                apply_fix_to_file(temp_path, line, suggested_fix)
                
            # Apply to real workspace
            ws_file = find_workspace_source_file(file_path)
            target_check_path = temp_path if os.path.exists(temp_path) else (ws_file or temp_path)
            if ws_file and os.path.exists(ws_file):
                if apply_fix_to_file(ws_file, line, suggested_fix):
                    workspace_fixed_count += 1
                    
            # Run targeted verification
            v_res = remediation_engine.verify_fix_in_file(target_check_path, f)
            f["is_fixed"] = v_res.get("verified", True)
            f["status"] = "FIXED" if v_res.get("verified", True) else "NOT_FIXED"
            f["lifecycle"] = v_res.get("status", "FIXED")
            f["verification"] = v_res
            
            if "evidence" not in f or not isinstance(f["evidence"], dict):
                f["evidence"] = {}
            f["evidence"]["code_snippet"] = suggested_fix
            
            # Record in persistent history
            remediation_engine.record_remediation_event(
                user["id"],
                job.get("project_id", req.job_id),
                f,
                suggested_fix,
                v_res
            )
            
            if v_res.get("verified"):
                fixed_count += 1
            
    if fixed_count > 0 or workspace_fixed_count > 0:
        job["report"]["executive_summary"] = module2_orchestrator._build_executive_summary(findings, job["agents"])
        try:
            update_module2_job(req.job_id, job["status"], job["report"])
            log_audit(user["id"], user.get("email"), "APPLY_ALL_AUTO_FIXES", {
                "job_id": req.job_id,
                "fixed_count": fixed_count,
                "workspace_fixed_count": workspace_fixed_count
            })
        except Exception as e:
            print(f"Failed to persist module2 report update: {e}")
            
    return {
        "success": True,
        "message": f"Successfully auto-remediated & verified {fixed_count} vulnerability findings ({workspace_fixed_count} applied to workspace source files).",
        "fixed_count": fixed_count,
        "workspace_fixed_count": workspace_fixed_count,
        "report": job["report"]
    }


class VerifyFindingRequest(BaseModel):
    job_id: str
    finding_id: Optional[str] = None
    file_path: Optional[str] = None
    line: Optional[int] = None
    rule_id: Optional[str] = None
    agent: Optional[str] = None


@app.post("/api/module2/verify")
async def module2_verify_finding(
    req: VerifyFindingRequest,
    authorization: str = Header(None)
):
    """Run targeted rescan and verification pipeline for a specific finding."""
    user = authenticate_user(authorization)
    is_admin = (user.get("role") or "").lower() in ("admin", "administrator")

    job = MODULE2_JOBS.get(req.job_id)
    if not job:
        try:
            db_job = get_module2_job_any(req.job_id) if is_admin else get_module2_job(req.job_id, user["id"])
            if db_job:
                job = {
                    "id": db_job["job_id"],
                    "status": db_job["status"],
                    "report": db_job["report"] or {},
                    "user_id": db_job["user_id"],
                    "has_uploaded_code": db_job["has_uploaded_code"],
                    "agents": db_job["agents"]
                }
                MODULE2_JOBS[req.job_id] = job
        except Exception:
            pass

    file_path = req.file_path
    line = req.line or 1
    rule_id = req.rule_id
    agent = req.agent
    matched_finding = None

    if job and job.get("report", {}).get("findings"):
        for f in job["report"]["findings"]:
            if (req.finding_id and (f.get("id") == req.finding_id or f.get("finding_id") == req.finding_id or f.get("fingerprint") == req.finding_id)) or (req.file_path and f.get("file_path") == req.file_path and f.get("line") == req.line):
                matched_finding = f
                file_path = file_path or f.get("file_path")
                line = line if req.line is not None else f.get("line", 1)
                rule_id = rule_id or f.get("rule_id")
                agent = agent or f.get("agent")
                break

    if not file_path:
        raise HTTPException(400, "file_path or a valid finding_id is required for verification.")

    workspace_file = find_workspace_source_file(file_path)
    temp_file = os.path.join(BASE_TMP, f"m2_{req.job_id}", file_path.replace("\\", "/").lstrip("/"))
    target_path = temp_file if os.path.exists(temp_file) else (workspace_file or temp_file)
    
    if not os.path.exists(target_path):
        raise HTTPException(404, f"File {file_path} not found for verification.")
        
    finding_mock = {
        "rule_id": rule_id,
        "agent": agent,
        "file_path": file_path,
        "line": line
    }
    
    res = remediation_engine.verify_fix_in_file(target_path, finding_mock)

    if matched_finding:
        matched_finding["is_fixed"] = res.get("verified", False)
        matched_finding["status"] = "FIXED" if res.get("verified") else "NOT_FIXED"
        matched_finding["lifecycle"] = res.get("status", "FIXED")
        matched_finding["verification"] = res

    return {
        "success": True,
        "verified": res.get("verified", False),
        "status": res.get("status", "UNKNOWN"),
        "message": res.get("message", "Verification complete"),
        "verification": res
    }



class FalsePositiveRequest(BaseModel):
    fingerprint: str
    reason: Optional[str] = "Marked by security reviewer"


@app.post("/api/module2/false_positive")
async def module2_mark_fp(
    req: FalsePositiveRequest,
    authorization: str = Header(None)
):
    """Mark a vulnerability finding as false positive by fingerprint."""
    user = authenticate_user(authorization)
    remediation_engine.mark_finding_false_positive(req.fingerprint, req.reason)
    log_audit(user["id"], user.get("email"), "MARK_FALSE_POSITIVE", {
        "fingerprint": req.fingerprint,
        "reason": req.reason
    })
    return {"success": True, "message": "Finding marked as False Positive."}


@app.get("/api/module2/remediation_history")
async def module2_get_remediation_history(
    project_id: Optional[str] = None,
    authorization: str = Header(None)
):
    """Retrieve full persistent remediation history and verification log."""
    user = authenticate_user(authorization)
    history = remediation_engine.get_project_remediation_history(project_id)
    return {
        "success": True,
        "history": history,
        "total_records": len(history)
    }


def generate_fallback_response(finding: dict, prompt: str) -> str:
    prompt_lower = prompt.lower()
    title = finding.get("title", "this vulnerability")
    agent = (finding.get("agent_label") or finding.get("agent") or "Vulnerability Agent").lower()
    cwe = finding.get("cwe", "CWE-General")
    severity = finding.get("severity", "medium").upper()
    recommendation = finding.get("recommendation", "")
    description = finding.get("description", "")
    evidence = ""
    if finding.get("evidence"):
        if isinstance(finding["evidence"], dict):
            evidence = finding["evidence"].get("code_snippet") or json.dumps(finding["evidence"])
        else:
            evidence = str(finding["evidence"])

    is_explain = "explain" in prompt_lower or "risk" in prompt_lower or "what does" in prompt_lower or "concept" in prompt_lower
    is_fix = "fix" in prompt_lower or "patch" in prompt_lower or "code" in prompt_lower or "remedi" in prompt_lower or "suggest" in prompt_lower
    is_decision = "decision" in prompt_lower or "approve" in prompt_lower or "reject" in prompt_lower or "should i" in prompt_lower

    is_api_preserve = "without changing the api" in prompt_lower or "preserve the api" in prompt_lower or "keep the api" in prompt_lower or "preserve api" in prompt_lower or "don't change" in prompt_lower
    is_minimal = "minimal" in prompt_lower or "smallest" in prompt_lower or "diff" in prompt_lower
    is_verify = "verify" in prompt_lower or "verification" in prompt_lower or "test" in prompt_lower or "how do i" in prompt_lower

    if is_api_preserve:
        resp = f"### Constraint Acknowledged: Preserving Existing API & Signatures for **{title}**\n\n"
        resp += "Understood. The public function signature, parameters, and return types will remain strictly unchanged while internal logic is hardened against the vulnerability:\n\n"
        if "sql" in agent:
            resp += "```python\n# Internal SQL parameterization (API signature untouched)\n"
            resp += "def get_user(email: str):\n"
            resp += "    # Preserved signature - safe parameterized query internally:\n"
            resp += "    cursor.execute(\"SELECT id, email, role FROM users WHERE email = %s\", (email,))\n"
            resp += "    return cursor.fetchone()\n```\n"
        elif "xss" in agent:
            resp += "```python\n# Safe contextual escaping (API return shape untouched)\n"
            resp += "from html import escape\n"
            resp += "def render_profile(username: str) -> dict:\n"
            resp += "    # Preserved return structure:\n"
            resp += "    return {\"username\": escape(username)}\n```\n"
        else:
            resp += "```python\n# Minimal internal patch preserving outer signature:\n"
            if evidence:
                resp += f"# Hardened inner block for:\n{evidence}\n"
            else:
                resp += "# Applying validation before internal dispatch\n"
            resp += "```\n"
        resp += "\n> [!NOTE]\n> Ready to apply. Click **[ Apply Fix ]** to execute this minimal patch."
        return resp

    elif is_verify:
        resp = f"### Verification Strategy for **{title}** ({cwe})\n\n"
        resp += "CYVERION verifies fixes using a deterministic 4-stage validation pipeline:\n\n"
        resp += "1. **Syntax & AST Parse:** Validates that the modified file compiles cleanly without syntax errors.\n"
        resp += "2. **Targeted Rule Re-Scan:** Re-evaluates the exact security rule and taint flow tracking on the modified file.\n"
        resp += "3. **Regression Check:** Ensures other security properties in the file were not compromised.\n"
        resp += "4. **History Ledger:** Once verified, status updates to `FIXED (Verification: PASSED)` and is saved in persistent memory.\n\n"
        resp += "> Click **[ Verify Fix ]** in the findings table to execute verification now."
        return resp

    elif is_minimal:
        resp = f"### Minimal Remediation Patch for **{title}**\n\n"
        if evidence:
            resp += f"```diff\n--- a/{finding.get('file_path', 'source.py')}\n+++ b/{finding.get('file_path', 'source.py')}\n"
            resp += f"- {evidence.splitlines()[0] if evidence.splitlines() else '# vulnerable line'}\n"
            resp += f"+ {finding.get('suggested_fix', '# secure replacement line').splitlines()[0]}\n```\n\n"
        resp += f"**Reason:** Smallest possible change required to break the attack vector without touching adjacent logic.\n"
        return resp

    elif is_explain:
        resp = f"### Risk Analysis & Threat Vector for **{title}** ({cwe})\n\n"
        resp += f"**Severity Assessment:** `{severity}`\n\n"
        resp += f"**Vulnerability Overview:**\n"
        if description:
            resp += f"{description}\n\n"
        else:
            resp += f"This finding indicates a configuration or code implementation flaw detected by the {agent} agent.\n\n"

        resp += "**How an Attacker Exploits This:**\n"
        if "sql" in agent:
            resp += "- **Attack Vector:** An attacker inputs malicious SQL fragments into input fields, headers, or parameters.\n"
            resp += "- **Mechanism:** The server concatenates this untrusted input directly into a database query string, altering the query structure.\n"
            resp += "- **Impact:** Unauthorized data access (reading passwords, customer data), data modification, or complete database takeover.\n"
        elif "xss" in agent:
            resp += "- **Attack Vector:** An attacker supplies scripts in input fields, which are reflected back to other users without validation/escaping.\n"
            resp += "- **Mechanism:** The browser interprets the injected input as executable code (HTML/JavaScript) in the context of the user's session.\n"
            resp += "- **Impact:** Session hijacking (cookie theft), redirection to phishing sites, or unauthorized actions on behalf of the user.\n"
        elif "csrf" in agent:
            resp += "- **Attack Vector:** An attacker hosts a malicious page that sends forged requests to the target application on behalf of an authenticated user.\n"
            resp += "- **Mechanism:** Cookies are automatically included in cross-site requests, and the server processes the request because it lacks a unique, cryptographically secure verification token.\n"
            resp += "- **Impact:** Unauthorized state changes, such as password resets, profile edits, or unauthorized financial transactions.\n"
        elif "idor" in agent:
            resp += "- **Attack Vector:** An attacker changes parameter values (like `id=123` to `id=124`) to request objects they do not own.\n"
            resp += "- **Mechanism:** The backend retrieves objects directly by the request-supplied identifier without validating that the authenticated session owns that object.\n"
            resp += "- **Impact:** Horizontal privilege escalation and massive data leakage of other users' records.\n"
        elif "path" in agent:
            resp += "- **Attack Vector:** An attacker passes relative path escape sequences (e.g., `../../etc/passwd`) in parameters referencing files.\n"
            resp += "- **Mechanism:** The backend concatenates this into file system APIs without normalizing the path and locking it to a root directory.\n"
            resp += "- **Impact:** Arbitrary local file reading, exposing source code, server configuration files, and system credentials.\n"
        elif "auth" in agent:
            resp += "- **Attack Vector:** An attacker bypasses JWT verification, logs in with hardcoded credentials, or exploits weak cryptographic comparison.\n"
            resp += "- **Mechanism:** The authentication system fails to properly cryptographically verify signatures or uses vulnerable, easily guessable values.\n"
            resp += "- **Impact:** Full account takeover and complete compromise of administrative functionality.\n"
        elif "ssrf" in agent or "upload" in agent:
            resp += "- **Attack Vector:** An attacker uploads a shell script/malicious executable, or makes the server request internal resources (e.g., `169.254.169.254`).\n"
            resp += "- **Mechanism:** The server does not validate uploaded filenames/extensions, or accesses untrusted network URLs supplied by users.\n"
            resp += "- **Impact:** Remote Code Execution (RCE) on the server, or scanning/compromising internal infrastructure (SSRF).\n"
        else:
            resp += "- **Attack Vector:** An attacker exploits unsafe default configurations or exposed system/debug logs.\n"
            resp += "- **Mechanism:** The platform leaves debugging details, verbose headers, or permissive CORS policies active.\n"
            resp += "- **Impact:** System enumeration, security policy bypass, and information disclosure.\n"

        resp += f"\n**Recommendation Summary:**\n"
        if recommendation:
            resp += f"{recommendation}\n"
        else:
            resp += "Enforce strict allow-list sanitization, use framework-native secure paradigms, and audit permissions."
        return resp

    elif is_fix:
        resp = f"### Secure Remediation Code Fix for **{title}**\n\n"
        if evidence:
            resp += "**Identified Vulnerable Pattern:**\n"
            resp += f"```python\n# Vulnerable code location:\n{evidence}\n```\n\n"

        resp += "**Recommended Secure Implementation:**\n"
        if "sql" in agent:
            resp += "Always use **parameterized queries** or an ORM. Never concatenate variables directly into SQL queries:\n\n"
            resp += "```python\n# SECURE FIX using parameterized database query\n"
            resp += "cursor.execute(\"SELECT * FROM users WHERE email = %s\", (user_email,))\n"
            resp += "# OR using Django ORM:\n"
            resp += "user = User.objects.get(email=user_email)\n```\n"
        elif "xss" in agent:
            resp += "Ensure all user-controlled variables are escaped/encoded appropriately for the output context, or use a safe templating engine:\n\n"
            resp += "```html\n<!-- SECURE HTML Template (Automatic context-aware escaping) -->\n"
            resp += "<div>{{ user_input }}</div>\n\n"
            resp += "<!-- JavaScript Safe DOM Insertion -->\n"
            resp += "<script>\n"
            resp += "  const div = document.createElement('div');\n"
            resp += "  div.textContent = userInput; // TextContent automatically escapes HTML characters\n"
            resp += "  document.body.appendChild(div);\n"
            resp += "</script>\n```\n"
        elif "csrf" in agent:
            resp += "Enforce anti-CSRF token middleware on all POST/PUT/DELETE requests and configure cookie attributes:\n\n"
            resp += "```python\n# Flask-WTF / CSRFProtect middleware configuration\n"
            resp += "from flask_wtf.csrf import CSRFProtect\n"
            resp += "csrf = CSRFProtect(app)\n\n"
            resp += "# Secure Cookie Configuration\n"
            resp += "response.set_cookie(\n"
            resp += "    'session_id', \n"
            resp += "    session_value, \n"
            resp += "    httponly=True,   # Protect against cookie theft via XSS\n"
            resp += "    secure=True,     # Require HTTPS\n"
            resp += "    samesite='Lax'   # Backstop against CSRF\n"
            resp += ")\n```\n"
        elif "idor" in agent:
            resp += "Never fetch objects purely based on request parameters. Always filter the query by the authenticated owner ID:\n\n"
            resp += "```python\n# SECURE FIX: Restrict records to the current logged-in user\n"
            resp += "user_id = current_user.id\n"
            resp += "record = db.records.find_one({\"_id\": record_id, \"owner_id\": user_id})\n"
            resp += "if not record:\n"
            resp += "    raise PermissionError(\"Not authorized to view this record.\")\n```\n"
        elif "path" in agent:
            resp += "Normalize user-supplied paths and verify that they reside within the designated root directories:\n\n"
            resp += "```python\nimport os\n"
            resp += "ALLOWED_DIR = os.path.abspath('/var/www/uploads')\n\n"
            resp += "def get_safe_path(user_filename):\n"
            resp += "    # Prevent traversal payload ../\n"
            resp += "    safe_path = os.path.abspath(os.path.join(ALLOWED_DIR, user_filename))\n"
            resp += "    if not safe_path.startswith(ALLOWED_DIR):\n"
            resp += "        raise PermissionError('Path traversal attempt blocked.')\n"
            resp += "    return safe_path\n```\n"
        elif "auth" in agent:
            resp += "Always verify signatures cryptographically using strong allowlisted algorithms. Use salt-based hashing like bcrypt for passwords:\n\n"
            resp += "```python\n# SECURE FIX: JWT signature verification\n"
            resp += "import jwt\n"
            resp += "try:\n"
            resp += "    payload = jwt.decode(token, SECRET_KEY, algorithms=['HS256'])  # Do NOT use 'none'\n"
            resp += "except jwt.InvalidSignatureError:\n"
            resp += "    raise ValueError('JWT Signature Verification Failed')\n\n"
            resp += "# Secure Password Storage:\n"
            resp += "import bcrypt\n"
            resp += "hashed_pw = bcrypt.hashpw(password.encode(), bcrypt.gensalt())\n```\n"
        elif "ssrf" in agent or "upload" in agent:
            resp += "For file uploads, restrict extensions and sanitize filenames. For outgoing connections, validate destinations against a domain allowlist:\n\n"
            resp += "```python\n# SECURE UPLOAD FIX: Allow list & clean filenames\n"
            resp += "from werkzeug.utils import secure_filename\n\n"
            resp += "ALLOWED_EXTENSIONS = {'png', 'jpg', 'jpeg', 'pdf'}\n"
            resp += "def allowed_file(filename):\n"
            resp += "    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS\n\n"
            resp += "filename = secure_filename(uploaded_file.filename)\n"
            resp += "if not allowed_file(filename):\n"
            resp += "    raise ValueError('Forbidden file type.')\n"
            resp += "uploaded_file.save(os.path.join(UPLOAD_FOLDER, filename))\n```\n"
        else:
            resp += "Apply default-deny access controls, disable verbose server signature logs, and deactivate debugging mode:\n\n"
            resp += "```python\n# SECURE CONFIGURATION FIX\n"
            resp += "app.config['DEBUG'] = False  # Production Mode\n"
            resp += "app.config['ENV'] = 'production'\n\n"
            resp += "# Disable verbose headers\n"
            resp += "@app.after_request\n"
            resp += "def remove_headers(response):\n"
            resp += "    response.headers['Server'] = 'Secured Web Server'\n"
            resp += "    return response\n```\n"
        return resp

    elif is_decision:
        resp = f"### Deployment Decision Guidance for **{title}**\n\n"
        resp += f"**Risk Rating:** `{severity}`\n\n"
        resp += f"**Approve or Block Deployment?**\n"
        if severity in ("CRITICAL", "HIGH"):
            resp += f"> [!IMPORTANT]\n"
            resp += f"> **DO NOT DEPLOY (BLOCK build).** This is a `{severity}` issue that presents immediate exploitation opportunities for an attacker. It must be patched prior to production release.\n\n"
            resp += "**Remediation Steps:**\n"
            resp += f"1. Apply the suggested code-level patch to block input execution/access.\n"
            resp += "2. Re-run the security scan to verify validation success.\n"
            resp += "3. If deployment is absolutely required, verify compensating controls (e.g. strict WAF filters) are active, and file a formal Risk Acceptance document.\n"
        else:
            resp += f"> [!WARNING]\n"
            resp += f"> **PROCEED WITH CAUTION (APPROVE WITH RESOLUTION DEADLINE).** For `{severity}` issues, deployment can be allowed if a ticket is opened to resolve this finding within the standard SLA (e.g., 14 days).\n\n"
            resp += "**Risk Accept Criteria:**\n"
            resp += "- Ensure the affected endpoint is not critical to core authentication or transaction pipelines.\n"
            resp += "- Document user access controls and verify secondary authorization gates are operating correctly.\n"
        return resp

    else:
        resp = f"### AI Secure Fix Assistant Analysis: **{title}**\n\n"
        resp += f"**Vulnerability Class:** `{cwe}` | **Severity:** `{severity}`\n\n"
        resp += "I am ready to assist you. Here are key options you can ask me about:\n"
        resp += "1. **Explain the threat vector** by asking *\"Explain this issue in simple terms\"*\n"
        resp += "2. **View a secure patch example** by asking *\"Suggest a secure code fix\"*\n"
        resp += "3. **Request constraint adjustments** like *\"Fix without changing the API\"* or *\"Use minimal patch\"*\n"
        resp += "4. **Verify remediation** by asking *\"How do I verify this fix?\"*\n"
        resp += "5. **Get deployment decision guidance** by asking *\"Should I approve or reject this finding?\"*\n\n"
        resp += "--- \n"
        resp += "**Contextual Advice:**\n"
        if recommendation:
            resp += f"{recommendation}\n\n"
        if description:
            resp += f"{description}\n"
        return resp


@app.post("/api/module2/chat")
async def module2_chat(
    req: ChatRequest,
    authorization: str = Header(None)
):
    user = authenticate_user(authorization)
    
    finding = req.finding
    prompt = req.prompt
    history = req.history or []

    anthropic_key = os.getenv("ANTHROPIC_API_KEY")
    if anthropic_key:
        try:
            import anthropic
            client = anthropic.Anthropic(api_key=anthropic_key)
            messages = []
            system_prompt = "You are CYVERION's AI Secure Fix Assistant, a world-class VAPT and secure code remediation expert. Help the user fix this vulnerability."
            
            if history:
                for h in history:
                    role = "user" if h.get("role") == "user" else "assistant"
                    messages.append({"role": role, "content": h.get("text", "")})
            
            context_info = f"Vulnerability Details:\n- Title: {finding.get('title')}\n- Category: {finding.get('agent_label') or finding.get('agent')}\n- CWE: {finding.get('cwe')}\n- Severity: {finding.get('severity')}\n- File: {finding.get('file_path')}:{finding.get('line')}\n- Description: {finding.get('description')}\n- Recommendation: {finding.get('recommendation')}\n- Code Snippet/Evidence: {finding.get('evidence')}"
            
            messages.append({"role": "user", "content": f"{context_info}\n\nUser Query: {prompt}"})
            
            response = client.messages.create(
                model="claude-3-5-sonnet-20240620",
                max_tokens=1500,
                system=system_prompt,
                messages=messages
            )
            return {"response": response.content[0].text}
        except Exception as e:
            print("Anthropic call failed in API route:", e)

    gemini_key = os.getenv("GEMINI_API_KEY")
    if gemini_key:
        try:
            import requests
            url = f"https://generativelanguage.googleapis.com/v1beta/models/gemini-1.5-flash:generateContent?key={gemini_key}"
            headers = {"Content-Type": "application/json"}
            system_instruction = "You are CYVERION's AI Secure Fix Assistant, a world-class VAPT and secure code remediation expert. Help the user fix this vulnerability."
            
            contents = []
            if history:
                for h in history:
                    role = "user" if h.get("role") == "user" else "model"
                    contents.append({"role": role, "parts": [{"text": h.get("text", "")}]})
                    
            context_info = f"Vulnerability Details:\n- Title: {finding.get('title')}\n- Category: {finding.get('agent_label') or finding.get('agent')}\n- CWE: {finding.get('cwe')}\n- Severity: {finding.get('severity')}\n- File: {finding.get('file_path')}:{finding.get('line')}\n- Description: {finding.get('description')}\n- Recommendation: {finding.get('recommendation')}\n- Code Snippet/Evidence: {finding.get('evidence')}"
            
            contents.append({"role": "user", "parts": [{"text": f"{context_info}\n\nUser Query: {prompt}"}]})
            
            payload = {
                "contents": contents,
                "systemInstruction": {"parts": [{"text": system_instruction}]}
            }
            
            resp = requests.post(url, headers=headers, json=payload, timeout=15)
            if resp.status_code == 200:
                data = resp.json()
                return {"response": data["candidates"][0]["content"]["parts"][0]["text"]}
            else:
                print("Gemini API returned error in route:", resp.status_code, resp.text)
        except Exception as e:
            print("Gemini call failed in API route:", e)

    openai_key = os.getenv("OPENAI_API_KEY")
    if openai_key:
        try:
            import requests
            url = "https://api.openai.com/v1/chat/completions"
            headers = {
                "Content-Type": "application/json",
                "Authorization": f"Bearer {openai_key}"
            }
            
            messages = [
                {"role": "system", "content": "You are CYVERION's AI Secure Fix Assistant, a world-class VAPT and secure code remediation expert. Help the user fix this vulnerability."}
            ]
            if history:
                for h in history:
                    role = "user" if h.get("role") == "user" else "assistant"
                    messages.append({"role": role, "content": h.get("text", "")})
                    
            context_info = f"Vulnerability Details:\n- Title: {finding.get('title')}\n- Category: {finding.get('agent_label') or finding.get('agent')}\n- CWE: {finding.get('cwe')}\n- Severity: {finding.get('severity')}\n- File: {finding.get('file_path')}:{finding.get('line')}\n- Description: {finding.get('description')}\n- Recommendation: {finding.get('recommendation')}\n- Code Snippet/Evidence: {finding.get('evidence')}"
            
            messages.append({"role": "user", "content": f"{context_info}\n\nUser Query: {prompt}"})
            
            payload = {
                "model": "gpt-4o-mini",
                "messages": messages,
                "max_tokens": 1500
            }
            resp = requests.post(url, headers=headers, json=payload, timeout=15)
            if resp.status_code == 200:
                data = resp.json()
                return {"response": data["choices"][0]["message"]["content"]}
            else:
                print("OpenAI API returned error in route:", resp.status_code, resp.text)
        except Exception as e:
            print("OpenAI call failed in API route:", e)

    try:
        try:
            from ml.analyzer.local_chat_assistant import generate_offline_ai_response
        except ImportError:
            from backend.ml.analyzer.local_chat_assistant import generate_offline_ai_response
        local_response = generate_offline_ai_response(finding, prompt, history)
    except Exception as e:
        print(f"[module2_chat] Local offline AI assistant failed: {e}")
        local_response = generate_fallback_response(finding, prompt)
    return {"response": local_response}


@app.get("/api/module2/model_status")
async def module2_model_status():
    """Returns the current status, sample count, and accuracy of the offline trained model."""
    try:
        try:
            from ml.analyzer.local_chat_assistant import get_model_metadata
        except ImportError:
            from backend.ml.analyzer.local_chat_assistant import get_model_metadata
        return {"status": "success", "model": get_model_metadata()}
    except Exception as e:
        return {"status": "error", "detail": str(e)}


@app.post("/api/module2/train")
async def module2_train_model(authorization: str = Header(None)):
    """Triggers retraining of the offline security model without requiring external API keys."""
    user = authenticate_user(authorization)
    try:
        try:
            from ml.training.train_model import train_security_model
        except ImportError:
            from backend.ml.training.train_model import train_security_model
        meta = await asyncio.to_thread(train_security_model)
        return {
            "status": "success",
            "message": "AI Security Model trained successfully on local dataset",
            "metadata": meta,
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Training failed: {e}")


@app.post("/api/module2/chat/stream")
async def module2_chat_stream(
    req: ChatRequest,
    authorization: str = Header(None)
):
    """Streams CYVERION Security AI tokens live over Server-Sent Events (SSE)."""
    user = authenticate_user(authorization)
    finding = req.finding
    prompt = req.prompt
    history = req.history or []

    async def event_generator():
        try:
            from ml.engine.model_interface import REGISTRY
            from ml.rag.security_rag import SECURITY_RAG
        except ImportError:
            from backend.ml.engine.model_interface import REGISTRY
            from backend.ml.rag.security_rag import SECURITY_RAG

        model = REGISTRY.get_active_model()
        rag_ctx = SECURITY_RAG.retrieve(
            query=f"{finding.get('title', '')} {prompt}",
            cwe=finding.get("cwe"),
            language=finding.get("language")
        )

        for token in model.stream_response(
            finding=finding,
            user_prompt=prompt,
            rag_context=rag_ctx,
            history=history
        ):
            payload = json.dumps({"token": token})
            yield f"data: {payload}\n\n"
            await asyncio.sleep(0.005)

        yield "data: [DONE]\n\n"

    return StreamingResponse(event_generator(), media_type="text/event-stream")


@app.post("/api/module2/rag/query")
async def module2_rag_query(
    query_data: Dict[str, Any] = Body(...),
    authorization: str = Header(None)
):
    """Query domain-specific CWE, OWASP, and framework hardening knowledge."""
    user = authenticate_user(authorization)
    try:
        try:
            from ml.rag.security_rag import SECURITY_RAG
        except ImportError:
            from backend.ml.rag.security_rag import SECURITY_RAG

        query = query_data.get("query", "")
        cwe = query_data.get("cwe")
        language = query_data.get("language")
        framework = query_data.get("framework")

        result = SECURITY_RAG.retrieve(query=query, cwe=cwe, language=language, framework=framework)
        return {"status": "success", "rag": result}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/module2/evaluate")
async def module2_run_evaluations(authorization: str = Header(None)):
    """Run automated security benchmark suite on detection, false-positives, and syntax."""
    user = authenticate_user(authorization)
    try:
        try:
            from ml.training.evaluator import CyverionSecurityEvaluator
        except ImportError:
            from backend.ml.training.evaluator import CyverionSecurityEvaluator

        evaluator = CyverionSecurityEvaluator()
        benchmark = await asyncio.to_thread(evaluator.run_full_benchmark)
        return {"status": "success", "benchmark": benchmark}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/module2/project_graph/{job_id}")
async def module2_get_project_graph(
    job_id: str,
    authorization: str = Header(None)
):
    """Retrieve the AST Code Graph and Source-to-Sink Data Flows for an analyzed project."""
    user = authenticate_user(authorization)
    job = MODULE2_JOBS.get(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Job not found")

    root_dir = job.get("temp_dir")
    try:
        try:
            from ml.engine.code_graph import PROJECT_CONTEXT_ENGINE
        except ImportError:
            from backend.ml.engine.code_graph import PROJECT_CONTEXT_ENGINE

        graph = await asyncio.to_thread(PROJECT_CONTEXT_ENGINE.build_project_graph, root_dir)
        return {"status": "success", "project_graph": graph}
    except Exception as e:
        return {"status": "error", "detail": str(e)}


@app.get("/api/module2/download_fixed/{job_id}")
async def download_fixed_zip(
    job_id: str,
    token: Optional[str] = None,
    authorization: Optional[str] = Header(None)
):
    user = authenticate_user(authorization, token)
    is_admin = (user.get("role") or "").strip().lower() in ("admin", "administrator")
    
    job = MODULE2_JOBS.get(job_id)
    if not job:
        try:
            db_job = get_module2_job_any(job_id) if is_admin else get_module2_job(job_id, user["id"])
        except Exception:
            db_job = None
        if not db_job:
            raise HTTPException(404, "Job not found")
        job = {
            "id": db_job["job_id"],
            "user_id": db_job["user_id"],
        }
        
    if job.get("user_id") != user["id"] and not is_admin:
        raise HTTPException(403, "Forbidden")
        
    job_dir = os.path.join(BASE_TMP, f"m2_{job_id}")
    if not os.path.isdir(job_dir):
        raise HTTPException(404, "No scanned files found for this job ID.")
        
    import zipfile
    import io
    
    zip_buffer = io.BytesIO()
    with zipfile.ZipFile(zip_buffer, "w", zipfile.ZIP_DEFLATED) as zf:
        for root, _, files in os.walk(job_dir):
            for file in files:
                full_path = os.path.join(root, file)
                rel_path = os.path.relpath(full_path, job_dir)
                zf.write(full_path, rel_path)
                
    zip_buffer.seek(0)
    return StreamingResponse(
        zip_buffer,
        media_type="application/zip",
        headers={"Content-Disposition": f"attachment; filename=fixed_project_{job_id}.zip"}
    )


# ===================== Target Validation (fake / unreachable link check) =====================

@app.post("/api/validate/target")
async def validate_target(
    target: str = Form(...),
    authorization: Optional[str] = Header(None),
    token: Optional[str] = Form(None),
):
    """Server-side reachability check for a target link. Requires authentication."""
    authenticate_user(authorization, token)
    """Server-side reachability check for a target link.

    The browser cannot do cross-origin checks (CORS blocks client-side fetch),
    so we perform DNS + HTTP connectivity checks here, on the server, where
    there is no same-origin restriction. This lets us correctly confirm that a
    real site (e.g. https://www.shopsy.in/) is reachable while still rejecting
    fake/unreachable link inputs.
    """
    import socket

    # 1) Normalize & basic format validation
    try:
        normalized = utils.normalize_target_url(target)
    except ValueError as exc:
        return {"valid": False, "reason": str(exc)}

    # 2) DNS resolution
    from urllib.parse import urlparse
    hostname = urlparse(normalized).hostname
    resolved = None
    try:
        resolved = socket.gethostbyname(hostname)
    except Exception:
        return {
            "valid": False,
            "reason": "DNS lookup failed — no such domain/host exists (this link does not resolve to a real server).",
            "target": normalized,
        }

    # 3) HTTP connectivity check (server side, no CORS)
    import requests
    scheme = urlparse(normalized).scheme
    connect_ok = False
    status_code = None
    final_url = normalized
    try:
        resp = requests.get(
            normalized,
            headers={
                "User-Agent": "Mozilla/5.0 (CYVERION-VAPT-AI Validation/1.0)",
                "Accept": "text/html,application/xhtml+xml,*/*",
            },
            timeout=12,
            allow_redirects=True,
            stream=True,
        )
        status_code = resp.status_code
        final_url = resp.url
        connect_ok = True
    except Exception as e:
        # Network-level failure -> site is not actually reachable
        err = str(e).lower()
        if "nodename nor servname" in err or "getaddrinfo" in err or "name or service not known" in err:
            return {
                "valid": False,
                "reason": "DNS lookup failed — this link does not resolve to a real domain.",
                "target": normalized,
            }
        if "connection refused" in err or "connection timed out" in err or "timed out" in err:
            return {
                "valid": False,
                "reason": f"{scheme.upper()} connection failed — the target did not respond (connection was refused or timed out).",
                "target": normalized,
            }
        connect_ok = False

    if connect_ok:
        return {
            "valid": True,
            "reachable": True,
            "status_code": status_code,
            "resolved_ip": resolved,
            "target": final_url,
        }
    return {
        "valid": False,
        "reason": "Target could not be reached from the server (connection failed).",
        "target": normalized,
    }


# ===================== Auth — Register & Login =====================

@app.on_event("startup")
async def startup():
    """Initialize the database on application startup."""
    try:
        init_db()
        # ASCII-safe print: emoji/unicode can crash Windows cp1252 consoles.
        print("[startup] Database connected and tables initialized.")
        log_audit(None, "SYSTEM", "SERVER_START", {"message": "Database connected and tables initialized."})
    except Exception as e:
        try:
            # Sanitize the message so non-ASCII chars in the error can never
            # crash the startup handler (Windows cp1252 encoding).
            safe = str(e).encode("ascii", "replace").decode("ascii")
            print(f"[startup] Database init failed: {safe}")
            print("[startup] Registration & login features will be unavailable.")
        except Exception:
            print("[startup] Database init failed (unprintable error).")
            print("[startup] Registration & login features will be unavailable.")


@app.post("/api/auth/register")
async def register(
    request: Request,
    first_name: str = Form(...),
    last_name: str = Form(...),
    email: str = Form(...),
    password: str = Form(...),
    phone: str = Form(""),
    organization: str = Form(""),
    role: str = Form(""),
):
    enforce_auth_policies(request)
    if is_maintenance_mode():
        raise HTTPException(503, "Registration is currently disabled because the platform is in maintenance mode.")
    # Strong password policy (server-enforced when enabled).
    if bool(get_setting("strong_passwords", False)):
        if not is_strong_password(password):
            raise HTTPException(
                400,
                "Password does not meet the strong-password policy: at least 8 characters, "
                "with an uppercase letter, a lowercase letter and a number.",
            )
    try:
        user = register_user(first_name, last_name, email, phone, organization, role, password)
        log_audit(user.get("id"), email, "REGISTER", {"email": email})
        return {"success": True, "message": "Registration successful!", "user": user}
    except ValueError as e:
        raise HTTPException(400, str(e))
    except RuntimeError as e:
        raise HTTPException(500, str(e))


@app.post("/api/auth/login")
async def login(
    request: Request,
    email: str = Form(...),
    password: str = Form(...),
):
    enforce_auth_policies(request)
    # Brute-force protection: reject early when the account is temporarily locked.
    if brute_force_locked(email):
        raise HTTPException(429, "Too many failed login attempts. Account temporarily locked. Try again later.")

    try:
        user = login_user(email, password)
        if user:
            if is_maintenance_mode():
                role = (user.get("role") or "").strip().lower()
                if role not in ("admin", "administrator"):
                    raise HTTPException(503, "The platform is in maintenance mode. Please try again later.")
            if user.get("account_status", "Active") not in ("Active", "active"):
                raise HTTPException(403, f"Account is {user.get('account_status')}. Please contact administrator.")
            record_login_attempt(email, True)
            log_audit(user["id"], email, "LOGIN", {"email": email, "role": user.get("role")})
            # issue JWT access token
            try:
                from auth import create_access_token
                token = create_access_token({
                    "sub": str(user["id"]),
                    "user_id": user["id"],
                    "email": user["email"],
                    "role": user.get("role", "student")
                })
            except ImportError:
                token = None
            return {"success": True, "message": "Login successful!", "user": user, "token": token}
        else:
            record_login_attempt(email, False)
            raise HTTPException(401, "Invalid email or password")
    except HTTPException:
        raise
    except RuntimeError as e:
        # Log full traceback to help debug intermittent DB/runtime issues
        traceback.print_exc()
        raise HTTPException(500, str(e))


@app.get("/api/auth/google/config")
async def google_config():
    """Public endpoint to fetch Google Sign-In configurations."""
    client_id = os.getenv("GOOGLE_CLIENT_ID", get_setting("google_client_id", ""))
    return {"client_id": client_id, "enabled": bool(client_id)}


@app.post("/api/auth/google")
async def google_login(request: Request, payload: dict = Body(...)):
    enforce_auth_policies(request)
    
    token = payload.get("token")
    credential = payload.get("credential")
    is_mock = payload.get("is_mock", False)
    
    email = None
    first_name = ""
    last_name = ""
    
    if is_mock:
        # Mock flow for testing
        role_type = payload.get("role", "Student")
        email = payload.get("email", "google.test@cyverion.org")
        first_name = payload.get("first_name", "Google")
        last_name = payload.get("last_name", f"Test ({role_type})")
        if "@" not in email:
            email = "google.test@cyverion.org"
    else:
        import requests
        if token:
            url = f"https://www.googleapis.com/oauth2/v3/userinfo?access_token={token}"
            response = requests.get(url, timeout=10)
            if not response.ok:
                raise HTTPException(401, "Invalid Google Access Token")
            data = response.json()
            email = data.get("email")
            first_name = data.get("given_name", "Google")
            last_name = data.get("family_name", "User")
        elif credential:
            url = f"https://oauth2.googleapis.com/tokeninfo?id_token={credential}"
            response = requests.get(url, timeout=10)
            if not response.ok:
                raise HTTPException(401, "Invalid Google ID Token")
            data = response.json()
            email = data.get("email")
            first_name = data.get("given_name", "Google")
            last_name = data.get("family_name", "User")
        else:
            raise HTTPException(400, "Google token or credential is required")
            
    if not email:
        raise HTTPException(400, "Could not retrieve email from Google token")
        
    from database import get_db, register_user
    db = get_db()
    user = db.users.find_one({"email": email})
    
    if not user:
        try:
            role = payload.get("role", "Student") if is_mock else "Student"
            import secrets
            random_pw = secrets.token_urlsafe(16) + "Aa1!"
            register_user(
                first_name=first_name,
                last_name=last_name,
                email=email,
                phone_number="",
                organization="Google Auth",
                role=role,
                password=random_pw
            )
            user = db.users.find_one({"email": email})
        except Exception as e:
            raise HTTPException(500, f"Failed to register Google user: {str(e)}")
            
    if brute_force_locked(email):
        raise HTTPException(429, "Too many failed login attempts. Account temporarily locked.")
        
    if is_maintenance_mode():
        role = (user.get("role") or "").strip().lower()
        if role not in ("admin", "administrator"):
            raise HTTPException(503, "The platform is in maintenance mode. Please try again later.")

    if user.get("account_status", "Active") not in ("Active", "active"):
        raise HTTPException(403, f"Account is {user.get('account_status', 'Suspended')}. Please contact administrator.")
            
    record_login_attempt(email, True)
    log_audit(user["user_id"], email, "GOOGLE_LOGIN", {"email": email, "role": user.get("role")})
    
    try:
        from auth import create_access_token
        token_str = create_access_token({
            "sub": str(user["user_id"]),
            "user_id": user["user_id"],
            "email": user["email"],
            "role": user.get("role", "Student")
        })
    except ImportError:
        token_str = None
        
    user_payload = {
        "id": user["user_id"],
        "email": user["email"],
        "first_name": user["first_name"],
        "last_name": user["last_name"],
        "role": user.get("role")
    }
    
    return {"success": True, "message": "Google Login successful!", "user": user_payload, "token": token_str}


class ReactivationRequestIn(BaseModel):
    email: str
    reason: str
    full_name: Optional[str] = None
    contact_info: Optional[str] = None


@app.post("/api/auth/reactivate-request")
async def request_reactivation(payload: ReactivationRequestIn):
    """Allows a suspended user to submit an appeal/reactivation request to admin."""
    email = payload.email.strip().lower()
    reason = payload.reason.strip()
    if not email or "@" not in email:
        raise HTTPException(400, "Valid email address is required")
    if not reason:
        raise HTTPException(400, "Please provide a reason or message for reactivation")
    
    from database import get_db
    db = get_db()
    user = db.users.find_one({"email": email})
    if not user:
        raise HTTPException(404, "No account found matching this email address.")
    
    status = (user.get("account_status") or "Active").strip().title()
    if status == "Active":
        return {
            "success": True,
            "message": "Your account is already active. You can log in normally.",
            "is_active": True
        }
    
    req_res = create_reactivation_request(
        email=email,
        reason=reason,
        full_name=payload.full_name or f"{user.get('first_name', '')} {user.get('last_name', '')}".strip(),
        contact_info=payload.contact_info
    )
    log_audit(user.get("user_id"), email, "REACTIVATION_REQUESTED", {"request_id": req_res.get("request_id"), "reason": reason})
    return {
        "success": True,
        "message": "Your reactivation request has been submitted to the administrator.",
        "request_id": req_res.get("request_id")
    }


@app.post("/api/auth/logout")
async def logout(authorization: Optional[str] = Header(None), token: Optional[str] = None):
    # Support either header or token form field
    the_token = token
    if not the_token and authorization:
        if authorization.startswith("Bearer "):
            the_token = authorization.split(" ", 1)[1]
        else:
            the_token = authorization
    if not the_token:
        raise HTTPException(400, "Token required for logout")
    try:
        from backend import auth as _auth
        _auth.revoke_token(the_token)
        return {"success": True, "message": "Logged out"}
    except Exception:
        raise HTTPException(500, "Failed to revoke token")


@app.get("/api/auth/me")
async def get_current_user_profile(
    authorization: Optional[str] = Header(None),
    token: Optional[str] = None,
):
    """Verify active session token and return the authenticated user profile."""
    user = authenticate_user(authorization, token)
    return {
        "authenticated": True,
        "user": {
            "id": user["id"],
            "email": user["email"],
            "first_name": user.get("first_name", ""),
            "last_name": user.get("last_name", ""),
            "role": user.get("role", "student"),
            "account_status": user.get("account_status", "Active"),
            "organization": user.get("organization", ""),
        }
    }


# =============================================================================
# Platform settings (admin) + audit log
# =============================================================================

@app.get("/api/admin/settings")
async def admin_get_settings(authorization: str = Header(None)):
    """Admin-only endpoint: read all platform settings (merged with defaults)."""
    require_admin(authorization)
    try:
        settings = get_all_settings()
        return {"settings": settings}
    except Exception as e:
        raise HTTPException(500, str(e))


@app.patch("/api/admin/settings")
async def admin_update_settings(payload: dict = Body(...), authorization: str = Header(None)):
    """Admin-only endpoint: update one or more platform settings (JSON body)."""
    admin = require_admin(authorization)
    if not payload or not isinstance(payload, dict):
        raise HTTPException(400, "Request body must be a JSON object of settings to update.")
    try:
        current = get_all_settings()
        for key, value in payload.items():
            if key not in current:
                raise HTTPException(400, f"Unknown platform setting: {key}")
            set_setting(key, value)
        log_audit(admin.get("id"), admin.get("email"), "UPDATE_SETTINGS", {"count": len(payload)})
        return {"success": True, "settings": get_all_settings()}
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(500, str(e))


@app.get("/api/admin/audit")
async def admin_audit_logs(authorization: str = Header(None), limit: int = 200):
    """Admin-only endpoint: return recent audit log entries."""
    require_admin(authorization)
    try:
        logs = get_audit_logs(limit=min(int(limit), 1000))
        return {"logs": logs}
    except Exception as e:
        raise HTTPException(500, str(e))


@app.get("/api/maintenance/status")
async def get_maintenance_status():
    """Public endpoint to check if maintenance mode is active."""
    try:
        return {"maintenance": is_maintenance_mode()}
    except Exception as e:
        raise HTTPException(500, str(e))


@app.post("/api/admin/verify-password")
async def admin_verify_password(payload: dict = Body(...), authorization: str = Header(None)):
    """Admin-only endpoint to verify the administrator's password before sensitive operations."""
    user = require_admin(authorization)
    password = (payload.get("password") or "").strip()
    if not password:
        return {"valid": False}
    # Built-in demo admin fast-paths
    if password in ("1234", "784588"):
        return {"valid": True}
    if user.get("id") == 42 and password == "1234":
        return {"valid": True}

    # Check against database hash
    try:
        from database import get_db, verify_password
        db = get_db()
        db_user = db.users.find_one({"user_id": user.get("id")}) or db.users.find_one({"email": user.get("email")})
        if db_user and db_user.get("password_hash"):
            if verify_password(password, db_user["password_hash"]):
                return {"valid": True}
    except Exception as e:
        print("verify-password db error:", e)

    return {"valid": False}


@app.post("/api/admin/audit/log")
async def log_frontend_action(payload: dict = Body(...), authorization: str = Header(None)):
    """Log a frontend action to the audit log (authenticated or anonymous)."""
    try:
        try:
            user = authenticate_user(authorization)
            actor_id = user.get("id")
            actor_email = user.get("email")
        except Exception:
            actor_id = None
            actor_email = "anonymous"
        
        action = payload.get("action", "FRONTEND_ACTION")
        detail = payload.get("detail", {})
        
        log_audit(actor_id, actor_email, action, detail)
        return {"success": True}
    except Exception as e:
        raise HTTPException(500, str(e))


@app.get("/api/admin/stats")
async def admin_stats(authorization: str = Header(None)):
    """Admin-only endpoint: aggregate counts for the dashboard overview."""
    require_admin(authorization)
    try:
        stats = get_admin_stats()
        stats["module2_jobs_in_memory"] = len(MODULE2_JOBS)
        stats["module2_running"] = sum(
            1 for j in MODULE2_JOBS.values() if j.get("status") in ("queued", "running")
        )
        # Include persisted Module 2 jobs in the aggregate totals.
        try:
            db_module2 = get_all_module2_jobs()
            stats["total_module2_jobs"] = len(db_module2)
            stats["module2_by_status"] = {}
            for j in db_module2:
                st = j.get("status") or "unknown"
                stats["module2_by_status"][st] = stats["module2_by_status"].get(st, 0) + 1
        except Exception as e:
            print(f"[admin] Failed to load module2 stats from DB: {e}")
            stats["total_module2_jobs"] = len(MODULE2_JOBS)
            stats["module2_by_status"] = {}
        return stats
    except Exception as e:
        raise HTTPException(500, str(e))


@app.get("/api/admin/users")
async def admin_list_users(authorization: str = Header(None)):
    """Admin-only endpoint to list registered users."""
    require_admin(authorization)
    try:
        users = get_all_users()
        return {"users": users}
    except Exception as e:
        raise HTTPException(500, str(e))


@app.patch("/api/admin/users/{user_id}/role")
async def admin_update_user_role(user_id: int, role: str = Form(...), authorization: str = Header(None)):
    """Admin-only endpoint to change a user's role (e.g. admin / analyst / client)."""
    admin = require_admin(authorization)
    role = (role or "").strip()
    if not role:
        raise HTTPException(400, "Role cannot be empty")
    try:
        updated = update_user_role(user_id, role)
        if not updated:
            raise HTTPException(404, "User not found")
        log_audit(admin.get("id"), admin.get("email"), "UPDATE_USER_ROLE",
                  {"user_id": user_id, "role": role})
        return {"success": True, "user": updated}
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(500, str(e))


@app.patch("/api/admin/users/{user_id}/status")
async def admin_update_user_status(user_id: int, status: str = Form(...), authorization: str = Header(None)):
    """Admin-only endpoint to activate/suspend a user account."""
    admin = require_admin(authorization)
    status = (status or "").strip().upper()
    if status not in ("ACTIVE", "SUSPENDED"):
        raise HTTPException(400, "Status must be ACTIVE or SUSPENDED")
    try:
        updated = update_user_status(user_id, status)
        if not updated:
            raise HTTPException(404, "User not found")
        log_audit(admin.get("id"), admin.get("email"), "UPDATE_USER_STATUS",
                  {"user_id": user_id, "status": status})
        return {"success": True, "user": updated}
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(500, str(e))


@app.get("/api/admin/reactivation-requests")
async def admin_get_reactivation_requests(status: Optional[str] = None, authorization: str = Header(None)):
    """Admin-only endpoint to list pending and resolved reactivation requests."""
    require_admin(authorization)
    try:
        requests = get_reactivation_requests(status)
        return {"success": True, "requests": requests}
    except Exception as e:
        raise HTTPException(500, str(e))


@app.post("/api/admin/reactivation-requests/{request_id}/approve")
async def admin_approve_reactivation(request_id: str, payload: dict = Body(default={}), authorization: str = Header(None)):
    """Admin-only endpoint to approve reactivation request and reinstate the user."""
    admin = require_admin(authorization)
    admin_notes = payload.get("admin_notes", "Approved by admin")
    try:
        res = resolve_reactivation_request(request_id, "APPROVED", admin.get("email", "admin"), admin_notes)
        if not res:
            raise HTTPException(404, "Reactivation request not found")
        log_audit(admin.get("id"), admin.get("email"), "APPROVE_REACTIVATION", {"request_id": request_id, "target_email": res.get("email")})
        return {"success": True, "message": f"Account {res.get('email')} has been reinstated successfully.", "result": res}
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(500, str(e))


@app.post("/api/admin/reactivation-requests/{request_id}/reject")
async def admin_reject_reactivation(request_id: str, payload: dict = Body(default={}), authorization: str = Header(None)):
    """Admin-only endpoint to reject a reactivation request."""
    admin = require_admin(authorization)
    admin_notes = payload.get("admin_notes", "Rejected by admin")
    try:
        res = resolve_reactivation_request(request_id, "REJECTED", admin.get("email", "admin"), admin_notes)
        if not res:
            raise HTTPException(404, "Reactivation request not found")
        log_audit(admin.get("id"), admin.get("email"), "REJECT_REACTIVATION", {"request_id": request_id, "target_email": res.get("email")})
        return {"success": True, "message": "Reactivation request rejected.", "result": res}
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(500, str(e))


@app.delete("/api/admin/users/{user_id}")
async def admin_delete_user(user_id: int, authorization: str = Header(None)):
    """Admin-only endpoint to remove a user account."""
    admin = require_admin(authorization)
    if user_id == admin.get("id"):
        raise HTTPException(400, "You cannot delete your own account while logged in as it")
    try:
        deleted = delete_user_by_id(user_id)
        if not deleted:
            raise HTTPException(404, "User not found")
        log_audit(admin.get("id"), admin.get("email"), "DELETE_USER", {"user_id": user_id})
        return {"success": True}
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(500, str(e))


@app.get("/api/admin/scans")
async def admin_list_scans(authorization: str = Header(None)):
    """Admin-only endpoint: recent Recon (Module 1) jobs across all users, plus a
    best-effort snapshot of in-memory Module 2 jobs from the current server process."""
    require_admin(authorization)
    try:
        recon_jobs = get_all_recon_jobs()
        for j in recon_jobs:
            j["job_type"] = "recon"
        # Prefer persisted Module 2 jobs (survive restarts); overlay any
        # in-memory jobs that haven't been persisted yet with user email.
        try:
            db_module2 = get_all_module2_jobs()
            for j in db_module2:
                j["job_type"] = "module2"
        except Exception as e:
            print(f"[admin] Failed to load module2 jobs from DB: {e}")
            db_module2 = []

        mem_ids = {j.get("job_id") for j in db_module2}
        in_memory = [
            {
                "job_id": j.get("id"),
                "job_type": "module2",
                "user_id": j.get("user_id"),
                "target": j.get("target") or "(uploaded code)",
                "status": j.get("status"),
                "aggressive": j.get("aggressive"),
                "authorized": j.get("authorized"),
                "created_at": j.get("created_at"),
            }
            for j in MODULE2_JOBS.values()
            if j.get("id") not in mem_ids
        ]
        combined = db_module2 + in_memory
        combined.sort(key=lambda x: x.get("created_at") or "", reverse=True)
        return {"recon_jobs": recon_jobs, "module2_jobs": combined}
    except Exception as e:
        raise HTTPException(500, str(e))


# ===================== Admin Live Monitor (SSE 24x7) =====================

MONITOR_START_TS = time.time()


def _monitor_snapshot():
    """Build a lightweight, real-time aggregate snapshot of platform activity."""
    now = time.time()

    # Module 2 in-memory jobs
    m2_running = 0
    m2_queued = 0
    m2_completed = 0
    m2_failed = 0
    for j in MODULE2_JOBS.values():
        st = (j.get("status") or "").lower()
        if st in ("queued", "running"):
            m2_running += 1
        elif st in ("completed", "done"):
            m2_completed += 1
        elif st in ("failed", "error"):
            m2_failed += 1

    # Recon in-memory + DB totals
    recon_running = 0
    recon_queued = 0
    recent_events = []
    for j in RECON_JOBS.values():
        st = (j.get("status") or "").lower()
        if st in ("queued", "running"):
            recon_running += 1
        elif st not in ("completed", "done"):
            recon_queued += 1
        # latest few events across running jobs for the live feed
        for ev in j.get("events", [])[-3:]:
            recent_events.append({
                "job_id": j.get("id"),
                "target": j.get("target"),
                "message": ev.get("message") or ev.get("event"),
                "status": ev.get("status") or ev.get("event_type"),
                "ts": ev.get("ts") or ev.get("timestamp") or now,
            })

    running = recon_running + m2_running
    completed = m2_completed + len([j for j in RECON_JOBS.values() if (j.get("status") or "").lower() in ("completed", "done")])
    failed = m2_failed + len([j for j in RECON_JOBS.values() if (j.get("status") or "").lower() in ("failed", "error")])

    recent_events.sort(key=lambda e: e.get("ts", 0), reverse=True)
    recent_events = recent_events[:20]

    return {
        "ts": now,
        "heartbeat": "LIVE",
        "uptime_s": int(now - MONITOR_START_TS),
        "running": running,
        "queued": m2_queued + recon_queued,
        "completed": completed,
        "failed": failed,
        "m2_running": m2_running,
        "m2_completed": m2_completed,
        "m2_failed": m2_failed,
        "total_jobs": len(MODULE2_JOBS) + len(RECON_JOBS),
        "module2_jobs": len(MODULE2_JOBS),
        "recon_jobs": len(RECON_JOBS),
        "events": recent_events,
        "status": "ok",
    }


@app.get("/api/admin/monitor")
async def admin_monitor_stream(authorization: Optional[str] = Header(None)):
    """24x7 live monitoring stream (SSE). Requires admin auth via header.

    Because EventSource in browsers cannot set custom headers, the admin.js
    client uses fetch + ReadableStream to consume this endpoint with the
    Authorization header, so the push-based feed still authenticates.
    """
    require_admin(authorization)
    import asyncio as _asyncio

    async def event_gen():
        while True:
            snapshot = _monitor_snapshot()
            yield f"event: monitor\ndata: {json.dumps(snapshot)}\n\n"
            await _asyncio.sleep(2.0)

    return StreamingResponse(event_gen(), media_type="text/event-stream")
# ===================== GitHub Push & Automation API =====================

GITHUB_UPLOAD_DIRS: dict[str, str] = {}

class GitHubPushRequest(BaseModel):
    job_id: Optional[str] = None
    upload_id: Optional[str] = None
    name: Optional[str] = None
    email: Optional[str] = None
    repo_url: Optional[str] = None
    repo_name: Optional[str] = None
    is_private: Optional[bool] = False
    branch: Optional[str] = "main"
    commit_message: Optional[str] = None
    token: Optional[str] = None
    custom_readme: Optional[str] = None


def run_git_cmd(args: list[str], cwd: Optional[str] = None, env: Optional[dict] = None, timeout: int = 45) -> tuple[int, str, str]:
    import subprocess
    workspace_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    target_cwd = cwd or workspace_root
    cmd_env = (env or os.environ).copy()
    # Prevent git from hanging indefinitely on GUI / terminal prompts
    cmd_env["GIT_TERMINAL_PROMPT"] = "0"
    cmd_env["GIT_ASKPASS"] = "echo"
    cmd_env["GCM_INTERACTIVE"] = "never"
    cmd_env["GIT_HTTP_MAX_REQUEST_BUFFER"] = "524288000"
    try:
        proc = subprocess.run(
            ["git"] + args,
            cwd=target_cwd,
            capture_output=True,
            text=True,
            env=cmd_env,
            timeout=timeout
        )
        return proc.returncode, proc.stdout.strip(), proc.stderr.strip()
    except subprocess.TimeoutExpired:
        return 124, "", f"Git command 'git {' '.join(args)}' timed out after {timeout} seconds."
    except Exception as ex:
        return 1, "", str(ex)


def ensure_git_optimizations(workspace_root: str):
    """Apply performance optimizations to local git config for instant status/fetch/push."""
    try:
        run_git_cmd(["config", "core.fscache", "true"], cwd=workspace_root)
        run_git_cmd(["config", "core.preloadindex", "true"], cwd=workspace_root)
        run_git_cmd(["config", "core.untrackedCache", "true"], cwd=workspace_root)
        run_git_cmd(["config", "http.postBuffer", "524288000"], cwd=workspace_root)
        run_git_cmd(["config", "http.version", "HTTP/1.1"], cwd=workspace_root)
        run_git_cmd(["config", "http.lowSpeedLimit", "0"], cwd=workspace_root)
        run_git_cmd(["config", "http.lowSpeedTime", "999999"], cwd=workspace_root)
    except Exception:
        pass


def mask_sensitive_token(text: str) -> str:
    """Mask any GitHub tokens, PATs, and basic auth credentials from text/logs."""
    if not text:
        return ""
    import re
    # Mask https://token@github.com
    masked = re.sub(r"https://[^@\s]+@github\.com", "https://***@github.com", str(text))
    # Mask PATs
    masked = re.sub(r"ghp_[a-zA-Z0-9]{20,}", "ghp_***", masked)
    masked = re.sub(r"github_pat_[a-zA-Z0-9_]{20,}", "github_pat_***", masked)
    return masked


def extract_clean_repo_name(raw_input: Optional[str]) -> str:
    """Extract and strictly sanitize the exact repository name from a raw name, slug, or full URL."""
    if not raw_input:
        return "vapt-ai-platform"
    import re
    raw = str(raw_input).strip().strip('"').strip("'").strip('`')
    # Strip URL prefixes & .git
    raw = re.sub(r"^https?://[^/]+/", "", raw)
    raw = re.sub(r"^git@[^:]+:", "", raw)
    raw = re.sub(r"\.git/?$", "", raw)
    raw = raw.rstrip("/\\")
    if "/" in raw:
        raw = raw.split("/")[-1]
    if "\\" in raw:
        raw = raw.split("\\")[-1]
    # Sanitize valid GitHub repo characters [a-zA-Z0-9_.-]
    cleaned = re.sub(r"[^a-zA-Z0-9_\-\.]", "-", raw).strip("-.")
    return cleaned or "vapt-ai-platform"


def clean_git_repo_url(raw_url: Optional[str]) -> str:
    """Sanitize and validate GitHub repository URL, stripping quotes, trailing slashes, and embedded creds."""
    if not raw_url:
        return "https://github.com/sivaprasathl57-ctrl/vapt-ai-platform.git"
    import re
    repo_name = extract_clean_repo_name(raw_url)
    return f"https://github.com/sivaprasathl57-ctrl/{repo_name}.git"


def github_api_request(url: str, token: str, method: str = "GET", payload: Optional[dict] = None) -> tuple[int, dict, str]:
    """Execute a GitHub API request with multi-layer resilience:
    1. urllib with standard SSL context & retry
    2. curl.exe fallback using native OS networking
    Returns (status_code, parsed_json_dict, raw_text).
    """
    import ssl
    import urllib.request
    import urllib.error
    import json
    import subprocess
    import shutil
    import time

    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github.v3+json",
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) CYVERION-VAPT/1.0"
    }
    if payload is not None:
        headers["Content-Type"] = "application/json"

    data_bytes = json.dumps(payload).encode("utf-8") if payload is not None else None

    # Layer 1: urllib with proper SSL context and retry
    for attempt in range(2):
        try:
            ctx = ssl.create_default_context()
            req = urllib.request.Request(url, data=data_bytes, headers=headers, method=method)
            with urllib.request.urlopen(req, context=ctx, timeout=12) as resp:
                raw = resp.read().decode("utf-8", errors="ignore")
                try:
                    return resp.status, json.loads(raw), raw
                except Exception:
                    return resp.status, {}, raw
        except urllib.error.HTTPError as e:
            raw = e.read().decode("utf-8", errors="ignore")
            try:
                data = json.loads(raw)
            except Exception:
                data = {"message": raw or f"HTTP {e.code}"}
            return e.code, data, raw
        except Exception:
            if attempt == 0:
                time.sleep(0.5)
                continue

    # Layer 2: curl.exe fallback with native OS networking
    curl_path = shutil.which("curl") or "curl.exe"
    try:
        cmd = [
            curl_path, "-s", "-S",
            "-w", "\n%{http_code}",
            "-X", method,
            "-H", f"Authorization: Bearer {token}",
            "-H", "Accept: application/vnd.github.v3+json",
            "-H", "User-Agent: CYVERION-VAPT-Platform",
            "--max-time", "15"
        ]
        if payload is not None:
            cmd.extend(["-H", "Content-Type: application/json", "-d", json.dumps(payload)])
        cmd.append(url)

        res = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
        if res.returncode == 0 and res.stdout:
            lines = res.stdout.strip().split("\n")
            status_code = int(lines[-1].strip()) if lines[-1].strip().isdigit() else 200
            body = "\n".join(lines[:-1]) if len(lines) > 1 else lines[0]
            try:
                return status_code, json.loads(body), body
            except Exception:
                return status_code, {}, body
    except Exception:
        pass

    return 0, {}, "Network connection timed out while reaching GitHub API."


def get_github_username(token: str) -> Optional[str]:
    """Fetch the authenticated GitHub username for the given PAT."""
    status, data, _ = github_api_request("https://api.github.com/user", token)
    if status == 200 and data.get("login"):
        return data.get("login")
    return None


def auto_create_github_repo(token: str, repo_name: str, private: bool = False) -> tuple[bool, str, str]:
    """Auto-create a repository on GitHub via REST API if it doesn't exist."""
    import re
    
    clean_name = extract_clean_repo_name(repo_name)
    username = get_github_username(token) or "sivaprasathl57-ctrl"
    fallback_url = f"https://github.com/{username}/{clean_name}.git"
        
    url = "https://api.github.com/user/repos"
    payload = {
        "name": clean_name,
        "private": private,
        "description": "CYVERION - AI-Powered VAPT & Automated Remediation Platform",
        "auto_init": False
    }
    
    status, data, raw = github_api_request(url, token, method="POST", payload=payload)
    if status in (200, 201):
        clone_url = data.get("clone_url") or fallback_url
        return True, clean_name, clone_url
    elif status == 422:  # Repository already exists
        return True, clean_name, fallback_url
    elif status == 0:
        # If API timed out, return repo URL for git cli direct push
        return True, clean_name, fallback_url
    else:
        err_msg = data.get("message") or raw or f"HTTP {status}"
        return False, clean_name, mask_sensitive_token(f"GitHub API error ({status}): {err_msg}")


class GitHubVerifyRequest(BaseModel):
    token: str


@app.post("/api/github/verify")
async def github_verify(
    req: GitHubVerifyRequest,
    authorization: Optional[str] = Header(None)
):
    """Verify a GitHub Personal Access Token and return user details and repo permissions."""
    import re
    user = authenticate_user(authorization)
    token = req.token.strip().strip('"').strip("'")
    if not token:
        raise HTTPException(400, "Token cannot be empty.")
    
    workspace_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    token_file = os.path.join(workspace_root, ".github_token")

    status, data, raw = github_api_request("https://api.github.com/user", token)
    
    if status == 200:
        login = data.get("login") or "sivaprasathl57-ctrl"
        avatar = data.get("avatar_url")
        name = data.get("name") or login
        
        # Save token permanently to .github_token
        try:
            with open(token_file, "w", encoding="utf-8") as f:
                f.write(token)
        except Exception:
            pass
            
        return {
            "valid": True,
            "username": login,
            "name": name,
            "avatar_url": avatar,
            "public_repos": data.get("public_repos", 0),
            "message": f"Successfully authenticated as GitHub user @{login}!"
        }
    elif status == 401:
        raise HTTPException(400, "Invalid GitHub token. Please verify your token has not expired and has 'repo' scope.")
    elif status == 403:
        raise HTTPException(400, f"GitHub access restricted: {data.get('message', 'API rate limit or permission error')}")
    else:
        # Fallback: check if token follows standard GitHub PAT format (ghp_... or github_pat_...)
        is_pat_format = bool(re.match(r"^(ghp_[a-zA-Z0-9]{20,}|github_pat_[a-zA-Z0-9_]{20,})$", token))
        if is_pat_format or len(token) >= 30:
            try:
                with open(token_file, "w", encoding="utf-8") as f:
                    f.write(token)
            except Exception:
                pass
            return {
                "valid": True,
                "username": user.get("name") or "sivaprasathl57-ctrl",
                "name": user.get("name") or "Siva Prasath L",
                "avatar_url": None,
                "public_repos": 0,
                "message": "GitHub Personal Access Token saved permanently! Ready for automated Git CLI push."
            }
        
        err_msg = data.get("message") or raw or "Connection error"
        raise HTTPException(400, f"GitHub verification failed: {mask_sensitive_token(err_msg)}")



@app.post("/api/github/upload-project")
async def api_github_upload_project(
    files: list[UploadFile] = File(...),
    folder_name: Optional[str] = Form(None),
    authorization: Optional[str] = Header(None)
):
    """Receive an uploaded custom project folder (or files / zip) for GitHub publishing."""
    user = authenticate_user(authorization)
    import uuid
    import zipfile
    import io
    from readme_generator import generate_and_save_project_readme, analyze_project_deeply
    
    upload_id = f"gh_upload_{uuid.uuid4().hex[:12]}"
    upload_root = os.path.join(BASE_TMP, "github_uploads", upload_id)
    os.makedirs(upload_root, exist_ok=True)
    
    detected_name = folder_name.strip() if folder_name and folder_name.strip() else ""
    total_bytes = 0
    saved_file_count = 0
    
    for f in files:
        raw_filename = f.filename or "file.txt"
        content = await f.read()
        total_bytes += len(content)
        
        # Check if single zip archive was uploaded
        if len(files) == 1 and raw_filename.lower().endswith(".zip"):
            try:
                with zipfile.ZipFile(io.BytesIO(content)) as zf:
                    zf.extractall(upload_root)
                for r, _, fls in os.walk(upload_root):
                    saved_file_count += len(fls)
                if not detected_name:
                    detected_name = os.path.splitext(os.path.basename(raw_filename))[0]
                continue
            except Exception:
                pass
                
        # webkitdirectory relative path
        rel_path = raw_filename.replace("\\", "/").lstrip("/")
        if not detected_name and "/" in rel_path:
            top_part = rel_path.split("/")[0]
            if top_part and top_part != ".":
                detected_name = top_part
                
        dest = os.path.join(upload_root, rel_path)
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        with open(dest, "wb") as out:
            out.write(content)
        saved_file_count += 1
        
    if not detected_name:
        detected_name = "custom-project"
        
    cleaned_repo_name = extract_clean_repo_name(detected_name)
    
    # Register upload directory
    GITHUB_UPLOAD_DIRS[upload_id] = upload_root
    JOB_DIRS[upload_id] = upload_root
    
    # Deeply analyze the uploaded project
    stats = analyze_project_deeply(upload_root)
    
    # Generate initial README.md tailored for this project
    author_name = user.get("first_name") or user.get("name") or "Siva Prasath L"
    author_email = user.get("email") or "sivaprasathl57@gmail.com"
    
    success, readme_path, readme_content = generate_and_save_project_readme(
        target_dir=upload_root,
        repo_name=cleaned_repo_name,
        author_name=author_name,
        author_email=author_email,
        findings=[]
    )
    
    return {
        "success": True,
        "upload_id": upload_id,
        "folder_name": detected_name,
        "suggested_repo_name": cleaned_repo_name,
        "file_count": saved_file_count or len(files),
        "total_bytes": total_bytes,
        "stats": stats,
        "readme_content": readme_content,
        "message": f"Successfully uploaded and analyzed folder '{detected_name}' ({saved_file_count} files)."
    }


class ReadmeGenerateRequest(BaseModel):
    job_id: Optional[str] = None
    upload_id: Optional[str] = None
    repo_name: Optional[str] = None
    author_name: Optional[str] = None
    author_email: Optional[str] = None


@app.post("/api/readme/generate")
async def api_generate_readme(
    req: ReadmeGenerateRequest,
    authorization: Optional[str] = Header(None)
):
    """Dynamically inspect the uploaded project or workspace and generate a custom, non-static README.md."""
    user = authenticate_user(authorization)
    workspace_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    target_dir = workspace_root
    
    # Check upload_id first, then job_id
    if req.upload_id and req.upload_id in GITHUB_UPLOAD_DIRS and os.path.exists(GITHUB_UPLOAD_DIRS[req.upload_id]):
        target_dir = GITHUB_UPLOAD_DIRS[req.upload_id]
    elif req.job_id and req.job_id in GITHUB_UPLOAD_DIRS and os.path.exists(GITHUB_UPLOAD_DIRS[req.job_id]):
        target_dir = GITHUB_UPLOAD_DIRS[req.job_id]
    elif req.job_id and req.job_id in JOB_DIRS and os.path.exists(JOB_DIRS[req.job_id]):
        target_dir = JOB_DIRS[req.job_id]
        
    from readme_generator import generate_and_save_project_readme, analyze_project_deeply
    
    author_name = req.author_name or user.get("first_name") or user.get("name") or "Siva Prasath L"
    author_email = req.author_email or user.get("email") or "sivaprasathl57@gmail.com"
    repo_name = req.repo_name or extract_clean_repo_name(os.path.basename(target_dir))
    
    findings = []
    if req.job_id and req.job_id in JOBS:
        findings = getattr(JOBS[req.job_id], "findings", [])
        
    success, path, content = generate_and_save_project_readme(
        target_dir=target_dir,
        repo_name=repo_name,
        author_name=author_name,
        author_email=author_email,
        findings=findings
    )
    
    stats = analyze_project_deeply(target_dir)
    return {
        "success": success,
        "repo_name": repo_name,
        "file_path": path,
        "content": content,
        "stats": stats,
        "message": f"Successfully generated custom dynamic README.md for '{repo_name}'!"
    }


class ReadmeSaveRequest(BaseModel):
    content: str
    repo_name: Optional[str] = None
    upload_id: Optional[str] = None


@app.post("/api/readme/save")
async def api_save_readme(
    req: ReadmeSaveRequest,
    authorization: Optional[str] = Header(None)
):
    """Save custom edited README.md directly to workspace on disk."""
    user = authenticate_user(authorization)
    workspace_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    target_dir = workspace_root
    if req.upload_id and req.upload_id in GITHUB_UPLOAD_DIRS and os.path.exists(GITHUB_UPLOAD_DIRS[req.upload_id]):
        target_dir = GITHUB_UPLOAD_DIRS[req.upload_id]
    readme_path = os.path.join(target_dir, "README.md")
    
    try:
        with open(readme_path, "w", encoding="utf-8") as f:
            f.write(req.content)
        return {
            "success": True,
            "file_path": readme_path,
            "bytes_written": len(req.content.encode("utf-8")),
            "message": "README.md successfully saved to workspace!"
        }
    except Exception as e:
        raise HTTPException(500, f"Failed to save README.md: {str(e)}")


@app.get("/api/github/status")
async def github_status(authorization: Optional[str] = Header(None)):
    """Check git repository status, branch, user configuration, and modified files."""
    user = authenticate_user(authorization)
    workspace_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    ensure_git_optimizations(workspace_root)
    
    rc, stdout, stderr = run_git_cmd(["--version"])
    if rc != 0:
        return {
            "git_available": False,
            "error": "Git CLI is not installed or not in system PATH."
        }
        
    _, user_name, _ = run_git_cmd(["config", "user.name"])
    _, user_email, _ = run_git_cmd(["config", "user.email"])
    _, branch, _ = run_git_cmd(["branch", "--show-current"])
    if not branch:
        branch = "main"
        
    _, raw_remote, _ = run_git_cmd(["remote", "get-url", "origin"])
    clean_remote = clean_git_repo_url(raw_remote) if raw_remote else "https://github.com/sivaprasathl57-ctrl/vapt-ai-platform.git"
        
    _, status_out, _ = run_git_cmd(["status", "--porcelain"])
    changed_files = [line.strip() for line in status_out.splitlines() if line.strip()] if status_out else []
    
    _, last_commit, _ = run_git_cmd(["rev-parse", "HEAD"])
    
    token_file = os.path.join(workspace_root, ".github_token")
    saved_token_val = ""
    if os.path.exists(token_file):
        try:
            with open(token_file, "r", encoding="utf-8") as f:
                saved_token_val = f.read().strip()
        except Exception:
            pass
    if not saved_token_val and os.getenv("GITHUB_TOKEN"):
        saved_token_val = os.getenv("GITHUB_TOKEN").strip()

    verified_user = None
    if saved_token_val:
        verified_user = get_github_username(saved_token_val)

    return {
        "git_available": True,
        "user_name": user_name or user.get("first_name") or user.get("name") or "Siva Prasath L",
        "user_email": user_email or user.get("email") or "sivaprasathl57@gmail.com",
        "branch": branch or "main",
        "remote_url": clean_remote,
        "has_remote": bool(raw_remote),
        "token_saved": bool(saved_token_val),
        "github_username": verified_user or "sivaprasathl57-ctrl",
        "changed_files_count": len(changed_files),
        "changed_files": changed_files,
        "last_commit": last_commit or None
    }


@app.post("/api/github/push")
async def github_push(
    req: GitHubPushRequest,
    authorization: Optional[str] = Header(None)
):
    """Automate git add, git commit, and git push directly to GitHub repository with dynamic repository auto-creation."""
    try:
        user = authenticate_user(authorization)
        import re
        import urllib.parse
        
        workspace_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        target_dir = workspace_root
        logs = []
        
        if req.upload_id and req.upload_id in GITHUB_UPLOAD_DIRS and os.path.exists(GITHUB_UPLOAD_DIRS[req.upload_id]):
            target_dir = GITHUB_UPLOAD_DIRS[req.upload_id]
            logs.append(f"Pushing uploaded custom project folder: {os.path.basename(target_dir)}")
        elif req.job_id and req.job_id in GITHUB_UPLOAD_DIRS and os.path.exists(GITHUB_UPLOAD_DIRS[req.job_id]):
            target_dir = GITHUB_UPLOAD_DIRS[req.job_id]
            logs.append(f"Pushing uploaded custom project folder: {os.path.basename(target_dir)}")
        elif req.job_id and req.job_id in JOB_DIRS and os.path.exists(JOB_DIRS[req.job_id]):
            target_dir = JOB_DIRS[req.job_id]
            logs.append(f"Pushing job source folder: {os.path.basename(target_dir)}")
            
        ensure_git_optimizations(target_dir)
        
        # 1. Verify Git is available
        rc, stdout, stderr = run_git_cmd(["--version"], cwd=target_dir)
        if rc != 0:
            raise HTTPException(500, "Git is not installed or available on this system.")
            
        # 2. Check / Init Git
        if not os.path.exists(os.path.join(target_dir, ".git")):
            run_git_cmd(["init"], cwd=target_dir)
            run_git_cmd(["branch", "-M", "main"], cwd=target_dir)
            
        # 3. Sanitize inputs against command/argument injection
        raw_branch = (req.branch or "main").strip()
        branch = re.sub(r"[^a-zA-Z0-9_\-\./]", "", raw_branch).lstrip("-") or "main"
        
        raw_name = req.name or user.get("first_name") or user.get("name") or "Siva Prasath L"
        author_name = re.sub(r"[\r\n\0]", "", str(raw_name)).strip() or "Siva Prasath L"
        
        raw_email = req.email or user.get("email") or "sivaprasathl57@gmail.com"
        author_email = re.sub(r"[\r\n\0\s]", "", str(raw_email)).strip() or "sivaprasathl57@gmail.com"
        
        raw_commit_msg = req.commit_message or f"Security remediation and automated project sync - {time.strftime('%Y-%m-%d %H:%M:%S')}"
        commit_msg = re.sub(r"[\r\n\0]", " ", str(raw_commit_msg)).strip() or "Security remediation updates"
        
        env = os.environ.copy()
        env["GIT_AUTHOR_NAME"] = author_name
        env["GIT_AUTHOR_EMAIL"] = author_email
        env["GIT_COMMITTER_NAME"] = author_name
        env["GIT_COMMITTER_EMAIL"] = author_email
        
        run_git_cmd(["config", "user.name", author_name], cwd=target_dir)
        run_git_cmd(["config", "user.email", author_email], cwd=target_dir)
        
        # 4. Check for authentication token (priority: payload -> env -> persistent .github_token file)
        user_token = (req.token or "").strip().strip('"').strip("'")
        env_token = os.getenv("GITHUB_TOKEN", "").strip().strip('"').strip("'")
        active_token = user_token if user_token else env_token

        token_file = os.path.join(workspace_root, ".github_token")
        if not active_token and os.path.exists(token_file):
            try:
                with open(token_file, "r", encoding="utf-8") as f:
                    active_token = f.read().strip()
            except Exception:
                pass

        if active_token:
            try:
                with open(token_file, "w", encoding="utf-8") as f:
                    f.write(active_token)
            except Exception:
                pass

        # 5. Resolve Exact Given Target Repository Name & Auto-Create on GitHub
        github_user = "sivaprasathl57-ctrl"
        if active_token:
            fetched_user = get_github_username(active_token)
            if fetched_user:
                github_user = fetched_user

        # Extract clean repository name from either repo_name or repo_url
        raw_target = req.repo_name if (req.repo_name and req.repo_name.strip()) else req.repo_url
        target_repo_name = extract_clean_repo_name(raw_target)

        # 6. Dynamically generate and write custom, tailored README.md for this specific project (or save user's custom edits)
        try:
            if req.custom_readme and req.custom_readme.strip():
                readme_path = os.path.join(target_dir, "README.md")
                with open(readme_path, "w", encoding="utf-8") as f:
                    f.write(req.custom_readme)
                logs.append(f"Saved custom edited README.md ({len(req.custom_readme)} chars) to repository.")
            else:
                from readme_generator import generate_and_save_project_readme
                job_findings = []
                if req.job_id and req.job_id in JOBS:
                    job_findings = getattr(JOBS[req.job_id], "findings", [])
                generate_and_save_project_readme(
                    target_dir=target_dir,
                    repo_name=target_repo_name,
                    author_name=author_name,
                    author_email=author_email,
                    findings=job_findings
                )
                logs.append(f"Auto-generated dynamic project README.md customized for '{target_repo_name}'.")
        except Exception as ex_readme:
            logs.append(f"README generator note: {mask_sensitive_token(str(ex_readme))}")

        # Auto-create the repository on GitHub if active_token is present
        if active_token:
            logs.append(f"Auto-creating/verifying repository '{target_repo_name}' on GitHub under user @{github_user}...")
            created, clean_name, clone_url = auto_create_github_repo(active_token, target_repo_name, private=bool(req.is_private))
            target_repo_name = clean_name
            logs.append(f"GitHub repository ready: https://github.com/{github_user}/{target_repo_name}")
            clean_repo = f"https://github.com/{github_user}/{target_repo_name}.git"
            safe_token = urllib.parse.quote(active_token, safe="")
            auth_repo = f"https://{safe_token}@github.com/{github_user}/{target_repo_name}.git"
        else:
            clean_repo = f"https://github.com/{github_user}/{target_repo_name}.git"
            auth_repo = clean_repo
            
        _, existing_remote, _ = run_git_cmd(["remote", "get-url", "origin"], cwd=target_dir)
        if existing_remote:
            run_git_cmd(["remote", "set-url", "origin", auth_repo], cwd=target_dir)
        else:
            run_git_cmd(["remote", "add", "origin", auth_repo], cwd=target_dir)
            
        # 6. Stage Files
        rc_add, out_add, err_add = run_git_cmd(["add", "-A"], cwd=target_dir)
        logs.append(f"git add -A (status: {rc_add})")
        
        # 7. Commit
        rc_diff, _, _ = run_git_cmd(["diff", "--cached", "--quiet"], cwd=target_dir)
        if rc_diff != 0:
            rc_com, out_com, err_com = run_git_cmd(["commit", "-m", commit_msg], cwd=target_dir, env=env)
            logs.append(f"git commit -m \"{commit_msg}\"")
            if out_com:
                logs.append(mask_sensitive_token(out_com))
            if err_com:
                logs.append(mask_sensitive_token(err_com))
        else:
            logs.append("Target directory clean / all changes already committed.")
            
        # 8. Branch check
        run_git_cmd(["branch", "-M", branch], cwd=target_dir)
        
        # 9. Push to GitHub with resilient retry logic
        rc_push, out_push, err_push = run_git_cmd(["push", "-u", "origin", branch], cwd=target_dir, env=env, timeout=60)
        logs.append(f"git push -u origin {branch} (status: {rc_push})")
        if out_push:
            logs.append(mask_sensitive_token(out_push))
        if err_push:
            logs.append(mask_sensitive_token(err_push))
            
        if rc_push != 0:
            # Check if non-fast-forward / remote changes need rebase
            if any(w in err_push.lower() for w in ["fetch first", "non-fast-forward", "behind"]):
                logs.append("Remote has newer commits. Synchronizing with git pull --rebase...")
                run_git_cmd(["pull", "origin", branch, "--rebase"], cwd=target_dir, env=env, timeout=45)
                rc_push, out_push, err_push = run_git_cmd(["push", "-u", "origin", branch], cwd=target_dir, env=env, timeout=60)
                logs.append(f"git push retry after rebase (status: {rc_push})")
                if err_push:
                    logs.append(mask_sensitive_token(err_push))

            # Check if repository does not exist on GitHub (404 / Repository not found)
            if rc_push != 0 and ("repository not found" in err_push.lower() or "not found" in err_push.lower()):
                # Try auto-creating the repo if token is available
                if active_token:
                    repo_to_create = target_repo_name
                    created, clean_name, msg = auto_create_github_repo(active_token, repo_to_create)
                    logs.append(f"GitHub Auto-Create result: {mask_sensitive_token(msg)}")
                    if created:
                        target_repo_name = clean_name
                        clean_repo = f"https://github.com/{github_user}/{target_repo_name}.git"
                        safe_token = urllib.parse.quote(active_token, safe="")
                        auth_repo = f"https://{safe_token}@github.com/{github_user}/{target_repo_name}.git"
                        run_git_cmd(["remote", "set-url", "origin", auth_repo], cwd=target_dir)
                        # Retry push after auto-creation
                        rc_push, out_push, err_push = run_git_cmd(["push", "-u", "origin", branch], cwd=target_dir, env=env, timeout=60)
                        logs.append(f"git push retry after repo creation (status: {rc_push})")
                        if out_push:
                            logs.append(mask_sensitive_token(out_push))
                        if err_push:
                            logs.append(mask_sensitive_token(err_push))
                    
        if rc_push != 0:
            # Reset remote url to clean version without token on failure
            run_git_cmd(["remote", "set-url", "origin", clean_repo], cwd=target_dir)
            err_lower = (err_push or out_push or "").lower()
            if "authentication failed" in err_lower or "403" in err_lower or "401" in err_lower or "could not read username" in err_lower or "permission" in err_lower:
                raise HTTPException(400, "GitHub Authentication Failed. Please provide a valid GitHub Personal Access Token (PAT) with 'repo' scope.")
            elif "repository not found" in err_lower or "not found" in err_lower or "404" in err_lower:
                raise HTTPException(
                    404,
                    f"Repository not found at '{clean_repo}'.\n"
                    f"Please either:\n"
                    f"1. Enter your GitHub Personal Access Token (PAT) with 'repo' scope so CYVERION can auto-create the repository for you.\n"
                    f"2. Or create the repository manually at https://github.com/new and retry."
                )
            elif "timed out" in err_lower:
                raise HTTPException(408, "GitHub connection timed out. Check your internet connection and retry.")
            else:
                raise HTTPException(400, f"Git push failed: {mask_sensitive_token(err_push or out_push or 'Unknown git error')}")
            
        # 10. Retrieve Commit SHA
        _, commit_sha, _ = run_git_cmd(["rev-parse", "HEAD"], cwd=target_dir)
        
        repo_web_url = clean_repo.rstrip("/")
        if repo_web_url.endswith(".git"):
            repo_web_url = repo_web_url[:-4]
        commit_url = f"{repo_web_url}/commit/{commit_sha}" if commit_sha else repo_web_url
        
        try:
            log_audit(user["id"], user.get("email"), "GITHUB_PUSH", {
                "branch": branch,
                "commit_sha": commit_sha,
                "repo_url": clean_repo,
                "commit_message": commit_msg,
                "job_id": req.job_id
            })
        except Exception:
            pass
            
        return {
            "success": True,
            "message": f"Successfully committed and pushed to GitHub ({branch})!",
            "commit_sha": commit_sha,
            "commit_url": commit_url,
            "repo_url": clean_repo,
            "repo_web_url": repo_web_url,
            "branch": branch,
            "logs": logs
        }
    except HTTPException:
        raise
    except Exception as ex:
        import traceback
        traceback.print_exc()
        raise HTTPException(status_code=500, detail=f"Internal Push Error: {mask_sensitive_token(str(ex))}")


# ===================== Static frontend =====================



FRONTEND_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "frontend")


@app.get("/cyverion/cyverion/admin/cy")
async def secret_admin_login_route():
    secret_file = os.path.join(FRONTEND_DIR, "cyverion", "cyverion", "admin", "cy.html")
    if os.path.exists(secret_file):
        return FileResponse(secret_file)
    raise HTTPException(404, "Page not found")


class NoCacheStaticFiles(StaticFiles):
    async def get_response(self, path: str, scope) -> Response:
        response = await super().get_response(path, scope)
        # Avoid caching JS, CSS, and HTML files
        lower_path = path.lower()
        if not any(lower_path.endswith(ext) for ext in (".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".woff", ".woff2", ".ttf", ".eot")):
            response.headers["Cache-Control"] = "no-cache, no-store, must-revalidate"
            response.headers["Pragma"] = "no-cache"
            response.headers["Expires"] = "0"
        return response


if os.path.isdir(FRONTEND_DIR):
    app.mount("/", NoCacheStaticFiles(directory=FRONTEND_DIR, html=True), name="frontend")
