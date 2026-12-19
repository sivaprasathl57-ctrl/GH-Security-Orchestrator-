"""
Structured Security Event Logger — writes SIEM-ready JSON logs to:
    security_logs/security.json

Each entry strictly follows the structured JSON format:
{
  "timestamp": "2026-12-17T12:00:00Z",
  "event_type": "login_failed",
  "username": "admin",
  "source_ip": "127.0.0.1",
  "endpoint": "/api/auth/login",
  "status": "failure",
  "severity": "medium"
}
"""
from __future__ import annotations

import json
import os
import re
import tempfile
import threading
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
SECURITY_LOG_DIR = os.getenv("SECURITY_LOG_DIR", os.path.join(BASE_DIR, "security_logs"))
SECURITY_LOG_FILE = os.getenv("SECURITY_LOG_FILE", os.path.join(SECURITY_LOG_DIR, "security.json"))
MAX_SECURITY_LOG_ENTRIES = int(os.getenv("SECURITY_LOG_MAX_ENTRIES", "10000"))

VALID_STATUSES = {"success", "failure"}
VALID_SEVERITIES = {"low", "medium", "high", "critical"}

_LOG_LOCK = threading.Lock()
_CONTROL_CHARS_RE = re.compile(r"[\r\n\x00-\x1f\x7f]+")


def _sanitize_str(value: Any, default: str = "", max_len: int = 256) -> str:
    """Normalize arbitrary values into safe single-line strings."""
    if value is None:
        return default
    text = str(value).strip()
    if not text:
        return default
    text = _CONTROL_CHARS_RE.sub(" ", text).strip()
    return text[:max_len] if text else default


def _normalize_timestamp(ts: Optional[str] = None) -> str:
    """Return an ISO-8601 UTC timestamp ending in 'Z' (YYYY-MM-DDTHH:MM:SSZ)."""
    if ts:
        cleaned = _sanitize_str(ts, max_len=64)
        if cleaned:
            return cleaned
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _normalize_status(status: Optional[str]) -> str:
    val = _sanitize_str(status, default="failure", max_len=32).lower()
    if val in VALID_STATUSES:
        return val
    if val in ("ok", "allowed", "passed", "true", "200"):
        return "success"
    return "failure"


def _normalize_severity(severity: Optional[str], status: str) -> str:
    val = _sanitize_str(severity, default="", max_len=32).lower()
    if val in VALID_SEVERITIES:
        return val
    if val in ("info", "informational"):
        return "low"
    if val in ("warn", "warning"):
        return "medium"
    if val in ("error", "err"):
        return "high"
    return "low" if status == "success" else "medium"


def _normalize_event_type(event_type: Optional[str]) -> str:
    raw = _sanitize_str(event_type, default="security_event", max_len=96).lower()
    raw = re.sub(r"[^a-z0-9_]+", "_", raw).strip("_")
    return raw or "security_event"


def get_client_ip(request: Any) -> str:
    """Extract best-effort client IP from a Starlette/FastAPI Request."""
    if request is None:
        return "unknown"
    try:
        headers = getattr(request, "headers", None)
        if headers:
            fwd = headers.get("x-forwarded-for")
            if fwd:
                first = _sanitize_str(fwd.split(",")[0], default="", max_len=64)
                if first:
                    return first
            real_ip = headers.get("x-real-ip")
            if real_ip:
                cleaned = _sanitize_str(real_ip, default="", max_len=64)
                if cleaned:
                    return cleaned
        client = getattr(request, "client", None)
        host = getattr(client, "host", None) if client else None
        return _sanitize_str(host, default="unknown", max_len=64)
    except Exception:
        return "unknown"


def get_request_endpoint(request: Any, default: str = "/") -> str:
    """Extract the URL path from a Starlette/FastAPI Request."""
    if request is None:
        return _sanitize_str(default, default="/", max_len=256)
    try:
        url = getattr(request, "url", None)
        path = getattr(url, "path", None) if url else None
        return _sanitize_str(path, default=default, max_len=256)
    except Exception:
        return _sanitize_str(default, default="/", max_len=256)


def extract_username_from_request(request: Any, fallback: str = "anonymous") -> str:
    """Safely extract verified username/email from Bearer token if present."""
    if request is None:
        return fallback
    try:
        state_user = getattr(getattr(request, "state", None), "_security_username", None)
        if state_user:
            return _sanitize_str(state_user, default=fallback)
        headers = getattr(request, "headers", None)
        auth_header = headers.get("authorization") if headers else None
        token = None
        if isinstance(auth_header, str) and auth_header.strip():
            token = auth_header.split(" ", 1)[1].strip() if auth_header.startswith("Bearer ") else auth_header.strip()
        if not token:
            query_params = getattr(request, "query_params", None)
            if query_params:
                token = query_params.get("token")
        if not token:
            return fallback

        try:
            from backend import auth as _auth
        except ImportError:
            import auth as _auth
        payload = _auth.decode_access_token(token)
        ident = payload.get("email") or payload.get("username") or payload.get("sub") or payload.get("user_id")
        return _sanitize_str(ident, default=fallback)
    except Exception:
        return fallback


def ensure_security_log_file(log_file: Optional[str] = None) -> str:
    """Ensure security_logs/ directory and security.json file exist and contain valid JSON."""
    target = os.path.abspath(log_file or SECURITY_LOG_FILE)
    log_dir = os.path.dirname(target)
    os.makedirs(log_dir, exist_ok=True)
    with _LOG_LOCK:
        if not os.path.exists(target) or os.path.getsize(target) == 0:
            _atomic_write_entries(target, [])
    return target


def _load_entries_unlocked(target: str) -> List[Dict[str, Any]]:
    if not os.path.exists(target) or os.path.getsize(target) == 0:
        return []
    try:
        with open(target, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        if isinstance(data, list):
            return [item for item in data if isinstance(item, dict)]
        if isinstance(data, dict):
            return [data]
        return []
    except json.JSONDecodeError:
        # Attempt line-delimited JSON recovery if file was appended externally.
        recovered: List[Dict[str, Any]] = []
        try:
            with open(target, "r", encoding="utf-8") as fh:
                for line in fh:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        obj = json.loads(line)
                        if isinstance(obj, dict):
                            recovered.append(obj)
                    except json.JSONDecodeError:
                        continue
        except OSError:
            pass
        return recovered
    except OSError:
        return []


def _atomic_write_entries(target: str, entries: List[Dict[str, Any]]) -> None:
    log_dir = os.path.dirname(target)
    os.makedirs(log_dir, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".security_", suffix=".tmp", dir=log_dir)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as tmp:
            json.dump(entries, tmp, indent=2, ensure_ascii=False)
            tmp.write("\n")
            tmp.flush()
        try:
            os.chmod(tmp_path, 0o644)
        except OSError:
            pass
        os.replace(tmp_path, target)
    except Exception:
        try:
            if os.path.exists(tmp_path):
                os.remove(tmp_path)
        except OSError:
            pass
        raise


def build_security_entry(
    event_type: str,
    username: Optional[str] = None,
    source_ip: Optional[str] = None,
    endpoint: Optional[str] = None,
    status: str = "failure",
    severity: Optional[str] = None,
    timestamp: Optional[str] = None,
) -> Dict[str, str]:
    """Construct a structured security log dictionary matching the required schema."""
    norm_status = _normalize_status(status)
    return {
        "timestamp": _normalize_timestamp(timestamp),
        "event_type": _normalize_event_type(event_type),
        "username": _sanitize_str(username, default="anonymous"),
        "source_ip": _sanitize_str(source_ip, default="unknown", max_len=64),
        "endpoint": _sanitize_str(endpoint, default="/", max_len=256),
        "status": norm_status,
        "severity": _normalize_severity(severity, norm_status),
    }


def log_security_event(
    event_type: str,
    username: Optional[str] = None,
    source_ip: Optional[str] = None,
    endpoint: Optional[str] = None,
    status: str = "failure",
    severity: Optional[str] = None,
    request: Any = None,
    timestamp: Optional[str] = None,
    log_file: Optional[str] = None,
) -> Optional[Dict[str, str]]:
    """
    Append a structured security event to security_logs/security.json.
    Never raises exceptions so logging failures never interrupt API requests.
    """
    try:
        resolved_ip = source_ip if source_ip is not None else get_client_ip(request)
        resolved_endpoint = endpoint if endpoint is not None else get_request_endpoint(request)
        resolved_user = username if username is not None else extract_username_from_request(request)

        entry = build_security_entry(
            event_type=event_type,
            username=resolved_user,
            source_ip=resolved_ip,
            endpoint=resolved_endpoint,
            status=status,
            severity=severity,
            timestamp=timestamp,
        )

        if request is not None:
            try:
                request.state._security_logged = True
            except Exception:
                pass

        target = os.path.abspath(log_file or SECURITY_LOG_FILE)
        with _LOG_LOCK:
            entries = _load_entries_unlocked(target)
            entries.append(entry)
            if MAX_SECURITY_LOG_ENTRIES > 0 and len(entries) > MAX_SECURITY_LOG_ENTRIES:
                entries = entries[-MAX_SECURITY_LOG_ENTRIES:]
            _atomic_write_entries(target, entries)

        return entry
    except Exception:
        return None


def get_security_logs(
    limit: int = 200,
    event_type: Optional[str] = None,
    severity: Optional[str] = None,
    status: Optional[str] = None,
    username: Optional[str] = None,
    newest_first: bool = True,
    log_file: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Read and optionally filter structured logs from security_logs/security.json."""
    target = os.path.abspath(log_file or SECURITY_LOG_FILE)
    with _LOG_LOCK:
        entries = _load_entries_unlocked(target)

    if event_type:
        ev = _normalize_event_type(event_type)
        entries = [e for e in entries if e.get("event_type") == ev]
    if severity:
        sev = _sanitize_str(severity, max_len=32).lower()
        entries = [e for e in entries if str(e.get("severity", "")).lower() == sev]
    if status:
        st = _normalize_status(status)
        entries = [e for e in entries if e.get("status") == st]
    if username:
        uname = _sanitize_str(username).lower()
        entries = [e for e in entries if uname in str(e.get("username", "")).lower()]

    if newest_first:
        entries = list(reversed(entries))

    if limit and limit > 0:
        entries = entries[:limit]

    return entries


# Initialize security_logs/security.json on module import so the folder & file are ready.
try:
    ensure_security_log_file()
except Exception:
    pass
