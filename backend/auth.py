import os
import hmac
import hashlib
import json
import base64
import time
from datetime import datetime, timezone, timedelta
from fastapi import HTTPException
from threading import Lock

try:
    import jwt
except ImportError:
    jwt = None

JWT_SECRET = os.getenv("JWT_SECRET", "dev_secret_change_me_super_secure_key_32bytes")
JWT_ALGORITHM = os.getenv("JWT_ALGORITHM", "HS256")
ACCESS_TOKEN_EXPIRE_MINUTES = int(os.getenv("JWT_EXPIRE_MINUTES", "1440"))

# Simple in-memory blacklist for revoked tokens. For production, persist to a shared store.
_TOKEN_BLACKLIST: set[str] = set()
_blacklist_lock = Lock()


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(s: str) -> bytes:
    pad = len(s) % 4
    if pad:
        s += "=" * (4 - pad)
    return base64.urlsafe_b64decode(s.encode("ascii"))


def create_access_token(data: dict, expires_minutes: int | None = None) -> str:
    to_encode = data.copy()
    if "sub" in to_encode:
        to_encode["sub"] = str(to_encode["sub"])
    now_ts = int(time.time())
    expire_delta = (expires_minutes or ACCESS_TOKEN_EXPIRE_MINUTES) * 60
    exp_ts = now_ts + expire_delta

    to_encode["exp"] = exp_ts
    to_encode["iat"] = now_ts

    if jwt is not None:
        try:
            return jwt.encode(to_encode, JWT_SECRET, algorithm=JWT_ALGORITHM)
        except Exception:
            pass

    # Built-in RFC 7519 HS256 fallback (zero-dependency)
    header = {"alg": "HS256", "typ": "JWT"}
    p1 = _b64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    p2 = _b64url_encode(json.dumps(to_encode, separators=(",", ":"), default=str).encode("utf-8"))
    msg = f"{p1}.{p2}".encode("ascii")
    sig = _b64url_encode(hmac.new(JWT_SECRET.encode("utf-8"), msg, hashlib.sha256).digest())
    return f"{p1}.{p2}.{sig}"


def decode_access_token(token: str) -> dict:
    if not token or not isinstance(token, str):
        raise HTTPException(status_code=401, detail="Invalid token")

    # Check in-memory blacklist first
    if is_token_revoked(token):
        raise HTTPException(status_code=401, detail="Token revoked. Please log in again.")

    # Also attempt to check DB-backed revocation if available
    try:
        from backend import database as _db
        try:
            if _db.is_token_revoked_db(token):
                raise HTTPException(status_code=401, detail="Token revoked. Please log in again.")
        except HTTPException:
            raise
        except Exception:
            pass
    except Exception:
        pass

    if jwt is not None:
        try:
            return jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
        except jwt.ExpiredSignatureError:
            raise HTTPException(status_code=401, detail="Session expired. Please log in again.")
        except jwt.InvalidTokenError:
            raise HTTPException(status_code=401, detail="Invalid session token.")
        except Exception:
            pass

    # Built-in RFC 7519 HS256 fallback verification
    parts = token.split(".")
    if len(parts) != 3:
        raise HTTPException(status_code=401, detail="Invalid session token format.")

    p1, p2, sig_provided = parts
    expected_sig = _b64url_encode(hmac.new(JWT_SECRET.encode("utf-8"), f"{p1}.{p2}".encode("ascii"), hashlib.sha256).digest())
    if not hmac.compare_digest(sig_provided, expected_sig):
        raise HTTPException(status_code=401, detail="Invalid session token signature.")

    try:
        payload = json.loads(_b64url_decode(p2).decode("utf-8"))
    except Exception:
        raise HTTPException(status_code=401, detail="Invalid session token payload.")

    exp = payload.get("exp")
    if exp and time.time() > float(exp):
        raise HTTPException(status_code=401, detail="Session expired. Please log in again.")

    return payload


def revoke_token(token: str) -> None:
    with _blacklist_lock:
        _TOKEN_BLACKLIST.add(token)
    # Try to persist to DB; ignore errors so logout is resilient.
    try:
        from backend import database as _db
        try:
            _db.add_revoked_token(token)
        except Exception:
            pass
    except Exception:
        pass


def is_token_revoked(token: str) -> bool:
    with _blacklist_lock:
        return token in _TOKEN_BLACKLIST
