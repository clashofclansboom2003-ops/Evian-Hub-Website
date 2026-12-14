import hashlib
import hmac
import secrets
import time
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from typing import Any, Deque, Dict, Optional

from fastapi import Cookie, Depends, Header, HTTPException, Request, status

from app.config import IS_PRODUCTION, SECRET_KEY, SESSION_TTL_SECONDS
from app.database import db_session, utc_now_iso

SESSION_COOKIE_NAME = "evian_session"
KEY_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    derived = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=16384,
        r=8,
        p=1,
        dklen=32,
    )
    return f"scrypt$16384$8$1${salt.hex()}${derived.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        scheme, n_s, r_s, p_s, salt_hex, hash_hex = stored_hash.split("$")
        if scheme != "scrypt":
            return False
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(hash_hex)
        derived = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=int(n_s),
            r=int(r_s),
            p=int(p_s),
            dklen=len(expected),
        )
        return hmac.compare_digest(derived, expected)
    except Exception:
        return False


def hash_token(raw_token: str) -> str:
    return hashlib.sha256(f"{SECRET_KEY}:{raw_token}".encode("utf-8")).hexdigest()


def hash_script_key(raw_key: str) -> str:
    normalized = raw_key.strip().upper()
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


def generate_script_key() -> str:
    groups = ["".join(secrets.choice(KEY_ALPHABET) for _ in range(4)) for _ in range(4)]
    return f"EVIAN-{'-'.join(groups)}"


def mask_key(raw_key: str) -> str:
    parts = raw_key.strip().upper().split("-")
    if len(parts) >= 5:
        return f"{parts[0]}-{parts[1]}-••••-••••-{parts[4]}"
    return f"{raw_key[:6]}••••{raw_key[-4:]}"


def parse_iso(ts: Optional[str]) -> Optional[datetime]:
    if not ts:
        return None
    try:
        return datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except ValueError:
        return None


def future_iso(seconds: int) -> str:
    return (datetime.now(timezone.utc) + timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%SZ")


def get_client_ip(request: Request) -> str:
    forwarded = request.headers.get("x-forwarded-for", "")
    if forwarded:
        return forwarded.split(",")[0].strip()[:64]
    if request.client:
        return (request.client.host or "")[:64]
    return ""


def summarize_user_agent(ua: str) -> str:
    ua_low = (ua or "").lower()
    if not ua_low:
        return "Unknown device"
    os_name = "Unknown OS"
    if "iphone" in ua_low:
        os_name = "iPhone"
    elif "ipad" in ua_low:
        os_name = "iPad"
    elif "android" in ua_low:
        os_name = "Android"
    elif "mac os" in ua_low or "macintosh" in ua_low:
        os_name = "macOS"
    elif "windows" in ua_low:
        os_name = "Windows"
    elif "linux" in ua_low:
        os_name = "Linux"

    browser = "Browser"
    if "edg" in ua_low:
        browser = "Edge"
    elif "crios" in ua_low or "chrome" in ua_low:
        browser = "Chrome"
    elif "fxios" in ua_low or "firefox" in ua_low:
        browser = "Firefox"
    elif "safari" in ua_low:
        browser = "Safari"
    elif "httpx" in ua_low or "testclient" in ua_low:
        browser = "API Client"
    return f"{browser} on {os_name}"


class SlidingWindowRateLimiter:
    def __init__(self) -> None:
        self._buckets: Dict[str, Deque[float]] = defaultdict(deque)

    def check(self, bucket_key: str, max_requests: int, window_seconds: int) -> bool:
        now = time.monotonic()
        q = self._buckets[bucket_key]
        cutoff = now - window_seconds
        while q and q[0] < cutoff:
            q.popleft()
        if len(q) >= max_requests:
            return False
        q.append(now)
        return True

    def reset(self) -> None:
        self._buckets.clear()


rate_limiter = SlidingWindowRateLimiter()


def enforce_rate_limit(bucket_key: str, max_requests: int, window_seconds: int) -> None:
    if not rate_limiter.check(bucket_key, max_requests, window_seconds):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many requests. Please wait a moment and try again.",
        )


def create_session(user_id: int, request: Request) -> Dict[str, str]:
    raw_token = secrets.token_urlsafe(32)
    csrf_token = secrets.token_urlsafe(24)
    now = utc_now_iso()
    expires = future_iso(SESSION_TTL_SECONDS)
    ua = summarize_user_agent(request.headers.get("user-agent", ""))
    ip = get_client_ip(request)

    with db_session() as conn:
        conn.execute(
            """
            INSERT INTO sessions (user_id, token_hash, csrf_token, user_agent, ip_address, created_at, last_seen_at, expires_at, revoked)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0)
            """,
            (user_id, hash_token(raw_token), csrf_token, ua, ip, now, now, expires),
        )
    return {"raw_token": raw_token, "csrf_token": csrf_token, "expires_at": expires}


def get_current_session(
    request: Request,
    evian_session: Optional[str] = Cookie(default=None, alias=SESSION_COOKIE_NAME),
) -> Optional[Dict[str, Any]]:
    if not evian_session:
        return None
    t_hash = hash_token(evian_session)
    with db_session() as conn:
        row = conn.execute(
            """
            SELECT s.id AS session_id, s.user_id, s.csrf_token, s.expires_at, s.revoked,
                   u.username, u.email, u.role, u.status, u.email_verified, u.created_at, u.preferences_json
            FROM sessions s
            JOIN users u ON u.id = s.user_id
            WHERE s.token_hash = ?
            """,
            (t_hash,),
        ).fetchone()
        if not row or row["revoked"]:
            return None
        exp = parse_iso(row["expires_at"])
        if not exp or exp <= datetime.now(timezone.utc):
            return None
        if row["status"] != "active":
            return None
        conn.execute("UPDATE sessions SET last_seen_at = ? WHERE id = ?", (utc_now_iso(), row["session_id"]))
        return dict(row)


def require_user(session: Optional[Dict[str, Any]] = Depends(get_current_session)) -> Dict[str, Any]:
    if not session:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required.")
    return session


def require_csrf(
    session: Dict[str, Any] = Depends(require_user),
    x_csrf_token: Optional[str] = Header(default=None, alias="X-CSRF-Token"),
) -> Dict[str, Any]:
    if not x_csrf_token or not hmac.compare_digest(x_csrf_token, session["csrf_token"]):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid or missing CSRF token.")
    return session


def require_admin(session: Dict[str, Any] = Depends(require_user)) -> Dict[str, Any]:
    if session["role"] != "admin":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Administrator access required.")
    return session


def require_admin_csrf(
    session: Dict[str, Any] = Depends(require_csrf),
) -> Dict[str, Any]:
    if session["role"] != "admin":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Administrator access required.")
    return session


def record_audit_log(
    actor_id: Optional[int],
    actor_username: str,
    action: str,
    target_type: str = "",
    target_id: str = "",
    details: str = "",
    ip_address: str = "",
) -> None:
    with db_session() as conn:
        conn.execute(
            """
            INSERT INTO audit_logs (actor_id, actor_username, action, target_type, target_id, details, ip_address, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (actor_id, actor_username, action, target_type, str(target_id), details, ip_address, utc_now_iso()),
        )


def cookie_params() -> Dict[str, Any]:
    return {
        "key": SESSION_COOKIE_NAME,
        "httponly": True,
        "samesite": "lax",
        "secure": IS_PRODUCTION,
        "max_age": SESSION_TTL_SECONDS,
        "path": "/",
    }
