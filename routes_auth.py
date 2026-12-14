import json
import re
import secrets
import urllib.request
from datetime import datetime, timezone
from typing import Any, Dict, Optional

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from pydantic import BaseModel, Field

from app.config import (
    ADMIN_BOOTSTRAP_TOKEN,
    APP_BASE_URL,
    EMAIL_FROM,
    IS_PRODUCTION,
    RESEND_API_KEY,
    RESET_TOKEN_TTL_SECONDS,
    VERIFY_TOKEN_TTL_SECONDS,
)
from app.database import db_session, utc_now_iso
from app.security import (
    SESSION_COOKIE_NAME,
    cookie_params,
    create_session,
    enforce_rate_limit,
    future_iso,
    get_client_ip,
    get_current_session,
    hash_password,
    hash_token,
    parse_iso,
    record_audit_log,
    require_csrf,
    require_user,
    verify_password,
)

router = APIRouter(prefix="/api/auth", tags=["auth"])

USERNAME_RE = re.compile(r"^[a-zA-Z0-9_]{3,24}$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def _send_email_if_configured(to_email: str, subject: str, html_body: str) -> bool:
    if not RESEND_API_KEY:
        return False
    payload = json.dumps({
        "from": EMAIL_FROM,
        "to": [to_email],
        "subject": subject,
        "html": html_body,
    }).encode("utf-8")
    req = urllib.request.Request(
        "https://api.resend.com/emails",
        data=payload,
        headers={
            "Authorization": f"Bearer {RESEND_API_KEY}",
            "Content-Type": "application/json",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=8) as resp:
            return 200 <= resp.status < 300
    except Exception:
        return False


class RegisterInput(BaseModel):
    username: str = Field(..., min_length=3, max_length=24)
    email: str = Field(..., min_length=5, max_length=120)
    password: str = Field(..., min_length=8, max_length=128)


class LoginInput(BaseModel):
    identifier: str = Field(..., min_length=3, max_length=120)
    password: str = Field(..., min_length=1, max_length=128)


class TokenInput(BaseModel):
    token: str = Field(..., min_length=10, max_length=256)


class ForgotPasswordInput(BaseModel):
    email: str = Field(..., min_length=5, max_length=120)


class ResetPasswordInput(BaseModel):
    token: str = Field(..., min_length=10, max_length=256)
    new_password: str = Field(..., min_length=8, max_length=128)


class UpdateAccountInput(BaseModel):
    username: Optional[str] = Field(default=None, min_length=3, max_length=24)
    email: Optional[str] = Field(default=None, min_length=5, max_length=120)
    notifications: Optional[bool] = None
    expiry_warnings: Optional[bool] = None


class ChangePasswordInput(BaseModel):
    current_password: str = Field(..., min_length=1, max_length=128)
    new_password: str = Field(..., min_length=8, max_length=128)


class BootstrapAdminInput(BaseModel):
    username: str = Field(..., min_length=3, max_length=24)
    email: str = Field(..., min_length=5, max_length=120)
    password: str = Field(..., min_length=10, max_length=128)
    bootstrap_token: Optional[str] = None


@router.post("/register", status_code=status.HTTP_201_CREATED)
def register(payload: RegisterInput, request: Request, response: Response) -> Dict[str, Any]:
    ip = get_client_ip(request)
    enforce_rate_limit(f"register:{ip}", max_requests=8, window_seconds=300)

    username = payload.username.strip()
    email = payload.email.strip().lower()
    if not USERNAME_RE.match(username):
        raise HTTPException(
            status_code=400,
            detail="Username must be 3-24 characters using letters, numbers, or underscores.",
        )
    if not EMAIL_RE.match(email):
        raise HTTPException(status_code=400, detail="Please enter a valid email address.")

    now = utc_now_iso()
    with db_session() as conn:
        reg_setting = conn.execute(
            "SELECT value FROM site_settings WHERE key = 'allow_registration'"
        ).fetchone()
        if reg_setting and reg_setting["value"].lower() != "true":
            raise HTTPException(status_code=403, detail="New registrations are currently disabled.")

        existing = conn.execute(
            "SELECT id FROM users WHERE username = ? OR email = ?", (username, email)
        ).fetchone()
        if existing:
            raise HTTPException(
                status_code=409,
                detail="An account with that username or email already exists.",
            )

        pw_hash = hash_password(payload.password)
        cur = conn.execute(
            """
            INSERT INTO users (username, email, password_hash, role, status, email_verified, created_at, updated_at, last_login_at)
            VALUES (?, ?, ?, 'user', 'active', 0, ?, ?, ?)
            """,
            (username, email, pw_hash, now, now, now),
        )
        user_id = cur.lastrowid

        raw_verify = secrets.token_urlsafe(32)
        conn.execute(
            """
            INSERT INTO email_verifications (user_id, token_hash, expires_at, used, created_at)
            VALUES (?, ?, ?, 0, ?)
            """,
            (user_id, hash_token(raw_verify), future_iso(VERIFY_TOKEN_TTL_SECONDS), now),
        )

    verify_url = f"{APP_BASE_URL}/?verify_token={raw_verify}"
    email_sent = _send_email_if_configured(
        email,
        "Verify your Evian Hub email",
        f"<p>Welcome to Evian Hub, {username}.</p><p>Click to verify your email: <a href='{verify_url}'>Verify Email</a></p>",
    )

    sess = create_session(user_id, request)
    c_params = cookie_params()
    response.set_cookie(value=sess["raw_token"], **c_params)

    result: Dict[str, Any] = {
        "message": "Account created successfully.",
        "user": {
            "id": user_id,
            "username": username,
            "email": email,
            "role": "user",
            "status": "active",
            "email_verified": False,
        },
        "csrf_token": sess["csrf_token"],
        "email_sent": email_sent,
    }
    if not IS_PRODUCTION and not email_sent:
        result["dev_verification_token"] = raw_verify
    return result


@router.post("/login")
def login(payload: LoginInput, request: Request, response: Response) -> Dict[str, Any]:
    ip = get_client_ip(request)
    ident = payload.identifier.strip().lower()
    enforce_rate_limit(f"login_ip:{ip}", max_requests=15, window_seconds=300)
    enforce_rate_limit(f"login_id:{ident}", max_requests=8, window_seconds=300)

    with db_session() as conn:
        user = conn.execute(
            "SELECT * FROM users WHERE username = ? OR email = ?",
            (ident, ident),
        ).fetchone()
        if not user or not verify_password(payload.password, user["password_hash"]):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid username/email or password.",
            )
        if user["status"] == "suspended":
            raise HTTPException(status_code=403, detail="This account is currently suspended.")
        if user["status"] == "banned":
            raise HTTPException(status_code=403, detail="This account has been permanently banned.")

        conn.execute(
            "UPDATE users SET last_login_at = ?, updated_at = ? WHERE id = ?",
            (utc_now_iso(), utc_now_iso(), user["id"]),
        )

    sess = create_session(user["id"], request)
    response.set_cookie(value=sess["raw_token"], **cookie_params())

    return {
        "message": "Signed in successfully.",
        "user": {
            "id": user["id"],
            "username": user["username"],
            "email": user["email"],
            "role": user["role"],
            "status": user["status"],
            "email_verified": bool(user["email_verified"]),
            "created_at": user["created_at"],
        },
        "csrf_token": sess["csrf_token"],
    }


@router.post("/logout")
def logout(
    response: Response,
    session: Optional[Dict[str, Any]] = Depends(get_current_session),
) -> Dict[str, str]:
    if session:
        with db_session() as conn:
            conn.execute("UPDATE sessions SET revoked = 1 WHERE id = ?", (session["session_id"],))
    response.delete_cookie(SESSION_COOKIE_NAME, path="/")
    return {"message": "Signed out."}


@router.get("/me")
def me(session: Optional[Dict[str, Any]] = Depends(get_current_session)) -> Dict[str, Any]:
    if not session:
        return {"authenticated": False, "user": None}
    prefs = {"notifications": True, "expiry_warnings": True}
    try:
        prefs = json.loads(session.get("preferences_json") or "{}")
    except json.JSONDecodeError:
        pass
    return {
        "authenticated": True,
        "csrf_token": session["csrf_token"],
        "current_session_id": session["session_id"],
        "user": {
            "id": session["user_id"],
            "username": session["username"],
            "email": session["email"],
            "role": session["role"],
            "status": session["status"],
            "email_verified": bool(session["email_verified"]),
            "created_at": session["created_at"],
            "preferences": prefs,
        },
    }


@router.post("/verify-email")
def verify_email(payload: TokenInput) -> Dict[str, str]:
    t_hash = hash_token(payload.token.strip())
    with db_session() as conn:
        row = conn.execute(
            "SELECT * FROM email_verifications WHERE token_hash = ?", (t_hash,)
        ).fetchone()
        if not row or row["used"]:
            raise HTTPException(status_code=400, detail="Invalid or already used verification token.")
        exp = parse_iso(row["expires_at"])
        if not exp or exp <= datetime.now(timezone.utc):
            raise HTTPException(status_code=400, detail="Verification token has expired.")

        conn.execute("UPDATE email_verifications SET used = 1 WHERE id = ?", (row["id"],))
        conn.execute(
            "UPDATE users SET email_verified = 1, updated_at = ? WHERE id = ?",
            (utc_now_iso(), row["user_id"]),
        )
    return {"message": "Email address verified."}


@router.post("/resend-verification")
def resend_verification(
    request: Request,
    session: Dict[str, Any] = Depends(require_csrf),
) -> Dict[str, Any]:
    enforce_rate_limit(f"verify_resend:{session['user_id']}", max_requests=3, window_seconds=300)
    if session["email_verified"]:
        return {"message": "Email is already verified."}

    raw_verify = secrets.token_urlsafe(32)
    now = utc_now_iso()
    with db_session() as conn:
        conn.execute(
            """
            INSERT INTO email_verifications (user_id, token_hash, expires_at, used, created_at)
            VALUES (?, ?, ?, 0, ?)
            """,
            (session["user_id"], hash_token(raw_verify), future_iso(VERIFY_TOKEN_TTL_SECONDS), now),
        )
    verify_url = f"{APP_BASE_URL}/?verify_token={raw_verify}"
    sent = _send_email_if_configured(
        session["email"],
        "Verify your Evian Hub email",
        f"<p>Click to verify your email: <a href='{verify_url}'>Verify Email</a></p>",
    )
    res: Dict[str, Any] = {"message": "Verification instructions issued.", "email_sent": sent}
    if not IS_PRODUCTION and not sent:
        res["dev_verification_token"] = raw_verify
    return res


@router.post("/forgot-password")
def forgot_password(payload: ForgotPasswordInput, request: Request) -> Dict[str, Any]:
    ip = get_client_ip(request)
    enforce_rate_limit(f"forgot:{ip}", max_requests=5, window_seconds=300)
    email = payload.email.strip().lower()
    raw_reset: Optional[str] = None
    email_sent = False

    with db_session() as conn:
        user = conn.execute("SELECT id, email, username FROM users WHERE email = ?", (email,)).fetchone()
        if user:
            raw_reset = secrets.token_urlsafe(32)
            conn.execute(
                """
                INSERT INTO password_resets (user_id, token_hash, expires_at, used, created_at)
                VALUES (?, ?, ?, 0, ?)
                """,
                (user["id"], hash_token(raw_reset), future_iso(RESET_TOKEN_TTL_SECONDS), utc_now_iso()),
            )
            reset_url = f"{APP_BASE_URL}/?reset_token={raw_reset}"
            email_sent = _send_email_if_configured(
                user["email"],
                "Evian Hub Password Reset",
                f"<p>Hello {user['username']},</p><p>Reset your password here (expires in 30 minutes): <a href='{reset_url}'>Reset Password</a></p>",
            )

    resp: Dict[str, Any] = {
        "message": "If an account with that email exists, password reset instructions have been sent."
    }
    if not IS_PRODUCTION and raw_reset and not email_sent:
        resp["dev_reset_token"] = raw_reset
    return resp


@router.post("/reset-password")
def reset_password(payload: ResetPasswordInput) -> Dict[str, str]:
    t_hash = hash_token(payload.token.strip())
    with db_session() as conn:
        row = conn.execute("SELECT * FROM password_resets WHERE token_hash = ?", (t_hash,)).fetchone()
        if not row or row["used"]:
            raise HTTPException(status_code=400, detail="Invalid or already used reset token.")
        exp = parse_iso(row["expires_at"])
        if not exp or exp <= datetime.now(timezone.utc):
            raise HTTPException(status_code=400, detail="Reset token has expired.")

        new_hash = hash_password(payload.new_password)
        conn.execute("UPDATE password_resets SET used = 1 WHERE id = ?", (row["id"],))
        conn.execute(
            "UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?",
            (new_hash, utc_now_iso(), row["user_id"]),
        )
        conn.execute("UPDATE sessions SET revoked = 1 WHERE user_id = ?", (row["user_id"],))
    return {"message": "Password updated. Please sign in with your new password."}


@router.patch("/account")
def update_account(
    payload: UpdateAccountInput,
    session: Dict[str, Any] = Depends(require_csrf),
) -> Dict[str, Any]:
    with db_session() as conn:
        user = conn.execute("SELECT * FROM users WHERE id = ?", (session["user_id"],)).fetchone()
        new_username = user["username"]
        new_email = user["email"]
        email_verified = user["email_verified"]

        if payload.username is not None:
            candidate = payload.username.strip()
            if not USERNAME_RE.match(candidate):
                raise HTTPException(status_code=400, detail="Invalid username format.")
            conflict = conn.execute(
                "SELECT id FROM users WHERE username = ? AND id != ?", (candidate, user["id"])
            ).fetchone()
            if conflict:
                raise HTTPException(status_code=409, detail="Username is already taken.")
            new_username = candidate

        if payload.email is not None:
            candidate_email = payload.email.strip().lower()
            if not EMAIL_RE.match(candidate_email):
                raise HTTPException(status_code=400, detail="Invalid email format.")
            if candidate_email != user["email"].lower():
                conflict = conn.execute(
                    "SELECT id FROM users WHERE email = ? AND id != ?", (candidate_email, user["id"])
                ).fetchone()
                if conflict:
                    raise HTTPException(status_code=409, detail="Email is already in use.")
                new_email = candidate_email
                email_verified = 0

        try:
            prefs = json.loads(user["preferences_json"] or "{}")
        except json.JSONDecodeError:
            prefs = {}
        if payload.notifications is not None:
            prefs["notifications"] = payload.notifications
        if payload.expiry_warnings is not None:
            prefs["expiry_warnings"] = payload.expiry_warnings

        conn.execute(
            """
            UPDATE users
            SET username = ?, email = ?, email_verified = ?, preferences_json = ?, updated_at = ?
            WHERE id = ?
            """,
            (new_username, new_email, email_verified, json.dumps(prefs), utc_now_iso(), user["id"]),
        )
    return {
        "message": "Account details updated.",
        "username": new_username,
        "email": new_email,
        "email_verified": bool(email_verified),
        "preferences": prefs,
    }


@router.post("/change-password")
def change_password(
    payload: ChangePasswordInput,
    session: Dict[str, Any] = Depends(require_csrf),
) -> Dict[str, str]:
    with db_session() as conn:
        user = conn.execute("SELECT password_hash FROM users WHERE id = ?", (session["user_id"],)).fetchone()
        if not verify_password(payload.current_password, user["password_hash"]):
            raise HTTPException(status_code=400, detail="Current password is incorrect.")
        conn.execute(
            "UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?",
            (hash_password(payload.new_password), utc_now_iso(), session["user_id"]),
        )
        conn.execute(
            "UPDATE sessions SET revoked = 1 WHERE user_id = ? AND id != ?",
            (session["user_id"], session["session_id"]),
        )
    return {"message": "Password changed and other sessions signed out."}


@router.get("/sessions")
def list_sessions(session: Dict[str, Any] = Depends(require_user)) -> Dict[str, Any]:
    with db_session() as conn:
        rows = conn.execute(
            """
            SELECT id, user_agent, ip_address, created_at, last_seen_at, expires_at
            FROM sessions
            WHERE user_id = ? AND revoked = 0
            ORDER BY last_seen_at DESC
            """,
            (session["user_id"],),
        ).fetchall()
    return {
        "sessions": [
            {**dict(r), "is_current": r["id"] == session["session_id"]}
            for r in rows
        ]
    }


@router.delete("/sessions/{session_id}")
def revoke_session(
    session_id: int,
    session: Dict[str, Any] = Depends(require_csrf),
) -> Dict[str, str]:
    with db_session() as conn:
        row = conn.execute(
            "SELECT id FROM sessions WHERE id = ? AND user_id = ?",
            (session_id, session["user_id"]),
        ).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Session not found.")
        conn.execute("UPDATE sessions SET revoked = 1 WHERE id = ?", (session_id,))
    return {"message": "Session revoked."}


@router.post("/bootstrap-admin", status_code=status.HTTP_201_CREATED)
def bootstrap_admin(payload: BootstrapAdminInput, request: Request, response: Response) -> Dict[str, Any]:
    username = payload.username.strip()
    email = payload.email.strip().lower()
    if not USERNAME_RE.match(username) or not EMAIL_RE.match(email):
        raise HTTPException(status_code=400, detail="Invalid username or email format.")

    with db_session() as conn:
        admin_count = conn.execute("SELECT COUNT(*) FROM users WHERE role = 'admin'").fetchone()[0]
        if admin_count > 0:
            raise HTTPException(status_code=403, detail="An administrator account already exists.")
        if ADMIN_BOOTSTRAP_TOKEN and payload.bootstrap_token != ADMIN_BOOTSTRAP_TOKEN:
            raise HTTPException(status_code=403, detail="Invalid bootstrap token.")

        conflict = conn.execute(
            "SELECT id FROM users WHERE username = ? OR email = ?", (username, email)
        ).fetchone()
        if conflict:
            raise HTTPException(status_code=409, detail="Username or email already exists.")

        now = utc_now_iso()
        cur = conn.execute(
            """
            INSERT INTO users (username, email, password_hash, role, status, email_verified, created_at, updated_at, last_login_at)
            VALUES (?, ?, ?, 'admin', 'active', 1, ?, ?, ?)
            """,
            (username, email, hash_password(payload.password), now, now, now),
        )
        admin_id = cur.lastrowid

    record_audit_log(admin_id, username, "ADMIN_BOOTSTRAP", "user", str(admin_id), "Initial admin account created", get_client_ip(request))
    sess = create_session(admin_id, request)
    response.set_cookie(value=sess["raw_token"], **cookie_params())
    return {
        "message": "Administrator account created.",
        "user": {"id": admin_id, "username": username, "email": email, "role": "admin"},
        "csrf_token": sess["csrf_token"],
    }
