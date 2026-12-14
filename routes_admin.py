import json
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, Field

from database import db_session, utc_now_iso
from routes_keys import refresh_expired_keys
from security import (
    future_iso,
    generate_script_key,
    get_client_ip,
    hash_script_key,
    mask_key,
    parse_iso,
    record_audit_log,
    require_admin,
    require_admin_csrf,
)

router = APIRouter(prefix="/api/admin", tags=["admin"])


# ---------- Schemas ----------

class UserActionInput(BaseModel):
    status: Optional[str] = Field(default=None, pattern="^(active|suspended|banned)$")
    role: Optional[str] = Field(default=None, pattern="^(user|moderator|admin)$")
    reason: Optional[str] = Field(default="", max_length=250)


class AdminGenerateKeysInput(BaseModel):
    count: int = Field(default=1, ge=1, le=100)
    key_type: str = Field(default="temporary", pattern="^(temporary|permanent|single_use|reusable)$")
    expires_in_hours: Optional[int] = Field(default=24, ge=1, le=87600)
    max_activations: int = Field(default=1, ge=0, le=10000)
    max_devices: int = Field(default=1, ge=1, le=100)
    is_account_bound: bool = True
    assign_username: Optional[str] = Field(default=None, max_length=32)
    note: str = Field(default="", max_length=200)


class AdminExtendKeyInput(BaseModel):
    add_hours: int = Field(..., ge=1, le=87600)


class AdminAssignKeyInput(BaseModel):
    username: Optional[str] = Field(default=None, max_length=32)


class AdminRevokeKeyInput(BaseModel):
    reason: str = Field(default="Revoked by administrator", max_length=200)


class ScriptReleaseInput(BaseModel):
    version: str = Field(..., min_length=1, max_length=32)
    title: str = Field(..., min_length=2, max_length=120)
    release_notes: str = Field(default="", max_length=5000)
    loader_instructions: str = Field(default="", max_length=5000)
    script_payload_info: str = Field(default="", max_length=2000)
    set_current: bool = True
    is_available: bool = True


class ScriptReleaseUpdateInput(BaseModel):
    title: Optional[str] = Field(default=None, max_length=120)
    release_notes: Optional[str] = Field(default=None, max_length=5000)
    loader_instructions: Optional[str] = Field(default=None, max_length=5000)
    is_available: Optional[bool] = None
    is_current: Optional[bool] = None


class ChangelogInput(BaseModel):
    version: str = Field(..., min_length=1, max_length=32)
    release_date: str = Field(..., min_length=4, max_length=32)
    title: str = Field(..., min_length=2, max_length=140)
    new_features: List[str] = Field(default_factory=list)
    improvements: List[str] = Field(default_factory=list)
    bug_fixes: List[str] = Field(default_factory=list)
    notice: str = Field(default="", max_length=500)
    is_published: bool = True


class FeatureInput(BaseModel):
    category: str = Field(..., min_length=2, max_length=60)
    title: str = Field(..., min_length=2, max_length=100)
    description: str = Field(..., min_length=4, max_length=1000)
    status_label: str = Field(default="Confirmed", max_length=40)
    sort_order: int = 0
    is_published: bool = True


class DocInput(BaseModel):
    slug: str = Field(..., min_length=2, max_length=80)
    category: str = Field(..., min_length=2, max_length=60)
    title: str = Field(..., min_length=2, max_length=120)
    content: str = Field(..., min_length=4, max_length=10000)
    sort_order: int = 0
    is_published: bool = True


class FaqInput(BaseModel):
    question: str = Field(..., min_length=4, max_length=240)
    answer: str = Field(..., min_length=4, max_length=2000)
    sort_order: int = 0
    is_published: bool = True


class AnnouncementInput(BaseModel):
    title: str = Field(..., min_length=2, max_length=140)
    body: str = Field(..., min_length=4, max_length=3000)
    severity: str = Field(default="info", pattern="^(info|update|warning|maintenance)$")
    is_pinned: bool = False
    is_published: bool = True


class IncidentInput(BaseModel):
    title: str = Field(..., min_length=2, max_length=140)
    description: str = Field(..., min_length=4, max_length=2000)
    component: str = Field(default="platform", max_length=60)
    status: str = Field(default="investigating", pattern="^(investigating|identified|monitoring|resolved|scheduled)$")


class AdminTicketUpdateInput(BaseModel):
    status: Optional[str] = Field(default=None, pattern="^(open|in_progress|resolved|closed)$")
    priority: Optional[str] = Field(default=None, pattern="^(low|normal|high)$")
    reply_message: Optional[str] = Field(default=None, max_length=3000)


class SiteSettingsInput(BaseModel):
    settings: Dict[str, str]


# ---------- Overview & Analytics ----------

@router.get("/overview")
def admin_overview(session: Dict[str, Any] = Depends(require_admin)) -> Dict[str, Any]:
    seven_days_ago = (datetime.now(timezone.utc) - timedelta(days=7)).strftime("%Y-%m-%dT%H:%M:%SZ")
    with db_session() as conn:
        refresh_expired_keys(conn)
        total_users = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        active_users = conn.execute("SELECT COUNT(*) FROM users WHERE status = 'active'").fetchone()[0]
        new_registrations = conn.execute(
            "SELECT COUNT(*) FROM users WHERE created_at >= ?", (seven_days_ago,)
        ).fetchone()[0]

        active_keys = conn.execute("SELECT COUNT(*) FROM script_keys WHERE status = 'active'").fetchone()[0]
        expired_keys = conn.execute("SELECT COUNT(*) FROM script_keys WHERE status = 'expired'").fetchone()[0]
        revoked_keys = conn.execute("SELECT COUNT(*) FROM script_keys WHERE status = 'revoked'").fetchone()[0]
        depleted_keys = conn.execute("SELECT COUNT(*) FROM script_keys WHERE status = 'depleted'").fetchone()[0]
        total_validations = conn.execute("SELECT COUNT(*) FROM key_validations").fetchone()[0]
        open_tickets = conn.execute(
            "SELECT COUNT(*) FROM support_tickets WHERE status IN ('open', 'in_progress')"
        ).fetchone()[0]

        reg_series = [
            dict(r)
            for r in conn.execute(
                """
                SELECT substr(created_at, 1, 10) AS day, COUNT(*) AS count
                FROM users
                GROUP BY substr(created_at, 1, 10)
                ORDER BY day DESC LIMIT 14
                """
            ).fetchall()
        ][::-1]

        val_series = [
            dict(r)
            for r in conn.execute(
                """
                SELECT substr(created_at, 1, 10) AS day,
                       SUM(CASE WHEN outcome = 'success' THEN 1 ELSE 0 END) AS success_count,
                       SUM(CASE WHEN outcome = 'failed' THEN 1 ELSE 0 END) AS failed_count
                FROM key_validations
                GROUP BY substr(created_at, 1, 10)
                ORDER BY day DESC LIMIT 14
                """
            ).fetchall()
        ][::-1]

        ticket_cats = [
            dict(r)
            for r in conn.execute(
                "SELECT category, COUNT(*) AS count FROM support_tickets GROUP BY category"
            ).fetchall()
        ]

        recent_audit = [
            dict(r)
            for r in conn.execute(
                "SELECT * FROM audit_logs ORDER BY created_at DESC LIMIT 10"
            ).fetchall()
        ]

    return {
        "stats": {
            "total_users": total_users,
            "active_users": active_users,
            "new_registrations_7d": new_registrations,
            "active_keys": active_keys,
            "expired_keys": expired_keys,
            "revoked_keys": revoked_keys,
            "depleted_keys": depleted_keys,
            "total_validations": total_validations,
            "open_tickets": open_tickets,
        },
        "charts": {
            "registrations_by_day": reg_series,
            "validations_by_day": val_series,
            "ticket_categories": ticket_cats,
        },
        "recent_activity": recent_audit,
    }


# ---------- User Management ----------

@router.get("/users")
def list_users(
    q: Optional[str] = Query(default=None, max_length=80),
    status_filter: Optional[str] = Query(default=None, alias="status"),
    role_filter: Optional[str] = Query(default=None, alias="role"),
    session: Dict[str, Any] = Depends(require_admin),
) -> Dict[str, Any]:
    clauses = ["1=1"]
    params: List[Any] = []
    if q and q.strip():
        like = f"%{q.strip()}%"
        clauses.append("(username LIKE ? OR email LIKE ?)")
        params.extend([like, like])
    if status_filter in ("active", "suspended", "banned"):
        clauses.append("status = ?")
        params.append(status_filter)
    if role_filter in ("user", "moderator", "admin"):
        clauses.append("role = ?")
        params.append(role_filter)

    sql = f"""
        SELECT id, username, email, role, status, email_verified, created_at, last_login_at
        FROM users
        WHERE {' AND '.join(clauses)}
        ORDER BY created_at DESC
        LIMIT 200
    """
    with db_session() as conn:
        rows = [dict(r) for r in conn.execute(sql, params).fetchall()]
    return {"users": rows}


@router.get("/users/{user_id}")
def get_user_detail(user_id: int, session: Dict[str, Any] = Depends(require_admin)) -> Dict[str, Any]:
    with db_session() as conn:
        refresh_expired_keys(conn)
        user = conn.execute(
            "SELECT id, username, email, role, status, email_verified, created_at, updated_at, last_login_at FROM users WHERE id = ?",
            (user_id,),
        ).fetchone()
        if not user:
            raise HTTPException(status_code=404, detail="User not found.")
        keys = [
            dict(k)
            for k in conn.execute(
                "SELECT id, key_prefix, key_display, key_type, status, max_activations, activation_count, expires_at, created_at FROM script_keys WHERE user_id = ? ORDER BY created_at DESC",
                (user_id,),
            ).fetchall()
        ]
    return {"user": dict(user), "keys": keys}


@router.patch("/users/{user_id}")
def update_user_admin(
    user_id: int,
    payload: UserActionInput,
    request: Request,
    session: Dict[str, Any] = Depends(require_admin_csrf),
) -> Dict[str, str]:
    if user_id == session["user_id"] and (payload.status in ("suspended", "banned") or (payload.role and payload.role != "admin")):
        raise HTTPException(status_code=400, detail="You cannot suspend, ban, or demote your own admin account.")

    with db_session() as conn:
        user = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        if not user:
            raise HTTPException(status_code=404, detail="User not found.")

        new_status = payload.status or user["status"]
        new_role = payload.role or user["role"]
        conn.execute(
            "UPDATE users SET status = ?, role = ?, updated_at = ? WHERE id = ?",
            (new_status, new_role, utc_now_iso(), user_id),
        )
        if new_status != "active":
            conn.execute("UPDATE sessions SET revoked = 1 WHERE user_id = ?", (user_id,))

    details = f"status={new_status}, role={new_role}" + (f", reason={payload.reason}" if payload.reason else "")
    record_audit_log(session["user_id"], session["username"], "USER_UPDATED", "user", str(user_id), details, get_client_ip(request))
    return {"message": "User updated."}


# ---------- Key Management ----------

@router.get("/keys")
def list_keys_admin(
    q: Optional[str] = Query(default=None, max_length=80),
    status_filter: Optional[str] = Query(default=None, alias="status"),
    session: Dict[str, Any] = Depends(require_admin),
) -> Dict[str, Any]:
    clauses = ["1=1"]
    params: List[Any] = []
    if q and q.strip():
        like = f"%{q.strip()}%"
        clauses.append("(sk.key_prefix LIKE ? OR sk.note LIKE ? OR u.username LIKE ?)")
        params.extend([like, like, like])
    if status_filter in ("active", "expired", "revoked", "depleted"):
        clauses.append("sk.status = ?")
        params.append(status_filter)

    sql = f"""
        SELECT sk.id, sk.key_prefix, sk.key_display, sk.user_id, u.username,
               sk.key_type, sk.status, sk.is_account_bound, sk.max_activations,
               sk.activation_count, sk.max_devices, sk.note, sk.expires_at,
               sk.revoked_at, sk.revoked_reason, sk.last_used_at, sk.created_at
        FROM script_keys sk
        LEFT JOIN users u ON u.id = sk.user_id
        WHERE {' AND '.join(clauses)}
        ORDER BY sk.created_at DESC
        LIMIT 250
    """
    with db_session() as conn:
        refresh_expired_keys(conn)
        rows = [dict(r) for r in conn.execute(sql, params).fetchall()]
    return {"keys": rows}


@router.post("/keys/generate", status_code=status.HTTP_201_CREATED)
def admin_generate_keys(
    payload: AdminGenerateKeysInput,
    request: Request,
    session: Dict[str, Any] = Depends(require_admin_csrf),
) -> Dict[str, Any]:
    now = utc_now_iso()
    expires_at: Optional[str] = None
    if payload.key_type != "permanent" and payload.expires_in_hours:
        expires_at = future_iso(payload.expires_in_hours * 3600)

    max_act = 1 if payload.key_type == "single_use" else payload.max_activations
    generated_keys: List[Dict[str, Any]] = []

    with db_session() as conn:
        target_user_id: Optional[int] = None
        if payload.assign_username and payload.assign_username.strip():
            u = conn.execute("SELECT id FROM users WHERE username = ?", (payload.assign_username.strip(),)).fetchone()
            if not u:
                raise HTTPException(status_code=404, detail="Target username not found.")
            target_user_id = u["id"]

        for _ in range(payload.count):
            raw_key = generate_script_key()
            cur = conn.execute(
                """
                INSERT INTO script_keys (
                    key_hash, key_prefix, key_display, user_id, created_by,
                    key_type, status, is_account_bound, max_activations, activation_count,
                    max_devices, note, expires_at, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, 'active', ?, ?, 0, ?, ?, ?, ?)
                """,
                (
                    hash_script_key(raw_key),
                    raw_key[:10],
                    mask_key(raw_key),
                    target_user_id,
                    session["user_id"],
                    payload.key_type,
                    1 if payload.is_account_bound else 0,
                    max_act,
                    payload.max_devices,
                    payload.note.strip(),
                    expires_at,
                    now,
                ),
            )
            generated_keys.append({
                "id": cur.lastrowid,
                "key": raw_key,
                "key_prefix": raw_key[:10],
                "key_type": payload.key_type,
                "expires_at": expires_at,
            })

    record_audit_log(
        session["user_id"],
        session["username"],
        "KEYS_GENERATED",
        "script_key",
        str(len(generated_keys)),
        f"count={payload.count}, type={payload.key_type}, note={payload.note}",
        get_client_ip(request),
    )
    return {"message": f"Generated {len(generated_keys)} key(s).", "keys": generated_keys}


@router.post("/keys/{key_id}/revoke")
def admin_revoke_key(
    key_id: int,
    payload: AdminRevokeKeyInput,
    request: Request,
    session: Dict[str, Any] = Depends(require_admin_csrf),
) -> Dict[str, str]:
    with db_session() as conn:
        row = conn.execute("SELECT id, key_prefix FROM script_keys WHERE id = ?", (key_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Key not found.")
        conn.execute(
            "UPDATE script_keys SET status = 'revoked', revoked_at = ?, revoked_reason = ? WHERE id = ?",
            (utc_now_iso(), payload.reason.strip(), key_id),
        )
    record_audit_log(session["user_id"], session["username"], "KEY_REVOKED", "script_key", str(key_id), payload.reason, get_client_ip(request))
    return {"message": "Key revoked."}


@router.post("/keys/{key_id}/extend")
def admin_extend_key(
    key_id: int,
    payload: AdminExtendKeyInput,
    request: Request,
    session: Dict[str, Any] = Depends(require_admin_csrf),
) -> Dict[str, Any]:
    with db_session() as conn:
        row = conn.execute("SELECT * FROM script_keys WHERE id = ?", (key_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Key not found.")
        base = parse_iso(row["expires_at"])
        now_dt = datetime.now(timezone.utc)
        start_from = base if (base and base > now_dt) else now_dt
        new_exp = (start_from + timedelta(hours=payload.add_hours)).strftime("%Y-%m-%dT%H:%M:%SZ")
        new_status = "active" if row["status"] == "expired" else row["status"]
        conn.execute(
            "UPDATE script_keys SET expires_at = ?, status = ? WHERE id = ?",
            (new_exp, new_status, key_id),
        )
    record_audit_log(session["user_id"], session["username"], "KEY_EXTENDED", "script_key", str(key_id), f"+{payload.add_hours}h", get_client_ip(request))
    return {"message": "Key expiration extended.", "expires_at": new_exp}


@router.post("/keys/{key_id}/reset-activations")
def admin_reset_activations(
    key_id: int,
    request: Request,
    session: Dict[str, Any] = Depends(require_admin_csrf),
) -> Dict[str, str]:
    with db_session() as conn:
        row = conn.execute("SELECT id, status FROM script_keys WHERE id = ?", (key_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Key not found.")
        new_status = "active" if row["status"] == "depleted" else row["status"]
        conn.execute(
            "UPDATE script_keys SET activation_count = 0, status = ? WHERE id = ?",
            (new_status, key_id),
        )
    record_audit_log(session["user_id"], session["username"], "KEY_ACTIVATIONS_RESET", "script_key", str(key_id), "", get_client_ip(request))
    return {"message": "Activation count reset."}


@router.post("/keys/{key_id}/assign")
def admin_assign_key(
    key_id: int,
    payload: AdminAssignKeyInput,
    request: Request,
    session: Dict[str, Any] = Depends(require_admin_csrf),
) -> Dict[str, str]:
    with db_session() as conn:
        row = conn.execute("SELECT id FROM script_keys WHERE id = ?", (key_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Key not found.")
        target_id: Optional[int] = None
        if payload.username and payload.username.strip():
            u = conn.execute("SELECT id FROM users WHERE username = ?", (payload.username.strip(),)).fetchone()
            if not u:
                raise HTTPException(status_code=404, detail="User not found.")
            target_id = u["id"]
        conn.execute("UPDATE script_keys SET user_id = ? WHERE id = ?", (target_id, key_id))
    record_audit_log(session["user_id"], session["username"], "KEY_ASSIGNED", "script_key", str(key_id), f"username={payload.username}", get_client_ip(request))
    return {"message": "Key assignment updated."}


@router.get("/keys/{key_id}/history")
def admin_key_history(key_id: int, session: Dict[str, Any] = Depends(require_admin)) -> Dict[str, Any]:
    with db_session() as conn:
        rows = [
            dict(r)
            for r in conn.execute(
                "SELECT * FROM key_validations WHERE key_id = ? ORDER BY created_at DESC LIMIT 100",
                (key_id,),
            ).fetchall()
        ]
    return {"validations": rows}


# ---------- Script Releases ----------

@router.get("/scripts")
def admin_list_scripts(session: Dict[str, Any] = Depends(require_admin)) -> Dict[str, Any]:
    with db_session() as conn:
        rows = [dict(r) for r in conn.execute("SELECT * FROM script_releases ORDER BY created_at DESC").fetchall()]
    return {"releases": rows}


@router.post("/scripts", status_code=status.HTTP_201_CREATED)
def admin_create_script_release(
    payload: ScriptReleaseInput,
    request: Request,
    session: Dict[str, Any] = Depends(require_admin_csrf),
) -> Dict[str, Any]:
    now = utc_now_iso()
    with db_session() as conn:
        exists = conn.execute("SELECT id FROM script_releases WHERE version = ?", (payload.version.strip(),)).fetchone()
        if exists:
            raise HTTPException(status_code=409, detail="This script version already exists.")
        if payload.set_current:
            conn.execute("UPDATE script_releases SET is_current = 0")
        cur = conn.execute(
            """
            INSERT INTO script_releases (version, title, release_notes, loader_instructions, script_payload_info, is_current, is_available, created_by, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                payload.version.strip(),
                payload.title.strip(),
                payload.release_notes.strip(),
                payload.loader_instructions.strip(),
                payload.script_payload_info.strip(),
                1 if payload.set_current else 0,
                1 if payload.is_available else 0,
                session["user_id"],
                now,
            ),
        )
        rel_id = cur.lastrowid
    record_audit_log(session["user_id"], session["username"], "SCRIPT_RELEASE_PUBLISHED", "script_release", str(rel_id), f"version={payload.version}", get_client_ip(request))
    return {"message": "Script release published.", "id": rel_id}


@router.patch("/scripts/{release_id}")
def admin_update_script_release(
    release_id: int,
    payload: ScriptReleaseUpdateInput,
    request: Request,
    session: Dict[str, Any] = Depends(require_admin_csrf),
) -> Dict[str, str]:
    with db_session() as conn:
        row = conn.execute("SELECT * FROM script_releases WHERE id = ?", (release_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Script release not found.")
        if payload.is_current:
            conn.execute("UPDATE script_releases SET is_current = 0")
        conn.execute(
            """
            UPDATE script_releases
            SET title = ?, release_notes = ?, loader_instructions = ?, is_available = ?, is_current = ?
            WHERE id = ?
            """,
            (
                payload.title if payload.title is not None else row["title"],
                payload.release_notes if payload.release_notes is not None else row["release_notes"],
                payload.loader_instructions if payload.loader_instructions is not None else row["loader_instructions"],
                (1 if payload.is_available else 0) if payload.is_available is not None else row["is_available"],
                (1 if payload.is_current else 0) if payload.is_current is not None else row["is_current"],
                release_id,
            ),
        )
    record_audit_log(session["user_id"], session["username"], "SCRIPT_RELEASE_UPDATED", "script_release", str(release_id), f"version={row['version']}", get_client_ip(request))
    return {"message": "Script release updated."}


# ---------- CMS: Changelogs, Features, Docs, FAQs, Announcements, Incidents ----------

@router.get("/cms")
def admin_get_all_cms(session: Dict[str, Any] = Depends(require_admin)) -> Dict[str, Any]:
    with db_session() as conn:
        changelogs = []
        for c in conn.execute("SELECT * FROM changelogs ORDER BY release_date DESC, id DESC").fetchall():
            item = dict(c)
            for f in ("new_features", "improvements", "bug_fixes"):
                try:
                    item[f] = json.loads(item[f] or "[]")
                except json.JSONDecodeError:
                    item[f] = []
            changelogs.append(item)
        features = [dict(r) for r in conn.execute("SELECT * FROM features ORDER BY sort_order ASC, id ASC").fetchall()]
        docs = [dict(r) for r in conn.execute("SELECT * FROM docs ORDER BY sort_order ASC, id ASC").fetchall()]
        faqs = [dict(r) for r in conn.execute("SELECT * FROM faqs ORDER BY sort_order ASC, id ASC").fetchall()]
        announcements = [dict(r) for r in conn.execute("SELECT * FROM announcements ORDER BY created_at DESC").fetchall()]
        incidents = [dict(r) for r in conn.execute("SELECT * FROM incidents ORDER BY updated_at DESC").fetchall()]
    return {
        "changelogs": changelogs,
        "features": features,
        "docs": docs,
        "faqs": faqs,
        "announcements": announcements,
        "incidents": incidents,
    }


@router.post("/changelogs", status_code=status.HTTP_201_CREATED)
def admin_create_changelog(payload: ChangelogInput, request: Request, session: Dict[str, Any] = Depends(require_admin_csrf)) -> Dict[str, Any]:
    now = utc_now_iso()
    with db_session() as conn:
        cur = conn.execute(
            """
            INSERT INTO changelogs (version, release_date, title, new_features, improvements, bug_fixes, notice, is_published, created_by, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                payload.version,
                payload.release_date,
                payload.title,
                json.dumps(payload.new_features),
                json.dumps(payload.improvements),
                json.dumps(payload.bug_fixes),
                payload.notice,
                1 if payload.is_published else 0,
                session["user_id"],
                now,
                now,
            ),
        )
        cid = cur.lastrowid
    record_audit_log(session["user_id"], session["username"], "CHANGELOG_CREATED", "changelog", str(cid), payload.version, get_client_ip(request))
    return {"message": "Changelog published.", "id": cid}


@router.delete("/changelogs/{cid}")
def admin_delete_changelog(cid: int, request: Request, session: Dict[str, Any] = Depends(require_admin_csrf)) -> Dict[str, str]:
    with db_session() as conn:
        conn.execute("DELETE FROM changelogs WHERE id = ?", (cid,))
    record_audit_log(session["user_id"], session["username"], "CHANGELOG_DELETED", "changelog", str(cid), "", get_client_ip(request))
    return {"message": "Changelog deleted."}


@router.post("/features", status_code=status.HTTP_201_CREATED)
def admin_create_feature(payload: FeatureInput, request: Request, session: Dict[str, Any] = Depends(require_admin_csrf)) -> Dict[str, Any]:
    with db_session() as conn:
        cur = conn.execute(
            "INSERT INTO features (category, title, description, status_label, sort_order, is_published, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (payload.category, payload.title, payload.description, payload.status_label, payload.sort_order, 1 if payload.is_published else 0, utc_now_iso()),
        )
        fid = cur.lastrowid
    record_audit_log(session["user_id"], session["username"], "FEATURE_CREATED", "feature", str(fid), payload.title, get_client_ip(request))
    return {"message": "Feature created.", "id": fid}


@router.delete("/features/{fid}")
def admin_delete_feature(fid: int, request: Request, session: Dict[str, Any] = Depends(require_admin_csrf)) -> Dict[str, str]:
    with db_session() as conn:
        conn.execute("DELETE FROM features WHERE id = ?", (fid,))
    record_audit_log(session["user_id"], session["username"], "FEATURE_DELETED", "feature", str(fid), "", get_client_ip(request))
    return {"message": "Feature removed."}


@router.post("/docs", status_code=status.HTTP_201_CREATED)
def admin_create_doc(payload: DocInput, request: Request, session: Dict[str, Any] = Depends(require_admin_csrf)) -> Dict[str, Any]:
    with db_session() as conn:
        cur = conn.execute(
            "INSERT INTO docs (slug, category, title, content, sort_order, is_published, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (payload.slug, payload.category, payload.title, payload.content, payload.sort_order, 1 if payload.is_published else 0, utc_now_iso()),
        )
        did = cur.lastrowid
    record_audit_log(session["user_id"], session["username"], "DOC_CREATED", "doc", str(did), payload.title, get_client_ip(request))
    return {"message": "Documentation page created.", "id": did}


@router.delete("/docs/{did}")
def admin_delete_doc(did: int, request: Request, session: Dict[str, Any] = Depends(require_admin_csrf)) -> Dict[str, str]:
    with db_session() as conn:
        conn.execute("DELETE FROM docs WHERE id = ?", (did,))
    record_audit_log(session["user_id"], session["username"], "DOC_DELETED", "doc", str(did), "", get_client_ip(request))
    return {"message": "Documentation page removed."}


@router.post("/faqs", status_code=status.HTTP_201_CREATED)
def admin_create_faq(payload: FaqInput, request: Request, session: Dict[str, Any] = Depends(require_admin_csrf)) -> Dict[str, Any]:
    with db_session() as conn:
        cur = conn.execute(
            "INSERT INTO faqs (question, answer, sort_order, is_published, updated_at) VALUES (?, ?, ?, ?, ?)",
            (payload.question, payload.answer, payload.sort_order, 1 if payload.is_published else 0, utc_now_iso()),
        )
        fid = cur.lastrowid
    record_audit_log(session["user_id"], session["username"], "FAQ_CREATED", "faq", str(fid), payload.question[:60], get_client_ip(request))
    return {"message": "FAQ added.", "id": fid}


@router.delete("/faqs/{fid}")
def admin_delete_faq(fid: int, request: Request, session: Dict[str, Any] = Depends(require_admin_csrf)) -> Dict[str, str]:
    with db_session() as conn:
        conn.execute("DELETE FROM faqs WHERE id = ?", (fid,))
    record_audit_log(session["user_id"], session["username"], "FAQ_DELETED", "faq", str(fid), "", get_client_ip(request))
    return {"message": "FAQ removed."}


@router.post("/announcements", status_code=status.HTTP_201_CREATED)
def admin_create_announcement(payload: AnnouncementInput, request: Request, session: Dict[str, Any] = Depends(require_admin_csrf)) -> Dict[str, Any]:
    with db_session() as conn:
        cur = conn.execute(
            "INSERT INTO announcements (title, body, severity, is_pinned, is_published, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (payload.title, payload.body, payload.severity, 1 if payload.is_pinned else 0, 1 if payload.is_published else 0, session["user_id"], utc_now_iso()),
        )
        aid = cur.lastrowid
    record_audit_log(session["user_id"], session["username"], "ANNOUNCEMENT_PUBLISHED", "announcement", str(aid), payload.title, get_client_ip(request))
    return {"message": "Announcement published.", "id": aid}


@router.delete("/announcements/{aid}")
def admin_delete_announcement(aid: int, request: Request, session: Dict[str, Any] = Depends(require_admin_csrf)) -> Dict[str, str]:
    with db_session() as conn:
        conn.execute("DELETE FROM announcements WHERE id = ?", (aid,))
    record_audit_log(session["user_id"], session["username"], "ANNOUNCEMENT_DELETED", "announcement", str(aid), "", get_client_ip(request))
    return {"message": "Announcement deleted."}


@router.post("/incidents", status_code=status.HTTP_201_CREATED)
def admin_create_incident(payload: IncidentInput, request: Request, session: Dict[str, Any] = Depends(require_admin_csrf)) -> Dict[str, Any]:
    now = utc_now_iso()
    with db_session() as conn:
        cur = conn.execute(
            "INSERT INTO incidents (title, description, component, status, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)",
            (payload.title, payload.description, payload.component, payload.status, now, now),
        )
        iid = cur.lastrowid
    record_audit_log(session["user_id"], session["username"], "INCIDENT_CREATED", "incident", str(iid), payload.title, get_client_ip(request))
    return {"message": "Incident recorded.", "id": iid}


@router.patch("/incidents/{iid}")
def admin_resolve_incident(iid: int, status_val: str = Query(alias="status", pattern="^(investigating|identified|monitoring|resolved|scheduled)$"), session: Dict[str, Any] = Depends(require_admin_csrf)) -> Dict[str, str]:
    with db_session() as conn:
        conn.execute("UPDATE incidents SET status = ?, updated_at = ? WHERE id = ?", (status_val, utc_now_iso(), iid))
    return {"message": "Incident updated."}


# ---------- Support Tickets ----------

@router.get("/tickets")
def admin_list_tickets(
    status_filter: Optional[str] = Query(default=None, alias="status"),
    session: Dict[str, Any] = Depends(require_admin),
) -> Dict[str, Any]:
    where = "WHERE st.status = ?" if status_filter in ("open", "in_progress", "resolved", "closed") else ""
    params = [status_filter] if where else []
    with db_session() as conn:
        tickets = [
            dict(t)
            for t in conn.execute(
                f"""
                SELECT st.*, u.username, u.email
                FROM support_tickets st
                JOIN users u ON u.id = st.user_id
                {where}
                ORDER BY st.updated_at DESC
                LIMIT 200
                """,
                params,
            ).fetchall()
        ]
        for t in tickets:
            t["replies"] = [
                dict(r)
                for r in conn.execute(
                    """
                    SELECT tr.id, tr.is_staff, tr.message, tr.created_at, u.username
                    FROM ticket_replies tr
                    JOIN users u ON u.id = tr.user_id
                    WHERE tr.ticket_id = ?
                    ORDER BY tr.created_at ASC
                    """,
                    (t["id"],),
                ).fetchall()
            ]
    return {"tickets": tickets}


@router.patch("/tickets/{ticket_id}")
def admin_update_ticket(
    ticket_id: int,
    payload: AdminTicketUpdateInput,
    request: Request,
    session: Dict[str, Any] = Depends(require_admin_csrf),
) -> Dict[str, str]:
    now = utc_now_iso()
    with db_session() as conn:
        t = conn.execute("SELECT * FROM support_tickets WHERE id = ?", (ticket_id,)).fetchone()
        if not t:
            raise HTTPException(status_code=404, detail="Ticket not found.")
        new_status = payload.status or t["status"]
        new_priority = payload.priority or t["priority"]
        conn.execute(
            "UPDATE support_tickets SET status = ?, priority = ?, updated_at = ? WHERE id = ?",
            (new_status, new_priority, now, ticket_id),
        )
        if payload.reply_message and payload.reply_message.strip():
            conn.execute(
                "INSERT INTO ticket_replies (ticket_id, user_id, is_staff, message, created_at) VALUES (?, ?, 1, ?, ?)",
                (ticket_id, session["user_id"], payload.reply_message.strip(), now),
            )
    record_audit_log(session["user_id"], session["username"], "TICKET_UPDATED", "support_ticket", str(ticket_id), f"status={new_status}", get_client_ip(request))
    return {"message": "Ticket updated."}


# ---------- Site Settings & Audit Logs ----------

@router.get("/settings")
def admin_get_settings(session: Dict[str, Any] = Depends(require_admin)) -> Dict[str, Any]:
    with db_session() as conn:
        rows = conn.execute("SELECT key, value, updated_at FROM site_settings").fetchall()
    return {"settings": {r["key"]: r["value"] for r in rows}}


@router.put("/settings")
def admin_update_settings(
    payload: SiteSettingsInput,
    request: Request,
    session: Dict[str, Any] = Depends(require_admin_csrf),
) -> Dict[str, str]:
    allowed_keys = {
        "site_name",
        "site_tagline",
        "maintenance_mode",
        "maintenance_message",
        "allow_registration",
        "allow_self_key_gen",
        "default_key_hours",
        "discord_invite_url",
        "script_service_enabled",
        "linkvertise_url",
    }
    now = utc_now_iso()
    updated = []
    with db_session() as conn:
        for k, v in payload.settings.items():
            if k in allowed_keys:
                conn.execute(
                    "INSERT INTO site_settings (key, value, updated_at) VALUES (?, ?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
                    (k, str(v)[:500], now),
                )
                updated.append(k)
    record_audit_log(session["user_id"], session["username"], "SETTINGS_UPDATED", "site_settings", ",".join(updated), "", get_client_ip(request))
    return {"message": "Settings saved."}


@router.get("/audit-logs")
def admin_audit_logs(
    q: Optional[str] = Query(default=None, max_length=80),
    action: Optional[str] = Query(default=None, max_length=60),
    session: Dict[str, Any] = Depends(require_admin),
) -> Dict[str, Any]:
    clauses = ["1=1"]
    params: List[Any] = []
    if q and q.strip():
        like = f"%{q.strip()}%"
        clauses.append("(actor_username LIKE ? OR action LIKE ? OR details LIKE ? OR target_id LIKE ?)")
        params.extend([like, like, like, like])
    if action and action.strip():
        clauses.append("action = ?")
        params.append(action.strip())

    with db_session() as conn:
        rows = [
            dict(r)
            for r in conn.execute(
                f"SELECT * FROM audit_logs WHERE {' AND '.join(clauses)} ORDER BY created_at DESC LIMIT 200",
                params,
            ).fetchall()
        ]
    return {"logs": rows}
