import json
import time
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field

from database import db_session, utc_now_iso
from routes_keys import refresh_expired_keys
from security import enforce_rate_limit, require_csrf, require_user

router = APIRouter(tags=["public"])


class CreateTicketInput(BaseModel):
    category: str = Field(default="general", pattern="^(general|bug|key_issue|account|other)$")
    subject: str = Field(..., min_length=4, max_length=140)
    description: str = Field(..., min_length=10, max_length=4000)
    priority: str = Field(default="normal", pattern="^(low|normal|high)$")


class TicketReplyInput(BaseModel):
    message: str = Field(..., min_length=2, max_length=3000)


def _load_public_settings(conn: Any) -> Dict[str, str]:
    rows = conn.execute("SELECT key, value FROM site_settings").fetchall()
    return {r["key"]: r["value"] for r in rows}


def _compute_real_status(conn: Any) -> Dict[str, Any]:
    db_ok = False
    db_latency_ms = None
    t0 = time.perf_counter()
    try:
        conn.execute("SELECT 1").fetchone()
        db_latency_ms = round((time.perf_counter() - t0) * 1000, 2)
        db_ok = True
    except Exception:
        db_ok = False

    settings = _load_public_settings(conn)
    maintenance = settings.get("maintenance_mode", "false").lower() == "true"
    script_enabled = settings.get("script_service_enabled", "true").lower() == "true"
    current_release = conn.execute(
        "SELECT version, title, is_available FROM script_releases WHERE is_current = 1"
    ).fetchone()
    incidents = [
        dict(r)
        for r in conn.execute(
            "SELECT id, title, description, component, status, created_at, updated_at FROM incidents ORDER BY updated_at DESC LIMIT 10"
        ).fetchall()
    ]

    website_status = "maintenance" if maintenance else ("operational" if db_ok else "degraded")
    auth_status = "operational" if (db_ok and not maintenance) else ("maintenance" if maintenance else "outage")
    api_status = "operational" if (db_ok and script_enabled and not maintenance) else ("maintenance" if (maintenance or not script_enabled) else "outage")
    script_status = (
        "operational"
        if (db_ok and script_enabled and not maintenance and current_release and current_release["is_available"])
        else ("unreleased" if (db_ok and script_enabled and not maintenance and not current_release) else "maintenance")
    )

    return {
        "checked_at": utc_now_iso(),
        "maintenance_mode": maintenance,
        "maintenance_message": settings.get("maintenance_message", ""),
        "db_latency_ms": db_latency_ms,
        "components": {
            "website": website_status,
            "authentication": auth_status,
            "key_validation_api": api_status,
            "script_service": script_status,
        },
        "incidents": incidents,
    }


@router.get("/api/public/overview")
def get_public_overview() -> Dict[str, Any]:
    with db_session() as conn:
        settings = _load_public_settings(conn)
        current_release = conn.execute(
            "SELECT id, version, title, release_notes, is_available, created_at FROM script_releases WHERE is_current = 1"
        ).fetchone()
        features = [
            dict(r)
            for r in conn.execute(
                "SELECT id, category, title, description, status_label, sort_order FROM features WHERE is_published = 1 ORDER BY sort_order ASC, id ASC"
            ).fetchall()
        ]
        changelogs_raw = conn.execute(
            "SELECT id, version, release_date, title, new_features, improvements, bug_fixes, notice FROM changelogs WHERE is_published = 1 ORDER BY release_date DESC, id DESC LIMIT 20"
        ).fetchall()
        changelogs = []
        for c in changelogs_raw:
            item = dict(c)
            for field in ("new_features", "improvements", "bug_fixes"):
                try:
                    item[field] = json.loads(item[field] or "[]")
                except json.JSONDecodeError:
                    item[field] = []
            changelogs.append(item)

        faqs = [
            dict(r)
            for r in conn.execute(
                "SELECT id, question, answer FROM faqs WHERE is_published = 1 ORDER BY sort_order ASC, id ASC"
            ).fetchall()
        ]
        announcements = [
            dict(r)
            for r in conn.execute(
                "SELECT id, title, body, severity, is_pinned, created_at FROM announcements WHERE is_published = 1 ORDER BY is_pinned DESC, created_at DESC LIMIT 10"
            ).fetchall()
        ]
        docs = [
            dict(r)
            for r in conn.execute(
                "SELECT id, slug, category, title, content FROM docs WHERE is_published = 1 ORDER BY sort_order ASC, id ASC"
            ).fetchall()
        ]
        status_info = _compute_real_status(conn)

    return {
        "site": {
            "name": settings.get("site_name", "EVIAN HUB"),
            "tagline": settings.get("site_tagline", ""),
            "allow_registration": settings.get("allow_registration", "true").lower() == "true",
            "discord_invite_url": settings.get("discord_invite_url", ""),
        },
        "current_release": dict(current_release) if current_release else None,
        "status": status_info,
        "features": features,
        "changelogs": changelogs,
        "faqs": faqs,
        "announcements": announcements,
        "docs": docs,
    }


@router.get("/api/public/docs")
def search_docs(q: Optional[str] = Query(default=None, max_length=100)) -> Dict[str, Any]:
    with db_session() as conn:
        if q and q.strip():
            like = f"%{q.strip()}%"
            rows = conn.execute(
                """
                SELECT id, slug, category, title, content, updated_at
                FROM docs
                WHERE is_published = 1 AND (title LIKE ? OR content LIKE ? OR category LIKE ?)
                ORDER BY sort_order ASC, id ASC
                """,
                (like, like, like),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT id, slug, category, title, content, updated_at FROM docs WHERE is_published = 1 ORDER BY sort_order ASC, id ASC"
            ).fetchall()
    return {"docs": [dict(r) for r in rows]}


@router.get("/api/public/status")
def get_public_status() -> Dict[str, Any]:
    with db_session() as conn:
        return _compute_real_status(conn)


@router.get("/api/dashboard/overview")
def get_user_dashboard_overview(session: Dict[str, Any] = Depends(require_user)) -> Dict[str, Any]:
    with db_session() as conn:
        refresh_expired_keys(conn)
        active_key = conn.execute(
            """
            SELECT id, key_prefix, key_display, key_type, status, expires_at, activation_count, max_activations, created_at
            FROM script_keys
            WHERE user_id = ? AND status = 'active'
            ORDER BY created_at DESC LIMIT 1
            """,
            (session["user_id"],),
        ).fetchone()

        current_release = conn.execute(
            "SELECT id, version, title, release_notes, loader_instructions, is_available, created_at FROM script_releases WHERE is_current = 1"
        ).fetchone()

        previous_releases = [
            dict(r)
            for r in conn.execute(
                "SELECT id, version, title, release_notes, is_available, created_at FROM script_releases WHERE is_current = 0 AND is_available = 1 ORDER BY created_at DESC LIMIT 10"
            ).fetchall()
        ]

        announcements = [
            dict(r)
            for r in conn.execute(
                "SELECT id, title, body, severity, is_pinned, created_at FROM announcements WHERE is_published = 1 ORDER BY is_pinned DESC, created_at DESC LIMIT 5"
            ).fetchall()
        ]

        recent_validations = [
            dict(r)
            for r in conn.execute(
                """
                SELECT kv.key_prefix, kv.outcome, kv.reason, kv.created_at
                FROM key_validations kv
                JOIN script_keys sk ON sk.id = kv.key_id
                WHERE sk.user_id = ?
                ORDER BY kv.created_at DESC LIMIT 8
                """,
                (session["user_id"],),
            ).fetchall()
        ]

        open_tickets = conn.execute(
            "SELECT COUNT(*) FROM support_tickets WHERE user_id = ? AND status IN ('open', 'in_progress')",
            (session["user_id"],),
        ).fetchone()[0]

        total_tickets = conn.execute(
            "SELECT COUNT(*) FROM support_tickets WHERE user_id = ?",
            (session["user_id"],),
        ).fetchone()[0]

        settings = _load_public_settings(conn)

    return {
        "active_key": dict(active_key) if active_key else None,
        "current_release": dict(current_release) if current_release else None,
        "previous_releases": previous_releases,
        "announcements": announcements,
        "recent_validations": recent_validations,
        "tickets": {"open": open_tickets, "total": total_tickets},
        "allow_self_key_gen": settings.get("allow_self_key_gen", "true").lower() == "true",
        "linkvertise_url": settings.get("linkvertise_url", ""),
    }


@router.get("/api/support/tickets")
def list_my_tickets(session: Dict[str, Any] = Depends(require_user)) -> Dict[str, Any]:
    with db_session() as conn:
        tickets = [
            dict(t)
            for t in conn.execute(
                "SELECT * FROM support_tickets WHERE user_id = ? ORDER BY updated_at DESC",
                (session["user_id"],),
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


@router.post("/api/support/tickets", status_code=status.HTTP_201_CREATED)
def create_ticket(
    payload: CreateTicketInput,
    session: Dict[str, Any] = Depends(require_csrf),
) -> Dict[str, Any]:
    enforce_rate_limit(f"ticket:{session['user_id']}", max_requests=5, window_seconds=300)
    now = utc_now_iso()
    with db_session() as conn:
        cur = conn.execute(
            """
            INSERT INTO support_tickets (user_id, category, subject, description, status, priority, created_at, updated_at)
            VALUES (?, ?, ?, ?, 'open', ?, ?, ?)
            """,
            (session["user_id"], payload.category, payload.subject.strip(), payload.description.strip(), payload.priority, now, now),
        )
        ticket_id = cur.lastrowid
    return {"message": "Support ticket submitted.", "ticket_id": ticket_id}


@router.post("/api/support/tickets/{ticket_id}/reply")
def reply_my_ticket(
    ticket_id: int,
    payload: TicketReplyInput,
    session: Dict[str, Any] = Depends(require_csrf),
) -> Dict[str, str]:
    now = utc_now_iso()
    with db_session() as conn:
        ticket = conn.execute(
            "SELECT id, status FROM support_tickets WHERE id = ? AND user_id = ?",
            (ticket_id, session["user_id"]),
        ).fetchone()
        if not ticket:
            raise HTTPException(status_code=404, detail="Ticket not found.")
        if ticket["status"] == "closed":
            raise HTTPException(status_code=400, detail="This ticket is closed.")

        conn.execute(
            "INSERT INTO ticket_replies (ticket_id, user_id, is_staff, message, created_at) VALUES (?, ?, 0, ?, ?)",
            (ticket_id, session["user_id"], payload.message.strip(), now),
        )
        conn.execute("UPDATE support_tickets SET updated_at = ? WHERE id = ?", (now, ticket_id))
    return {"message": "Reply posted."}
