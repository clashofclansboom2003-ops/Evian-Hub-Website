import urllib.parse
import urllib.request
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field

from config import LINKVERTISE_ANTI_BYPASS_TOKEN
from database import db_session, utc_now_iso
from security import (
    enforce_rate_limit,
    future_iso,
    generate_script_key,
    get_client_ip,
    hash_script_key,
    mask_key,
    parse_iso,
    require_csrf,
    require_user,
)

router = APIRouter(tags=["keys"])


def refresh_expired_keys(conn: Any) -> None:
    now = utc_now_iso()
    conn.execute(
        """
        UPDATE script_keys
        SET status = 'expired'
        WHERE status = 'active' AND expires_at IS NOT NULL AND expires_at <= ?
        """,
        (now,),
    )


def verify_linkvertise_hash(lv_hash: str) -> bool:
    if not LINKVERTISE_ANTI_BYPASS_TOKEN:
        return False
    clean_hash = lv_hash.strip()
    if len(clean_hash) < 16 or len(clean_hash) > 128:
        return False
    query = urllib.parse.urlencode({
        "token": LINKVERTISE_ANTI_BYPASS_TOKEN,
        "hash": clean_hash,
    })
    url = f"https://publisher.linkvertise.com/api/v1/anti_bypassing?{query}"
    req = urllib.request.Request(url, data=b"", method="POST")
    try:
        with urllib.request.urlopen(req, timeout=8) as resp:
            body = resp.read().decode("utf-8", errors="ignore").strip().upper()
            return body == "TRUE"
    except Exception:
        return False


class RedeemKeyInput(BaseModel):
    key: str = Field(..., min_length=8, max_length=64)


class LinkvertiseClaimInput(BaseModel):
    hash: str = Field(..., min_length=16, max_length=128)


class ValidateKeyInput(BaseModel):
    key: str = Field(..., min_length=8, max_length=64)
    client_session_id: Optional[str] = Field(default="", max_length=64)


@router.get("/api/keys/mine")
def get_my_keys(session: Dict[str, Any] = Depends(require_user)) -> Dict[str, Any]:
    with db_session() as conn:
        refresh_expired_keys(conn)
        rows = conn.execute(
            """
            SELECT id, key_prefix, key_display, key_type, status, is_account_bound,
                   max_activations, activation_count, max_devices, note,
                   expires_at, revoked_at, revoked_reason, last_used_at, created_at
            FROM script_keys
            WHERE user_id = ?
            ORDER BY created_at DESC
            """,
            (session["user_id"],),
        ).fetchall()

        validations = conn.execute(
            """
            SELECT kv.id, kv.key_prefix, kv.outcome, kv.reason, kv.created_at
            FROM key_validations kv
            JOIN script_keys sk ON sk.id = kv.key_id
            WHERE sk.user_id = ?
            ORDER BY kv.created_at DESC
            LIMIT 25
            """,
            (session["user_id"],),
        ).fetchall()

    return {
        "keys": [dict(r) for r in rows],
        "recent_validations": [dict(v) for v in validations],
    }


@router.post("/api/keys/linkvertise/claim", status_code=status.HTTP_201_CREATED)
def claim_linkvertise_key(
    payload: LinkvertiseClaimInput,
    session: Dict[str, Any] = Depends(require_csrf),
) -> Dict[str, Any]:
    enforce_rate_limit(f"lv_claim:{session['user_id']}", max_requests=8, window_seconds=300)

    if not LINKVERTISE_ANTI_BYPASS_TOKEN:
        raise HTTPException(
            status_code=503,
            detail="Linkvertise Anti-Bypass token is not configured on the server yet.",
        )

    if not verify_linkvertise_hash(payload.hash):
        raise HTTPException(
            status_code=403,
            detail="Linkvertise verification failed or expired (hash is only valid for 10 seconds). Please complete the checkpoint again.",
        )

    with db_session() as conn:
        refresh_expired_keys(conn)
        hours_row = conn.execute(
            "SELECT value FROM site_settings WHERE key = 'default_key_hours'"
        ).fetchone()
        hours = int(hours_row["value"]) if hours_row and hours_row["value"].isdigit() else 24

        now = utc_now_iso()
        # Revoke any previous active self-generated/Linkvertise key so user cleanly gets a fresh one
        conn.execute(
            "UPDATE script_keys SET status = 'revoked', revoked_at = ?, revoked_reason = 'Replaced by new Linkvertise key' WHERE user_id = ? AND status = 'active'",
            (now, session["user_id"]),
        )

        raw_key = generate_script_key()
        expires_at = future_iso(hours * 3600)
        cur = conn.execute(
            """
            INSERT INTO script_keys (
                key_hash, key_prefix, key_display, user_id, created_by,
                key_type, status, is_account_bound, max_activations, activation_count,
                max_devices, note, expires_at, created_at
            )
            VALUES (?, ?, ?, ?, ?, 'temporary', 'active', 1, 5, 0, 1, 'Linkvertise checkpoint key', ?, ?)
            """,
            (
                hash_script_key(raw_key),
                raw_key[:10],
                mask_key(raw_key),
                session["user_id"],
                session["user_id"],
                expires_at,
                now,
            ),
        )
        key_id = cur.lastrowid

    return {
        "message": "Linkvertise checkpoint verified! Your key is ready.",
        "key": raw_key,
        "key_record": {
            "id": key_id,
            "key_prefix": raw_key[:10],
            "key_display": mask_key(raw_key),
            "key_type": "temporary",
            "status": "active",
            "max_activations": 5,
            "activation_count": 0,
            "expires_at": expires_at,
            "created_at": now,
        },
    }


@router.post("/api/keys/generate", status_code=status.HTTP_201_CREATED)
def generate_user_key(
    request: Request,
    session: Dict[str, Any] = Depends(require_csrf),
) -> Dict[str, Any]:
    enforce_rate_limit(f"keygen:{session['user_id']}", max_requests=5, window_seconds=300)

    with db_session() as conn:
        refresh_expired_keys(conn)
        allow_gen = conn.execute(
            "SELECT value FROM site_settings WHERE key = 'allow_self_key_gen'"
        ).fetchone()
        if allow_gen and allow_gen["value"].lower() != "true":
            raise HTTPException(
                status_code=403,
                detail="Direct key generation is disabled. Please complete the Linkvertise checkpoint to obtain a key.",
            )

        active_count = conn.execute(
            "SELECT COUNT(*) FROM script_keys WHERE user_id = ? AND status = 'active'",
            (session["user_id"],),
        ).fetchone()[0]
        if active_count >= 1:
            raise HTTPException(
                status_code=409,
                detail="You already have an active key. Regenerate your current key if you need a replacement.",
            )

        hours_row = conn.execute(
            "SELECT value FROM site_settings WHERE key = 'default_key_hours'"
        ).fetchone()
        hours = int(hours_row["value"]) if hours_row and hours_row["value"].isdigit() else 24

        raw_key = generate_script_key()
        now = utc_now_iso()
        expires_at = future_iso(hours * 3600)
        cur = conn.execute(
            """
            INSERT INTO script_keys (
                key_hash, key_prefix, key_display, user_id, created_by,
                key_type, status, is_account_bound, max_activations, activation_count,
                max_devices, note, expires_at, created_at
            )
            VALUES (?, ?, ?, ?, ?, 'temporary', 'active', 1, 5, 0, 1, 'Self-generated user key', ?, ?)
            """,
            (
                hash_script_key(raw_key),
                raw_key[:10],
                mask_key(raw_key),
                session["user_id"],
                session["user_id"],
                expires_at,
                now,
            ),
        )
        key_id = cur.lastrowid

    return {
        "message": "Key generated. Copy and store it securely—this full key is shown once.",
        "key": raw_key,
        "key_record": {
            "id": key_id,
            "key_prefix": raw_key[:10],
            "key_display": mask_key(raw_key),
            "key_type": "temporary",
            "status": "active",
            "max_activations": 5,
            "activation_count": 0,
            "expires_at": expires_at,
            "created_at": now,
        },
    }


@router.post("/api/keys/{key_id}/regenerate")
def regenerate_user_key(
    key_id: int,
    session: Dict[str, Any] = Depends(require_csrf),
) -> Dict[str, Any]:
    enforce_rate_limit(f"keyregen:{session['user_id']}", max_requests=5, window_seconds=300)

    with db_session() as conn:
        refresh_expired_keys(conn)
        allow_gen = conn.execute(
            "SELECT value FROM site_settings WHERE key = 'allow_self_key_gen'"
        ).fetchone()
        if allow_gen and allow_gen["value"].lower() != "true":
            raise HTTPException(
                status_code=403,
                detail="Direct key regeneration is disabled when Linkvertise checkpoints are required.",
            )

        old_key = conn.execute(
            "SELECT * FROM script_keys WHERE id = ? AND user_id = ?",
            (key_id, session["user_id"]),
        ).fetchone()
        if not old_key:
            raise HTTPException(status_code=404, detail="Key not found.")

        hours_row = conn.execute(
            "SELECT value FROM site_settings WHERE key = 'default_key_hours'"
        ).fetchone()
        hours = int(hours_row["value"]) if hours_row and hours_row["value"].isdigit() else 24

        now = utc_now_iso()
        if old_key["status"] == "active":
            conn.execute(
                "UPDATE script_keys SET status = 'revoked', revoked_at = ?, revoked_reason = 'Regenerated by user' WHERE id = ?",
                (now, key_id),
            )

        raw_key = generate_script_key()
        expires_at = future_iso(hours * 3600)
        cur = conn.execute(
            """
            INSERT INTO script_keys (
                key_hash, key_prefix, key_display, user_id, created_by,
                key_type, status, is_account_bound, max_activations, activation_count,
                max_devices, note, expires_at, created_at
            )
            VALUES (?, ?, ?, ?, ?, 'temporary', 'active', 1, 5, 0, 1, 'Regenerated user key', ?, ?)
            """,
            (
                hash_script_key(raw_key),
                raw_key[:10],
                mask_key(raw_key),
                session["user_id"],
                session["user_id"],
                expires_at,
                now,
            ),
        )
        new_id = cur.lastrowid

    return {
        "message": "New key issued and previous key revoked.",
        "key": raw_key,
        "key_record": {
            "id": new_id,
            "key_prefix": raw_key[:10],
            "key_display": mask_key(raw_key),
            "key_type": "temporary",
            "status": "active",
            "expires_at": expires_at,
            "created_at": now,
        },
    }


@router.post("/api/keys/redeem")
def redeem_key(
    payload: RedeemKeyInput,
    session: Dict[str, Any] = Depends(require_csrf),
) -> Dict[str, Any]:
    enforce_rate_limit(f"redeem:{session['user_id']}", max_requests=10, window_seconds=300)
    k_hash = hash_script_key(payload.key)

    with db_session() as conn:
        refresh_expired_keys(conn)
        row = conn.execute("SELECT * FROM script_keys WHERE key_hash = ?", (k_hash,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Key not found.")
        if row["status"] == "revoked":
            raise HTTPException(status_code=400, detail="This key has been revoked.")
        if row["status"] == "expired":
            raise HTTPException(status_code=400, detail="This key has expired.")
        if row["status"] == "depleted":
            raise HTTPException(status_code=400, detail="This key has reached its activation limit.")
        if row["user_id"] is not None:
            if row["user_id"] == session["user_id"]:
                return {"message": "This key is already bound to your account.", "key_id": row["id"]}
            raise HTTPException(status_code=409, detail="This key is already claimed by another account.")

        conn.execute("UPDATE script_keys SET user_id = ? WHERE id = ?", (session["user_id"], row["id"]))
        return {
            "message": "Key successfully redeemed to your account.",
            "key_record": {
                "id": row["id"],
                "key_prefix": row["key_prefix"],
                "key_display": row["key_display"],
                "key_type": row["key_type"],
                "status": row["status"],
                "expires_at": row["expires_at"],
            },
        }


@router.post("/api/v1/keys/validate")
def validate_key_api(payload: ValidateKeyInput, request: Request) -> Dict[str, Any]:
    """
    Public Key Validation API for Evian Hub Roblox script integration.
    Rate-limited, non-invasive, and strictly read/validate only.
    """
    ip = get_client_ip(request)
    raw_key = payload.key.strip().upper()
    enforce_rate_limit(f"validate_ip:{ip}", max_requests=30, window_seconds=60)
    enforce_rate_limit(f"validate_key:{raw_key[:10]}", max_requests=20, window_seconds=60)

    now = utc_now_iso()
    k_hash = hash_script_key(raw_key)

    with db_session() as conn:
        svc = conn.execute("SELECT value FROM site_settings WHERE key = 'script_service_enabled'").fetchone()
        if svc and svc["value"].lower() != "true":
            return {
                "valid": False,
                "code": "SERVICE_DISABLED",
                "message": "Script service is temporarily disabled for maintenance.",
            }

        row = conn.execute("SELECT * FROM script_keys WHERE key_hash = ?", (k_hash,)).fetchone()
        if not row:
            conn.execute(
                """
                INSERT INTO key_validations (key_id, key_prefix, user_id, client_session_id, ip_address, outcome, reason, created_at)
                VALUES (NULL, ?, NULL, ?, ?, 'failed', 'KEY_NOT_FOUND', ?)
                """,
                (raw_key[:10], (payload.client_session_id or "")[:64], ip, now),
            )
            return {"valid": False, "code": "KEY_NOT_FOUND", "message": "Invalid script key."}

        if row["status"] == "revoked":
            conn.execute(
                """
                INSERT INTO key_validations (key_id, key_prefix, user_id, client_session_id, ip_address, outcome, reason, created_at)
                VALUES (?, ?, ?, ?, ?, 'failed', 'KEY_REVOKED', ?)
                """,
                (row["id"], row["key_prefix"], row["user_id"], (payload.client_session_id or "")[:64], ip, now),
            )
            return {"valid": False, "code": "KEY_REVOKED", "message": "This key has been revoked."}

        exp = parse_iso(row["expires_at"])
        if row["status"] == "expired" or (exp and exp <= datetime.now(timezone.utc)):
            conn.execute("UPDATE script_keys SET status = 'expired' WHERE id = ?", (row["id"],))
            conn.execute(
                """
                INSERT INTO key_validations (key_id, key_prefix, user_id, client_session_id, ip_address, outcome, reason, created_at)
                VALUES (?, ?, ?, ?, ?, 'failed', 'KEY_EXPIRED', ?)
                """,
                (row["id"], row["key_prefix"], row["user_id"], (payload.client_session_id or "")[:64], ip, now),
            )
            return {"valid": False, "code": "KEY_EXPIRED", "message": "This key has expired."}

        if row["user_id"] is not None:
            owner = conn.execute("SELECT status FROM users WHERE id = ?", (row["user_id"],)).fetchone()
            if owner and owner["status"] != "active":
                conn.execute(
                    """
                    INSERT INTO key_validations (key_id, key_prefix, user_id, client_session_id, ip_address, outcome, reason, created_at)
                    VALUES (?, ?, ?, ?, ?, 'failed', 'ACCOUNT_INACTIVE', ?)
                    """,
                    (row["id"], row["key_prefix"], row["user_id"], (payload.client_session_id or "")[:64], ip, now),
                )
                return {"valid": False, "code": "ACCOUNT_INACTIVE", "message": "Associated account is not active."}

        if row["max_activations"] > 0 and row["activation_count"] >= row["max_activations"]:
            conn.execute("UPDATE script_keys SET status = 'depleted' WHERE id = ?", (row["id"],))
            conn.execute(
                """
                INSERT INTO key_validations (key_id, key_prefix, user_id, client_session_id, ip_address, outcome, reason, created_at)
                VALUES (?, ?, ?, ?, ?, 'failed', 'MAX_ACTIVATIONS_REACHED', ?)
                """,
                (row["id"], row["key_prefix"], row["user_id"], (payload.client_session_id or "")[:64], ip, now),
            )
            return {
                "valid": False,
                "code": "MAX_ACTIVATIONS_REACHED",
                "message": "Maximum activation limit reached for this key.",
            }

        new_count = row["activation_count"] + 1
        new_status = row["status"]
        if row["key_type"] == "single_use" or (row["max_activations"] > 0 and new_count >= row["max_activations"]):
            new_status = "depleted"

        conn.execute(
            "UPDATE script_keys SET activation_count = ?, status = ?, last_used_at = ? WHERE id = ?",
            (new_count, new_status, now, row["id"]),
        )
        conn.execute(
            """
            INSERT INTO key_validations (key_id, key_prefix, user_id, client_session_id, ip_address, outcome, reason, created_at)
            VALUES (?, ?, ?, ?, ?, 'success', 'VALID', ?)
            """,
            (row["id"], row["key_prefix"], row["user_id"], (payload.client_session_id or "")[:64], ip, now),
        )

        remaining = max(0, row["max_activations"] - new_count) if row["max_activations"] > 0 else None
        return {
            "valid": True,
            "code": "VALID",
            "message": "Key validated.",
            "key_type": row["key_type"],
            "expires_at": row["expires_at"],
            "activations_used": new_count,
            "remaining_activations": remaining,
        }
