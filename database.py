import os
import re
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any, Iterator, Optional

from config import DATABASE_URL, DB_PATH

IS_POSTGRES = DATABASE_URL.startswith("postgres://") or DATABASE_URL.startswith("postgresql://")

if IS_POSTGRES:
    import psycopg  # type: ignore
    from psycopg.rows import dict_row  # type: ignore


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class _CursorCompat:
    def __init__(self, cursor: Any, lastrowid: Optional[int] = None) -> None:
        self._cursor = cursor
        self.lastrowid = lastrowid

    def fetchone(self) -> Any:
        return self._cursor.fetchone()

    def fetchall(self) -> list:
        return self._cursor.fetchall()


class _PostgresCompatConn:
    """Wraps a psycopg3 connection so existing SQLite-style '?' queries work seamlessly."""

    def __init__(self, raw_conn: Any) -> None:
        self._conn = raw_conn

    @staticmethod
    def _translate_sql(sql: str) -> str:
        # Convert SQLite '?' placeholders to '%s' (outside single-quoted string literals)
        out = []
        in_str = False
        i = 0
        while i < len(sql):
            ch = sql[i]
            if ch == "'" and (i == 0 or sql[i - 1] != "\\"):
                in_str = not in_str
                out.append(ch)
            elif ch == "?" and not in_str:
                out.append("%s")
            else:
                out.append(ch)
            i += 1
        translated = "".join(out)
        translated = translated.replace("COLLATE NOCASE", "")
        translated = re.sub(r"INSERT\s+OR\s+IGNORE\s+INTO", "INSERT INTO", translated, flags=re.IGNORECASE)
        return translated

    def execute(self, sql: str, params: Any = ()) -> _CursorCompat:
        pg_sql = self._translate_sql(sql)
        is_insert = pg_sql.lstrip().upper().startswith("INSERT")
        if "INSERT OR IGNORE" in sql.upper() and "ON CONFLICT" not in pg_sql.upper():
            pg_sql = pg_sql.rstrip().rstrip(";") + " ON CONFLICT DO NOTHING"
        if is_insert and "RETURNING" not in pg_sql.upper() and "ON CONFLICT" not in pg_sql.upper():
            pg_sql = pg_sql.rstrip().rstrip(";") + " RETURNING id"
            cur = self._conn.execute(pg_sql, params or ())
            row = cur.fetchone()
            return _CursorCompat(cur, lastrowid=row["id"] if row else None)
        cur = self._conn.execute(pg_sql, params or ())
        return _CursorCompat(cur)

    def executescript(self, script: str) -> None:
        for stmt in script.split(";"):
            s = stmt.strip()
            if s:
                self._conn.execute(s)

    def commit(self) -> None:
        self._conn.commit()

    def rollback(self) -> None:
        self._conn.rollback()

    def close(self) -> None:
        self._conn.close()


def get_connection() -> Any:
    if IS_POSTGRES:
        conn = psycopg.connect(DATABASE_URL, row_factory=dict_row)
        return _PostgresCompatConn(conn)
    conn = sqlite3.connect(str(DB_PATH), check_same_thread=False, timeout=15.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.execute("PRAGMA journal_mode = WAL;")
    return conn


@contextmanager
def db_session() -> Iterator[Any]:
    conn = get_connection()
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


SQLITE_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE COLLATE NOCASE,
    email TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'user' CHECK(role IN ('user', 'moderator', 'admin')),
    status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active', 'suspended', 'banned')),
    email_verified INTEGER NOT NULL DEFAULT 0,
    preferences_json TEXT NOT NULL DEFAULT '{"notifications": true, "expiry_warnings": true}',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    last_login_at TEXT
);

CREATE TABLE IF NOT EXISTS sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL UNIQUE,
    csrf_token TEXT NOT NULL,
    user_agent TEXT NOT NULL DEFAULT 'Unknown device',
    ip_address TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS email_verifications (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL UNIQUE,
    expires_at TEXT NOT NULL,
    used INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS password_resets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL UNIQUE,
    expires_at TEXT NOT NULL,
    used INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS script_keys (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    key_hash TEXT NOT NULL UNIQUE,
    key_prefix TEXT NOT NULL,
    key_display TEXT NOT NULL,
    user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
    created_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
    key_type TEXT NOT NULL DEFAULT 'temporary' CHECK(key_type IN ('temporary', 'permanent', 'single_use', 'reusable')),
    status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active', 'expired', 'revoked', 'depleted')),
    is_account_bound INTEGER NOT NULL DEFAULT 1,
    max_activations INTEGER NOT NULL DEFAULT 1,
    activation_count INTEGER NOT NULL DEFAULT 0,
    max_devices INTEGER NOT NULL DEFAULT 1,
    note TEXT NOT NULL DEFAULT '',
    expires_at TEXT,
    revoked_at TEXT,
    revoked_reason TEXT,
    last_used_at TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS key_validations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    key_id INTEGER REFERENCES script_keys(id) ON DELETE SET NULL,
    key_prefix TEXT NOT NULL,
    user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
    client_session_id TEXT NOT NULL DEFAULT '',
    ip_address TEXT NOT NULL DEFAULT '',
    outcome TEXT NOT NULL,
    reason TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS script_releases (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    version TEXT NOT NULL UNIQUE,
    title TEXT NOT NULL,
    release_notes TEXT NOT NULL DEFAULT '',
    loader_instructions TEXT NOT NULL DEFAULT '',
    script_payload_info TEXT NOT NULL DEFAULT '',
    is_current INTEGER NOT NULL DEFAULT 0,
    is_available INTEGER NOT NULL DEFAULT 1,
    created_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS changelogs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    version TEXT NOT NULL,
    release_date TEXT NOT NULL,
    title TEXT NOT NULL,
    new_features TEXT NOT NULL DEFAULT '[]',
    improvements TEXT NOT NULL DEFAULT '[]',
    bug_fixes TEXT NOT NULL DEFAULT '[]',
    notice TEXT NOT NULL DEFAULT '',
    is_published INTEGER NOT NULL DEFAULT 1,
    created_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS features (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    category TEXT NOT NULL,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    status_label TEXT NOT NULL DEFAULT 'Confirmed',
    sort_order INTEGER NOT NULL DEFAULT 0,
    is_published INTEGER NOT NULL DEFAULT 1,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS docs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    slug TEXT NOT NULL UNIQUE,
    category TEXT NOT NULL,
    title TEXT NOT NULL,
    content TEXT NOT NULL,
    sort_order INTEGER NOT NULL DEFAULT 0,
    is_published INTEGER NOT NULL DEFAULT 1,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS faqs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    question TEXT NOT NULL,
    answer TEXT NOT NULL,
    sort_order INTEGER NOT NULL DEFAULT 0,
    is_published INTEGER NOT NULL DEFAULT 1,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS announcements (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT NOT NULL,
    body TEXT NOT NULL,
    severity TEXT NOT NULL DEFAULT 'info' CHECK(severity IN ('info', 'update', 'warning', 'maintenance')),
    is_pinned INTEGER NOT NULL DEFAULT 0,
    is_published INTEGER NOT NULL DEFAULT 1,
    created_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS support_tickets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    category TEXT NOT NULL DEFAULT 'general' CHECK(category IN ('general', 'bug', 'key_issue', 'account', 'other')),
    subject TEXT NOT NULL,
    description TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open' CHECK(status IN ('open', 'in_progress', 'resolved', 'closed')),
    priority TEXT NOT NULL DEFAULT 'normal' CHECK(priority IN ('low', 'normal', 'high')),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ticket_replies (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ticket_id INTEGER NOT NULL REFERENCES support_tickets(id) ON DELETE CASCADE,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    is_staff INTEGER NOT NULL DEFAULT 0,
    message TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS site_settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    component TEXT NOT NULL DEFAULT 'platform',
    status TEXT NOT NULL DEFAULT 'investigating' CHECK(status IN ('investigating', 'identified', 'monitoring', 'resolved', 'scheduled')),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    actor_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
    actor_username TEXT NOT NULL DEFAULT 'system',
    action TEXT NOT NULL,
    target_type TEXT NOT NULL DEFAULT '',
    target_id TEXT NOT NULL DEFAULT '',
    details TEXT NOT NULL DEFAULT '',
    ip_address TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_keys_user ON script_keys(user_id);
CREATE INDEX IF NOT EXISTS idx_keys_status ON script_keys(status);
CREATE INDEX IF NOT EXISTS idx_validations_created ON key_validations(created_at);
CREATE INDEX IF NOT EXISTS idx_tickets_user ON support_tickets(user_id);
CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_logs(created_at);
"""


def _postgres_schema_sql() -> str:
    s = SQLITE_SCHEMA_SQL.replace("INTEGER PRIMARY KEY AUTOINCREMENT", "SERIAL PRIMARY KEY")
    s = s.replace("COLLATE NOCASE", "")
    return s


def init_db() -> None:
    now = utc_now_iso()
    with db_session() as conn:
        conn.executescript(_postgres_schema_sql() if IS_POSTGRES else SQLITE_SCHEMA_SQL)

        default_settings = {
            "site_name": "EVIAN HUB",
            "site_tagline": "Precision script infrastructure for Lumber Tycoon 2.",
            "maintenance_mode": "false",
            "maintenance_message": "Evian Hub is undergoing scheduled maintenance. Service will resume shortly.",
            "allow_registration": "true",
            "allow_self_key_gen": "true",
            "default_key_hours": "24",
            "discord_invite_url": "https://discord.gg/7HKdZunjSP",
            "script_service_enabled": "true",
            "linkvertise_url": "",
        }
        for k, v in default_settings.items():
            conn.execute(
                "INSERT OR IGNORE INTO site_settings (key, value, updated_at) VALUES (?, ?, ?)",
                (k, v, now),
            )

        doc_count = list(conn.execute("SELECT COUNT(*) AS cnt FROM docs").fetchone().values())[0] if IS_POSTGRES else conn.execute("SELECT COUNT(*) FROM docs").fetchone()[0]
        if doc_count == 0:
            starter_docs = [
                (
                    "getting-started",
                    "Getting Started",
                    "Creating Your Account & Obtaining a Key",
                    "1. Register an Evian Hub account and verify your email address.\n2. Open your User Dashboard and navigate to **My Keys**.\n3. Generate an eligible script key or redeem a key issued by an administrator.\n4. Keep your key private—account-bound keys are tied to your Evian Hub account.",
                    1,
                ),
                (
                    "script-access",
                    "Installation",
                    "Accessing the Latest Script Release",
                    "Once logged in with an active key, open **Script Access** in your dashboard to view the current verified version, release notes, and loader instructions published by the Evian Hub team.",
                    2,
                ),
                (
                    "troubleshooting",
                    "Troubleshooting",
                    "Common Key & Connection Checks",
                    "- **Key Expired:** Generate a new eligible key from **My Keys** or check your expiration timestamp.\n- **Key Revoked:** Contact support via the **Support** tab with your key reference prefix.\n- **Rate Limited:** Wait 60 seconds before retrying key validation.",
                    3,
                ),
            ]
            for slug, cat, title, content, order in starter_docs:
                conn.execute(
                    "INSERT INTO docs (slug, category, title, content, sort_order, is_published, updated_at) VALUES (?, ?, ?, ?, ?, 1, ?)",
                    (slug, cat, title, content, order, now),
                )

        faq_count = list(conn.execute("SELECT COUNT(*) AS cnt FROM faqs").fetchone().values())[0] if IS_POSTGRES else conn.execute("SELECT COUNT(*) FROM faqs").fetchone()[0]
        if faq_count == 0:
            starter_faqs = [
                (
                    "What is Evian Hub?",
                    "Evian Hub is a Roblox script project primarily associated with Lumber Tycoon 2. This platform manages user accounts, script keys, release notes, documentation, and support.",
                    1,
                ),
                (
                    "How do I get a script key?",
                    "Create a free account, verify your email, and open the My Keys section of your dashboard to generate or redeem an active key.",
                    2,
                ),
                (
                    "Does Evian Hub collect invasive device data?",
                    "No. Key validation checks key status, expiration, and configured activation limits without invasive hardware fingerprinting.",
                    3,
                ),
            ]
            for q, a, order in starter_faqs:
                conn.execute(
                    "INSERT INTO faqs (question, answer, sort_order, is_published, updated_at) VALUES (?, ?, ?, 1, ?)",
                    (q, a, order, now),
                )

        feature_count = list(conn.execute("SELECT COUNT(*) AS cnt FROM features").fetchone().values())[0] if IS_POSTGRES else conn.execute("SELECT COUNT(*) FROM features").fetchone()[0]
        if feature_count == 0:
            starter_features = [
                (
                    "Platform & Keys",
                    "Automated Key Management",
                    "Generate, activate, track, and manage temporary, permanent, or single-use script keys from any device.",
                    "Platform Core",
                    1,
                ),
                (
                    "Platform & Keys",
                    "Versioned Release Delivery",
                    "Access verified script release notes, loader instructions, and update history without losing previous releases.",
                    "Platform Core",
                    2,
                ),
                (
                    "Lumber Tycoon 2",
                    "Confirmed Script Modules",
                    "Administrators can publish and update confirmed Lumber Tycoon 2 script features here as Evian Hub evolves.",
                    "Editable in Admin",
                    3,
                ),
            ]
            for cat, title, desc, label, order in starter_features:
                conn.execute(
                    "INSERT INTO features (category, title, description, status_label, sort_order, is_published, updated_at) VALUES (?, ?, ?, ?, ?, 1, ?)",
                    (cat, title, desc, label, order, now),
                )
