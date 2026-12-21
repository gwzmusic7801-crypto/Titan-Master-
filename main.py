"""
Team joker - Production License, Heartbeat, Update Mode & Admin Backend
----------------------------------------------------------------------
Render Web Service Start Command:
    gunicorn main:app --bind 0.0.0.0:$PORT

Developer / Owner Identity:
    Handle: @xpzayan
    Contact URL: https://t.me/xpzayan (fallback: tg://resolve?domain=xpzayan)
    Telegram ID: 5924249602
"""

from __future__ import annotations

import hmac
import json
import os
import re
import secrets
import sqlite3
import tempfile
import threading
from datetime import datetime, timedelta, timezone
from functools import wraps
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from flask import Flask, Response, jsonify, render_template_string, request, session
from werkzeug.middleware.proxy_fix import ProxyFix


# ---------------------------------------------------------------------------
# Environment & Configuration
# ---------------------------------------------------------------------------
APP_NAME = os.environ.get("APP_NAME", "Team joker").strip() or "Team joker"
ADMIN_USERNAME = os.environ.get("ADMIN_USERNAME", "ZAyAn")
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "zayan69")
ADMIN_TOKEN = os.environ.get("ADMIN_TOKEN", "").strip()
DEVELOPER_CONTACT_URL = (
    os.environ.get("DEVELOPER_CONTACT_URL", "https://t.me/xpzayan").strip()
    or "https://t.me/xpzayan"
)
DEVELOPER_HANDLE = "@xpzayan"
DEVELOPER_TELEGRAM_ID = "5924249602"

DEFAULT_UPDATE_URL = (
    os.environ.get("DEFAULT_UPDATE_URL", "https://t.me/teamjoker09").strip()
    or "https://t.me/teamjoker09"
)
DEFAULT_AD_URL = (
    os.environ.get(
        "DEFAULT_AD_URL", "https://asiafilm.org/4/6bec932547637e89d29b3f9fef31dd56"
    ).strip()
    or "https://asiafilm.org/4/6bec932547637e89d29b3f9fef31dd56"
)
DEFAULT_AD_ZONE_ID = os.environ.get("DEFAULT_AD_ZONE_ID", "32995321").strip() or "32995321"
DEFAULT_AD_INTERVAL_MINUTES = max(
    0.5, float(os.environ.get("DEFAULT_AD_INTERVAL_MINUTES", "2"))
)
DEFAULT_AD_CLOSE_DELAY_SECONDS = max(
    1, int(os.environ.get("DEFAULT_AD_CLOSE_DELAY_SECONDS", "4"))
)
DEFAULT_MIN_VERSION_CODE = max(
    0, int(os.environ.get("DEFAULT_MIN_VERSION_CODE", "1"))
)
DEFAULT_BLOCK_OLDER_VERSIONS = (
    os.environ.get("DEFAULT_BLOCK_OLDER_VERSIONS", "true").strip().lower() != "false"
)

DEFAULT_VALID_DAYS = max(1, int(os.environ.get("DEFAULT_VALID_DAYS", "30")))
HEARTBEAT_INTERVAL_SEC = max(
    30, int(os.environ.get("HEARTBEAT_INTERVAL_SEC", "300"))
)

BASE_DATA_DIR = Path(os.environ.get("DATA_DIR", "./data")).resolve()
LICENSE_DB_PATH = Path(
    os.environ.get("LICENSE_DB_PATH", str(BASE_DATA_DIR / "licenses.db"))
).resolve()
LICENSE_JSON_PATH = Path(
    os.environ.get("LICENSE_JSON_PATH", str(BASE_DATA_DIR / "licenses_backup.json"))
).resolve()

VALID_STATUSES = {"active", "inactive", "expired", "blocked"}
DB_LOCK = threading.RLock()


def now_utc() -> datetime:
    return datetime.now(timezone.utc)


def utc_iso(dt: Optional[datetime]) -> Optional[str]:
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    else:
        dt = dt.astimezone(timezone.utc)
    return dt.replace(microsecond=0).isoformat().replace("+00:00", "Z")


def parse_utc_iso(raw: Optional[str]) -> Optional[datetime]:
    if not raw or not isinstance(raw, str):
        return None
    cleaned = raw.strip()
    if not cleaned:
        return None
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(cleaned)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def generate_license_key() -> str:
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    parts = [
        "".join(secrets.choice(alphabet) for _ in range(4)) for _ in range(3)
    ]
    return f"TJ-{parts[0]}-{parts[1]}-{parts[2]}"


def validate_http_url(url: str) -> bool:
    if not url:
        return False
    parsed = urlparse(url.strip())
    return parsed.scheme in {"http", "https"} and bool(parsed.netloc)


# ---------------------------------------------------------------------------
# SQLite Persistence + Atomic JSON Backup/Restore
# ---------------------------------------------------------------------------
def get_connection() -> sqlite3.Connection:
    LICENSE_DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(LICENSE_DB_PATH), timeout=15.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=NORMAL;")
    return conn


def init_db_and_get_secret() -> str:
    with DB_LOCK:
        LICENSE_DB_PATH.parent.mkdir(parents=True, exist_ok=True)
        LICENSE_JSON_PATH.parent.mkdir(parents=True, exist_ok=True)

        conn = get_connection()
        try:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS licenses (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    device_id TEXT UNIQUE,
                    license_key TEXT UNIQUE NOT NULL,
                    status TEXT NOT NULL DEFAULT 'inactive',
                    expires_at TEXT,
                    app_version TEXT DEFAULT '',
                    cert_sha256 TEXT DEFAULT '',
                    developer_telegram_id TEXT DEFAULT '',
                    developer_handle TEXT DEFAULT '',
                    note TEXT DEFAULT '',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    last_seen_at TEXT,
                    user_name TEXT DEFAULT '',
                    version_code INTEGER DEFAULT 0,
                    ads_enabled INTEGER NOT NULL DEFAULT 1,
                    last_ad_shown_at TEXT,
                    last_ad_ack_at TEXT
                );

                CREATE INDEX IF NOT EXISTS idx_licenses_device_id ON licenses(device_id);
                CREATE INDEX IF NOT EXISTS idx_licenses_key ON licenses(license_key);

                CREATE TABLE IF NOT EXISTS app_config (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS audit_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    device_id TEXT DEFAULT '',
                    license_key TEXT DEFAULT '',
                    details TEXT NOT NULL
                );
                """
            )

            # Safe non-destructive schema migration for existing SQLite databases
            existing_cols = {
                r["name"]
                for r in conn.execute("PRAGMA table_info(licenses)").fetchall()
            }
            migrations = [
                ("user_name", "TEXT DEFAULT ''"),
                ("version_code", "INTEGER DEFAULT 0"),
                ("ads_enabled", "INTEGER NOT NULL DEFAULT 1"),
                ("last_ad_shown_at", "TEXT"),
                ("last_ad_ack_at", "TEXT"),
            ]
            for col_name, col_def in migrations:
                if col_name not in existing_cols:
                    conn.execute(
                        f"ALTER TABLE licenses ADD COLUMN {col_name} {col_def}"
                    )

            defaults = {
                "update_mode": "false",
                "update_url": DEFAULT_UPDATE_URL,
                "update_message": "",
                "update_updated_at": utc_iso(now_utc()) or "",
                "min_version_code": str(DEFAULT_MIN_VERSION_CODE),
                "block_older_versions": "true" if DEFAULT_BLOCK_OLDER_VERSIONS else "false",
                "global_ads_enabled": "true",
                "ad_url": DEFAULT_AD_URL,
                "ad_zone_id": DEFAULT_AD_ZONE_ID,
                "ad_interval_minutes": f"{DEFAULT_AD_INTERVAL_MINUTES:g}",
                "ad_close_delay_seconds": str(DEFAULT_AD_CLOSE_DELAY_SECONDS),
            }
            for k, v in defaults.items():
                conn.execute(
                    "INSERT OR IGNORE INTO app_config (key, value) VALUES (?, ?)",
                    (k, v),
                )
            # Ensure blank legacy update_url adopts the configured default link
            conn.execute(
                "UPDATE app_config SET value = ? WHERE key = 'update_url' AND TRIM(value) = ''",
                (DEFAULT_UPDATE_URL,),
            )

            env_secret = os.environ.get("ADMIN_SESSION_SECRET", "").strip()
            if env_secret:
                secret = env_secret
            else:
                row = conn.execute(
                    "SELECT value FROM app_config WHERE key = 'session_secret'"
                ).fetchone()
                if row and row["value"]:
                    secret = row["value"]
                else:
                    secret = secrets.token_hex(32)
                    conn.execute(
                        "INSERT OR REPLACE INTO app_config (key, value) VALUES ('session_secret', ?)",
                        (secret,),
                    )

            conn.commit()

            # Ephemeral disk recovery: restore from backup JSON if DB is empty
            count_row = conn.execute("SELECT COUNT(*) AS cnt FROM licenses").fetchone()
            if count_row and count_row["cnt"] == 0 and LICENSE_JSON_PATH.exists():
                _restore_from_json_file_locked(conn, LICENSE_JSON_PATH)
                conn.commit()

            return secret
        finally:
            conn.close()


def _log_audit_locked(
    conn: sqlite3.Connection,
    event_type: str,
    actor: str,
    details: str,
    device_id: Optional[str] = "",
    license_key: Optional[str] = "",
) -> None:
    conn.execute(
        """
        INSERT INTO audit_logs (timestamp, event_type, actor, device_id, license_key, details)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (
            utc_iso(now_utc()),
            event_type,
            actor,
            device_id or "",
            license_key or "",
            details,
        ),
    )
    conn.execute(
        "DELETE FROM audit_logs WHERE id NOT IN (SELECT id FROM audit_logs ORDER BY id DESC LIMIT 500)"
    )


def _safe_int(val: Any, default: int = 0) -> int:
    try:
        return int(float(val))
    except (TypeError, ValueError):
        return default


def _safe_float(val: Any, default: float = 0.0) -> float:
    try:
        return float(val)
    except (TypeError, ValueError):
        return default


def _row_get(row: sqlite3.Row, key: str, default: Any = None) -> Any:
    try:
        return row[key]
    except (IndexError, KeyError):
        return default


def _get_update_config_locked(conn: sqlite3.Connection) -> Dict[str, Any]:
    rows = conn.execute(
        "SELECT key, value FROM app_config WHERE key IN "
        "('update_mode', 'update_url', 'update_message', 'update_updated_at', "
        "'min_version_code', 'block_older_versions')"
    ).fetchall()
    mapping = {r["key"]: r["value"] for r in rows}
    update_url = (mapping.get("update_url") or "").strip() or DEFAULT_UPDATE_URL
    min_vc = max(0, _safe_int(mapping.get("min_version_code"), DEFAULT_MIN_VERSION_CODE))
    block_older = (
        mapping.get("block_older_versions", "true" if DEFAULT_BLOCK_OLDER_VERSIONS else "false")
        .strip()
        .lower()
        == "true"
    )
    return {
        "update_mode": mapping.get("update_mode", "false").lower() == "true",
        "update_url": update_url,
        "update_message": mapping.get("update_message", ""),
        "update_updated_at": mapping.get("update_updated_at", ""),
        "min_version_code": min_vc,
        "block_older_versions": block_older,
    }


def _get_ads_config_locked(conn: sqlite3.Connection) -> Dict[str, Any]:
    rows = conn.execute(
        "SELECT key, value FROM app_config WHERE key IN "
        "('global_ads_enabled', 'ad_url', 'ad_zone_id', 'ad_interval_minutes', 'ad_close_delay_seconds')"
    ).fetchall()
    mapping = {r["key"]: r["value"] for r in rows}
    global_enabled = mapping.get("global_ads_enabled", "true").strip().lower() == "true"
    ad_url = (mapping.get("ad_url") or "").strip() or DEFAULT_AD_URL
    ad_zone_id = (mapping.get("ad_zone_id") or "").strip() or DEFAULT_AD_ZONE_ID
    interval_min = max(
        0.5, min(1440.0, _safe_float(mapping.get("ad_interval_minutes"), DEFAULT_AD_INTERVAL_MINUTES))
    )
    interval_sec = max(30, int(round(interval_min * 60)))
    close_delay = max(
        1, min(60, _safe_int(mapping.get("ad_close_delay_seconds"), DEFAULT_AD_CLOSE_DELAY_SECONDS))
    )
    return {
        "global_ads_enabled": global_enabled,
        "ad_url": ad_url,
        "ad_zone_id": ad_zone_id,
        "ad_interval_minutes": interval_min,
        "ad_interval_seconds": interval_sec,
        "ad_close_delay_seconds": close_delay,
    }


def compute_ad_due(
    server_now: datetime, row: Optional[sqlite3.Row], ads_cfg: Dict[str, Any]
) -> Tuple[bool, bool, Optional[str], int]:
    global_on = bool(ads_cfg.get("global_ads_enabled", True))
    device_on = True if row is None else bool(_safe_int(_row_get(row, "ads_enabled", 1), 1))
    effective_enabled = global_on and device_on
    last_raw = _row_get(row, "last_ad_shown_at") if row is not None else None
    last_dt = parse_utc_iso(last_raw) if last_raw else None
    interval_sec = max(30, int(ads_cfg.get("ad_interval_seconds", 120)))

    if not effective_enabled:
        return False, False, utc_iso(last_dt), 0
    if last_dt is None:
        return True, True, None, 0
    elapsed = (server_now - last_dt).total_seconds()
    if elapsed >= interval_sec:
        return True, True, utc_iso(last_dt), 0
    return True, False, utc_iso(last_dt), max(1, int(round(interval_sec - elapsed)))


def _export_snapshot_dict_locked(conn: sqlite3.Connection) -> Dict[str, Any]:
    licenses = [
        dict(row)
        for row in conn.execute(
            "SELECT device_id, license_key, status, expires_at, app_version, version_code, "
            "user_name, cert_sha256, developer_telegram_id, developer_handle, note, "
            "ads_enabled, last_ad_shown_at, last_ad_ack_at, "
            "created_at, updated_at, last_seen_at "
            "FROM licenses ORDER BY id ASC"
        ).fetchall()
    ]
    return {
        "app_name": APP_NAME,
        "exported_at": utc_iso(now_utc()),
        "update_config": _get_update_config_locked(conn),
        "ads_config": _get_ads_config_locked(conn),
        "licenses": licenses,
    }


def _write_json_backup_locked(conn: sqlite3.Connection) -> None:
    snapshot = _export_snapshot_dict_locked(conn)
    LICENSE_JSON_PATH.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(
        prefix=".licenses_tmp_", suffix=".json", dir=str(LICENSE_JSON_PATH.parent)
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(snapshot, handle, indent=2, ensure_ascii=False)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, LICENSE_JSON_PATH)
    except Exception:
        if os.path.exists(tmp_path):
            os.unlink(tmp_path)
        raise


def _restore_from_json_file_locked(conn: sqlite3.Connection, path: Path) -> Tuple[int, int]:
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return (0, 0)
    return _import_snapshot_dict_locked(conn, raw, actor="boot_restore")


def _import_snapshot_dict_locked(
    conn: sqlite3.Connection, payload: Dict[str, Any], actor: str
) -> Tuple[int, int]:
    imported = 0
    updated = 0
    now_str = utc_iso(now_utc()) or ""

    upd = payload.get("update_config")
    if isinstance(upd, dict):
        conn.execute(
            "INSERT OR REPLACE INTO app_config (key, value) VALUES ('update_mode', ?)",
            ("true" if bool(upd.get("update_mode")) else "false",),
        )
        conn.execute(
            "INSERT OR REPLACE INTO app_config (key, value) VALUES ('update_url', ?)",
            (str(upd.get("update_url") or DEFAULT_UPDATE_URL).strip(),),
        )
        conn.execute(
            "INSERT OR REPLACE INTO app_config (key, value) VALUES ('update_message', ?)",
            (str(upd.get("update_message") or "").strip(),),
        )
        conn.execute(
            "INSERT OR REPLACE INTO app_config (key, value) VALUES ('update_updated_at', ?)",
            (str(upd.get("update_updated_at") or now_str),),
        )
        if "min_version_code" in upd:
            conn.execute(
                "INSERT OR REPLACE INTO app_config (key, value) VALUES ('min_version_code', ?)",
                (str(max(0, _safe_int(upd.get("min_version_code"), DEFAULT_MIN_VERSION_CODE))),),
            )
        if "block_older_versions" in upd:
            conn.execute(
                "INSERT OR REPLACE INTO app_config (key, value) VALUES ('block_older_versions', ?)",
                ("true" if bool(upd.get("block_older_versions")) else "false",),
            )

    ads_in = payload.get("ads_config")
    if isinstance(ads_in, dict):
        if "global_ads_enabled" in ads_in:
            conn.execute(
                "INSERT OR REPLACE INTO app_config (key, value) VALUES ('global_ads_enabled', ?)",
                ("true" if bool(ads_in.get("global_ads_enabled")) else "false",),
            )
        if ads_in.get("ad_url") and validate_http_url(str(ads_in.get("ad_url"))):
            conn.execute(
                "INSERT OR REPLACE INTO app_config (key, value) VALUES ('ad_url', ?)",
                (str(ads_in.get("ad_url")).strip(),),
            )
        if ads_in.get("ad_zone_id") is not None:
            conn.execute(
                "INSERT OR REPLACE INTO app_config (key, value) VALUES ('ad_zone_id', ?)",
                (str(ads_in.get("ad_zone_id") or DEFAULT_AD_ZONE_ID).strip(),),
            )
        if "ad_interval_minutes" in ads_in:
            iv = max(0.5, min(1440.0, _safe_float(ads_in.get("ad_interval_minutes"), DEFAULT_AD_INTERVAL_MINUTES)))
            conn.execute(
                "INSERT OR REPLACE INTO app_config (key, value) VALUES ('ad_interval_minutes', ?)",
                (f"{iv:g}",),
            )
        if "ad_close_delay_seconds" in ads_in:
            cd = max(1, min(60, _safe_int(ads_in.get("ad_close_delay_seconds"), DEFAULT_AD_CLOSE_DELAY_SECONDS)))
            conn.execute(
                "INSERT OR REPLACE INTO app_config (key, value) VALUES ('ad_close_delay_seconds', ?)",
                (str(cd),),
            )

    items = payload.get("licenses")
    if isinstance(items, list):
        for entry in items:
            if not isinstance(entry, dict):
                continue
            dev_id = (entry.get("device_id") or "").strip() or None
            key = (entry.get("license_key") or "").strip()
            if not key and not dev_id:
                continue
            if not key:
                key = generate_license_key()
            status = str(entry.get("status") or "inactive").strip().lower()
            if status not in VALID_STATUSES:
                status = "inactive"
            expires_at = entry.get("expires_at")
            if expires_at is not None:
                parsed_exp = parse_utc_iso(str(expires_at))
                expires_at = utc_iso(parsed_exp) if parsed_exp else None
            user_name = str(entry.get("user_name") or "").strip()[:64]
            version_code = max(0, _safe_int(entry.get("version_code"), 0))
            ads_enabled = 1 if bool(entry.get("ads_enabled", 1)) else 0
            last_ad_shown = utc_iso(parse_utc_iso(entry.get("last_ad_shown_at")))
            last_ad_ack = utc_iso(parse_utc_iso(entry.get("last_ad_ack_at")))

            existing = None
            if dev_id:
                existing = conn.execute(
                    "SELECT * FROM licenses WHERE device_id = ?", (dev_id,)
                ).fetchone()
            if existing is None:
                existing = conn.execute(
                    "SELECT * FROM licenses WHERE license_key = ?", (key,)
                ).fetchone()

            if existing is not None:
                conn.execute(
                    """
                    UPDATE licenses
                    SET device_id = COALESCE(?, device_id),
                        license_key = ?,
                        status = ?,
                        expires_at = ?,
                        note = ?,
                        user_name = CASE WHEN ? != '' THEN ? ELSE user_name END,
                        version_code = CASE WHEN ? > 0 THEN ? ELSE version_code END,
                        ads_enabled = ?,
                        last_ad_shown_at = COALESCE(?, last_ad_shown_at),
                        last_ad_ack_at = COALESCE(?, last_ad_ack_at),
                        updated_at = ?
                    WHERE id = ?
                    """,
                    (
                        dev_id,
                        key,
                        status,
                        expires_at,
                        str(entry.get("note") or _row_get(existing, "note", "") or ""),
                        user_name,
                        user_name,
                        version_code,
                        version_code,
                        ads_enabled,
                        last_ad_shown,
                        last_ad_ack,
                        now_str,
                        existing["id"],
                    ),
                )
                updated += 1
            else:
                conn.execute(
                    """
                    INSERT INTO licenses (
                        device_id, license_key, status, expires_at, app_version, version_code,
                        user_name, cert_sha256, developer_telegram_id, developer_handle,
                        note, ads_enabled, last_ad_shown_at, last_ad_ack_at,
                        created_at, updated_at, last_seen_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        dev_id,
                        key,
                        status,
                        expires_at,
                        str(entry.get("app_version") or ""),
                        version_code,
                        user_name,
                        str(entry.get("cert_sha256") or ""),
                        str(entry.get("developer_telegram_id") or DEVELOPER_TELEGRAM_ID),
                        str(entry.get("developer_handle") or DEVELOPER_HANDLE),
                        str(entry.get("note") or ""),
                        ads_enabled,
                        last_ad_shown,
                        last_ad_ack,
                        str(entry.get("created_at") or now_str),
                        now_str,
                        entry.get("last_seen_at"),
                    ),
                )
                imported += 1

    _log_audit_locked(
        conn,
        "JSON_IMPORT",
        actor,
        f"JSON import completed: imported={imported}, updated={updated}",
    )
    return imported, updated


# ---------------------------------------------------------------------------
# Flask App Initialization
# ---------------------------------------------------------------------------
app = Flask(__name__)
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)
app.config["SECRET_KEY"] = init_db_and_get_secret()
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(days=30)
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = (
    os.environ.get("SESSION_COOKIE_SECURE", "true" if os.environ.get("RENDER") else "false")
    .strip()
    .lower()
    == "true"
)
app.config["MAX_CONTENT_LENGTH"] = 4 * 1024 * 1024


# ---------------------------------------------------------------------------
# Authentication Helpers
# ---------------------------------------------------------------------------
def is_admin_authenticated() -> bool:
    if session.get("admin_authenticated") is True and session.get("admin_user") == ADMIN_USERNAME:
        return True
    if ADMIN_TOKEN:
        header_token = request.headers.get("X-Admin-Token", "").strip()
        if header_token and hmac.compare_digest(header_token, ADMIN_TOKEN):
            return True
    return False


def require_admin_api(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not is_admin_authenticated():
            return jsonify({"ok": False, "error": "Unauthorized"}), 401
        return fn(*args, **kwargs)

    return wrapper


# ---------------------------------------------------------------------------
# Server-Time License Evaluation Engine
# ---------------------------------------------------------------------------
def evaluate_license_row(
    conn: sqlite3.Connection, row: sqlite3.Row, server_now: datetime
) -> Tuple[bool, str, str, Optional[str], int]:
    status = (row["status"] or "inactive").strip().lower()
    expires_dt = parse_utc_iso(row["expires_at"])

    if status == "blocked":
        return False, "blocked", "License active kora nai", utc_iso(expires_dt), 0

    if status == "expired":
        return False, "expired", "License expired, please active license", utc_iso(expires_dt), 0

    if status == "active":
        if expires_dt is None:
            return False, "inactive", "License active kora nai", None, 0

        delta_sec = (expires_dt - server_now).total_seconds()
        if delta_sec <= 0:
            conn.execute(
                "UPDATE licenses SET status = 'expired', updated_at = ? WHERE id = ?",
                (utc_iso(server_now), row["id"]),
            )
            _log_audit_locked(
                conn,
                "LICENSE_EXPIRED",
                "system",
                "License auto-expired at server UTC boundary",
                device_id=row["device_id"],
                license_key=row["license_key"],
            )
            _write_json_backup_locked(conn)
            return False, "expired", "License expired, please active license", utc_iso(expires_dt), 0

        remaining = max(1, int(delta_sec))
        return True, "active", "License active", utc_iso(expires_dt), remaining

    return False, "inactive", "License active kora nai", utc_iso(expires_dt), 0


def build_license_response(
    allowed: bool,
    state: str,
    message: str,
    device_id: str,
    license_key: str,
    expires_at: Optional[str],
    remaining_seconds: int,
    server_now: datetime,
    update_cfg: Dict[str, Any],
    ads_cfg: Dict[str, Any],
    force_update: bool = False,
    reason: str = "",
    user_name: str = "",
    version_code: int = 0,
    ads_enabled: bool = True,
    ad_due: bool = False,
    last_ad_shown_at: Optional[str] = None,
    next_ad_in_seconds: int = 0,
) -> Dict[str, Any]:
    return {
        "allowed": bool(allowed),
        "state": state,
        "reason": reason,
        "message": message,
        "device_id": device_id,
        "license_key": license_key,
        "user_name": user_name,
        "version_code": int(version_code),
        "expires_at": expires_at,
        "remaining_seconds": max(0, int(remaining_seconds)),
        "heartbeat_seconds": HEARTBEAT_INTERVAL_SEC,
        "developer_contact_url": DEVELOPER_CONTACT_URL,
        "server_time": utc_iso(server_now),
        "force_update": bool(force_update),
        "min_version_code": int(update_cfg.get("min_version_code", DEFAULT_MIN_VERSION_CODE)),
        "block_older_versions": bool(update_cfg.get("block_older_versions", True)),
        "update_mode": bool(update_cfg.get("update_mode", False)),
        "update_url": str(update_cfg.get("update_url") or DEFAULT_UPDATE_URL),
        "update_message": str(update_cfg.get("update_message", "")),
        "update_updated_at": str(update_cfg.get("update_updated_at", "")),
        "ads_enabled": bool(ads_enabled),
        "global_ads_enabled": bool(ads_cfg.get("global_ads_enabled", True)),
        "ad_due": bool(ad_due),
        "ad_url": str(ads_cfg.get("ad_url") or DEFAULT_AD_URL),
        "ad_zone_id": str(ads_cfg.get("ad_zone_id") or DEFAULT_AD_ZONE_ID),
        "ad_interval_minutes": float(ads_cfg.get("ad_interval_minutes", DEFAULT_AD_INTERVAL_MINUTES)),
        "ad_interval_seconds": int(ads_cfg.get("ad_interval_seconds", 120)),
        "ad_close_delay_seconds": int(ads_cfg.get("ad_close_delay_seconds", DEFAULT_AD_CLOSE_DELAY_SECONDS)),
        "last_ad_shown_at": last_ad_shown_at,
        "next_ad_in_seconds": max(0, int(next_ad_in_seconds)),
    }


def _find_or_bind_license_row(
    conn: sqlite3.Connection,
    device_id: str,
    license_key: str,
    now_str: str,
) -> Tuple[Optional[sqlite3.Row], bool]:
    by_device = (
        conn.execute("SELECT * FROM licenses WHERE device_id = ?", (device_id,)).fetchone()
        if device_id
        else None
    )
    by_key = (
        conn.execute(
            "SELECT * FROM licenses WHERE UPPER(license_key) = UPPER(?)",
            (license_key,),
        ).fetchone()
        if license_key
        else None
    )

    target_row = by_device
    key_conflict = False

    if by_key is not None:
        key_owner = (by_key["device_id"] or "").strip()
        if not key_owner:
            # Bind unbound license key to this device cleanly
            if by_device is not None and by_device["id"] != by_key["id"]:
                if (by_device["status"] or "").lower() == "inactive":
                    conn.execute("DELETE FROM licenses WHERE id = ?", (by_device["id"],))
                    conn.execute(
                        "UPDATE licenses SET device_id = ?, updated_at = ? WHERE id = ?",
                        (device_id, now_str, by_key["id"]),
                    )
                    target_row = conn.execute(
                        "SELECT * FROM licenses WHERE id = ?", (by_key["id"],)
                    ).fetchone()
                else:
                    target_row = by_device
            else:
                conn.execute(
                    "UPDATE licenses SET device_id = ?, updated_at = ? WHERE id = ?",
                    (device_id or None, now_str, by_key["id"]),
                )
                target_row = conn.execute(
                    "SELECT * FROM licenses WHERE id = ?", (by_key["id"],)
                ).fetchone()
        elif not device_id or key_owner == device_id:
            target_row = by_key
        else:
            key_conflict = True
            target_row = by_key

    return target_row, key_conflict


def process_client_license_request(is_heartbeat: bool) -> Tuple[Dict[str, Any], int]:
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        payload = {}

    device_id = (
        str(payload.get("device_id") or request.headers.get("X-Device-Id") or "")
        .strip()[:128]
    )
    license_key = str(payload.get("license_key") or "").strip()[:128]
    user_name = str(payload.get("user_name") or "").strip()[:64]
    app_version = (
        str(payload.get("app_version") or request.headers.get("X-App-Version") or "")
        .strip()[:64]
    )
    client_version_code = max(
        0,
        _safe_int(
            payload.get("version_code")
            if payload.get("version_code") is not None
            else request.headers.get("X-Version-Code"),
            0,
        ),
    )
    cert_sha256 = (
        str(payload.get("cert_sha256") or request.headers.get("X-Cert-Sha256") or "")
        .strip()[:128]
    )
    dev_tg_id = (
        str(payload.get("developer_telegram_id") or DEVELOPER_TELEGRAM_ID).strip()[:32]
    )
    dev_handle = (
        str(payload.get("developer_handle") or DEVELOPER_HANDLE).strip()[:64]
    )
    inline_ad_ack = bool(payload.get("ad_ack", False))

    server_now = now_utc()
    now_str = utc_iso(server_now) or ""

    if not device_id and not license_key:
        with DB_LOCK:
            conn = get_connection()
            try:
                update_cfg = _get_update_config_locked(conn)
                ads_cfg = _get_ads_config_locked(conn)
            finally:
                conn.close()
        return (
            build_license_response(
                allowed=False,
                state="inactive",
                message="License active kora nai",
                device_id="",
                license_key="",
                expires_at=None,
                remaining_seconds=0,
                server_now=server_now,
                update_cfg=update_cfg,
                ads_cfg=ads_cfg,
            ),
            400,
        )

    with DB_LOCK:
        conn = get_connection()
        try:
            update_cfg = _get_update_config_locked(conn)
            ads_cfg = _get_ads_config_locked(conn)
            target_row, key_conflict = _find_or_bind_license_row(
                conn, device_id, license_key, now_str
            )

            if key_conflict and target_row is not None:
                _log_audit_locked(
                    conn,
                    "KEY_DEVICE_MISMATCH",
                    "api",
                    f"Device {device_id} attempted key bound to {target_row['device_id']}",
                    device_id=device_id,
                    license_key=license_key,
                )
                conn.commit()
                return (
                    build_license_response(
                        allowed=False,
                        state="blocked",
                        reason="key_device_mismatch",
                        message="License active kora nai",
                        device_id=device_id,
                        license_key=license_key,
                        expires_at=None,
                        remaining_seconds=0,
                        server_now=server_now,
                        update_cfg=update_cfg,
                        ads_cfg=ads_cfg,
                        user_name=user_name,
                        version_code=client_version_code,
                    ),
                    200,
                )

            if target_row is None:
                new_key = generate_license_key()
                while conn.execute(
                    "SELECT 1 FROM licenses WHERE license_key = ?", (new_key,)
                ).fetchone():
                    new_key = generate_license_key()

                conn.execute(
                    """
                    INSERT INTO licenses (
                        device_id, license_key, status, expires_at, app_version, version_code,
                        user_name, cert_sha256, developer_telegram_id, developer_handle,
                        note, ads_enabled, created_at, updated_at, last_seen_at
                    )
                    VALUES (?, ?, 'inactive', NULL, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?)
                    """,
                    (
                        device_id or None,
                        new_key,
                        app_version,
                        client_version_code,
                        user_name,
                        cert_sha256,
                        dev_tg_id,
                        dev_handle,
                        "Auto-registered on first check",
                        now_str,
                        now_str,
                        now_str,
                    ),
                )
                _log_audit_locked(
                    conn,
                    "AUTO_REGISTER",
                    "api",
                    f"Auto-registered device (name={user_name or '-'}, v={app_version or 'unknown'}, vc={client_version_code})",
                    device_id=device_id,
                    license_key=new_key,
                )
                _write_json_backup_locked(conn)
                target_row = conn.execute(
                    "SELECT * FROM licenses WHERE license_key = ?", (new_key,)
                ).fetchone()
            else:
                conn.execute(
                    """
                    UPDATE licenses
                    SET app_version = CASE WHEN ? != '' THEN ? ELSE app_version END,
                        version_code = CASE WHEN ? > 0 THEN ? ELSE version_code END,
                        user_name = CASE WHEN ? != '' THEN ? ELSE user_name END,
                        cert_sha256 = CASE WHEN ? != '' THEN ? ELSE cert_sha256 END,
                        developer_telegram_id = CASE WHEN ? != '' THEN ? ELSE developer_telegram_id END,
                        developer_handle = CASE WHEN ? != '' THEN ? ELSE developer_handle END,
                        last_seen_at = ?
                    WHERE id = ?
                    """,
                    (
                        app_version,
                        app_version,
                        client_version_code,
                        client_version_code,
                        user_name,
                        user_name,
                        cert_sha256,
                        cert_sha256,
                        dev_tg_id,
                        dev_tg_id,
                        dev_handle,
                        dev_handle,
                        now_str,
                        target_row["id"],
                    ),
                )
                target_row = conn.execute(
                    "SELECT * FROM licenses WHERE id = ?", (target_row["id"],)
                ).fetchone()

            if inline_ad_ack and target_row is not None:
                conn.execute(
                    """
                    UPDATE licenses
                    SET last_ad_shown_at = ?, last_ad_ack_at = ?, updated_at = ?
                    WHERE id = ?
                    """,
                    (now_str, now_str, now_str, target_row["id"]),
                )
                _log_audit_locked(
                    conn,
                    "AD_ACKNOWLEDGED",
                    "api",
                    "Ad acknowledged via heartbeat",
                    device_id=target_row["device_id"] or device_id,
                    license_key=target_row["license_key"],
                )
                _write_json_backup_locked(conn)
                target_row = conn.execute(
                    "SELECT * FROM licenses WHERE id = ?", (target_row["id"],)
                ).fetchone()

            eff_user_name = str(_row_get(target_row, "user_name", "") or user_name)
            eff_vc = max(client_version_code, _safe_int(_row_get(target_row, "version_code", 0), 0))
            ads_enabled, ad_due, last_ad_iso, next_ad_sec = compute_ad_due(
                server_now, target_row, ads_cfg
            )

            # Automatic Old-Version Shutdown & Build-Bump Enforcement (NO device ban/unbind)
            min_vc = int(update_cfg.get("min_version_code", DEFAULT_MIN_VERSION_CODE))
            block_older = bool(update_cfg.get("block_older_versions", True))
            if block_older and min_vc > 0 and client_version_code < min_vc:
                # Read license metadata without mutating status or unbinding
                _, _, _, expires_iso, remaining = evaluate_license_row(
                    conn, target_row, server_now
                )
                if not is_heartbeat:
                    _log_audit_locked(
                        conn,
                        "VERSION_OUTDATED_BLOCK",
                        "api",
                        f"Blocked old build vc={client_version_code} < min={min_vc} (no ban)",
                        device_id=target_row["device_id"] or device_id,
                        license_key=target_row["license_key"],
                    )
                conn.commit()
                return (
                    build_license_response(
                        allowed=False,
                        state="update_required",
                        reason="version_outdated",
                        message=f"Update required (minimum build v{min_vc}). Download the latest APK to continue.",
                        device_id=target_row["device_id"] or device_id,
                        license_key=target_row["license_key"],
                        expires_at=expires_iso,
                        remaining_seconds=remaining,
                        server_now=server_now,
                        update_cfg=update_cfg,
                        ads_cfg=ads_cfg,
                        force_update=True,
                        user_name=eff_user_name,
                        version_code=client_version_code,
                        ads_enabled=ads_enabled,
                        ad_due=False,
                        last_ad_shown_at=last_ad_iso,
                        next_ad_in_seconds=next_ad_sec,
                    ),
                    200,
                )

            allowed, state, message, expires_iso, remaining = evaluate_license_row(
                conn, target_row, server_now
            )

            if not is_heartbeat:
                _log_audit_locked(
                    conn,
                    "LICENSE_CHECK",
                    "api",
                    f"state={state} allowed={allowed} vc={client_version_code} ad_due={ad_due} rem={remaining}s",
                    device_id=target_row["device_id"] or device_id,
                    license_key=target_row["license_key"],
                )
            conn.commit()

            return (
                build_license_response(
                    allowed=allowed,
                    state=state,
                    reason=state,
                    message=message,
                    device_id=target_row["device_id"] or device_id,
                    license_key=target_row["license_key"],
                    expires_at=expires_iso,
                    remaining_seconds=remaining,
                    server_now=server_now,
                    update_cfg=update_cfg,
                    ads_cfg=ads_cfg,
                    force_update=False,
                    user_name=eff_user_name,
                    version_code=eff_vc,
                    ads_enabled=ads_enabled,
                    ad_due=ad_due if allowed else False,
                    last_ad_shown_at=last_ad_iso,
                    next_ad_in_seconds=next_ad_sec,
                ),
                200,
            )
        finally:
            conn.close()


# ---------------------------------------------------------------------------
# Public / Client Routes
# ---------------------------------------------------------------------------
@app.get("/")
def root_status():
    return jsonify({"service": APP_NAME, "status": "ok"}), 200


@app.get("/health")
def health_check():
    return jsonify(
        {
            "status": "ok",
            "app_name": APP_NAME,
            "server_time": utc_iso(now_utc()),
        }
    ), 200


@app.post("/api/license/check")
def api_license_check():
    body, code = process_client_license_request(is_heartbeat=False)
    return jsonify(body), code


@app.post("/api/license/heartbeat")
def api_license_heartbeat():
    body, code = process_client_license_request(is_heartbeat=True)
    return jsonify(body), code


@app.post("/api/ads/ack")
def api_ads_ack():
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        payload = {}

    device_id = (
        str(payload.get("device_id") or request.headers.get("X-Device-Id") or "")
        .strip()[:128]
    )
    license_key = str(payload.get("license_key") or "").strip()[:128]
    user_name = str(payload.get("user_name") or "").strip()[:64]
    app_version = (
        str(payload.get("app_version") or request.headers.get("X-App-Version") or "")
        .strip()[:64]
    )
    client_version_code = max(0, _safe_int(payload.get("version_code"), 0))
    zone_id = str(payload.get("ad_zone_id") or "").strip()[:64]

    if not device_id and not license_key:
        return jsonify({"ok": False, "error": "device_id or license_key required"}), 400

    server_now = now_utc()
    now_str = utc_iso(server_now) or ""

    with DB_LOCK:
        conn = get_connection()
        try:
            update_cfg = _get_update_config_locked(conn)
            ads_cfg = _get_ads_config_locked(conn)
            row, conflict = _find_or_bind_license_row(
                conn, device_id, license_key, now_str
            )
            if conflict or row is None:
                return jsonify({"ok": False, "error": "License device not found"}), 404

            conn.execute(
                """
                UPDATE licenses
                SET last_ad_shown_at = ?,
                    last_ad_ack_at = ?,
                    last_seen_at = ?,
                    user_name = CASE WHEN ? != '' THEN ? ELSE user_name END,
                    app_version = CASE WHEN ? != '' THEN ? ELSE app_version END,
                    version_code = CASE WHEN ? > 0 THEN ? ELSE version_code END,
                    updated_at = ?
                WHERE id = ?
                """,
                (
                    now_str,
                    now_str,
                    now_str,
                    user_name,
                    user_name,
                    app_version,
                    app_version,
                    client_version_code,
                    client_version_code,
                    now_str,
                    row["id"],
                ),
            )
            _log_audit_locked(
                conn,
                "AD_ACKNOWLEDGED",
                "api",
                f"Smartlink ad completed (zone={zone_id or ads_cfg['ad_zone_id']})",
                device_id=row["device_id"] or device_id,
                license_key=row["license_key"],
            )
            _write_json_backup_locked(conn)
            row = conn.execute(
                "SELECT * FROM licenses WHERE id = ?", (row["id"],)
            ).fetchone()

            allowed, state, message, expires_iso, remaining = evaluate_license_row(
                conn, row, server_now
            )
            ads_enabled, ad_due, last_ad_iso, next_ad_sec = compute_ad_due(
                server_now, row, ads_cfg
            )
            conn.commit()
            resp = build_license_response(
                allowed=allowed,
                state=state,
                reason=state,
                message=message,
                device_id=row["device_id"] or device_id,
                license_key=row["license_key"],
                expires_at=expires_iso,
                remaining_seconds=remaining,
                server_now=server_now,
                update_cfg=update_cfg,
                ads_cfg=ads_cfg,
                user_name=str(_row_get(row, "user_name", "") or ""),
                version_code=_safe_int(_row_get(row, "version_code", 0), 0),
                ads_enabled=ads_enabled,
                ad_due=ad_due,
                last_ad_shown_at=last_ad_iso,
                next_ad_in_seconds=next_ad_sec,
            )
            resp["ok"] = True
            return jsonify(resp), 200
        finally:
            conn.close()


# ---------------------------------------------------------------------------
# Admin Auth Routes
# ---------------------------------------------------------------------------
@app.post("/api/admin/login")
def api_admin_login():
    data = request.get_json(silent=True) or request.form.to_dict() or {}
    username = str(data.get("username") or "")
    password = str(data.get("password") or "")

    user_ok = hmac.compare_digest(username, ADMIN_USERNAME)
    pass_ok = hmac.compare_digest(password, ADMIN_PASSWORD)
    if not (user_ok and pass_ok):
        with DB_LOCK:
            conn = get_connection()
            try:
                _log_audit_locked(
                    conn,
                    "ADMIN_LOGIN_FAILED",
                    username or "unknown",
                    f"Failed login from {request.remote_addr}",
                )
                conn.commit()
            finally:
                conn.close()
        return jsonify({"ok": False, "error": "Invalid username or password"}), 401

    session.permanent = True
    session["admin_authenticated"] = True
    session["admin_user"] = ADMIN_USERNAME

    with DB_LOCK:
        conn = get_connection()
        try:
            _log_audit_locked(
                conn,
                "ADMIN_LOGIN",
                ADMIN_USERNAME,
                f"Admin logged in from {request.remote_addr}",
            )
            conn.commit()
        finally:
            conn.close()

    return jsonify({"ok": True, "username": ADMIN_USERNAME}), 200


@app.post("/api/admin/logout")
def api_admin_logout():
    actor = session.get("admin_user") or ADMIN_USERNAME
    session.clear()
    with DB_LOCK:
        conn = get_connection()
        try:
            _log_audit_locked(conn, "ADMIN_LOGOUT", str(actor), "Admin signed out")
            conn.commit()
        finally:
            conn.close()
    return jsonify({"ok": True}), 200


# ---------------------------------------------------------------------------
# App Update Mode Admin Endpoints
# ---------------------------------------------------------------------------
@app.get("/api/admin/update")
@require_admin_api
def api_admin_get_update():
    with DB_LOCK:
        conn = get_connection()
        try:
            return jsonify({"ok": True, **_get_update_config_locked(conn)}), 200
        finally:
            conn.close()


@app.post("/api/admin/update/set")
@require_admin_api
def api_admin_set_update():
    data = request.get_json(silent=True) or {}
    update_url = str(data.get("update_url") or data.get("download_url") or "").strip()
    update_message = str(
        data.get("update_message") or data.get("release_notes") or ""
    ).strip()

    if update_url and not validate_http_url(update_url):
        return jsonify(
            {"ok": False, "error": "Update Download Link must start with http:// or https://"}
        ), 400

    now_str = utc_iso(now_utc()) or ""
    with DB_LOCK:
        conn = get_connection()
        try:
            conn.execute(
                "INSERT OR REPLACE INTO app_config (key, value) VALUES ('update_mode', 'true')"
            )
            conn.execute(
                "INSERT OR REPLACE INTO app_config (key, value) VALUES ('update_url', ?)",
                (update_url,),
            )
            conn.execute(
                "INSERT OR REPLACE INTO app_config (key, value) VALUES ('update_message', ?)",
                (update_message,),
            )
            conn.execute(
                "INSERT OR REPLACE INTO app_config (key, value) VALUES ('update_updated_at', ?)",
                (now_str,),
            )
            _log_audit_locked(
                conn,
                "UPDATE_MODE_ENABLED",
                ADMIN_USERNAME,
                f"Update Mode enabled: url={update_url or '(none)'}",
            )
            _write_json_backup_locked(conn)
            conn.commit()
            return jsonify({"ok": True, **_get_update_config_locked(conn)}), 200
        finally:
            conn.close()


@app.post("/api/admin/update/cancel")
@require_admin_api
def api_admin_cancel_update():
    now_str = utc_iso(now_utc()) or ""
    with DB_LOCK:
        conn = get_connection()
        try:
            conn.execute(
                "INSERT OR REPLACE INTO app_config (key, value) VALUES ('update_mode', 'false')"
            )
            conn.execute(
                "INSERT OR REPLACE INTO app_config (key, value) VALUES ('update_updated_at', ?)",
                (now_str,),
            )
            _log_audit_locked(
                conn,
                "UPDATE_MODE_CANCELED",
                ADMIN_USERNAME,
                "Update Mode canceled by admin",
            )
            _write_json_backup_locked(conn)
            conn.commit()
            return jsonify({"ok": True, **_get_update_config_locked(conn)}), 200
        finally:
            conn.close()


@app.post("/api/admin/version/config")
@require_admin_api
def api_admin_version_config():
    data = request.get_json(silent=True) or {}
    min_vc = max(0, min(999999, _safe_int(data.get("min_version_code"), DEFAULT_MIN_VERSION_CODE)))
    block_older = bool(data.get("block_older_versions", True))
    update_url = str(data.get("update_url") or DEFAULT_UPDATE_URL).strip()
    if not validate_http_url(update_url):
        return jsonify({"ok": False, "error": "Update URL must start with http:// or https://"}), 400
    now_str = utc_iso(now_utc()) or ""
    with DB_LOCK:
        conn = get_connection()
        try:
            conn.execute(
                "INSERT OR REPLACE INTO app_config (key, value) VALUES ('min_version_code', ?)",
                (str(min_vc),),
            )
            conn.execute(
                "INSERT OR REPLACE INTO app_config (key, value) VALUES ('block_older_versions', ?)",
                ("true" if block_older else "false",),
            )
            conn.execute(
                "INSERT OR REPLACE INTO app_config (key, value) VALUES ('update_url', ?)",
                (update_url,),
            )
            conn.execute(
                "INSERT OR REPLACE INTO app_config (key, value) VALUES ('update_updated_at', ?)",
                (now_str,),
            )
            _log_audit_locked(
                conn,
                "VERSION_GATE_UPDATED",
                ADMIN_USERNAME,
                f"min_version_code={min_vc} block_older={block_older} url={update_url}",
            )
            _write_json_backup_locked(conn)
            conn.commit()
            return jsonify({"ok": True, **_get_update_config_locked(conn)}), 200
        finally:
            conn.close()


@app.post("/api/admin/ads/config")
@require_admin_api
def api_admin_ads_config():
    data = request.get_json(silent=True) or {}
    global_enabled = bool(data.get("global_ads_enabled", True))
    ad_url = str(data.get("ad_url") or DEFAULT_AD_URL).strip()
    ad_zone_id = str(data.get("ad_zone_id") or DEFAULT_AD_ZONE_ID).strip()[:64]
    interval_min = max(0.5, min(1440.0, _safe_float(data.get("ad_interval_minutes"), DEFAULT_AD_INTERVAL_MINUTES)))
    close_delay = max(1, min(60, _safe_int(data.get("ad_close_delay_seconds"), DEFAULT_AD_CLOSE_DELAY_SECONDS)))

    if not validate_http_url(ad_url):
        return jsonify({"ok": False, "error": "Ad URL must start with http:// or https://"}), 400

    with DB_LOCK:
        conn = get_connection()
        try:
            conn.execute(
                "INSERT OR REPLACE INTO app_config (key, value) VALUES ('global_ads_enabled', ?)",
                ("true" if global_enabled else "false",),
            )
            conn.execute(
                "INSERT OR REPLACE INTO app_config (key, value) VALUES ('ad_url', ?)",
                (ad_url,),
            )
            conn.execute(
                "INSERT OR REPLACE INTO app_config (key, value) VALUES ('ad_zone_id', ?)",
                (ad_zone_id,),
            )
            conn.execute(
                "INSERT OR REPLACE INTO app_config (key, value) VALUES ('ad_interval_minutes', ?)",
                (f"{interval_min:g}",),
            )
            conn.execute(
                "INSERT OR REPLACE INTO app_config (key, value) VALUES ('ad_close_delay_seconds', ?)",
                (str(close_delay),),
            )
            _log_audit_locked(
                conn,
                "ADS_CONFIG_UPDATED",
                ADMIN_USERNAME,
                f"enabled={global_enabled} interval={interval_min:g}m delay={close_delay}s zone={ad_zone_id}",
            )
            _write_json_backup_locked(conn)
            conn.commit()
            return jsonify({"ok": True, **_get_ads_config_locked(conn)}), 200
        finally:
            conn.close()


# ---------------------------------------------------------------------------
# License CRUD, Bulk .txt Import, Logs & Backup Endpoints
# ---------------------------------------------------------------------------
@app.get("/api/admin/dashboard")
@require_admin_api
def api_admin_dashboard():
    server_now = now_utc()
    with DB_LOCK:
        conn = get_connection()
        try:
            ads_cfg = _get_ads_config_locked(conn)
            update_cfg = _get_update_config_locked(conn)
            rows = conn.execute(
                "SELECT * FROM licenses ORDER BY updated_at DESC, id DESC"
            ).fetchall()
            licenses_out: List[Dict[str, Any]] = []
            counts = {"total": 0, "active": 0, "inactive": 0, "expired": 0, "blocked": 0}

            for row in rows:
                allowed, eff_state, _, expires_iso, remaining = evaluate_license_row(
                    conn, row, server_now
                )
                eff_ads, ad_due, last_ad_iso, next_ad_sec = compute_ad_due(
                    server_now, row, ads_cfg
                )
                counts["total"] += 1
                counts[eff_state] = counts.get(eff_state, 0) + 1
                licenses_out.append(
                    {
                        "id": row["id"],
                        "device_id": row["device_id"] or "",
                        "user_name": str(_row_get(row, "user_name", "") or ""),
                        "license_key": row["license_key"],
                        "status": eff_state,
                        "allowed": allowed,
                        "expires_at": expires_iso,
                        "remaining_seconds": remaining,
                        "app_version": row["app_version"] or "",
                        "version_code": _safe_int(_row_get(row, "version_code", 0), 0),
                        "cert_sha256": row["cert_sha256"] or "",
                        "note": row["note"] or "",
                        "ads_enabled": bool(_safe_int(_row_get(row, "ads_enabled", 1), 1)),
                        "effective_ads_enabled": eff_ads,
                        "ad_due": ad_due,
                        "last_ad_shown_at": last_ad_iso,
                        "last_ad_ack_at": _row_get(row, "last_ad_ack_at"),
                        "next_ad_in_seconds": next_ad_sec,
                        "created_at": row["created_at"],
                        "updated_at": row["updated_at"],
                        "last_seen_at": row["last_seen_at"],
                    }
                )

            logs = [
                dict(r)
                for r in conn.execute(
                    "SELECT id, timestamp, event_type, actor, device_id, license_key, details "
                    "FROM audit_logs ORDER BY id DESC LIMIT 120"
                ).fetchall()
            ]
            conn.commit()

            return jsonify(
                {
                    "ok": True,
                    "app_name": APP_NAME,
                    "server_time": utc_iso(server_now),
                    "heartbeat_seconds": HEARTBEAT_INTERVAL_SEC,
                    "developer": {
                        "handle": DEVELOPER_HANDLE,
                        "telegram_id": DEVELOPER_TELEGRAM_ID,
                        "contact_url": DEVELOPER_CONTACT_URL,
                    },
                    "stats": counts,
                    "update_config": update_cfg,
                    "ads_config": ads_cfg,
                    "licenses": licenses_out,
                    "logs": logs,
                }
            ), 200
        finally:
            conn.close()


@app.post("/api/admin/licenses/save")
@require_admin_api
def api_admin_save_license():
    data = request.get_json(silent=True) or {}
    row_id = data.get("id")
    device_id = str(data.get("device_id") or "").strip() or None
    user_name = str(data.get("user_name") or "").strip()[:64]
    license_key = str(data.get("license_key") or "").strip()
    status = str(data.get("status") or "active").strip().lower()
    days_raw = data.get("days")
    expires_raw = str(data.get("expires_at") or "").strip()
    extend_existing = bool(data.get("extend_existing", False))
    ads_enabled_raw = data.get("ads_enabled", None)
    note = str(data.get("note") or "").strip()

    if status not in VALID_STATUSES:
        return jsonify({"ok": False, "error": "Invalid status"}), 400
    if not device_id and not license_key:
        return jsonify({"ok": False, "error": "Device ID or License Key is required"}), 400

    server_now = now_utc()
    now_str = utc_iso(server_now) or ""

    with DB_LOCK:
        conn = get_connection()
        try:
            existing = None
            if row_id is not None:
                existing = conn.execute(
                    "SELECT * FROM licenses WHERE id = ?", (int(row_id),)
                ).fetchone()
            if existing is None and device_id:
                existing = conn.execute(
                    "SELECT * FROM licenses WHERE device_id = ?", (device_id,)
                ).fetchone()
            if existing is None and license_key:
                existing = conn.execute(
                    "SELECT * FROM licenses WHERE UPPER(license_key) = UPPER(?)",
                    (license_key,),
                ).fetchone()

            if not license_key:
                license_key = existing["license_key"] if existing else generate_license_key()

            final_expires: Optional[str] = None
            if status == "active":
                if expires_raw:
                    parsed = parse_utc_iso(expires_raw)
                    if parsed is None:
                        return jsonify(
                            {"ok": False, "error": "Invalid Expires At ISO-8601 UTC format"}
                        ), 400
                    final_expires = utc_iso(parsed)
                else:
                    try:
                        days_val = float(days_raw) if days_raw not in (None, "") else float(DEFAULT_VALID_DAYS)
                    except (TypeError, ValueError):
                        return jsonify({"ok": False, "error": "Days must be a valid number"}), 400
                    days_val = max(0.0007, min(days_val, 3650.0))
                    base_dt = server_now
                    if extend_existing and existing is not None:
                        old_exp = parse_utc_iso(existing["expires_at"])
                        if old_exp and old_exp > server_now:
                            base_dt = old_exp
                    final_expires = utc_iso(base_dt + timedelta(days=days_val))
            elif status == "expired":
                final_expires = now_str
            else:
                if expires_raw:
                    parsed = parse_utc_iso(expires_raw)
                    final_expires = utc_iso(parsed) if parsed else None
                elif existing is not None:
                    final_expires = existing["expires_at"]

            ads_enabled_val = (
                (1 if bool(ads_enabled_raw) else 0)
                if ads_enabled_raw is not None
                else (_safe_int(_row_get(existing, "ads_enabled", 1), 1) if existing else 1)
            )

            if existing is not None:
                conn.execute(
                    """
                    UPDATE licenses
                    SET device_id = ?,
                        user_name = CASE WHEN ? != '' THEN ? ELSE user_name END,
                        license_key = ?,
                        status = ?,
                        expires_at = ?,
                        note = ?,
                        ads_enabled = ?,
                        updated_at = ?
                    WHERE id = ?
                    """,
                    (
                        device_id if device_id is not None else existing["device_id"],
                        user_name,
                        user_name,
                        license_key,
                        status,
                        final_expires,
                        note,
                        ads_enabled_val,
                        now_str,
                        existing["id"],
                    ),
                )
                action_label = "LICENSE_UPDATED"
            else:
                conn.execute(
                    """
                    INSERT INTO licenses (
                        device_id, user_name, license_key, status, expires_at,
                        developer_telegram_id, developer_handle, note,
                        ads_enabled, created_at, updated_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        device_id,
                        user_name,
                        license_key,
                        status,
                        final_expires,
                        DEVELOPER_TELEGRAM_ID,
                        DEVELOPER_HANDLE,
                        note,
                        ads_enabled_val,
                        now_str,
                        now_str,
                    ),
                )
                action_label = "LICENSE_CREATED"

            _log_audit_locked(
                conn,
                action_label,
                ADMIN_USERNAME,
                f"status={status} expires_at={final_expires} ads={ads_enabled_val}",
                device_id=device_id,
                license_key=license_key,
            )
            _write_json_backup_locked(conn)
            conn.commit()
            return jsonify({"ok": True, "license_key": license_key, "expires_at": final_expires}), 200
        except sqlite3.IntegrityError as exc:
            return jsonify({"ok": False, "error": f"Duplicate key or device ID ({exc})"}), 409
        finally:
            conn.close()


@app.post("/api/admin/licenses/action")
@require_admin_api
def api_admin_license_action():
    data = request.get_json(silent=True) or {}
    lic_id = data.get("id")
    action = str(data.get("action") or "").strip().lower()
    if lic_id is None or not action:
        return jsonify({"ok": False, "error": "id and action are required"}), 400

    server_now = now_utc()
    now_str = utc_iso(server_now) or ""

    with DB_LOCK:
        conn = get_connection()
        try:
            row = conn.execute("SELECT * FROM licenses WHERE id = ?", (int(lic_id),)).fetchone()
            if row is None:
                return jsonify({"ok": False, "error": "License not found"}), 404

            if action == "delete":
                conn.execute("DELETE FROM licenses WHERE id = ?", (row["id"],))
                _log_audit_locked(
                    conn,
                    "LICENSE_DELETED",
                    ADMIN_USERNAME,
                    "Deleted license entry",
                    device_id=row["device_id"],
                    license_key=row["license_key"],
                )
            elif action == "activate":
                days = float(data.get("days") or DEFAULT_VALID_DAYS)
                exp_str = utc_iso(server_now + timedelta(days=max(0.001, days)))
                conn.execute(
                    "UPDATE licenses SET status = 'active', expires_at = ?, updated_at = ? WHERE id = ?",
                    (exp_str, now_str, row["id"]),
                )
                _log_audit_locked(
                    conn,
                    "LICENSE_ACTIVATED",
                    ADMIN_USERNAME,
                    f"Activated for {days:g}d (expires {exp_str})",
                    device_id=row["device_id"],
                    license_key=row["license_key"],
                )
            elif action == "extend":
                days = float(data.get("days") or 7)
                old_exp = parse_utc_iso(row["expires_at"])
                base_dt = old_exp if (old_exp and old_exp > server_now) else server_now
                exp_str = utc_iso(base_dt + timedelta(days=max(0.001, days)))
                conn.execute(
                    "UPDATE licenses SET status = 'active', expires_at = ?, updated_at = ? WHERE id = ?",
                    (exp_str, now_str, row["id"]),
                )
                _log_audit_locked(
                    conn,
                    "LICENSE_EXTENDED",
                    ADMIN_USERNAME,
                    f"Extended +{days:g}d (expires {exp_str})",
                    device_id=row["device_id"],
                    license_key=row["license_key"],
                )
            elif action == "expire":
                conn.execute(
                    "UPDATE licenses SET status = 'expired', expires_at = ?, updated_at = ? WHERE id = ?",
                    (now_str, now_str, row["id"]),
                )
                _log_audit_locked(
                    conn,
                    "LICENSE_EXPIRED_NOW",
                    ADMIN_USERNAME,
                    "Manually expired by admin",
                    device_id=row["device_id"],
                    license_key=row["license_key"],
                )
            elif action == "block":
                conn.execute(
                    "UPDATE licenses SET status = 'blocked', updated_at = ? WHERE id = ?",
                    (now_str, row["id"]),
                )
                _log_audit_locked(
                    conn,
                    "LICENSE_BLOCKED",
                    ADMIN_USERNAME,
                    "Blocked by admin",
                    device_id=row["device_id"],
                    license_key=row["license_key"],
                )
            elif action == "unbind":
                prev_dev = row["device_id"] or "(none)"
                note_prev = str(row["note"] or "").strip()
                tag = f"Unbound from {prev_dev} at {now_str}"
                new_note = f"{note_prev} | {tag}" if note_prev else tag
                conn.execute(
                    "UPDATE licenses SET device_id = NULL, note = ?, updated_at = ? WHERE id = ?",
                    (new_note[:240], now_str, row["id"]),
                )
                _log_audit_locked(
                    conn,
                    "LICENSE_UNBOUND",
                    ADMIN_USERNAME,
                    f"Unbound device {prev_dev} (history preserved)",
                    device_id=prev_dev,
                    license_key=row["license_key"],
                )
            elif action == "toggle_ads":
                cur_ads = bool(_safe_int(_row_get(row, "ads_enabled", 1), 1))
                new_ads = bool(data["ads_enabled"]) if "ads_enabled" in data else (not cur_ads)
                conn.execute(
                    "UPDATE licenses SET ads_enabled = ?, updated_at = ? WHERE id = ?",
                    (1 if new_ads else 0, now_str, row["id"]),
                )
                _log_audit_locked(
                    conn,
                    "DEVICE_ADS_TOGGLED",
                    ADMIN_USERNAME,
                    f"Device ads set to {'ON' if new_ads else 'OFF'}",
                    device_id=row["device_id"],
                    license_key=row["license_key"],
                )
            elif action == "reset_ad_timer":
                conn.execute(
                    "UPDATE licenses SET last_ad_shown_at = NULL, last_ad_ack_at = NULL, updated_at = ? WHERE id = ?",
                    (now_str, row["id"]),
                )
                _log_audit_locked(
                    conn,
                    "DEVICE_AD_TIMER_RESET",
                    ADMIN_USERNAME,
                    "Reset ad timer; ad due immediately",
                    device_id=row["device_id"],
                    license_key=row["license_key"],
                )
            else:
                return jsonify({"ok": False, "error": f"Unknown action: {action}"}), 400

            _write_json_backup_locked(conn)
            conn.commit()
            return jsonify({"ok": True}), 200
        finally:
            conn.close()


# ---------------------------------------------------------------------------
# Bulk .txt Parser: "TJ-1234-5678-9012 (2d 12h)" / "DEV_ID_01 (7d)"
# ---------------------------------------------------------------------------
DURATION_PART_RE = re.compile(
    r"(\d+(?:\.\d+)?)\s*(days?|d|hours?|hrs?|h|minutes?|mins?|m|seconds?|secs?|s)\b",
    re.IGNORECASE,
)
TXT_LINE_RE = re.compile(r"^\s*([^\s(]+)\s*\(\s*([^)]+?)\s*\)\s*(?:#.*)?$")


def parse_duration_text(raw: str) -> Optional[timedelta]:
    cleaned = raw.strip()
    if not cleaned:
        return None

    # Plain number defaults to days (e.g. "(7)" -> 7 days)
    if re.fullmatch(r"\d+(?:\.\d+)?", cleaned):
        val = float(cleaned)
        return timedelta(days=val) if val > 0 else None

    total_seconds = 0.0
    for m in DURATION_PART_RE.finditer(cleaned):
        val = float(m.group(1))
        unit = m.group(2).lower()
        if unit.startswith("d"):
            total_seconds += val * 86400.0
        elif unit.startswith("h"):
            total_seconds += val * 3600.0
        elif unit.startswith("m"):
            total_seconds += val * 60.0
        elif unit.startswith("s"):
            total_seconds += val

    leftover = DURATION_PART_RE.sub("", cleaned).strip(" ,;+")
    if total_seconds <= 0 or leftover:
        return None
    return timedelta(seconds=total_seconds)


def looks_like_license_key(identifier: str) -> bool:
    upper = identifier.strip().upper()
    return bool(re.fullmatch(r"TJ-[A-Z0-9]{4}(?:-[A-Z0-9]{4}){1,3}", upper))


@app.post("/api/admin/licenses/import-txt")
@require_admin_api
def api_admin_import_txt():
    raw_text = ""
    if "file" in request.files and request.files["file"]:
        raw_text = request.files["file"].read().decode("utf-8", errors="replace")
    else:
        payload = request.get_json(silent=True) or {}
        raw_text = str(payload.get("text") or request.form.get("text") or "")

    if not raw_text.strip():
        return jsonify({"ok": False, "error": "No .txt lines provided"}), 400

    server_now = now_utc()
    now_str = utc_iso(server_now) or ""
    imported = 0
    updated = 0
    skipped: List[Dict[str, Any]] = []

    with DB_LOCK:
        conn = get_connection()
        try:
            for line_no, raw_line in enumerate(raw_text.splitlines(), start=1):
                stripped = raw_line.strip()
                if not stripped or stripped.startswith("#"):
                    continue

                match = TXT_LINE_RE.match(stripped)
                if not match:
                    skipped.append(
                        {"line": line_no, "text": stripped, "reason": "Expected format: key (time)"}
                    )
                    continue

                identifier = match.group(1).strip()
                duration_raw = match.group(2).strip()
                delta = parse_duration_text(duration_raw)
                if delta is None or delta.total_seconds() <= 0:
                    skipped.append(
                        {"line": line_no, "text": stripped, "reason": f"Invalid duration '{duration_raw}'"}
                    )
                    continue

                exp_str = utc_iso(server_now + delta)
                existing = conn.execute(
                    "SELECT * FROM licenses WHERE UPPER(license_key) = UPPER(?) OR device_id = ?",
                    (identifier, identifier),
                ).fetchone()

                if existing is not None:
                    conn.execute(
                        """
                        UPDATE licenses
                        SET status = 'active', expires_at = ?, updated_at = ?
                        WHERE id = ?
                        """,
                        (exp_str, now_str, existing["id"]),
                    )
                    updated += 1
                else:
                    if looks_like_license_key(identifier):
                        dev_id = None
                        lic_key = identifier.upper()
                    else:
                        dev_id = identifier
                        lic_key = generate_license_key()
                        while conn.execute(
                            "SELECT 1 FROM licenses WHERE license_key = ?", (lic_key,)
                        ).fetchone():
                            lic_key = generate_license_key()

                    conn.execute(
                        """
                        INSERT INTO licenses (
                            device_id, license_key, status, expires_at,
                            developer_telegram_id, developer_handle, note,
                            created_at, updated_at
                        )
                        VALUES (?, ?, 'active', ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            dev_id,
                            lic_key,
                            exp_str,
                            DEVELOPER_TELEGRAM_ID,
                            DEVELOPER_HANDLE,
                            f"TXT bulk import ({duration_raw})",
                            now_str,
                            now_str,
                        ),
                    )
                    imported += 1

            _log_audit_locked(
                conn,
                "TXT_BULK_IMPORT",
                ADMIN_USERNAME,
                f"TXT import: imported={imported}, updated={updated}, skipped={len(skipped)}",
            )
            _write_json_backup_locked(conn)
            conn.commit()

            return jsonify(
                {
                    "ok": True,
                    "imported": imported,
                    "updated": updated,
                    "skipped": skipped,
                }
            ), 200
        finally:
            conn.close()


# ---------------------------------------------------------------------------
# JSON Export / Import Backup Routes
# ---------------------------------------------------------------------------
@app.get("/api/admin/export-json")
@require_admin_api
def api_admin_export_json():
    with DB_LOCK:
        conn = get_connection()
        try:
            snapshot = _export_snapshot_dict_locked(conn)
            payload_text = json.dumps(snapshot, indent=2, ensure_ascii=False)
            return Response(
                payload_text,
                mimetype="application/json",
                headers={
                    "Content-Disposition": "attachment; filename=team_joker_licenses_backup.json"
                },
            )
        finally:
            conn.close()


@app.post("/api/admin/import-json")
@require_admin_api
def api_admin_import_json():
    try:
        if "file" in request.files and request.files["file"]:
            payload = json.loads(request.files["file"].read().decode("utf-8"))
        else:
            payload = request.get_json(silent=True) or {}
    except Exception as exc:
        return jsonify({"ok": False, "error": f"Invalid JSON: {exc}"}), 400

    if not isinstance(payload, dict):
        return jsonify({"ok": False, "error": "JSON root must be an object"}), 400

    with DB_LOCK:
        conn = get_connection()
        try:
            imported, updated = _import_snapshot_dict_locked(
                conn, payload, actor=ADMIN_USERNAME
            )
            _write_json_backup_locked(conn)
            conn.commit()
            return jsonify({"ok": True, "imported": imported, "updated": updated}), 200
        finally:
            conn.close()


# ---------------------------------------------------------------------------
# Restrained Dark-Slate Admin Panel UI (/admin)
# ---------------------------------------------------------------------------
ADMIN_LOGIN_HTML = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>{{ app_name }} • Admin Console</title>
  <style>
    :root {
      --bg: #090d14;
      --surface: #0f1622;
      --surface2: #151e2e;
      --border: #222f44;
      --text: #e6edf7;
      --muted: #8b9bb4;
      --accent: #3b82f6;
      --accent-hover: #2563eb;
      --danger: #e11d48;
      --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      min-height: 100vh;
      font-family: Inter, system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
      background: var(--bg);
      color: var(--text);
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 24px;
    }
    .card {
      width: 100%;
      max-width: 400px;
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 28px;
    }
    .eyebrow {
      font-family: var(--mono);
      font-size: 11px;
      font-weight: 600;
      letter-spacing: .08em;
      text-transform: uppercase;
      color: var(--muted);
      margin-bottom: 8px;
    }
    h1 { margin: 0 0 6px; font-size: 20px; font-weight: 600; letter-spacing: -0.01em; }
    p { margin: 0 0 20px; font-size: 13px; color: var(--muted); line-height: 1.45; }
    label { display: block; font-size: 12px; font-weight: 500; color: var(--muted); margin: 14px 0 6px; }
    input {
      width: 100%;
      padding: 10px 12px;
      border-radius: 8px;
      border: 1px solid var(--border);
      background: var(--bg);
      color: var(--text);
      font-size: 14px;
      outline: none;
    }
    input:focus { border-color: var(--accent); }
    button {
      margin-top: 20px;
      width: 100%;
      padding: 10px 14px;
      border: 1px solid var(--accent);
      border-radius: 8px;
      background: var(--accent);
      color: #f8fafc;
      font-weight: 600;
      font-size: 13px;
      cursor: pointer;
    }
    button:hover { background: var(--accent-hover); }
    .err {
      margin-top: 12px;
      color: #fb7185;
      font-size: 12px;
      min-height: 16px;
    }
    .dev {
      margin-top: 18px;
      padding-top: 14px;
      border-top: 1px solid var(--border);
      font-size: 12px;
      color: var(--muted);
      display: flex;
      justify-content: space-between;
      font-family: var(--mono);
    }
    a { color: #60a5fa; text-decoration: none; }
    a:hover { text-decoration: underline; }
  </style>
</head>
<body>
  <div class="card">
    <div class="eyebrow">Control Plane</div>
    <h1>{{ app_name }}</h1>
    <p>Sign in to manage licenses, version gating, and ad enforcement.</p>
    <form id="loginForm">
      <label for="username">Username</label>
      <input id="username" name="username" autocomplete="username" required />
      <label for="password">Password</label>
      <input id="password" name="password" type="password" autocomplete="current-password" required />
      <button type="submit">Sign In</button>
      <div id="errBox" class="err"></div>
    </form>
    <div class="dev">
      <span>{{ dev_handle }} • {{ dev_id }}</span>
      <a href="{{ dev_url }}" target="_blank" rel="noopener">Telegram</a>
    </div>
  </div>
  <script>
    document.getElementById('loginForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      const errBox = document.getElementById('errBox');
      errBox.textContent = '';
      const username = document.getElementById('username').value;
      const password = document.getElementById('password').value;
      const res = await fetch('/api/admin/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username, password })
      });
      if (res.ok) {
        location.reload();
      } else {
        const data = await res.json().catch(() => ({}));
        errBox.textContent = data.error || 'Authentication failed';
      }
    });
  </script>
</body>
</html>
"""


ADMIN_DASHBOARD_HTML = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>{{ app_name }} • Admin Console</title>
  <style>
    :root {
      --bg: #090d14;
      --surface: #0f1622;
      --surface2: #151e2e;
      --border: #222f44;
      --border-soft: #1b2638;
      --text: #e6edf7;
      --muted: #8b9bb4;
      --accent: #3b82f6;
      --accent-soft: rgba(59,130,246,.12);
      --ok: #10b981;
      --ok-soft: rgba(16,185,129,.12);
      --warn: #d97706;
      --warn-soft: rgba(217,119,6,.14);
      --danger: #e11d48;
      --danger-soft: rgba(225,29,72,.12);
      --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: Inter, system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
      background: var(--bg);
      color: var(--text);
      padding: 16px;
      font-size: 13px;
    }
    .wrap { max-width: 1440px; margin: 0 auto; display: flex; flex-direction: column; gap: 16px; }
    .mono { font-family: var(--mono); font-variant-numeric: tabular-nums; }
    .topbar {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 14px 16px;
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
    }
    .brand h1 { margin: 0; font-size: 18px; font-weight: 600; display: flex; align-items: center; gap: 10px; letter-spacing: -0.01em; }
    .tag {
      font-family: var(--mono);
      font-size: 10px;
      font-weight: 600;
      letter-spacing: .06em;
      text-transform: uppercase;
      padding: 3px 8px;
      border-radius: 4px;
      border: 1px solid var(--border);
      background: var(--surface2);
      color: var(--muted);
    }
    .meta-row { display: flex; flex-wrap: wrap; align-items: center; gap: 10px; margin-top: 6px; font-size: 12px; color: var(--muted); }
    .stats { display: grid; grid-template-columns: repeat(auto-fit, minmax(140px, 1fr)); gap: 12px; }
    .stat {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 12px 14px;
    }
    .stat .k { font-size: 11px; color: var(--muted); text-transform: uppercase; letter-spacing: .06em; }
    .stat .v { font-family: var(--mono); font-variant-numeric: tabular-nums; font-size: 24px; font-weight: 600; margin-top: 4px; }
    .grid-2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(360px, 1fr)); gap: 16px; }
    .card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 16px;
      display: flex;
      flex-direction: column;
      gap: 12px;
    }
    .card-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
    .card h2 { margin: 0; font-size: 14px; font-weight: 600; letter-spacing: .01em; }
    .card-sub { font-size: 12px; color: var(--muted); margin: 0; }
    .row { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }
    .col { flex: 1; min-width: 140px; }
    label { display: block; font-size: 11px; font-weight: 500; color: var(--muted); margin-bottom: 4px; }
    input, select, textarea {
      width: 100%;
      padding: 8px 10px;
      border-radius: 6px;
      border: 1px solid var(--border);
      background: var(--bg);
      color: var(--text);
      font-size: 13px;
      outline: none;
    }
    textarea { min-height: 88px; resize: vertical; font-family: var(--mono); font-size: 12px; }
    input:focus, select:focus, textarea:focus { border-color: var(--accent); }
    button {
      padding: 7px 12px;
      border-radius: 6px;
      border: 1px solid var(--border);
      background: var(--surface2);
      color: var(--text);
      font-size: 12px;
      font-weight: 500;
      cursor: pointer;
      white-space: nowrap;
    }
    button:hover { border-color: #3a4f70; background: #1a2538; }
    .btn-primary { background: var(--accent); color: #f8fafc; border-color: var(--accent); }
    .btn-primary:hover { background: #2563eb; border-color: #2563eb; }
    .btn-ok { background: var(--ok-soft); color: #6ee7b7; border-color: rgba(16,185,129,.35); }
    .btn-warn { background: var(--warn-soft); color: #fbbf24; border-color: rgba(217,119,6,.35); }
    .btn-danger { background: var(--danger-soft); color: #fda4af; border-color: rgba(225,29,72,.35); }
    .btn-xs { padding: 4px 8px; font-size: 11px; border-radius: 5px; }
    .chip-bar { display: flex; flex-wrap: wrap; gap: 6px; }
    .chip { padding: 5px 10px; border-radius: 6px; font-size: 12px; }
    .chip.active { background: var(--accent-soft); color: #93c5fd; border-color: rgba(59,130,246,.5); }
    .table-wrap { overflow-x: auto; border: 1px solid var(--border-soft); border-radius: 8px; }
    table { width: 100%; border-collapse: collapse; font-size: 12px; }
    th, td { padding: 10px; border-bottom: 1px solid var(--border-soft); text-align: left; vertical-align: top; }
    th {
      background: var(--surface2);
      color: var(--muted);
      font-size: 10px;
      font-weight: 600;
      text-transform: uppercase;
      letter-spacing: .06em;
    }
    tbody tr:last-child td { border-bottom: 0; }
    tbody tr:hover { background: rgba(255,255,255,.015); }
    .dev-cell-name { font-size: 12px; color: #93c5fd; margin-top: 3px; font-family: var(--mono); }
    .sub-meta { font-size: 11px; color: var(--muted); margin-top: 2px; font-family: var(--mono); }
    .badge {
      display: inline-block;
      padding: 2px 7px;
      border-radius: 4px;
      font-family: var(--mono);
      font-size: 10px;
      font-weight: 600;
      text-transform: uppercase;
      letter-spacing: .04em;
      border: 1px solid transparent;
    }
    .st-active { background: var(--ok-soft); color: #6ee7b7; border-color: rgba(16,185,129,.3); }
    .st-inactive { background: rgba(139,155,180,.12); color: #cbd5e1; border-color: rgba(139,155,180,.25); }
    .st-expired { background: var(--warn-soft); color: #fbbf24; border-color: rgba(217,119,6,.3); }
    .st-blocked { background: var(--danger-soft); color: #fda4af; border-color: rgba(225,29,72,.3); }
    .toggle-btn { min-width: 72px; text-align: center; }
    .switch-row { display: flex; align-items: center; gap: 8px; cursor: pointer; font-size: 12px; color: var(--text); margin: 0; }
    .switch-row input { width: auto; accent-color: var(--accent); }
    .toast {
      position: fixed;
      right: 16px;
      bottom: 16px;
      background: var(--surface2);
      border: 1px solid var(--border);
      color: var(--text);
      padding: 10px 14px;
      border-radius: 8px;
      font-size: 12px;
      display: none;
      z-index: 99;
    }
    .logs-box { max-height: 220px; overflow-y: auto; font-family: var(--mono); font-size: 11px; }
    .log-item { padding: 6px 0; border-bottom: 1px solid var(--border-soft); color: var(--muted); }
    .actions-grid { display: flex; flex-wrap: wrap; gap: 4px; max-width: 280px; }
  </style>
</head>
<body>
  <div class="wrap">
    <div class="topbar">
      <div class="brand">
        <h1>{{ app_name }} <span class="tag">Admin Console</span></h1>
        <div class="meta-row">
          <span>UTC: <strong id="utcClock" class="mono">--</strong></span>
          <span>• API: <strong id="apiBaseText" class="mono"></strong></span>
          <button type="button" class="btn-xs" id="copyBaseUrlBtn">Copy</button>
          <span>• Owner: <strong class="mono">{{ dev_handle }} ({{ dev_id }})</strong></span>
        </div>
      </div>
      <div class="row">
        <button type="button" id="exportJsonBtn">Export JSON</button>
        <input type="file" id="importJsonFile" accept=".json,application/json" style="display:none" />
        <button type="button" id="triggerImportJsonBtn">Import JSON</button>
        <button type="button" id="refreshBtn">Refresh</button>
        <button type="button" id="logoutBtn" class="btn-danger">Sign Out</button>
      </div>
    </div>

    <div class="stats">
      <div class="stat"><div class="k">Total Keys</div><div class="v" id="stTotal">0</div></div>
      <div class="stat"><div class="k">Active</div><div class="v" id="stActive" style="color:#6ee7b7">0</div></div>
      <div class="stat"><div class="k">Inactive</div><div class="v" id="stInactive" style="color:#cbd5e1">0</div></div>
      <div class="stat"><div class="k">Expired</div><div class="v" id="stExpired" style="color:#fbbf24">0</div></div>
      <div class="stat"><div class="k">Blocked</div><div class="v" id="stBlocked" style="color:#fda4af">0</div></div>
    </div>

    <!-- Global Ads + Version Enforcement Controls -->
    <div class="grid-2">
      <!-- Dynamic Smartlink Ads Control -->
      <div class="card">
        <div class="card-head">
          <h2>Smartlink Ad Enforcement</h2>
          <span id="adsGlobalPill" class="badge st-active">ON</span>
        </div>
        <div class="row" style="justify-content:space-between">
          <label class="switch-row">
            <input type="checkbox" id="adsGlobalToggle" />
            <span>Global Ads Enabled</span>
          </label>
          <div class="chip-bar" id="adIntervalPills">
            <button type="button" class="chip adIvPill" data-min="1">1 min</button>
            <button type="button" class="chip adIvPill" data-min="2">2 min</button>
            <button type="button" class="chip adIvPill" data-min="3">3 min</button>
            <button type="button" class="chip adIvPill" data-min="4">4 min</button>
          </div>
        </div>
        <div class="row">
          <div class="col">
            <label for="adIntervalInput">Interval (minutes)</label>
            <input id="adIntervalInput" type="number" step="0.5" min="0.5" max="1440" class="mono" />
          </div>
          <div class="col">
            <label for="adCloseDelayInput">Close Delay (sec)</label>
            <input id="adCloseDelayInput" type="number" min="1" max="60" class="mono" />
          </div>
          <div class="col">
            <label for="adZoneIdInput">Zone ID</label>
            <input id="adZoneIdInput" class="mono" placeholder="32995321" />
          </div>
        </div>
        <div>
          <label for="adUrlInput">Smartlink Ad URL (https://...)</label>
          <input id="adUrlInput" class="mono" placeholder="https://asiafilm.org/4/..." />
        </div>
        <div class="row" style="justify-content:flex-end">
          <button type="button" id="saveAdsConfigBtn" class="btn-primary">Save Ad Settings</button>
        </div>
      </div>

      <!-- Version Gate & App Update Mode -->
      <div class="card">
        <div class="card-head">
          <h2>Version Enforcement &amp; Update Mode</h2>
          <span id="updateStatusPill" class="badge st-inactive">NOTIFY OFF</span>
        </div>
        <div class="row">
          <div class="col" style="max-width:160px">
            <label for="minVersionCodeInput">Min Version Code</label>
            <input id="minVersionCodeInput" type="number" min="0" class="mono" />
          </div>
          <div class="col" style="align-self:flex-end; padding-bottom:6px">
            <label class="switch-row">
              <input type="checkbox" id="blockOlderToggle" />
              <span>Block older builds (no ban)</span>
            </label>
          </div>
        </div>
        <div>
          <label for="updateUrlInput">Update Download URL (https://...)</label>
          <input id="updateUrlInput" class="mono" placeholder="https://t.me/teamjoker09" />
        </div>
        <div>
          <label for="updateMsgInput">Release Notes / Message (Optional)</label>
          <input id="updateMsgInput" placeholder="Download latest APK from Telegram to continue." />
        </div>
        <div class="row" style="justify-content:flex-end">
          <button type="button" id="saveVersionConfigBtn" class="btn-primary">Save Version Gate</button>
          <button type="button" id="notifyUpdateBtn" class="btn-warn">Send Update Notice</button>
          <button type="button" id="cancelUpdateBtn">Cancel Notice</button>
        </div>
      </div>
    </div>

    <div class="grid-2">
      <!-- Single License Create / Edit -->
      <div class="card">
        <div class="card-head"><h2>License Create / Edit</h2></div>
        <div class="row">
          <div class="col">
            <label for="fDeviceId">Device ID</label>
            <input id="fDeviceId" class="mono" placeholder="TJ-XXXXXXXXXXXXXXXX or blank" />
          </div>
          <div class="col">
            <label for="fUserName">User Name / Handle</label>
            <input id="fUserName" placeholder="Name or @username" />
          </div>
        </div>
        <div class="row">
          <div class="col" style="flex:2">
            <label for="fLicenseKey">License Key</label>
            <div class="row" style="flex-wrap:nowrap">
              <input id="fLicenseKey" class="mono" placeholder="TJ-XXXX-XXXX-XXXX" />
              <button type="button" id="genKeyBtn">Generate</button>
            </div>
          </div>
          <div class="col">
            <label for="fStatus">Status</label>
            <select id="fStatus">
              <option value="active">active</option>
              <option value="inactive">inactive</option>
              <option value="expired">expired</option>
              <option value="blocked">blocked</option>
            </select>
          </div>
        </div>
        <div class="row">
          <div class="col" style="max-width:120px">
            <label for="fDays">Days</label>
            <input id="fDays" type="number" step="any" class="mono" value="{{ default_days }}" />
          </div>
          <div class="col" style="align-self:flex-end">
            <div class="chip-bar">
              <button type="button" class="dayPresetBtn btn-xs" data-days="1">+1d</button>
              <button type="button" class="dayPresetBtn btn-xs" data-days="7">+7d</button>
              <button type="button" class="dayPresetBtn btn-xs" data-days="30">+30d</button>
            </div>
          </div>
          <div class="col">
            <label for="fExpiresAt">Exact Expires UTC (Optional)</label>
            <input id="fExpiresAt" class="mono" placeholder="2026-12-31T23:59:59Z" />
          </div>
        </div>
        <div class="row">
          <div class="col">
            <label for="fNote">Note</label>
            <input id="fNote" placeholder="Plan or customer note" />
          </div>
          <div class="col" style="align-self:flex-end; padding-bottom:6px">
            <label class="switch-row">
              <input id="fAdsEnabled" type="checkbox" checked />
              <span>Ads enabled for device</span>
            </label>
          </div>
        </div>
        <div class="row" style="justify-content:space-between">
          <label class="switch-row">
            <input id="fExtend" type="checkbox" />
            <span>Extend existing expiry</span>
          </label>
          <div class="row">
            <button type="button" id="clearFormBtn">Clear</button>
            <button type="button" id="saveLicenseBtn" class="btn-primary">Save License</button>
          </div>
        </div>
      </div>

      <!-- Bulk .txt Import -->
      <div class="card">
        <div class="card-head"><h2>Bulk .txt Import</h2></div>
        <label for="txtBulkArea">Format: TJ-1234-5678-9012 (1d), DEV_ID_01 (24h), TJ-ABCD-EFGH-IJKL (2d 12h)</label>
        <textarea id="txtBulkArea" placeholder="TJ-1234-5678-9012 (1d)&#10;DEV_ID_01 (7d)&#10;TJ-9999-8888-7777 (2d 12h)"></textarea>
        <div class="row" style="justify-content:space-between">
          <input type="file" id="txtFileInput" accept=".txt,text/plain" style="width:auto;max-width:240px" />
          <button type="button" id="importTxtBtn" class="btn-primary">Import .txt</button>
        </div>
        <div id="txtImportResult" class="mono" style="font-size:12px;color:var(--muted)"></div>
      </div>
    </div>

    <!-- Devices & Licenses Table -->
    <div class="card">
      <div class="row" style="justify-content:space-between">
        <div class="chip-bar" id="filterChips">
          <button type="button" class="chip active" data-filter="all">All</button>
          <button type="button" class="chip" data-filter="active">Active</button>
          <button type="button" class="chip" data-filter="inactive">Inactive</button>
          <button type="button" class="chip" data-filter="expired">Expired</button>
          <button type="button" class="chip" data-filter="blocked">Blocked</button>
        </div>
        <input id="searchInput" placeholder="Search Device ID, Name, Key, Version, Note..." style="max-width:340px" />
      </div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Device / User Name</th>
              <th>License Key</th>
              <th>Status &amp; Build</th>
              <th>Remaining / Expiry</th>
              <th>Last Seen</th>
              <th>Ads Control</th>
              <th>Actions</th>
            </tr>
          </thead>
          <tbody id="licensesBody"></tbody>
        </table>
      </div>
    </div>

    <!-- Audit Logs -->
    <div class="card">
      <div class="card-head"><h2>Activity Logs</h2></div>
      <div id="logsBox" class="logs-box"></div>
    </div>
  </div>

  <div id="toast" class="toast"></div>

  <script>
    const state = {
      licenses: [],
      logs: [],
      filter: 'all',
      search: '',
      editingId: null,
      serverTimeMs: Date.now(),
      syncLocalMs: Date.now(),
      adsConfig: {},
      updateConfig: {}
    };

    const apiBase = location.origin;
    document.getElementById('apiBaseText').textContent = apiBase;

    function showToast(msg) {
      const t = document.getElementById('toast');
      t.textContent = msg;
      t.style.display = 'block';
      clearTimeout(window.__toastTimer);
      window.__toastTimer = setTimeout(() => { t.style.display = 'none'; }, 2800);
    }

    function formatCountdown(sec) {
      const s = Math.max(0, Math.floor(sec));
      const d = Math.floor(s / 86400);
      const h = Math.floor((s % 86400) / 3600);
      const m = Math.floor((s % 3600) / 60);
      const r = s % 60;
      const pad = (n) => String(n).padStart(2, '0');
      return `${d}d ${pad(h)}h ${pad(m)}m ${pad(r)}s`;
    }

    function shortTime(iso) {
      if (!iso) return '--';
      return iso.replace('T', ' ').replace('Z', '');
    }

    function syncAdIntervalPills(minVal) {
      document.querySelectorAll('.adIvPill').forEach((btn) => {
        const match = Math.abs(parseFloat(btn.dataset.min) - parseFloat(minVal)) < 0.01;
        btn.classList.toggle('active', match);
      });
    }

    async function copyText(text, label) {
      if (!text) return;
      try {
        await navigator.clipboard.writeText(text);
        showToast(`Copied ${label}`);
      } catch {
        showToast('Copy failed');
      }
    }

    async function fetchDashboard() {
      const res = await fetch('/api/admin/dashboard');
      if (res.status === 401) { location.reload(); return; }
      const data = await res.json();
      if (!data.ok) return;

      state.licenses = data.licenses || [];
      state.logs = data.logs || [];
      state.adsConfig = data.ads_config || {};
      state.updateConfig = data.update_config || {};
      state.serverTimeMs = Date.parse(data.server_time) || Date.now();
      state.syncLocalMs = Date.now();

      document.getElementById('stTotal').textContent = data.stats.total ?? 0;
      document.getElementById('stActive').textContent = data.stats.active ?? 0;
      document.getElementById('stInactive').textContent = data.stats.inactive ?? 0;
      document.getElementById('stExpired').textContent = data.stats.expired ?? 0;
      document.getElementById('stBlocked').textContent = data.stats.blocked ?? 0;

      const upd = state.updateConfig;
      const pill = document.getElementById('updateStatusPill');
      pill.textContent = upd.update_mode ? 'NOTICE ACTIVE' : 'NOTIFY OFF';
      pill.className = 'badge ' + (upd.update_mode ? 'st-expired' : 'st-inactive');
      if (document.activeElement !== document.getElementById('minVersionCodeInput')) {
        document.getElementById('minVersionCodeInput').value = upd.min_version_code ?? 1;
      }
      document.getElementById('blockOlderToggle').checked = Boolean(upd.block_older_versions);
      if (document.activeElement !== document.getElementById('updateUrlInput')) {
        document.getElementById('updateUrlInput').value = upd.update_url || '';
      }
      if (document.activeElement !== document.getElementById('updateMsgInput')) {
        document.getElementById('updateMsgInput').value = upd.update_message || '';
      }

      const ads = state.adsConfig;
      const adsOn = Boolean(ads.global_ads_enabled);
      const adsPill = document.getElementById('adsGlobalPill');
      adsPill.textContent = adsOn ? 'ON' : 'OFF';
      adsPill.className = 'badge ' + (adsOn ? 'st-active' : 'st-blocked');
      document.getElementById('adsGlobalToggle').checked = adsOn;
      if (document.activeElement !== document.getElementById('adIntervalInput')) {
        document.getElementById('adIntervalInput').value = ads.ad_interval_minutes ?? 2;
      }
      syncAdIntervalPills(ads.ad_interval_minutes ?? 2);
      if (document.activeElement !== document.getElementById('adCloseDelayInput')) {
        document.getElementById('adCloseDelayInput').value = ads.ad_close_delay_seconds ?? 4;
      }
      if (document.activeElement !== document.getElementById('adZoneIdInput')) {
        document.getElementById('adZoneIdInput').value = ads.ad_zone_id || '';
      }
      if (document.activeElement !== document.getElementById('adUrlInput')) {
        document.getElementById('adUrlInput').value = ads.ad_url || '';
      }

      renderTable();
      renderLogs();
    }

    function renderTable() {
      const tbody = document.getElementById('licensesBody');
      tbody.textContent = '';
      const q = state.search.toLowerCase();
      const elapsedSec = Math.floor((Date.now() - state.syncLocalMs) / 1000);
      const minVc = parseInt(state.updateConfig.min_version_code || '0', 10);

      const rows = state.licenses.filter((item) => {
        if (state.filter !== 'all' && item.status !== state.filter) return false;
        if (!q) return true;
        return (
          (item.device_id || '').toLowerCase().includes(q) ||
          (item.user_name || '').toLowerCase().includes(q) ||
          (item.license_key || '').toLowerCase().includes(q) ||
          String(item.version_code || '').includes(q) ||
          (item.note || '').toLowerCase().includes(q)
        );
      });

      for (const item of rows) {
        const tr = document.createElement('tr');

        // Device ID + user_name beneath
        const tdDev = document.createElement('td');
        const devLine = document.createElement('div');
        devLine.className = 'row';
        devLine.style.gap = '6px';
        const devSpan = document.createElement('span');
        devSpan.className = 'mono';
        devSpan.textContent = item.device_id || '(unbound)';
        devLine.appendChild(devSpan);
        if (item.device_id) {
          const b = document.createElement('button');
          b.type = 'button';
          b.className = 'btn-xs';
          b.textContent = 'Copy';
          b.onclick = () => copyText(item.device_id, 'Device ID');
          devLine.appendChild(b);
        }
        tdDev.appendChild(devLine);
        const nameDiv = document.createElement('div');
        nameDiv.className = 'dev-cell-name';
        nameDiv.textContent = item.user_name ? `User: ${item.user_name}` : 'User: —';
        tdDev.appendChild(nameDiv);
        if (item.note) {
          const noteDiv = document.createElement('div');
          noteDiv.className = 'sub-meta';
          noteDiv.textContent = item.note;
          tdDev.appendChild(noteDiv);
        }
        tr.appendChild(tdDev);

        // License Key
        const tdKey = document.createElement('td');
        const keyLine = document.createElement('div');
        keyLine.className = 'row';
        keyLine.style.gap = '6px';
        const kSpan = document.createElement('span');
        kSpan.className = 'mono';
        kSpan.textContent = item.license_key;
        keyLine.appendChild(kSpan);
        const bk = document.createElement('button');
        bk.type = 'button';
        bk.className = 'btn-xs';
        bk.textContent = 'Copy';
        bk.onclick = () => copyText(item.license_key, 'License Key');
        keyLine.appendChild(bk);
        tdKey.appendChild(keyLine);
        tr.appendChild(tdKey);

        // Status + Version Code
        const tdSt = document.createElement('td');
        const badge = document.createElement('span');
        badge.className = 'badge st-' + item.status;
        badge.textContent = item.status;
        tdSt.appendChild(badge);
        const verDiv = document.createElement('div');
        verDiv.className = 'sub-meta';
        const vc = Number(item.version_code || 0);
        const outdated = Boolean(state.updateConfig.block_older_versions) && minVc > 0 && vc < minVc;
        verDiv.textContent = `Build vc=${vc} (${item.app_version || '—'})` + (outdated ? ' • OUTDATED' : '');
        if (outdated) verDiv.style.color = '#fbbf24';
        tdSt.appendChild(verDiv);
        tr.appendChild(tdSt);

        // Remaining + Expires At
        const tdCd = document.createElement('td');
        const cdDiv = document.createElement('div');
        cdDiv.className = 'mono countdown-cell';
        cdDiv.dataset.baseRemaining = String(item.remaining_seconds || 0);
        cdDiv.dataset.status = item.status;
        const liveRem = item.status === 'active' ? Math.max(0, (item.remaining_seconds || 0) - elapsedSec) : 0;
        cdDiv.textContent = item.status === 'active' ? formatCountdown(liveRem) : '0d 00h 00m 00s';
        tdCd.appendChild(cdDiv);
        const expDiv = document.createElement('div');
        expDiv.className = 'sub-meta';
        expDiv.textContent = `Exp: ${shortTime(item.expires_at)}`;
        tdCd.appendChild(expDiv);
        tr.appendChild(tdCd);

        // Last Seen
        const tdSeen = document.createElement('td');
        tdSeen.className = 'mono';
        tdSeen.textContent = shortTime(item.last_seen_at);
        tr.appendChild(tdSeen);

        // Ads Control (per-device ON/OFF + last ad timestamp + Reset)
        const tdAds = document.createElement('td');
        const adsRow = document.createElement('div');
        adsRow.className = 'row';
        adsRow.style.gap = '4px';
        const adBtn = document.createElement('button');
        adBtn.type = 'button';
        adBtn.className = 'btn-xs toggle-btn ' + (item.ads_enabled ? 'btn-ok' : 'btn-danger');
        adBtn.textContent = item.ads_enabled ? 'Ads ON' : 'Ads OFF';
        adBtn.onclick = () => runRowAction(item.id, 'toggle_ads', { ads_enabled: !item.ads_enabled });
        adsRow.appendChild(adBtn);

        const rstBtn = document.createElement('button');
        rstBtn.type = 'button';
        rstBtn.className = 'btn-xs';
        rstBtn.textContent = 'Due Now';
        rstBtn.onclick = () => runRowAction(item.id, 'reset_ad_timer');
        adsRow.appendChild(rstBtn);
        tdAds.appendChild(adsRow);

        const adMeta = document.createElement('div');
        adMeta.className = 'sub-meta';
        adMeta.textContent = `Last: ${shortTime(item.last_ad_shown_at)}` + (item.ad_due ? ' • DUE' : '');
        if (item.ad_due) adMeta.style.color = '#fbbf24';
        tdAds.appendChild(adMeta);
        tr.appendChild(tdAds);

        // Actions
        const tdAct = document.createElement('td');
        const actGrid = document.createElement('div');
        actGrid.className = 'actions-grid';

        const mkBtn = (label, cls, fn) => {
          const btn = document.createElement('button');
          btn.type = 'button';
          btn.textContent = label;
          btn.className = 'btn-xs' + (cls ? ' ' + cls : '');
          btn.onclick = fn;
          return btn;
        };

        actGrid.appendChild(mkBtn(item.status === 'active' ? 'Re-activate' : 'Activate', 'btn-ok', () => runRowAction(item.id, 'activate', { days: 30 })));
        actGrid.appendChild(mkBtn('+7d', '', () => runRowAction(item.id, 'extend', { days: 7 })));
        actGrid.appendChild(mkBtn('Unbind', 'btn-warn', () => {
          if (confirm(`Unbind device from ${item.license_key}? History will be preserved.`)) runRowAction(item.id, 'unbind');
        }));
        actGrid.appendChild(mkBtn('Expire', 'btn-warn', () => runRowAction(item.id, 'expire')));
        actGrid.appendChild(mkBtn('Block', 'btn-danger', () => runRowAction(item.id, 'block')));
        actGrid.appendChild(mkBtn('Edit', '', () => populateForm(item)));
        actGrid.appendChild(mkBtn('Delete', 'btn-danger', () => {
          if (confirm(`Delete license ${item.license_key}?`)) runRowAction(item.id, 'delete');
        }));

        tdAct.appendChild(actGrid);
        tr.appendChild(tdAct);
        tbody.appendChild(tr);
      }
    }

    function renderLogs() {
      const box = document.getElementById('logsBox');
      box.textContent = '';
      for (const l of state.logs) {
        const div = document.createElement('div');
        div.className = 'log-item';
        div.textContent = `[${shortTime(l.timestamp)}] [${l.event_type}] (${l.actor}) ${l.device_id || ''} ${l.license_key || ''} — ${l.details}`;
        box.appendChild(div);
      }
    }

    function populateForm(item) {
      state.editingId = item.id || null;
      document.getElementById('fDeviceId').value = item.device_id || '';
      document.getElementById('fUserName').value = item.user_name || '';
      document.getElementById('fLicenseKey').value = item.license_key || '';
      document.getElementById('fStatus').value = item.status || 'active';
      document.getElementById('fExpiresAt').value = item.expires_at || '';
      document.getElementById('fNote').value = item.note || '';
      document.getElementById('fAdsEnabled').checked = Boolean(item.ads_enabled);
      window.scrollTo({ top: 0, behavior: 'smooth' });
    }

    async function runRowAction(id, action, extra = {}) {
      const res = await fetch('/api/admin/licenses/action', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ id, action, ...extra })
      });
      const data = await res.json();
      showToast(data.ok ? `Action '${action}' applied` : (data.error || 'Failed'));
      await fetchDashboard();
    }

    setInterval(() => {
      const currentServerMs = state.serverTimeMs + (Date.now() - state.syncLocalMs);
      document.getElementById('utcClock').textContent = new Date(currentServerMs).toISOString().replace('.000Z', 'Z');
      const elapsedSec = Math.floor((Date.now() - state.syncLocalMs) / 1000);
      document.querySelectorAll('.countdown-cell').forEach((cell) => {
        if (cell.dataset.status === 'active') {
          const base = parseInt(cell.dataset.baseRemaining || '0', 10);
          cell.textContent = formatCountdown(Math.max(0, base - elapsedSec));
        }
      });
    }, 1000);

    document.getElementById('copyBaseUrlBtn').onclick = () => copyText(apiBase, 'API URL');
    document.getElementById('refreshBtn').onclick = fetchDashboard;
    document.getElementById('logoutBtn').onclick = async () => {
      await fetch('/api/admin/logout', { method: 'POST' });
      location.reload();
    };

    document.querySelectorAll('.adIvPill').forEach((btn) => {
      btn.onclick = () => {
        document.getElementById('adIntervalInput').value = btn.dataset.min;
        syncAdIntervalPills(btn.dataset.min);
      };
    });

    document.getElementById('adIntervalInput').oninput = (e) => {
      syncAdIntervalPills(e.target.value);
    };

    document.getElementById('saveAdsConfigBtn').onclick = async () => {
      const payload = {
        global_ads_enabled: document.getElementById('adsGlobalToggle').checked,
        ad_interval_minutes: parseFloat(document.getElementById('adIntervalInput').value || '2'),
        ad_close_delay_seconds: parseInt(document.getElementById('adCloseDelayInput').value || '4', 10),
        ad_zone_id: document.getElementById('adZoneIdInput').value.trim(),
        ad_url: document.getElementById('adUrlInput').value.trim()
      };
      const res = await fetch('/api/admin/ads/config', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload)
      });
      const data = await res.json();
      showToast(data.ok ? 'Ad settings saved' : (data.error || 'Failed to save ad settings'));
      await fetchDashboard();
    };

    document.getElementById('saveVersionConfigBtn').onclick = async () => {
      const payload = {
        min_version_code: parseInt(document.getElementById('minVersionCodeInput').value || '1', 10),
        block_older_versions: document.getElementById('blockOlderToggle').checked,
        update_url: document.getElementById('updateUrlInput').value.trim()
      };
      const res = await fetch('/api/admin/version/config', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload)
      });
      const data = await res.json();
      showToast(data.ok ? 'Version gate updated' : (data.error || 'Failed'));
      await fetchDashboard();
    };

    document.getElementById('notifyUpdateBtn').onclick = async () => {
      const update_url = document.getElementById('updateUrlInput').value.trim();
      const update_message = document.getElementById('updateMsgInput').value.trim();
      const res = await fetch('/api/admin/update/set', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ update_url, update_message })
      });
      const data = await res.json();
      showToast(data.ok ? 'Update notice enabled' : (data.error || 'Failed'));
      await fetchDashboard();
    };

    document.getElementById('cancelUpdateBtn').onclick = async () => {
      const res = await fetch('/api/admin/update/cancel', { method: 'POST' });
      const data = await res.json();
      showToast(data.ok ? 'Update notice canceled' : (data.error || 'Failed'));
      await fetchDashboard();
    };

    document.getElementById('genKeyBtn').onclick = () => {
      const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
      const seg = () => Array.from({ length: 4 }, () => chars[Math.floor(Math.random() * chars.length)]).join('');
      document.getElementById('fLicenseKey').value = `TJ-${seg()}-${seg()}-${seg()}`;
    };

    document.querySelectorAll('.dayPresetBtn').forEach((btn) => {
      btn.onclick = () => {
        document.getElementById('fDays').value = btn.dataset.days;
        document.getElementById('fExpiresAt').value = '';
      };
    });

    document.getElementById('clearFormBtn').onclick = () => {
      state.editingId = null;
      ['fDeviceId', 'fUserName', 'fLicenseKey', 'fExpiresAt', 'fNote'].forEach((id) => {
        document.getElementById(id).value = '';
      });
      document.getElementById('fStatus').value = 'active';
      document.getElementById('fDays').value = '{{ default_days }}';
      document.getElementById('fExtend').checked = false;
      document.getElementById('fAdsEnabled').checked = true;
    };

    document.getElementById('saveLicenseBtn').onclick = async () => {
      const payload = {
        id: state.editingId,
        device_id: document.getElementById('fDeviceId').value.trim(),
        user_name: document.getElementById('fUserName').value.trim(),
        license_key: document.getElementById('fLicenseKey').value.trim(),
        status: document.getElementById('fStatus').value,
        days: document.getElementById('fDays').value,
        expires_at: document.getElementById('fExpiresAt').value.trim(),
        extend_existing: document.getElementById('fExtend').checked,
        ads_enabled: document.getElementById('fAdsEnabled').checked,
        note: document.getElementById('fNote').value.trim()
      };
      const res = await fetch('/api/admin/licenses/save', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload)
      });
      const data = await res.json();
      if (data.ok) state.editingId = null;
      showToast(data.ok ? `Saved ${data.license_key}` : (data.error || 'Save failed'));
      await fetchDashboard();
    };

    document.getElementById('importTxtBtn').onclick = async () => {
      const fileInput = document.getElementById('txtFileInput');
      let res;
      if (fileInput.files && fileInput.files.length > 0) {
        const fd = new FormData();
        fd.append('file', fileInput.files[0]);
        res = await fetch('/api/admin/licenses/import-txt', { method: 'POST', body: fd });
      } else {
        const text = document.getElementById('txtBulkArea').value;
        res = await fetch('/api/admin/licenses/import-txt', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ text })
        });
      }
      const data = await res.json();
      const box = document.getElementById('txtImportResult');
      if (data.ok) {
        box.textContent = `Imported: ${data.imported}, Updated: ${data.updated}, Skipped: ${(data.skipped || []).length}`;
        fileInput.value = '';
        await fetchDashboard();
      } else {
        box.textContent = data.error || 'Import failed';
      }
    };

    document.getElementById('exportJsonBtn').onclick = () => {
      window.location.href = '/api/admin/export-json';
    };
    document.getElementById('triggerImportJsonBtn').onclick = () => {
      document.getElementById('importJsonFile').click();
    };
    document.getElementById('importJsonFile').onchange = async (e) => {
      const f = e.target.files[0];
      if (!f) return;
      const fd = new FormData();
      fd.append('file', f);
      const res = await fetch('/api/admin/import-json', { method: 'POST', body: fd });
      const data = await res.json();
      showToast(data.ok ? `JSON imported (${data.imported} new, ${data.updated} updated)` : (data.error || 'Failed'));
      e.target.value = '';
      await fetchDashboard();
    };

    document.querySelectorAll('#filterChips .chip').forEach((chip) => {
      chip.onclick = () => {
        document.querySelectorAll('#filterChips .chip').forEach((c) => c.classList.remove('active'));
        chip.classList.add('active');
        state.filter = chip.dataset.filter;
        renderTable();
      };
    });

    document.getElementById('searchInput').oninput = (e) => {
      state.search = e.target.value || '';
      renderTable();
    };

    fetchDashboard();
    setInterval(fetchDashboard, 20000);
  </script>
</body>
</html>
"""


@app.get("/admin")
def admin_portal():
    if not is_admin_authenticated():
        return render_template_string(
            ADMIN_LOGIN_HTML,
            app_name=APP_NAME,
            dev_handle=DEVELOPER_HANDLE,
            dev_id=DEVELOPER_TELEGRAM_ID,
            dev_url=DEVELOPER_CONTACT_URL,
        )
    return render_template_string(
        ADMIN_DASHBOARD_HTML,
        app_name=APP_NAME,
        dev_handle=DEVELOPER_HANDLE,
        dev_id=DEVELOPER_TELEGRAM_ID,
        dev_url=DEVELOPER_CONTACT_URL,
        default_days=DEFAULT_VALID_DAYS,
    )


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "5000"))
    app.run(host="0.0.0.0", port=port)
