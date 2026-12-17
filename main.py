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
                    last_seen_at TEXT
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

            defaults = {
                "update_mode": "false",
                "update_url": "",
                "update_message": "",
                "update_updated_at": utc_iso(now_utc()) or "",
            }
            for k, v in defaults.items():
                conn.execute(
                    "INSERT OR IGNORE INTO app_config (key, value) VALUES (?, ?)",
                    (k, v),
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


def _get_update_config_locked(conn: sqlite3.Connection) -> Dict[str, Any]:
    rows = conn.execute(
        "SELECT key, value FROM app_config WHERE key IN ('update_mode', 'update_url', 'update_message', 'update_updated_at')"
    ).fetchall()
    mapping = {r["key"]: r["value"] for r in rows}
    return {
        "update_mode": mapping.get("update_mode", "false").lower() == "true",
        "update_url": mapping.get("update_url", ""),
        "update_message": mapping.get("update_message", ""),
        "update_updated_at": mapping.get("update_updated_at", ""),
    }


def _export_snapshot_dict_locked(conn: sqlite3.Connection) -> Dict[str, Any]:
    licenses = [
        dict(row)
        for row in conn.execute(
            "SELECT device_id, license_key, status, expires_at, app_version, cert_sha256, "
            "developer_telegram_id, developer_handle, note, created_at, updated_at, last_seen_at "
            "FROM licenses ORDER BY id ASC"
        ).fetchall()
    ]
    return {
        "app_name": APP_NAME,
        "exported_at": utc_iso(now_utc()),
        "update_config": _get_update_config_locked(conn),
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
            (str(upd.get("update_url") or "").strip(),),
        )
        conn.execute(
            "INSERT OR REPLACE INTO app_config (key, value) VALUES ('update_message', ?)",
            (str(upd.get("update_message") or "").strip(),),
        )
        conn.execute(
            "INSERT OR REPLACE INTO app_config (key, value) VALUES ('update_updated_at', ?)",
            (str(upd.get("update_updated_at") or now_str),),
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
                        updated_at = ?
                    WHERE id = ?
                    """,
                    (
                        dev_id,
                        key,
                        status,
                        expires_at,
                        str(entry.get("note") or existing["note"] or ""),
                        now_str,
                        existing["id"],
                    ),
                )
                updated += 1
            else:
                conn.execute(
                    """
                    INSERT INTO licenses (
                        device_id, license_key, status, expires_at, app_version,
                        cert_sha256, developer_telegram_id, developer_handle,
                        note, created_at, updated_at, last_seen_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        dev_id,
                        key,
                        status,
                        expires_at,
                        str(entry.get("app_version") or ""),
                        str(entry.get("cert_sha256") or ""),
                        str(entry.get("developer_telegram_id") or DEVELOPER_TELEGRAM_ID),
                        str(entry.get("developer_handle") or DEVELOPER_HANDLE),
                        str(entry.get("note") or ""),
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
) -> Dict[str, Any]:
    return {
        "allowed": bool(allowed),
        "state": state,
        "message": message,
        "device_id": device_id,
        "license_key": license_key,
        "expires_at": expires_at,
        "remaining_seconds": max(0, int(remaining_seconds)),
        "heartbeat_seconds": HEARTBEAT_INTERVAL_SEC,
        "developer_contact_url": DEVELOPER_CONTACT_URL,
        "server_time": utc_iso(server_now),
        "update_mode": bool(update_cfg.get("update_mode", False)),
        "update_url": str(update_cfg.get("update_url", "")),
        "update_message": str(update_cfg.get("update_message", "")),
        "update_updated_at": str(update_cfg.get("update_updated_at", "")),
    }


def process_client_license_request(is_heartbeat: bool) -> Tuple[Dict[str, Any], int]:
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        payload = {}

    device_id = (
        str(payload.get("device_id") or request.headers.get("X-Device-Id") or "")
        .strip()[:128]
    )
    license_key = str(payload.get("license_key") or "").strip()[:128]
    app_version = (
        str(payload.get("app_version") or request.headers.get("X-App-Version") or "")
        .strip()[:64]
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

    server_now = now_utc()
    now_str = utc_iso(server_now) or ""

    if not device_id and not license_key:
        with DB_LOCK:
            conn = get_connection()
            try:
                update_cfg = _get_update_config_locked(conn)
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
            ),
            400,
        )

    with DB_LOCK:
        conn = get_connection()
        try:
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
                    # License key belongs to a different device
                    key_conflict = True
                    target_row = by_key

            if key_conflict and target_row is not None:
                update_cfg = _get_update_config_locked(conn)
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
                        message="License active kora nai",
                        device_id=device_id,
                        license_key=license_key,
                        expires_at=None,
                        remaining_seconds=0,
                        server_now=server_now,
                        update_cfg=update_cfg,
                    ),
                    200,
                )

            if target_row is None:
                # Auto-register unseen device as inactive with a unique TJ-XXXX-XXXX-XXXX key
                new_key = generate_license_key()
                while conn.execute(
                    "SELECT 1 FROM licenses WHERE license_key = ?", (new_key,)
                ).fetchone():
                    new_key = generate_license_key()

                conn.execute(
                    """
                    INSERT INTO licenses (
                        device_id, license_key, status, expires_at, app_version,
                        cert_sha256, developer_telegram_id, developer_handle,
                        note, created_at, updated_at, last_seen_at
                    )
                    VALUES (?, ?, 'inactive', NULL, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        device_id or None,
                        new_key,
                        app_version,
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
                    f"Auto-registered unseen device as inactive (v={app_version or 'unknown'})",
                    device_id=device_id,
                    license_key=new_key,
                )
                _write_json_backup_locked(conn)
                target_row = conn.execute(
                    "SELECT * FROM licenses WHERE license_key = ?", (new_key,)
                ).fetchone()
            else:
                # Refresh device telemetry
                conn.execute(
                    """
                    UPDATE licenses
                    SET app_version = CASE WHEN ? != '' THEN ? ELSE app_version END,
                        cert_sha256 = CASE WHEN ? != '' THEN ? ELSE cert_sha256 END,
                        developer_telegram_id = CASE WHEN ? != '' THEN ? ELSE developer_telegram_id END,
                        developer_handle = CASE WHEN ? != '' THEN ? ELSE developer_handle END,
                        last_seen_at = ?
                    WHERE id = ?
                    """,
                    (
                        app_version,
                        app_version,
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

            allowed, state, message, expires_iso, remaining = evaluate_license_row(
                conn, target_row, server_now
            )
            update_cfg = _get_update_config_locked(conn)

            if not is_heartbeat:
                _log_audit_locked(
                    conn,
                    "LICENSE_CHECK",
                    "api",
                    f"state={state} allowed={allowed} remaining={remaining}s",
                    device_id=target_row["device_id"] or device_id,
                    license_key=target_row["license_key"],
                )
            conn.commit()

            return (
                build_license_response(
                    allowed=allowed,
                    state=state,
                    message=message,
                    device_id=target_row["device_id"] or device_id,
                    license_key=target_row["license_key"],
                    expires_at=expires_iso,
                    remaining_seconds=remaining,
                    server_now=server_now,
                    update_cfg=update_cfg,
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
            rows = conn.execute(
                "SELECT * FROM licenses ORDER BY updated_at DESC, id DESC"
            ).fetchall()
            licenses_out: List[Dict[str, Any]] = []
            counts = {"total": 0, "active": 0, "inactive": 0, "expired": 0, "blocked": 0}

            for row in rows:
                allowed, eff_state, _, expires_iso, remaining = evaluate_license_row(
                    conn, row, server_now
                )
                counts["total"] += 1
                counts[eff_state] = counts.get(eff_state, 0) + 1
                licenses_out.append(
                    {
                        "id": row["id"],
                        "device_id": row["device_id"] or "",
                        "license_key": row["license_key"],
                        "status": eff_state,
                        "allowed": allowed,
                        "expires_at": expires_iso,
                        "remaining_seconds": remaining,
                        "app_version": row["app_version"] or "",
                        "cert_sha256": row["cert_sha256"] or "",
                        "note": row["note"] or "",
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
            update_cfg = _get_update_config_locked(conn)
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
    license_key = str(data.get("license_key") or "").strip()
    status = str(data.get("status") or "active").strip().lower()
    days_raw = data.get("days")
    expires_raw = str(data.get("expires_at") or "").strip()
    extend_existing = bool(data.get("extend_existing", False))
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

            if existing is not None:
                conn.execute(
                    """
                    UPDATE licenses
                    SET device_id = ?,
                        license_key = ?,
                        status = ?,
                        expires_at = ?,
                        note = ?,
                        updated_at = ?
                    WHERE id = ?
                    """,
                    (
                        device_id if device_id is not None else existing["device_id"],
                        license_key,
                        status,
                        final_expires,
                        note,
                        now_str,
                        existing["id"],
                    ),
                )
                action_label = "LICENSE_UPDATED"
            else:
                conn.execute(
                    """
                    INSERT INTO licenses (
                        device_id, license_key, status, expires_at,
                        developer_telegram_id, developer_handle, note,
                        created_at, updated_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        device_id,
                        license_key,
                        status,
                        final_expires,
                        DEVELOPER_TELEGRAM_ID,
                        DEVELOPER_HANDLE,
                        note,
                        now_str,
                        now_str,
                    ),
                )
                action_label = "LICENSE_CREATED"

            _log_audit_locked(
                conn,
                action_label,
                ADMIN_USERNAME,
                f"status={status} expires_at={final_expires}",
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
# Dark-Mode Admin Panel UI (/admin)
# ---------------------------------------------------------------------------
ADMIN_LOGIN_HTML = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>{{ app_name }} • Admin Login</title>
  <style>
    :root {
      --bg: #070b14;
      --surface: #0f172a;
      --surface2: #162036;
      --border: #24324e;
      --text: #f1f5f9;
      --muted: #94a3b8;
      --primary: #14b8a6;
      --primary-hover: #0d9488;
      --danger: #f43f5e;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      min-height: 100vh;
      font-family: Inter, system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
      background: radial-gradient(circle at top, #13213d 0%, var(--bg) 55%);
      color: var(--text);
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 20px;
    }
    .card {
      width: 100%;
      max-width: 410px;
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 18px;
      padding: 28px;
      box-shadow: 0 20px 60px rgba(0, 0, 0, 0.5);
    }
    .badge {
      display: inline-block;
      font-size: 11px;
      font-weight: 700;
      letter-spacing: .08em;
      text-transform: uppercase;
      color: var(--primary);
      background: rgba(20,184,166,.12);
      border: 1px solid rgba(20,184,166,.35);
      border-radius: 999px;
      padding: 4px 10px;
      margin-bottom: 10px;
    }
    h1 { margin: 0 0 6px; font-size: 24px; }
    p { margin: 0 0 20px; font-size: 13px; color: var(--muted); }
    label { display: block; font-size: 12px; color: var(--muted); margin: 12px 0 6px; }
    input {
      width: 100%;
      padding: 11px 13px;
      border-radius: 10px;
      border: 1px solid var(--border);
      background: var(--surface2);
      color: var(--text);
      font-size: 14px;
      outline: none;
    }
    input:focus { border-color: var(--primary); }
    button {
      margin-top: 18px;
      width: 100%;
      padding: 12px;
      border: 0;
      border-radius: 10px;
      background: var(--primary);
      color: #031515;
      font-weight: 700;
      font-size: 14px;
      cursor: pointer;
    }
    button:hover { background: var(--primary-hover); }
    .err {
      margin-top: 12px;
      color: var(--danger);
      font-size: 13px;
      min-height: 18px;
    }
    .dev {
      margin-top: 16px;
      padding-top: 14px;
      border-top: 1px solid var(--border);
      font-size: 12px;
      color: var(--muted);
      display: flex;
      justify-content: space-between;
    }
    a { color: var(--primary); text-decoration: none; }
  </style>
</head>
<body>
  <div class="card">
    <span class="badge">License Control Server</span>
    <h1>{{ app_name }} Admin</h1>
    <p>Sign in to manage licenses, bulk .txt keys, and App Update Mode.</p>
    <form id="loginForm">
      <label for="username">Admin Username</label>
      <input id="username" name="username" autocomplete="username" required />
      <label for="password">Password</label>
      <input id="password" name="password" type="password" autocomplete="current-password" required />
      <button type="submit">Sign In</button>
      <div id="errBox" class="err"></div>
    </form>
    <div class="dev">
      <span>Owner: {{ dev_handle }} ({{ dev_id }})</span>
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
        errBox.textContent = data.error || 'Login failed';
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
  <title>{{ app_name }} • Admin Control Panel</title>
  <style>
    :root {
      --bg: #070b14;
      --surface: #0f172a;
      --surface2: #162036;
      --border: #24324e;
      --text: #f1f5f9;
      --muted: #94a3b8;
      --primary: #14b8a6;
      --secondary: #f59e0b;
      --success: #10b981;
      --danger: #f43f5e;
      --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: Inter, system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
      background: var(--bg);
      color: var(--text);
      padding: 18px;
    }
    .wrap { max-width: 1380px; margin: 0 auto; display: flex; flex-direction: column; gap: 16px; }
    .topbar {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 16px;
      padding: 16px 20px;
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
    }
    .brand h1 { margin: 0; font-size: 22px; display: flex; align-items: center; gap: 10px; }
    .pill {
      font-size: 11px;
      font-weight: 700;
      padding: 3px 9px;
      border-radius: 999px;
      border: 1px solid rgba(20,184,166,.4);
      background: rgba(20,184,166,.12);
      color: var(--primary);
    }
    .meta-row { display: flex; flex-wrap: wrap; align-items: center; gap: 10px; font-size: 12px; color: var(--muted); }
    .mono { font-family: var(--mono); }
    .stats { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 12px; }
    .stat {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 14px;
      padding: 14px 16px;
    }
    .stat .k { font-size: 11px; color: var(--muted); text-transform: uppercase; letter-spacing: .06em; }
    .stat .v { font-size: 26px; font-weight: 800; margin-top: 4px; }
    .grid-2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(360px, 1fr)); gap: 16px; }
    .card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 16px;
      padding: 18px;
      display: flex;
      flex-direction: column;
      gap: 12px;
    }
    .card h2 { margin: 0; font-size: 16px; display: flex; align-items: center; justify-content: space-between; }
    .row { display: flex; flex-wrap: wrap; gap: 10px; align-items: center; }
    .col { flex: 1; min-width: 140px; }
    label { display: block; font-size: 11px; color: var(--muted); margin-bottom: 4px; }
    input, select, textarea {
      width: 100%;
      padding: 9px 11px;
      border-radius: 9px;
      border: 1px solid var(--border);
      background: var(--surface2);
      color: var(--text);
      font-size: 13px;
      outline: none;
    }
    textarea { min-height: 92px; resize: vertical; font-family: var(--mono); font-size: 12px; }
    input:focus, select:focus, textarea:focus { border-color: var(--primary); }
    button {
      padding: 8px 13px;
      border-radius: 9px;
      border: 1px solid var(--border);
      background: var(--surface2);
      color: var(--text);
      font-size: 12px;
      font-weight: 600;
      cursor: pointer;
    }
    button:hover { border-color: var(--primary); }
    .btn-primary { background: var(--primary); color: #031515; border-color: var(--primary); }
    .btn-warn { background: var(--secondary); color: #1b1200; border-color: var(--secondary); }
    .btn-danger { background: rgba(244,63,94,.16); color: #fda4af; border-color: rgba(244,63,94,.45); }
    .btn-ok { background: rgba(16,185,129,.16); color: #6ee7b7; border-color: rgba(16,185,129,.45); }
    .chip-bar { display: flex; flex-wrap: wrap; gap: 6px; }
    .chip { padding: 5px 10px; border-radius: 999px; font-size: 12px; }
    .chip.active { background: var(--primary); color: #031515; border-color: var(--primary); }
    .table-wrap { overflow-x: auto; }
    table { width: 100%; border-collapse: collapse; font-size: 12px; }
    th, td { padding: 10px 8px; border-bottom: 1px solid var(--border); text-align: left; vertical-align: middle; }
    th { color: var(--muted); font-size: 11px; text-transform: uppercase; letter-spacing: .04em; }
    .status-badge {
      display: inline-block;
      padding: 3px 8px;
      border-radius: 999px;
      font-size: 11px;
      font-weight: 700;
      text-transform: uppercase;
    }
    .st-active { background: rgba(16,185,129,.18); color: #34d399; }
    .st-inactive { background: rgba(148,163,184,.18); color: #cbd5e1; }
    .st-expired { background: rgba(245,158,11,.18); color: #fbbf24; }
    .st-blocked { background: rgba(244,63,94,.18); color: #fb7185; }
    .toast {
      position: fixed;
      right: 18px;
      bottom: 18px;
      background: #102a2e;
      border: 1px solid var(--primary);
      color: var(--text);
      padding: 10px 14px;
      border-radius: 10px;
      font-size: 13px;
      display: none;
      z-index: 99;
    }
    .logs-box { max-height: 240px; overflow-y: auto; font-family: var(--mono); font-size: 11px; }
    .log-item { padding: 5px 0; border-bottom: 1px solid rgba(36,50,78,.55); color: var(--muted); }
  </style>
</head>
<body>
  <div class="wrap">
    <div class="topbar">
      <div class="brand">
        <h1>{{ app_name }} <span class="pill">Admin Console</span></h1>
        <div class="meta-row">
          <span>Server UTC: <strong id="utcClock" class="mono">--</strong></span>
          <span>• Base URL: <strong id="apiBaseText" class="mono"></strong></span>
          <button type="button" id="copyBaseUrlBtn">Copy API URL</button>
          <span>• Dev: <strong>{{ dev_handle }}</strong> (ID {{ dev_id }})</span>
        </div>
      </div>
      <div class="row">
        <button type="button" id="exportJsonBtn">Export JSON</button>
        <label style="margin:0; cursor:pointer;">
          <input type="file" id="importJsonFile" accept=".json,application/json" style="display:none" />
          <button type="button" id="triggerImportJsonBtn">Import JSON</button>
        </label>
        <button type="button" id="refreshBtn">Refresh</button>
        <button type="button" id="logoutBtn" class="btn-danger">Logout</button>
      </div>
    </div>

    <div class="stats">
      <div class="stat"><div class="k">Total</div><div class="v" id="stTotal">0</div></div>
      <div class="stat"><div class="k">Active</div><div class="v" id="stActive" style="color:#34d399">0</div></div>
      <div class="stat"><div class="k">Inactive</div><div class="v" id="stInactive" style="color:#cbd5e1">0</div></div>
      <div class="stat"><div class="k">Expired</div><div class="v" id="stExpired" style="color:#fbbf24">0</div></div>
      <div class="stat"><div class="k">Blocked</div><div class="v" id="stBlocked" style="color:#fb7185">0</div></div>
    </div>

    <!-- App Update Mode Card -->
    <div class="card">
      <h2>
        <span>App Update Mode</span>
        <span id="updateStatusPill" class="status-badge st-inactive">INACTIVE</span>
      </h2>
      <div class="row">
        <div class="col" style="flex:2">
          <label for="updateUrlInput">Update Download Link (https://...)</label>
          <input id="updateUrlInput" placeholder="https://example.com/team-joker-latest.apk" />
        </div>
        <div class="col" style="flex:2">
          <label for="updateMsgInput">Release Notes / Notification Message (Optional)</label>
          <input id="updateMsgInput" placeholder="New update available with faster performance & fixes." />
        </div>
        <div class="row" style="align-self:flex-end">
          <button type="button" id="notifyUpdateBtn" class="btn-primary">Update / Notify</button>
          <button type="button" id="cancelUpdateBtn" class="btn-danger">Cancel Update</button>
        </div>
      </div>
    </div>

    <div class="grid-2">
      <!-- Single License Create / Edit Form -->
      <div class="card">
        <h2>Single License Create / Edit</h2>
        <div class="row">
          <div class="col">
            <label for="fDeviceId">Device ID</label>
            <input id="fDeviceId" placeholder="TJ-XXXXXXXXXXXXXXXX or blank for key-only" />
          </div>
          <div class="col">
            <label for="fLicenseKey">License Key</label>
            <div class="row" style="flex-wrap:nowrap">
              <input id="fLicenseKey" placeholder="TJ-XXXX-XXXX-XXXX" />
              <button type="button" id="genKeyBtn">Generate</button>
            </div>
          </div>
        </div>
        <div class="row">
          <div class="col">
            <label for="fStatus">Status</label>
            <select id="fStatus">
              <option value="active">active</option>
              <option value="inactive">inactive</option>
              <option value="expired">expired</option>
              <option value="blocked">blocked</option>
            </select>
          </div>
          <div class="col">
            <label for="fDays">Days</label>
            <input id="fDays" type="number" step="any" value="{{ default_days }}" />
          </div>
          <div class="col" style="align-self:flex-end">
            <div class="chip-bar">
              <button type="button" class="dayPresetBtn" data-days="1">+1d</button>
              <button type="button" class="dayPresetBtn" data-days="7">+7d</button>
              <button type="button" class="dayPresetBtn" data-days="30">+30d</button>
            </div>
          </div>
        </div>
        <div class="row">
          <div class="col">
            <label for="fExpiresAt">Exact Expires At (Optional ISO-8601 UTC)</label>
            <input id="fExpiresAt" placeholder="2026-12-31T23:59:59Z" />
          </div>
          <div class="col">
            <label for="fNote">Note</label>
            <input id="fNote" placeholder="Customer or plan note" />
          </div>
        </div>
        <div class="row" style="justify-content:space-between">
          <label style="display:flex;align-items:center;gap:6px;margin:0;cursor:pointer">
            <input id="fExtend" type="checkbox" style="width:auto" />
            <span>Extend existing expiry</span>
          </label>
          <div class="row">
            <button type="button" id="clearFormBtn">Clear</button>
            <button type="button" id="saveLicenseBtn" class="btn-primary">Save License</button>
          </div>
        </div>
      </div>

      <!-- Bulk .txt Import Card -->
      <div class="card">
        <h2>Bulk .txt Import (key (time) format)</h2>
        <label for="txtBulkArea">Paste lines like: TJ-1234-5678-9012 (1d), DEV_ID_01 (24h), TJ-ABCD-EFGH-IJKL (2d 12h)</label>
        <textarea id="txtBulkArea" placeholder="TJ-1234-5678-9012 (1d)&#10;DEV_ID_01 (7d)&#10;TJ-9999-8888-7777 (2d 12h)"></textarea>
        <div class="row" style="justify-content:space-between">
          <input type="file" id="txtFileInput" accept=".txt,text/plain" style="width:auto;max-width:240px" />
          <button type="button" id="importTxtBtn" class="btn-primary">Import .txt Entries</button>
        </div>
        <div id="txtImportResult" style="font-size:12px;color:var(--muted)"></div>
      </div>
    </div>

    <!-- Licenses Table Card -->
    <div class="card">
      <div class="row" style="justify-content:space-between">
        <div class="chip-bar" id="filterChips">
          <button type="button" class="chip active" data-filter="all">All</button>
          <button type="button" class="chip" data-filter="active">Active</button>
          <button type="button" class="chip" data-filter="inactive">Inactive</button>
          <button type="button" class="chip" data-filter="expired">Expired</button>
          <button type="button" class="chip" data-filter="blocked">Blocked</button>
        </div>
        <input id="searchInput" placeholder="Search Device ID, Key, or Note..." style="max-width:290px" />
      </div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Device ID</th>
              <th>License Key</th>
              <th>Status</th>
              <th>Reverse Countdown</th>
              <th>Expires At (UTC)</th>
              <th>App / Note</th>
              <th>Quick Actions</th>
            </tr>
          </thead>
          <tbody id="licensesBody"></tbody>
        </table>
      </div>
    </div>

    <!-- Activity Logs -->
    <div class="card">
      <h2>Activity Logs</h2>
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
      syncLocalMs: Date.now()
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

    async function copyText(text, label) {
      if (!text) return;
      try {
        await navigator.clipboard.writeText(text);
        showToast(`Copied ${label}`);
      } catch {
        showToast(`Copy failed`);
      }
    }

    async function fetchDashboard() {
      const res = await fetch('/api/admin/dashboard');
      if (res.status === 401) { location.reload(); return; }
      const data = await res.json();
      if (!data.ok) return;

      state.licenses = data.licenses || [];
      state.logs = data.logs || [];
      state.serverTimeMs = Date.parse(data.server_time) || Date.now();
      state.syncLocalMs = Date.now();

      document.getElementById('stTotal').textContent = data.stats.total ?? 0;
      document.getElementById('stActive').textContent = data.stats.active ?? 0;
      document.getElementById('stInactive').textContent = data.stats.inactive ?? 0;
      document.getElementById('stExpired').textContent = data.stats.expired ?? 0;
      document.getElementById('stBlocked').textContent = data.stats.blocked ?? 0;

      const upd = data.update_config || {};
      const pill = document.getElementById('updateStatusPill');
      pill.textContent = upd.update_mode ? 'ACTIVE' : 'INACTIVE';
      pill.className = 'status-badge ' + (upd.update_mode ? 'st-active' : 'st-inactive');
      if (document.activeElement !== document.getElementById('updateUrlInput')) {
        document.getElementById('updateUrlInput').value = upd.update_url || '';
      }
      if (document.activeElement !== document.getElementById('updateMsgInput')) {
        document.getElementById('updateMsgInput').value = upd.update_message || '';
      }

      renderTable();
      renderLogs();
    }

    function renderTable() {
      const tbody = document.getElementById('licensesBody');
      tbody.textContent = '';
      const q = state.search.toLowerCase();
      const elapsedSec = Math.floor((Date.now() - state.syncLocalMs) / 1000);

      const rows = state.licenses.filter((item) => {
        if (state.filter !== 'all' && item.status !== state.filter) return false;
        if (!q) return true;
        return (
          (item.device_id || '').toLowerCase().includes(q) ||
          (item.license_key || '').toLowerCase().includes(q) ||
          (item.note || '').toLowerCase().includes(q)
        );
      });

      for (const item of rows) {
        const tr = document.createElement('tr');

        const tdDev = document.createElement('td');
        tdDev.className = 'mono';
        tdDev.textContent = item.device_id || '(unbound)';
        if (item.device_id) {
          const b = document.createElement('button');
          b.type = 'button';
          b.textContent = 'Copy';
          b.style.marginLeft = '6px';
          b.onclick = () => copyText(item.device_id, 'Device ID');
          tdDev.appendChild(b);
        }
        tr.appendChild(tdDev);

        const tdKey = document.createElement('td');
        tdKey.className = 'mono';
        tdKey.textContent = item.license_key;
        const bk = document.createElement('button');
        bk.type = 'button';
        bk.textContent = 'Copy';
        bk.style.marginLeft = '6px';
        bk.onclick = () => copyText(item.license_key, 'License Key');
        tdKey.appendChild(bk);
        tr.appendChild(tdKey);

        const tdSt = document.createElement('td');
        const span = document.createElement('span');
        span.className = 'status-badge st-' + item.status;
        span.textContent = item.status;
        tdSt.appendChild(span);
        tr.appendChild(tdSt);

        const tdCd = document.createElement('td');
        tdCd.className = 'mono countdown-cell';
        tdCd.dataset.baseRemaining = String(item.remaining_seconds || 0);
        tdCd.dataset.status = item.status;
        const liveRem = item.status === 'active' ? Math.max(0, (item.remaining_seconds || 0) - elapsedSec) : 0;
        tdCd.textContent = item.status === 'active' ? formatCountdown(liveRem) : '0d 00h 00m 00s';
        tr.appendChild(tdCd);

        const tdExp = document.createElement('td');
        tdExp.className = 'mono';
        tdExp.textContent = item.expires_at || '--';
        tr.appendChild(tdExp);

        const tdNote = document.createElement('td');
        tdNote.textContent = [item.app_version, item.note].filter(Boolean).join(' • ') || '--';
        tr.appendChild(tdNote);

        const tdAct = document.createElement('td');
        const actRow = document.createElement('div');
        actRow.className = 'row';
        actRow.style.gap = '4px';

        const mkBtn = (label, cls, fn) => {
          const btn = document.createElement('button');
          btn.type = 'button';
          btn.textContent = label;
          if (cls) btn.className = cls;
          btn.onclick = fn;
          return btn;
        };

        actRow.appendChild(mkBtn('Activate', 'btn-ok', () => runRowAction(item.id, 'activate', { days: 30 })));
        actRow.appendChild(mkBtn('Extend +7d', '', () => runRowAction(item.id, 'extend', { days: 7 })));
        actRow.appendChild(mkBtn('Expire Now', 'btn-warn', () => runRowAction(item.id, 'expire')));
        actRow.appendChild(mkBtn('Block', 'btn-danger', () => runRowAction(item.id, 'block')));
        actRow.appendChild(mkBtn('Edit', '', () => populateForm(item)));
        actRow.appendChild(mkBtn('Delete', 'btn-danger', () => {
          if (confirm(`Delete license ${item.license_key}?`)) runRowAction(item.id, 'delete');
        }));

        tdAct.appendChild(actRow);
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
        div.textContent = `[${l.timestamp}] [${l.event_type}] (${l.actor}) ${l.device_id || ''} ${l.license_key || ''} — ${l.details}`;
        box.appendChild(div);
      }
    }

    function populateForm(item) {
      state.editingId = item.id || null;
      document.getElementById('fDeviceId').value = item.device_id || '';
      document.getElementById('fLicenseKey').value = item.license_key || '';
      document.getElementById('fStatus').value = item.status || 'active';
      document.getElementById('fExpiresAt').value = item.expires_at || '';
      document.getElementById('fNote').value = item.note || '';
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

    // 1-second server-synced live UTC clock + reverse countdown ticker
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

    document.getElementById('notifyUpdateBtn').onclick = async () => {
      const update_url = document.getElementById('updateUrlInput').value.trim();
      const update_message = document.getElementById('updateMsgInput').value.trim();
      const res = await fetch('/api/admin/update/set', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ update_url, update_message })
      });
      const data = await res.json();
      showToast(data.ok ? 'App Update Mode enabled!' : (data.error || 'Failed'));
      await fetchDashboard();
    };

    document.getElementById('cancelUpdateBtn').onclick = async () => {
      const res = await fetch('/api/admin/update/cancel', { method: 'POST' });
      const data = await res.json();
      showToast(data.ok ? 'App Update Mode canceled' : (data.error || 'Failed'));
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
      ['fDeviceId', 'fLicenseKey', 'fExpiresAt', 'fNote'].forEach((id) => {
        document.getElementById(id).value = '';
      });
      document.getElementById('fStatus').value = 'active';
      document.getElementById('fDays').value = '{{ default_days }}';
      document.getElementById('fExtend').checked = false;
    };

    document.getElementById('saveLicenseBtn').onclick = async () => {
      const payload = {
        id: state.editingId,
        device_id: document.getElementById('fDeviceId').value.trim(),
        license_key: document.getElementById('fLicenseKey').value.trim(),
        status: document.getElementById('fStatus').value,
        days: document.getElementById('fDays').value,
        expires_at: document.getElementById('fExpiresAt').value.trim(),
        extend_existing: document.getElementById('fExtend').checked,
        note: document.getElementById('fNote').value.trim()
      };
      const res = await fetch('/api/admin/licenses/save', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload)
      });
      const data = await res.json();
      if (data.ok) {
        state.editingId = null;
      }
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
    setInterval(fetchDashboard, 30000);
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
