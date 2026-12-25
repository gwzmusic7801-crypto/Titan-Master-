"""
Team joker - Production License, Heartbeat, Update Mode & Admin Backend
----------------------------------------------------------------------
Render Web Service Start Command:
    gunicorn main:app --bind 0.0.0.0:$PORT

Developer / Owner Identity:
    Handle: @ZAyN09xs
    Contact URL: https://t.me/ZAyN09xs (fallback: tg://resolve?domain=ZAyN09xs)
    Telegram ID: 5924249602
"""

from __future__ import annotations

import base64
import hmac
import json
import os
import re
import secrets
import sqlite3
import tempfile
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from functools import wraps
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from flask import Flask, Response, jsonify, render_template_string, request, send_file, session
from werkzeug.middleware.proxy_fix import ProxyFix


# ---------------------------------------------------------------------------
# Environment & Configuration
# ---------------------------------------------------------------------------
APP_NAME = os.environ.get("APP_NAME", "Team joker").strip() or "Team joker"
ADMIN_USERNAME = os.environ.get("ADMIN_USERNAME", "ZAyAn")
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "zayan69")
ADMIN_TOKEN = os.environ.get("ADMIN_TOKEN", "").strip()
DEVELOPER_CONTACT_URL = (
    os.environ.get("DEVELOPER_CONTACT_URL", "https://t.me/ZAyN09xs").strip()
    or "https://t.me/ZAyN09xs"
)
DEVELOPER_HANDLE = "@ZAyN09xs"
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

# VIP Payments, Unlimited Validity & Locked Telegram Bot Configuration
# Prefer setting BOT_TOKEN in Render Environment Variables and rotating after deploy.
BOT_TOKEN = os.environ.get(
    "BOT_TOKEN", "8285594349:AAFjkopGucnWb30CDdN2YAjV8dq1hBfMUXQ"
).strip()
ADMIN_CHAT_ID = int(os.environ.get("ADMIN_CHAT_ID", "5924249602"))
TELEGRAM_WEBHOOK_SECRET = os.environ.get("TELEGRAM_WEBHOOK_SECRET", "").strip()
ENABLE_BOT_POLLING = os.environ.get("ENABLE_BOT_POLLING", "true").strip().lower() == "true"
DEFAULT_USD_RATE_BDT = max(1.0, float(os.environ.get("DEFAULT_USD_RATE_BDT", "120")))
VIP_SCREENSHOTS_DIR = (BASE_DATA_DIR / "vip_screenshots").resolve()
MAX_SCREENSHOT_BYTES = 5 * 1024 * 1024
MAX_VALID_DAYS = 365000.0
VALID_VIP_METHODS = ("bkash", "nagad", "binance", "rocket")
_BOT_POLL_STARTED = False
_BOT_POLL_LOCK = threading.Lock()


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

                CREATE TABLE IF NOT EXISTS vip_packages (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL,
                    days REAL NOT NULL,
                    price_bdt REAL NOT NULL,
                    active INTEGER NOT NULL DEFAULT 1,
                    sort_order INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS vip_orders (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    order_code TEXT UNIQUE NOT NULL,
                    device_id TEXT NOT NULL,
                    license_key TEXT DEFAULT '',
                    user_name TEXT DEFAULT '',
                    package_id INTEGER,
                    package_name TEXT NOT NULL,
                    days REAL NOT NULL,
                    price_bdt REAL NOT NULL,
                    usd_amount REAL NOT NULL,
                    payment_method TEXT NOT NULL,
                    sender_number TEXT NOT NULL,
                    receiver_number TEXT NOT NULL,
                    amount_paid TEXT NOT NULL,
                    trx_id TEXT NOT NULL,
                    screenshot_path TEXT DEFAULT '',
                    status TEXT NOT NULL DEFAULT 'pending',
                    admin_note TEXT DEFAULT '',
                    telegram_message_id INTEGER,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    resolved_at TEXT
                );

                CREATE INDEX IF NOT EXISTS idx_vip_orders_device_id ON vip_orders(device_id);
                CREATE INDEX IF NOT EXISTS idx_vip_orders_status ON vip_orders(status);

                CREATE TABLE IF NOT EXISTS vip_coupons (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    code TEXT UNIQUE NOT NULL,
                    discount_percent REAL NOT NULL,
                    max_uses INTEGER NOT NULL DEFAULT 0,
                    used_count INTEGER NOT NULL DEFAULT 0,
                    active INTEGER NOT NULL DEFAULT 1,
                    expires_at TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS version_trials (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    version_code INTEGER NOT NULL,
                    device_id TEXT NOT NULL,
                    fingerprint_hash TEXT NOT NULL,
                    license_key TEXT DEFAULT '',
                    user_name TEXT NOT NULL,
                    started_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    UNIQUE(version_code, device_id)
                );

                CREATE INDEX IF NOT EXISTS idx_version_trials_fp ON version_trials(version_code, fingerprint_hash);
                CREATE INDEX IF NOT EXISTS idx_version_trials_key ON version_trials(version_code, license_key);
                CREATE INDEX IF NOT EXISTS idx_version_trials_exp ON version_trials(expires_at);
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
                ("is_trial", "INTEGER NOT NULL DEFAULT 0"),
                ("trial_version_code", "INTEGER NOT NULL DEFAULT 0"),
                ("trial_started_at", "TEXT"),
                ("telegram_username", "TEXT DEFAULT ''"),
                ("telegram_verified", "INTEGER NOT NULL DEFAULT 0"),
                ("telegram_verified_at", "TEXT"),
                ("fingerprint_hash", "TEXT DEFAULT ''"),
            ]
            for col_name, col_def in migrations:
                if col_name not in existing_cols:
                    conn.execute(
                        f"ALTER TABLE licenses ADD COLUMN {col_name} {col_def}"
                    )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_licenses_fp ON licenses(fingerprint_hash)"
            )

            order_cols = {
                r["name"]
                for r in conn.execute("PRAGMA table_info(vip_orders)").fetchall()
            }
            order_migrations = [
                ("coupon_code", "TEXT DEFAULT ''"),
                ("discount_percent", "REAL NOT NULL DEFAULT 0"),
                ("original_price_bdt", "REAL NOT NULL DEFAULT 0"),
            ]
            for col_name, col_def in order_migrations:
                if col_name not in order_cols:
                    conn.execute(
                        f"ALTER TABLE vip_orders ADD COLUMN {col_name} {col_def}"
                    )

            VIP_SCREENSHOTS_DIR.mkdir(parents=True, exist_ok=True)
            now_init = utc_iso(now_utc()) or ""

            pkg_cnt = conn.execute("SELECT COUNT(*) AS cnt FROM vip_packages").fetchone()
            if pkg_cnt and pkg_cnt["cnt"] == 0:
                seed_packages = [
                    ("7 Days Starter", 7, 30, 1, 1),
                    ("15 Days Pro", 15, 55, 1, 2),
                    ("30 Days VIP", 30, 100, 1, 3),
                    ("90 Days Ultra", 90, 260, 1, 4),
                ]
                for name, days, price_bdt, active, sort_order in seed_packages:
                    conn.execute(
                        """
                        INSERT INTO vip_packages (name, days, price_bdt, active, sort_order, created_at, updated_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?)
                        """,
                        (name, float(days), float(price_bdt), active, sort_order, now_init, now_init),
                    )

            defaults = {
                "update_mode": "false",
                "update_url": DEFAULT_UPDATE_URL,
                "update_message": "",
                "update_updated_at": now_init,
                "min_version_code": str(DEFAULT_MIN_VERSION_CODE),
                "block_older_versions": "true" if DEFAULT_BLOCK_OLDER_VERSIONS else "false",
                "global_ads_enabled": "true",
                "ad_url": DEFAULT_AD_URL,
                "ad_zone_id": DEFAULT_AD_ZONE_ID,
                "ad_interval_minutes": f"{DEFAULT_AD_INTERVAL_MINUTES:g}",
                "ad_close_delay_seconds": str(DEFAULT_AD_CLOSE_DELAY_SECONDS),
                "vip_bkash_number": "",
                "vip_nagad_number": "",
                "vip_binance_address": "",
                "vip_bkash_enabled": "true",
                "vip_nagad_enabled": "true",
                "vip_binance_enabled": "true",
                "vip_rocket_enabled": "false",
                "vip_usd_rate_bdt": f"{DEFAULT_USD_RATE_BDT:g}",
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


def _get_vip_config_locked(conn: sqlite3.Connection) -> Dict[str, Any]:
    rows = conn.execute(
        "SELECT key, value FROM app_config WHERE key IN "
        "('vip_bkash_number', 'vip_nagad_number', 'vip_binance_address', "
        "'vip_bkash_enabled', 'vip_nagad_enabled', 'vip_binance_enabled', "
        "'vip_rocket_enabled', 'vip_usd_rate_bdt')"
    ).fetchall()
    mapping = {r["key"]: r["value"] for r in rows}
    usd_rate = max(1.0, _safe_float(mapping.get("vip_usd_rate_bdt"), DEFAULT_USD_RATE_BDT))
    return {
        "bkash_number": str(mapping.get("vip_bkash_number") or "").strip(),
        "nagad_number": str(mapping.get("vip_nagad_number") or "").strip(),
        "binance_address": str(mapping.get("vip_binance_address") or "").strip(),
        "bkash_enabled": mapping.get("vip_bkash_enabled", "true").strip().lower() == "true",
        "nagad_enabled": mapping.get("vip_nagad_enabled", "true").strip().lower() == "true",
        "binance_enabled": mapping.get("vip_binance_enabled", "true").strip().lower() == "true",
        "rocket_enabled": mapping.get("vip_rocket_enabled", "false").strip().lower() == "true",
        "usd_rate_bdt": round(usd_rate, 4),
    }


def _compute_usd_price(price_bdt: float, usd_rate_bdt: float) -> float:
    rate = max(1.0, float(usd_rate_bdt))
    return round(max(0.0, float(price_bdt)) / rate, 2)


def _get_vip_packages_locked(
    conn: sqlite3.Connection, active_only: bool = False, usd_rate_bdt: Optional[float] = None
) -> List[Dict[str, Any]]:
    if usd_rate_bdt is None:
        usd_rate_bdt = _get_vip_config_locked(conn)["usd_rate_bdt"]
    query = (
        "SELECT id, name, days, price_bdt, active, sort_order, created_at, updated_at "
        "FROM vip_packages "
        + ("WHERE active = 1 " if active_only else "")
        + "ORDER BY sort_order ASC, days ASC, id ASC"
    )
    out: List[Dict[str, Any]] = []
    for r in conn.execute(query).fetchall():
        price_bdt = float(r["price_bdt"])
        out.append(
            {
                "id": int(r["id"]),
                "name": str(r["name"]),
                "days": float(r["days"]),
                "price_bdt": price_bdt,
                "price_usd": _compute_usd_price(price_bdt, usd_rate_bdt),
                "active": bool(_safe_int(r["active"], 1)),
                "sort_order": _safe_int(r["sort_order"], 0),
                "created_at": r["created_at"],
                "updated_at": r["updated_at"],
            }
        )
    return out


def _apply_discount_bdt(price_bdt: float, discount_percent: float) -> float:
    pct = max(0.0, min(100.0, float(discount_percent)))
    return round(max(0.0, float(price_bdt) * (1.0 - (pct / 100.0))), 2)


def _normalize_coupon_code(raw: str) -> str:
    return re.sub(r"[^A-Z0-9_-]", "", str(raw or "").strip().upper())[:32]


def _get_vip_coupons_locked(conn: sqlite3.Connection) -> List[Dict[str, Any]]:
    rows = conn.execute(
        "SELECT id, code, discount_percent, max_uses, used_count, active, expires_at, created_at, updated_at "
        "FROM vip_coupons ORDER BY id DESC"
    ).fetchall()
    return [
        {
            "id": int(r["id"]),
            "code": str(r["code"]),
            "discount_percent": float(r["discount_percent"]),
            "max_uses": int(r["max_uses"]),
            "used_count": int(r["used_count"]),
            "active": bool(_safe_int(r["active"], 1)),
            "expires_at": r["expires_at"],
            "created_at": r["created_at"],
            "updated_at": r["updated_at"],
        }
        for r in rows
    ]


def _validate_coupon_locked(
    conn: sqlite3.Connection,
    raw_code: str,
    server_now: datetime,
) -> Tuple[bool, str, Optional[sqlite3.Row]]:
    code = _normalize_coupon_code(raw_code)
    if not code:
        return False, "Enter a coupon code.", None
    row = conn.execute(
        "SELECT * FROM vip_coupons WHERE UPPER(code) = UPPER(?)", (code,)
    ).fetchone()
    if row is None:
        return False, "Invalid coupon code.", None
    if not bool(_safe_int(row["active"], 0)):
        return False, "This coupon is disabled.", None
    exp_str = row["expires_at"]
    if exp_str:
        exp_dt = parse_utc_iso(str(exp_str))
        if exp_dt is not None and exp_dt <= server_now:
            return False, "This coupon has expired.", None
    max_uses = _safe_int(row["max_uses"], 0)
    used_count = _safe_int(row["used_count"], 0)
    if max_uses > 0 and used_count >= max_uses:
        return False, "Coupon usage limit reached.", None
    return True, "ok", row


def _normalize_telegram_username(raw: str) -> str:
    cleaned = str(raw or "").strip()
    if cleaned.startswith("https://t.me/") or cleaned.startswith("http://t.me/"):
        cleaned = cleaned.split("t.me/", 1)[1].split("?", 1)[0].split("/", 1)[0]
    elif cleaned.startswith("t.me/"):
        cleaned = cleaned.split("t.me/", 1)[1].split("?", 1)[0].split("/", 1)[0]
    cleaned = cleaned.lstrip("@").strip()
    return cleaned.lower()


_TG_USERNAME_RE = re.compile(r"^[a-z][a-z0-9_]{4,31}$")


def _verify_telegram_username_live(raw_username: str) -> Tuple[bool, str, str]:
    """
    Verifies a Telegram username by format and live public t.me lookup.
    Returns (verified, normalized_handle_without_at_or_empty, error_message).
    """
    handle = _normalize_telegram_username(raw_username)
    if not _TG_USERNAME_RE.match(handle):
        return (
            False,
            "",
            "Enter a valid Telegram username (5-32 letters, numbers, or underscores).",
        )

    url = f"https://t.me/{handle}"
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": (
                "Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 "
                "(KHTML, like Gecko) Chrome/126.0.0.0 Mobile Safari/537.36"
            ),
            "Accept-Language": "en-US,en;q=0.9",
        },
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            html_text = resp.read().decode("utf-8", errors="ignore")
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return (
                False,
                "",
                "No Telegram account or username was found with this name.",
            )
        return (
            False,
            "",
            "Could not reach Telegram to verify this username. Please try again shortly.",
        )
    except Exception:
        return (
            False,
            "",
            "Could not reach Telegram to verify this username. Please try again shortly.",
        )

    lower_html = html_text.lower()
    has_page_title = 'class="tgme_page_title"' in lower_html or "class='tgme_page_title'" in lower_html
    has_page_extra = 'class="tgme_page_extra"' in lower_html or "class='tgme_page_extra'" in lower_html
    has_action_btn = 'class="tgme_action_button_new' in lower_html
    contact_stub = f"you can contact @{handle}" in lower_html and not has_page_title
    not_found_marker = (
        "tgme_page_icon" in lower_html
        and not has_page_title
        and not has_page_extra
    )

    if contact_stub or not_found_marker or (not has_page_title and not has_page_extra and has_action_btn):
        return (
            False,
            "",
            "No Telegram account or username was found with this name.",
        )

    if has_page_title and (has_page_extra or f"@{handle}" in lower_html):
        return (True, handle, "")

    return (
        False,
        "",
        "No Telegram account or username was found with this name.",
    )


def _get_active_trials_locked(
    conn: sqlite3.Connection, server_now: datetime, limit: int = 120
) -> List[Dict[str, Any]]:
    rows = conn.execute(
        "SELECT vt.id, vt.version_code, vt.device_id, vt.fingerprint_hash, vt.license_key, "
        "vt.user_name, vt.started_at, vt.expires_at, vt.created_at, "
        "l.id AS license_row_id, l.status AS license_status, l.telegram_username AS telegram_username "
        "FROM version_trials vt "
        "LEFT JOIN licenses l ON l.device_id = vt.device_id OR (vt.license_key != '' AND UPPER(l.license_key) = UPPER(vt.license_key)) "
        "ORDER BY vt.id DESC LIMIT ?",
        (max(1, min(500, limit)),),
    ).fetchall()
    out: List[Dict[str, Any]] = []
    for r in rows:
        exp_dt = parse_utc_iso(str(r["expires_at"] or ""))
        if exp_dt is None or exp_dt <= server_now:
            continue
        rem_sec = max(0, int((exp_dt - server_now).total_seconds()))
        out.append(
            {
                "id": int(r["id"]),
                "license_row_id": _safe_int(_row_get(r, "license_row_id", 0), 0),
                "license_status": str(_row_get(r, "license_status", "") or "active"),
                "version_code": int(r["version_code"]),
                "device_id": str(r["device_id"]),
                "fingerprint_hash": str(_row_get(r, "fingerprint_hash", "") or "")[:16],
                "license_key": str(r["license_key"] or ""),
                "user_name": str(r["user_name"] or ""),
                "telegram_username": str(_row_get(r, "telegram_username", "") or ""),
                "started_at": r["started_at"],
                "expires_at": r["expires_at"],
                "remaining_seconds": rem_sec,
            }
        )
    return out


def _get_vip_orders_locked(conn: sqlite3.Connection, limit: int = 80) -> List[Dict[str, Any]]:
    rows = conn.execute(
        "SELECT id, order_code, device_id, license_key, user_name, package_id, package_name, "
        "days, price_bdt, usd_amount, payment_method, sender_number, receiver_number, "
        "amount_paid, trx_id, screenshot_path, status, admin_note, telegram_message_id, "
        "coupon_code, discount_percent, original_price_bdt, "
        "created_at, updated_at, resolved_at "
        "FROM vip_orders ORDER BY id DESC LIMIT ?",
        (max(1, min(250, limit)),),
    ).fetchall()
    return [
        {
            "id": int(r["id"]),
            "order_code": str(r["order_code"]),
            "device_id": str(r["device_id"]),
            "license_key": str(r["license_key"] or ""),
            "user_name": str(r["user_name"] or ""),
            "package_id": r["package_id"],
            "package_name": str(r["package_name"]),
            "days": float(r["days"]),
            "price_bdt": float(r["price_bdt"]),
            "original_price_bdt": float(_row_get(r, "original_price_bdt", r["price_bdt"]) or r["price_bdt"]),
            "coupon_code": str(_row_get(r, "coupon_code", "") or ""),
            "discount_percent": float(_row_get(r, "discount_percent", 0.0) or 0.0),
            "usd_amount": float(r["usd_amount"]),
            "payment_method": str(r["payment_method"]),
            "sender_number": str(r["sender_number"]),
            "receiver_number": str(r["receiver_number"]),
            "amount_paid": str(r["amount_paid"]),
            "trx_id": str(r["trx_id"]),
            "has_screenshot": bool(r["screenshot_path"]),
            "status": str(r["status"]),
            "admin_note": str(r["admin_note"] or ""),
            "created_at": r["created_at"],
            "updated_at": r["updated_at"],
            "resolved_at": r["resolved_at"],
        }
        for r in rows
    ]


def _build_public_vip_methods(vip_cfg: Dict[str, Any]) -> List[Dict[str, Any]]:
    return [
        {
            "id": "bkash",
            "label": "bKash",
            "receiver": vip_cfg["bkash_number"],
            "currency": "BDT",
            "enabled": bool(vip_cfg["bkash_enabled"] and vip_cfg["bkash_number"]),
            "configured": bool(vip_cfg["bkash_number"]),
        },
        {
            "id": "nagad",
            "label": "Nagad",
            "receiver": vip_cfg["nagad_number"],
            "currency": "BDT",
            "enabled": bool(vip_cfg["nagad_enabled"] and vip_cfg["nagad_number"]),
            "configured": bool(vip_cfg["nagad_number"]),
        },
        {
            "id": "binance",
            "label": "Binance Pay",
            "receiver": vip_cfg["binance_address"],
            "currency": "USD",
            "enabled": bool(vip_cfg["binance_enabled"] and vip_cfg["binance_address"]),
            "configured": bool(vip_cfg["binance_address"]),
        },
        {
            "id": "rocket",
            "label": "Rocket",
            "receiver": "",
            "currency": "BDT",
            "enabled": False,
            "configured": False,
        },
    ]


def _export_snapshot_dict_locked(conn: sqlite3.Connection) -> Dict[str, Any]:
    licenses = [
        dict(row)
        for row in conn.execute(
            "SELECT device_id, license_key, status, expires_at, app_version, version_code, "
            "user_name, cert_sha256, developer_telegram_id, developer_handle, note, "
            "ads_enabled, last_ad_shown_at, last_ad_ack_at, "
            "is_trial, trial_version_code, trial_started_at, "
            "telegram_username, telegram_verified, telegram_verified_at, fingerprint_hash, "
            "created_at, updated_at, last_seen_at "
            "FROM licenses ORDER BY id ASC"
        ).fetchall()
    ]
    trials = [
        dict(row)
        for row in conn.execute(
            "SELECT version_code, device_id, fingerprint_hash, license_key, user_name, "
            "started_at, expires_at, created_at FROM version_trials ORDER BY id ASC"
        ).fetchall()
    ]
    vip_cfg = _get_vip_config_locked(conn)
    return {
        "app_name": APP_NAME,
        "exported_at": utc_iso(now_utc()),
        "update_config": _get_update_config_locked(conn),
        "ads_config": _get_ads_config_locked(conn),
        "vip_config": vip_cfg,
        "vip_packages": _get_vip_packages_locked(conn, active_only=False, usd_rate_bdt=vip_cfg["usd_rate_bdt"]),
        "vip_coupons": _get_vip_coupons_locked(conn),
        "version_trials": trials,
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

    vip_in = payload.get("vip_config")
    if isinstance(vip_in, dict):
        key_map = {
            "bkash_number": "vip_bkash_number",
            "nagad_number": "vip_nagad_number",
            "binance_address": "vip_binance_address",
        }
        for src, dst in key_map.items():
            if src in vip_in:
                conn.execute(
                    "INSERT OR REPLACE INTO app_config (key, value) VALUES (?, ?)",
                    (dst, str(vip_in.get(src) or "").strip()[:160]),
                )
        bool_map = {
            "bkash_enabled": "vip_bkash_enabled",
            "nagad_enabled": "vip_nagad_enabled",
            "binance_enabled": "vip_binance_enabled",
            "rocket_enabled": "vip_rocket_enabled",
        }
        for src, dst in bool_map.items():
            if src in vip_in:
                conn.execute(
                    "INSERT OR REPLACE INTO app_config (key, value) VALUES (?, ?)",
                    (dst, "true" if bool(vip_in.get(src)) else "false"),
                )
        if "usd_rate_bdt" in vip_in:
            rate = max(1.0, min(10000.0, _safe_float(vip_in.get("usd_rate_bdt"), DEFAULT_USD_RATE_BDT)))
            conn.execute(
                "INSERT OR REPLACE INTO app_config (key, value) VALUES ('vip_usd_rate_bdt', ?)",
                (f"{rate:g}",),
            )

    pkgs_in = payload.get("vip_packages")
    if isinstance(pkgs_in, list) and len(pkgs_in) > 0:
        conn.execute("DELETE FROM vip_packages")
        for idx, p in enumerate(pkgs_in):
            if not isinstance(p, dict):
                continue
            pname = str(p.get("name") or "").strip()[:64]
            pdays = max(0.01, min(MAX_VALID_DAYS, _safe_float(p.get("days"), 7.0)))
            pprice = max(0.0, _safe_float(p.get("price_bdt"), 0.0))
            if not pname:
                continue
            conn.execute(
                """
                INSERT INTO vip_packages (name, days, price_bdt, active, sort_order, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    pname,
                    pdays,
                    pprice,
                    1 if bool(p.get("active", True)) else 0,
                    _safe_int(p.get("sort_order"), idx + 1),
                    str(p.get("created_at") or now_str),
                    now_str,
                ),
            )

    coupons_in = payload.get("vip_coupons")
    if isinstance(coupons_in, list):
        for c in coupons_in:
            if not isinstance(c, dict):
                continue
            ccode = _normalize_coupon_code(c.get("code") or "")
            if not ccode:
                continue
            cpct = max(0.1, min(100.0, _safe_float(c.get("discount_percent"), 0.0)))
            cmax = max(0, _safe_int(c.get("max_uses"), 0))
            cused = max(0, _safe_int(c.get("used_count"), 0))
            cactive = 1 if bool(c.get("active", True)) else 0
            cexp = utc_iso(parse_utc_iso(str(c.get("expires_at")))) if c.get("expires_at") else None
            conn.execute(
                """
                INSERT INTO vip_coupons (code, discount_percent, max_uses, used_count, active, expires_at, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(code) DO NOTHING
                """,
                (ccode, cpct, cmax, cused, cactive, cexp, str(c.get("created_at") or now_str), now_str),
            )

    trials_in = payload.get("version_trials")
    if isinstance(trials_in, list):
        for t in trials_in:
            if not isinstance(t, dict):
                continue
            tvc = max(0, _safe_int(t.get("version_code"), 0))
            tdev = str(t.get("device_id") or "").strip()[:128]
            tfp = str(t.get("fingerprint_hash") or "").strip()[:128]
            tkey = str(t.get("license_key") or "").strip()[:128]
            tname = str(t.get("user_name") or "").strip()[:64]
            tstart = utc_iso(parse_utc_iso(str(t.get("started_at") or "")))
            texp = utc_iso(parse_utc_iso(str(t.get("expires_at") or "")))
            if tvc > 0 and tdev and tfp and tstart and texp:
                conn.execute(
                    """
                    INSERT OR IGNORE INTO version_trials (
                        version_code, device_id, fingerprint_hash, license_key,
                        user_name, started_at, expires_at, created_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (tvc, tdev, tfp, tkey, tname or "User", tstart, texp, str(t.get("created_at") or now_str)),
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
app.config["MAX_CONTENT_LENGTH"] = 8 * 1024 * 1024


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
    is_trial_row = bool(_safe_int(_row_get(row, "is_trial", 0), 0))

    if status == "blocked":
        return (
            False,
            "blocked",
            "This license has been restricted. Please contact the developer for assistance.",
            utc_iso(expires_dt),
            0,
        )

    if status == "expired":
        if is_trial_row:
            return (
                False,
                "expired",
                f"Your 24-hour free trial has ended. Subscribe to VIP to continue, or contact the developer ({DEVELOPER_HANDLE}).",
                utc_iso(expires_dt),
                0,
            )
        return (
            False,
            "expired",
            "Your license has expired. Renew your VIP subscription or contact the developer to continue.",
            utc_iso(expires_dt),
            0,
        )

    if status == "active":
        if expires_dt is None:
            return (
                False,
                "inactive",
                "Your license is currently inactive. Activate a VIP subscription or claim your free trial to continue.",
                None,
                0,
            )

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
            exp_msg = (
                f"Your 24-hour free trial has ended. Subscribe to VIP to continue, or contact the developer ({DEVELOPER_HANDLE})."
                if is_trial_row
                else "Your license has expired. Renew your VIP subscription or contact the developer to continue."
            )
            return False, "expired", exp_msg, utc_iso(expires_dt), 0

        remaining = max(1, int(delta_sec))
        return True, "active", "License active", utc_iso(expires_dt), remaining

    return (
        False,
        "inactive",
        "Your license is currently inactive. Activate a VIP subscription or claim your free trial to continue.",
        utc_iso(expires_dt),
        0,
    )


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
    is_trial: bool = False,
    trial_version_code: int = 0,
    plan_type: str = "none",
    telegram_username: str = "",
    telegram_verified: bool = False,
    trial_ended: bool = False,
) -> Dict[str, Any]:
    clean_tg = _normalize_telegram_username(telegram_username) if telegram_username else ""
    display_tg = f"@{clean_tg}" if clean_tg else ""
    return {
        "allowed": bool(allowed),
        "state": state,
        "reason": reason,
        "message": message,
        "device_id": device_id,
        "license_key": license_key,
        "user_name": user_name,
        "telegram_username": display_tg,
        "telegram_verified": bool(telegram_verified and clean_tg),
        "trial_ended": bool(trial_ended),
        "version_code": int(version_code),
        "is_trial": bool(is_trial),
        "trial_version_code": int(trial_version_code),
        "plan_type": str(plan_type),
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
    fingerprint_hash: str = "",
) -> Tuple[Optional[sqlite3.Row], bool]:
    fp = str(fingerprint_hash or "").strip().lower()[:128]
    by_device = (
        conn.execute("SELECT * FROM licenses WHERE device_id = ?", (device_id,)).fetchone()
        if device_id
        else None
    )
    by_fp = (
        conn.execute(
            "SELECT * FROM licenses WHERE fingerprint_hash != '' AND LOWER(fingerprint_hash) = ? ORDER BY id ASC LIMIT 1",
            (fp,),
        ).fetchone()
        if len(fp) >= 16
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

    # Prefer existing record bound to this physical hardware fingerprint to survive reinstalls
    target_row = by_device or by_fp
    key_conflict = False

    if by_key is not None:
        key_owner = (by_key["device_id"] or "").strip()
        canonical_owner = (target_row["device_id"] or "").strip() if target_row is not None else device_id
        if not key_owner:
            # Bind unbound license key to this device cleanly
            if target_row is not None and target_row["id"] != by_key["id"]:
                if (target_row["status"] or "").lower() == "inactive":
                    conn.execute("DELETE FROM licenses WHERE id = ?", (target_row["id"],))
                    conn.execute(
                        "UPDATE licenses SET device_id = ?, fingerprint_hash = CASE WHEN ? != '' THEN ? ELSE fingerprint_hash END, updated_at = ? WHERE id = ?",
                        (canonical_owner or device_id, fp, fp, now_str, by_key["id"]),
                    )
                    target_row = conn.execute(
                        "SELECT * FROM licenses WHERE id = ?", (by_key["id"],)
                    ).fetchone()
                else:
                    target_row = target_row
            else:
                conn.execute(
                    "UPDATE licenses SET device_id = ?, fingerprint_hash = CASE WHEN ? != '' THEN ? ELSE fingerprint_hash END, updated_at = ? WHERE id = ?",
                    (canonical_owner or device_id or None, fp, fp, now_str, by_key["id"]),
                )
                target_row = conn.execute(
                    "SELECT * FROM licenses WHERE id = ?", (by_key["id"],)
                ).fetchone()
        elif not device_id or key_owner == device_id or (by_fp is not None and key_owner == (by_fp["device_id"] or "").strip()):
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
    fingerprint_hash = str(payload.get("fingerprint_hash") or "").strip().lower()[:128]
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

    if not device_id and not license_key and len(fingerprint_hash) < 16:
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
                message="Your license is currently inactive. Activate a VIP subscription or claim your free trial to continue.",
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
                conn, device_id, license_key, now_str, fingerprint_hash=fingerprint_hash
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
                        message=f"This license key is permanently bound to another device. Contact {DEVELOPER_HANDLE}.",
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
                        user_name, cert_sha256, fingerprint_hash, developer_telegram_id, developer_handle,
                        note, ads_enabled, created_at, updated_at, last_seen_at
                    )
                    VALUES (?, ?, 'inactive', NULL, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?)
                    """,
                    (
                        device_id or None,
                        new_key,
                        app_version,
                        client_version_code,
                        user_name,
                        cert_sha256,
                        fingerprint_hash,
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
                # Preserve permanently locked Telegram username on existing record
                locked_tg = bool(_safe_int(_row_get(target_row, "telegram_verified", 0), 0))
                conn.execute(
                    """
                    UPDATE licenses
                    SET app_version = CASE WHEN ? != '' THEN ? ELSE app_version END,
                        version_code = CASE WHEN ? > 0 THEN ? ELSE version_code END,
                        user_name = CASE WHEN ? = 0 AND ? != '' THEN ? ELSE user_name END,
                        cert_sha256 = CASE WHEN ? != '' THEN ? ELSE cert_sha256 END,
                        fingerprint_hash = CASE WHEN fingerprint_hash = '' AND ? != '' THEN ? ELSE fingerprint_hash END,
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
                        1 if locked_tg else 0,
                        user_name,
                        user_name,
                        cert_sha256,
                        cert_sha256,
                        fingerprint_hash,
                        fingerprint_hash,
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
            eff_tg_username = str(_row_get(target_row, "telegram_username", "") or "")
            eff_tg_verified = bool(_safe_int(_row_get(target_row, "telegram_verified", 0), 0)) and bool(eff_tg_username)
            eff_vc = max(client_version_code, _safe_int(_row_get(target_row, "version_code", 0), 0))
            ads_enabled, ad_due, last_ad_iso, next_ad_sec = compute_ad_due(
                server_now, target_row, ads_cfg
            )

            # Automatic Old-Version Shutdown & Build-Bump Enforcement (NO device ban/unbind)
            min_vc = int(update_cfg.get("min_version_code", DEFAULT_MIN_VERSION_CODE))
            block_older = bool(update_cfg.get("block_older_versions", True))
            if block_older and min_vc > 0 and client_version_code < min_vc:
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
                        telegram_username=eff_tg_username,
                        telegram_verified=eff_tg_verified,
                    ),
                    200,
                )

            allowed, state, message, expires_iso, remaining = evaluate_license_row(
                conn, target_row, server_now
            )
            row_is_trial = bool(_safe_int(_row_get(target_row, "is_trial", 0), 0))
            row_trial_vc = _safe_int(_row_get(target_row, "trial_version_code", 0), 0)
            eff_is_trial = bool(allowed and row_is_trial)
            trial_ended = bool(not allowed and state == "expired" and row_is_trial)
            plan_type = "trial" if eff_is_trial else ("vip" if allowed else "none")
            resp_reason = "trial_ended" if trial_ended else state

            if not is_heartbeat:
                _log_audit_locked(
                    conn,
                    "LICENSE_CHECK",
                    "api",
                    f"state={state} allowed={allowed} plan={plan_type} vc={client_version_code} tg_verified={eff_tg_verified} ad_due={ad_due} rem={remaining}s",
                    device_id=target_row["device_id"] or device_id,
                    license_key=target_row["license_key"],
                )
            conn.commit()

            return (
                build_license_response(
                    allowed=allowed,
                    state=state,
                    reason=resp_reason,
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
                    is_trial=eff_is_trial,
                    trial_version_code=row_trial_vc,
                    plan_type=plan_type,
                    telegram_username=eff_tg_username,
                    telegram_verified=eff_tg_verified,
                    trial_ended=trial_ended,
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


def _detect_image_type(raw: bytes) -> Optional[Tuple[str, str]]:
    if len(raw) < 12:
        return None
    if raw.startswith(b"\x89PNG\r\n\x1a\n"):
        return ("image/png", ".png")
    if raw.startswith(b"\xff\xd8\xff"):
        return ("image/jpeg", ".jpg")
    if raw.startswith(b"GIF87a") or raw.startswith(b"GIF89a"):
        return ("image/gif", ".gif")
    if raw[:4] == b"RIFF" and raw[8:12] == b"WEBP":
        return ("image/webp", ".webp")
    return None


def _tg_api_json(method: str, payload: Dict[str, Any], timeout: int = 25) -> Optional[Dict[str, Any]]:
    if not BOT_TOKEN:
        return None
    url = f"https://api.telegram.org/bot{BOT_TOKEN}/{method}"
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8", errors="replace"))
    except Exception:
        return None


def _tg_send_photo(
    chat_id: int,
    photo_bytes: bytes,
    filename: str,
    mime_type: str,
    caption: str,
    reply_markup: Dict[str, Any],
) -> Optional[Dict[str, Any]]:
    if not BOT_TOKEN:
        return None
    boundary = f"----TJVipBoundary{secrets.token_hex(12)}"
    parts: List[bytes] = []

    def _add_field(name: str, value: str) -> None:
        parts.append(f"--{boundary}\r\n".encode("utf-8"))
        parts.append(f'Content-Disposition: form-data; name="{name}"\r\n\r\n'.encode("utf-8"))
        parts.append(value.encode("utf-8"))
        parts.append(b"\r\n")

    _add_field("chat_id", str(chat_id))
    _add_field("caption", caption[:1024])
    _add_field("reply_markup", json.dumps(reply_markup))

    safe_name = os.path.basename(filename) or "proof.jpg"
    parts.append(f"--{boundary}\r\n".encode("utf-8"))
    parts.append(
        f'Content-Disposition: form-data; name="photo"; filename="{safe_name}"\r\n'.encode("utf-8")
    )
    parts.append(f"Content-Type: {mime_type}\r\n\r\n".encode("utf-8"))
    parts.append(photo_bytes)
    parts.append(b"\r\n")
    parts.append(f"--{boundary}--\r\n".encode("utf-8"))

    body = b"".join(parts)
    url = f"https://api.telegram.org/bot{BOT_TOKEN}/sendPhoto"
    req = urllib.request.Request(
        url,
        data=body,
        headers={"Content-Type": f"multipart/form-data; boundary={boundary}"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return json.loads(resp.read().decode("utf-8", errors="replace"))
    except Exception:
        return None


def _format_vip_order_caption(order: Dict[str, Any], status_banner: str = "PENDING REVIEW") -> str:
    method_label = str(order.get("payment_method") or "").upper()
    amt_str = str(order.get("amount_paid") or "")
    lines = [
        f"VIP ORDER [{status_banner}]",
        f"Order: {order.get('order_code')}",
        f"Device: {order.get('device_id')}",
        f"Key: {order.get('license_key') or '—'}",
        f"User: {order.get('user_name') or '—'}",
        f"Package: {order.get('package_name')} (+{float(order.get('days', 0)):g}d)",
        f"Price: {float(order.get('price_bdt', 0)):g} BDT / ${float(order.get('usd_amount', 0)):.2f}",
        f"Method: {method_label}",
        f"Sender: {order.get('sender_number')}",
        f"Paid: {amt_str}",
        f"Receiver: {order.get('receiver_number')}",
        f"TrxID: {order.get('trx_id')}",
    ]
    if order.get("coupon_code"):
        lines.insert(
            6,
            f"Coupon: {order.get('coupon_code')} (-{float(order.get('discount_percent', 0)):g}% from {float(order.get('original_price_bdt', 0)):g} BDT)",
        )
    if order.get("admin_note"):
        lines.append(f"Note: {order.get('admin_note')}")
    return "\n".join(lines)[:1024]


def _resolve_vip_order_locked(
    conn: sqlite3.Connection,
    order_id: int,
    approve: bool,
    actor: str,
    admin_note: str = "",
) -> Tuple[bool, str, Optional[Dict[str, Any]], Optional[str]]:
    server_now = now_utc()
    now_str = utc_iso(server_now) or ""
    order = conn.execute("SELECT * FROM vip_orders WHERE id = ?", (int(order_id),)).fetchone()
    if order is None:
        return False, "Order not found", None, None
    cur_status = str(order["status"] or "pending")
    if cur_status != "pending":
        return False, f"Order already {cur_status}", dict(order), None

    dev_id = str(order["device_id"] or "").strip()
    lic_key = str(order["license_key"] or "").strip()
    user_name = str(order["user_name"] or "").strip()[:64]
    days_to_add = max(0.01, min(MAX_VALID_DAYS, float(order["days"])))
    note_clean = admin_note.strip()[:160]
    new_expires_iso: Optional[str] = None

    if approve:
        lic = None
        if dev_id:
            lic = conn.execute("SELECT * FROM licenses WHERE device_id = ?", (dev_id,)).fetchone()
        if lic is None and lic_key:
            lic = conn.execute(
                "SELECT * FROM licenses WHERE UPPER(license_key) = UPPER(?)", (lic_key,)
            ).fetchone()

        if lic is not None:
            old_exp = parse_utc_iso(lic["expires_at"])
            base_dt = old_exp if (old_exp and old_exp > server_now) else server_now
            new_expires_iso = utc_iso(base_dt + timedelta(days=days_to_add))
            assigned_key = str(lic["license_key"])
            conn.execute(
                """
                UPDATE licenses
                SET device_id = COALESCE(NULLIF(device_id, ''), ?),
                    user_name = CASE WHEN ? != '' THEN ? ELSE user_name END,
                    status = 'active',
                    expires_at = ?,
                    ads_enabled = 0,
                    is_trial = 0,
                    updated_at = ?
                WHERE id = ?
                """,
                (dev_id, user_name, user_name, new_expires_iso, now_str, lic["id"]),
            )
        else:
            assigned_key = lic_key or generate_license_key()
            new_expires_iso = utc_iso(server_now + timedelta(days=days_to_add))
            conn.execute(
                """
                INSERT INTO licenses (
                    device_id, user_name, license_key, status, expires_at,
                    developer_telegram_id, developer_handle, note,
                    ads_enabled, is_trial, created_at, updated_at
                )
                VALUES (?, ?, ?, 'active', ?, ?, ?, ?, 0, 0, ?, ?)
                """,
                (
                    dev_id,
                    user_name,
                    assigned_key,
                    new_expires_iso,
                    DEVELOPER_TELEGRAM_ID,
                    DEVELOPER_HANDLE,
                    f"VIP {order['order_code']} ({order['package_name']})",
                    now_str,
                    now_str,
                ),
            )

        conn.execute(
            """
            UPDATE vip_orders
            SET status = 'approved',
                license_key = ?,
                admin_note = ?,
                updated_at = ?,
                resolved_at = ?
            WHERE id = ?
            """,
            (assigned_key, note_clean, now_str, now_str, order["id"]),
        )
        _log_audit_locked(
            conn,
            "VIP_ORDER_APPROVED",
            actor,
            f"Approved {order['order_code']} (+{days_to_add:g}d), ads OFF, exp={new_expires_iso}",
            device_id=dev_id,
            license_key=assigned_key,
        )
    else:
        conn.execute(
            """
            UPDATE vip_orders
            SET status = 'rejected',
                admin_note = ?,
                updated_at = ?,
                resolved_at = ?
            WHERE id = ?
            """,
            (note_clean or "Payment could not be verified. Please retry.", now_str, now_str, order["id"]),
        )
        _log_audit_locked(
            conn,
            "VIP_ORDER_REJECTED",
            actor,
            f"Rejected {order['order_code']} note={note_clean}",
            device_id=dev_id,
            license_key=lic_key,
        )

    _write_json_backup_locked(conn)
    updated = dict(conn.execute("SELECT * FROM vip_orders WHERE id = ?", (order["id"],)).fetchone())
    return True, ("approved" if approve else "rejected"), updated, new_expires_iso


def _dispatch_vip_order_notification_async(
    order_dict: Dict[str, Any],
    photo_bytes: Optional[bytes],
    filename: str,
    mime_type: str,
) -> None:
    def _worker() -> None:
        caption = _format_vip_order_caption(order_dict, "PENDING REVIEW")
        markup = {
            "inline_keyboard": [
                [
                    {"text": "Approve VIP", "callback_data": f"vip_approve:{order_dict['id']}"},
                    {"text": "Reject", "callback_data": f"vip_reject:{order_dict['id']}"},
                ]
            ]
        }
        resp = None
        if photo_bytes:
            resp = _tg_send_photo(ADMIN_CHAT_ID, photo_bytes, filename, mime_type, caption, markup)
        if not resp or not resp.get("ok"):
            resp = _tg_api_json(
                "sendMessage",
                {
                    "chat_id": ADMIN_CHAT_ID,
                    "text": caption,
                    "reply_markup": markup,
                },
            )
        if resp and resp.get("ok"):
            msg_id = (resp.get("result") or {}).get("message_id")
            if msg_id:
                with DB_LOCK:
                    conn = get_connection()
                    try:
                        conn.execute(
                            "UPDATE vip_orders SET telegram_message_id = ? WHERE id = ?",
                            (int(msg_id), int(order_dict["id"])),
                        )
                        conn.commit()
                    finally:
                        conn.close()

    threading.Thread(target=_worker, daemon=True, name="vip-tg-notify").start()


def _handle_telegram_update(update: Dict[str, Any]) -> None:
    cb = update.get("callback_query")
    if not isinstance(cb, dict):
        return
    cb_id = str(cb.get("id") or "")
    from_user = cb.get("from") or {}
    sender_id = _safe_int(from_user.get("id"), 0)

    # Strict admin Telegram ID lock — reject all unauthorized callers immediately
    if sender_id != ADMIN_CHAT_ID:
        if cb_id:
            _tg_api_json(
                "answerCallbackQuery",
                {"callback_query_id": cb_id, "text": "Unauthorized", "show_alert": True},
            )
        return

    data_str = str(cb.get("data") or "")
    if not (data_str.startswith("vip_approve:") or data_str.startswith("vip_reject:")):
        if cb_id:
            _tg_api_json("answerCallbackQuery", {"callback_query_id": cb_id, "text": "Unknown action"})
        return

    approve = data_str.startswith("vip_approve:")
    order_id = _safe_int(data_str.split(":", 1)[1], 0)
    if order_id <= 0:
        if cb_id:
            _tg_api_json("answerCallbackQuery", {"callback_query_id": cb_id, "text": "Invalid order"})
        return

    with DB_LOCK:
        conn = get_connection()
        try:
            ok, msg, updated_order, new_exp = _resolve_vip_order_locked(
                conn, order_id, approve=approve, actor=f"tg:{sender_id}"
            )
            conn.commit()
        finally:
            conn.close()

    if cb_id:
        toast = (
            f"Approved (+{float(updated_order['days']):g}d, Ads OFF)"
            if (ok and approve and updated_order)
            else ("Rejected order" if ok else msg)
        )
        _tg_api_json(
            "answerCallbackQuery",
            {"callback_query_id": cb_id, "text": toast[:180], "show_alert": not ok},
        )

    message = cb.get("message") or {}
    chat_id = (message.get("chat") or {}).get("id")
    msg_id = message.get("message_id")
    if updated_order and chat_id and msg_id:
        banner = "APPROVED • ADS OFF" if updated_order.get("status") == "approved" else "REJECTED"
        caption = _format_vip_order_caption(updated_order, banner)
        if new_exp:
            caption = (caption + f"\nExpires: {new_exp}")[:1024]
        if message.get("photo"):
            _tg_api_json(
                "editMessageCaption",
                {"chat_id": chat_id, "message_id": msg_id, "caption": caption},
            )
        else:
            _tg_api_json(
                "editMessageText",
                {"chat_id": chat_id, "message_id": msg_id, "text": caption},
            )


def _telegram_poll_loop() -> None:
    offset = 0
    while True:
        try:
            res = _tg_api_json(
                "getUpdates",
                {"offset": offset, "timeout": 20, "allowed_updates": ["callback_query"]},
                timeout=30,
            )
            if not res or not res.get("ok"):
                time.sleep(5)
                continue
            updates = res.get("result") or []
            for upd in updates:
                if isinstance(upd, dict):
                    upd_id = _safe_int(upd.get("update_id"), 0)
                    if upd_id >= offset:
                        offset = upd_id + 1
                    _handle_telegram_update(upd)
        except Exception:
            time.sleep(5)


def _start_telegram_poller_if_enabled() -> None:
    global _BOT_POLL_STARTED
    if not BOT_TOKEN or not ENABLE_BOT_POLLING:
        return
    with _BOT_POLL_LOCK:
        if _BOT_POLL_STARTED:
            return
        _BOT_POLL_STARTED = True
        threading.Thread(
            target=_telegram_poll_loop, daemon=True, name="vip-tg-poller"
        ).start()


_start_telegram_poller_if_enabled()


@app.post("/api/telegram/webhook")
def api_telegram_webhook():
    if TELEGRAM_WEBHOOK_SECRET:
        header_secret = request.headers.get("X-Telegram-Bot-Api-Secret-Token", "")
        if not hmac.compare_digest(header_secret, TELEGRAM_WEBHOOK_SECRET):
            return jsonify({"ok": False}), 403
    update = request.get_json(silent=True) or {}
    if isinstance(update, dict):
        _handle_telegram_update(update)
    return jsonify({"ok": True}), 200


@app.get("/api/vip/config")
def api_vip_config():
    with DB_LOCK:
        conn = get_connection()
        try:
            vip_cfg = _get_vip_config_locked(conn)
            packages = _get_vip_packages_locked(
                conn, active_only=True, usd_rate_bdt=vip_cfg["usd_rate_bdt"]
            )
            return jsonify(
                {
                    "ok": True,
                    "usd_rate_bdt": vip_cfg["usd_rate_bdt"],
                    "methods": _build_public_vip_methods(vip_cfg),
                    "packages": packages,
                }
            ), 200
        finally:
            conn.close()


@app.post("/api/vip/coupon/validate")
def api_vip_coupon_validate():
    data = request.get_json(silent=True) or {}
    raw_code = str(data.get("coupon_code") or data.get("code") or "")
    package_id = _safe_int(data.get("package_id"), 0)
    server_now = now_utc()

    with DB_LOCK:
        conn = get_connection()
        try:
            ok, msg, coupon = _validate_coupon_locked(conn, raw_code, server_now)
            if not ok or coupon is None:
                return jsonify({"ok": False, "error": msg}), 200
            vip_cfg = _get_vip_config_locked(conn)
            pct = float(coupon["discount_percent"])
            max_uses = _safe_int(coupon["max_uses"], 0)
            used_count = _safe_int(coupon["used_count"], 0)
            remaining_uses = max(0, max_uses - used_count) if max_uses > 0 else -1

            orig_bdt = 0.0
            disc_bdt = 0.0
            disc_usd = 0.0
            if package_id > 0:
                pkg = conn.execute(
                    "SELECT price_bdt FROM vip_packages WHERE id = ? AND active = 1", (package_id,)
                ).fetchone()
                if pkg is not None:
                    orig_bdt = float(pkg["price_bdt"])
                    disc_bdt = _apply_discount_bdt(orig_bdt, pct)
                    disc_usd = _compute_usd_price(disc_bdt, vip_cfg["usd_rate_bdt"])

            return jsonify(
                {
                    "ok": True,
                    "code": str(coupon["code"]),
                    "discount_percent": pct,
                    "original_price_bdt": orig_bdt,
                    "discounted_price_bdt": disc_bdt,
                    "discounted_price_usd": disc_usd,
                    "remaining_uses": remaining_uses,
                }
            ), 200
        finally:
            conn.close()


@app.post("/api/user/verify-telegram")
def api_user_verify_telegram():
    data = request.get_json(silent=True) or {}
    raw_username = str(data.get("telegram_username") or data.get("username") or "").strip()[:64]
    device_id = str(data.get("device_id") or request.headers.get("X-Device-Id") or "").strip()[:128]
    fingerprint_hash = str(data.get("fingerprint_hash") or "").strip().lower()[:128]
    license_key = str(data.get("license_key") or "").strip()[:128]
    app_version = str(data.get("app_version") or request.headers.get("X-App-Version") or "").strip()[:64]
    cert_sha256 = str(data.get("cert_sha256") or request.headers.get("X-Cert-Sha256") or "").strip()[:128]
    version_code = max(0, _safe_int(data.get("version_code") or request.headers.get("X-Version-Code"), 0))

    if not device_id and len(fingerprint_hash) < 16:
        return jsonify({"ok": False, "error": "Missing device identification."}), 400

    clean_req = _normalize_telegram_username(raw_username)
    if not _TG_USERNAME_RE.match(clean_req):
        return jsonify({
            "ok": False,
            "error": "Enter a valid Telegram username (5-32 letters, numbers, or underscores).",
        }), 400

    server_now = now_utc()
    now_str = utc_iso(server_now) or ""

    # First check whether this physical device already has a permanently locked Telegram username
    with DB_LOCK:
        conn = get_connection()
        try:
            existing_row, key_conflict = _find_or_bind_license_row(
                conn, device_id, license_key, now_str, fingerprint_hash=fingerprint_hash
            )
            if key_conflict:
                return jsonify({"ok": False, "error": "License key belongs to another device."}), 403
            if existing_row is not None:
                locked_tg = _normalize_telegram_username(str(_row_get(existing_row, "telegram_username", "") or ""))
                locked_flag = bool(_safe_int(_row_get(existing_row, "telegram_verified", 0), 0))
                if locked_flag and locked_tg:
                    if locked_tg == clean_req:
                        return jsonify({
                            "ok": True,
                            "locked": True,
                            "telegram_username": f"@{locked_tg}",
                            "user_name": f"@{locked_tg}",
                            "device_id": str(existing_row["device_id"] or device_id),
                            "license_key": str(existing_row["license_key"] or ""),
                            "message": f"Telegram username @{locked_tg} is verified and locked to this device.",
                        }), 200
                    return jsonify({
                        "ok": False,
                        "locked": True,
                        "telegram_username": f"@{locked_tg}",
                        "error": f"Telegram username @{locked_tg} is permanently locked to this device. Contact {DEVELOPER_HANDLE} to update it.",
                    }), 409
        finally:
            conn.close()

    # Live check against Telegram outside DB_LOCK
    verified, verified_handle, err_msg = _verify_telegram_username_live(clean_req)
    if not verified:
        status_code = 404 if "No Telegram account" in err_msg else 503
        return jsonify({"ok": False, "error": err_msg}), status_code

    display_handle = f"@{verified_handle}"

    with DB_LOCK:
        conn = get_connection()
        try:
            target_row, key_conflict = _find_or_bind_license_row(
                conn, device_id, license_key, now_str, fingerprint_hash=fingerprint_hash
            )
            if key_conflict:
                return jsonify({"ok": False, "error": "License key belongs to another device."}), 403

            if target_row is not None:
                locked_tg = _normalize_telegram_username(str(_row_get(target_row, "telegram_username", "") or ""))
                locked_flag = bool(_safe_int(_row_get(target_row, "telegram_verified", 0), 0))
                if locked_flag and locked_tg and locked_tg != verified_handle:
                    return jsonify({
                        "ok": False,
                        "locked": True,
                        "telegram_username": f"@{locked_tg}",
                        "error": f"Telegram username @{locked_tg} is permanently locked to this device. Contact {DEVELOPER_HANDLE} to update it.",
                    }), 409
                conn.execute(
                    """
                    UPDATE licenses
                    SET telegram_username = ?,
                        telegram_verified = 1,
                        telegram_verified_at = ?,
                        user_name = ?,
                        fingerprint_hash = CASE WHEN fingerprint_hash = '' AND ? != '' THEN ? ELSE fingerprint_hash END,
                        app_version = CASE WHEN ? != '' THEN ? ELSE app_version END,
                        version_code = CASE WHEN ? > 0 THEN ? ELSE version_code END,
                        cert_sha256 = CASE WHEN ? != '' THEN ? ELSE cert_sha256 END,
                        updated_at = ?,
                        last_seen_at = ?
                    WHERE id = ?
                    """,
                    (
                        verified_handle,
                        now_str,
                        display_handle,
                        fingerprint_hash,
                        fingerprint_hash,
                        app_version,
                        app_version,
                        version_code,
                        version_code,
                        cert_sha256,
                        cert_sha256,
                        now_str,
                        now_str,
                        target_row["id"],
                    ),
                )
                canonical_device_id = str(target_row["device_id"] or device_id)
                canonical_key = str(target_row["license_key"] or "")
            else:
                canonical_key = generate_license_key()
                while conn.execute("SELECT 1 FROM licenses WHERE license_key = ?", (canonical_key,)).fetchone():
                    canonical_key = generate_license_key()
                canonical_device_id = device_id
                conn.execute(
                    """
                    INSERT INTO licenses (
                        device_id, user_name, telegram_username, telegram_verified, telegram_verified_at,
                        fingerprint_hash, license_key, status, expires_at,
                        app_version, version_code, cert_sha256,
                        developer_telegram_id, developer_handle, note,
                        ads_enabled, created_at, updated_at, last_seen_at
                    )
                    VALUES (?, ?, ?, 1, ?, ?, ?, 'inactive', NULL, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?)
                    """,
                    (
                        canonical_device_id,
                        display_handle,
                        verified_handle,
                        now_str,
                        fingerprint_hash,
                        canonical_key,
                        app_version,
                        version_code,
                        cert_sha256,
                        DEVELOPER_TELEGRAM_ID,
                        DEVELOPER_HANDLE,
                        "Verified Telegram username on startup",
                        now_str,
                        now_str,
                        now_str,
                    ),
                )

            _log_audit_locked(
                conn,
                "TELEGRAM_VERIFIED",
                canonical_device_id,
                f"Locked permanent Telegram username {display_handle}",
                device_id=canonical_device_id,
                license_key=canonical_key,
            )
            _write_json_backup_locked(conn)
            conn.commit()
            return jsonify({
                "ok": True,
                "locked": True,
                "telegram_username": display_handle,
                "user_name": display_handle,
                "device_id": canonical_device_id,
                "license_key": canonical_key,
                "message": f"Telegram username {display_handle} verified and permanently locked.",
            }), 200
        finally:
            conn.close()


@app.post("/api/trial/claim")
def api_trial_claim():
    data = request.get_json(silent=True) or {}
    device_id = str(data.get("device_id") or request.headers.get("X-Device-Id") or "").strip()[:128]
    fingerprint_hash = str(data.get("fingerprint_hash") or "").strip().lower()[:128]
    license_key = str(data.get("license_key") or "").strip()[:128]
    user_name = str(data.get("user_name") or "").strip()[:64]
    app_version = str(data.get("app_version") or request.headers.get("X-App-Version") or "").strip()[:64]
    cert_sha256 = str(data.get("cert_sha256") or request.headers.get("X-Cert-Sha256") or "").strip()[:128]
    version_code = max(0, _safe_int(data.get("version_code") or request.headers.get("X-Version-Code"), 0))

    if not device_id or not fingerprint_hash or len(fingerprint_hash) < 16:
        return jsonify({"ok": False, "error": "Missing device verification details."}), 400
    if version_code <= 0:
        return jsonify({"ok": False, "error": "Invalid app version."}), 400

    server_now = now_utc()
    now_str = utc_iso(server_now) or ""
    trial_expires_dt = server_now + timedelta(hours=24)
    trial_expires_iso = utc_iso(trial_expires_dt) or ""

    with DB_LOCK:
        conn = get_connection()
        try:
            target_row, key_conflict = _find_or_bind_license_row(
                conn, device_id, license_key, now_str, fingerprint_hash=fingerprint_hash
            )
            if key_conflict:
                return jsonify({"ok": False, "error": "License key belongs to another device."}), 403

            # Require permanently verified Telegram username before claiming 24h free trial
            tg_verified = bool(
                target_row is not None
                and _safe_int(_row_get(target_row, "telegram_verified", 0), 0)
                and _normalize_telegram_username(str(_row_get(target_row, "telegram_username", "") or ""))
            )
            if not tg_verified:
                return jsonify({
                    "ok": False,
                    "telegram_required": True,
                    "error": "Verify your Telegram username first before claiming the 24-hour free trial.",
                }), 400

            locked_tg = f"@{_normalize_telegram_username(str(_row_get(target_row, 'telegram_username', '') or ''))}"
            user_name = locked_tg
            canonical_device_id = str(target_row["device_id"] or device_id)
            effective_key = str(target_row["license_key"] or license_key)

            # Anti-bypass check: block if this version trial was already claimed by device_id,
            # canonical device_id, deterministic hardware fingerprint, or license_key.
            existing_trial = conn.execute(
                """
                SELECT id, device_id, expires_at FROM version_trials
                WHERE version_code = ?
                  AND (
                      device_id = ?
                      OR device_id = ?
                      OR fingerprint_hash = ?
                      OR (? != '' AND UPPER(license_key) = UPPER(?))
                  )
                LIMIT 1
                """,
                (version_code, device_id, canonical_device_id, fingerprint_hash, effective_key, effective_key),
            ).fetchone()
            if existing_trial is not None:
                return jsonify(
                    {
                        "ok": False,
                        "already_claimed": True,
                        "error": f"The 24-hour free trial for v{version_code} has already been claimed on this device.",
                    }
                ), 200

            # Never overwrite or downgrade an active paid VIP license
            if target_row is not None:
                cur_status = str(target_row["status"] or "inactive").lower()
                cur_exp = parse_utc_iso(str(target_row["expires_at"] or ""))
                cur_is_trial = bool(_safe_int(_row_get(target_row, "is_trial", 0), 0))
                if cur_status == "blocked":
                    return jsonify({"ok": False, "error": "This license has been restricted. Please contact the developer for assistance."}), 403
                if cur_status == "active" and cur_exp and cur_exp > server_now and not cur_is_trial:
                    return jsonify(
                        {
                            "ok": False,
                            "already_vip": True,
                            "error": "Your device already has an active VIP license.",
                        }
                    ), 200

                assigned_key = str(target_row["license_key"])
                conn.execute(
                    """
                    UPDATE licenses
                    SET device_id = COALESCE(NULLIF(device_id, ''), ?),
                        user_name = ?,
                        fingerprint_hash = CASE WHEN fingerprint_hash = '' AND ? != '' THEN ? ELSE fingerprint_hash END,
                        app_version = CASE WHEN ? != '' THEN ? ELSE app_version END,
                        version_code = CASE WHEN ? > 0 THEN ? ELSE version_code END,
                        cert_sha256 = CASE WHEN ? != '' THEN ? ELSE cert_sha256 END,
                        status = 'active',
                        expires_at = ?,
                        is_trial = 1,
                        trial_version_code = ?,
                        trial_started_at = ?,
                        updated_at = ?,
                        last_seen_at = ?
                    WHERE id = ?
                    """,
                    (
                        canonical_device_id,
                        user_name,
                        fingerprint_hash,
                        fingerprint_hash,
                        app_version,
                        app_version,
                        version_code,
                        version_code,
                        cert_sha256,
                        cert_sha256,
                        trial_expires_iso,
                        version_code,
                        now_str,
                        now_str,
                        now_str,
                        target_row["id"],
                    ),
                )
            else:
                assigned_key = generate_license_key()
                while conn.execute("SELECT 1 FROM licenses WHERE license_key = ?", (assigned_key,)).fetchone():
                    assigned_key = generate_license_key()
                conn.execute(
                    """
                    INSERT INTO licenses (
                        device_id, user_name, license_key, status, expires_at,
                        app_version, version_code, cert_sha256, fingerprint_hash,
                        developer_telegram_id, developer_handle, note,
                        ads_enabled, is_trial, trial_version_code, trial_started_at,
                        created_at, updated_at, last_seen_at
                    )
                    VALUES (?, ?, ?, 'active', ?, ?, ?, ?, ?, ?, ?, ?, 1, 1, ?, ?, ?, ?, ?)
                    """,
                    (
                        canonical_device_id,
                        user_name,
                        assigned_key,
                        trial_expires_iso,
                        app_version,
                        version_code,
                        cert_sha256,
                        fingerprint_hash,
                        DEVELOPER_TELEGRAM_ID,
                        DEVELOPER_HANDLE,
                        f"24h Trial (v{version_code})",
                        version_code,
                        now_str,
                        now_str,
                        now_str,
                        now_str,
                    ),
                )
            device_id = canonical_device_id

            conn.execute(
                """
                INSERT INTO version_trials (
                    version_code, device_id, fingerprint_hash, license_key,
                    user_name, started_at, expires_at, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    version_code,
                    device_id,
                    fingerprint_hash,
                    assigned_key,
                    user_name,
                    now_str,
                    trial_expires_iso,
                    now_str,
                ),
            )
            _log_audit_locked(
                conn,
                "FREE_TRIAL_CLAIMED",
                device_id,
                f"24h trial v{version_code} user={user_name} exp={trial_expires_iso}",
                device_id=device_id,
                license_key=assigned_key,
            )
            _write_json_backup_locked(conn)
            conn.commit()
            return jsonify(
                {
                    "ok": True,
                    "is_trial": True,
                    "version_code": version_code,
                    "license_key": assigned_key,
                    "started_at": now_str,
                    "expires_at": trial_expires_iso,
                    "remaining_seconds": 86400,
                    "message": f"24h free trial activated for v{version_code}!",
                }
            ), 200
        except sqlite3.IntegrityError:
            return jsonify(
                {
                    "ok": False,
                    "already_claimed": True,
                    "error": f"The 24h free trial for v{version_code} has already been claimed on this device.",
                }
            ), 200
        finally:
            conn.close()


@app.post("/api/vip/submit")
def api_vip_submit():
    is_multipart = request.content_type and "multipart/form-data" in request.content_type.lower()
    if is_multipart:
        data = request.form
        screenshot_file = request.files.get("screenshot")
        photo_bytes = screenshot_file.read() if screenshot_file else b""
    else:
        data = request.get_json(silent=True) or {}
        b64_raw = str(data.get("screenshot_base64") or "").strip()
        if "," in b64_raw and b64_raw.startswith("data:"):
            b64_raw = b64_raw.split(",", 1)[1]
        try:
            photo_bytes = base64.b64decode(b64_raw) if b64_raw else b""
        except Exception:
            return jsonify({"ok": False, "error": "Invalid screenshot encoding."}), 400

    device_id = str(data.get("device_id") or request.headers.get("X-Device-Id") or "").strip()[:80]
    license_key = str(data.get("license_key") or "").strip()[:64]
    user_name = str(data.get("user_name") or "").strip()[:64]
    package_id = _safe_int(data.get("package_id"), 0)
    method = str(data.get("payment_method") or "").strip().lower()
    sender_number = str(data.get("sender_number") or "").strip()[:80]
    amount_paid = str(data.get("amount_paid") or "").strip()[:40]
    trx_id = str(data.get("trx_id") or "").strip()[:80]
    raw_coupon_code = _normalize_coupon_code(str(data.get("coupon_code") or ""))

    if not device_id:
        return jsonify({"ok": False, "error": "Device ID is required."}), 400
    if method not in VALID_VIP_METHODS:
        return jsonify({"ok": False, "error": "Unsupported payment method."}), 400
    if method == "rocket":
        return jsonify({"ok": False, "error": "Rocket is currently unavailable."}), 400
    if not sender_number or not amount_paid or not trx_id:
        return jsonify({"ok": False, "error": "Sender, amount, and transaction ID are required."}), 400
    if not photo_bytes:
        return jsonify({"ok": False, "error": "Payment screenshot is required."}), 400
    if len(photo_bytes) > MAX_SCREENSHOT_BYTES:
        return jsonify({"ok": False, "error": "Screenshot exceeds 5 MB limit."}), 400

    detected = _detect_image_type(photo_bytes)
    if detected is None:
        return jsonify({"ok": False, "error": "Screenshot must be a valid PNG, JPG, GIF, or WebP image."}), 400
    mime_type, ext = detected

    server_now = now_utc()
    now_str = utc_iso(server_now) or ""
    order_code = f"VIP-{secrets.token_hex(3).upper()}"
    safe_filename = f"{order_code}_{secrets.token_hex(4)}{ext}"

    with DB_LOCK:
        conn = get_connection()
        try:
            vip_cfg = _get_vip_config_locked(conn)
            methods_map = {m["id"]: m for m in _build_public_vip_methods(vip_cfg)}
            selected_method = methods_map.get(method)
            if not selected_method or not selected_method["enabled"]:
                return jsonify({"ok": False, "error": "Selected payment method is currently unavailable."}), 400

            pkg = conn.execute(
                "SELECT * FROM vip_packages WHERE id = ? AND active = 1", (package_id,)
            ).fetchone()
            if pkg is None:
                return jsonify({"ok": False, "error": "Selected package is not available."}), 400

            original_price_bdt = float(pkg["price_bdt"])
            discount_percent = 0.0
            applied_coupon_code = ""
            applied_coupon_id = None
            if raw_coupon_code:
                cok, cmsg, crow = _validate_coupon_locked(conn, raw_coupon_code, server_now)
                if not cok or crow is None:
                    return jsonify({"ok": False, "error": cmsg}), 400
                cur_upd = conn.execute(
                    """
                    UPDATE vip_coupons
                    SET used_count = used_count + 1, updated_at = ?
                    WHERE id = ? AND active = 1 AND (max_uses <= 0 OR used_count < max_uses)
                    """,
                    (now_str, int(crow["id"])),
                )
                if cur_upd.rowcount <= 0:
                    return jsonify({"ok": False, "error": "Coupon usage limit reached."}), 400
                discount_percent = float(crow["discount_percent"])
                applied_coupon_code = str(crow["code"])
                applied_coupon_id = int(crow["id"])

            price_bdt = _apply_discount_bdt(original_price_bdt, discount_percent)
            usd_amount = _compute_usd_price(price_bdt, vip_cfg["usd_rate_bdt"])
            days_val = float(pkg["days"])

            # Look up existing license key / username fallback
            lic = conn.execute("SELECT license_key, user_name FROM licenses WHERE device_id = ?", (device_id,)).fetchone()
            if lic is not None:
                if not license_key:
                    license_key = str(lic["license_key"] or "")
                if not user_name:
                    user_name = str(lic["user_name"] or "")

            VIP_SCREENSHOTS_DIR.mkdir(parents=True, exist_ok=True)
            disk_path = (VIP_SCREENSHOTS_DIR / safe_filename).resolve()
            if VIP_SCREENSHOTS_DIR not in disk_path.parents:
                return jsonify({"ok": False, "error": "Invalid screenshot path."}), 400
            disk_path.write_bytes(photo_bytes)

            cur = conn.execute(
                """
                INSERT INTO vip_orders (
                    order_code, device_id, license_key, user_name,
                    package_id, package_name, days, price_bdt, usd_amount,
                    payment_method, sender_number, receiver_number,
                    amount_paid, trx_id, screenshot_path, status,
                    coupon_code, discount_percent, original_price_bdt,
                    created_at, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?, ?, ?, ?)
                """,
                (
                    order_code,
                    device_id,
                    license_key,
                    user_name,
                    int(pkg["id"]),
                    str(pkg["name"]),
                    days_val,
                    price_bdt,
                    usd_amount,
                    method,
                    sender_number,
                    selected_method["receiver"],
                    amount_paid,
                    trx_id,
                    safe_filename,
                    applied_coupon_code,
                    discount_percent,
                    original_price_bdt,
                    now_str,
                    now_str,
                ),
            )
            order_id = int(cur.lastrowid)
            order_dict = dict(
                conn.execute("SELECT * FROM vip_orders WHERE id = ?", (order_id,)).fetchone()
            )
            coupon_note = f" coupon={applied_coupon_code}(-{discount_percent:g}%)" if applied_coupon_code else ""
            _log_audit_locked(
                conn,
                "VIP_ORDER_SUBMITTED",
                device_id,
                f"Order {order_code} {pkg['name']} via {method} trx={trx_id}{coupon_note}",
                device_id=device_id,
                license_key=license_key,
            )
            _write_json_backup_locked(conn)
            conn.commit()
        finally:
            conn.close()

    _dispatch_vip_order_notification_async(order_dict, photo_bytes, safe_filename, mime_type)

    return jsonify(
        {
            "ok": True,
            "order_id": order_id,
            "order_code": order_code,
            "status": "pending",
            "original_price_bdt": original_price_bdt,
            "coupon_code": applied_coupon_code,
            "discount_percent": discount_percent,
            "price_bdt": price_bdt,
            "usd_amount": usd_amount,
            "days": days_val,
            "package_name": order_dict["package_name"],
        }
    ), 200


@app.get("/api/vip/status")
def api_vip_status():
    device_id = str(request.args.get("device_id") or request.headers.get("X-Device-Id") or "").strip()
    order_code = str(request.args.get("order_code") or "").strip()
    if not device_id:
        return jsonify({"ok": False, "error": "device_id is required"}), 400

    with DB_LOCK:
        conn = get_connection()
        try:
            if order_code:
                row = conn.execute(
                    "SELECT * FROM vip_orders WHERE device_id = ? AND order_code = ? ORDER BY id DESC LIMIT 1",
                    (device_id, order_code),
                ).fetchone()
            else:
                row = conn.execute(
                    "SELECT * FROM vip_orders WHERE device_id = ? ORDER BY id DESC LIMIT 1",
                    (device_id,),
                ).fetchone()
            if row is None:
                return jsonify({"ok": True, "status": "none", "order_code": ""}), 200

            lic = conn.execute(
                "SELECT expires_at, ads_enabled, status FROM licenses WHERE device_id = ?",
                (device_id,),
            ).fetchone()
            return jsonify(
                {
                    "ok": True,
                    "status": str(row["status"]),
                    "order_code": str(row["order_code"]),
                    "package_name": str(row["package_name"]),
                    "days": float(row["days"]),
                    "payment_method": str(row["payment_method"]),
                    "trx_id": str(row["trx_id"]),
                    "admin_note": str(row["admin_note"] or ""),
                    "resolved_at": row["resolved_at"] or "",
                    "expires_at": str(lic["expires_at"] or "") if lic else "",
                    "ads_enabled": bool(_safe_int(lic["ads_enabled"], 1)) if lic else True,
                }
            ), 200
        finally:
            conn.close()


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
                row_is_trial = bool(_safe_int(_row_get(row, "is_trial", 0), 0))
                row_trial_vc = _safe_int(_row_get(row, "trial_version_code", 0), 0)
                eff_is_trial = bool(allowed and row_is_trial)
                licenses_out.append(
                    {
                        "id": row["id"],
                        "device_id": row["device_id"] or "",
                        "user_name": str(_row_get(row, "user_name", "") or ""),
                        "telegram_username": str(_row_get(row, "telegram_username", "") or ""),
                        "telegram_verified": bool(_safe_int(_row_get(row, "telegram_verified", 0), 0)),
                        "fingerprint_hash": str(_row_get(row, "fingerprint_hash", "") or "")[:16],
                        "license_key": row["license_key"],
                        "status": eff_state,
                        "allowed": allowed,
                        "is_trial": eff_is_trial,
                        "trial_version_code": row_trial_vc,
                        "plan_type": "trial" if eff_is_trial else ("vip" if allowed else "none"),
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
            vip_cfg = _get_vip_config_locked(conn)
            vip_packages = _get_vip_packages_locked(
                conn, active_only=False, usd_rate_bdt=vip_cfg["usd_rate_bdt"]
            )
            vip_coupons = _get_vip_coupons_locked(conn)
            active_trials = _get_active_trials_locked(conn, server_now)
            vip_orders = _get_vip_orders_locked(conn, limit=80)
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
                    "vip_config": vip_cfg,
                    "vip_packages": vip_packages,
                    "vip_coupons": vip_coupons,
                    "active_trials": active_trials,
                    "vip_orders": vip_orders,
                    "licenses": licenses_out,
                    "logs": logs,
                }
            ), 200
        finally:
            conn.close()


@app.post("/api/admin/vip/config")
@require_admin_api
def api_admin_vip_config():
    data = request.get_json(silent=True) or {}
    with DB_LOCK:
        conn = get_connection()
        try:
            updates = {
                "vip_bkash_number": str(data.get("bkash_number") or "").strip()[:80],
                "vip_nagad_number": str(data.get("nagad_number") or "").strip()[:80],
                "vip_binance_address": str(data.get("binance_address") or "").strip()[:160],
                "vip_bkash_enabled": "true" if bool(data.get("bkash_enabled", True)) else "false",
                "vip_nagad_enabled": "true" if bool(data.get("nagad_enabled", True)) else "false",
                "vip_binance_enabled": "true" if bool(data.get("binance_enabled", True)) else "false",
                "vip_rocket_enabled": "false",
            }
            rate = max(1.0, min(10000.0, _safe_float(data.get("usd_rate_bdt"), DEFAULT_USD_RATE_BDT)))
            updates["vip_usd_rate_bdt"] = f"{rate:g}"
            for k, v in updates.items():
                conn.execute(
                    "INSERT OR REPLACE INTO app_config (key, value) VALUES (?, ?)", (k, v)
                )
            _log_audit_locked(
                conn,
                "VIP_CONFIG_UPDATED",
                ADMIN_USERNAME,
                f"Updated VIP payment numbers and USD rate={rate:g} BDT",
            )
            _write_json_backup_locked(conn)
            conn.commit()
            return jsonify({"ok": True, "vip_config": _get_vip_config_locked(conn)}), 200
        finally:
            conn.close()


@app.post("/api/admin/vip/packages/save")
@require_admin_api
def api_admin_vip_package_save():
    data = request.get_json(silent=True) or {}
    pkg_id = data.get("id")
    name = str(data.get("name") or "").strip()[:64]
    days_val = _safe_float(data.get("days"), 0.0)
    price_bdt = _safe_float(data.get("price_bdt"), -1.0)
    active = 1 if bool(data.get("active", True)) else 0
    sort_order = _safe_int(data.get("sort_order"), 0)

    if not name:
        return jsonify({"ok": False, "error": "Package name is required"}), 400
    if days_val <= 0 or days_val > MAX_VALID_DAYS:
        return jsonify({"ok": False, "error": "Days must be greater than 0"}), 400
    if price_bdt < 0:
        return jsonify({"ok": False, "error": "Price BDT must be 0 or greater"}), 400

    now_str = utc_iso(now_utc()) or ""
    with DB_LOCK:
        conn = get_connection()
        try:
            if pkg_id is not None and str(pkg_id).strip() != "":
                conn.execute(
                    """
                    UPDATE vip_packages
                    SET name = ?, days = ?, price_bdt = ?, active = ?, sort_order = ?, updated_at = ?
                    WHERE id = ?
                    """,
                    (name, days_val, price_bdt, active, sort_order, now_str, int(pkg_id)),
                )
            else:
                conn.execute(
                    """
                    INSERT INTO vip_packages (name, days, price_bdt, active, sort_order, created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (name, days_val, price_bdt, active, sort_order, now_str, now_str),
                )
            _log_audit_locked(
                conn,
                "VIP_PACKAGE_SAVED",
                ADMIN_USERNAME,
                f"Saved package '{name}' ({days_val:g}d = {price_bdt:g} BDT)",
            )
            _write_json_backup_locked(conn)
            conn.commit()
            return jsonify({"ok": True}), 200
        finally:
            conn.close()


@app.post("/api/admin/vip/packages/delete")
@require_admin_api
def api_admin_vip_package_delete():
    data = request.get_json(silent=True) or {}
    pkg_id = _safe_int(data.get("id"), 0)
    if pkg_id <= 0:
        return jsonify({"ok": False, "error": "Invalid package id"}), 400
    with DB_LOCK:
        conn = get_connection()
        try:
            conn.execute("DELETE FROM vip_packages WHERE id = ?", (pkg_id,))
            _log_audit_locked(
                conn, "VIP_PACKAGE_DELETED", ADMIN_USERNAME, f"Deleted package id={pkg_id}"
            )
            _write_json_backup_locked(conn)
            conn.commit()
            return jsonify({"ok": True}), 200
        finally:
            conn.close()


@app.post("/api/admin/vip/orders/action")
@require_admin_api
def api_admin_vip_order_action():
    data = request.get_json(silent=True) or {}
    order_id = _safe_int(data.get("id"), 0)
    action = str(data.get("action") or "").strip().lower()
    note = str(data.get("admin_note") or "").strip()[:160]
    if order_id <= 0 or action not in {"approve", "reject"}:
        return jsonify({"ok": False, "error": "Valid id and action (approve/reject) required"}), 400

    with DB_LOCK:
        conn = get_connection()
        try:
            ok, msg, updated, _ = _resolve_vip_order_locked(
                conn, order_id, approve=(action == "approve"), actor=ADMIN_USERNAME, admin_note=note
            )
            conn.commit()
            if not ok:
                return jsonify({"ok": False, "error": msg}), 409
            return jsonify({"ok": True, "status": updated["status"] if updated else msg}), 200
        finally:
            conn.close()


@app.get("/api/admin/vip/orders/<int:order_id>/screenshot")
@require_admin_api
def api_admin_vip_order_screenshot(order_id: int):
    with DB_LOCK:
        conn = get_connection()
        try:
            row = conn.execute(
                "SELECT screenshot_path FROM vip_orders WHERE id = ?", (int(order_id),)
            ).fetchone()
        finally:
            conn.close()
    if row is None or not row["screenshot_path"]:
        return jsonify({"ok": False, "error": "Not found"}), 404
    safe_name = os.path.basename(str(row["screenshot_path"]))
    full_path = (VIP_SCREENSHOTS_DIR / safe_name).resolve()
    if VIP_SCREENSHOTS_DIR not in full_path.parents or not full_path.exists():
        return jsonify({"ok": False, "error": "Screenshot file missing"}), 404
    return send_file(str(full_path))


@app.post("/api/admin/vip/coupons/save")
@require_admin_api
def api_admin_vip_coupons_save():
    data = request.get_json(silent=True) or {}
    coupon_id = data.get("id")
    code = _normalize_coupon_code(str(data.get("code") or ""))
    if not code:
        code = "TJ" + secrets.token_hex(3).upper()
    discount_percent = _safe_float(data.get("discount_percent"), 0.0)
    max_uses = max(0, _safe_int(data.get("max_uses"), 0))
    active = 1 if bool(data.get("active", True)) else 0
    exp_raw = str(data.get("expires_at") or "").strip()
    expires_at = None
    if exp_raw:
        parsed = parse_utc_iso(exp_raw)
        if parsed is None:
            return jsonify({"ok": False, "error": "Invalid expiry date (use ISO-8601 UTC)."}), 400
        expires_at = utc_iso(parsed)
    if discount_percent <= 0 or discount_percent > 100:
        return jsonify({"ok": False, "error": "Discount must be between 1% and 100%."}), 400

    now_str = utc_iso(now_utc()) or ""
    with DB_LOCK:
        conn = get_connection()
        try:
            if coupon_id:
                conn.execute(
                    """
                    UPDATE vip_coupons
                    SET code = ?, discount_percent = ?, max_uses = ?, active = ?,
                        expires_at = ?, updated_at = ?
                    WHERE id = ?
                    """,
                    (code, discount_percent, max_uses, active, expires_at, now_str, int(coupon_id)),
                )
                ev = "COUPON_UPDATED"
            else:
                conn.execute(
                    """
                    INSERT INTO vip_coupons (code, discount_percent, max_uses, used_count, active, expires_at, created_at, updated_at)
                    VALUES (?, ?, ?, 0, ?, ?, ?, ?)
                    """,
                    (code, discount_percent, max_uses, active, expires_at, now_str, now_str),
                )
                ev = "COUPON_CREATED"
            _log_audit_locked(conn, ev, ADMIN_USERNAME, f"code={code} -{discount_percent:g}% max={max_uses} active={active}")
            _write_json_backup_locked(conn)
            conn.commit()
            return jsonify({"ok": True, "code": code}), 200
        except sqlite3.IntegrityError:
            return jsonify({"ok": False, "error": f"Coupon code '{code}' already exists."}), 409
        finally:
            conn.close()


@app.post("/api/admin/vip/coupons/toggle")
@require_admin_api
def api_admin_vip_coupons_toggle():
    data = request.get_json(silent=True) or {}
    coupon_id = _safe_int(data.get("id"), 0)
    if coupon_id <= 0:
        return jsonify({"ok": False, "error": "Invalid coupon id"}), 400
    now_str = utc_iso(now_utc()) or ""
    with DB_LOCK:
        conn = get_connection()
        try:
            row = conn.execute("SELECT id, code, active FROM vip_coupons WHERE id = ?", (coupon_id,)).fetchone()
            if row is None:
                return jsonify({"ok": False, "error": "Coupon not found"}), 404
            new_active = 0 if bool(_safe_int(row["active"], 1)) else 1
            conn.execute(
                "UPDATE vip_coupons SET active = ?, updated_at = ? WHERE id = ?",
                (new_active, now_str, coupon_id),
            )
            _log_audit_locked(conn, "COUPON_TOGGLED", ADMIN_USERNAME, f"{row['code']} -> {'ON' if new_active else 'OFF'}")
            _write_json_backup_locked(conn)
            conn.commit()
            return jsonify({"ok": True, "active": bool(new_active)}), 200
        finally:
            conn.close()


@app.post("/api/admin/vip/coupons/delete")
@require_admin_api
def api_admin_vip_coupons_delete():
    data = request.get_json(silent=True) or {}
    coupon_id = _safe_int(data.get("id"), 0)
    if coupon_id <= 0:
        return jsonify({"ok": False, "error": "Invalid coupon id"}), 400
    with DB_LOCK:
        conn = get_connection()
        try:
            row = conn.execute("SELECT code FROM vip_coupons WHERE id = ?", (coupon_id,)).fetchone()
            conn.execute("DELETE FROM vip_coupons WHERE id = ?", (coupon_id,))
            if row:
                _log_audit_locked(conn, "COUPON_DELETED", ADMIN_USERNAME, f"Deleted {row['code']}")
            _write_json_backup_locked(conn)
            conn.commit()
            return jsonify({"ok": True}), 200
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
    tg_override_raw = data.get("telegram_username", None)
    tg_unlock_flag = bool(data.get("unlock_telegram", False))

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
                    days_val = max(0.0007, min(days_val, MAX_VALID_DAYS))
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
                promote_flag = 0 if status == "active" else _safe_int(_row_get(existing, "is_trial", 0), 0)
                new_tg_val = _row_get(existing, "telegram_username", "") or ""
                new_tg_ver = _safe_int(_row_get(existing, "telegram_verified", 0), 0)
                new_tg_at = _row_get(existing, "telegram_verified_at", None)
                if tg_unlock_flag:
                    new_tg_val = ""
                    new_tg_ver = 0
                    new_tg_at = None
                elif tg_override_raw is not None:
                    norm_tg = _normalize_telegram_username(str(tg_override_raw))
                    if norm_tg != _normalize_telegram_username(str(new_tg_val)):
                        new_tg_val = norm_tg
                        new_tg_ver = 1 if norm_tg else 0
                        new_tg_at = now_str if norm_tg else None
                conn.execute(
                    """
                    UPDATE licenses
                    SET device_id = ?,
                        user_name = CASE WHEN ? != '' THEN ? ELSE user_name END,
                        telegram_username = ?,
                        telegram_verified = ?,
                        telegram_verified_at = ?,
                        license_key = ?,
                        status = ?,
                        expires_at = ?,
                        note = ?,
                        ads_enabled = ?,
                        is_trial = ?,
                        updated_at = ?
                    WHERE id = ?
                    """,
                    (
                        device_id if device_id is not None else existing["device_id"],
                        user_name,
                        user_name,
                        new_tg_val,
                        new_tg_ver,
                        new_tg_at,
                        license_key,
                        status,
                        final_expires,
                        note,
                        ads_enabled_val,
                        promote_flag,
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
                exp_str = utc_iso(server_now + timedelta(days=max(0.0007, min(days, MAX_VALID_DAYS))))
                conn.execute(
                    "UPDATE licenses SET status = 'active', expires_at = ?, is_trial = 0, updated_at = ? WHERE id = ?",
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
                exp_str = utc_iso(base_dt + timedelta(days=max(0.0007, min(days, MAX_VALID_DAYS))))
                conn.execute(
                    "UPDATE licenses SET status = 'active', expires_at = ?, is_trial = 0, updated_at = ? WHERE id = ?",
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
              <button type="button" class="dayPresetBtn btn-xs" data-days="90">+90d</button>
              <button type="button" class="dayPresetBtn btn-xs" data-days="180">+180d</button>
              <button type="button" class="dayPresetBtn btn-xs" data-days="365">+365d</button>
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
        <div class="row">
          <div class="col">
            <label for="fTelegramUser">Telegram Username Override (Admin Only)</label>
            <input id="fTelegramUser" class="mono" placeholder="@username (override lock)" />
          </div>
          <div class="col" style="align-self:flex-end; padding-bottom:6px">
            <label class="switch-row">
              <input id="fUnlockTelegram" type="checkbox" />
              <span>Unlock / Reset TG username</span>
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

    <!-- VIP Payments, Packages & Orders -->
    <div class="grid-2">
      <div class="card">
        <div class="card-head">
          <h2>VIP Payment Numbers &amp; Rate</h2>
          <span class="badge st-inactive">ROCKET OFF</span>
        </div>
        <div class="row">
          <div class="col">
            <label for="vipBkashInput">bKash Number</label>
            <input id="vipBkashInput" class="mono" placeholder="01XXXXXXXXX" />
          </div>
          <div class="col" style="max-width:110px;align-self:flex-end;padding-bottom:6px">
            <label class="switch-row"><input id="vipBkashEnabled" type="checkbox" checked /><span>ON</span></label>
          </div>
        </div>
        <div class="row">
          <div class="col">
            <label for="vipNagadInput">Nagad Number</label>
            <input id="vipNagadInput" class="mono" placeholder="01XXXXXXXXX" />
          </div>
          <div class="col" style="max-width:110px;align-self:flex-end;padding-bottom:6px">
            <label class="switch-row"><input id="vipNagadEnabled" type="checkbox" checked /><span>ON</span></label>
          </div>
        </div>
        <div class="row">
          <div class="col">
            <label for="vipBinanceInput">Binance Pay ID / Address</label>
            <input id="vipBinanceInput" class="mono" placeholder="Pay ID or Wallet" />
          </div>
          <div class="col" style="max-width:110px;align-self:flex-end;padding-bottom:6px">
            <label class="switch-row"><input id="vipBinanceEnabled" type="checkbox" checked /><span>ON</span></label>
          </div>
        </div>
        <div class="row">
          <div class="col" style="max-width:180px">
            <label for="vipUsdRateInput">USD Rate (BDT per 1 USD)</label>
            <input id="vipUsdRateInput" type="number" step="0.1" min="1" class="mono" placeholder="120" />
          </div>
          <div class="col" style="align-self:flex-end;text-align:right">
            <button type="button" id="saveVipConfigBtn" class="btn-primary">Save Payment Config</button>
          </div>
        </div>
      </div>

      <div class="card">
        <div class="card-head"><h2>VIP Packages (Unlimited Days)</h2></div>
        <div class="row">
          <div class="col">
            <label for="pkgNameInput">Name</label>
            <input id="pkgNameInput" placeholder="7 Days Starter" />
          </div>
          <div class="col" style="max-width:95px">
            <label for="pkgDaysInput">Days</label>
            <input id="pkgDaysInput" type="number" step="any" min="0.1" class="mono" placeholder="7" />
          </div>
          <div class="col" style="max-width:105px">
            <label for="pkgPriceInput">BDT</label>
            <input id="pkgPriceInput" type="number" step="any" min="0" class="mono" placeholder="30" />
          </div>
          <div class="col" style="max-width:85px">
            <label for="pkgSortInput">Order</label>
            <input id="pkgSortInput" type="number" class="mono" value="1" />
          </div>
        </div>
        <div class="row" style="justify-content:space-between">
          <label class="switch-row"><input id="pkgActiveInput" type="checkbox" checked /><span>Active</span></label>
          <div class="row">
            <button type="button" id="clearPkgBtn">Clear</button>
            <button type="button" id="savePkgBtn" class="btn-primary">Save Package</button>
          </div>
        </div>
        <div class="table-wrap">
          <table>
            <thead><tr><th>Package</th><th>Days</th><th>BDT / USD</th><th>Status</th><th>Actions</th></tr></thead>
            <tbody id="vipPackagesBody"></tbody>
          </table>
        </div>
      </div>
    </div>

    <div class="grid-2">
      <div class="card">
        <div class="card-head">
          <h2>Discount Coupons</h2>
          <button type="button" id="genCouponBtn" class="btn-xs">Generate Code</button>
        </div>
        <div class="row">
          <div class="col">
            <label for="couponCodeInput">Code</label>
            <input id="couponCodeInput" class="mono" placeholder="FLARE20" />
          </div>
          <div class="col" style="max-width:100px">
            <label for="couponPctInput">% Off</label>
            <input id="couponPctInput" type="number" step="0.5" min="1" max="100" class="mono" placeholder="20" />
          </div>
          <div class="col" style="max-width:100px">
            <label for="couponMaxUsesInput">Max Uses</label>
            <input id="couponMaxUsesInput" type="number" min="0" class="mono" value="0" />
          </div>
        </div>
        <div class="row" style="justify-content:space-between">
          <div class="col" style="max-width:220px">
            <label for="couponExpiryInput">Expiry UTC (optional)</label>
            <input id="couponExpiryInput" class="mono" placeholder="2026-12-31T23:59:59Z" />
          </div>
          <label class="switch-row" style="align-self:flex-end;padding-bottom:8px">
            <input id="couponActiveInput" type="checkbox" checked /><span>Active</span>
          </label>
          <div class="row" style="align-self:flex-end">
            <button type="button" id="clearCouponBtn">Clear</button>
            <button type="button" id="saveCouponBtn" class="btn-primary">Save Coupon</button>
          </div>
        </div>
        <div class="table-wrap">
          <table>
            <thead><tr><th>Code</th><th>Discount</th><th>Uses</th><th>Expiry</th><th>Status</th><th>Actions</th></tr></thead>
            <tbody id="vipCouponsBody"></tbody>
          </table>
        </div>
      </div>

      <div class="card">
        <div class="card-head">
          <h2>Active Trials (24h Per Version)</h2>
          <span id="activeTrialsCount" class="badge st-active">0</span>
        </div>
        <div class="table-wrap">
          <table>
            <thead><tr><th>User / Device</th><th>Version</th><th>Started</th><th>Remaining / Expiry</th><th>Actions</th></tr></thead>
            <tbody id="activeTrialsBody"></tbody>
          </table>
        </div>
      </div>
    </div>

    <div class="card">
      <div class="card-head"><h2>VIP Orders</h2></div>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Order / Device</th><th>Package</th><th>Method / Sender</th><th>Paid / TrxID</th><th>Status</th><th>Actions</th></tr></thead>
          <tbody id="vipOrdersBody"></tbody>
        </table>
      </div>
    </div>

    <!-- Devices & Licenses Table -->
    <div class="card">
      <div class="row" style="justify-content:space-between">
        <div class="chip-bar" id="filterChips">
          <button type="button" class="chip active" data-filter="all">All</button>
          <button type="button" class="chip" data-filter="active">Active</button>
          <button type="button" class="chip" data-filter="trial">Trials</button>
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
      editingPkgId: null,
      editingCouponId: null,
      serverTimeMs: Date.now(),
      syncLocalMs: Date.now(),
      adsConfig: {},
      updateConfig: {},
      vipConfig: {},
      vipPackages: [],
      vipCoupons: [],
      activeTrials: [],
      vipOrders: []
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

      state.vipConfig = data.vip_config || {};
      state.vipPackages = data.vip_packages || [];
      state.vipCoupons = data.vip_coupons || [];
      state.activeTrials = data.active_trials || [];
      state.vipOrders = data.vip_orders || [];
      const vc = state.vipConfig;
      if (document.activeElement !== document.getElementById('vipBkashInput')) {
        document.getElementById('vipBkashInput').value = vc.bkash_number || '';
      }
      if (document.activeElement !== document.getElementById('vipNagadInput')) {
        document.getElementById('vipNagadInput').value = vc.nagad_number || '';
      }
      if (document.activeElement !== document.getElementById('vipBinanceInput')) {
        document.getElementById('vipBinanceInput').value = vc.binance_address || '';
      }
      if (document.activeElement !== document.getElementById('vipUsdRateInput')) {
        document.getElementById('vipUsdRateInput').value = vc.usd_rate_bdt ?? 120;
      }
      document.getElementById('vipBkashEnabled').checked = vc.bkash_enabled !== false;
      document.getElementById('vipNagadEnabled').checked = vc.nagad_enabled !== false;
      document.getElementById('vipBinanceEnabled').checked = vc.binance_enabled !== false;

      renderTable();
      renderVipPackages();
      renderVipCoupons();
      renderActiveTrials();
      renderVipOrders();
      renderLogs();
    }

    function renderTable() {
      const tbody = document.getElementById('licensesBody');
      tbody.textContent = '';
      const q = state.search.toLowerCase();
      const elapsedSec = Math.floor((Date.now() - state.syncLocalMs) / 1000);
      const minVc = parseInt(state.updateConfig.min_version_code || '0', 10);

      const rows = state.licenses.filter((item) => {
        if (state.filter === 'trial') {
          if (!item.is_trial) return false;
        } else if (state.filter !== 'all' && item.status !== state.filter) {
          return false;
        }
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
        const tgBadge = item.telegram_verified && item.telegram_username ? ` • TG: @${item.telegram_username} (Locked)` : '';
        nameDiv.textContent = (item.user_name ? `User: ${item.user_name}` : 'User: —') + tgBadge;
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
        badge.textContent = item.is_trial ? 'TRIAL' : item.status;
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

    function renderVipPackages() {
      const tbody = document.getElementById('vipPackagesBody');
      tbody.textContent = '';
      for (const p of state.vipPackages) {
        const tr = document.createElement('tr');
        const tdName = document.createElement('td');
        tdName.textContent = p.name;
        tr.appendChild(tdName);

        const tdDays = document.createElement('td');
        tdDays.className = 'mono';
        tdDays.textContent = `${p.days}d`;
        tr.appendChild(tdDays);

        const tdPrice = document.createElement('td');
        tdPrice.className = 'mono';
        tdPrice.textContent = `${p.price_bdt} BDT ($${Number(p.price_usd || 0).toFixed(2)})`;
        tr.appendChild(tdPrice);

        const tdSt = document.createElement('td');
        const b = document.createElement('span');
        b.className = 'badge ' + (p.active ? 'st-active' : 'st-inactive');
        b.textContent = p.active ? 'ON' : 'OFF';
        tdSt.appendChild(b);
        tr.appendChild(tdSt);

        const tdAct = document.createElement('td');
        const row = document.createElement('div');
        row.className = 'row';
        row.style.gap = '4px';
        const editBtn = document.createElement('button');
        editBtn.type = 'button';
        editBtn.className = 'btn-xs';
        editBtn.textContent = 'Edit';
        editBtn.onclick = () => {
          state.editingPkgId = p.id;
          document.getElementById('pkgNameInput').value = p.name;
          document.getElementById('pkgDaysInput').value = p.days;
          document.getElementById('pkgPriceInput').value = p.price_bdt;
          document.getElementById('pkgSortInput').value = p.sort_order ?? 0;
          document.getElementById('pkgActiveInput').checked = Boolean(p.active);
        };
        const delBtn = document.createElement('button');
        delBtn.type = 'button';
        delBtn.className = 'btn-xs btn-danger';
        delBtn.textContent = 'Del';
        delBtn.onclick = async () => {
          if (!confirm(`Delete package ${p.name}?`)) return;
          const res = await fetch('/api/admin/vip/packages/delete', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ id: p.id })
          });
          const data = await res.json();
          showToast(data.ok ? 'Package deleted' : (data.error || 'Failed'));
          await fetchDashboard();
        };
        row.appendChild(editBtn);
        row.appendChild(delBtn);
        tdAct.appendChild(row);
        tr.appendChild(tdAct);
        tbody.appendChild(tr);
      }
    }

    function renderVipOrders() {
      const tbody = document.getElementById('vipOrdersBody');
      tbody.textContent = '';
      for (const o of state.vipOrders) {
        const tr = document.createElement('tr');
        const tdOrd = document.createElement('td');
        const c1 = document.createElement('div');
        c1.className = 'mono';
        c1.textContent = `${o.order_code} • ${o.device_id}`;
        tdOrd.appendChild(c1);
        const c2 = document.createElement('div');
        c2.className = 'sub-meta';
        c2.textContent = `${o.user_name || '—'} | ${o.license_key || 'new'}`;
        tdOrd.appendChild(c2);
        tr.appendChild(tdOrd);

        const tdPkg = document.createElement('td');
        tdPkg.textContent = `${o.package_name} (+${o.days}d)`;
        if (o.coupon_code) {
          const cpDiv = document.createElement('div');
          cpDiv.className = 'sub-meta';
          cpDiv.textContent = `Coupon: ${o.coupon_code} (-${o.discount_percent}%)`;
          tdPkg.appendChild(cpDiv);
        }
        tr.appendChild(tdPkg);

        const tdM = document.createElement('td');
        tdM.className = 'mono';
        tdM.textContent = `${String(o.payment_method).toUpperCase()} • ${o.sender_number}`;
        tr.appendChild(tdM);

        const tdTrx = document.createElement('td');
        tdTrx.className = 'mono';
        tdTrx.textContent = `${o.amount_paid} • ${o.trx_id}`;
        tr.appendChild(tdTrx);

        const tdSt = document.createElement('td');
        const b = document.createElement('span');
        const cls = o.status === 'approved' ? 'st-active' : (o.status === 'rejected' ? 'st-blocked' : 'st-expired');
        b.className = 'badge ' + cls;
        b.textContent = o.status;
        tdSt.appendChild(b);
        tr.appendChild(tdSt);

        const tdAct = document.createElement('td');
        const row = document.createElement('div');
        row.className = 'row';
        row.style.gap = '4px';
        if (o.has_screenshot) {
          const link = document.createElement('a');
          link.href = `/api/admin/vip/orders/${o.id}/screenshot`;
          link.target = '_blank';
          link.rel = 'noopener noreferrer';
          const sBtn = document.createElement('button');
          sBtn.type = 'button';
          sBtn.className = 'btn-xs';
          sBtn.textContent = 'Proof';
          link.appendChild(sBtn);
          row.appendChild(link);
        }
        if (o.status === 'pending') {
          const appBtn = document.createElement('button');
          appBtn.type = 'button';
          appBtn.className = 'btn-xs btn-ok';
          appBtn.textContent = 'Approve';
          appBtn.onclick = () => runVipOrderAction(o.id, 'approve');
          const rejBtn = document.createElement('button');
          rejBtn.type = 'button';
          rejBtn.className = 'btn-xs btn-danger';
          rejBtn.textContent = 'Reject';
          rejBtn.onclick = () => runVipOrderAction(o.id, 'reject');
          row.appendChild(appBtn);
          row.appendChild(rejBtn);
        }
        tdAct.appendChild(row);
        tr.appendChild(tdAct);
        tbody.appendChild(tr);
      }
    }

    function renderVipCoupons() {
      const tbody = document.getElementById('vipCouponsBody');
      tbody.textContent = '';
      for (const c of state.vipCoupons) {
        const tr = document.createElement('tr');
        const tdCode = document.createElement('td');
        tdCode.className = 'mono';
        tdCode.textContent = c.code;
        tr.appendChild(tdCode);

        const tdPct = document.createElement('td');
        tdPct.className = 'mono';
        tdPct.textContent = `${c.discount_percent}%`;
        tr.appendChild(tdPct);

        const tdUses = document.createElement('td');
        tdUses.className = 'mono';
        tdUses.textContent = c.max_uses > 0 ? `${c.used_count} / ${c.max_uses}` : `${c.used_count} / ∞`;
        tr.appendChild(tdUses);

        const tdExp = document.createElement('td');
        tdExp.className = 'mono';
        tdExp.textContent = c.expires_at ? shortTime(c.expires_at) : 'No expiry';
        tr.appendChild(tdExp);

        const tdSt = document.createElement('td');
        const b = document.createElement('span');
        b.className = 'badge ' + (c.active ? 'st-active' : 'st-inactive');
        b.textContent = c.active ? 'ON' : 'OFF';
        tdSt.appendChild(b);
        tr.appendChild(tdSt);

        const tdAct = document.createElement('td');
        const row = document.createElement('div');
        row.className = 'row';
        row.style.gap = '4px';

        const togBtn = document.createElement('button');
        togBtn.type = 'button';
        togBtn.className = 'btn-xs';
        togBtn.textContent = c.active ? 'Off' : 'On';
        togBtn.onclick = async () => {
          const res = await fetch('/api/admin/vip/coupons/toggle', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ id: c.id })
          });
          const data = await res.json();
          showToast(data.ok ? 'Coupon updated' : (data.error || 'Failed'));
          await fetchDashboard();
        };

        const editBtn = document.createElement('button');
        editBtn.type = 'button';
        editBtn.className = 'btn-xs';
        editBtn.textContent = 'Edit';
        editBtn.onclick = () => {
          state.editingCouponId = c.id;
          document.getElementById('couponCodeInput').value = c.code;
          document.getElementById('couponPctInput').value = c.discount_percent;
          document.getElementById('couponMaxUsesInput').value = c.max_uses ?? 0;
          document.getElementById('couponExpiryInput').value = c.expires_at || '';
          document.getElementById('couponActiveInput').checked = Boolean(c.active);
        };

        const delBtn = document.createElement('button');
        delBtn.type = 'button';
        delBtn.className = 'btn-xs btn-danger';
        delBtn.textContent = 'Del';
        delBtn.onclick = async () => {
          if (!confirm(`Delete coupon ${c.code}?`)) return;
          const res = await fetch('/api/admin/vip/coupons/delete', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ id: c.id })
          });
          const data = await res.json();
          showToast(data.ok ? 'Coupon deleted' : (data.error || 'Failed'));
          await fetchDashboard();
        };

        row.appendChild(togBtn);
        row.appendChild(editBtn);
        row.appendChild(delBtn);
        tdAct.appendChild(row);
        tr.appendChild(tdAct);
        tbody.appendChild(tr);
      }
    }

    function renderActiveTrials() {
      const tbody = document.getElementById('activeTrialsBody');
      const countEl = document.getElementById('activeTrialsCount');
      tbody.textContent = '';
      countEl.textContent = String(state.activeTrials.length);
      const elapsedSec = Math.floor((Date.now() - state.syncLocalMs) / 1000);
      for (const t of state.activeTrials) {
        const tr = document.createElement('tr');
        const tdUser = document.createElement('td');
        const uDiv = document.createElement('div');
        uDiv.className = 'dev-cell-name';
        uDiv.textContent = t.user_name || '—';
        const dDiv = document.createElement('div');
        dDiv.className = 'sub-meta mono';
        dDiv.textContent = t.device_id;
        tdUser.appendChild(uDiv);
        tdUser.appendChild(dDiv);
        tr.appendChild(tdUser);

        const tdVer = document.createElement('td');
        tdVer.className = 'mono';
        tdVer.textContent = `v${t.version_code}`;
        tr.appendChild(tdVer);

        const tdStart = document.createElement('td');
        tdStart.className = 'mono';
        tdStart.textContent = shortTime(t.started_at);
        tr.appendChild(tdStart);

        const tdRem = document.createElement('td');
        const remDiv = document.createElement('div');
        remDiv.className = 'mono countdown-cell';
        remDiv.dataset.status = 'active';
        remDiv.dataset.baseRemaining = String(t.remaining_seconds || 0);
        remDiv.textContent = formatCountdown(Math.max(0, (t.remaining_seconds || 0) - elapsedSec));
        const expDiv = document.createElement('div');
        expDiv.className = 'sub-meta';
        expDiv.textContent = `Exp: ${shortTime(t.expires_at)}`;
        tdRem.appendChild(remDiv);
        tdRem.appendChild(expDiv);
        tr.appendChild(tdRem);

        const tdTrialAct = document.createElement('td');
        if (t.license_row_id) {
          const actWrap = document.createElement('div');
          actWrap.className = 'row';
          actWrap.style.gap = '4px';
          const revBtn = document.createElement('button');
          revBtn.type = 'button';
          revBtn.className = 'btn-xs btn-warn';
          revBtn.textContent = 'Revoke';
          revBtn.onclick = () => runRowAction(t.license_row_id, 'expire');
          const blkBtn = document.createElement('button');
          blkBtn.type = 'button';
          blkBtn.className = 'btn-xs btn-danger';
          blkBtn.textContent = 'Block';
          blkBtn.onclick = () => runRowAction(t.license_row_id, 'block');
          actWrap.appendChild(revBtn);
          actWrap.appendChild(blkBtn);
          tdTrialAct.appendChild(actWrap);
        } else {
          tdTrialAct.textContent = '—';
        }
        tr.appendChild(tdTrialAct);

        tbody.appendChild(tr);
      }
    }

    async function runVipOrderAction(id, action) {
      const res = await fetch('/api/admin/vip/orders/action', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ id, action })
      });
      const data = await res.json();
      showToast(data.ok ? `Order ${action}d` : (data.error || 'Failed'));
      await fetchDashboard();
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
      document.getElementById('fTelegramUser').value = item.telegram_username ? `@${item.telegram_username}` : '';
      document.getElementById('fUnlockTelegram').checked = false;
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
      ['fDeviceId', 'fUserName', 'fTelegramUser', 'fLicenseKey', 'fExpiresAt', 'fNote'].forEach((id) => {
        document.getElementById(id).value = '';
      });
      document.getElementById('fUnlockTelegram').checked = false;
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
        telegram_username: document.getElementById('fTelegramUser').value.trim(),
        unlock_telegram: document.getElementById('fUnlockTelegram').checked,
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

    document.getElementById('saveVipConfigBtn').onclick = async () => {
      const payload = {
        bkash_number: document.getElementById('vipBkashInput').value.trim(),
        nagad_number: document.getElementById('vipNagadInput').value.trim(),
        binance_address: document.getElementById('vipBinanceInput').value.trim(),
        bkash_enabled: document.getElementById('vipBkashEnabled').checked,
        nagad_enabled: document.getElementById('vipNagadEnabled').checked,
        binance_enabled: document.getElementById('vipBinanceEnabled').checked,
        usd_rate_bdt: parseFloat(document.getElementById('vipUsdRateInput').value || '120')
      };
      const res = await fetch('/api/admin/vip/config', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload)
      });
      const data = await res.json();
      showToast(data.ok ? 'VIP payment config saved' : (data.error || 'Failed'));
      await fetchDashboard();
    };

    document.getElementById('clearPkgBtn').onclick = () => {
      state.editingPkgId = null;
      document.getElementById('pkgNameInput').value = '';
      document.getElementById('pkgDaysInput').value = '';
      document.getElementById('pkgPriceInput').value = '';
      document.getElementById('pkgSortInput').value = '1';
      document.getElementById('pkgActiveInput').checked = true;
    };

    document.getElementById('savePkgBtn').onclick = async () => {
      const payload = {
        id: state.editingPkgId,
        name: document.getElementById('pkgNameInput').value.trim(),
        days: parseFloat(document.getElementById('pkgDaysInput').value || '0'),
        price_bdt: parseFloat(document.getElementById('pkgPriceInput').value || '0'),
        sort_order: parseInt(document.getElementById('pkgSortInput').value || '0', 10),
        active: document.getElementById('pkgActiveInput').checked
      };
      const res = await fetch('/api/admin/vip/packages/save', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload)
      });
      const data = await res.json();
      if (data.ok) {
        state.editingPkgId = null;
        document.getElementById('clearPkgBtn').click();
      }
      showToast(data.ok ? 'Package saved' : (data.error || 'Failed'));
      await fetchDashboard();
    };

    document.getElementById('genCouponBtn').onclick = () => {
      const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
      let code = 'TJ';
      for (let i = 0; i < 6; i++) code += chars[Math.floor(Math.random() * chars.length)];
      document.getElementById('couponCodeInput').value = code;
    };

    document.getElementById('clearCouponBtn').onclick = () => {
      state.editingCouponId = null;
      document.getElementById('couponCodeInput').value = '';
      document.getElementById('couponPctInput').value = '';
      document.getElementById('couponMaxUsesInput').value = '0';
      document.getElementById('couponExpiryInput').value = '';
      document.getElementById('couponActiveInput').checked = true;
    };

    document.getElementById('saveCouponBtn').onclick = async () => {
      const payload = {
        id: state.editingCouponId,
        code: document.getElementById('couponCodeInput').value.trim().toUpperCase(),
        discount_percent: parseFloat(document.getElementById('couponPctInput').value || '0'),
        max_uses: parseInt(document.getElementById('couponMaxUsesInput').value || '0', 10),
        expires_at: document.getElementById('couponExpiryInput').value.trim(),
        active: document.getElementById('couponActiveInput').checked
      };
      const res = await fetch('/api/admin/vip/coupons/save', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload)
      });
      const data = await res.json();
      if (data.ok) {
        state.editingCouponId = null;
        document.getElementById('clearCouponBtn').click();
      }
      showToast(data.ok ? `Coupon ${data.code || ''} saved` : (data.error || 'Failed'));
      await fetchDashboard();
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
