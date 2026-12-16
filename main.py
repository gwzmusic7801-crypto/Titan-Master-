import hashlib
import json
import os
import secrets
import sqlite3
from datetime import datetime, timedelta, timezone
from functools import wraps
from flask import Flask, jsonify, render_template_string, request

app = Flask(__name__)

APP_NAME = os.environ.get("APP_NAME", "Team joker")
ADMIN_TOKEN = os.environ.get("ADMIN_TOKEN", "change-this-secret-admin-token")
DB_PATH = os.environ.get("LICENSE_DB_PATH", "licenses.db")
JSON_BACKUP_PATH = os.environ.get("LICENSE_JSON_PATH", "licenses_backup.json")
DEFAULT_VALID_DAYS = float(os.environ.get("DEFAULT_VALID_DAYS", "30"))
HEARTBEAT_INTERVAL_SEC = int(os.environ.get("HEARTBEAT_INTERVAL_SEC", "300"))
DEVELOPER_CONTACT_URL = os.environ.get("DEVELOPER_CONTACT_URL", "https://t.me/your_contact")


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def to_iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat()


def parse_iso(ts: str) -> datetime:
    dt = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def generate_key(device_id: str) -> str:
    seed = f"{APP_NAME}:{device_id}:{secrets.token_hex(6)}"
    digest = hashlib.sha256(seed.encode("utf-8")).hexdigest().upper()
    return f"TJ-{digest[:4]}-{digest[4:8]}-{digest[8:12]}"


def ensure_parent_dir(file_path: str) -> None:
    parent = os.path.dirname(os.path.abspath(file_path))
    if parent and not os.path.exists(parent):
        os.makedirs(parent, exist_ok=True)


def get_conn() -> sqlite3.Connection:
    ensure_parent_dir(DB_PATH)
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    with get_conn() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS licenses (
                device_id TEXT PRIMARY KEY,
                license_key TEXT UNIQUE NOT NULL,
                status TEXT NOT NULL DEFAULT 'inactive',
                expires_at TEXT,
                note TEXT DEFAULT '',
                app_version TEXT DEFAULT '',
                cert_sha256 TEXT DEFAULT '',
                last_ip TEXT DEFAULT '',
                check_count INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                last_checked_at TEXT
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS license_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                device_id TEXT NOT NULL,
                event_type TEXT NOT NULL,
                detail TEXT DEFAULT '',
                created_at TEXT NOT NULL
            )
            """
        )
        conn.commit()


def write_json_snapshot() -> None:
    ensure_parent_dir(JSON_BACKUP_PATH)
    with get_conn() as conn:
        rows = conn.execute("SELECT * FROM licenses ORDER BY updated_at DESC").fetchall()
    payload = {
        "exported_at": to_iso(utc_now()),
        "count": len(rows),
        "licenses": [dict(r) for r in rows],
    }
    tmp = f"{JSON_BACKUP_PATH}.tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, ensure_ascii=False)
    os.replace(tmp, JSON_BACKUP_PATH)


def add_log(device_id: str, event_type: str, detail: str = "") -> None:
    with get_conn() as conn:
        conn.execute(
            "INSERT INTO license_logs (device_id, event_type, detail, created_at) VALUES (?, ?, ?, ?)",
            (device_id or "unknown", event_type, detail, to_iso(utc_now())),
        )
        conn.commit()


def row_to_dict(row: sqlite3.Row | None) -> dict | None:
    if row is None:
        return None
    return dict(row)


def find_license(device_id: str, license_key: str) -> dict | None:
    with get_conn() as conn:
        if device_id:
            row = conn.execute("SELECT * FROM licenses WHERE device_id = ?", (device_id,)).fetchone()
            if row:
                return row_to_dict(row)
        if license_key:
            row = conn.execute(
                "SELECT * FROM licenses WHERE UPPER(license_key) = UPPER(?)",
                (license_key,),
            ).fetchone()
            if row:
                return row_to_dict(row)
    return None


def upsert_license(
    device_id: str,
    license_key: str | None = None,
    status: str = "inactive",
    expires_at: str | None = None,
    note: str | None = None,
    app_version: str | None = None,
    cert_sha256: str | None = None,
    last_ip: str | None = None,
    increment_check: bool = False,
    touch_checked_at: bool = False,
) -> dict:
    now_str = to_iso(utc_now())
    existing = find_license(device_id, "")

    with get_conn() as conn:
        if existing is None:
            final_key = (license_key or "").strip().upper() or generate_key(device_id)
            conn.execute(
                """
                INSERT INTO licenses (
                    device_id, license_key, status, expires_at, note,
                    app_version, cert_sha256, last_ip, check_count,
                    created_at, updated_at, last_checked_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    device_id,
                    final_key,
                    status,
                    expires_at,
                    note or "",
                    app_version or "",
                    cert_sha256 or "",
                    last_ip or "",
                    1 if increment_check else 0,
                    now_str,
                    now_str,
                    now_str if touch_checked_at else None,
                ),
            )
        else:
            final_key = (license_key or existing["license_key"]).strip().upper()
            final_status = status if status is not None else existing["status"]
            final_exp = expires_at if expires_at is not None else existing["expires_at"]
            final_note = note if note is not None else existing["note"]
            final_ver = app_version if app_version is not None and app_version != "" else existing["app_version"]
            final_cert = cert_sha256 if cert_sha256 is not None and cert_sha256 != "" else existing["cert_sha256"]
            final_ip = last_ip if last_ip is not None and last_ip != "" else existing["last_ip"]
            new_count = existing["check_count"] + (1 if increment_check else 0)
            new_checked = now_str if touch_checked_at else existing["last_checked_at"]

            conn.execute(
                """
                UPDATE licenses
                SET license_key = ?, status = ?, expires_at = ?, note = ?,
                    app_version = ?, cert_sha256 = ?, last_ip = ?,
                    check_count = ?, updated_at = ?, last_checked_at = ?
                WHERE device_id = ?
                """,
                (
                    final_key,
                    final_status,
                    final_exp,
                    final_note,
                    final_ver,
                    final_cert,
                    final_ip,
                    new_count,
                    now_str,
                    new_checked,
                    device_id,
                ),
            )
        conn.commit()

    write_json_snapshot()
    updated = find_license(device_id, "")
    return updated or {}


def evaluate_license(record: dict | None, now: datetime) -> tuple[dict, dict]:
    if not record:
        return record or {}, {
            "allowed": False,
            "state": "inactive",
            "message": "License active kora nai",
            "expires_at": None,
            "remaining_seconds": 0,
            "heartbeat_seconds": HEARTBEAT_INTERVAL_SEC,
            "developer_contact_url": DEVELOPER_CONTACT_URL,
            "server_time": to_iso(now),
        }

    dev_id = record["device_id"]
    lic_key = record["license_key"]
    status = str(record.get("status", "inactive")).lower()
    exp_raw = record.get("expires_at")

    if status == "blocked":
        return record, {
            "allowed": False,
            "state": "blocked",
            "message": "License active kora nai",
            "device_id": dev_id,
            "license_key": lic_key,
            "expires_at": exp_raw,
            "remaining_seconds": 0,
            "heartbeat_seconds": HEARTBEAT_INTERVAL_SEC,
            "developer_contact_url": DEVELOPER_CONTACT_URL,
            "server_time": to_iso(now),
        }

    if status != "active" or not exp_raw:
        return record, {
            "allowed": False,
            "state": "inactive",
            "message": "License active kora nai",
            "device_id": dev_id,
            "license_key": lic_key,
            "expires_at": exp_raw,
            "remaining_seconds": 0,
            "heartbeat_seconds": HEARTBEAT_INTERVAL_SEC,
            "developer_contact_url": DEVELOPER_CONTACT_URL,
            "server_time": to_iso(now),
        }

    try:
        exp_dt = parse_iso(str(exp_raw))
    except ValueError:
        return record, {
            "allowed": False,
            "state": "inactive",
            "message": "License active kora nai",
            "device_id": dev_id,
            "license_key": lic_key,
            "expires_at": exp_raw,
            "remaining_seconds": 0,
            "heartbeat_seconds": HEARTBEAT_INTERVAL_SEC,
            "developer_contact_url": DEVELOPER_CONTACT_URL,
            "server_time": to_iso(now),
        }

    rem_sec = int((exp_dt - now).total_seconds())
    if rem_sec <= 0:
        record = upsert_license(device_id=dev_id, status="expired")
        add_log(dev_id, "EXPIRED", f"Expired at {to_iso(exp_dt)}")
        return record, {
            "allowed": False,
            "state": "expired",
            "message": "License expired, please active license",
            "device_id": dev_id,
            "license_key": lic_key,
            "expires_at": to_iso(exp_dt),
            "remaining_seconds": 0,
            "heartbeat_seconds": HEARTBEAT_INTERVAL_SEC,
            "developer_contact_url": DEVELOPER_CONTACT_URL,
            "server_time": to_iso(now),
        }

    return record, {
        "allowed": True,
        "state": "active",
        "message": "License active",
        "device_id": dev_id,
        "license_key": lic_key,
        "expires_at": to_iso(exp_dt),
        "remaining_seconds": rem_sec,
        "heartbeat_seconds": HEARTBEAT_INTERVAL_SEC,
        "developer_contact_url": DEVELOPER_CONTACT_URL,
        "server_time": to_iso(now),
    }


def extract_admin_token() -> str:
    for candidate in [
        request.headers.get("X-Admin-Token", ""),
        request.args.get("token", ""),
        (request.get_json(silent=True) or {}).get("admin_token", "")
        if isinstance(request.get_json(silent=True), dict)
        else "",
    ]:
        if str(candidate).strip():
            return str(candidate).strip()
    return ""


def require_admin(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        token = extract_admin_token()
        if not ADMIN_TOKEN or token != ADMIN_TOKEN:
            return jsonify({"ok": False, "error": "Unauthorized"}), 401
        return fn(*args, **kwargs)

    return wrapper


init_db()


@app.get("/")
def root():
    base_url = request.host_url.rstrip("/")
    return jsonify({
        "service": f"{APP_NAME} License Backend",
        "status": "online",
        "server_time": to_iso(utc_now()),
        "api_endpoints": {
            "health": f"{base_url}/health",
            "check_license": f"{base_url}/api/license/check",
            "heartbeat": f"{base_url}/api/license/heartbeat",
            "admin_panel": f"{base_url}/admin",
            "admin_set": f"{base_url}/api/admin/license/set",
            "admin_list": f"{base_url}/api/admin/licenses",
            "admin_delete": f"{base_url}/api/admin/license/delete",
            "admin_logs": f"{base_url}/api/admin/logs",
        },
    })


@app.get("/health")
def health():
    return jsonify({"ok": True, "service": APP_NAME, "server_time": to_iso(utc_now())})


def _handle_app_check(event_label: str):
    payload = request.get_json(silent=True) or {}
    device_id = str(payload.get("device_id", "")).strip()
    license_key = str(payload.get("license_key", "")).strip()
    app_version = str(payload.get("app_version", "")).strip()
    cert_sha256 = str(payload.get("cert_sha256", "")).strip()
    client_ip = request.headers.get("X-Forwarded-For", request.remote_addr or "").split(",")[0].strip()

    if not device_id and not license_key:
        return jsonify({
            "allowed": False,
            "state": "inactive",
            "message": "License active kora nai",
            "device_id": "",
            "license_key": "",
            "remaining_seconds": 0,
            "heartbeat_seconds": HEARTBEAT_INTERVAL_SEC,
            "developer_contact_url": DEVELOPER_CONTACT_URL,
            "server_time": to_iso(utc_now()),
        }), 400

    now = utc_now()
    found = find_license(device_id, license_key)

    if found is None and device_id:
        found = upsert_license(
            device_id=device_id,
            license_key=license_key or None,
            status="inactive",
            expires_at=None,
            note="First app open - pending activation",
            app_version=app_version,
            cert_sha256=cert_sha256,
            last_ip=client_ip,
            increment_check=True,
            touch_checked_at=True,
        )
        add_log(device_id, "FIRST_CHECK", f"Auto-registered inactive ({event_label})")
    elif found is not None:
        found = upsert_license(
            device_id=found["device_id"],
            app_version=app_version,
            cert_sha256=cert_sha256,
            last_ip=client_ip,
            increment_check=True,
            touch_checked_at=True,
        )

    _, resp = evaluate_license(found, now)
    if not resp.get("device_id") and device_id:
        resp["device_id"] = device_id
    if not resp.get("license_key") and license_key:
        resp["license_key"] = license_key

    return jsonify(resp)


@app.post("/api/license/check")
def api_license_check():
    return _handle_app_check("initial_check")


@app.post("/api/license/heartbeat")
def api_license_heartbeat():
    return _handle_app_check("heartbeat")


@app.post("/api/admin/license/set")
@require_admin
def api_admin_license_set():
    payload = request.get_json(silent=True) or {}
    device_id = str(payload.get("device_id", "")).strip()
    if not device_id:
        return jsonify({"ok": False, "error": "device_id is required"}), 400

    status = str(payload.get("status", "active")).strip().lower()
    if status not in {"active", "inactive", "expired", "blocked"}:
        return jsonify({"ok": False, "error": "status must be active, inactive, expired, or blocked"}), 400

    existing = find_license(device_id, "")
    now = utc_now()
    expires_at_str = existing["expires_at"] if existing else None

    if payload.get("expires_at"):
        try:
            expires_at_str = to_iso(parse_iso(str(payload["expires_at"])))
        except ValueError:
            return jsonify({"ok": False, "error": "Invalid expires_at ISO timestamp"}), 400
    elif "days" in payload and payload["days"] is not None and str(payload["days"]).strip() != "":
        try:
            days_val = float(payload["days"])
            base_dt = now
            if payload.get("extend") and existing and existing.get("expires_at"):
                try:
                    ex_dt = parse_iso(str(existing["expires_at"]))
                    if ex_dt > now:
                        base_dt = ex_dt
                except ValueError:
                    pass
            expires_at_str = to_iso(base_dt + timedelta(days=days_val))
        except ValueError:
            return jsonify({"ok": False, "error": "Invalid days value"}), 400
    elif status == "active" and not expires_at_str:
        expires_at_str = to_iso(now + timedelta(days=DEFAULT_VALID_DAYS))

    note_val = str(payload["note"]).strip() if "note" in payload and payload["note"] is not None else None
    key_val = str(payload["license_key"]).strip().upper() if payload.get("license_key") else None

    record = upsert_license(
        device_id=device_id,
        license_key=key_val,
        status=status,
        expires_at=expires_at_str,
        note=note_val,
    )
    add_log(device_id, "ADMIN_SET", f"status={status}, expires_at={expires_at_str}")
    _, eval_info = evaluate_license(record, now)
    return jsonify({"ok": True, "license": record, "evaluation": eval_info})


@app.post("/api/admin/license/delete")
@require_admin
def api_admin_license_delete():
    payload = request.get_json(silent=True) or {}
    device_id = str(payload.get("device_id", "")).strip()
    if not device_id:
        return jsonify({"ok": False, "error": "device_id is required"}), 400

    with get_conn() as conn:
        cur = conn.execute("DELETE FROM licenses WHERE device_id = ?", (device_id,))
        conn.commit()
    write_json_snapshot()
    add_log(device_id, "ADMIN_DELETE", "Record deleted")
    return jsonify({"ok": True, "deleted": cur.rowcount > 0, "device_id": device_id})


@app.get("/api/admin/licenses")
@require_admin
def api_admin_licenses():
    now = utc_now()
    with get_conn() as conn:
        rows = conn.execute("SELECT * FROM licenses ORDER BY updated_at DESC").fetchall()

    items = []
    stats = {"total": 0, "active": 0, "inactive": 0, "expired": 0, "blocked": 0}
    for r in rows:
        rec = dict(r)
        updated_rec, ev = evaluate_license(rec, now)
        st = ev["state"]
        stats["total"] += 1
        if st in stats:
            stats[st] += 1
        updated_rec["remaining_seconds"] = ev.get("remaining_seconds", 0)
        updated_rec["live_state"] = st
        items.append(updated_rec)

    return jsonify({"ok": True, "stats": stats, "server_time": to_iso(now), "licenses": items})


@app.get("/api/admin/logs")
@require_admin
def api_admin_logs():
    limit = min(int(request.args.get("limit", 100)), 500)
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT id, device_id, event_type, detail, created_at FROM license_logs ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
    return jsonify({"ok": True, "logs": [dict(r) for r in rows]})


ADMIN_HTML = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>{{ app_name }} — License Admin</title>
  <style>
    body { font-family: Arial, sans-serif; background: #0d1117; color: #e6edf3; margin: 0; padding: 16px; }
    .wrap { max-width: 1100px; margin: 0 auto; background: #161b22; border: 1px solid #30363d; border-radius: 10px; padding: 18px; }
    h2 { margin: 0 0 6px 0; color: #3fb950; }
    .sub { color: #8b949e; font-size: 13px; margin-bottom: 14px; }
    .stats { display: grid; grid-template-columns: repeat(auto-fit, minmax(120px, 1fr)); gap: 10px; margin-bottom: 14px; }
    .card { background: #0d1117; border: 1px solid #30363d; border-radius: 8px; padding: 10px; }
    .card .num { font-size: 20px; font-weight: bold; margin-top: 4px; }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 10px; margin-bottom: 12px; }
    input, select, button { padding: 10px; border-radius: 6px; border: 1px solid #30363d; background: #0d1117; color: #e6edf3; width: 100%; box-sizing: border-box; }
    button { background: #238636; border-color: #2ea043; font-weight: bold; cursor: pointer; }
    button.sec { background: #21262d; border-color: #30363d; }
    button.del { background: #9e2a2b; border-color: #c93b3b; }
    table { width: 100%; border-collapse: collapse; margin-top: 14px; font-size: 12px; }
    th, td { border-bottom: 1px solid #30363d; padding: 8px 6px; text-align: left; word-break: break-word; }
    .badge { padding: 2px 8px; border-radius: 999px; font-weight: bold; font-size: 11px; }
    .active { background: #133820; color: #3fb950; }
    .inactive { background: #332b00; color: #d29922; }
    .expired, .blocked { background: #3d1418; color: #f85149; }
    #statusMsg { margin-top: 8px; color: #58a6ff; font-size: 13px; }
  </style>
</head>
<body>
  <div class="wrap">
    <h2>{{ app_name }} — Server License Control</h2>
    <div class="sub">Render Web Service URL: <code id="baseUrl"></code></div>

    <div class="grid">
      <input id="adminToken" type="password" placeholder="ADMIN_TOKEN" />
      <button class="sec" onclick="refreshAll()">Load / Refresh</button>
    </div>

    <div class="stats">
      <div class="card"><div class="sub" style="margin:0">Total</div><div class="num" id="stTotal">0</div></div>
      <div class="card"><div class="sub" style="margin:0">Active</div><div class="num" id="stActive">0</div></div>
      <div class="card"><div class="sub" style="margin:0">Inactive</div><div class="num" id="stInactive">0</div></div>
      <div class="card"><div class="sub" style="margin:0">Expired</div><div class="num" id="stExpired">0</div></div>
      <div class="card"><div class="sub" style="margin:0">Blocked</div><div class="num" id="stBlocked">0</div></div>
    </div>

    <div class="grid">
      <input id="deviceId" type="text" placeholder="Device ID" />
      <input id="licenseKey" type="text" placeholder="License Key (optional)" />
      <select id="status">
        <option value="active">active</option>
        <option value="inactive">inactive</option>
        <option value="expired">expired</option>
        <option value="blocked">blocked</option>
      </select>
      <input id="days" type="number" step="0.5" value="30" placeholder="Days (e.g. 7, 30)" />
      <input id="note" type="text" placeholder="Note / User" />
      <button onclick="saveLicense()">Save License</button>
    </div>

    <div id="statusMsg"></div>

    <table>
      <thead>
        <tr>
          <th>Device ID</th>
          <th>Key</th>
          <th>Status</th>
          <th>Remaining</th>
          <th>Expires At (UTC)</th>
          <th>Checks</th>
          <th>Note</th>
          <th>Action</th>
        </tr>
      </thead>
      <tbody id="tbody"></tbody>
    </table>
  </div>

  <script>
    document.getElementById("baseUrl").textContent = window.location.origin;
    const tokEl = document.getElementById("adminToken");
    tokEl.value = localStorage.getItem("tj_token") || "";
    tokEl.addEventListener("input", () => localStorage.setItem("tj_token", tokEl.value.trim()));

    function fmtRem(sec) {
      if (!sec || sec <= 0) return "0s";
      const d = Math.floor(sec / 86400);
      const h = Math.floor((sec % 86400) / 3600);
      const m = Math.floor((sec % 3600) / 60);
      const s = sec % 60;
      return `${d}d ${h}h ${m}m ${s}s`;
    }

    async function refreshAll() {
      const token = tokEl.value.trim();
      const res = await fetch("/api/admin/licenses", { headers: { "X-Admin-Token": token } });
      const data = await res.json();
      const msg = document.getElementById("statusMsg");
      if (!res.ok) { msg.textContent = "Error: " + (data.error || res.status); return; }
      msg.textContent = "Synced | Server UTC: " + data.server_time;
      document.getElementById("stTotal").textContent = data.stats.total;
      document.getElementById("stActive").textContent = data.stats.active;
      document.getElementById("stInactive").textContent = data.stats.inactive;
      document.getElementById("stExpired").textContent = data.stats.expired;
      document.getElementById("stBlocked").textContent = data.stats.blocked;

      const tb = document.getElementById("tbody");
      tb.innerHTML = "";
      for (const item of data.licenses) {
        const st = item.live_state || item.status;
        const tr = document.createElement("tr");
        tr.innerHTML = `
          <td><code>${item.device_id}</code></td>
          <td><code>${item.license_key}</code></td>
          <td><span class="badge ${st}">${st}</span></td>
          <td>${st === "active" ? fmtRem(item.remaining_seconds) : "-"}</td>
          <td>${item.expires_at || "-"}</td>
          <td>${item.check_count || 0}</td>
          <td>${item.note || ""}</td>
          <td>
            <button class="sec" style="padding:5px 8px;width:auto" onclick='editRow(${JSON.stringify(item)})'>Edit</button>
            <button class="del" style="padding:5px 8px;width:auto" onclick='delRow(${JSON.stringify(item.device_id)})'>Del</button>
          </td>`;
        tb.appendChild(tr);
      }
    }

    function editRow(item) {
      document.getElementById("deviceId").value = item.device_id;
      document.getElementById("licenseKey").value = item.license_key;
      document.getElementById("status").value = item.status;
      document.getElementById("note").value = item.note || "";
    }

    async function saveLicense() {
      const token = tokEl.value.trim();
      const body = {
        device_id: document.getElementById("deviceId").value.trim(),
        license_key: document.getElementById("licenseKey").value.trim(),
        status: document.getElementById("status").value,
        days: document.getElementById("days").value.trim(),
        note: document.getElementById("note").value.trim(),
      };
      const res = await fetch("/api/admin/license/set", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-Admin-Token": token },
        body: JSON.stringify(body),
      });
      const data = await res.json();
      document.getElementById("statusMsg").textContent = res.ok ? "Saved: " + data.license.device_id : ("Error: " + data.error);
      if (res.ok) refreshAll();
    }

    async function delRow(deviceId) {
      const token = tokEl.value.trim();
      const res = await fetch("/api/admin/license/delete", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-Admin-Token": token },
        body: JSON.stringify({ device_id: deviceId }),
      });
      if (res.ok) refreshAll();
    }
  </script>
</body>
</html>
"""


@app.get("/admin")
def admin_panel():
    return render_template_string(ADMIN_HTML, app_name=APP_NAME)


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port)