"""
Lumina BMS — a deliberately vulnerable smart-building management system.

Authorized security training only. See docs/STUDENT.md.

This lab is STORY-DRIVEN: it is one linear attack chain, not ten independent
bugs. Each step yields the loot needed for the next:

  S1  recon         exposed installer backup leaks the technician default login
  S2  weak creds    log in as tech / lumina123 (vendor default, A07)
  S3  IDOR          view a device outside your zone → leaks maintenance key + URL
  S4  SSRF          make the app fetch the internal controller → leaks JWT secret
  S5  token forgery sign your own admin JWT with the leaked secret → /admin
  S6  cmd injection admin "device maintenance" runs ping via the shell → read file
  S7  final         use the recovered master PIN to open the server-room door

Auth model: a JWT in the `bms_token` cookie ({user, zone, role}) signed HS256 with
JWT_SECRET. Normal login mints role=technician. The admin panel needs role=admin —
no admin password ever leaks, so the only way in is to forge the JWT after its
secret is exposed via SSRF (S4 → S5).
"""
import os
import subprocess
from urllib.parse import urlparse
import ipaddress

import jwt
import requests
from flask import (Flask, render_template, request, redirect, url_for,
                   make_response, abort, Response)

from init_db import init, DB_PATH, DATA_DIR, MAINT_KEY, CONTROLLER_URL
import sqlite3

app = Flask(__name__)
app.config["DEBUG"] = True

from werkzeug.middleware.proxy_fix import ProxyFix
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_port=1, x_prefix=1)

# Signing secret for the building's JWTs. It is NOT in any public file — it only
# leaks from the internal controller, reachable via SSRF (S4). Once you have it,
# you can forge an admin token (S5).
JWT_SECRET = "lumina-controller-hs256-key-2026"

# The command-injection target (S6) is read with a relative path from the app's
# working directory (/app), so the file must live there — not in the tmpfs /data.
# It is baked into the image; _write_secret refreshes it where the rootfs is writable.
DOORPIN_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "secret_doorpin.txt")
MASTER_DOOR_PIN = "730915"


# ── i18n (English default / Bahasa Indonesia) ────────────────────────────────
def get_lang():
    lang = request.args.get("lang")
    if lang in ("en", "id"):
        return lang
    return request.cookies.get("lang", "en")


def L(en, idn):
    return idn if get_lang() == "id" else en


@app.after_request
def persist_lang(resp):
    lang = request.args.get("lang")
    if lang in ("en", "id"):
        resp.set_cookie("lang", lang, max_age=60 * 60 * 24 * 365)
    return resp


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


# ── JWT session ───────────────────────────────────────────────────────────────
def issue_token(payload):
    return jwt.encode(payload, JWT_SECRET, algorithm="HS256")


def current_user():
    token = request.cookies.get("bms_token")
    if not token:
        return None
    try:
        return jwt.decode(token, JWT_SECRET, algorithms=["HS256"])
    except Exception:
        return None


@app.context_processor
def inject_user():
    lang = get_lang()
    return {"user": current_user(), "lang": lang,
            "tr": (lambda en, idn: idn if lang == "id" else en)}


@app.route("/")
def home():
    return render_template("home.html")


# ══════════════════════════════════════════════════════════════════════════════
# S1 — Security Misconfiguration: an installer left a backup/log in the web root
# ══════════════════════════════════════════════════════════════════════════════
@app.route("/robots.txt")
def robots():
    return Response("User-agent: *\nDisallow: /backup/\nDisallow: /internal/\n"
                    "Disallow: /admin/\n", mimetype="text/plain")


@app.route("/backup/install.log")
def install_log():
    # The commissioning engineer's install log was deployed to the web root.
    # It still contains the vendor DEFAULT technician credentials.
    return Response(
        "Lumina BMS — commissioning log (Vertex Tower)\n"
        "2026-01-14 09:02  controller paired OK\n"
        "2026-01-14 09:05  default operator account provisioned: tech / lumina123\n"
        "2026-01-14 09:06  TODO: rotate default password before handover (left open)\n"
        "2026-01-14 09:10  zones registered: lobby, executive, restricted\n"
        "note=FLAG{tower_s1_exposed_installer_backup}\n",
        mimetype="text/plain")


# ══════════════════════════════════════════════════════════════════════════════
# S2 — Identification & Auth Failures: vendor default credentials
# ══════════════════════════════════════════════════════════════════════════════
@app.route("/login", methods=["GET", "POST"])
def login():
    msg = None
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        db = get_db()
        op = db.execute("SELECT * FROM operators WHERE username = ?", (username,)).fetchone()
        db.close()
        if op and op["password"] == password:
            token = issue_token({"user": op["username"], "zone": op["zone"], "role": op["role"]})
            resp = make_response(redirect(url_for("dashboard")))
            resp.set_cookie("bms_token", token)
            return resp
        msg = L("Invalid credentials.", "Kredensial salah.")
    return render_template("login.html", msg=msg)


@app.route("/logout")
def logout():
    resp = make_response(redirect(url_for("home")))
    resp.delete_cookie("bms_token")
    return resp


@app.route("/dashboard")
def dashboard():
    u = current_user()
    if not u:
        return redirect(url_for("login"))
    db = get_db()
    # The dashboard only lists devices in the operator's own zone…
    mine = db.execute("SELECT * FROM devices WHERE zone = ? ORDER BY id", (u["zone"],)).fetchall()
    db.close()
    # Logging in with the default tech account is itself the S2 finding.
    flag = "FLAG{tower_s2_default_tech_login}" if u.get("role") == "technician" else None
    return render_template("dashboard.html", u=u, devices=mine, flag=flag)


# ══════════════════════════════════════════════════════════════════════════════
# S3 — Broken Access Control (IDOR): device pages don't check the operator's zone
# ══════════════════════════════════════════════════════════════════════════════
@app.route("/device/<int:dev_id>")
def device(dev_id):
    u = current_user()
    if not u:
        return redirect(url_for("login"))
    db = get_db()
    d = db.execute("SELECT * FROM devices WHERE id = ?", (dev_id,)).fetchone()
    db.close()
    if not d:
        abort(404)
    # VULNERABILITY: no check that d['zone'] == u['zone']. A lobby technician can
    # read the executive-floor camera (id 2010), whose note leaks the maintenance
    # key and the internal controller URL needed for the SSRF step.
    return render_template("device.html", d=d, result=None, error=None)


# ══════════════════════════════════════════════════════════════════════════════
# S4 — SSRF: the device "connectivity test" fetches a URL server-side
# ══════════════════════════════════════════════════════════════════════════════
@app.route("/device/<int:dev_id>/test", methods=["POST"])
def device_test(dev_id):
    u = current_user()
    if not u:
        return redirect(url_for("login"))
    db = get_db()
    d = db.execute("SELECT * FROM devices WHERE id = ?", (dev_id,)).fetchone()
    db.close()
    if not d:
        abort(404)
    url = request.form.get("url", "")[:300]
    result, error = None, None
    try:
        host = urlparse(url).hostname or ""
        # Only cloud metadata is blocked here (kept reachable so the lab works);
        # everything else, including the building's own internal controller on
        # loopback, is fetched server-side — that's the SSRF.
        try:
            if ipaddress.ip_address(host) in ipaddress.ip_network("169.254.0.0/16"):
                error = L("Blocked: cloud metadata is off-limits in this lab.",
                          "Diblokir: cloud metadata tidak diizinkan di lab ini.")
                return render_template("device.html", d=d, result=None, error=error)
        except ValueError:
            pass  # not a bare IP (e.g. a hostname) — allowed
        r = requests.get(url, timeout=4)
        result = r.text[:4000]
    except Exception as e:
        error = str(e)
    return render_template("device.html", d=d, result=result, error=error)


@app.route("/internal/controller")
def internal_controller():
    # Internal-only bootstrap endpoint. It is meant to be reachable ONLY from the
    # building's own network (i.e. a server-side fetch to loopback), never from the
    # public reverse proxy. nginx stamps every external lab request with an
    # X-Lab-User header; a server-side SSRF fetch to 127.0.0.1 carries no such
    # header, so that's how we tell them apart.
    if request.headers.get("X-Lab-User"):
        abort(403)
    if request.args.get("key") != MAINT_KEY:
        return Response("controller: 403 — missing or invalid maintenance_key\n",
                        status=403, mimetype="text/plain")
    return Response(
        "lumina-controller v2.3 :: internal bootstrap\n"
        f"jwt_secret={JWT_SECRET}\n"
        "token_alg=HS256\n"
        "token_claims=user,zone,role\n"
        "note=FLAG{tower_s4_ssrf_internal_controller}\n",
        mimetype="text/plain")


# ══════════════════════════════════════════════════════════════════════════════
# S5 — Token forgery: /admin needs role=admin (only reachable with a forged JWT)
# ══════════════════════════════════════════════════════════════════════════════
def current_admin():
    u = current_user()
    return u if (u and u.get("role") == "admin") else None


@app.route("/admin")
def admin():
    if not current_admin():
        return render_template("admin_denied.html"), 403
    return render_template("admin.html", flag="FLAG{tower_s5_forged_admin_token}",
                           who=current_user().get("user"))


# ══════════════════════════════════════════════════════════════════════════════
# S6 — OS command injection in the admin device-maintenance tool
# ══════════════════════════════════════════════════════════════════════════════
@app.route("/admin/maintenance", methods=["GET", "POST"])
def admin_maintenance():
    if not current_admin():
        return render_template("admin_denied.html"), 403
    output = None
    if request.method == "POST":
        host = request.form.get("host", "")[:200]
        # VULNERABILITY: operator input concatenated straight into a shell command.
        # e.g. host = "10.20.9.99; cat secret_doorpin.txt" runs an extra command.
        # Output is capped + time-limited (not a fix — the injection is intended);
        # the container's mem/pids/cpu caps contain anything else.
        cmd = "( ping -c 1 " + host + " ) 2>&1 | head -c 8000"
        try:
            r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=6)
            output = (r.stdout or "")[:8000]
        except subprocess.TimeoutExpired:
            output = "Request timed out."
        except Exception as e:
            output = str(e)
    return render_template("admin_maintenance.html", output=output)


# ══════════════════════════════════════════════════════════════════════════════
# S7 — Final: open the server-room door with the recovered master PIN
# ══════════════════════════════════════════════════════════════════════════════
@app.route("/door", methods=["GET", "POST"])
def door():
    if not current_admin():
        return render_template("admin_denied.html"), 403
    msg, flag, ok = None, None, False
    if request.method == "POST":
        pin = request.form.get("pin", "").strip()
        if pin == MASTER_DOOR_PIN:
            ok = True
            flag = "FLAG{tower_s7_server_room_unlocked}"
            msg = L("Maglock released — server-room door is OPEN.",
                    "Maglock dilepas — pintu ruang server TERBUKA.")
        else:
            msg = L("Wrong PIN — door stays locked.",
                    "PIN salah — pintu tetap terkunci.")
    return render_template("door.html", msg=msg, flag=flag, ok=ok)


# ── instructor reset ──────────────────────────────────────────────────────────
@app.route("/instructor/reset")
def instructor_reset():
    if request.args.get("key", "") != os.environ.get("LAB_RESET_KEY", "reset-lumina"):
        return L("Invalid reset key.", "Kunci reset salah."), 403
    init()
    _write_secret()
    return L("Lumina BMS database reset. ✔", "Database Lumina BMS sudah direset. ✔")


def _write_secret():
    try:
        with open(DOORPIN_FILE, "w") as f:
            f.write("FLAG{tower_s6_command_injection_controller}\n"
                    f"MASTER_DOOR_PIN={MASTER_DOOR_PIN}\n")
    except OSError:
        pass


if __name__ == "__main__":
    if not os.path.exists(DB_PATH):
        init()
    _write_secret()
    app.run(host="0.0.0.0", port=8005, debug=True, use_debugger=False, threaded=True)
