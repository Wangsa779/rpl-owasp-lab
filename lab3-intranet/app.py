"""
Corptal — a deliberately vulnerable corporate intranet / HR portal.

Authorized security training only. See docs/STUDENT.md.

Auth model:
  * Normal login establishes a signed Flask session {username, role}.
  * A "remember me" cookie restores identity from base64(username) — with NO integrity
    check (A07).
  * The /admin console requires role=admin. No employee has that role in the database;
    the only way in is to forge the signed session using the leaked SECRET_KEY (A08).
"""
import os
import base64
import sqlite3
import subprocess

import jsonpickle
import requests
from flask import (Flask, render_template, request, redirect, url_for,
                   session, make_response, abort, Response)

from init_db import init, DB_PATH, DATA_DIR

app = Flask(__name__)
# A05: secret committed to source + leaked via /.env. Enables A08 session forgery.
app.secret_key = "corptal-intranet-prod-secret"
app.config["DEBUG"] = True

from werkzeug.middleware.proxy_fix import ProxyFix
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_port=1, x_prefix=1)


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

A06_SECRET_FILE = os.path.join(DATA_DIR, "secret_a06.txt")
A03_SECRET_FILE = os.path.join(DATA_DIR, "secret_a03.txt")   # command-injection target


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def employee_by_username(username):
    db = get_db()
    u = db.execute("SELECT * FROM employees WHERE username = ?", (username,)).fetchone()
    db.close()
    return u


@app.before_request
def restore_from_remember():
    # A07: if there's no session, trust the unsigned base64 "remember" cookie to
    # restore the user's identity. No signature, no integrity — fully forgeable.
    if "username" not in session:
        token = request.cookies.get("remember")
        if token:
            try:
                username = base64.b64decode(token).decode()
                u = employee_by_username(username)
                if u:
                    session["username"] = u["username"]
                    session["role"] = u["role"]
            except Exception:
                pass


def current_user():
    if "username" not in session:
        return None
    return employee_by_username(session["username"])


@app.context_processor
def inject_user():
    lang = get_lang()
    return {"user": current_user(), "lang": lang,
            "tr": (lambda en, idn: idn if lang == "id" else en)}


@app.route("/")
def home():
    return render_template("home.html")


# ══════════════════════════════════════════════════════════════════════════════
# Auth
# ══════════════════════════════════════════════════════════════════════════════

@app.route("/login", methods=["GET", "POST"])
def login():
    msg = None
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        u = employee_by_username(username)
        # Password "vault" is reversible base64 (A02).
        if u and base64.b64decode(u["password_enc"]).decode() == password:
            session["username"] = u["username"]
            session["role"] = u["role"]
            resp = make_response(redirect(url_for("dashboard")))
            if request.form.get("remember"):
                resp.set_cookie("remember", base64.b64encode(username.encode()).decode())
            return resp
        msg = L("Invalid credentials.", "Kredensial salah.")
    return render_template("login.html", msg=msg)


@app.route("/logout")
def logout():
    session.clear()
    resp = make_response(redirect(url_for("home")))
    resp.delete_cookie("remember")
    return resp


@app.route("/dashboard")
def dashboard():
    u = current_user()
    if not u:
        return redirect(url_for("login"))
    return render_template("dashboard.html", u=u)


@app.route("/profile", methods=["GET", "POST"])
def profile():
    u = current_user()
    if not u:
        return redirect(url_for("login"))
    msg, flag = None, None
    if request.method == "POST":
        # A01 — Broken Access Control via MASS ASSIGNMENT: the update is built
        # from whatever fields the form submits. The form only shows 'full_name'
        # and 'title', but if you add a 'role' field, it gets written too — so a
        # normal employee can set role=admin and escalate.
        cols = {k: v for k, v in request.form.items() if k in ("full_name", "title", "role")}
        if cols:
            sets = ", ".join(f"{k} = ?" for k in cols)   # keys are allow-listed (no SQLi)
            db = get_db()
            db.execute(f"UPDATE employees SET {sets} WHERE id = ?", (*cols.values(), u["id"]))
            db.commit()
            db.close()
        u = current_user()
        if u["role"] == "admin":
            flag = "FLAG{corp_a01_mass_assignment_role}"
        msg = L("Profile updated.", "Profil diperbarui.")
    # A07 reward (impersonating the CEO) still surfaces the flag in their note.
    return render_template("profile.html", u=u, msg=msg, flag=flag)


# ══════════════════════════════════════════════════════════════════════════════
# A01 — Broken Access Control (IDOR on payslips)
# ══════════════════════════════════════════════════════════════════════════════

@app.route("/payslip/<int:slip_id>")
def payslip(slip_id):
    u = current_user()
    if not u:
        return redirect(url_for("login"))
    db = get_db()
    slip = db.execute("SELECT * FROM payslips WHERE id = ?", (slip_id,)).fetchone()
    db.close()
    if not slip:
        abort(404)
    # Ownership IS checked now (this is no longer the A01 bug).
    if slip["employee_id"] != u["id"]:
        abort(403)
    return render_template("payslip.html", slip=slip)


# ══════════════════════════════════════════════════════════════════════════════
# A03 — Injection (OS command injection in the IT diagnostics tool)
# ══════════════════════════════════════════════════════════════════════════════

@app.route("/directory")
def directory():
    # Directory search is parameterized — NOT injectable (that's intentional here).
    q = request.args.get("q", "")
    results = []
    if q:
        db = get_db()
        results = db.execute(
            "SELECT username, full_name, title FROM employees WHERE full_name LIKE ?",
            (f"%{q}%",)).fetchall()
        db.close()
    return render_template("directory.html", q=q, results=results, error=None)


@app.route("/diagnostics", methods=["GET", "POST"])
def diagnostics():
    """IT self-service: 'check if a host is reachable'. Runs ping for the employee."""
    u = current_user()
    if not u:
        return redirect(url_for("login"))
    output = None
    if request.method == "POST":
        host = request.form.get("host", "")[:200]   # cap input length
        # VULNERABILITY: user input concatenated straight into a shell command.
        # e.g. host = "127.0.0.1; cat secret_a03.txt" runs an extra command.
        # Hardening (NOT a fix for the injection — that's intentional): the whole
        # command is wrapped so its output is capped (head -c) and time-limited, so an
        # injected command like `; yes` can't balloon memory. The container's
        # mem/pids/cpu caps contain anything else.
        cmd = "( ping -c 1 " + host + " ) 2>&1 | head -c 8000"
        try:
            r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=6)
            output = (r.stdout or "")[:8000]
        except subprocess.TimeoutExpired:
            output = "Request timed out."
        except Exception as e:
            output = str(e)
    return render_template("diagnostics.html", output=output)


# ══════════════════════════════════════════════════════════════════════════════
# A04 — Insecure Design (expense self-approval / no segregation of duties)
# ══════════════════════════════════════════════════════════════════════════════

@app.route("/expenses", methods=["GET", "POST"])
def expenses():
    u = current_user()
    if not u:
        return redirect(url_for("login"))
    flag = None
    if request.method == "POST":
        try:
            amount = float(request.form.get("amount", "0"))
        except ValueError:
            amount = 0
        desc = request.form.get("description", "")
        db = get_db()
        db.execute("INSERT INTO expenses (submitter, amount, description, status, approver) "
                   "VALUES (?,?,?, 'pending', NULL)", (u["username"], amount, desc))
        db.commit()
        db.close()
    db = get_db()
    rows = db.execute("SELECT * FROM expenses ORDER BY id DESC").fetchall()
    db.close()
    return render_template("expenses.html", expenses=rows, flag=flag)


@app.route("/expenses/approve/<int:eid>")
def approve_expense(eid):
    u = current_user()
    if not u:
        return redirect(url_for("login"))
    db = get_db()
    exp = db.execute("SELECT * FROM expenses WHERE id = ?", (eid,)).fetchone()
    flag = None
    if exp:
        # A04: no check that approver != submitter, and no manager role required.
        db.execute("UPDATE expenses SET status='approved', approver=? WHERE id=?",
                   (u["username"], eid))
        db.commit()
        if exp["submitter"] == u["username"] and exp["amount"] >= 10000:
            flag = "FLAG{corp_a04_expense_self_approval}"
    rows = db.execute("SELECT * FROM expenses ORDER BY id DESC").fetchall()
    db.close()
    return render_template("expenses.html", expenses=rows, flag=flag)


# ══════════════════════════════════════════════════════════════════════════════
# A10 — SSRF ("import profile photo from URL")
# ══════════════════════════════════════════════════════════════════════════════

@app.route("/import-photo", methods=["GET", "POST"])
def import_photo():
    u = current_user()
    if not u:
        return redirect(url_for("login"))
    content, error, flag = None, None, None
    if request.method == "POST":
        url = request.form.get("url", "")
        try:
            from urllib.parse import urlparse
            import ipaddress
            host = urlparse(url).hostname or ""
            try:
                if ipaddress.ip_address(host) in ipaddress.ip_network("169.254.0.0/16"):
                    raise ValueError("metadata blocked")
            except ValueError as ve:
                if "metadata blocked" in str(ve):
                    return render_template("import_photo.html",
                                           error=L("Blocked: cloud metadata is off-limits in this lab.",
                                                   "Diblokir: cloud metadata tidak diizinkan di lab ini."))
            resp = requests.get(url, timeout=3)
            content = resp.text[:1500]
            if "FLAG{" in content:
                flag = "FLAG{corp_a10_ssrf_internal_hr}"
        except Exception as e:
            error = str(e)
    return render_template("import_photo.html", content=content, error=error, flag=flag)


@app.route("/internal/hr")
def internal_hr():
    return Response("service=corptal-hr-internal status=ok\n"
                    "secret=FLAG{corp_a10_ssrf_internal_hr}\n", mimetype="text/plain")


# ══════════════════════════════════════════════════════════════════════════════
# Admin console (requires role=admin → only reachable by forging the session, A08)
# ══════════════════════════════════════════════════════════════════════════════

def _is_admin():
    return session.get("role") == "admin"


@app.route("/admin")
def admin():
    if not _is_admin():
        return render_template("admin_login.html"), 403
    return render_template("admin.html", flag="FLAG{corp_a08_forged_session_cookie_admin}",
                           who=session.get("username"))


@app.route("/admin/import", methods=["GET", "POST"])
def admin_import():
    if not _is_admin():
        return render_template("admin_login.html"), 403
    result, error = None, None
    if request.method == "POST":
        data = request.form.get("data", "")
        try:
            # A06 — Vulnerable & Outdated Components: an outdated jsonpickle
            # deserializes untrusted JSON and will reconstruct arbitrary Python
            # objects (py/object, py/reduce) → remote code execution.
            result = repr(jsonpickle.decode(data))
        except Exception as e:
            error = str(e)
    return render_template("admin_import.html", result=result, error=error)


@app.route("/admin/audit")
def admin_audit():
    if not _is_admin():
        return render_template("admin_login.html"), 403
    # A09: no real audit trail of security events.
    events = [
        {"ts": "2026-06-29 07:00", "event": L("Nightly LDAP sync completed", "Sinkronisasi LDAP malam selesai")},
        {"ts": "2026-06-29 07:30", "event": L("Payroll export generated", "Ekspor penggajian dibuat")},
        {"ts": "2026-06-29 07:45", "event": L(
            "REMINDER: access logging / SIEM integration was descoped this quarter. "
            "Logins, privilege use, and record access are NOT audited. "
            "FLAG{corp_a09_no_audit_trail}",
            "PENGINGAT: logging akses / integrasi SIEM dikeluarkan dari scope kuartal ini. "
            "Login, penggunaan hak akses, dan akses data TIDAK diaudit. "
            "FLAG{corp_a09_no_audit_trail}")},
    ]
    return render_template("admin_audit.html", events=events)


# ══════════════════════════════════════════════════════════════════════════════
# A05 — Security Misconfiguration (exposed .git and .env)
# ══════════════════════════════════════════════════════════════════════════════

@app.route("/robots.txt")
def robots():
    return Response("User-agent: *\nDisallow: /.git/\nDisallow: /.env\n"
                    "Disallow: /admin/\nDisallow: /internal/\n", mimetype="text/plain")


@app.route("/.git/config")
def git_config():
    # A05: the whole .git directory was deployed to the web root.
    return Response(
        "[core]\n\trepositoryformatversion = 0\n"
        "[remote \"origin\"]\n"
        "\turl = https://corptal-deploy:s3cr3t-token@git.corptal.test/intranet.git\n"
        "\tfetch = +refs/heads/*:refs/remotes/origin/*\n"
        "# deploy note: FLAG{corp_a05_git_config_exposed}\n",
        mimetype="text/plain")


@app.route("/.env")
def dotenv():
    # A05: also leaks the Flask SECRET_KEY → enables A08.
    return Response("FLASK_ENV=production\n"
                    "SECRET_KEY=corptal-intranet-prod-secret\n"
                    "HR_DB_PASSWORD=corptal_hr_2024\n", mimetype="text/plain")


@app.route("/export/staff.csv")
def staff_export():
    # Misconfiguration: an HR export left publicly reachable. Dumps the employee
    # table (incl. the 'encrypted' password vault) — the data source for A02.
    db = get_db()
    rows = db.execute("SELECT username, full_name, title, password_enc FROM employees").fetchall()
    db.close()
    lines = ["username,full_name,title,password_enc"]
    for r in rows:
        lines.append(f"{r['username']},{r['full_name']},{r['title']},{r['password_enc']}")
    return Response("\n".join(lines), mimetype="text/csv")


# ══════════════════════════════════════════════════════════════════════════════
# Instructor reset
# ══════════════════════════════════════════════════════════════════════════════

@app.route("/instructor/reset")
def instructor_reset():
    if request.args.get("key", "") != os.environ.get("LAB_RESET_KEY", "reset-corptal"):
        return L("Invalid reset key.", "Kunci reset salah."), 403
    init()
    _write_secret()
    session.clear()
    return L("Corptal database reset. ✔", "Database Corptal sudah direset. ✔")


def _write_secret():
    for path, flag in ((A06_SECRET_FILE, "FLAG{corp_a06_jsonpickle_rce}"),
                       (A03_SECRET_FILE, "FLAG{corp_a03_command_injection}")):
        try:
            with open(path, "w") as f:
                f.write(flag + "\n")
        except OSError:
            pass


if __name__ == "__main__":
    if not os.path.exists(DB_PATH):
        init()
    _write_secret()
    app.run(host="0.0.0.0", port=8003, debug=True, use_debugger=False, threaded=True)
