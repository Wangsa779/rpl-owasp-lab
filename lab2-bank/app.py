"""
MeridianBank — a deliberately vulnerable retail-banking app.

Authorized security training only. See docs/STUDENT.md.

Customer auth = Flask session, established with account number + 4-digit PIN.
"""
import os
import re
import base64
import pickle
import sqlite3

import requests
from lxml import etree
from flask import (Flask, render_template, request, redirect, url_for,
                   session, make_response, abort, Response)

from init_db import init, DB_PATH, DATA_DIR

app = Flask(__name__)
# A05: hardcoded secret + debug on. (Also recoverable via A03 as 'session_secret'.)
app.secret_key = "meridian-super-secret-key"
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

A06_SECRET_FILE = os.path.join(DATA_DIR, "secret_a06.txt")   # XXE target
A08_SECRET_FILE = os.path.join(DATA_DIR, "secret_a08.txt")   # pickle-RCE target


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def current_user():
    acct = session.get("account_no")
    if not acct:
        return None
    db = get_db()
    u = db.execute("SELECT * FROM customers WHERE account_no = ?", (acct,)).fetchone()
    db.close()
    return u


@app.context_processor
def inject_user():
    lang = get_lang()
    return {"user": current_user(), "lang": lang,
            "tr": (lambda en, idn: idn if lang == "id" else en)}


@app.route("/")
def home():
    return render_template("home.html")


# ══════════════════════════════════════════════════════════════════════════════
# Auth (account number + PIN)
# ══════════════════════════════════════════════════════════════════════════════

@app.route("/login", methods=["GET", "POST"])
def login():
    msg = None
    if request.method == "POST":
        acct = request.form.get("account_no", "")
        pin = request.form.get("pin", "")
        db = get_db()
        u = db.execute("SELECT * FROM customers WHERE account_no = ? AND pin = ?",
                       (acct, pin)).fetchone()
        db.close()
        # A07: no rate limiting, no lockout, 4-digit PIN. A09: failures unlogged.
        if u:
            session["account_no"] = u["account_no"]
            return redirect(url_for("dashboard"))
        msg = L("Incorrect account number or PIN.", "Nomor rekening atau PIN salah.")
    return render_template("login.html", msg=msg)


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("home"))


@app.route("/dashboard")
def dashboard():
    u = current_user()
    if not u:
        return redirect(url_for("login"))
    db = get_db()
    txns = db.execute("SELECT * FROM transactions WHERE account_no = ? ORDER BY id DESC",
                      (u["account_no"],)).fetchall()
    db.close()
    # A07 reward: brute-forcing the vault admin account lands you here.
    a07_flag = "FLAG{bank_a07_pin_bruteforced}" if u["role"] == "admin" else None
    return render_template("dashboard.html", u=u, txns=txns, a07_flag=a07_flag)


# ══════════════════════════════════════════════════════════════════════════════
# A01 — Broken Access Control (IDOR on statements)
# ══════════════════════════════════════════════════════════════════════════════

@app.route("/statement/<account_no>")
def statement(account_no):
    u = current_user()
    if not u:
        return redirect(url_for("login"))
    # Ownership IS checked here now (this endpoint is not the A01 bug anymore).
    if account_no != u["account_no"]:
        abort(403)
    db = get_db()
    owner = db.execute("SELECT * FROM customers WHERE account_no = ?", (account_no,)).fetchone()
    txns = db.execute("SELECT * FROM transactions WHERE account_no = ? ORDER BY id DESC",
                      (account_no,)).fetchall()
    db.close()
    if not owner:
        abort(404)
    return render_template("statement.html", owner=owner, txns=txns)


# ══════════════════════════════════════════════════════════════════════════════
# A04 — Insecure Design (negative transfer mints money)
# ══════════════════════════════════════════════════════════════════════════════

@app.route("/transfer", methods=["GET", "POST"])
def transfer():
    u = current_user()
    if not u:
        return redirect(url_for("login"))
    msg, flag = None, None
    if request.method == "POST":
        to_acct = request.form.get("to_account", "")
        try:
            amount = float(request.form.get("amount", "0"))
        except ValueError:
            amount = 0
        # A04: amount is never validated to be > 0. A negative "transfer" debits
        # the recipient and *credits the sender* — minting money for yourself.
        db = get_db()
        db.execute("UPDATE customers SET balance = balance - ? WHERE account_no = ?",
                   (amount, u["account_no"]))
        db.commit()
        new_bal = db.execute("SELECT balance FROM customers WHERE account_no = ?",
                             (u["account_no"],)).fetchone()["balance"]
        db.close()
        if amount < 0:
            flag = "FLAG{bank_a04_negative_transfer_minted_money}"
            msg = L(f"Transfer complete. Your new balance is ${new_bal:,.2f} — a negative "
                    f"amount credited your own account!",
                    f"Transfer selesai. Saldo barumu ${new_bal:,.2f} — jumlah negatif "
                    f"justru menambah saldo akunmu sendiri!")
        else:
            msg = L(f"Transferred ${amount:,.2f} to {to_acct}. New balance ${new_bal:,.2f}.",
                    f"Transfer ${amount:,.2f} ke {to_acct} berhasil. Saldo baru ${new_bal:,.2f}.")
    return render_template("transfer.html", u=current_user(), msg=msg, flag=flag)


# ══════════════════════════════════════════════════════════════════════════════
# A03 — SQL Injection (customer search)
# ══════════════════════════════════════════════════════════════════════════════

@app.route("/search")
def search():
    q = request.args.get("q", "")
    results, flag = [], None
    if q:
        # The DB query itself is now parameterized (no SQLi here)...
        db = get_db()
        results = db.execute(
            "SELECT account_no, name, balance FROM customers WHERE name LIKE ?",
            (f"%{q}%",)).fetchall()
        db.close()
        # ...but the search term is echoed back into the page WITHOUT escaping
        # (see search.html: {{ q|safe }}) — that's a Reflected XSS.
        if re.search(r"<script|onerror\s*=|onload\s*=|<svg|<img|javascript:", q, re.I):
            flag = "FLAG{bank_a03_reflected_xss}"
    return render_template("search.html", q=q, results=results, flag=flag)


# ══════════════════════════════════════════════════════════════════════════════
# A06 — Vulnerable & Outdated Components (lxml XXE via statement import)
# ══════════════════════════════════════════════════════════════════════════════

@app.route("/import", methods=["GET", "POST"])
def import_statement():
    u = current_user()
    if not u:
        return redirect(url_for("login"))
    result, error = None, None
    if request.method == "POST":
        xml = request.form.get("xml", "")
        try:
            # XXE: external entities + DTD loading enabled on an outdated lxml.
            parser = etree.XMLParser(resolve_entities=True, load_dtd=True, no_network=True)
            root = etree.fromstring(xml.encode(), parser)
            result = etree.tostring(root, pretty_print=True).decode()
        except Exception as e:
            error = str(e)
    return render_template("import.html", result=result, error=error)


# ══════════════════════════════════════════════════════════════════════════════
# A08 — Software & Data Integrity Failures (pickle "remember device" cookie)
# ══════════════════════════════════════════════════════════════════════════════

@app.route("/remember")
def remember():
    """Sets a 'device' cookie so we can greet returning customers. The cookie is a
    base64-encoded pickle — and we deserialize whatever the client sends back."""
    u = current_user()
    if not u:
        return redirect(url_for("login"))
    blob = base64.b64encode(pickle.dumps({"device": "trusted-browser", "name": u["name"]}))
    resp = make_response(redirect(url_for("welcome")))
    resp.set_cookie("device", blob.decode())
    return resp


@app.route("/welcome")
def welcome():
    greeting, error = None, None
    cookie = request.cookies.get("device")
    if cookie:
        try:
            # A08: untrusted pickle deserialization → RCE.
            data = pickle.loads(base64.b64decode(cookie))
            greeting = str(data)
        except Exception as e:
            error = str(e)
    return render_template("welcome.html", greeting=greeting, error=error)


# ══════════════════════════════════════════════════════════════════════════════
# Admin console (A09 + A10) — reached by brute-forcing the admin PIN (A07)
# ══════════════════════════════════════════════════════════════════════════════

def _require_admin():
    u = current_user()
    return u if u and u["role"] == "admin" else None


@app.route("/admin/audit")
def admin_audit():
    if not _require_admin():
        return render_template("admin_login.html"), 403
    # A09: the fraud-monitoring feed only contains noise; nothing security-relevant
    # (failed logins, large/negative transfers, IDOR access) is recorded.
    events = [
        {"ts": "2026-06-29 08:00", "event": L("Daily interest run completed", "Perhitungan bunga harian selesai")},
        {"ts": "2026-06-29 08:15", "event": L("Statement batch generated", "Batch rekening koran dibuat")},
        {"ts": "2026-06-29 08:20", "event": L(
            "NOTE: real-time fraud monitoring is OFFLINE pending budget approval. "
            "Suspicious transfers and failed logins are NOT being captured. "
            "FLAG{bank_a09_fraud_unlogged}",
            "CATATAN: pemantauan fraud real-time MATI menunggu persetujuan anggaran. "
            "Transfer mencurigakan dan login gagal TIDAK tercatat. "
            "FLAG{bank_a09_fraud_unlogged}")},
    ]
    return render_template("admin_audit.html", events=events)


@app.route("/admin/accounts")
def admin_accounts():
    # A01 — Broken Access Control (missing function-level access control):
    # this is an ADMIN report, but it only checks that you're logged in — it
    # forgot to check that you're an admin. Any customer who browses here sees
    # every account. (The admin dashboard links it, but the route is unguarded.)
    if not current_user():
        return redirect(url_for("login"))
    db = get_db()
    rows = db.execute("SELECT account_no, name, role, balance FROM customers ORDER BY account_no").fetchall()
    db.close()
    return render_template("admin_accounts.html", rows=rows,
                           flag="FLAG{bank_a01_forced_browse_accounts}")


@app.route("/admin/webhook", methods=["GET", "POST"])
def admin_webhook():
    if not _require_admin():
        return render_template("admin_login.html"), 403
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
                    return render_template("admin_webhook.html",
                                           error=L("Blocked: cloud metadata is off-limits in this lab.",
                                                   "Diblokir: cloud metadata tidak diizinkan di lab ini."))
            # A10 SSRF: server fetches any URL to "test the webhook endpoint".
            resp = requests.get(url, timeout=3)
            content = resp.text[:1500]
            if "FLAG{" in content:
                flag = "FLAG{bank_a10_ssrf_internal_admin}"
        except Exception as e:
            error = str(e)
    return render_template("admin_webhook.html", content=content, error=error, flag=flag)


@app.route("/internal/admin")
def internal_admin():
    # A10 target — meant to be reachable only from inside the bank's network.
    return Response("service=meridian-admin-api status=ok\n"
                    "secret=FLAG{bank_a10_ssrf_internal_admin}\n", mimetype="text/plain")


# ══════════════════════════════════════════════════════════════════════════════
# A05 recon surface
# ══════════════════════════════════════════════════════════════════════════════

@app.route("/robots.txt")
def robots():
    return Response("User-agent: *\nDisallow: /.env\nDisallow: /backup.sql\n"
                    "Disallow: /debug/\nDisallow: /admin/\nDisallow: /internal/\n",
                    mimetype="text/plain")


@app.route("/.env")
def dotenv():
    # Still exposed (misconfig), and it leaks the hardcoded SSN_KEY needed for A02.
    return Response("FLASK_ENV=production\n"
                    "SECRET_KEY=meridian-super-secret-key\n"
                    "DB_PASSWORD=meridian_pg_2024\n"
                    "SSN_KEY=meridian-ssn-key-2024\n", mimetype="text/plain")


@app.route("/debug/config")
def debug_config():
    # A05 — a debugging endpoint left enabled in production. Dumps the live app
    # configuration (and a secret) to anyone, no authentication required.
    cfg = {
        "DEBUG": app.config.get("DEBUG"),
        "SECRET_KEY": app.secret_key,
        "ENV": "production",
        "INTERNAL_FLAG": "FLAG{bank_a05_debug_endpoint_exposed}",
    }
    body = "\n".join(f"{k} = {v}" for k, v in cfg.items())
    return Response(body, mimetype="text/plain")


@app.route("/backup.sql")
def backup_sql():
    db = get_db()
    rows = db.execute("SELECT * FROM customers").fetchall()
    db.close()
    lines = ["-- MeridianBank nightly dump (internal only)"]
    for r in rows:
        lines.append(f"INSERT INTO customers VALUES ({r['id']},'{r['name']}',"
                     f"'{r['account_no']}','{r['pin']}','{r['ssn_enc']}','{r['role']}',{r['balance']});")
    return Response("\n".join(lines), mimetype="text/plain")


# ══════════════════════════════════════════════════════════════════════════════
# Instructor reset
# ══════════════════════════════════════════════════════════════════════════════

@app.route("/instructor/reset")
def instructor_reset():
    if request.args.get("key", "") != os.environ.get("LAB_RESET_KEY", "reset-meridian"):
        return L("Invalid reset key.", "Kunci reset salah."), 403
    init()
    _write_secrets()
    session.clear()
    return L("MeridianBank database reset. ✔", "Database MeridianBank sudah direset. ✔")


def _write_secrets():
    for path, flag in ((A06_SECRET_FILE, "FLAG{bank_a06_xxe_file_disclosure}"),
                       (A08_SECRET_FILE, "FLAG{bank_a08_pickle_cookie_rce}")):
        try:
            with open(path, "w") as f:
                f.write(flag + "\n")
        except OSError:
            pass


if __name__ == "__main__":
    if not os.path.exists(DB_PATH):
        init()
    _write_secrets()
    app.run(host="0.0.0.0", port=8002, debug=True, use_debugger=False, threaded=True)
