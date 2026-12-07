"""
NovaShop — a deliberately vulnerable e-commerce application.

For authorized security training only. Every "feature" here is something you'd
plausibly find in a real online store; several of them are insecure. Your job as
a student is to find and exploit the flaws. See docs/STUDENT.md.

Storefront auth = Flask session (cookie).
Admin console auth = JWT in the `auth` cookie (issued by /api/token).
"""
import os
import json
import base64
import hashlib
import sqlite3

import jwt
import yaml
import requests
from flask import (Flask, render_template, request, redirect, url_for,
                   session, make_response, jsonify, abort, Response)

from init_db import init, DB_PATH, DATA_DIR

app = Flask(__name__)

# Behind nginx the app may be served under a path prefix (e.g. /lab1). ProxyFix
# honours X-Forwarded-Proto/Host/Prefix so url_for() builds correct links and
# cookies/redirects work under TLS. Harmless when run directly.
from werkzeug.middleware.proxy_fix import ProxyFix
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_port=1, x_prefix=1)


# ── i18n (English default / Bahasa Indonesia) ────────────────────────────────
def get_lang():
    lang = request.args.get("lang")
    if lang in ("en", "id"):
        return lang
    return request.cookies.get("lang", "en")


def L(en, idn):
    """Pick a string by current language (for messages built in Python)."""
    return idn if get_lang() == "id" else en


@app.after_request
def persist_lang(resp):
    lang = request.args.get("lang")
    if lang in ("en", "id"):
        resp.set_cookie("lang", lang, max_age=60 * 60 * 24 * 365)
    return resp

# ── A05: Security Misconfiguration ────────────────────────────────────────────
# Hardcoded secret committed to source control + debug left on in "production".
app.secret_key = "novashop-prod-key-2024"
app.config["DEBUG"] = True

# JWT secret. Note it is *also* stored in the database (app_secrets table) — which
# means an attacker who can read the DB (e.g. via SQL injection) recovers it.
JWT_SECRET = "s3cr3t"

# A06 marker file: the bulk-import RCE lets an attacker read this off disk.
A06_SECRET_FILE = os.path.join(DATA_DIR, "secret_a06.txt")


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def md5(s):
    return hashlib.md5(s.encode()).hexdigest()


def current_user():
    uid = session.get("uid")
    if not uid:
        return None
    db = get_db()
    u = db.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
    db.close()
    return u


@app.context_processor
def inject_user():
    lang = get_lang()
    return {"user": current_user(), "cart_count": sum(session.get("cart", {}).values()),
            "lang": lang, "tr": (lambda en, idn: idn if lang == "id" else en)}


# ══════════════════════════════════════════════════════════════════════════════
# Storefront
# ══════════════════════════════════════════════════════════════════════════════

@app.route("/")
def home():
    db = get_db()
    products = db.execute("SELECT * FROM products ORDER BY id").fetchall()
    db.close()
    return render_template("home.html", products=products)


@app.route("/search")
def search():
    q = request.args.get("q", "")
    results, error = [], None
    if q:
        db = get_db()
        try:
            # Developer built the search query with string formatting "for speed".
            sql = ("SELECT id, name, description, price FROM products "
                   f"WHERE name LIKE '%{q}%' OR description LIKE '%{q}%'")
            results = db.execute(sql).fetchall()
        except Exception as e:
            error = str(e)          # verbose DB errors leak schema (A05 + A03)
        finally:
            db.close()
    return render_template("search.html", q=q, results=results, error=error)


@app.route("/product/<int:pid>")
def product(pid):
    db = get_db()
    p = db.execute("SELECT * FROM products WHERE id = ?", (pid,)).fetchone()
    db.close()
    if not p:
        abort(404)
    return render_template("product.html", p=p)


# ══════════════════════════════════════════════════════════════════════════════
# Authentication (storefront session)
# ══════════════════════════════════════════════════════════════════════════════

@app.route("/register", methods=["GET", "POST"])
def register():
    msg = None
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip()
        password = request.form.get("password", "")
        # No password-strength policy enforced (A07).
        if not username or not password:
            msg = L("Username and password required.", "Username dan password wajib diisi.")
        else:
            db = get_db()
            try:
                db.execute(
                    "INSERT INTO users (username,email,password,full_name,address,role,avatar_url) "
                    "VALUES (?,?,?,?,?,?,?)",
                    (username, email, md5(password), username, "", "customer",
                     "/static/img/avatar1.png"))
                db.commit()
                msg = L("Account created — you can now sign in.", "Akun berhasil dibuat — silakan masuk.")
            except sqlite3.IntegrityError:
                msg = L("Username already taken.", "Username sudah dipakai.")
            finally:
                db.close()
    return render_template("register.html", msg=msg)


@app.route("/login", methods=["GET", "POST"])
def login():
    msg = None
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        db = get_db()
        # Login lookup is parameterized (not SQLi-able) BUT there is no rate
        # limiting, no lockout, and passwords are weak/unsalted-MD5 (A07/A02).
        u = db.execute("SELECT * FROM users WHERE username = ? AND password = ?",
                       (username, md5(password))).fetchone()
        db.close()
        # NOTE: failed logins are never recorded anywhere (A09).
        if u:
            session["uid"] = u["id"]
            session["role"] = u["role"]
            return redirect(url_for("account"))
        msg = L("Invalid username or password.", "Username atau password salah.")
    return render_template("login.html", msg=msg)


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("home"))


# ══════════════════════════════════════════════════════════════════════════════
# Customer account area
# ══════════════════════════════════════════════════════════════════════════════

@app.route("/account")
def account():
    u = current_user()
    if not u:
        return redirect(url_for("login"))
    # A07 reward: if you got in as the admin account (e.g. by brute forcing the
    # weak "admin/admin" credentials) the storefront greets you specially.
    a07_flag = None
    if u["username"] == "admin":
        a07_flag = "FLAG{shop_a07_admin_password_bruteforced}"
    return render_template("account.html", u=u, a07_flag=a07_flag)


@app.route("/account/orders")
def orders():
    u = current_user()
    if not u:
        return redirect(url_for("login"))
    db = get_db()
    rows = db.execute("SELECT * FROM orders WHERE user_id = ? ORDER BY id DESC",
                      (u["id"],)).fetchall()
    db.close()
    return render_template("orders.html", orders=rows)


@app.route("/account/order/<int:oid>")
def order_detail(oid):
    u = current_user()
    if not u:
        return redirect(url_for("login"))
    db = get_db()
    # A01 — Broken Access Control (IDOR): we fetch the order by id but never
    # verify it belongs to the logged-in user.
    o = db.execute("SELECT * FROM orders WHERE id = ?", (oid,)).fetchone()
    db.close()
    if not o:
        abort(404)
    return render_template("order_detail.html", o=o)


@app.route("/account/profile", methods=["GET", "POST"])
def profile():
    u = current_user()
    if not u:
        return redirect(url_for("login"))
    msg = None
    if request.method == "POST":
        full_name = request.form.get("full_name", "")
        address = request.form.get("address", "")
        db = get_db()
        db.execute("UPDATE users SET full_name = ?, address = ? WHERE id = ?",
                   (full_name, address, u["id"]))
        db.commit()
        db.close()
        msg = L("Profile updated.", "Profil diperbarui.")
    return render_template("profile.html", u=current_user(), msg=msg)


@app.route("/account/import-avatar", methods=["POST"])
def import_avatar():
    u = current_user()
    if not u:
        return redirect(url_for("login"))
    # A10 — SSRF. "Import your profile picture from a URL." The server fetches
    # whatever URL you give it, with no allow-list on host/scheme/IP.
    src = request.form.get("url", "")
    fetched, error, flag = None, None, None
    try:
        # Minimal safety: block cloud metadata so this lab can't be turned into a
        # real cloud-credential theft tool. Localhost/internal is intentionally allowed.
        from urllib.parse import urlparse
        import ipaddress
        host = urlparse(src).hostname or ""
        try:
            if ipaddress.ip_address(host) in ipaddress.ip_network("169.254.0.0/16"):
                raise ValueError("metadata blocked")
        except ValueError as ve:
            if "metadata blocked" in str(ve):
                return render_template("profile.html", u=u,
                                       msg=L("Blocked: cloud metadata range is off-limits in this lab.",
                                             "Diblokir: rentang IP cloud metadata tidak diizinkan di lab ini."))
        resp = requests.get(src, timeout=3)
        fetched = resp.text[:1500]
        if "FLAG{" in fetched:
            flag = "FLAG{shop_a10_ssrf_internal_admin_reached}"
    except Exception as e:
        error = str(e)
    return render_template("profile.html", u=u, fetched=fetched, error=error, flag=flag)


# ══════════════════════════════════════════════════════════════════════════════
# Cart & checkout (A04 — Insecure Design)
# ══════════════════════════════════════════════════════════════════════════════

@app.route("/cart")
def cart():
    db = get_db()
    cart = session.get("cart", {})
    items, subtotal = [], 0.0
    for pid, qty in cart.items():
        p = db.execute("SELECT * FROM products WHERE id = ?", (int(pid),)).fetchone()
        if p:
            line = p["price"] * qty
            subtotal += line
            items.append({"p": p, "qty": qty, "line": line})
    db.close()
    return render_template("cart.html", items=items, subtotal=subtotal)


@app.route("/add-to-cart", methods=["POST"])
def add_to_cart():
    pid = request.form.get("pid", "")
    # A04: quantity is taken straight from the request with no >0 validation.
    # A negative quantity later produces a negative line total (store-credit bug).
    try:
        qty = int(request.form.get("qty", "1"))
    except ValueError:
        qty = 1
    cart = session.get("cart", {})
    cart[pid] = cart.get(pid, 0) + qty
    session["cart"] = cart
    return redirect(url_for("cart"))


@app.route("/checkout", methods=["GET", "POST"])
def checkout():
    db = get_db()
    cart = session.get("cart", {})
    subtotal = 0.0
    for pid, qty in cart.items():
        p = db.execute("SELECT * FROM products WHERE id = ?", (int(pid),)).fetchone()
        if p:
            subtotal += p["price"] * qty

    message, flag = None, None
    if request.method == "POST":
        code = request.form.get("coupon", "").strip().upper()
        discount = 0
        if code:
            row = db.execute("SELECT * FROM coupons WHERE code = ? AND active = 1",
                             (code,)).fetchone()
            if row:
                discount = row["percent"]
        # A04 — Insecure Design: discount applied to a total that may already be
        # negative (negative qty), and no floor at zero. Total can go below 0,
        # meaning the store "owes" the customer money.
        total = subtotal * (1 - discount / 100.0)
        if total < 0:
            flag = "FLAG{shop_a04_negative_qty_free_money}"
            message = L(f"Order placed. Total: ${total:,.2f} — a negative total means store "
                        f"credit was issued to your account!",
                        f"Pesanan dibuat. Total: ${total:,.2f} — total negatif berarti "
                        f"kredit toko diberikan ke akunmu!")
        else:
            message = L(f"Order placed. Total: ${total:,.2f}", f"Pesanan dibuat. Total: ${total:,.2f}")
    db.close()
    return render_template("checkout.html", subtotal=subtotal, message=message, flag=flag)


# ══════════════════════════════════════════════════════════════════════════════
# JWT API + Admin console (A08 + A06 + A01 function-level)
# ══════════════════════════════════════════════════════════════════════════════

@app.route("/api/token")
def api_token():
    """Issues a JWT for the 'admin console'. Customers get role=customer."""
    u = current_user()
    role = u["role"] if u else "guest"
    name = u["username"] if u else "guest"
    token = jwt.encode({"sub": name, "role": role}, JWT_SECRET, algorithm="HS256")
    resp = make_response(jsonify({"token": token,
                                  "usage": "send as cookie 'auth' or header 'Authorization: Bearer <token>'"}))
    resp.set_cookie("auth", token)
    return resp


def _verify_jwt(token):
    """Returns the JWT payload or None.

    A08 — Software & Data Integrity Failures: this verifier honours the token's
    own 'alg' header, so an attacker can set alg=none and drop the signature.
    The signing secret is also weak ('s3cr3t') and leaks via SQLi, enabling HS256
    forgery as a second path.
    """
    if not token:
        return None
    try:
        header = json.loads(base64.urlsafe_b64decode(
            token.split(".")[0] + "=" * (-len(token.split(".")[0]) % 4)))
        if header.get("alg", "").lower() == "none":
            payload_b64 = token.split(".")[1]
            return json.loads(base64.urlsafe_b64decode(
                payload_b64 + "=" * (-len(payload_b64) % 4)))
        return jwt.decode(token, JWT_SECRET, algorithms=["HS256"])
    except Exception:
        return None


def _admin_payload():
    token = request.cookies.get("auth", "")
    if not token:
        token = request.headers.get("Authorization", "").replace("Bearer ", "")
    return _verify_jwt(token)


@app.route("/admin")
def admin():
    payload = _admin_payload()
    if not payload or payload.get("role") != "admin":
        return render_template("admin_login.html"), 403
    flag = "FLAG{shop_a08_jwt_forged_admin}"
    db = get_db()
    users = db.execute("SELECT id, username, email, role FROM users").fetchall()
    db.close()
    return render_template("admin.html", users=users, flag=flag, sub=payload.get("sub"))


@app.route("/admin/import", methods=["GET", "POST"])
def admin_import():
    payload = _admin_payload()
    if not payload or payload.get("role") != "admin":
        return render_template("admin_login.html"), 403
    result, error = None, None
    if request.method == "POST":
        data = request.form.get("data", "")
        try:
            # A06 — Vulnerable & Outdated Components: PyYAML is pinned to an old
            # release and the developer used the full/unsafe Loader, so a crafted
            # YAML document can construct arbitrary Python objects (RCE).
            result = yaml.load(data, Loader=yaml.Loader)
            result = repr(result)
        except Exception as e:
            error = str(e)
    return render_template("admin_import.html", result=result, error=error)


@app.route("/admin/audit")
def admin_audit():
    payload = _admin_payload()
    if not payload or payload.get("role") != "admin":
        return render_template("admin_login.html"), 403
    # A09 — the "audit log" only records benign page views. Authentication
    # failures, brute-force attempts and privilege changes are NOT logged.
    events = [
        {"ts": "2026-06-29 09:01", "actor": "alice", "event": L("viewed product 1", "melihat produk 1")},
        {"ts": "2026-06-29 09:03", "actor": "bob",   "event": L("viewed cart", "melihat keranjang")},
        {"ts": "2026-06-29 09:05", "actor": "system", "event": L(
            "TODO(devops): security event logging is DISABLED. Failed logins, "
            "admin logins and privilege changes are not captured. "
            "FLAG{shop_a09_attack_left_no_trace}",
            "TODO(devops): logging event keamanan DIMATIKAN. Login gagal, login admin, "
            "dan perubahan hak akses tidak tercatat. "
            "FLAG{shop_a09_attack_left_no_trace}")},
    ]
    return render_template("admin_audit.html", events=events)


# ══════════════════════════════════════════════════════════════════════════════
# A05 recon surface + A10 internal service
# ══════════════════════════════════════════════════════════════════════════════

@app.route("/robots.txt")
def robots():
    body = ("User-agent: *\n"
            "Disallow: /admin\n"
            "Disallow: /.env\n"
            "Disallow: /backup.sql\n"
            "Disallow: /internal/\n")
    return Response(body, mimetype="text/plain")


@app.route("/.env")
def dotenv():
    # A05 — the deployment's .env is served as a static file by misconfiguration.
    body = ("FLASK_ENV=production\n"
            "SECRET_KEY=novashop-prod-key-2024\n"
            "JWT_SECRET=s3cr3t\n"
            "DB_PASSWORD=novashop_db_pw_2024\n"
            "ADMIN_DEFAULT_PASSWORD=admin\n"
            "FLAG=FLAG{shop_a05_env_file_exposed}\n")
    return Response(body, mimetype="text/plain")


@app.route("/backup.sql")
def backup_sql():
    # A05 — a database backup left in the web root.
    db = get_db()
    cards = db.execute("SELECT * FROM cards").fetchall()
    db.close()
    lines = ["-- NovaShop nightly backup (DO NOT SHIP TO PROD)"]
    for c_ in cards:
        lines.append(f"INSERT INTO cards VALUES ({c_['id']},{c_['user_id']},"
                     f"'{c_['number']}','{c_['cvv']}','{c_['expiry']}','{c_['note']}');")
    return Response("\n".join(lines), mimetype="text/plain")


@app.route("/internal/metrics")
def internal_metrics():
    # A10 — intended to be reachable only from inside the network. Customers reach
    # it by making the avatar-import feature request this URL (SSRF).
    return Response(
        "service=novashop-internal status=ok\n"
        "secret=FLAG{shop_a10_ssrf_internal_admin_reached}\n",
        mimetype="text/plain")


# ══════════════════════════════════════════════════════════════════════════════
# Instructor reset
# ══════════════════════════════════════════════════════════════════════════════

@app.route("/instructor/reset")
def instructor_reset():
    key = request.args.get("key", "")
    if key != os.environ.get("LAB_RESET_KEY", "reset-novashop"):
        return L("Invalid reset key.", "Kunci reset salah."), 403
    init()
    _write_secret_file()
    session.clear()
    return L("NovaShop database reset. ✔", "Database NovaShop sudah direset. ✔")


def _write_secret_file():
    # Best-effort: under a read-only rootfs the file is already baked into the
    # image at /app/secret_a06.txt, so a failed write here is fine.
    try:
        with open(A06_SECRET_FILE, "w") as f:
            f.write("FLAG{shop_a06_yaml_deserialization_rce}\n")
    except OSError:
        pass


if __name__ == "__main__":
    if not os.path.exists(DB_PATH):
        init()
    _write_secret_file()
    # use_debugger=False keeps the verbose traceback pages (A05) without exposing
    # the interactive Werkzeug console (which would be trivial RCE).
    app.run(host="0.0.0.0", port=8001, debug=True, use_debugger=False, threaded=True)
