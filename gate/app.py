"""
OWASP Labs — login gateway + student CMS.

This is a REAL authentication app (not a lab): it gates access to all the labs.
nginx calls /validate via auth_request on every lab request; unauthenticated users
are redirected to a proper HTML login form. Instructors manage student accounts in a
password-protected CMS.

Security notes (this one we DO want secure):
  * passwords hashed with werkzeug (pbkdf2)
  * signed session cookie, custom name 'labauth' (so it never collides with the labs'
    own 'session' cookie)
  * parameterized SQL, admin area behind a separate password
"""
import os
import re
import sqlite3
from functools import wraps

from flask import (Flask, render_template, request, redirect, url_for, session,
                   make_response, abort)
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.middleware.proxy_fix import ProxyFix

app = Flask(__name__)
app.secret_key = os.environ.get("GATE_SECRET", "gate-dev-secret-change-me")
app.config["SESSION_COOKIE_NAME"] = "labauth"     # must differ from labs' 'session'
app.config["SESSION_COOKIE_HTTPONLY"] = True
# Cookie must be valid for the whole site (/lab1, /lab2, …), not just /gate, so the
# nginx auth_request subrequest sees it on every lab path.
app.config["SESSION_COOKIE_PATH"] = "/"
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_port=1, x_prefix=1)

DATA_DIR = os.environ.get("GATE_DATA_DIR", os.path.dirname(__file__))
DB_PATH = os.path.join(DATA_DIR, "gate.db")
ADMIN_PASSWORD = os.environ.get("GATE_ADMIN_PASSWORD", "ChangeMeAdmin2026")

# Seed account so the labs are reachable immediately after deploy.
SEED_USER = os.environ.get("GATE_SEED_USER", "siswa")
SEED_PASS = os.environ.get("GATE_SEED_PASS", "BelajarOWASP2026")

USERNAME_RE = re.compile(r"^[A-Za-z0-9_]{3,24}$")
MAX_USERS = int(os.environ.get("GATE_MAX_USERS", "200"))


# ── i18n ──────────────────────────────────────────────────────────────────────
def get_lang():
    lang = request.args.get("lang")
    if lang in ("en", "id"):
        return lang
    return request.cookies.get("lang", "en")


@app.after_request
def persist_lang(resp):
    lang = request.args.get("lang")
    if lang in ("en", "id"):
        resp.set_cookie("lang", lang, max_age=60 * 60 * 24 * 365)
    return resp


@app.context_processor
def inject_i18n():
    lang = get_lang()
    return {"lang": lang, "tr": (lambda en, idn: idn if lang == "id" else en)}


# ── storage ───────────────────────────────────────────────────────────────────
def db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = db()
    conn.execute("""CREATE TABLE IF NOT EXISTS users (
        username TEXT PRIMARY KEY,
        pw_hash  TEXT NOT NULL,
        created  TEXT DEFAULT CURRENT_TIMESTAMP
    )""")
    conn.commit()
    if not conn.execute("SELECT 1 FROM users LIMIT 1").fetchone():
        conn.execute("INSERT INTO users (username, pw_hash) VALUES (?,?)",
                     (SEED_USER, generate_password_hash(SEED_PASS)))
        conn.commit()
    conn.close()


def safe_next(nxt, default="/labs/"):
    """Only allow redirects to local paths (avoid open-redirect)."""
    if nxt and nxt.startswith("/") and not nxt.startswith("//"):
        return nxt
    return default


# ── student login ─────────────────────────────────────────────────────────────
@app.route("/login", methods=["GET", "POST"])
def login():
    nxt = safe_next(request.args.get("next") or request.form.get("next"))
    error = None
    if request.method == "POST":
        u = request.form.get("username", "").strip()
        p = request.form.get("password", "")
        conn = db()
        row = conn.execute("SELECT * FROM users WHERE username = ?", (u,)).fetchone()
        conn.close()
        if row and check_password_hash(row["pw_hash"], p):
            session["user"] = u
            return redirect(nxt)
        error = True
    return render_template("login.html", error=error, nxt=nxt)


@app.route("/register", methods=["GET", "POST"])
def register():
    nxt = safe_next(request.args.get("next") or request.form.get("next"), default="/")
    error = None
    username = ""
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        if not USERNAME_RE.match(username):
            error = "invalid_username"
        elif len(password) < 6:
            error = "short_password"
        else:
            conn = db()
            try:
                exists = conn.execute(
                    "SELECT 1 FROM users WHERE LOWER(username) = LOWER(?)",
                    (username,),
                ).fetchone()
                if exists:
                    error = "exists"
                else:
                    total = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
                    if total >= MAX_USERS:
                        error = "cap"
                    else:
                        conn.execute(
                            "INSERT INTO users (username, pw_hash) VALUES (?,?)",
                            (username, generate_password_hash(password)),
                        )
                        conn.commit()
                        session["user"] = username
                        return redirect(nxt)
            except sqlite3.IntegrityError:
                error = "exists"
            finally:
                conn.close()
    return render_template("register.html", error=error, username=username, nxt=nxt)


@app.route("/logout")
def logout():
    session.pop("user", None)
    return redirect(url_for("login"))


@app.route("/validate")
def validate():
    # Called by nginx auth_request. 200 = allowed, 401 = needs login.
    # On success we return the username in X-User so nginx can forward it to the
    # scoreboard (auth_request_set $labuser $upstream_http_x_user) for per-account scoring.
    user = session.get("user")
    if not user:
        return ("", 401)
    resp = make_response("ok", 200)
    resp.headers["X-User"] = user
    return resp


# ── admin CMS ─────────────────────────────────────────────────────────────────
def admin_required(f):
    @wraps(f)
    def wrap(*a, **k):
        if not session.get("is_admin"):
            return redirect(url_for("admin"))
        return f(*a, **k)
    return wrap


@app.route("/admin", methods=["GET", "POST"])
def admin():
    error = None
    if not session.get("is_admin"):
        if request.method == "POST":
            if request.form.get("password", "") == ADMIN_PASSWORD:
                session["is_admin"] = True
                return redirect(url_for("admin"))
            error = True
        return render_template("admin_login.html", error=error)
    conn = db()
    users = conn.execute("SELECT username, created FROM users ORDER BY username").fetchall()
    conn.close()
    return render_template("admin.html", users=users, msg=request.args.get("msg"))


@app.route("/admin/add", methods=["POST"])
@admin_required
def admin_add():
    u = request.form.get("username", "").strip()
    p = request.form.get("password", "")
    if not u or not p:
        return redirect(url_for("admin", msg="empty"))
    conn = db()
    try:
        conn.execute("INSERT INTO users (username, pw_hash) VALUES (?,?)",
                     (u, generate_password_hash(p)))
        conn.commit()
        msg = "added"
    except sqlite3.IntegrityError:
        msg = "exists"
    finally:
        conn.close()
    return redirect(url_for("admin", msg=msg))


@app.route("/admin/delete", methods=["POST"])
@admin_required
def admin_delete():
    u = request.form.get("username", "")
    conn = db()
    conn.execute("DELETE FROM users WHERE username = ?", (u,))
    conn.commit()
    conn.close()
    return redirect(url_for("admin", msg="deleted"))


@app.route("/admin/logout")
def admin_logout():
    session.pop("is_admin", None)
    return redirect(url_for("admin"))


if __name__ == "__main__":
    init_db()
    app.run(host="0.0.0.0", port=8004, threaded=True)
