"""
OWASP Labs Scoreboard — account-based flag checker + shared leaderboard (CTF style).

Each student is identified by the account they logged in with at the gateway. nginx
validates the session and forwards the username as the `X-Lab-User` header (which a
client cannot spoof — nginx overwrites it). Solves are stored per-account in SQLite and
ranked on a shared leaderboard.

Flags are validated by SHA-256 hash only — the plaintext flags never appear here.
Bilingual: English (default) / Bahasa Indonesia via a `lang` cookie.
"""
import os
import json
import hashlib
import sqlite3

from flask import (Flask, render_template, request, session, redirect, url_for, abort)

app = Flask(__name__)
app.secret_key = os.environ.get("SCOREBOARD_SECRET", "scoreboard-session-key")

from werkzeug.middleware.proxy_fix import ProxyFix
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_port=1, x_prefix=1)

BASE = os.path.dirname(__file__)
DATA_DIR = os.environ.get("SCORE_DATA_DIR", BASE)
SCORE_DB = os.path.join(DATA_DIR, "scores.db")

with open(os.path.join(BASE, "flags.json")) as f:
    FLAG_HASHES = json.load(f)          # sha256 -> {lab, code, name}

CODES = [f"A{n:02d}" for n in range(1, 11)]
STORY_CODES = [f"S{n}" for n in range(1, 8)]      # Lumina BMS is a 7-step story chain
LAB_ORDER = ["NovaShop", "MeridianBank", "Corptal", "LuminaBMS"]
LAB_META = {
    "NovaShop":     {"emoji": "⚡", "theme": "E-commerce",         "key": "lab1",
                     "url": os.environ.get("LAB1_URL", "/lab1/")},
    "MeridianBank": {"emoji": "🏦", "theme": "Online banking",     "key": "lab2",
                     "url": os.environ.get("LAB2_URL", "/lab2/")},
    "Corptal":      {"emoji": "🏢", "theme": "Corporate intranet", "key": "lab3",
                     "url": os.environ.get("LAB3_URL", "/lab3/")},
    "LuminaBMS":    {"emoji": "🏙️", "theme": "Smart building · story chain", "key": "lab4",
                     "url": os.environ.get("LAB4_URL", "/lab4/"),
                     "story": True, "codes": STORY_CODES},
}
GUIDE_DIR = os.path.join(BASE, "guides")
MATERIAL_DIR = os.path.join(BASE, "material")
LOGOUT_URL = os.environ.get("LOGOUT_URL", "/gate/logout")


def load_material(lang="en"):
    for name in ((f"learn.{lang}.json",) if lang != "en" else ()) + ("learn.json",):
        path = os.path.join(MATERIAL_DIR, name)
        if os.path.exists(path):
            with open(path, encoding="utf-8") as f:
                return json.load(f)
    return {}


try:
    with open(os.path.join(MATERIAL_DIR, "diagrams.json"), encoding="utf-8") as _f:
        DIAGRAMS = json.load(_f)        # language-neutral SVG per category
except FileNotFoundError:
    DIAGRAMS = {}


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
    return {"lang": lang, "user": current_user(), "logout_url": LOGOUT_URL,
            "tr": (lambda en, idn: idn if lang == "id" else en)}


def load_guide(key, lang="en"):
    for name in ((f"{key}.{lang}.json",) if lang != "en" else ()) + (f"{key}.json",):
        path = os.path.join(GUIDE_DIR, name)
        if os.path.exists(path):
            with open(path, encoding="utf-8") as f:
                return json.load(f)
    return None


# ── identity + storage ────────────────────────────────────────────────────────
def current_user():
    # Set by nginx from the gateway; cannot be spoofed by the client.
    return request.headers.get("X-Lab-User") or "anon"


def sdb():
    conn = sqlite3.connect(SCORE_DB)
    conn.row_factory = sqlite3.Row
    return conn


def init_scores():
    conn = sdb()
    conn.execute("""CREATE TABLE IF NOT EXISTS solves (
        username   TEXT,
        flag_hash  TEXT,
        ts         TEXT DEFAULT CURRENT_TIMESTAMP,
        PRIMARY KEY (username, flag_hash)
    )""")
    conn.commit()
    conn.close()


def user_solved(user):
    conn = sdb()
    rows = conn.execute("SELECT flag_hash FROM solves WHERE username = ?", (user,)).fetchall()
    conn.close()
    return {r["flag_hash"] for r in rows}


def record_solve(user, h):
    conn = sdb()
    conn.execute("INSERT OR IGNORE INTO solves (username, flag_hash) VALUES (?,?)", (user, h))
    conn.commit()
    conn.close()


def leaderboard():
    conn = sdb()
    rows = conn.execute(
        "SELECT username, COUNT(*) AS solved, MAX(ts) AS last "
        "FROM solves GROUP BY username ORDER BY solved DESC, last ASC").fetchall()
    conn.close()
    return rows


CELL = {}
for h, m in FLAG_HASHES.items():
    CELL[(m["lab"], m["code"])] = {"hash": h, "name": m["name"]}


def build_board(solved):
    board = []
    for lab in LAB_ORDER:
        meta = LAB_META[lab]
        codes = meta.get("codes", CODES)
        rows = [{"code": code, "name": CELL.get((lab, code), {}).get("name", "?"),
                 "done": CELL.get((lab, code), {}).get("hash") in solved} for code in codes]
        board.append({"lab": lab, "meta": meta, "rows": rows,
                      "total": len(codes), "story": meta.get("story", False),
                      "solved": sum(1 for r in rows if r["done"])})
    return board


@app.route("/")
def index():
    user = current_user()
    solved = user_solved(user)
    return render_template("index.html", board=build_board(solved),
                           score=len(solved), total=len(FLAG_HASHES),
                           board_users=leaderboard(), me=user,
                           result=session.pop("result", None))


@app.route("/submit", methods=["POST"])
def submit():
    lang = get_lang()
    user = current_user()
    flag = request.form.get("flag", "").strip()
    h = hashlib.sha256(flag.encode()).hexdigest()
    meta = FLAG_HASHES.get(h)
    if not meta:
        msg = ("❌ Salah — flag itu tidak valid. Periksa formatnya: FLAG{...}" if lang == "id"
               else "❌ Incorrect — that's not a valid flag. Check the format: FLAG{...}")
        session["result"] = {"ok": False, "msg": msg}
    else:
        tag = f"{meta['lab']} · {meta['code']} {meta['name']}"
        if h in user_solved(user):
            msg = (f"✅ Benar — tapi flag ini sudah kamu dapat ({tag})." if lang == "id"
                   else f"✅ Correct — but you already captured this one ({tag}).")
            session["result"] = {"ok": True, "msg": msg}
        else:
            record_solve(user, h)
            msg = (f"🎉 Benar! {tag}. Kerja bagus!" if lang == "id"
                   else f"🎉 Correct! {tag}. Nice work.")
            session["result"] = {"ok": True, "msg": msg}
    return redirect(url_for("index"))


@app.route("/start")
def start():
    # Interactive onboarding — how to use the labs, guided by NOVA (original character).
    return render_template("start.html")


@app.route("/learn")
def learn_index():
    return render_template("learn_index.html", material=load_material(get_lang()), order=CODES)


@app.route("/learn/<code>")
def learn(code):
    code = code.upper()
    item = load_material(get_lang()).get(code)
    if not item:
        abort(404)
    idx = CODES.index(code) if code in CODES else 0
    return render_template("learn.html", code=code, item=item, diagram=DIAGRAMS.get(code),
                           prev=(CODES[idx - 1] if idx > 0 else None),
                           nxt=(CODES[idx + 1] if idx < len(CODES) - 1 else None))


@app.route("/guide/<key>")
def guide(key):
    g = load_guide(key, get_lang())
    if not g:
        return render_template("guide_soon.html", key=key)
    meta = next((m for l, m in LAB_META.items() if m["key"] == key), {})
    return render_template("guide.html", g=g, meta=meta)


init_scores()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8000, debug=False)
