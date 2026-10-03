"""Lumina BMS database seeder — a smart-building management system for Vertex Tower.

Story-driven CTF: one linear attack chain (recon → tech login → IDOR → SSRF →
token forgery → command injection → open the server-room door). See docs/STUDENT.md.
"""
import os
import sqlite3

DATA_DIR = os.environ.get("LAB_DATA_DIR", os.path.dirname(__file__))
DB_PATH = os.path.join(DATA_DIR, "lumina.db")

# Recovered later via the chain; kept here so init + app agree on the values.
MAINT_KEY = "LUMINA-MNT-7F3A2C"
CONTROLLER_URL = "http://127.0.0.1:8005/internal/controller"


def init():
    if os.path.exists(DB_PATH):
        os.remove(DB_PATH)
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()

    # ── operator accounts ─────────────────────────────────────────────────────
    # The technician account uses the vendor default password (A07). There is an
    # 'admin' account, but its password is unknown — the only way to admin is to
    # forge the JWT once its signing secret leaks (S4 → S5).
    c.execute("""CREATE TABLE operators (
        username  TEXT PRIMARY KEY,
        password  TEXT,
        zone      TEXT,
        role      TEXT
    )""")
    c.executemany("INSERT INTO operators VALUES (?,?,?,?)", [
        ("tech",  "lumina123",        "lobby",     "technician"),
        ("admin", "R8$kQ!2zVnP1wLmX", "all",       "admin"),  # password never leaks
    ])

    # ── building devices ──────────────────────────────────────────────────────
    # A technician is scoped to the 'lobby' zone. Device pages do NOT check the
    # zone (IDOR, S3) — so /device/2010 (executive floor) is reachable and leaks
    # the maintenance key + the internal controller URL in its config note.
    c.execute("""CREATE TABLE devices (
        id      INTEGER PRIMARY KEY,
        name    TEXT,
        zone    TEXT,
        kind    TEXT,
        ip      TEXT,
        status  TEXT,
        note    TEXT
    )""")
    devices = [
        (2001, "Lobby Door Controller", "lobby",     "door",   "10.20.1.11", "online",
            "Main entrance maglock. Schedule: unlock 07:00, lock 21:00."),
        (2002, "Lobby Camera 1",        "lobby",     "camera", "10.20.1.12", "online",
            "RTSP feed, 1080p. Faces the reception desk."),
        (2003, "Lobby HVAC Zone",       "lobby",     "hvac",   "10.20.1.13", "online",
            "Setpoint 23C. Eco mode after hours."),
        # IDOR target — different zone, should be invisible to a lobby technician.
        (2010, "Executive Floor Camera", "executive", "camera", "10.20.9.21", "online",
            "Provisioned by installer. Health pings go to the building controller. "
            f"controller_url={CONTROLLER_URL}  maintenance_key={MAINT_KEY}  "
            "FLAG{tower_s3_idor_executive_camera}"),
        (2011, "Server Room Door",       "restricted", "door",  "10.20.9.99", "locked",
            "Critical. Master PIN required. Managed by the building controller only."),
    ]
    c.executemany("INSERT INTO devices VALUES (?,?,?,?,?,?,?)", devices)

    conn.commit()
    conn.close()
    print(f"[+] Lumina BMS database initialized at {DB_PATH}")


if __name__ == "__main__":
    init()
