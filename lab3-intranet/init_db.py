"""Corptal intranet database seeder.

A corporate HR/employee portal. Employee directory, payslips, expense approvals,
and an admin org-chart importer.
"""
import os
import base64
import sqlite3

DATA_DIR = os.environ.get("LAB_DATA_DIR", os.path.dirname(__file__))
DB_PATH = os.path.join(DATA_DIR, "corptal.db")


def vault_enc(s):
    """Corptal's 'SSO password vault' — reversible base64, marketed as encryption."""
    return base64.b64encode(s.encode()).decode()


def init():
    if os.path.exists(DB_PATH):
        os.remove(DB_PATH)
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()

    # ── employees ────────────────────────────────────────────────────────────
    c.execute("""CREATE TABLE employees (
        id            INTEGER PRIMARY KEY,
        username      TEXT UNIQUE,
        password_enc  TEXT,        -- A02: reversible "vault" encryption
        full_name     TEXT,
        title         TEXT,
        salary        INTEGER,
        role          TEXT,
        profile_note  TEXT
    )""")
    employees = [
        (1, "jdoe",   vault_enc("Summer2024"),  "John Doe",   "Software Engineer", 85000,  "employee", "Desk 4B"),
        (2, "msmith", vault_enc("password1"),   "Mary Smith", "Engineering Manager", 120000, "manager", "Desk 1A"),
        # CEO — impersonating this account (A07) reveals the flag in the profile note.
        (3, "ceo",    vault_enc("Board#2024"),  "Carol Eng",  "Chief Executive", 500000, "employee",
            "FLAG{corp_a07_remember_cookie_forged}"),
        # Service account whose "password" is the A02 flag (recover by decoding the vault).
        (4, "svc_backup", vault_enc("FLAG{corp_a02_reversible_password_vault}"),
            "Backup Service", "Service Account", 0, "employee", ""),
    ]
    c.executemany("INSERT INTO employees VALUES (?,?,?,?,?,?,?,?)", employees)

    # ── payslips (A01 IDOR target) ───────────────────────────────────────────
    c.execute("""CREATE TABLE payslips (
        id           INTEGER PRIMARY KEY,
        employee_id  INTEGER,
        period       TEXT,
        gross        INTEGER,
        net          INTEGER,
        memo         TEXT
    )""")
    payslips = [
        (501, 1, "2026-05", 7083, 5200, "standard"),
        (502, 2, "2026-05", 10000, 7400, "standard"),
        (503, 3, "2026-05", 41666, 28000,
            "Exec comp — confidential."),
    ]
    c.executemany("INSERT INTO payslips VALUES (?,?,?,?,?,?)", payslips)

    # ── expenses (A04 self-approval) ─────────────────────────────────────────
    c.execute("""CREATE TABLE expenses (
        id          INTEGER PRIMARY KEY,
        submitter   TEXT,
        amount      REAL,
        description TEXT,
        status      TEXT,
        approver    TEXT
    )""")
    c.execute("INSERT INTO expenses VALUES (101,'jdoe',49.0,'Team lunch','approved','msmith')")

    # ── app_config ───────────────────────────────────────────────────────────
    c.execute("CREATE TABLE app_config (k TEXT PRIMARY KEY, v TEXT)")
    c.execute("INSERT INTO app_config VALUES ('flask_secret','corptal-intranet-prod-secret')")
    c.execute("INSERT INTO app_config VALUES ('note','internal config')")

    conn.commit()
    conn.close()
    print(f"[+] Corptal database initialized at {DB_PATH}")


if __name__ == "__main__":
    init()
