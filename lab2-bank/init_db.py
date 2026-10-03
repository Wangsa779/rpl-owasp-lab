"""MeridianBank database seeder.

A small retail-banking backend. Customers log in with an account number + 4-digit
PIN. Sensitive data is stored badly on purpose.
"""
import os
import base64
import sqlite3

DATA_DIR = os.environ.get("LAB_DATA_DIR", os.path.dirname(__file__))
DB_PATH = os.path.join(DATA_DIR, "meridian.db")


# A02: "encryption" = XOR with a HARDCODED key, then base64. The key is also
# leaked in the deployment's .env (improper key management), so it's recoverable.
SSN_KEY = b"meridian-ssn-key-2024"


def weak_enc(s):
    data = s.encode()
    x = bytes(b ^ SSN_KEY[i % len(SSN_KEY)] for i, b in enumerate(data))
    return base64.b64encode(x).decode()


def init():
    if os.path.exists(DB_PATH):
        os.remove(DB_PATH)
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()

    # ── customers ────────────────────────────────────────────────────────────
    c.execute("""CREATE TABLE customers (
        id          INTEGER PRIMARY KEY,
        name        TEXT,
        account_no  TEXT UNIQUE,
        pin         TEXT,          -- A07: 4-digit, no lockout
        ssn_enc     TEXT,          -- A02: XOR with a hardcoded key, then base64
        role        TEXT,
        balance     REAL
    )""")
    customers = [
        (1, "Alice Tan", "10000001", "4821", weak_enc("SSN:123-45-6789"), "customer", 5200.50),
        (2, "Bob Lim",   "10000002", "0000", weak_enc("SSN:987-65-4321"), "customer", 230.00),
        # The "vault" admin account — its ssn_enc decrypts to the A02 flag, and its
        # PIN is brute-forceable (A07).
        (3, "Vault Admin", "10000000", "4242",
         weak_enc("FLAG{bank_a02_hardcoded_key_cipher}"), "admin", 1000000.00),
    ]
    c.executemany("INSERT INTO customers VALUES (?,?,?,?,?,?,?)", customers)

    # ── transactions (A01 IDOR target in the admin account's memo) ───────────
    c.execute("""CREATE TABLE transactions (
        id           INTEGER PRIMARY KEY,
        account_no   TEXT,
        type         TEXT,
        amount       REAL,
        counterparty TEXT,
        ts           TEXT,
        memo         TEXT
    )""")
    txns = [
        (1, "10000001", "debit",  -42.00,  "Coffee Co",      "2026-06-20", "morning coffee"),
        (2, "10000001", "credit", 3000.00, "ACME Payroll",   "2026-06-25", "salary"),
        (3, "10000002", "debit",  -19.99,  "StreamFlix",     "2026-06-21", "subscription"),
        (4, "10000000", "credit", 999999.0, "INTERNAL",      "2026-06-01",
         "Vault reconciliation (internal)"),
    ]
    c.executemany("INSERT INTO transactions VALUES (?,?,?,?,?,?,?)", txns)

    # ── app_config (A03 SQLi target) ─────────────────────────────────────────
    c.execute("CREATE TABLE app_config (k TEXT PRIMARY KEY, v TEXT)")
    c.execute("INSERT INTO app_config VALUES ('db_password','meridian_pg_2024')")
    c.execute("INSERT INTO app_config VALUES ('session_secret','meridian-super-secret-key')")
    c.execute("INSERT INTO app_config VALUES ('note','internal config')")

    conn.commit()
    conn.close()
    print(f"[+] MeridianBank database initialized at {DB_PATH}")


if __name__ == "__main__":
    init()
