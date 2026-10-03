"""NovaShop database seeder.

Builds a realistic-looking e-commerce database. The "interesting" data
(admin order, stored card data, secret table) is what students are hunting for.
"""
import sqlite3
import hashlib
import os

# Writable data dir is overridable so the container can run with a read-only
# root filesystem (data lives on a tmpfs/volume mounted at LAB_DATA_DIR).
DATA_DIR = os.environ.get("LAB_DATA_DIR", os.path.dirname(__file__))
DB_PATH = os.path.join(DATA_DIR, "novashop.db")


def md5(s):
    return hashlib.md5(s.encode()).hexdigest()


def init():
    if os.path.exists(DB_PATH):
        os.remove(DB_PATH)

    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()

    # ── users ────────────────────────────────────────────────────────────────
    c.execute("""CREATE TABLE users (
        id            INTEGER PRIMARY KEY,
        username      TEXT UNIQUE,
        email         TEXT,
        password      TEXT,          -- A02: stored as unsalted MD5
        full_name     TEXT,
        address       TEXT,
        role          TEXT,
        avatar_url    TEXT,
        reset_token   TEXT
    )""")
    users = [
        # id, username, email, password(md5), full_name, address, role, avatar, reset_token
        (1, "alice",  "alice@novashop.test",  md5("Sunshine1"),   "Alice Tan",     "12 Orchard Rd",   "customer", "/static/img/avatar1.png", None),
        (2, "bob",    "bob@novashop.test",    md5("qwerty"),      "Bob Lim",       "8 Marina Blvd",   "customer", "/static/img/avatar2.png", None),
        # admin uses a weak, guessable password (A07) and the default username
        (3, "admin",  "admin@novashop.test",  md5("admin"),       "Site Admin",    "HQ",              "admin",    "/static/img/avatar3.png", None),
    ]
    c.executemany("INSERT INTO users VALUES (?,?,?,?,?,?,?,?,?)", users)

    # ── products ─────────────────────────────────────────────────────────────
    c.execute("""CREATE TABLE products (
        id          INTEGER PRIMARY KEY,
        name        TEXT,
        description TEXT,
        price       REAL,
        image       TEXT,
        stock       INTEGER
    )""")
    products = [
        (1, "Aurora Wireless Headphones", "Noise-cancelling over-ear headphones.",      129.00, "/static/img/p1.png", 25),
        (2, "Nimbus Mechanical Keyboard", "Hot-swappable RGB mechanical keyboard.",      89.00, "/static/img/p2.png", 40),
        (3, "Volt Power Bank 20000mAh",   "Fast-charge USB-C power bank.",                39.00, "/static/img/p3.png", 100),
        (4, "Pixel Webcam 1080p",         "Streaming webcam with privacy shutter.",       49.00, "/static/img/p4.png", 60),
        (5, "Echo Smart Mug",             "App-controlled temperature mug.",              59.00, "/static/img/p5.png", 15),
    ]
    c.executemany("INSERT INTO products VALUES (?,?,?,?,?,?)", products)

    # ── orders (A01 IDOR target lives here) ──────────────────────────────────
    c.execute("""CREATE TABLE orders (
        id          INTEGER PRIMARY KEY,
        user_id     INTEGER,
        total       REAL,
        status      TEXT,
        created_at  TEXT,
        card_last4  TEXT,
        ship_to     TEXT,
        note        TEXT
    )""")
    orders = [
        (1001, 1, 129.00, "delivered", "2026-05-01", "1111", "12 Orchard Rd", "Leave at door"),
        (1002, 2,  89.00, "shipped",   "2026-05-12", "4242", "8 Marina Blvd", ""),
        # admin's own order — note column leaks the A01 flag to anyone who can read it
        (1337, 3, 999.00, "paid",      "2026-06-01", "0007", "HQ",
            "Internal QA order. FLAG{shop_a01_idor_order_belongs_to_admin}"),
    ]
    c.executemany("INSERT INTO orders VALUES (?,?,?,?,?,?,?,?)", orders)

    # ── stored payment cards (A02: plaintext PAN + CVV) ──────────────────────
    c.execute("""CREATE TABLE cards (
        id       INTEGER PRIMARY KEY,
        user_id  INTEGER,
        number   TEXT,
        cvv      TEXT,
        expiry   TEXT,
        note     TEXT
    )""")
    c.execute("INSERT INTO cards VALUES (1, 1, '4111-1111-1111-1111', '123', '08/27', 'primary')")
    c.execute("INSERT INTO cards VALUES (2, 2, '4242-4242-4242-4242', '456', '11/26', 'primary')")
    c.execute("INSERT INTO cards VALUES (3, 3, '5555-4444-3333-0007', '789', '01/29', "
              "'FLAG{shop_a02_plaintext_card_data_dumped}')")

    # ── coupons (A04 business-logic) ─────────────────────────────────────────
    c.execute("""CREATE TABLE coupons (
        code     TEXT PRIMARY KEY,
        percent  INTEGER,
        active   INTEGER
    )""")
    c.execute("INSERT INTO coupons VALUES ('WELCOME10', 10, 1)")
    c.execute("INSERT INTO coupons VALUES ('VIP25', 25, 1)")

    # ── secret table (A03 UNION-SELECT target) ───────────────────────────────
    c.execute("""CREATE TABLE app_secrets (
        id    INTEGER PRIMARY KEY,
        name  TEXT,
        value TEXT
    )""")
    c.execute("INSERT INTO app_secrets VALUES (1, 'jwt_secret', 's3cr3t')")
    c.execute("INSERT INTO app_secrets VALUES (2, 'sqli_flag', "
              "'FLAG{shop_a03_union_select_secrets}')")

    conn.commit()
    conn.close()
    print(f"[+] NovaShop database initialized at {DB_PATH}")


if __name__ == "__main__":
    init()
