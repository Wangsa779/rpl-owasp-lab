# OWASP Top 10 — Realistic Practice Labs

Four deliberately vulnerable, **realistic** web applications for hands-on security
training. Unlike "demo" labs where every flaw sits on a `/a01` route with a giant
`# VULNERABILITY` comment next to it, these apps look and behave like real products.
The bugs are woven into normal features — students have to **recon, map the app, and
think like an attacker** to find them.

Each lab covers the **OWASP Top 10 (2021)** and ships with:

- A complete, runnable application (Flask + SQLite + Docker)
- A **student handout** (`docs/STUDENT.md`) — objectives, scope, rules of engagement, hints — **no answers**
- An **instructor solution guide** (`docs/INSTRUCTOR.md`) — full step-by-step exploitation, payloads, flags, and remediation

| # | Lab | Theme | Port | Folder |
|---|-----|-------|------|--------|
| 1 | **NovaShop** | E-commerce store | 8001 | [`lab1-shop/`](lab1-shop/) |
| 2 | **MeridianBank** | Online banking portal | 8002 | [`lab2-bank/`](lab2-bank/) |
| 3 | **Corptal** | Corporate intranet / HR | 8003 | [`lab3-intranet/`](lab3-intranet/) |
| 4 | **Lumina BMS** | Smart building (IoT) — **story chain** | 8005 | [`lab4-tower/`](lab4-tower/) |
| — | **Scoreboard** | Flag submission & checker | 8000 | [`scoreboard/`](scoreboard/) |

Labs **1–3** each map to the same 10 OWASP categories (a grid) so students can compare how the
*same class of bug* shows up in different business contexts — 30 flags. **Lab 4 is different**:
a **story-driven CTF** — one strictly-linear attack chain of **7 steps** where each step's loot
(a credential, a key, a secret, a PIN) unlocks the next, ending with opening a server-room door.
**37 flags total.** The **scoreboard** lets students submit flags and tracks their progress
(X/37); it validates flags by SHA-256 hash, so its source reveals nothing.

### Lab 4 — Lumina BMS story chain (7 steps)
Recon (exposed installer backup) → default tech login → IDOR to an out-of-zone device →
SSRF to the internal controller → forge an admin JWT with the leaked secret → OS command
injection on the controller → open the server-room door with the recovered master PIN.
Flags namespaced `FLAG{tower_s1_...}` … `FLAG{tower_s7_...}`.

## OWASP Top 10 (2021) coverage — how each bug shows up per lab

| Code | Category | NovaShop (shop) | MeridianBank (bank) | Corptal (corp) |
|------|----------|-----------------|---------------------|----------------|
| A01 | Broken Access Control | Order IDOR | Statement IDOR | Payslip IDOR |
| A02 | Cryptographic Failures | MD5 + plaintext cards | base64 PIN/SSN | base64 password "vault" |
| A03 | Injection | SQLi product search | SQLi payee search | SQLi staff directory |
| A04 | Insecure Design | Negative-qty checkout | Negative transfer | Expense self-approval |
| A05 | Security Misconfiguration | Exposed `.env`/backup | Exposed `.env`/backup | Exposed `.git`/`.env` |
| A06 | Vulnerable & Outdated Components | PyYAML deserialization RCE | lxml XXE file read | PyYAML deserialization RCE |
| A07 | Identification & Auth Failures | Admin password brute force | 4-digit PIN brute force | Forgeable "remember" cookie |
| A08 | Software & Data Integrity Failures | JWT `alg:none` / weak secret | Pickle cookie RCE | Forged signed session (leaked key) |
| A09 | Logging & Monitoring Failures | No security event logging | Fraud monitoring offline | No audit trail |
| A10 | Server-Side Request Forgery | Avatar import | Webhook tester | Photo import |

Each lab's flags are namespaced (`FLAG{shop_...}`, `FLAG{bank_...}`, `FLAG{corp_...}`).

## Running a lab

Each lab is self-contained. From inside a lab folder:

```bash
# With Docker (recommended)
docker compose up --build
# then browse http://localhost:8001 (lab1), 8002 (lab2), 8003 (lab3), 8005 (lab4), 8000 (scoreboard)

# Or locally
pip install -r requirements.txt
python app.py
```

To run everything at once, `docker compose up -d --build` in each of `lab1-shop/`,
`lab2-bank/`, `lab3-intranet/`, `lab4-tower/`, and `scoreboard/`.

Each lab folder ships a `_smoke.py` that exercises every exploit path — handy for verifying a
lab after changes. Labs 1–3 use Flask's test client (`python _smoke.py` → expect `11x PASS`);
Lab 4 runs the live app and drives the full chain end-to-end (expect `10x PASS`).

## ⚠️ Safety & legal

These apps are **intentionally insecure**. Run them only on an isolated host or LAN you
control. **Do not expose them to the public internet** without network restrictions —
they contain real, exploitable vulnerabilities (including deserialization RCE). They are
for authorized education only. Flags use the format `FLAG{...}`.

## Instructor reset

Each lab exposes `/instructor/reset?key=<LAB_RESET_KEY>` to rebuild its database between
sessions. Set `LAB_RESET_KEY` in the environment (defaults are in each `docker-compose.yml`).
