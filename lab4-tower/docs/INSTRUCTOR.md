# Lumina BMS — Instructor Notes / Catatan Instruktur

Smart-building (IoT) **story lab**: one strictly-linear attack chain of 7 steps. Unlike labs
1–3 (a grid of all ten OWASP categories), this lab teaches **chaining** — each step's loot is a
hard prerequisite for the next. Port **8005**, mounted at **`/lab4/`** behind the login gate.

## The intended path (with answers)
| Step | Class | Endpoint | Loot it yields | Flag |
|------|-------|----------|----------------|------|
| S1 | Security Misconfig (recon) | `GET /backup/install.log` | default login `tech / lumina123` | `FLAG{tower_s1_exposed_installer_backup}` |
| S2 | Default credentials | `POST /login` | technician JWT session | `FLAG{tower_s2_default_tech_login}` |
| S3 | IDOR / Broken Access | `GET /device/2010` | `maintenance_key=LUMINA-MNT-7F3A2C` + controller URL | `FLAG{tower_s3_idor_executive_camera}` |
| S4 | SSRF | `POST /device/<id>/test` → `http://127.0.0.1:8005/internal/controller?key=...` | `jwt_secret=lumina-controller-hs256-key-2026` | `FLAG{tower_s4_ssrf_internal_controller}` |
| S5 | Token forgery / integrity | forge JWT `role=admin` → `GET /admin` | admin control panel | `FLAG{tower_s5_forged_admin_token}` |
| S6 | OS command injection | `POST /admin/maintenance` `host=10.20.9.99; cat secret_doorpin.txt` | `MASTER_DOOR_PIN=730915` | `FLAG{tower_s6_command_injection_controller}` |
| S7 | Business logic (final) | `POST /door` `pin=730915` | — | `FLAG{tower_s7_server_room_unlocked}` |

## Why it's truly linear (enforced, not just suggested)
- **S2** needs the S1 creds (no other account password leaks; admin's password is random and never exposed).
- **S3** needs an S2 session (device pages require login).
- **S4** needs the S3 loot: the internal controller returns the secret **only** when the
  `maintenance_key` query param matches **and** the request is server-side. nginx stamps every
  external `/lab4/` request with `X-Lab-User`; the controller refuses any request carrying that
  header (so a student can't just browse `/lab4/internal/controller` — they must SSRF it from
  loopback, which carries no such header).
- **S5** needs the S4 JWT secret (the admin role is reachable only by forging the token).
- **S6** needs S5 (admin-only route).
- **S7** needs the S6 PIN (`/door` checks the exact master PIN).

## Reset between cohorts
`GET /lab4/instructor/reset?key=reset-lumina` (the key is the `LAB_RESET_KEY` env var). It
re-seeds the SQLite DB and rewrites `secret_doorpin.txt`.

## Containment (same hardening as labs 1–3)
Real RCE (S6) and real SSRF (S4) live here, so the container is locked down: non-root uid 10001,
`cap_drop: ALL`, `no-new-privileges`, read-only rootfs + tmpfs, `mem_limit 256m`, `pids_limit
128`, `cpus 0.5`. Host egress is firewalled (`deploy/firewall-egress.sh`) so a popped container
can't reach the host, cloud metadata, the private network, or the production app. The SSRF only
reaches the lab's own loopback controller; cloud metadata (169.254.0.0/16) is blocked in-app too.

## Teaching points
- A breach is a **chain**, not a bug. Map each link to a control that would have broken it:
  rotate default creds (S2), enforce object-level authorization (S3), block SSRF egress + don't
  trust loopback for secrets (S4), don't ship signing secrets where they can leak / verify token
  integrity (S5), never build shell strings from input (S6), and don't rely on a single PIN for
  physical access (S7).
- Great place to introduce **JWT** (HS256, the danger of a leaked symmetric secret) and the
  difference between *authentication* and *authorization*.
