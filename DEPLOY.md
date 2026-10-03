# Deploying the labs on the `dalungjayafit-vps` (safely)

These apps are **intentionally vulnerable** (one of them gives real RCE). This guide
deploys them so that **even a fully compromised lab container cannot harm the VPS, the
gym application, or give anyone root.** Read the "Threat model" section before deploying.

> Target host: `dalungjayafit.cloud` (202.155.13.68), Ubuntu, 1 vCPU / 2.2 GB RAM, user
> `deploy`, Docker, nginx + Let's Encrypt already in place, UFW default-deny, root login
> disabled. The gym Laravel app stays untouched.

---

## Threat model — why this is safe

| Risk | Control |
|------|---------|
| RCE in container (A06) becomes root on host | Container runs as **uid 10001**, `cap_drop: ALL`, `no-new-privileges`, **read-only rootfs** |
| Container escapes / writes to host | No bind mounts, no Docker socket, writable surfaces are throwaway tmpfs only |
| SSRF (A10) hits the gym app / cloud metadata / LAN | Each lab on its **own `internal` Docker network** → no route off the bridge; metadata IP also blocked in code |
| Student fork-bombs / OOMs the 1-vCPU box and takes the gym site down | Per-container `cpus: 0.5`, `mem_limit: 256m`, `pids_limit: 128` |
| Direct public exposure of the vulnerable port | Containers publish on **127.0.0.1 only**; reached solely through nginx over TLS |
| SSH / root compromise | Untouched — deploy entirely as the unprivileged `deploy` user; no new SSH config, no new UFW ports |

What an attacker *can* do: fully own the inside of one lab container (that's the point) and
reach that container's own loopback. What they **can't** do: touch the host filesystem, the
gym app, other labs, the LAN, cloud metadata, or escalate to root.

---

## 1. Copy the labs to the VPS

From your machine:
```bash
rsync -avz --exclude '.venv' --exclude '*.db' --exclude '__pycache__' \
  ~/Downloads/webdev/owasp_latihan/ dalungjayafit-vps:/home/deploy/owasp-labs/
```

## 2. Build & run each lab (as `deploy`)

```bash
ssh dalungjayafit-vps
for d in lab1-shop lab2-bank lab3-intranet lab4-tower scoreboard; do
  (cd /home/deploy/owasp-labs/$d && docker compose up -d --build)
done
```
Each service listens on `127.0.0.1` only: lab1 `:8001`, lab2 `:8002`, lab3 `:8003`,
lab4 `:8005`, scoreboard `:8000` (the login gate is `:8004`). Verify:
```bash
curl -s http://127.0.0.1:8001/ | head -n1
docker ps           # confirm read-only, non-root containers are up
```

## 3. Expose via nginx (path-based, reuses the existing cert)

No new DNS record or UFW port needed. Add these blocks inside the existing
`server { listen 443 ... server_name dalungjayafit.cloud; }` in
`/etc/nginx/sites-enabled/default`, **above** the `location / {}` SPA fallback:

```nginx
# OWASP training labs — reverse-proxied, path-based.
location /labs/  { proxy_pass http://127.0.0.1:8000/; include /etc/nginx/proxy_labs.conf; }  # scoreboard
location /lab1/  { proxy_pass http://127.0.0.1:8001/; include /etc/nginx/proxy_labs.conf; }
location /lab2/  { proxy_pass http://127.0.0.1:8002/; include /etc/nginx/proxy_labs.conf; }
location /lab3/  { proxy_pass http://127.0.0.1:8003/; include /etc/nginx/proxy_labs.conf; }
location /lab4/  { proxy_pass http://127.0.0.1:8005/; include /etc/nginx/proxy_labs.conf; }
```
The scoreboard at `/labs/` is the natural landing page for students to submit flags.

Create `/etc/nginx/proxy_labs.conf` (sets the headers ProxyFix reads, so `url_for()`
builds correct `/labN/...` links under HTTPS):
```nginx
proxy_set_header Host              $host;
proxy_set_header X-Forwarded-Proto $scheme;
proxy_set_header X-Forwarded-Host  $host;
proxy_set_header X-Forwarded-Prefix /lab1;   # MUST match the location for each block
proxy_set_header X-Real-IP         $remote_addr;
```
> Because `X-Forwarded-Prefix` differs per lab, either make three tiny include files
> (`proxy_lab1.conf`…) each with the right prefix, or inline the `proxy_set_header
> X-Forwarded-Prefix /labN;` line in each `location` block. The other headers can stay shared.

Apply:
```bash
sudo nginx -t && sudo systemctl reload nginx
```
Browse: `https://dalungjayafit.cloud/lab1/`

### Alternative: dedicated subdomain
If you prefer `labs.dalungjayafit.cloud`, add a DNS `A` record → `202.155.13.68`, run
`sudo certbot --nginx -d labs.dalungjayafit.cloud`, and `proxy_pass` from a clean
`server {}` with `proxy_set_header X-Forwarded-Prefix "";` (no prefix needed). Cleaner URLs,
one extra cert.

## 4. Access control (recommended)

Labs are deliberately insecure — don't leave them open to the whole internet. Either:
- **HTTP basic auth** at nginx (`auth_basic` + htpasswd) in front of each `location`, or
- **IP allow-list** (`allow <classroom_ip>; deny all;`) — you already restrict port 8743
  to a single IP, so the pattern is familiar.

## 5. Operate

```bash
# reset a lab between classes
curl -s "https://dalungjayafit.cloud/lab1/instructor/reset?key=reset-novashop"
# logs / restart / teardown
docker compose -f /home/deploy/owasp-labs/lab1-shop/docker-compose.yml logs -f
docker compose -f .../lab1-shop/docker-compose.yml restart
docker compose -f .../lab1-shop/docker-compose.yml down
```

## Resource budget

4 containers (3 labs + scoreboard) × ~40–50 MB RAM ≈ 180 MB, capped (256 MB each lab,
128 MB scoreboard); CPU capped at 0.5 per lab. On a 1-vCPU / 2.2 GB box that's comfortable
alongside the gym app, but **don't run a 30-person class hammering all of them
simultaneously** — for big classes, give each student their own cheap throwaway VM instead
of sharing this production box.

> Note: the scoreboard is the one app here that is **not** intentionally vulnerable, but it
> still runs non-root with caps dropped and a read-only rootfs for consistency.
