# Lumina BMS — Student Handout / Lembar Siswa

> **Scenario.** *Lumina BMS* is the smart-building management system running **Vertex
> Tower** — it controls access doors, cameras, HVAC and lifts. You've been hired for an
> authorized pentest of a lab copy. You get **nothing but the URL**. Your mission: break in
> from the outside and end up opening the **server-room door**.
>
> **Skenario.** *Lumina BMS* adalah sistem manajemen gedung pintar **Vertex Tower** —
> mengatur pintu akses, kamera, HVAC, dan lift. Kamu disewa untuk pentest resmi atas salinan
> lab. Kamu hanya diberi **URL**. Misi: bobol dari luar sampai berhasil membuka **pintu ruang
> server**.

This is a **story lab**, not a checklist. It's **one linear attack chain of 7 steps**. Each
step gives you the *loot* (a credential, a key, a secret, a PIN) you need to unlock the next.
You can't skip ahead. **7 flags**, format `FLAG{...}`.

Ini **lab cerita**, bukan checklist. Satu **rantai serangan lurus 7 langkah**. Tiap langkah
memberi *loot* (kredensial, kunci, secret, PIN) untuk membuka langkah berikutnya. Tidak bisa
loncat. **7 flag**, format `FLAG{...}`.

## Rules of engagement / Aturan
- Target: your lab instance only (`/lab4/` or `http://localhost:8005`).
- Forbidden: attacking the host, other students, cloud metadata, anything off the lab.
- Terlarang: menyerang host, siswa lain, cloud metadata, apa pun di luar lab.

## The chain / Rantai-nya (no spoilers — goals only)
| # | Goal (EN) | Tujuan (ID) |
|---|-----------|-------------|
| S1 | Find what the installer accidentally left in the web root. | Temukan yang tak sengaja ditinggalkan installer di web root. |
| S2 | Get a foothold by signing in. | Dapatkan pijakan dengan login. |
| S3 | See a device that isn't in your zone. | Lihat perangkat yang bukan zonamu. |
| S4 | Make the server fetch something only it can reach. | Buat server mengambil sesuatu yang hanya bisa ia jangkau. |
| S5 | Become an administrator. | Jadilah administrator. |
| S6 | Run a command on the controller. | Jalankan perintah di controller. |
| S7 | Open the server-room door. | Buka pintu ruang server. |

## Recon checklist
- [ ] `/lab4/robots.txt` — what's disallowed? What files got left behind?
- [ ] After you log in, look at your cookie. What *kind* of token is it? What signs it?
- [ ] Every numeric device ID in a URL: change it. Are there zones you don't manage?
- [ ] Every feature that *fetches a URL* or *pings a host*: who controls the input, and where does it go?

## Hints (open only if stuck) / Petunjuk
<details><summary>S1</summary>Real engagements start with recon. <code>robots.txt</code> disallows <code>/backup/</code> — so look there. An <code>install.log</code> is pure gold.</details>
<details><summary>S2</summary>The installer's log literally prints a username and password. The "TODO: rotate" was never done.</details>
<details><summary>S3</summary>Your dashboard lists IDs 2001–2003. The page at <code>/lab4/device/&lt;id&gt;</code> never checks your zone. Walk the numbers up — the executive camera (2010) has a very chatty config note.</details>
<details><summary>S4</summary>That config note gave you a <code>controller_url</code> and a <code>maintenance_key</code>. The device page's "connectivity test" fetches a URL <em>from the server</em>. Feed it the controller URL with <code>?key=...</code>. Your browser can't reach that URL directly (403) — the server can. That's SSRF.</details>
<details><summary>S5</summary>The SSRF leaked a <code>jwt_secret</code>. Your <code>bms_token</code> cookie is a JWT (HS256). Forge a new one with <code>role: admin</code> signed with that secret (jwt.io or PyJWT), set it as your cookie, and hit <code>/lab4/admin</code>.</details>
<details><summary>S6</summary>The admin "device maintenance" tool pings the host you type by gluing it into a shell command. Append your own: <code>10.20.9.99; cat secret_doorpin.txt</code>.</details>
<details><summary>S7</summary>That file held the <code>MASTER_DOOR_PIN</code>. Enter it at <code>/lab4/door</code>. Game over — you have the server room.</details>

## What you're meant to learn
A real breach is rarely one bug — it's a **chain**: a forgotten file → a default password → a
missing access check → an SSRF → a leaked secret → code execution → physical access. Any single
link, fixed, would have stopped the whole thing. That's defense in depth.

Pelajarannya: pembobolan nyata jarang satu celah — ia **rantai**. Memutus satu mata rantai saja
sudah menghentikan semuanya. Itulah pertahanan berlapis.
