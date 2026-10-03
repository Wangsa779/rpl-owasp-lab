# NovaShop — Student Handout

> **Scenario.** NovaShop is a small online electronics store. You've been hired to
> perform an authorized web-application penetration test against a copy running in
> the lab. Find and exploit as many issues as you can, and capture the flags.

This is a **black-box** exercise: you are *not* told where the bugs are. Real testing
starts with reconnaissance — map the app, watch every request, and question every
feature. Each vulnerability you find corresponds to one **OWASP Top 10 (2021)**
category. There are **10 flags**, one per category, in the format `FLAG{...}`.

## Rules of engagement

- Target: your lab instance only (e.g. `http://localhost:8001` or the URL your instructor gives you).
- In scope: the entire NovaShop application and any service it talks to.
- **Out of scope / forbidden:** attacking the lab host itself, other students' instances, cloud metadata endpoints, or anything outside the lab network.
- Tools allowed: browser dev-tools, `curl`, Burp/ZAP, `sqlmap` (educational), `jwt_tool`, `ffuf`/`dirb`, scripting. Manual exploitation is encouraged — understand *why* it works.

## Suggested starting accounts

You can register your own account. Two ordinary customers also exist; their passwords
are intentionally weak. Part of the challenge is getting *more* access than these give you.

| Username | Hint |
|----------|------|
| `alice`  | common password |
| `bob`    | very common password |

## Recon checklist

- [ ] Browse every page as a guest, then as a logged-in customer. Note each URL and parameter.
- [ ] Read the HTML source and JavaScript. Check `/robots.txt`.
- [ ] Look for files that shouldn't be web-served (config, backups, `.git`, `.env`).
- [ ] Intercept requests. What's in your cookies? Decode anything that looks encoded.
- [ ] For every numeric ID in a URL, ask: *what if I change it?*
- [ ] For every input that reaches a database, search box, or template: *what if I inject?*
- [ ] For every feature that fetches or parses data you control (URLs, files, uploads): *what does the server do with it?*

## Objectives (one flag each)

| # | OWASP category | What to achieve (no spoilers) |
|---|----------------|-------------------------------|
| 1 | Broken Access Control | View data that belongs to another user. |
| 2 | Cryptographic Failures | Recover stored payment data / secrets that should never be readable. |
| 3 | Injection | Make the product search return data from a table it was never meant to. |
| 4 | Insecure Design | Abuse the checkout/coupon logic so the store *owes you* money. |
| 5 | Security Misconfiguration | Find a config artifact the server is leaking. |
| 6 | Vulnerable & Outdated Components | Find a feature that parses your input with a known-vulnerable library and turn it into code execution. |
| 7 | Identification & Auth Failures | Take over a privileged account. |
| 8 | Software & Data Integrity Failures | Reach the admin console without admin credentials. |
| 9 | Logging & Monitoring Failures | Prove that an attack would leave no trace. |
| 10 | SSRF | Make the server fetch something only it can reach. |

## Hints (use sparingly)

<details><summary>A01 — Broken Access Control</summary>
Customers can view their own orders. What identifies an order in the URL? Is the server
checking that the order is <em>yours</em>?</details>

<details><summary>A02 — Cryptographic Failures</summary>
Two angles: how are passwords stored (look at recovered hashes — are they salted?), and
is there a backup file in the web root? Combine with A03/A05.</details>

<details><summary>A03 — Injection</summary>
The search box. Try a single quote. If the page errors, you can read the error. Then
think <code>UNION SELECT</code> — the results table has a fixed number of columns.</details>

<details><summary>A04 — Insecure Design</summary>
Add-to-cart trusts the quantity field. Is there anything stopping a <em>negative</em> quantity?
What does that do to the cart total at checkout?</details>

<details><summary>A05 — Security Misconfiguration</summary>
<code>/robots.txt</code> is a map of things the developer wanted hidden. Try fetching them
directly. Also: trigger an error and read the stack trace.</details>

<details><summary>A06 — Vulnerable & Outdated Components</summary>
You need admin first (see A07/A08). The bulk-import feature parses YAML. Which library
and version (check <code>requirements.txt</code> if you can read it)? Some YAML loaders
will <em>construct Python objects</em> from your input.</details>

<details><summary>A07 — Identification & Auth Failures</summary>
The login form has no rate limiting and no lockout. The admin account uses a default,
guessable password. A short wordlist will do.</details>

<details><summary>A08 — Software & Data Integrity Failures</summary>
Get an API token (<code>/api/token</code>) and decode it. It's a JWT. What's in the header?
What happens if you change <code>role</code> to <code>admin</code> and either (a) set the
algorithm to <code>none</code>, or (b) re-sign it with a weak secret you may have found via A03?</details>

<details><summary>A09 — Logging & Monitoring Failures</summary>
Once you reach the admin console, read the audit log. After all the noise you've made,
what's missing from it?</details>

<details><summary>A10 — SSRF</summary>
The "import avatar from URL" feature fetches any URL you give it — from the <em>server's</em>
network position. Is there an endpoint the server can reach that you can't?</details>

## Deliverable

Write a short report: for each finding, give the OWASP category, the exact request(s) you
sent, the flag, the impact in business terms, and a remediation recommendation. Your
instructor has the full solution guide.
