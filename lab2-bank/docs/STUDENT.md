# MeridianBank — Student Handout

> **Scenario.** MeridianBank is a small online bank. You have been engaged for an
> authorized penetration test of a lab copy. Customers log in with an **account number
> + 4-digit PIN**. Find the flaws, capture the flags, and report the business impact.

Black-box exercise — the bugs are not labeled. **10 flags**, one per OWASP Top 10 (2021)
category, format `FLAG{...}`.

## Rules of engagement
- Target: your lab instance only (e.g. `http://localhost:8002`).
- Forbidden: attacking the lab host, other students, cloud metadata, anything off the lab network.
- Tools: browser dev-tools, `curl`, Burp/ZAP, `sqlmap`, scripting. Understand *why* each works.

## Starting account
You can use customer **`10000001`** with PIN **`4821`** to see the app as a normal user.
A bigger prize exists — getting access you weren't given is part of the test.

## Recon checklist
- [ ] Log in as the customer; map every page, URL, and parameter.
- [ ] Check `/robots.txt`; look for `.env`, backups, admin paths.
- [ ] Inspect cookies — is anything serialized/encoded? What format?
- [ ] Every account number in a URL: what if you change it?
- [ ] Every input reaching the DB or a parser (search, statement import): what if you inject?
- [ ] Every feature that fetches or parses data you supply: what does the server do with it?

## Objectives (one flag each)
| # | OWASP category | Goal (no spoilers) |
|---|----------------|--------------------|
| 1 | Broken Access Control | Read another customer's statement. |
| 2 | Cryptographic Failures | Recover "encrypted" sensitive data. |
| 3 | Injection | Make a search return data from another table. |
| 4 | Insecure Design | Abuse the transfer flow to increase your own balance. |
| 5 | Security Misconfiguration | Find a leaked config artifact. |
| 6 | Vulnerable & Outdated Components | Turn the statement-import parser into a file-disclosure primitive. |
| 7 | Identification & Auth Failures | Break into the vault/admin account. |
| 8 | Software & Data Integrity Failures | Abuse a deserialized cookie to run code. |
| 9 | Logging & Monitoring Failures | Show that fraud goes unrecorded. |
| 10 | SSRF | Make the bank's server reach an internal-only service. |

## Hints
<details><summary>A01</summary>Statements are at <code>/statement/&lt;account_no&gt;</code>. Whose account does it check?</details>
<details><summary>A02</summary>Once you dump the customer table (A03) or read the backup (A05), look at the "encrypted" SSN field. Is base64 encryption?</details>
<details><summary>A03</summary>The payee search concatenates your input into SQL. Single quote, then <code>UNION SELECT</code> (3 columns) the <code>app_config</code> table.</details>
<details><summary>A04</summary>The transfer amount isn't validated to be positive. What does a <em>negative</em> transfer do to your balance?</details>
<details><summary>A05</summary><code>/robots.txt</code> → <code>/.env</code>, <code>/backup.sql</code>. Debug mode also leaks tracebacks.</details>
<details><summary>A06</summary>The statement import parses XML and resolves external entities (outdated <code>lxml</code>, unsafe parser). Think <strong>XXE</strong> → read a file with a <code>SYSTEM</code> entity.</details>
<details><summary>A07</summary>4-digit PIN, no lockout. The vault account is <code>10000000</code>. 10,000 candidates max — script it.</details>
<details><summary>A08</summary>The "remember this device" feature stores a base64 <strong>pickle</strong> in the <code>device</code> cookie and deserializes whatever you send back. Craft a malicious pickle.</details>
<details><summary>A09</summary>Once you're admin, read the fraud-monitoring feed. After everything you did, what's missing?</details>
<details><summary>A10</summary>The admin "webhook tester" fetches any URL from the bank's servers. Is there an internal endpoint you can make it reach?</details>

## Deliverable
A short report per finding: OWASP category, the exact request(s), the flag, business impact,
and remediation.
