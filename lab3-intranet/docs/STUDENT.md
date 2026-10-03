# Corptal Intranet — Student Handout

> **Scenario.** Corptal is a company's internal HR/employee portal (staff directory,
> payslips, expenses, admin tools). You're doing an authorized internal-network pentest of
> a lab copy. Find the flaws and capture the flags.

Black-box exercise. **10 flags**, one per OWASP Top 10 (2021) category, format `FLAG{...}`.

## Rules of engagement
- Target: your lab instance only (e.g. `http://localhost:8003`).
- Forbidden: attacking the host, other students, cloud metadata, anything off the lab network.

## Starting account
Employee **`jdoe`** / **`Summer2024`**. Bigger prizes require getting access you weren't granted.

## Recon checklist
- [ ] Map every page and parameter as `jdoe`.
- [ ] `/robots.txt` → what's disallowed? Source-control and config artifacts in the web root?
- [ ] Inspect your cookies. There are two of them after you tick "remember me" — what is each, and is either one *signed*?
- [ ] Every numeric ID (payslips!) in a URL: change it.
- [ ] Every input reaching the DB or a parser: inject it.
- [ ] Every feature that approves, fetches, or imports: who's allowed to, and is that enforced?

## Objectives (one flag each)
| # | OWASP category | Goal (no spoilers) |
|---|----------------|--------------------|
| 1 | Broken Access Control | Read someone else's payslip. |
| 2 | Cryptographic Failures | Recover a stored "encrypted" password. |
| 3 | Injection | Make the directory search return another table. |
| 4 | Insecure Design | Get a large expense approved without segregation of duties. |
| 5 | Security Misconfiguration | Find leaked source-control / config artifacts. |
| 6 | Vulnerable & Outdated Components | Turn the admin org-chart importer into code execution. |
| 7 | Identification & Auth Failures | Impersonate another employee via a weak token. |
| 8 | Software & Data Integrity Failures | Become an administrator. |
| 9 | Logging & Monitoring Failures | Show that nothing is audited. |
| 10 | SSRF | Make the server reach an internal-only service. |

## Hints
<details><summary>A01</summary>Payslips are at <code>/payslip/&lt;id&gt;</code> and yours is one number. What about the others (try the exec)?</details>
<details><summary>A02</summary>Dump the employee table (A03). The <code>password_enc</code> "vault" is base64 — decode it. One account's "password" is the flag.</details>
<details><summary>A03</summary>The directory search concatenates input. 3 columns; <code>UNION SELECT</code> the <code>app_config</code> table.</details>
<details><summary>A04</summary>Anyone can hit <code>/expenses/approve/&lt;id&gt;</code>. Can you approve a claim you submitted yourself? Try a large amount.</details>
<details><summary>A05</summary>The <code>.git</code> directory shipped to the web root. <code>/.git/config</code>. Also check <code>/.env</code> — note the <code>SECRET_KEY</code>; you'll want it for A08.</details>
<details><summary>A06</summary>You need admin first (A08). The org-chart importer parses YAML with an outdated loader → object construction → RCE.</details>
<details><summary>A07</summary>The "remember me" cookie is just <code>base64(username)</code> — no signature. Re-encode it for another user (e.g. <code>ceo</code>) and reload.</details>
<details><summary>A08</summary>The Flask <em>session</em> cookie <strong>is</strong> signed — but you found the <code>SECRET_KEY</code> in A05. Re-sign a session with <code>role=admin</code> (e.g. with <code>flask-unsign</code>).</details>
<details><summary>A09</summary>As admin, read the audit log. Where are all the things you just did?</details>
<details><summary>A10</summary>The "import profile photo from URL" feature fetches any URL from the server. Reach something internal.</details>

## Deliverable
Per finding: OWASP category, exact request(s), flag, business impact, remediation.
