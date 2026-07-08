# Aikido Vuln-Lab

A tiny, intentionally vulnerable Node.js/Express app for benchmarking a source-code
security scanner (Aikido, Semgrep, Snyk, etc.). It is the *target* you point a scanner
at — like OWASP WebGoat / DVWA / Juice Shop, but minimal and focused on three specific
findings.

> **Do not deploy this.** Run it only in a throwaway repo / local scan context.

---

## What file types should hold this code?

Short answer: **backend source files**, not `.sql` / `.html` / `.css`.

SAST engines analyze *source code and data flow*, so a vulnerability lives in the file
that implements the logic:

| Vuln | Where it lives | File type here |
|------|----------------|----------------|
| OAuth account takeover | server auth handler | `.js` (Node). Equivalent would be `.py`, `.php`, `.java`, `.go`, `.rb`, `.ts` |
| IDOR (password reset) | server route handler | `.js` |
| SQL injection (baseline) | server query code | `.js` |
| Hardcoded secrets | config / any source | `.js` |

`.html` matters only for client-side issues (DOM XSS, missing CSP). `.sql` matters for
raw SQL/migrations. The three findings you asked about are **server-side logic + injection**,
so they belong in your backend language's source files. Pick whatever language stack your
real targets use — the detection question ("does Aikido catch this pattern in language X?")
is language-specific, so mirror your production stack if you can.

---

## The findings

### 1. OAuth Account Takeover — `src/oauth-callback.js`
- **CWE-287 / CWE-346 / CWE-290**, OWASP **A07:2021**.
- Reproduces the "strip `email` from OAuth scope" attack: when Google returns a profile
  with no email, the app lets the caller type any email and binds it to the OAuth identity
  with **no ownership proof**.
- Three independent root causes, each sufficient on its own:
  - `email_verified` is never checked.
  - Account linking is done by **email string match only**.
  - The missing-email fallback trusts attacker-supplied email input.
- Result: attacker types the victim's email → attacker's Google identity is attached to the
  victim's account → attacker is logged in as the victim.

### 2. IDOR in password reset — `src/password-reset.js`
- **CWE-639 / CWE-284**, OWASP **A01:2021**.
- Reproduces the "change `userId` in the reset POST" attack.
- Root causes:
  - The target user id comes straight from client-controlled input.
  - The reset token is validated for **existence only**, never tied to a user id.
  - No session/authorization check links the actor to the target account.
- Result: attacker changes `userId` from `1` → `2` in Burp and sets the victim's password.

### 3. SQL injection (baseline) — `src/sql-injection.js`
- **CWE-89**, OWASP **A03:2021**. Classic string concatenation into a query.
- Included as a **sanity check**: the two logic bugs above are business-logic flaws that
  pure SAST often misses, but almost every SAST engine catches this SQLi. If Aikido reports
  *nothing at all*, your scan wiring is broken rather than the tool being weak.

### Bonus — hardcoded secrets / weak session config — `server.js`, `src/oauth-callback.js`
- Hardcoded signing secret and weak cookie flags (`httpOnly:false`, `secure:false`). Secrets
  and misconfig scanners should flag these reliably.

---

## What to expect from the scan (and why it's a good test)

- **Likely caught:** the SQL injection, hardcoded secrets, insecure cookie flags. These are
  pattern/data-flow findings SAST is strong at.
- **Often missed by pure SAST:** the OAuth takeover and the IDOR. They depend on *what the
  code fails to check* (verification, ownership, authorization) rather than a dangerous sink.
  Tools with dedicated auth/broken-access-control rules, or DAST/API-scanning, do better.

That contrast is the point of the exercise: it tells you where Aikido's coverage sits on the
"easy injection vs. hard logic flaw" spectrum for your stack.

---

## Layout
```
vuln-lab/
  package.json
  server.js
  src/
    db.js
    oauth-callback.js
    password-reset.js
    sql-injection.js
  README.md
```

## Using it with Aikido
1. Push this folder to a private GitHub repo.
2. In your Aikido demo account, connect that repo (Integrations → GitHub).
3. Trigger a scan and review findings. Map each finding back to the CWE/file table above.
4. Note true positives, false negatives (esp. the ATO + IDOR), and false positives.

## Suggested comparison
Run the same repo through Semgrep (`p/owasp-top-ten`) and/or Snyk Code and diff the results
against Aikido to get a relative sense of coverage.
