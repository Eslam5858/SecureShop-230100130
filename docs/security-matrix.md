# Security Coverage Matrix

Status: DONE = implemented | TODO = not yet | Evidence = screenshot in docs/evidence/

| # | Topic | Attack scenario in SecureShop | Root cause | Defense implemented | Code location | Evidence | Status |
|---|---|---|---|---|---|---|---|
| 1 | Password storage | Attacker with DB copy cracks hashes offline | Fast/unsalted hash | Argon2id, per-user salt | app/models.py | TODO | DONE |
| 2 | Brute force / credential stuffing | Guess passwords on /auth/login | No attempt limit | Throttling per (IP + email) with growing delay (2s, 4s, 8s...) and a hard stop after 5 failures, plus 30 failures per IP; wrong passwords NEVER lock an account | ratelimit.py, auth/routes.py | TODO | DONE (distributed guessing from many IPs is not stopped, see threat model) |
| 3 | User enumeration | Different errors or timing reveal registered emails | Distinct messages, hash only for real accounts | One generic message; dummy Argon2 verify for unknown emails; register hashes in both cases and answers after a constant minimum time; resend/newsletter answer identically | auth/routes.py, utils.py, coupons/routes.py | TODO | DONE (tested) |
| 4 | Secure account confirmation / recovery | Forge or reuse confirmation link; scanner auto-confirms | Predictable/reusable token, state change on GET | Signed token, 15 min expiry, bound to an HMAC of the password hash; GET only shows a button, POST confirms; "resend" endpoint with rate limits | auth/tokens.py, auth/routes.py | TODO | DONE |
| 5 | CSRF | Cross-site forged POST (checkout, logout, admin) | No request token | Flask-WTF CSRF on all forms, SameSite=Lax | extensions.py, config.py, templates | TODO | DONE |
| 6 | Session security | Cookie theft / fixation / stale session | Weak cookie flags, long life, nothing server-side | HttpOnly, SameSite=Lax, Secure + __Host- prefix in production, 30 min idle timeout, strong session protection, admin lock ends sessions, password change ends all other sessions | config.py, app/__init__.py | TODO | DONE |
| 7 | Open redirect | /auth/login?next=//evil.com | Unvalidated redirect target | Only relative paths accepted | auth/routes.py (_safe_next) | TODO | DONE |
| 8 | SQL injection | ' OR 1=1 -- in search | String-built SQL | ORM parameterized queries, input length cap | catalog/routes.py | TODO | DONE |
| 9 | XSS (reflected + stored) | Script in search, name, address | Unescaped output | Jinja autoescape, no \|safe, no inline JS | all templates | TODO | DONE |
| 10 | Input validation | Negative/huge quantity, bad phone, bad price | Trusting client input | Server-side validators (WTForms, parse_qty, regex) | cart/routes.py, account/forms.py, admin/forms.py | TODO | DONE |
| 11 | Price/discount tampering | Change price or discount in request | Client-supplied values | Price read from DB, discount % stored server-side, snapshot in OrderItem | cart/routes.py, orders/routes.py | TODO | DONE |
| 12 | Race condition | Parallel checkouts overspend credit/stock/coupon | Read-then-write | Conditional atomic UPDATE ... WHERE in one transaction | orders/routes.py | TODO | DONE |
| 13 | Replay / double submit | Resubmit same checkout request or restore an old cookie | One-time token lived only in a client-side cookie | Token is spent in the database (UNIQUE), inside the purchase transaction | orders/routes.py, models.py | TODO | DONE (tested) |
| 14 | Coupon abuse | Reuse, guess, or steal a coupon | Weak coupon logic | Random codes, owner-bound, UNIQUE(coupon,user), used_count atomic, rate limit | coupons/*, models.py | TODO | DONE |
| 15 | IDOR | Open /orders/<other user's id> | Missing ownership check | Query filtered by user_id, 404 | orders/routes.py | TODO | DONE |
| 16 | Broken access control (admin) | Normal user calls /admin/* (GET or POST) | Check only in UI | before_request on whole admin blueprint (403) | admin/__init__.py | TODO | DONE |
| 17 | Privilege escalation / mass assignment | Add role=admin to a form | Binding all request fields | Explicit fields only; no route changes role; admin via CLI | forms.py, make_admin.py | TODO | DONE |
| 18 | Least privilege / separation of duties | One admin does everything alone | Excess privilege | Admin cannot edit own credit or lock admins; credit limits per request (10,000 EGP), per hour (10 changes) and per day (50,000 EGP) | admin/routes.py | TODO | DONE |
| 19 | Non-repudiation / auditing | Admin or operator denies an action | No logging, scripts changed balances silently | Audit log for admin actions; CreditLedger for every balance change; SecurityEvent for command-line scripts (OS user recorded) | admin/audit.py, models.py, cli_common.py | TODO | DONE |
| 20 | Fail secure | Error or bad token grants access | Fail-open handling | Invalid token/coupon/state = reject; locked/unknown = deny | auth, coupons, orders | TODO | DONE |
| 21 | Re-authentication | Hijacked session changes password or admin credit | No current-password check | Current password required + rate limit (account page); password + TOTP code for admin credit changes | account/routes.py | TODO | DONE |
| 22 | Secrets management | SECRET_KEY or DB in the repo | Secrets committed to git | App refuses to start without a 32+ char key; .env.example only; tools/rotate_secret.py and tools/scan_repo.py | config.py, tools/ | TODO | DONE in code. OPERATIONAL ACTION REQUIRED: the old key is in git history and must be rotated and history cleaned |
| 23 | Security headers | Clickjacking, MIME sniffing, inline script | Missing headers | CSP, X-Frame-Options, nosniff, Referrer-Policy, HSTS (HTTPS), COOP, no-store for logged-in pages | security.py | TODO | DONE |
| 24 | MFA (TOTP) for admin | Stolen admin password | Single factor | TOTP (RFC 6238) required for every admin: login, plus password + fresh code for credit changes; codes are single-use; reset only by operator from the terminal | totp.py, admin/*, auth/routes.py | TODO | DONE (no recovery codes, no QR image) |
| 25 | Rate limiting (global) | Flooding endpoints, email bombing | In-memory per-feature limiter only | Limits on login, register, resend, newsletter, coupons, 2FA, re-auth; bounded thread-safe memory store; Redis backend for several workers; ProxyFix only when TRUSTED_PROXY_COUNT is set | ratelimit.py, utils.py, __init__.py | - | DONE (Redis backend not tested against a real Redis server) |
| 26 | Defense in depth | One control fails | Single layer | Layers: validation + ORM + escaping + CSRF + authz + DB constraints | whole app | - | DONE |

## Topics still to add
Add one row for every other topic taught after Lecture 5 (e.g. secure coding, cryptography,
testing, SSDLC topics). Matrix rows must match the lecture list exactly, because Security
coverage (35 points) is split equally across topics.

## Naive-version evidence plan
For rows 1, 2, 3, 5, 8, 9, 11, 12, 15, 16: create a `naive` branch with the weakness added on
purpose, capture the attack succeeding, then capture it failing on `master`.