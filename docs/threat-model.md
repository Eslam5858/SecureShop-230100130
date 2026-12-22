# SecureShop - Threat Model

## 1. System overview
Flask + SQLite e-commerce site. Users register, confirm by emailed link, browse products,
use a session cart, apply coupons, pay with store credit, and view their orders.
Admins manage users, products and coupons. Admin accounts are created only from the terminal.

## 2. Assets
| # | Asset | Why it matters | C/I/A |
|---|---|---|---|
| A1 | User credentials (password hashes) | Account takeover | C |
| A2 | Sessions / cookies | Impersonation | C, I |
| A3 | Store credit balances | Direct monetary value | I |
| A4 | Orders and profile data (name, phone, address) | Privacy | C, I |
| A5 | Coupons | Discount abuse = financial loss | I |
| A6 | Product catalogue (price, stock) | Price/stock tampering | I, A |
| A7 | Admin functions | Full control of the shop | C, I, A |
| A8 | Audit log | Accountability | I |
| A9 | SECRET_KEY (.env) | Forging sessions and tokens | C |

## 3. Attackers
| Attacker | Capability | Goal |
|---|---|---|
| Anonymous visitor | Sends any request, no account | Enumerate users, guess passwords, inject input |
| Registered user (malicious) | Valid session, edits requests | Free items, read others' orders, become admin |
| Victim-targeting attacker | Lures a logged-in user to another site | CSRF, session hijacking |
| Attacker with DB copy | Offline access to the database | Crack passwords |
| Malicious/compromised admin | Valid admin session | Abuse privileges, hide traces |
| Automated bot | High request volume | Brute force, coupon guessing |

## 4. Entry points (attack surface)
| # | Entry point | Method | Auth |
|---|---|---|---|
| E1 | /auth/register | POST | none |
| E2 | /auth/login | POST | none |
| E3 | /auth/confirm/<token> | GET (shows a button), POST (confirms) | none (token) |
| E3b | /auth/resend, /auth/2fa | POST | none / half-logged-in |
| E9b | /coupons/newsletter/confirm/<token> | GET, POST | none (token) |
| E13b | /admin/security/totp | GET, POST | admin |
| E4 | /auth/logout | POST | user |
| E5 | /products/?q=&page= | GET | none |
| E6 | /products/<id> | GET | none |
| E7 | /cart/add, /update, /remove | POST | none |
| E8 | /coupons/apply | POST | user |
| E9 | /coupons/newsletter | POST | none |
| E10 | /checkout | GET, POST | user |
| E11 | /orders, /orders/<id> | GET | user |
| E12 | /account/, /account/password | GET, POST | user |
| E13 | /admin/* (all routes) | GET, POST | admin |
| E14 | Session cookie | - | - |
| E15 | Terminal scripts (setup_user, grant_credit, make_admin, confirm_user, tools/*) | CLI | local only (audited in SecurityEvent / CreditLedger) |

## 5. Trust boundaries
Browser <-> Flask app (all input untrusted) | Flask app <-> SQLite (queries must be parameterized)
| Normal user <-> Admin area | Production <-> terminal scripts (local access only).

## 6. STRIDE analysis
| STRIDE | Threat in SecureShop | Entry points | Mitigation |
|---|---|---|---|
| Spoofing | Password guessing, credential stuffing, stolen session | E2, E14 | Argon2id, per-(IP+email) throttling with growing delay, generic error, secure cookie flags, TOTP for admins |
| Spoofing | Fake account confirmation | E3 | Signed, expiring, single-use token; confirmation needs a POST |
| Tampering | Price/discount/quantity changed in request | E7, E8, E10 | Server-side price, quantity validation, DB-stored percent |
| Tampering | CSRF on state-changing actions | all POST | CSRF tokens, SameSite cookie |
| Tampering | Race condition on stock/credit/coupon | E10 | Conditional atomic UPDATE in one transaction |
| Tampering | Mass assignment (role, credit) | E12, E13 | Explicit form fields and manual assignment |
| Tampering | SQL injection | E5 | ORM parameterized queries |
| Repudiation | Admin denies an action | E13 | Audit log in same transaction |
| Information disclosure | User enumeration | E1, E2, E8, E9 | Same message in every case |
| Information disclosure | IDOR on orders/profile | E11, E12 | Query filtered by current_user |
| Information disclosure | Stored/reflected XSS | E5, E12 | Jinja autoescape, no \|safe, no inline JS |
| Information disclosure | Hash DB leak | A1 | Argon2id with per-user salt |
| Denial of service | Coupon/login/newsletter flooding; locking a victim out | E2, E8, E9 | Rate limiting keyed by IP (never by account alone); only an admin can lock an account |
| Denial of service | Email bombing through register/resend/newsletter | E1, E3b, E9 | Per-IP and per-mailbox caps; no mail is sent to already-registered addresses |
| Elevation of privilege | Normal user opens admin routes | E13 | before_request check on whole blueprint |
| Elevation of privilege | Role escalation | E12 | No route changes role; admins made by CLI |

## 7. DREAD prioritisation (1-10)
| Threat | D | R | E | A | D | Score | Priority |
|---|---|---|---|---|---|---|---|
| Broken access control on admin | 10 | 7 | 4 | 10 | 5 | 7.2 | High |
| Race condition on credit/stock | 8 | 6 | 5 | 8 | 4 | 6.2 | High |
| SQL injection in search | 10 | 8 | 6 | 10 | 8 | 8.4 | High |
| Price/quantity tampering | 8 | 9 | 8 | 9 | 7 | 8.2 | High |
| IDOR on orders | 7 | 9 | 8 | 9 | 7 | 8.0 | High |
| Brute force on login | 7 | 8 | 7 | 8 | 8 | 7.6 | High |
| XSS | 7 | 8 | 7 | 8 | 7 | 7.4 | High |
| CSRF | 6 | 7 | 6 | 7 | 6 | 6.4 | Medium |
| Coupon guessing | 4 | 6 | 5 | 6 | 5 | 5.2 | Medium |

(Scores are the team's own estimates; adjust them to your judgement.)

## 8. Assumptions and residual risks (be honest in the report)
- Development setup: no HTTPS. With APP_ENV=production the cookies are Secure (`__Host-` prefix) and the app needs TLS in front of it.
- Distributed password guessing (many IPs, one account) is slowed only by Argon2id cost and the per-IP limits. Mitigations that are NOT implemented: CAPTCHA, breached-password check. Admin accounts are protected by TOTP.
- The in-memory limiter is per process. With several workers set REDIS_URL (implemented, but only tested here against a fake Redis).
- Behind a reverse proxy set TRUSTED_PROXY_COUNT to the exact number of proxies; a wrong value lets a client spoof its IP.
- TOTP secrets are stored in the database unencrypted (a database copy already contains password hashes, but it would also allow generating admin codes). There are no recovery codes: a lost phone is fixed by an operator with `make_admin.py --reset-totp`. TOTP does not protect against real-time phishing.
- Sessions are signed cookies (not encrypted): the client can read, not change, their content. Cart and coupon are kept there; money-relevant state (checkout token, balance) is in the database.
- Email: real SMTP when MAIL_SERVER is set; in development it is printed to the terminal. Mail delivery failures are logged, not shown to the visitor.
- Anyone who obtained the OLD SECRET_KEY (it was committed to git) can forge sessions of the old version. Rotating the key and clearing the history is an operational step, see tools/.
- Audit trail for CLI scripts records the operating-system user name only; anyone with shell access can also edit the database directly.
