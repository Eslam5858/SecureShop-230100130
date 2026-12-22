# RED TEAM — FINAL COVERAGE MATRIX
## SecureShop (hardened build) — route inventory & control verification

**Date:** 2026-12-16 · **Scope:** `http://127.0.0.1:5000` (authorized local) · **Method:** source trace + live checks with synthetic accounts.

Legend — **Enforced** = server-side control present and verified · **Weak** = gap found (see finding id) · **N/A** = not applicable.

---

## 1. Route inventory & server-side controls

| Method + Route | Source | Auth | Authz / ownership | CSRF | Other controls | Status |
|---|---|---|---|---|---|---|
| `GET/POST /auth/register` | auth/routes.py:67 | public | — | ✓ (POST) | timing pad; rate limit | **Weak → A-1** (overwrites unconfirmed accounts) |
| `GET/POST /auth/login` | :100 | public | — | ✓ | Argon2; confirmed+lock check; throttle; dummy_verify | Enforced |
| `GET/POST /auth/2fa` | :146 | pre2fa | pre2fa fp+ts bound | ✓ | atomic step-spend; rate limit | Enforced |
| `GET/POST /auth/confirm/<token>` | :186 | token | token bound to pw-fp; password required; GET no-op | ✓ | rate limit | Enforced |
| `GET/POST /auth/resend` | :214 | public | generic response | ✓ | rate limit | Enforced |
| `POST /auth/logout` | :233 | login | self | ✓ | bumps session_version; clears session | Enforced |
| `GET /` , `GET /catalog/`, `GET /catalog/<id>` | catalog | public | — | — | param search (`icontains autoescape`) | Enforced |
| `GET /cart/`, `POST /cart/add|update|remove/<id>` | cart/routes.py | public (session cart) | cart in signed cookie | ✓ (POST) | qty 1–10; prices from DB; stock check | Enforced |
| `POST /coupons/apply` | coupons/routes.py:35 | login | owner/one-per-user re-validated | ✓ | rate limit | Enforced |
| `POST /coupons/remove` | :52 | — | session-scoped | ✓ | — | Enforced |
| `POST /coupons/newsletter` | :58 | public | canonical dedupe | ✓ | per-ip + per-mailbox rate limit; async email | Enforced |
| `GET/POST /coupons/newsletter/confirm/<token>` | :93 | token | signed token; GET shows/POST acts | ✓ | UNIQUE(canonical); unpredictable code | Enforced |
| `GET /orders/checkout` | orders/routes.py:19 | login | self cart | — | — | Enforced |
| `POST /orders/checkout` | :35 | login | self | ✓ | one-time token (UNIQUE); atomic stock/coupon/credit; single commit | Enforced |
| `GET /orders/orders` | :134 | login | `user_id=current_user` | — | — | Enforced |
| `GET /orders/orders/<ref>` | :145 | login | `public_id` **AND** `user_id` | — | random ref | Enforced (no IDOR) |
| `GET/POST /account/` | account/routes.py:21 | login | `current_user` only | ✓ | 3 fixed fields (no mass-assign) | Enforced |
| `GET/POST /account/password` | :44 | login | self | ✓ | current pw + policy + rate limit; rotates pwfp | Enforced |
| **ALL** `/admin/*` | admin/__init__.py | **require_admin** | `is_admin` + MFA, every method | ✓ (POST) | — | Enforced (live 403 for non-admin) |
| `POST /admin/users/<id>/credit` | admin/routes.py:92 | admin | not self; re-auth (pw+TOTP); caps | ✓ | atomic debit≥0; DB write-lock | Enforced · **B-1 (Low)** on failure path |
| `POST /admin/users/<id>/lock|unlock` | :164/:177 | admin | admins not lockable | ✓ | audit | Enforced |
| `GET/POST /admin/products[/new|/<id>/edit]` | :189/:195/:215 | admin | — | ✓ | explicit fields (no mass-assign) | Enforced |
| `GET/POST /admin/coupons`, `POST /.../toggle` | :242/:268 | admin | — | ✓ | percent/max_uses bounds | Enforced |
| `GET /admin/audit` | :278 | admin | — | — | read-only | Enforced |
| `GET/POST /admin/security/totp` | :291 | admin | self | ✓ (POST only) | — | **C-1 (Low)**: state change on GET |

---

## 2. Vulnerability-class coverage

| Class | Technique | Result | Evidence |
|---|---|---|---|
| Authentication bypass | trace login/2FA/`load_user` | No | pre2fa→2fa→mfa_ok chain; pwfp session bind |
| Broken access control / BOLA | live probe as normal user | No | 403 on all `/admin/*` incl. self-credit-grant |
| IDOR | order/account ownership | No | `public_id`+`user_id`; no id-in-URL |
| Privilege escalation | role assignment paths | No | role server-set; admin only via CLI |
| Account takeover | registration/confirm chain | No | confirm needs mailbox token + password |
| Financial race condition | checkout concurrency | No | one-time token + atomic conditional updates |
| Business-logic balance change | admin credit flow | No (B-1 Low on OTP reuse) | caps + re-auth + atomic debit≥0 |
| Payment verification bypass | checkout recompute | No | server-side prices/totals; signed cart |
| Password reset weakness | — | N/A | no reset flow; change needs current pw |
| MFA / TOTP bypass | enroll/verify/state | No bypass (C-1/B-1 Low nits) | mfa_ok gated; atomic 2FA spend |
| Session fixation/invalidation | logout/pw-change | No | session_version bump; pwfp rotate |
| Information disclosure | errors/debug | No | debug off; generic errors; async mail |
| SQL injection | ORM/param paths | No | binding everywhere; `icontains autoescape` |
| Server-side authz inconsistency | method coverage | No | `before_request` all methods; POST-only writers |
| Client-field trust | cart/price/role | No | signed session; DB prices; no client role |
| Mass assignment | register/profile/product | No | explicit field lists |
| Stored/Reflected XSS | templates | No | Jinja autoescape; no `\|safe`; CSP `script-src 'self'` |
| CSRF (POST) | global protection | Enforced | `CSRFProtect`; tokens on all POST forms |
| Secrets/config | `.env`, keys | No | untracked; `validate_config` fail-closed; Fernet-sealed TOTP |
| Dependencies | pins | No known-vuln | Flask 3.1.3 / Werkzeug 3.1.9 / SQLAlchemy 2.1.9 / argon2 23.1.0 / cryptography ≥46 |
| Old vulns #1–#4 | re-verify | **Closed** | forgery (pwfp bind), debug/RCE (off), timing (dummy_verify), open-redirect (`//`+`/\`) |

---

## 3. Coverage summary

- **Routes reviewed:** 30 / 30 (100%).
- **Vulnerability classes exercised:** 20.
- **Confirmed:** A-1 (Medium), B-1 (Low), C-1 (Low).
- **Informational:** C-2, C-3.
- **High/Critical:** none.

All confirmed findings were reproduced against the running application with synthetic accounts and data; no production data was modified and no application code was changed.
