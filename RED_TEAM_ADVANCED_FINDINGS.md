# RED TEAM — ADVANCED HIGH/CRITICAL HUNT
## SecureShop (hardened build) — deep assessment

| | |
|---|---|
| **Target** | SecureShop (Flask) — `SecureShop-all-fixed` |
| **Objective** | Find any genuine **High/Critical** vulnerability missed by the previous audit |
| **Environment** | Authorized local deployment — `http://127.0.0.1:5000` |
| **Method** | White-box deep audit + live validation (synthetic users/data) |
| **Date** | 2026-12-16 |

> **Result up front:** After a deep audit of every high-impact workflow and a set of live negative tests, **no High or Critical vulnerability was found.** The strongest genuine issue remains **A-1 (Medium)**. No finding was fabricated or inflated. This explicit result is required by the brief when no High/Critical exists.

---

## Phase 1 — Attack-surface map (sensitive operations → enforcement)

| Workflow | Entry point | Server-side control that must hold | Verdict |
|----------|-------------|-------------------------------------|---------|
| Registration | `POST /auth/register` | don't overwrite existing accounts | **weak → A-1** |
| Account verification | `GET/POST /auth/confirm/<token>` | signed token bound to pw-fingerprint + password | enforced |
| Login | `POST /auth/login` | Argon2, confirmed, not locked, throttle | enforced |
| MFA enroll/verify | `/admin/security/totp`, `/auth/2fa` | password + TOTP, one-time step, atomic spend | enforced (C-1 nit) |
| Admin authorization | `admin` blueprint `before_request` | auth + `is_admin` + MFA on **every** route | **enforced (live-tested)** |
| Wallet / credit change | `POST /admin/users/<id>/credit` | admin + re-auth + caps + atomic, no self-grant | enforced (B-1 nit) |
| Checkout / payment | `POST /orders/checkout` | server recompute + one-time token + atomic debit | enforced |
| Coupon redemption | `POST /coupons/apply` + checkout | owner/one-per-user/atomic use-count | enforced |
| Order access | `GET /orders/<ref>` | filter by `public_id` **and** `user_id` | enforced |
| Session lifecycle | all | signed cookie + `pwfp` bind + version bump | enforced |
| File handling | — | no upload functionality exists | N/A |

---

## Phase 2–4 — High-impact investigation (findings)

### C. CONFIRMED MEDIUM

#### A-1 — Unconfirmed-account password overwrite
- **CVSS 4.0:** `AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:L/VA:L/SC:N/SI:N/SA:N` → **~5.1 Medium**. Justification: unauthenticated, no interaction, but impact limited to integrity/availability of a *pending* account; no confidentiality, no takeover.
- **Endpoint:** `POST /auth/register` · **Source:** `app/auth/routes.py:80-91`
- **Prerequisites:** target email has an unconfirmed account.
- **Reproduction:** register victim email → re-register same email with a new password → stored `password_hash` is overwritten (same `id`, still unconfirmed) → victim's confirmation link is invalidated. *(Validated live, 6 screenshots.)*
- **Evidence:** DB before `…$p=4$t8ULgRR9f1MI2h` → after `…$p=4$alHGxBOn6IaY47`; victim link → "The confirmation link is invalid or has expired."
- **Impact:** denial of registration / account squatting against a targeted email. **Not** account takeover (confirmation requires mailbox control).
- **Remediation:** never overwrite an existing account row on registration; respond generically or only resend the existing link.
- **Regression test:** register email X; capture hash; register X again with a different password; assert the stored hash is unchanged and the first confirmation token still validates.

### D. POTENTIAL

#### B-1 — One-time TOTP code survives a rolled-back credit adjustment
- **Severity:** Low · **Source:** `app/admin/routes.py:87,153`
- When `adjust_credit()` rejects a change (`store_credit + delta >= 0` fails) it `rollback()`s, reverting the `totp_last_step` write from `_reauthenticate()`, leaving the code replayable for its ~30–60 s window. Admin-scoped, same-user; needs live TOTP enrollment to fully demonstrate.
- **Remediation:** commit the consumed `totp_last_step` independently of the business transaction.
- **Regression test:** enroll TOTP; submit a credit change that underflows the target balance; assert the same TOTP code is rejected on the immediate retry.

### E. INFORMATIONAL
- **C-1** `app/admin/routes.py:297-299` — `GET /admin/security/totp` regenerates the TOTP secret on every load (not idempotent; not cross-site exploitable under `SameSite=Lax`).
- **C-2** `app/ratelimit.py` — in-memory limiter is per-process (set `REDIS_URL` for multi-worker).
- **C-3** `app/utils.py` `client_ip()` — behind a proxy without `TRUSTED_PROXY_COUNT`, IP limits collapse to the proxy IP.

---

## Phase 5 — Independent review: do the low findings COMBINE into High/Critical?

| Combination examined | Result |
|----------------------|--------|
| **A-1 + confirm flow → account takeover?** | **No.** Confirming still needs the token delivered to the victim's mailbox and the (now attacker-set) password. The attacker controls neither path to a *confirmed* session. Overwrite only affects unconfirmed accounts. |
| **A-1 + C-1/B-1** | **No.** Different trust zones (unauthenticated registration vs. authenticated-admin TOTP). No shared state to chain. |
| **B-1 + C-1 (TOTP weaknesses)** | **No.** Both require an already-authenticated admin; neither grants access or crosses a privilege boundary. |
| **C-3 + login throttle** | At most a **DoS in a misconfigured proxy deployment** — not privilege escalation, not High in the default/assessed setup. |
| **C-1 regeneration + CSRF** | **No.** `SameSite=Lax` blocks a cookie-bearing cross-site GET; secret is the admin's own pre-enrollment value. |

**Conclusion:** no combination produces a High/Critical impact. Two low-severity issues were not treated as automatically compounding.

---

## F. TESTED ATTACK SURFACES — NO FINDINGS (with evidence)

| Attack class | Method | Result |
|--------------|--------|--------|
| **Admin privilege escalation / BOLA** | **Live:** logged in as a normal confirmed user, requested `/admin/`, `/admin/users`, `/admin/audit`, `/admin/products/new`, `/admin/security/totp`, and `POST /admin/users/1/credit` (self-grant 1,000,000). | **All → HTTP 403.** `require_admin` enforces auth+role+MFA on every admin route. |
| **Authentication bypass** | Code trace of login/2FA/`load_user`. | No bypass: `pre2fa` set only after password; `mfa_ok` only via verified 2FA; session bound to `pwfp`. |
| **IDOR (orders)** | `order_detail` queries `public_id` **AND** `user_id`; refs are random `token_urlsafe(16)`. | No cross-user access. |
| **Race — checkout double-spend** | Code trace: `CheckoutToken` UNIQUE one-time, atomic conditional stock/credit/coupon updates, single commit. | No double-spend / oversell. |
| **Business logic — balance** | `adjust_credit` admin-only, re-auth, daily/hourly caps, no self-grant, DB write-lock before cap read. | No unauthorized balance change. |
| **Payment verification bypass** | Prices/totals recomputed server-side at checkout; cart in signed session. | No client-trusted price/total. |
| **Mass assignment** | register (email/pw), profile (3 fields), product (explicit fields). | No client-set role/credit/price. |
| **SQL injection** | ORM/param binding everywhere; search `icontains(autoescape=True)`. | None found. |
| **Stored/Reflected XSS** | Jinja autoescape; no `\|safe`/`autoescape false`/dynamic `<script>`; CSP `script-src 'self'`. | None found. |
| **CSRF** | Global `CSRFProtect`; all POST forms carry `csrf_token`. | Enforced. |
| **Session fixation / invalidation** | Signed cookie, `SESSION_PROTECTION="strong"`, logout bumps `session_version` → all sessions die; password change rotates `pwfp`. | No failure. |
| **Password reset tokens** | No reset flow; change requires current password + policy. | N/A / enforced. |
| **Secrets / config** | `.env` untracked; `SECRET_KEY` validated fail-closed; TOTP secret sealed with Fernet. | None found. |
| **Dependencies** | Flask 3.1.3, Werkzeug 3.1.9, SQLAlchemy 2.1.9, argon2-cffi 23.1.0, cryptography ≥46. | No known-vulnerable pins observed. |
| **Debug/RCE, session forgery, timing, open-redirect (old 4)** | Re-verified. | All closed. |

---

## Final verdict

| Bucket | Count |
|--------|-------|
| A. Confirmed Critical | **0** |
| B. Confirmed High | **0** |
| C. Confirmed Medium | **1** (A-1) |
| D. Potential | **1** (B-1) |
| E. Informational | **3** (C-1/2/3) |
| F. Tested, no finding | 15 surfaces |

**No High or Critical vulnerability exists in this build.** The application correctly enforces authentication, authorization, payment integrity, and session security on the server side. The one genuine residual issue is **A-1 (Medium)**, reproducible with evidence. Remediation priority: **A-1 → B-1 → C-1**.
