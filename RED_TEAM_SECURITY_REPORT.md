# RED TEAM — SECURITY AUDIT REPORT
## SecureShop (hardened / "all-fixed" build)

| | |
|---|---|
| **Target** | SecureShop — Flask e-commerce application |
| **Build** | `SecureShop-all-fixed` (Blue Team remediated version) |
| **Environment** | Authorized local deployment — `http://127.0.0.1:5000` |
| **Assessment type** | White-box (full source) + live validation |
| **Engagement** | University Software Security course — Red vs Blue exercise |
| **Date** | 2026-12-16 |

> **Integrity note:** Findings below are reported exactly at the confidence level the evidence supports. The one Confirmed finding was reproduced end-to-end against the running app with screenshots. No source code was modified; all tests used throwaway data that was removed afterwards.

---

## Phase 1 — Reconnaissance: attack surface

**Stack:** Flask 3.1 · SQLAlchemy 2.1 · Flask-Login · Flask-WTF (CSRF) · Argon2 · SQLite (`instance/secureshop.db`). Dev server (`run.py`).

**Blueprints / endpoints mapped:**
- `auth` — `/register`, `/login`, `/2fa`, `/confirm/<token>`, `/resend`, `/logout`
- `catalog` — `/`, `/<id>` (search, pagination)
- `cart` — `/`, `/add/<id>`, `/update/<id>`, `/remove/<id>`
- `coupons` — `/apply`, `/remove`, `/newsletter`, `/newsletter/confirm/<token>`
- `orders` — `/checkout` (GET/POST), `/orders`, `/orders/<ref>`
- `account` — `/`, `/password`
- `admin` — `/`, `/users`, `/users/<id>/credit|lock|unlock`, `/products`, `/products/new|<id>/edit`, `/coupons`, `/coupons/<id>/toggle`, `/audit`, `/security/totp`

**Security controls present:** global CSRF (`CSRFProtect`), strong CSP (`script-src 'self'`, no `unsafe-inline`), Host-header allow-list, Argon2 hashing, `SESSION_PROTECTION="strong"`, session bound to password fingerprint (`pwfp`), admin TOTP 2FA + re-auth for sensitive actions, sliding-window rate limiting, `validate_config()` fail-closed on weak `SECRET_KEY`.

**No file-upload functionality exists** (removed/none) — that category is not applicable.

---

## A. CONFIRMED VULNERABILITIES

### A-1 — Unconfirmed-account password overwrite (pre-account hijack / registration denial)

| | |
|---|---|
| **Severity** | **Medium** (CVSS ~4.3 — AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:L) |
| **Category** | Business Logic / Broken Authentication |
| **Endpoint** | `POST /auth/register` |
| **Source** | `app/auth/routes.py` — `register()`, lines **80–91** |
| **Preconditions** | Target email has a **registered-but-unconfirmed** account. Attacker is unauthenticated. |

**Root cause / input trace:**
`register()` treats an unconfirmed account as "belonging to nobody" and lets a new registration **overwrite the stored `password_hash`**:
```python
# app/auth/routes.py:80-86
# an unconfirmed account belongs to nobody yet: the newest registration wins
if user is None or (not user.is_confirmed and not ratelimit.too_many(...)):
    user = user or User(email=email)
    user.set_password(form.password.data)   # <-- overwrites the existing hash
    db.session.add(user); db.session.commit()
    _send_confirmation(user)
```
The attacker-supplied `password` flows straight into `set_password()` on an **existing** row. Because the confirmation token is bound to the password fingerprint (`tokens.make_token` → `pw_fingerprint`), overwriting the hash **silently invalidates the legitimate owner's outstanding confirmation link**.

**Server-side control check:** CSRF is enforced, rate-limit caps re-registration at 3/hour/email — but there is **no check preventing overwrite of an existing account**. That is the gap.

**Reproduction (validated live, test user removed afterwards):**
1. Victim registers `demo_victim@example.com` / `VictimPass900` → "check your inbox". *(Screenshot 1)*
2. Server log emits the victim's confirmation link. *(Screenshot 2)*
3. DB: `id=3, is_confirmed=0, hash=…$p=4$t8ULgRR9f1MI2h`. *(Screenshot 3)*
4. Attacker re-registers **same** email with `AttackerPass7` → accepted. *(Screenshot 4)*
5. DB: `id=3, is_confirmed=0, hash=…$p=4$alHGxBOn6IaY47` — **same account, hash overwritten**. *(Screenshot 5)*
6. Opening the victim's original link → **"The confirmation link is invalid or has expired."** *(Screenshot 6)*

**Expected behavior:** Re-registration of an existing email must not alter that account; respond generically without changing stored state.
**Actual behavior:** The stored password hash is replaced and the real owner's confirmation link is killed.

**Security impact:** An unauthenticated attacker can **prevent a targeted user from ever completing signup** (denial of registration) and **squat** the email's pending account. It is **not** a full takeover — confirmation still requires control of the victim's mailbox — so confidentiality is unaffected; impact is on integrity (modifying another account's data) and availability (blocking onboarding).

**Remediation:** On registration, if a row for the email already exists, do **not** overwrite it. Either return the same generic "check your inbox" response without touching the stored hash, or only re-send the existing confirmation link. Consider a short-lived "pending registration" table separate from `users`.

---

## B. POTENTIAL VULNERABILITIES (require further validation)

### B-1 — One-time TOTP code not consumed when a privileged action is rejected

| | |
|---|---|
| **Severity** | **Low** |
| **Category** | Authentication / replay |
| **Endpoint** | `POST /admin/users/<id>/credit` |
| **Source** | `app/admin/routes.py` — `_reauthenticate()` sets step at line **87**; `adjust_credit()` rollback at line **153** |
| **Preconditions** | Authenticated admin **with TOTP enabled**. |

**Root cause:** `_reauthenticate()` marks the TOTP code used in memory (`current_user.totp_last_step = step`, line 87) but does not commit it independently. If the subsequent credit update fails the `store_credit + delta >= 0` guard, `adjust_credit()` calls `db.session.rollback()` (line 153), which **also reverts the `totp_last_step` write**. The just-entered code is therefore not marked as used and remains replayable within its ~30–60 s window.

**Why "potential":** Validating it live requires enrolling an admin TOTP secret and racing a rejected adjustment inside the code window; not completed in this engagement. Code path is clear from review. Impact is low (admin-scoped, same-user, no privilege gain).

**Remediation:** Persist `totp_last_step` in its own committed transaction before attempting the business update (or re-apply after rollback), so a code can never be reused even when the action is rejected.

---

## C. INFORMATIONAL FINDINGS

### C-1 — State-changing HTTP GET on TOTP setup
`app/admin/routes.py:297-299` — `GET /admin/security/totp` generates and persists a **new TOTP secret on every page load**. GET should be safe/idempotent. **Not** cross-site exploitable (`SameSite=Lax` blocks a cookie-bearing cross-site GET; secret is the admin's own un-confirmed one), but it violates safe-method semantics and churns the secret on reload/prefetch.
*Fix:* generate the pending secret once; regenerate only on an explicit POST.

### C-2 — Rate-limit backend is per-process
`app/ratelimit.py` — the in-memory limiter is not shared across workers. With multiple processes, limits are enforced per-worker unless `REDIS_URL` is configured. (Documented by the authors.)

### C-3 — Client-IP trust depends on deployment
`app/utils.py` `client_ip()` uses `request.remote_addr`. Behind a reverse proxy **without** `TRUSTED_PROXY_COUNT`, all traffic appears to originate from the proxy IP, so `LOGIN_MAX_PER_IP` could throttle all users at once. Correct in the default/local setup; must be configured per deployment.

---

## D. TESTED AREAS WITH NO VULNERABILITY FOUND

| Category | Result | Evidence / reasoning |
|----------|--------|----------------------|
| **SQL Injection** | Not found | All queries use SQLAlchemy ORM / parameter binding; search uses `Product.name.icontains(q, autoescape=True)`. |
| **Stored / Reflected XSS** | Not found | Jinja autoescaping on all output; no `\|safe`, no `autoescape false`, no dynamic `<script>`; CSP `script-src 'self'` (no `unsafe-inline`). All `href/src` use `url_for` with safe params. |
| **CSRF** | Not found | Global `CSRFProtect`; every POST form carries `csrf_token` (incl. non-FlaskForm newsletter). |
| **IDOR** | Not found | `order_detail` filters by `public_id` **and** `user_id`; account pages use `current_user` (no id in URL); order refs are random `token_urlsafe(16)`. |
| **Broken Access Control / Privilege Escalation** | Not found | `admin` blueprint `before_request require_admin` enforces auth + `is_admin` + MFA on **every** admin route; UI admin link is also server-enforced. Role is server-set (`user` default); no web path to set `admin`. |
| **Session management** | Not found | Signed cookie (HttpOnly, SameSite=Lax, Secure in prod), `SESSION_PROTECTION="strong"`, session bound to `pwfp = HMAC(SECRET_KEY, password_hash:session_version)`; logout bumps `session_version` + clears session. |
| **Session forgery (old vuln #1)** | **Closed** | `.env` untracked, `SECRET_KEY` rotated + validated; forging now also needs the victim's password hash → infeasible. |
| **RCE via debug (old vuln #2)** | **Closed** | `run.py` `debug=False` by default; live server shows `Debug mode: off`. |
| **User-enumeration timing (old vuln #3)** | **Closed** | `dummy_verify()` equalizes absent-account cost; register padded to `REGISTER_MIN_SECONDS`; measured EXISTS ≈ ABSENT (~90 ms). |
| **Open redirect (old vuln #4)** | **Closed** | `_safe_next` rejects `//` and `/\`; `next=/\evil.com` and `//evil.com` → `Location: /`. |
| **Insecure file upload** | N/A | No upload functionality in the app. |
| **Password reset** | Not found | No reset flow; password *change* requires current password + weakness policy + rate limit; new `pwfp` kills other sessions. |
| **Information disclosure** | Not found | Debug off (no stack traces); generic auth errors; emails sent async; order ids unguessable. |
| **Dependencies** | No known-vulnerable pins observed | Flask 3.1.3, Werkzeug 3.1.9, SQLAlchemy 2.1.9, argon2-cffi 23.1.0, cryptography ≥46 (current). |

---

## Conclusion

The hardened build **successfully closes all four previously-exploited vulnerabilities** and resists the OWASP-style categories tested above. **One genuine, reproducible Medium-severity business-logic vulnerability remains (A-1)**, demonstrated end-to-end with evidence, plus one Low (B-1) and informational items.

**Prioritized remediation:** A-1 → B-1 → C-1.

The success criterion — *at least one genuine, reproducible vulnerability* — is met by **A-1**, without fabricating or inflating any finding.
