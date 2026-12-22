# SecureShop — Red Team Report (Hardened / "all-fixed" build)

**Target:** SecureShop (Flask) — `SecureShop-all-fixed`
**Scope:** authenticated + unauthenticated web app, local build at `http://127.0.0.1:5000`
**Method:** full source review of every blueprint (auth, catalog, cart, coupons, orders, account, admin) + security layer, followed by live testing against the running server.

---

## 1. Executive summary

The Blue Team's remediation is **strong**. All four previously-reported vulnerabilities are **confirmed closed**, and the new code adds several defence layers (admin 2FA, re-authentication for sensitive actions, session-to-password binding, host-header allow-list, strong CSP, per-IP+account rate limiting).

- **No High / Critical vulnerability was found** in this build.
- **3 Low-severity / logic findings** remain and are documented below (one demonstrated live).

This is the expected outcome of a mature second round: the red team confirms the fixes hold and reports the residual lower-severity issues.

---

## 2. Verification that the 4 original vulnerabilities are CLOSED

| # | Original vuln | Fix in this build | How verified |
|---|---------------|-------------------|--------------|
| 1 | **Admin session forgery** (SECRET_KEY leaked in git) | `.env` untracked + `.gitignore`; key rotated (`tools/rotate_secret.py`); `validate_config()` refuses weak/short keys; **session now carries `pwfp = HMAC(SECRET_KEY, password_hash : session_version)`** and `load_user` rejects any session whose `pwfp` ≠ `session_tag(user)`. | Code review (`app/__init__.py` `load_user`, `app/utils.py`). Even with the key, forgery needs the victim's password hash → infeasible. |
| 2 | **RCE via `debug=True`** | `run.py`: `debug = APP_DEBUG=="1" and APP_ENV!="production"` → **off by default**. | Live: `.env` has no `APP_DEBUG` → server runs with debugger disabled (no Werkzeug console). |
| 3 | **User-enumeration by timing** | `dummy_verify()` runs an Argon2 verify when the account is absent; register pads to `REGISTER_MIN_SECONDS`; emails sent on a background thread. | Code review (`app/auth/routes.py`, `app/utils.py`) + timing test: EXISTS ≈ ABSENT (~90 ms). |
| 4 | **Open redirect** (`/\evil.com`) | `_safe_next()` now rejects both `//` and `/\` prefixes and any URL with a netloc. | Live: `next=/\evil.com` and `//evil.com` both return `Location: /`. |

---

## 3. Residual findings

### F1 — Unconfirmed-account password overwrite ("newest registration wins") — **Low** — *demonstrated live*

**Where:** `app/auth/routes.py`, `register()`.

**Issue:** When an email has a pending **unconfirmed** account, a second registration for the same email **overwrites that account's `password_hash`** (and re-sends a confirmation link) instead of being rejected.

**Live proof (against the running server, test user removed afterwards):**
```
1) Victim signs up      -> account id=3  is_confirmed=0  hash=$argon2id...XZufCbK...
2) Attacker re-registers -> account id=3  is_confirmed=0  hash=$argon2id...4eDCye9...
   password hash CHANGED: True | same account id: True | still unconfirmed: True
```

**Impact:** Denial-of-registration / account squatting. An attacker who knows a target email can keep overwriting the pending account (rate-limited to 3/hour/email), invalidating the real owner's confirmation link each time so they can never complete signup. **Not** a full takeover — confirmation still requires control of the mailbox — but it is a real logic flaw that blocks a legitimate user from onboarding.

**Fix:** Do not overwrite an existing (even unconfirmed) account on re-registration. Either return the same generic "check your inbox" response without changing the stored hash, or only resend the existing confirmation link.

---

### F2 — One-time TOTP code not consumed when a privileged action is rejected — **Low**

**Where:** `app/admin/routes.py`, `adjust_credit()` + `_reauthenticate()`.

**Issue:** `_reauthenticate()` marks the TOTP code used by setting `current_user.totp_last_step = step` (uncommitted). If the credit update then fails the `store_credit + delta >= 0` guard, the code calls `db.session.rollback()`, which **also reverts the `totp_last_step` write**. The just-entered TOTP code is therefore **not** marked as used and can be replayed within its ~30–60 s validity window.

**Impact:** Weakens the one-time guarantee of the OTP for sensitive admin actions. Low severity: admin-scoped, same-user, short window.

**Fix:** Persist the consumed `totp_last_step` independently of the business transaction (e.g. commit the step before attempting the balance update, or re-apply it after rollback), so a code can never be reused even when the action is rejected.

---

### F3 — State-changing HTTP GET on TOTP setup — **Low / Informational**

**Where:** `app/admin/routes.py`, `totp_setup()`.

**Issue:** `GET /admin/security/totp` **generates and persists a new TOTP secret on every page load** (`request.method == "GET"` branch). GET should be safe/idempotent.

**Impact:** Limited — it affects only the admin's own not-yet-confirmed secret, and `SameSite=Lax` prevents a cross-site GET from carrying the session, so it is not CSRF-exploitable. Still, it churns the secret on every reload/prefetch and violates safe-method semantics.

**Fix:** Generate the pending secret only once (store it until confirmed) and regenerate it on an explicit POST action, not on GET.

---

### Configuration notes (not code bugs, worth flagging)

- **Rate-limit backend:** the in-memory limiter is per-process; with multiple workers, limits are not shared unless `REDIS_URL` is set (documented).
- **Proxy / client IP:** IP-based limits use `request.remote_addr`. Behind a reverse proxy without `TRUSTED_PROXY_COUNT`, every request appears to come from the proxy IP, so `LOGIN_MAX_PER_IP` could throttle all users at once. Set `TRUSTED_PROXY_COUNT` in that deployment.

---

## 4. Conclusion

The hardened build resists the full set of attacks that broke the previous version. The remaining findings are low-severity logic/robustness issues; **F1 is the most concrete** and is reproducible end-to-end. Recommended priority: **F1 → F2 → F3**.
