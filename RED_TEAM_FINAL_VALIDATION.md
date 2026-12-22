# RED TEAM — FINAL INDEPENDENT VALIDATION
## SecureShop (hardened build)

| | |
|---|---|
| **Target** | SecureShop (Flask) — `http://127.0.0.1:5000` (authorized local) |
| **Task** | Independently verify `RED_TEAM_ADVANCED_FINDINGS.md` against source + live behavior |
| **Method** | Source trace + live validation with synthetic admin/user accounts |
| **Date** | 2026-12-16 |

> **Headline:** Two findings previously labelled *Informational* (C-1) and *Potential* (B-1) are now **Confirmed (Low)** with live evidence. The prior report's claim that C-1 was "not cross-site exploitable under SameSite=Lax" was **inaccurate** and is corrected here. Still **no High/Critical** vulnerability exists; severities are not inflated.

---

## Priority 1 — `GET /admin/security/totp` (state-changing GET / CSRF)

### Code path
`app/admin/routes.py` — `totp_setup()`:
```python
293  if current_user.totp_enabled:
294      return render_template(... enabled=True ...)   # enrolled admin: early return, NO change
...
297  if request.method == "GET" or not current_user.totp_secret:
298      # a fresh secret each time the page is opened until it is confirmed
299      current_user.totp_secret = totp.new_secret()   # <-- state change on GET
     db.session.commit()
```
Authorization before it (`app/admin/__init__.py` `require_admin`): requires authenticated + `is_admin`; an admin **without** TOTP is allowed to reach exactly this endpoint (all other admin routes redirect here). CSRF protection (`CSRFProtect`) only validates POST/PUT/PATCH/DELETE — **GET is not checked**.

### Live evidence
Synthetic admin, `totp_enabled=0`, two consecutive GETs:
```
GET #1 -> HTTP 200, stored secret = YY72NVCSCEXJSERRQAP7IIGHBVULMEEU
GET #2 -> HTTP 200, stored secret = HCQ5TCSHAXF5OT7K3VHR2AYVHY6JFBJK
secret CHANGED by a plain GET (no CSRF token): True
```
With `totp_enabled=1`, `totp_setup()` returns at line 293–294 → **no regeneration** (prior enrollment is unaffected by reloads).

### SameSite=Lax analysis (corrected)
`SESSION_COOKIE_SAMESITE="Lax"`. Lax **does** send the session cookie on **top-level cross-site GET navigations** (a link the victim clicks, `window.location`, `window.open`, a top-level `<form method=GET>`). It is only blocked for cross-site **sub-resource** requests (img/script/iframe/`fetch`). Therefore an attacker page can cause the victim admin's browser to perform `GET http://127.0.0.1:5000/admin/security/totp` **with the admin's cookie**, executing the state change without a CSRF token. (CSP `frame-ancestors 'none'` blocks framing but not top-level navigation.)

### Verdict: **Confirmed — CSRF (state-changing GET) — Low**
- **CVSS 4.0:** `AV:N/AC:L/AT:N/PR:N/UI:P/VC:N/VI:N/VA:L/SC:N/SI:N/SA:N` → **~3.1 Low**.
- **Preconditions:** victim is a logged-in admin **in the pre-enrollment window** (TOTP not yet enabled) and is lured to attacker content that triggers a top-level navigation.
- **Impact:** regenerates the admin's pending TOTP secret, invalidating the authenticator they just scanned → **denial of MFA enrollment**; because `require_admin` forces enrollment before any admin action, repeated triggering can **keep the admin locked out of the admin panel**. The attacker does **not** learn or control the new secret → **no account takeover, no privilege gain**.
- **Reproduction:** log in as an un-enrolled admin; open the setup page (scan QR = secret S1); from another origin trigger a top-level navigation to `/admin/security/totp`; the stored secret becomes S2; the admin's code for S1 is now rejected.
- **Remediation:** generate the pending secret once (persist until confirmed) and only (re)generate on an explicit POST with CSRF. Never mutate state on GET.
- **Regression test:** two sequential `GET /admin/security/totp` as an un-enrolled admin must return the **same** secret; a secret change must require a POST carrying a valid CSRF token.

---

## Priority 2 — TOTP transaction atomicity (B-1)

### Code path
`app/admin/routes.py` — `_reauthenticate()` marks the code used in memory:
```python
85  step = totp.verify(current_user.totp_secret, request.form.get("totp",""), current_user.totp_last_step)
86  if step is None: return "Authenticator code is invalid."
87  current_user.totp_last_step = step        # uncommitted
```
`adjust_credit()` then, on a rejected debit:
```python
151  res = db.session.execute(update(User).where(User.id==user.id, User.store_credit+delta>=0)...)
152  if res.rowcount != 1:
153      db.session.rollback()                # <-- also reverts totp_last_step from line 87
154      flash("Balance cannot go below zero.")
```
The step is never committed on the failure path, so `totp_last_step` in the DB is unchanged → the same code still satisfies `matched > last_used_step` on the next request. (Note: the normal 2FA login path in `auth/routes.py two_factor()` spends the step atomically and is **not** affected.)

### Live evidence (synthetic admin with known TOTP, target balance = 0)
```
admin logged in with 2FA: True
using one fresh TOTP code C1 for BOTH attempts
  attempt #1 (deduct 50, underflow)  -> Balance cannot go below zero   (rollback)
  attempt #2 (add 50, SAME code C1)  -> Credit updated                 (code reused!)
VERDICT: B-1 CONFIRMED — the TOTP code was reused after a rolled-back transaction.
```

### Verdict: **Confirmed — one-time-code bypass on failure path — Low**
- **CVSS 4.0:** `AV:N/AC:L/AT:P/PR:H/UI:N/VC:N/VI:L/VA:N/SC:N/SI:N/SA:N` → **~2 Low**.
- **Preconditions:** an authenticated admin with TOTP; a credit action that fails the balance guard; the code is reused within its ~30–60 s window. Real-world abuse needs a captured code + password (contrived).
- **Impact:** weakens the one-time guarantee of the re-auth OTP for admin credit actions; **no privilege escalation**.
- **Safe transaction design:** persist the consumed step in its own committed unit before the business update (e.g. `UPDATE users SET totp_last_step=:step WHERE id=:id AND (totp_last_step IS NULL OR totp_last_step<:step)`, commit, verify rowcount), then run the balance change in a separate transaction; a rollback of the business change must not revert the spent step.
- **Regression test:** with TOTP enrolled, submit a credit change that underflows the balance using code C; assert an immediate retry with C returns "Authenticator code is invalid."

---

## Priority 3 — attack-surface re-verification (summary; full matrix in `RED_TEAM_FINAL_COVERAGE.md`)

- **Authorization across HTTP methods:** every `admin` route passes through `require_admin` (`before_request`, all methods); state-changing routes are POST-only (GET → 405). **Live:** a normal confirmed user received **HTTP 403** on `/admin/`, `/admin/users`, `/admin/audit`, `/admin/products/new`, `/admin/security/totp`, and `POST /admin/users/1/credit` (self-grant 1,000,000).
- **Account ownership:** `orders.order_detail` filters by `public_id` **and** `user_id`; account pages use `current_user` (no id in URL). No IDOR.
- **MFA state transitions:** `mfa_ok` is set only in `_finish_login` (reached for TOTP users only after a verified `/auth/2fa`); `require_admin` enforces `mfa_ok` for enrolled admins and forces enrollment otherwise. No bypass found.
- **Checkout/coupon concurrency:** one-time `CheckoutToken` (UNIQUE), atomic conditional stock/credit/coupon updates, single commit; `CouponRedemption` UNIQUE(coupon,user). No double-spend/oversell.
- **Session invalidation:** logout increments `session_version` and clears the session; `load_user` rejects any cookie whose `pwfp` ≠ `session_tag(user)`; password change rotates `pwfp`. No stale-session reuse.
- **Registration/confirmation:** confirmed as **A-1 (Medium)** in the prior report (unconfirmed-account overwrite); unchanged here.

---

## Consolidated result

| Bucket | Findings |
|--------|----------|
| **Confirmed Critical** | none |
| **Confirmed High** | none |
| **Confirmed Medium** | **A-1** — unconfirmed-account password overwrite |
| **Confirmed Low** | **B-1** — TOTP replay after rolled-back credit adjust · **C-1** — state-changing GET / CSRF on TOTP setup |
| **Informational** | C-2 (per-process limiter) · C-3 (proxy IP trust) |
| **Tested, no finding** | auth bypass, IDOR, privesc (live 403), checkout race, payment bypass, mass assignment, SQLi, XSS, CSRF (POST), session fixation, secrets, dependencies |

**The evidence supports no High or Critical vulnerability.** Confirmed issues: one Medium (A-1) and two Low (B-1, C-1), each reproduced with synthetic data. Remediation priority: **A-1 → B-1 → C-1**.
