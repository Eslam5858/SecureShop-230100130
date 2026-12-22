# RED TEAM — INDEPENDENT SOURCE-CODE SECURITY REVIEW
## SecureShop (hardened build)

| | |
|---|---|
| **Target** | SecureShop (Flask) — `http://127.0.0.1:5000` (authorized local) |
| **Goal** | Independently prove/disprove security boundaries assumed safe; prioritize financial, cross-user, and privilege-escalation impact |
| **Method** | White-box data-flow + authorization tracing, concurrency analysis, live validation with synthetic accounts |
| **Date** | 2026-12-16 |

> **Bottom line (evidence-based):** No **High or Critical** vulnerability was demonstrated. The sensitive financial and authorization boundaries are enforced **during** the critical DB writes (atomic conditional `UPDATE`s), confirmed by source tracing **and** live tests. Confirmed findings remain **A-1 (Medium)**, **B-1 (Low)**, **C-1 (Low)**. No severity inflated; no code modified.

---

## 1. Route & HTTP-method inventory (from registered blueprints)

| Prefix | Routes (method) |
|---|---|
| `/auth` | register (GET/POST), login (GET/POST), 2fa (GET/POST), confirm/<token> (GET/POST), resend (GET/POST), logout (POST) |
| `/products` | `/` (GET), `/<int:id>` (GET) |
| `/cart` | `/` (GET), add/<int:id> (POST), update/<int:id> (POST), remove/<int:id> (POST) |
| `/coupons` | apply (POST), remove (POST), newsletter (POST), newsletter/confirm/<token> (GET/POST) |
| *(root)* | `/` (GET), checkout (GET/POST), orders (GET), orders/<ref> (GET) |
| `/account` | `/` (GET/POST), password (GET/POST) |
| `/admin` | `/` , users, users/<id>/credit (POST), users/<id>/lock (POST), users/<id>/unlock (POST), products, products/new (GET/POST), products/<id>/edit (GET/POST), coupons (GET/POST), coupons/<id>/toggle (POST), audit, security/totp (GET/POST) |

Every `/admin/*` route is mediated by `require_admin` (`app/admin/__init__.py`, `before_request`, all methods). State-changing routes are POST-only → GET returns 405.

---

## 2. Focus area 1+4 — user input → DB writes & financial operations (concurrency)

**Trace — purchase (`orders/routes.py place_order`, lines 35–131):**
User input = `token` (form) + session `cart`/`coupon`. Prices/discounts are **recomputed server-side** (`cart_summary` → `cart_lines`, prices from DB; `validate_coupon` re-checked). The critical writes are **atomic conditional `UPDATE`s** — the guard is enforced *during* the write, not before:
- stock: `UPDATE products … WHERE id=? AND is_active AND stock>=qty` (:60-69)
- coupon: `UPDATE coupons … WHERE id=? AND is_active AND used_count<max_uses` (:73-82)
- payment: `UPDATE users SET store_credit=store_credit-final WHERE id=me AND store_credit>=final` (:95-101)
- replay guard: `CheckoutToken(token)` **UNIQUE** inserted+flushed in the same transaction (:58-60); one `commit()` (all-or-nothing).

**Trust-boundary conclusion:** a client cannot set prices, totals, or quantities (cart is in the signed session; qty clamped 1–10 in `parse_qty`). No user-facing path **increases** `store_credit` (orders only subtract; there is no refund/deposit route). No double-spend: the conditional debit + UNIQUE token are atomic; on SQLite all writes serialize.

**Live test — checkout replay / double-spend:** buyer credit 500 EGP, 1× Wireless Mouse (299 EGP):
```
attempt #1              -> Order placed successfully   | credit 500 -> 201 EGP
attempt #2 (same token) -> Checkout session expired     | credit stays 201 EGP
```
→ **SAFE. No financial race / replay.**

**Admin credit (`admin/routes.py adjust_credit`, :92-162):** `amount` bounded (±`MAX_PER_REQUEST`), target ≠ self (:100-102), per-day/hour caps read **after** taking a DB write-lock on the admin row (:118-125, serializes concurrent same-admin requests), debit `WHERE store_credit+delta>=0` (:147-152). Re-auth (password+TOTP) required. *(One-time-code reuse on the rollback path = **B-1 Low**, see §6.)*

---

## 3. Focus area 2+3 — authorization from entry → sensitive write

| Sensitive op | Entry guard | Ownership enforced **at the write** | Result |
|---|---|---|---|
| Admin actions | `require_admin` (auth+`is_admin`+MFA, all methods) | `WHERE id=<url id>`; self-exclusions for credit/lock | Enforced |
| Order view | `@login_required` | `Order.query.filter_by(public_id=ref, user_id=current_user.id)` (:147) | No IDOR |
| Profile/password | `@login_required` | `current_user` only; no id in URL | No IDOR |
| Checkout/credit debit | `@login_required` | `WHERE id=current_user.id …` | Enforced |

No ownership check is performed only "before" a write and then trusted; the owning/guard predicate is part of every critical `UPDATE`'s `WHERE`.

**Live test — can a low-privilege user touch admin/other-user operations?** Normal confirmed user, authenticated:
```
GET /admin/ /admin/users /admin/audit /admin/products/new /admin/security/totp -> 403 (all)
POST /admin/users/1/credit  (self-grant 1,000,000)                              -> 403
```
→ **No privilege escalation, no cross-user write.**

---

## 4. Focus area 5 — authentication / MFA state transitions, stale sessions

- **Partial auth (`pre2fa`)**: set only after a correct password (`login`, :138-145); `two_factor` re-checks `uid`, password-fingerprint match, age ≤300 s, `totp_enabled`, not locked (:149-158). Signed cookie → not client-forgeable. No way to obtain `pre2fa` for an account whose password you don't know.
- **`mfa_ok`**: set only in `_finish_login` (reached for TOTP users **only** after a verified `/auth/2fa`), and in `totp_setup` after a verified enrollment. `require_admin` enforces it for enrolled admins; un-enrolled admins are confined to `totp_setup`. **No MFA bypass found.**
- **Stale sessions**: `load_user` (`app/__init__.py`) rejects any cookie whose `pwfp` ≠ `session_tag(user)` = `HMAC(SECRET_KEY, password_hash:session_version)`. Logout bumps `session_version` (kills all sessions); password change rotates `pwfp` (kills others, keeps current). **No stale-session reuse.**
- **2FA code single-use (login path)**: atomic `UPDATE users SET totp_last_step=step WHERE id=? AND (totp_last_step IS NULL OR totp_last_step<step)` (`auth/routes.py two_factor`). Correct. *(The admin re-auth path has the B-1 rollback gap — §6.)*

---

## 5. Focus area 6 — registration / confirmation cross-account state

- **Token binding** (`auth/tokens.py`): confirmation token = `{uid, ph=pw_fingerprint(hash)}`, signed. `confirm` loads the user **by the token's uid** and requires `ph` to match the current hash **and** the password (:189-211). No cross-account confusion (uid is bound; forging needs `SECRET_KEY`).
- **Known issue — A-1 (Medium)**: `register` overwrites the `password_hash` of an **unconfirmed** account (`auth/routes.py:80-91`). Impact = denial of registration / squatting, **not** takeover (confirmation needs the mailbox). See the dedicated reports; unchanged here.
- **Coupon ownership** (`coupons/service.py validate_coupon`): `owner_email` must equal `user.email` (both normalized lowercase); per-user `CouponRedemption` UNIQUE; newsletter dedupes by `canonical_email`. A user cannot redeem another mailbox's coupon, nor farm multiple coupons for one mailbox.

---

## 6. Confirmed findings (carried + re-validated)

| ID | Title | Severity | File:line | Crosses trust boundary? | Evidence |
|----|-------|----------|-----------|--------------------------|----------|
| **A-1** | Unconfirmed-account password overwrite | **Medium** (CVSS ~5.1: `AV:N/AC:L/PR:N/UI:N` · I/A:L) | `auth/routes.py:80-91` | Yes (unauth → victim's pending account) | live, 6 screenshots |
| **B-1** | One-time TOTP reusable after rolled-back credit adjust | **Low** (CVSS ~2: `PR:H`, I:L) | `admin/routes.py:85-87,151-153` | No (admin, same-user) | live: same code → fail then "Credit updated" |
| **C-1** | State-changing GET / CSRF on TOTP setup (triggerable via SameSite=Lax top-level nav) | **Low** (CVSS ~3.1: `PR:N/UI:P`, A:L) | `admin/routes.py:297-299` | Yes (unauth lure → admin enrollment DoS) | live: GET regenerates secret, no CSRF token |

**Regression tests:** A-1 — re-register must not alter an existing hash. B-1 — a code used on a failed adjust must be rejected on retry. C-1 — two sequential GETs return the same secret; secret changes only on a CSRF-protected POST.

---

## 7. Boundaries independently proven safe (no finding)

| Boundary | Verdict | Basis |
|---|---|---|
| Financial double-spend / replay | Safe | atomic conditional debit + UNIQUE checkout token; **live** |
| Privilege escalation / BOLA | Safe | `require_admin` all methods; **live 403** |
| Cross-user data access (orders) | Safe | `public_id`+`user_id` filter; random refs |
| Coupon concurrency / farming | Safe | atomic use-count + UNIQUE(coupon,user) + canonical dedupe |
| MFA bypass / partial-auth escalation | Safe | `mfa_ok` only via verified 2FA; signed `pre2fa` |
| Stale-session reuse | Safe | `pwfp`/`session_version` binding |
| Client-controlled price/qty/role | Safe | signed-session cart; DB prices; server-set role |
| Mass assignment | Safe | explicit field lists (register/profile/product) |
| SQLi / XSS / CSRF(POST) | Safe | ORM binding; Jinja autoescape + CSP; global `CSRFProtect` |
| Old vulns #1–4 | Closed | re-verified |

---

## Conclusion

Tracing every user-controlled value to its database write and every authorization decision to the final sensitive operation, the financial, cross-user, and privilege boundaries are enforced atomically and were **not** crossed in live testing. **No High or Critical vulnerability is demonstrated.** The honest, evidence-supported result is: **1 Medium (A-1) + 2 Low (B-1, C-1)**, remediation priority **A-1 → B-1 → C-1**.
