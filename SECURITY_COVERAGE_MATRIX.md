# SecureShop — Security Coverage Matrix

**Course:** CET431 Software Security · Fall 2026
**Scope:** The SecureShop Flask e-commerce application (authorized local/staging testing only).

This matrix has one row per security topic taught in the course. For each topic it states: the **attack scenario** in SecureShop, the **root cause** in a naive implementation, the **defense** actually built into this application, **where it lives in the code**, and the **evidence** that the attack fails.

> Test accounts: `student1@gmail.com` (user) · `admin@gmail.com` (admin). All testing is performed against `http://127.0.0.1:5000`.

---

## 1. Injection

| # | Topic | Attack scenario in SecureShop | Root cause (naive) | Defense implemented | Code location | Evidence |
|---|-------|-------------------------------|--------------------|---------------------|---------------|----------|
| 1.1 | **SQL Injection** | Enter `' OR '1'='1`, a `UNION SELECT`, or a single quote in the product **search** box (`/products/?q=`), the login email, or a coupon code. | String-concatenated SQL built from user input. | All queries use the **SQLAlchemy ORM** with bound parameters; search uses `icontains(..., autoescape=True)`. No raw SQL is built from user input. | `app/catalog/routes.py:17-26`, `app/coupons/service.py`, `app/auth/routes.py` | Injection strings are treated as literal search text → "No products found"; login/coupon reject them as invalid. No DB error, no data leak. |
| 1.2 | **OS Command / Code Injection** | Attempt to reach any `os.system` / `eval` / template-injection sink via form fields (`{{7*7}}`, `$(...)`). | Passing user input to a shell or `eval`. | No user input reaches a shell or `eval`; templates are data-only. | whole app (no such sink) | `{{7*7}}` renders literally; no command executes. |

## 2. Cross-Site Scripting (XSS)

| # | Topic | Attack scenario | Root cause | Defense | Code location | Evidence |
|---|-------|-----------------|-----------|---------|---------------|----------|
| 2.1 | **Reflected XSS** | `<script>alert(1)</script>` in the search box, reflected into the results page. | Unescaped output. | **Jinja2 autoescaping** (on by default) + a strict **Content-Security-Policy** (`script-src 'self'`, `object-src 'none'`, `base-uri 'none'`). | `app/security.py:6-16,30`; all templates | Payload is HTML-encoded and shown as text; even if injected, inline scripts are blocked by CSP. |
| 2.2 | **Stored XSS** | Store `<img src=x onerror=...>` in profile **full name / address**; triggers when the admin or user views it. | Unescaped stored data on render. | Autoescaping on every render + CSP; stored values are escaped where displayed. | `app/account/routes.py`, templates, `app/security.py:6-16` | Stored markup is shown as literal text; no script runs. |
| 2.3 | **Clickjacking** | Frame SecureShop in a hostile page to trick clicks. | No frame controls. | `X-Frame-Options: DENY` + CSP `frame-ancestors 'none'`. | `app/security.py:16,32` | Page refuses to load in an `<iframe>`. |

## 3. Cross-Site Request Forgery (CSRF)

| # | Topic | Attack scenario | Root cause | Defense | Code location | Evidence |
|---|-------|-----------------|-----------|---------|---------------|----------|
| 3.1 | **CSRF** | A hostile page auto-submits a POST (add-to-cart, change password, admin credit) using the victim's cookies. | State-changing requests accept no anti-CSRF token. | **Flask-WTF `CSRFProtect`** applied app-wide; every form carries a `csrf_token`. `SameSite=Lax` cookies add defense in depth. | `app/extensions.py:3,7`; `app/__init__.py:27`; `app/config.py:43` | A POST without a valid token returns **400 Bad Request**. |

## 4. Authentication

| # | Topic | Attack scenario | Root cause | Defense | Code location | Evidence |
|---|-------|-----------------|-----------|---------|---------------|----------|
| 4.1 | **Credential brute force** | Rapidly guess passwords on `/auth/login`. | No throttling / lockout. | Per-IP and per-account **rate limiting + lockout**; uniform error message. | `app/auth/routes.py:105-130`; `app/ratelimit.py` | After the threshold, requests return **429 Too Many Requests**. |
| 4.2 | **Weak password storage** | Steal the DB and crack hashes. | Plaintext/MD5/SHA passwords. | **Argon2id** hashing (`argon2-cffi`). | `app/models.py:10,46-51` | Stored hashes are `$argon2id$...`, salted and slow. |
| 4.3 | **Username enumeration (timing)** | Measure login response time to tell real from fake emails. | Password verified only when the user exists → fast "absent" vs slow "present". | A **dummy Argon2 verification** runs for unknown emails, equalizing time; uniform message. | `app/utils.py:8-19`; `app/auth/routes.py:115-130` | `timing.py`: EXISTS ≈ ABSENT (gap eliminated). |
| 4.4 | **Multi-factor (TOTP) & replay** | Reuse / bypass an admin's 2FA code. | Code accepted twice; MFA not enforced. | **TOTP** (HMAC-SHA1, 30s, ±1 window) with an **atomic "spend"** (conditional `UPDATE totp_last_step`), enforced on every admin route. | `app/totp.py`; `app/auth/routes.py:146-182`; `app/admin/__init__.py:8-26` | A used code is rejected on reuse; admin routes 403 without `mfa_ok`. |
| 4.5 | **Account confirmation bypass** | Log in without confirming the email. | Confirmation not enforced. | Login requires `is_confirmed`; confirmation token is bound to the password fingerprint; GET never changes state. | `app/auth/routes.py:122-126,186-211` | Unconfirmed login is rejected with the generic error. |

## 5. Session Management

| # | Topic | Attack scenario | Root cause | Defense | Code location | Evidence |
|---|-------|-----------------|-----------|---------|---------------|----------|
| 5.1 | **Session forgery / hijacking** | Forge or steal a `session` cookie to become the admin. | Cookie signed with a leaked/weak `SECRET_KEY`; no binding to the account. | Strong mandatory `SECRET_KEY` (startup refuses a weak one); session **bound to `pwfp = HMAC(SECRET_KEY, password_hash + session_version)`**; Flask-Login `SESSION_PROTECTION="strong"`. | `app/config.py:35,82-95`; `app/utils.py:26-41`; `app/auth/routes.py:45-57` | A forged cookie fails `pwfp` check → 302 to login. |
| 5.2 | **Session invalidation on logout / password change** | Reuse an old session after logout or password change. | Server keeps honoring old sessions. | Logout increments `session_version`; password change rewrites `pwfp`; both kill all other sessions. | `app/auth/routes.py:233-240`; `app/account/routes.py:` password view | Old cookie no longer validates after logout/change. |
| 5.3 | **Insecure cookie flags** | Read/steal cookies over the wire or via JS. | Missing HttpOnly/Secure/SameSite. | `HttpOnly`, `SameSite=Lax`, `Secure` (in production), `__Host-` prefix in production. | `app/config.py:41-44` | DevTools shows HttpOnly + SameSite set. |

## 6. Access Control

| # | Topic | Attack scenario | Root cause | Defense | Code location | Evidence |
|---|-------|-----------------|-----------|---------|---------------|----------|
| 6.1 | **Broken access control / forced browsing** | A normal user opens `/admin/...` directly. | No server-side role check. | `require_admin` runs **before every** admin route (complete mediation): auth + admin role + MFA. | `app/admin/__init__.py:7-26` | Non-admin → 403; unauthenticated → login. |
| 6.2 | **IDOR (order ownership)** | Change the order ref in `/orders/<ref>` to read another user's order. | Object fetched by id with no owner check. | Orders use a **random `public_id` (`secrets.token_urlsafe(16)`)** *and* are filtered by `user_id`. | `app/orders/routes.py:` `order_detail`; `app/models.py:118-127` | Another user's ref → 404. |
| 6.3 | **Privilege escalation / mass assignment** | Add `role=admin` or `store_credit=999` to a profile/product POST. | Model populated directly from the form. | Fields are assigned **explicitly**; no bulk `**form`; role/credit are never user-settable. | `app/admin/routes.py:` `product_edit`; `app/account/routes.py` | Extra fields are ignored; role/credit unchanged. |

## 7. Business Logic

| # | Topic | Attack scenario | Root cause | Defense | Code location | Evidence |
|---|-------|-----------------|-----------|---------|---------------|----------|
| 7.1 | **Price / quantity manipulation** | Send negative, zero, huge, or non-numeric quantities; tamper with prices. | Trusting client-supplied price/qty. | Prices come from the **DB only**; quantity is validated to 1–10 and against stock. | `app/cart/routes.py:` `parse_qty`, `cart_lines` | Invalid qty rejected; totals computed server-side. |
| 7.2 | **Coupon abuse / double redemption** | Reuse a one-time coupon, or use someone else's. | No redemption/ownership tracking. | Atomic `used_count` increment + **UNIQUE (coupon,user)** redemption row + owner-email check. | `app/orders/routes.py:` coupon block; `app/coupons/service.py` | Second redemption fails; foreign coupon rejected. |
| 7.3 | **Payment bypass / overspend** | Buy without enough store credit; drive balance negative. | Non-atomic balance check. | **Atomic conditional debit** (`WHERE store_credit >= final`); negative balance impossible. | `app/orders/routes.py:` payment step | Over-spend → order rolled back, "Insufficient credit". |
| 7.4 | **Checkout replay / double-submit (race)** | Resubmit the checkout to buy twice / oversell stock. | No idempotency; non-atomic stock. | **One-time checkout token** (`UNIQUE(token)`) + atomic conditional stock decrement. | `app/orders/routes.py:` `place_order` | Replay fails on the unique token; no oversell. |

## 8. Security Misconfiguration

| # | Topic | Attack scenario | Root cause | Defense | Code location | Evidence |
|---|-------|-----------------|-----------|---------|---------------|----------|
| 8.1 | **Debug mode / RCE** | Trigger an error to open the Werkzeug debugger console and run code. | `debug=True` in a reachable deployment. | `debug=False` by default; enabled only via `APP_DEBUG=1` and never in production. | `run.py` | Errors return a generic 500; no console. |
| 8.2 | **Verbose errors / info disclosure** | Read stack traces, file paths, source. | Framework error pages exposed. | Generic error handling; no debugger in normal mode. | `run.py`, `app/security.py` | 500 page shows no internals. |
| 8.3 | **Host header injection** | Spoof the `Host` header to poison links. | App trusts `Host`. | **Host allow-list** (`127.0.0.1`, `localhost`, configured public host). | `app/security.py:24-26` | Unknown Host → 400. |
| 8.4 | **Missing security headers** | No CSP/nosniff/referrer controls. | Headers not set. | CSP, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, `COOP`, HSTS (HTTPS). | `app/security.py:28-40` | Response headers present on every page. |

## 9. Sensitive Data & Cryptography

| # | Topic | Attack scenario | Root cause | Defense | Code location | Evidence |
|---|-------|-----------------|-----------|---------|---------------|----------|
| 9.1 | **Hardcoded secrets / key leakage** | Recover `SECRET_KEY` from the repo and forge sessions. | Secret committed to git. | Secret loaded from env; **startup refuses to run** with a missing/weak key; `.env` git-ignored; TOTP secret stored encrypted. | `app/config.py:35,82-91`; `.gitignore` | App won't boot without a strong key; `.env` not tracked. |
| 9.2 | **Predictable tokens** | Guess order refs, coupon codes, confirmation tokens. | Sequential/weak randomness. | `secrets.token_urlsafe` for order refs & coupons; signed, time-limited `itsdangerous` tokens for confirmation/newsletter. | `app/models.py:118-119`; `app/auth/tokens.py`; `app/coupons/routes.py` | Tokens are 128-bit random / signed; not guessable. |

## 10. Other Client-Side / Redirect

| # | Topic | Attack scenario | Root cause | Defense | Code location | Evidence |
|---|-------|-----------------|-----------|---------|---------------|----------|
| 10.1 | **Open redirect** | `?next=//evil.com` after login → phishing. | `next` not validated. | `_safe_next` allows only relative paths; blocks `//` and `/\` and any `netloc`. | `app/auth/routes.py:27-31` | `//evil.com` and `/\evil.com` → `Location: /`. |

---

## Topics not applicable to SecureShop (documented for completeness)

| Topic | Why N/A |
|-------|---------|
| Insecure File Upload / Path Traversal | SecureShop has no file-upload feature. |
| XXE / SSRF | No XML parsing and no server-side URL fetching of user input. |
| JWT/OAuth/SAML flaws | Authentication uses signed session cookies, not JWT/OAuth/SAML. |
| NoSQL / LDAP injection | Only a relational DB (SQLite via SQLAlchemy) is used. |

---

## Residual findings (open, tracked)

These were found by the Red Team on the hardened build and are documented in the Red Team Penetration Test Report:

| ID | Finding | Severity |
|----|---------|----------|
| A-1 | Unconfirmed-account password overwrite ("newest registration wins") | Medium |
| B-1 | TOTP replay after transaction rollback | Low |
| C-1 | State-changing GET regenerates TOTP secret | Low |

*Prepared by the Red Team. All evidence is reproducible on the local deployment.*
