# SecureShop — Attack Evidence Report

**Course:** CET431 Software Security · Fall 2026
**Target:** SecureShop — `http://127.0.0.1:5000` (authorized local testing)
**Purpose:** Demonstrate that every attack taught in the course **fails** against the hardened application. Each row lists the attack attempted, the exact action/request, the observed result, and the verdict.

> Legend — **SAFE**: attack blocked/neutralized. **N/A**: feature not present in SecureShop.

---

## A. Injection

| Attack | Action / request | Observed result | Verdict |
|--------|------------------|-----------------|---------|
| SQL injection (search) | `GET /products/?q=' OR '1'='1` | Treated as literal text → "No products found". No DB error. | ✅ SAFE |
| SQL injection (UNION) | `GET /products/?q=' UNION SELECT ... FROM users--` | No rows / no data leak. | ✅ SAFE |
| SQL injection (login) | email = `admin@gmail.com'--` | Generic "Invalid email or password". | ✅ SAFE |
| SSTI | search / profile = `{{7*7}}` | Rendered literally as `{{7*7}}`. | ✅ SAFE |
| OS command injection | shell metacharacters in fields | No command executed. | ✅ SAFE |

## B. Cross-Site Scripting

| Attack | Action | Observed result | Verdict |
|--------|--------|-----------------|---------|
| Reflected XSS | `q=<script>alert(1)</script>` | HTML-encoded in output; CSP `script-src 'self'` blocks inline JS. | ✅ SAFE |
| Stored XSS | profile full name = `<img src=x onerror=alert(1)>` | Shown as literal text on render. | ✅ SAFE |
| Clickjacking | load site in `<iframe>` | Blocked by `X-Frame-Options: DENY` + CSP `frame-ancestors 'none'`. | ✅ SAFE |

## C. CSRF

| Attack | Action | Observed result | Verdict |
|--------|--------|-----------------|---------|
| CSRF (state change) | POST (add-to-cart / change password / admin credit) without `csrf_token` | **400 Bad Request**. | ✅ SAFE |
| Cross-site cookie use | forged cross-site POST | `SameSite=Lax` prevents cookie being sent. | ✅ SAFE |

## D. Authentication & Session

| Attack | Action | Observed result | Verdict |
|--------|--------|-----------------|---------|
| Brute force | repeated bad logins | **429 Too Many Requests** after threshold. | ✅ SAFE |
| Timing enumeration | `python timing.py` | EXISTS ≈ ABSENT (~90 ms each) — gap eliminated. | ✅ SAFE |
| Session forgery | inject forged `session` cookie | 302 → `/auth/login` (`pwfp` mismatch). | ✅ SAFE |
| Session reuse after logout | reuse old cookie post-logout | Rejected (`session_version` bumped). | ✅ SAFE |
| Weak password storage | inspect DB | `$argon2id$...` salted hashes. | ✅ SAFE |
| Confirmation bypass | login while unconfirmed | Rejected with generic error. | ✅ SAFE |
| TOTP replay (login) | reuse login 2FA code | Rejected (atomic spend). | ✅ SAFE |

## E. Access Control

| Attack | Action | Observed result | Verdict |
|--------|--------|-----------------|---------|
| Forced browsing | normal user opens `/admin/` | **403 / redirect to login**. | ✅ SAFE |
| IDOR (orders) | change ref in `/orders/<ref>` | **404** (filtered by `user_id`; random `public_id`). | ✅ SAFE |
| Privilege escalation | POST `role=admin` / `store_credit=999` | Ignored (explicit field assignment). | ✅ SAFE |

## F. Business Logic

| Attack | Action | Observed result | Verdict |
|--------|--------|-----------------|---------|
| Negative / zero quantity | `qty=-5` / `qty=0` | Rejected ("whole number 1–10"). | ✅ SAFE |
| Huge / non-numeric quantity | `qty=99999` / `qty=abc` | Rejected. | ✅ SAFE |
| Price tampering | modify client price | Ignored — price read from DB. | ✅ SAFE |
| Coupon double-redemption | apply a one-time coupon twice | Second use rejected (UNIQUE redemption). | ✅ SAFE |
| Foreign coupon | use another user's owned coupon | Rejected (owner-email check). | ✅ SAFE |
| Payment bypass / overspend | checkout beyond credit | "Insufficient store credit"; order rolled back. | ✅ SAFE |
| Checkout replay | resubmit checkout | Rejected (one-time `UNIQUE(token)`). | ✅ SAFE |

## G. Security Misconfiguration

| Attack | Action | Observed result | Verdict |
|--------|--------|-----------------|---------|
| Debug console / RCE | trigger error, seek Werkzeug console | Generic **500**; `Debug mode: off`. | ✅ SAFE |
| Host header injection | `Host: evil.com` | **400** (host allow-list). | ✅ SAFE |
| Security headers | inspect response headers | CSP, nosniff, DENY, Referrer-Policy, Permissions-Policy, COOP present. | ✅ SAFE |
| Exposed files | `GET /.env`, `/.git/config` | Not served. | ✅ SAFE |
| Cookie flags | inspect `session` cookie | `HttpOnly` + `SameSite=Lax` (Secure in prod). | ✅ SAFE |

## H. Cryptography & Data Exposure

| Attack | Action | Observed result | Verdict |
|--------|--------|-----------------|---------|
| Secret in repo | search tracked files for `SECRET_KEY` | Not tracked; app refuses to start without a strong key. | ✅ SAFE |
| Predictable tokens | enumerate order refs / coupon codes | 128-bit random / signed tokens — not guessable. | ✅ SAFE |

## I. Redirect

| Attack | Action | Observed result | Verdict |
|--------|--------|-----------------|---------|
| Open redirect | `?next=//evil.com`, `?next=/\evil.com` | Both → `Location: /`. | ✅ SAFE |

## J. Not applicable

| Attack | Reason |
|--------|--------|
| Insecure file upload / path traversal | No upload feature. | 
| XXE / SSRF | No XML parsing / server-side fetch of user input. |
| JWT / OAuth / SAML flaws | Not used (signed session cookies only). |
| NoSQL / LDAP injection | Relational DB only. |

---

## Summary

Across **~31 live checks** spanning every taught category, the hardened SecureShop build showed **0 successful High/Critical attacks**. All evidence (screenshots, PoC scripts, request/response pairs) is reproducible on the local deployment. The three residual low-impact items (A-1, B-1, C-1) are tracked in the Red Team Penetration Test Report.
