# RED TEAM — FULL VULNERABILITY-CHECKLIST RESULTS
## SecureShop (hardened build) — what actually works vs. what doesn't

| | |
|---|---|
| **Target** | SecureShop (Flask) — `http://127.0.0.1:5000` (authorized local) |
| **Method** | White-box source review + a 31-check live sweep with synthetic accounts |
| **Date** | 2026-12-17 |

> **Short answer — only these are exploitable:**
> - **A-1 (Medium)** — Unconfirmed-account password overwrite (Registration Logic).
> - **B-1 (Low)** — OTP replay after a rolled-back credit adjustment.
> - **C-1 (Low)** — State-changing GET / CSRF on TOTP setup.
>
> **Everything else in the checklist is Not Vulnerable or Not Applicable.** The live sweep returned **0** findings across XSS, SQLi, SSTI, CORS, clickjacking, open-redirect, forced browsing, exposed files, negative/zero/huge quantity, coupon double-redemption, and cookie flags.

Legend: ✅ **Not vulnerable** (tested/verified) · 🟥 **VULNERABLE** · ⬜ **N/A** (feature absent) · 🧪 = confirmed by a live test in this engagement.

---

## 1. Authentication
| Class | Verdict | Evidence |
|---|---|---|
| Authentication Bypass | ✅ | `pre2fa`→`2fa`→`mfa_ok` chain; signed cookie |
| Broken Authentication | ✅ | Argon2; confirmed+lock checks |
| Account Takeover | ✅ | needs mailbox + password; no path |
| Credential Stuffing / Brute Force / Password Spraying | ✅🧪 | per-IP + per-(IP,email) sliding-window throttle |
| Username Enumeration | ✅🧪 | generic error + equalized timing (`dummy_verify`) |
| Weak Password Recovery / Reset Poisoning / Token Leakage | ⬜ | **no password-reset feature exists** |
| MFA Bypass | ✅🧪 | normal user 403 on admin; `mfa_ok` only via verified 2FA |
| OTP Replay | 🟥 **B-1 (Low)** | 🧪 same TOTP code reused after a rolled-back credit adjust |
| OTP Brute Force | ✅ | `/2fa` limited 5/15min; 6-digit + replay guard |
| MFA Fatigue | ⬜ | no push-based MFA (TOTP only) |
| Email Verification Bypass | ✅ | confirm needs signed token + password |
| Registration Abuse | 🟥 **A-1 (Medium)** | 🧪 unconfirmed-account password overwrite |

## 2. Authorization
| Class | Verdict | Evidence |
|---|---|---|
| IDOR / BOLA / Horizontal PrivEsc | ✅🧪 | orders filtered by `public_id`+`user_id`; random refs |
| BFLA / Missing Function-Level AuthZ | ✅🧪 | `require_admin` on every admin route (all methods) |
| Broken Access Control / Authorization Bypass | ✅🧪 | normal user → **403** on `/admin/*` and self-credit-grant |
| Vertical PrivEsc (→ admin) | ✅🧪 | role server-set; admin only via CLI |
| Forced Browsing | ✅🧪 | unauth `/admin//account//orders//checkout` → redirect to login |
| Tenant Isolation | ⬜ | single-tenant app |
| Mass Assignment | ✅ | explicit field lists (register/profile/product) |

## 3. Injection
| Class | Verdict | Evidence |
|---|---|---|
| SQLi (all variants: blind/time/union) | ✅🧪 | SQLAlchemy param binding; `?q=' OR '1'='1` → normal 200 |
| NoSQL / LDAP / XPath / XML Injection | ⬜ | none of these backends used |
| OS Command Injection | ✅ | no shell/`os.system`/`subprocess` on user input |
| SSTI / Expression-Language | ✅🧪 | `?q={{7*7}}` → not evaluated; no `render_template_string` |
| Header / CRLF Injection | ✅ | `EmailMessage` rejects CR/LF; links from `PUBLIC_URL` |
| HTTP Parameter Pollution | ✅ | `request.form.get` single-value; server recompute |
| Log Injection | ✅ (info) | dev console only; not security-relevant |

## 4. XSS / HTML Injection
| Class | Verdict | Evidence |
|---|---|---|
| Reflected / Stored / DOM / Blind / mXSS / Self-XSS | ✅🧪 | Jinja autoescape; `<script>` in search **and** profile → escaped |
| HTML / CSS / JS Injection, Client-Side Template Injection | ✅ | no `\|safe`, no dynamic `<script>`; **CSP `script-src 'self'`** |

## 5. Server-Side
| Class | Verdict | Evidence |
|---|---|---|
| SSRF (+blind) | ⬜ | app makes no user-controlled outbound requests |
| LFI / RFI / Path Traversal / Arbitrary File Read-Write-Delete / Zip Slip | ✅🧪 | no upload/include; `/.env /.git /instance/*.db /../run.py` → 404 |
| SSI Injection | ⬜ | no SSI |
| Unsafe Deserialization / XXE | ⬜ | no pickle/yaml/XML parsing of input |
| RCE / Local Code Execution | ✅🧪 | debug off (`Debug mode: off`); no eval/exec |
| File Upload vulns | ⬜ | **no upload functionality** |
| Race Conditions / TOCTOU | ✅🧪 | atomic conditional `UPDATE`s; checkout replay blocked |

## 6. Session Management
| Class | Verdict | Evidence |
|---|---|---|
| Session Fixation / Hijacking / Prediction / Replay | ✅ | signed cookie; `SESSION_PROTECTION="strong"`; `pwfp` bind |
| Session Invalidation Failure | ✅ | logout bumps `session_version`; pw-change rotates `pwfp` |
| Weak Session Token | ✅ | itsdangerous HMAC with validated `SECRET_KEY` |
| Missing HttpOnly / SameSite / Secure | ✅🧪 | `HttpOnly` ✓, `SameSite=Lax` ✓, `Secure` in prod |
| CSRF (POST) / Login CSRF / Logout CSRF | ✅ | global `CSRFProtect`; tokens on all POST forms |
| **CSRF via state-changing GET** | 🟥 **C-1 (Low)** | 🧪 `GET /admin/security/totp` regenerates secret, no token |
| CSWSH | ⬜ | no WebSockets |

## 7. Business Logic (e-commerce)
| Class | Verdict | Evidence |
|---|---|---|
| Price / Negative-Price / Negative-Quantity Manipulation | ✅🧪 | prices from DB; `qty` -5/0/9999/abc all **rejected** |
| Coupon Abuse / Stacking / Double Redemption / Discount Stacking | ✅🧪 | one coupon/session; owner+per-user+atomic; re-apply **rejected** |
| Payment / Payment-Verification Bypass, Free Purchase | ✅🧪 | server recompute; debit `WHERE store_credit>=final` |
| Race in Checkout / Double Spending | ✅🧪 | one-time `CheckoutToken` UNIQUE; replay → "session expired" |
| Inventory / Stock-Reservation Bypass | ✅ | atomic `stock>=qty` decrement |
| Refund Abuse | ⬜ | no refund feature |
| Wallet / Credit-Balance Manipulation | ✅🧪 | no user-facing credit increase; admin-only + caps |
| Order Ownership Bypass | ✅🧪 | `public_id`+`user_id` filter |
| Workflow / Limit / Quota Bypass | ✅ | rate limits; one-time tokens |
| Currency Conversion / Rounding / Inconsistent State | ✅ | integer piastres; `//` floor discount; atomic commits |

## 8. API (OWASP API Top 10)
| Class | Verdict | Evidence |
|---|---|---|
| BOLA / BFLA / BOPLA | ✅🧪 | ownership + `require_admin`; no mass-assign |
| Broken Authentication | ✅ | as §1 |
| Unrestricted Resource Consumption | ✅ | rate limits; `MAX_CONTENT_LENGTH=1MB` |
| Unrestricted Access to Sensitive Flows | ✅ | checkout token; coupon caps |
| SSRF / Security Misconfig / Improper Inventory / Unsafe Consumption | ⬜/✅ | no external API consumption; config hardened |

## 9. Cryptography & Information Disclosure
| Class | Verdict | Evidence |
|---|---|---|
| Hardcoded Secrets / Credentials / Exposed Keys | ✅🧪 | `.env` untracked; `validate_config` fail-closed |
| Weak Hashing / Encryption / RNG / Predictable Tokens | ✅ | Argon2id; Fernet; `secrets`/itsdangerous tokens |
| Sensitive Data Exposure / Info Disclosure | ✅🧪 | debug off; generic errors; no exposed files |
| Insecure Key Storage | ✅ | TOTP secret Fernet-sealed |
| Timing / Side-Channel | ✅🧪 | login timing equalized (old vuln #3 fixed) |
| Padding Oracle / TLS / Cert Validation | ⬜ | TLS handled at deployment (HTTPS in prod) |

## 10. Configuration & Infrastructure
| Class | Verdict | Evidence |
|---|---|---|
| Debug Mode Enabled | ✅🧪 | `Debug mode: off` |
| Default Credentials / Exposed Admin Panel | ✅🧪 | admin behind auth+MFA; 403 for non-admin |
| Exposed Backup/Env Files / Directory Listing | ✅🧪 | `/.env /.git /*.db` → 404; no listing |
| CORS Misconfiguration | ✅🧪 | no ACAO reflection for `Origin: evil.com` |
| CSP Misconfiguration | ✅🧪 | strict CSP present |
| **Host Header Injection / Poisoning** | ✅🧪 | foreign/subdomain Host → **HTTP 400** |
| HTTP Request Smuggling / Response Splitting | ✅ | dev server single-conn; header APIs reject CRLF |
| Open Redirect | ✅🧪 | `//`, `/\`, `https://`, `/%2f%2f` → `Location: /` |
| Subdomain Takeover / DNS Misconfig | ⬜ | no external DNS/cloud assets in scope |
| Vulnerable / Unpatched Dependencies | ✅ | Flask 3.1.3 / Werkzeug 3.1.9 / SQLAlchemy 2.1.9 / argon2 23.1.0 |

## 11. Client-Side
| Class | Verdict | Evidence |
|---|---|---|
| Clickjacking | ✅🧪 | `X-Frame-Options: DENY` + CSP `frame-ancestors 'none'` |
| CORS Misconfiguration / Cross-Origin Leakage | ✅🧪 | no permissive CORS |
| DOM Clobbering / Prototype Pollution / Client-Side Path Traversal | ⬜ | no custom client-side JS of note |
| Open Redirect / Tabnabbing | ✅ | `_safe_next`; no `target=_blank` to user URLs |
| PostMessage / Insecure Browser Storage / Client-Side AuthZ | ⬜/✅ | no postMessage; auth is server-side |

## 12. Advanced / Less-common
| Class | Verdict | Evidence |
|---|---|---|
| Cache Poisoning / Web Cache Deception / Cache Key Confusion | ✅ | no caching layer; `no-store` on auth pages |
| Request Smuggling / Splitting / Desync | ✅ | single-process dev server; CRLF-safe headers |
| Race / TOCTOU | ✅🧪 | atomic updates (checkout proven) |
| Unicode Normalization / Null-Byte / Parser Differential | ✅ | email normalized; ORM binding |
| Inconsistent Canonicalization | ✅ (minor) | gmail-only canonicalization for newsletter (info) |
| **JWT / OAuth / OpenID / SAML** (alg confusion, sig wrapping, ATO) | ⬜ | **none used** — sessions are signed cookies, no federation |

---

## Mapping of your "likely-finer classification" list

| Item | Confirmed class | Verdict |
|---|---|---|
| TOTP Replay after Rollback | OTP Replay / Transaction Integrity | 🟥 **B-1 Low** 🧪 |
| State-Changing GET | CSRF / Unsafe HTTP Method | 🟥 **C-1 Low** 🧪 |
| Unconfirmed Account Password Overwrite | Registration Logic | 🟥 **A-1 Medium** 🧪 |
| Coupon Reuse after Failure | Business Logic / Race | ✅ not vulnerable (atomic + UNIQUE) 🧪 |
| Wallet Desynchronization | Transaction Integrity | ✅ not vulnerable (atomic debit) 🧪 |
| MFA State Confusion | AuthN/AuthZ | ✅ not vulnerable (`mfa_ok` gated) |
| Account State Confusion | Business Logic | ✅ only A-1 (unconfirmed overwrite) |
| Inconsistent Session State | Session Mgmt | ✅ not vulnerable (`pwfp`/version) |
| Duplicate Request Processing | Race / Replay | ✅ not vulnerable (one-time token) 🧪 |
| Missing Ownership Check in Helper | Broken Access Control | ✅ not found (all helpers scope by current_user/url id) |
| Rate Limit Per Process | Security Misconfig | 🟡 **C-2 Informational** (needs Redis for multi-worker) |

---

## Final answer

Out of the entire checklist, the vulnerabilities that **actually work** on SecureShop are:

1. **A-1 — Unconfirmed-account password overwrite** — *Medium* — `auth/routes.py:80-91` — demonstrated end-to-end (6 screenshots).
2. **B-1 — OTP replay after rolled-back credit adjust** — *Low* — `admin/routes.py:85-87,151-153` — demonstrated live.
3. **C-1 — State-changing GET / CSRF on TOTP setup** — *Low* — `admin/routes.py:297-299` — demonstrated live.

Everything else tested (31 live checks + full source review) is **Not Vulnerable** or **Not Applicable**. **No High or Critical vulnerability exists.** Remediation priority: **A-1 → B-1 → C-1**.
