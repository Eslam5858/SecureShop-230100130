# Security changes (review findings 1-8, minor items, and the open items)

Everything below was verified with the automated tests in `tests/` (51 tests). Source of each
finding: the earlier code review. Tests were run without a browser and without a pen-test.

## Findings 1-8 and minor items

| # | Finding | Fix | Where |
|---|---|---|---|
| 1 | Leaked / short SECRET_KEY | App refuses to start unless SECRET_KEY has 32+ characters and is not a known placeholder; cookies are `Secure` + `__Host-` in production; tools to rotate the key and to scan git | `app/config.py`, `tools/` |
| 2 | Admin password in README | Removed from README; scripts ask for the password with `getpass` (never in argv / shell history) | `README.md`, `cli_common.py`, `make_admin.py`, `setup_user.py` |
| 3 | `debug=True` | Debug is OFF unless `APP_DEBUG=1`, never in production; binds to 127.0.0.1 | `run.py` |
| 4 | Anyone could lock anyone out | Wrong passwords no longer touch the account. Throttling is per (IP + email) with growing delay and a per-IP cap; the 429 page is a normal page; only an admin lock ends a session | `app/ratelimit.py`, `app/auth/routes.py`, `app/__init__.py` |
| 5 | Replayable checkout cookie / password change keeps sessions | Checkout token is spent in the DB (UNIQUE) inside the purchase transaction. Session holds an HMAC fingerprint of the password hash; changing the password kills all other sessions (the fingerprint is an HMAC, so no part of the hash reaches the browser) | `app/orders/routes.py`, `app/utils.py` |
| 6 | Enumeration by timing | Dummy Argon2 verify for unknown emails; register always hashes and answers after a constant minimum time; mail is sent in a background thread; resend/newsletter answer identically | `app/auth/routes.py`, `app/utils.py` |
| 7 | Rate limiting | Limits on login, register, resend, newsletter, coupons, 2FA, re-auth. Memory store is thread-safe, bounded and self-cleaning; Redis store for several workers; ProxyFix only if `TRUSTED_PROXY_COUNT` > 0. The coupon 429 is now a normal redirect | `app/ratelimit.py`, `app/__init__.py`, `app/coupons/routes.py` |
| 8 | Admin without MFA / re-auth, no credit cap | TOTP (RFC 6238, single-use codes) mandatory for admins; credit changes need password + code and are capped (10,000 EGP per request, 10 per hour, 50,000 EGP per day, configurable); every change is in the ledger and audit log | `app/totp.py`, `app/admin/` |
| - | LIKE wildcards in search | `icontains(..., autoescape=True)` | `app/catalog/routes.py` |
| - | Scripts changed balances without audit | `CreditLedger` + `SecurityEvent` (OS user recorded) | `cli_common.py` |
| - | Newsletter coupon farming (`user+1@...`) | Confirmation e-mail first (nothing is stored or issued before it), one coupon per canonical mailbox (no `+tag`, no Gmail dots), per-mailbox and per-IP caps | `app/coupons/routes.py`, `app/migrate.py` |
| - | Confirmation link changed state on GET; no resend | GET shows a button, POST confirms; `/auth/resend` | `app/auth/` |
| - | Unpinned dependencies | `requirements.txt` pinned to the versions in your venv; `requirements-dev.txt` has pip-audit | `requirements*.txt` |
| - | Duplicate template | `catalog/detail.html` had two copies; removed | `app/templates/catalog/detail.html` |

## Behaviour changes you will notice
* Admins must set up an authenticator app at first login (`ADMIN_REQUIRE_TOTP=0` in `.env` turns this off for local development only).
* `setup_user.py email credit` and `make_admin.py email` ask for the password (the old `email password credit` form is rejected).
* Sessions last 30 minutes of inactivity.
* In production `MAIL_SERVER` is mandatory (confirmation links must never be printed to logs).
* Existing databases are upgraded automatically (new columns/tables are added, nothing is deleted). Everybody is signed out once, because the session format changed.

## What you still have to do yourself (cannot be done from code)
1. `python tools/rotate_secret.py` (new SECRET_KEY into `.env`). The old key is in git history and in every zip you shared: treat it as public.
2. `python tools/scan_repo.py`, then follow the printed commands (`git rm --cached`, `git filter-repo`, force-push). Run on your real repository: on the zip you sent it reports `.env` and the database tracked, an 18-character SECRET_KEY in history, and the two passwords in the old README.
3. Change the admin password: `python make_admin.py admin@gmail.com`.
4. Production: HTTPS, `APP_ENV=production`, real SMTP settings, `TRUSTED_PROXY_COUNT`, Redis if more than one worker, `pip-audit -r requirements.txt` regularly.

## Known limits
See section 8 of `docs/threat-model.md`. The main ones: no CAPTCHA (distributed guessing), no TOTP recovery codes or QR image (manual key entry), Redis limiter tested only against a fake.
