# SecureShop

A small e-commerce website built for CET431 (Software Security). Features: registration with
email confirmation, product catalogue with search, session cart, coupons and newsletter,
checkout with store credit, order history, account page, and an admin panel.

## Setup (Windows PowerShell)

```powershell
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
copy .env.example .env
python tools/rotate_secret.py        # writes a random 256-bit SECRET_KEY into .env
```

The app **refuses to start** without a `SECRET_KEY` of at least 32 characters.

Create the accounts (the password is typed hidden, it is never put on the command line):

```powershell
python setup_user.py user@example.com 5000     # normal user with 5000 EGP credit
python make_admin.py admin@example.com         # administrator
python run.py
```

Open http://127.0.0.1:5000

Admins must set up an authenticator app (Google/Microsoft Authenticator, Aegis...) the first
time they log in. Lost phone: `python make_admin.py admin@example.com --reset-totp`.
For local development only you can put `ADMIN_REQUIRE_TOTP=0` in `.env`.

Emails: without `MAIL_SERVER` they are printed in the terminal running the server
(`[EMAIL SIMULATION]`). Do **not** use real passwords in documentation or examples.

## Helper scripts (local use only, not part of the website)

- `setup_user.py email credit` : create or reset a confirmed user (asks for the password)
- `grant_credit.py email amount` : add or remove store credit (recorded in the ledger)
- `confirm_user.py email` : confirm and unlock a user
- `make_admin.py email [--reset-totp]` : create an admin / reset their two-step verification
- `tools/rotate_secret.py` : replace SECRET_KEY in `.env` (the key is never printed)
- `tools/scan_repo.py` : read-only check for `.env`, databases and secrets in git history

## Tests

```powershell
pip install -r requirements-dev.txt
pytest -q
pip-audit -r requirements.txt
```

## Architecture overview

Flask application factory (`app/__init__.py`) with one blueprint per feature:

| Package           | Responsibility                                                               |
| ----------------- | ---------------------------------------------------------------------------- |
| `app/auth`        | register, confirm + resend (signed token, POST), login, 2FA, logout          |
| `app/catalog`     | product list, search, detail                                                 |
| `app/cart`        | session cart, server-side prices and quantity checks                         |
| `app/coupons`     | coupon validation, newsletter (double opt-in), rate limiting                 |
| `app/orders`      | checkout (atomic transaction), order history                                 |
| `app/account`     | profile update, password change                                              |
| `app/admin`       | users, products, coupons, audit log, TOTP set-up (guarded by `before_request`) |
| `app/ratelimit.py`| sliding-window limiter (memory or Redis), login throttling                   |
| `app/totp.py`     | TOTP (RFC 6238) for admins                                                   |
| `app/mailer.py`   | SMTP / console email, sent in a background thread                            |
| `app/security.py` | security headers (CSP, X-Frame-Options, nosniff, ...)                        |
| `app/models.py`   | SQLAlchemy models (SQLite)                                                   |

Data flow: Browser -> Flask route -> WTForms/validators -> SQLAlchemy (parameterized) -> SQLite.
Prices, discounts and ownership are always decided on the server.

## Security documentation

- `docs/threat-model.md` : assets, attackers, entry points, STRIDE, DREAD
- `docs/security-matrix.md` : Security Coverage Matrix

## Production notes

Set `APP_ENV=production` (cookies become `Secure`, `__Host-` prefixed; SMTP is mandatory) and
serve over HTTPS:

```powershell
pip install -r requirements-prod.txt
waitress-serve --listen=127.0.0.1:8000 run:app     # Windows;  Linux: gunicorn -w 4 run:app
```

- Behind a reverse proxy set `TRUSTED_PROXY_COUNT=1` (exact number of proxies), otherwise every user shares the proxy's IP in the rate limiter.
- More than one worker: set `REDIS_URL` so the limiter is shared.
- Never commit `.env` or the database. `python tools/scan_repo.py` checks this.
- See `SECURITY-CHANGES.md` and the residual risks in `docs/threat-model.md`.
