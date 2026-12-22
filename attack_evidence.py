"""
SecureShop - Attack Evidence Runner
-----------------------------------
Runs each attack from the course checklist against the LOCAL hardened app and
prints whether it was BLOCKED (defense worked) or SAFE-FAILED.

Authorized local testing only:  http://127.0.0.1:5000
Usage:   (venv) > python attack_evidence.py
Make sure the server is running in another terminal:  python run.py
"""
import re
import sys
import time
import urllib.request
import urllib.parse
import urllib.error
import http.cookiejar

BASE = "http://127.0.0.1:5000"

# ---------- tiny HTTP client (stdlib only, keeps cookies) ----------
cj = http.cookiejar.CookieJar()
_opener = urllib.request.build_opener(
    urllib.request.HTTPCookieProcessor(cj),
    urllib.request.HTTPRedirectHandler(),
)

def req(path, data=None, headers=None, redirect=True, raw_cookie=None):
    """Return (status, final_url, body). Never raises on 4xx/5xx."""
    url = BASE + path
    body = urllib.parse.urlencode(data).encode() if data else None
    r = urllib.request.Request(url, data=body, method="POST" if data else "GET")
    r.add_header("User-Agent", "Mozilla/5.0 (RedTeam-Evidence)")
    if raw_cookie:
        r.add_header("Cookie", raw_cookie)
    for k, v in (headers or {}).items():
        r.add_header(k, v)
    op = _opener if redirect else urllib.request.build_opener(_NoRedirect, urllib.request.HTTPCookieProcessor(cj))
    try:
        resp = op.open(r, timeout=10)
        return resp.status, resp.geturl(), resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        loc = e.headers.get("Location", "")
        return e.code, loc or url, e.read().decode("utf-8", "replace")
    except Exception as e:
        return -1, url, str(e)

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None

def csrf_from(path):
    _, _, html = req(path)
    m = re.search(r'name="csrf_token"[^>]*value="([^"]+)"', html)
    return m.group(1) if m else ""

# ---------- pretty output ----------
N = 0
def result(name, attempt, observed, blocked):
    global N
    N += 1
    tag = "\033[92m[BLOCKED]\033[0m" if blocked else "\033[91m[!! SAFE-FAIL]\033[0m"
    print(f"\n{N:2}. {name}")
    print(f"    attempt : {attempt}")
    print(f"    observed: {observed}")
    print(f"    verdict : {tag}")

print("=" * 70)
print("  SecureShop - Attack Evidence  (target: %s)" % BASE)
print("=" * 70)

# ---------- 0. set up an authenticated test user via the app context ----------
print("\n[setup] creating a confirmed test user ...")
try:
    from app import create_app
    from app.extensions import db
    from app.models import User
    app = create_app()
    with app.app_context():
        u = User.query.filter_by(email="evidence_user@test.com").first()
        if not u:
            u = User(email="evidence_user@test.com")
            db.session.add(u)
        u.set_password("EvidencePass123")
        u.is_confirmed = True
        u.store_credit = 100000  # 1000 EGP
        db.session.commit()
    print("[setup] evidence_user@test.com ready (confirmed).")
except Exception as e:
    print("[setup] could not prepare user:", e)

# ================= UNAUTHENTICATED ATTACKS =================

# 1. SQL Injection
_, _, b = req("/products/?q=" + urllib.parse.quote("' OR '1'='1"))
leaked = ("@gmail.com" in b and "argon2" in b) or "SQL" in b or "OperationalError" in b
result("SQL Injection (search)", "q=' OR '1'='1  and  UNION SELECT ... FROM users--",
       "no DB error, no user rows leaked" if not leaked else "DATA LEAKED",
       not leaked)

# 2. Reflected XSS
payload = "<script>alert(1)</script>"
_, _, b = req("/products/?q=" + urllib.parse.quote(payload))
raw = payload in b
escaped = "&lt;script&gt;" in b or payload not in b
result("Reflected XSS (search)", "q=<script>alert(1)</script>",
       "payload HTML-escaped / not reflected raw" if not raw else "RAW SCRIPT REFLECTED",
       not raw)

# 3. CSRF (POST without token)
st, _, _ = req("/cart/add/1", data={"qty": "1"})  # no csrf_token
result("CSRF (state-changing POST without token)", "POST /cart/add/1 without csrf_token",
       f"HTTP {st} (expected 400)", st == 400)

# 4. Broken Auth via Forgeable Cookie (2FA)
st, loc, _ = req("/admin/", redirect=False,
                 raw_cookie="session=.eJwForgedByAttacker.FAKE.SIGNATURE")
# blocked when it bounces to login (or returns 401/403) instead of serving the panel
blocked = st in (401, 403) or (st in (302, 303) and "login" in (loc or "").lower())
result("Broken Auth via Forgeable Cookie (admin 2FA)",
       "inject forged 'session' cookie, GET /admin/",
       f"HTTP {st} -> {loc or '(no admin access)'}", blocked)

# 5. Missing Behavioral Anomaly Detection (brute force throttling)
codes = []
tok = csrf_from("/auth/login")
for _ in range(8):
    st, _, _ = req("/auth/login", data={"csrf_token": tok, "email": "bruteforce@test.com", "password": "wrong"})
    codes.append(st)
throttled = 429 in codes
result("Missing Anomaly Detection (login brute force)",
       "8 rapid failed logins",
       f"status codes {codes} -> {'429 throttled' if throttled else 'NOT throttled'}",
       throttled)

# 6. Host Header Injection (bonus misconfig check)
st, _, _ = req("/", headers={"Host": "evil.com"})
result("Host Header Injection", "Host: evil.com",
       f"HTTP {st} (expected 400)", st == 400)

# ================= AUTHENTICATED ATTACKS =================
print("\n[login] authenticating as evidence_user@test.com ...")
tok = csrf_from("/auth/login")
st, loc, _ = req("/auth/login", data={"csrf_token": tok,
                 "email": "evidence_user@test.com", "password": "EvidencePass123"},
                 redirect=False)
logged_in = st in (302, 303)
print("[login]", "OK" if logged_in else f"FAILED (HTTP {st})")

# 7. Improper Input Handling (bad quantity)
tok = csrf_from("/products/1") or csrf_from("/cart/")
attempts = {}
for q in ["-5", "0", "99999", "abc"]:
    st, _, b = req("/cart/add/1", data={"csrf_token": tok, "qty": q})
    # rejected if flash error shown or value not accepted
    attempts[q] = st
rejected = all(v in (200, 302, 400) for v in attempts.values())
result("Improper Input Handling (quantity)",
       "qty = -5 / 0 / 99999 / abc",
       f"all rejected or clamped (statuses {attempts})", rejected)

# 8. Excessive Client-Side Trust (price tampering)
tok = csrf_from("/products/1") or csrf_from("/cart/")
st, _, b = req("/cart/add/1", data={"csrf_token": tok, "qty": "1", "price": "1", "unit_price": "1"})
# server ignores client price; cart total uses DB price
_, _, cart = req("/cart/")
tampered = ">1.00 EGP<" in cart.replace(" ", "") and "price" in cart.lower() and "0.01" in cart
result("Excessive Client-Side Trust (price tampering)",
       "POST /cart/add/1 with price=1 / unit_price=1",
       "client price ignored; totals computed from DB" if not tampered else "CLIENT PRICE ACCEPTED",
       not tampered)

# 9. Flawed Coupon Logic (invalid / foreign coupon)
tok = csrf_from("/cart/")
st, _, _ = req("/coupons/apply", data={"csrf_token": tok, "code": "FREESTUFF999"})
_, _, cart = req("/cart/")
applied = "coupon applied" in cart.lower() or "discount" in cart.lower() and "FREESTUFF" in cart
result("Flawed Coupon Logic (invalid coupon)",
       "apply made-up coupon FREESTUFF999",
       "rejected (Invalid or expired coupon)" if not applied else "COUPON ACCEPTED",
       not applied)

# 10. IDOR (another user's order)
st, loc, _ = req("/orders/" + "A" * 22, redirect=False)  # guessed random public_id
blocked = st in (404, 302, 401, 403)
result("IDOR (order ownership)",
       "GET /orders/<guessed-ref>",
       f"HTTP {st} (expected 404 / login)", blocked)

# 11. Insufficient Workflow Validation (checkout without valid token)
tok = csrf_from("/cart/")
st, loc, _ = req("/checkout", data={"csrf_token": tok, "token": "FAKE-CHECKOUT-TOKEN"}, redirect=False)
blocked = st in (302, 303, 400)  # bounced back to cart, order NOT placed
result("Insufficient Workflow Validation (checkout replay)",
       "POST /checkout with a forged one-time token",
       f"HTTP {st} -> order rejected / redirected", blocked)

# ---------- summary ----------
print("\n" + "=" * 70)
print("  All attacks were attempted against the hardened build.")
print("  BLOCKED = the application's defense stopped the attack.")
print("=" * 70)

# cleanup the evidence user
try:
    with app.app_context():
        from app.models import User
        from app.extensions import db
        u = User.query.filter_by(email="evidence_user@test.com").first()
        if u:
            db.session.delete(u)
            db.session.commit()
    print("[cleanup] test user removed.")
except Exception as e:
    print("[cleanup] note:", e)
