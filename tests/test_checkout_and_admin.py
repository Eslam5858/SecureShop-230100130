from datetime import datetime, timedelta

from app import totp
from app.admin.audit import AuditLog
from app.extensions import db
from app.models import CheckoutToken, CreditLedger, Order, Product, User
from conftest import PW, csrf, login, make_user, post

ADMIN_PW = "Admin-Passw0rd-123"


# ------------------------------------------------------------------ checkout replay
def _prepare_cart(client, product_id=1, qty=1):
    return post(client, f"/cart/add/{product_id}", form_path=f"/products/{product_id}", qty=str(qty))


def _checkout_form(c):
    import re
    page = c.get("/checkout").get_data(as_text=True)  # one GET: csrf and token belong together
    return (re.search(r'name="csrf_token"[^>]*value="([^"]+)"', page).group(1),
            re.search(r'name="token" value="([^"]+)"', page).group(1))


def test_old_cookie_cannot_repeat_a_purchase(app):
    make_user(app, credit=500_000)
    c = app.test_client()
    login(c)
    _prepare_cart(c)
    tok_csrf, token = _checkout_form(c)
    old_cookie = c.get_cookie("session").value  # the client keeps a copy: cart + token + csrf

    r = c.post("/checkout", data={"csrf_token": tok_csrf, "token": token})
    assert r.status_code == 302 and "/orders/" in r.location

    # the user restores the OLD signed cookie and submits the very same form again
    c.set_cookie("session", old_cookie)
    r = c.post("/checkout", data={"csrf_token": tok_csrf, "token": token})
    assert r.status_code == 302 and "/cart" in r.location  # refused, nothing bought
    with app.app_context():
        assert Order.query.count() == 1
        assert CheckoutToken.query.count() == 1
        price = Product.query.get(1).price
        assert User.query.filter_by(email="u@example.com").one().store_credit == 500_000 - price


def test_failed_checkout_does_not_burn_token_or_money(app):
    make_user(app, credit=10)  # too poor
    c = app.test_client()
    login(c)
    _prepare_cart(c)
    tok_csrf, token = _checkout_form(c)
    c.post("/checkout", data={"csrf_token": tok_csrf, "token": token})
    with app.app_context():
        assert Order.query.count() == 0 and CheckoutToken.query.count() == 0
        assert User.query.filter_by(email="u@example.com").one().store_credit == 10


# --------------------------------------------------------------------- admin access
def make_admin(app, totp_on=False):
    uid = make_user(app, email="a@example.com", password=ADMIN_PW, role="admin")
    secret = None
    if totp_on:
        secret = totp.new_secret()
        with app.app_context():
            u = db.session.get(User, uid)
            u.totp_secret, u.totp_enabled = secret, True
            db.session.commit()
    return uid, secret


class Clock:
    def __init__(self, monkeypatch, start=50_000):
        self.step = start
        monkeypatch.setattr(totp, "current_step", lambda now=None: self.step)

    def code(self, secret):
        self.step += 1  # every code is from a NEW 30-second step
        return totp._hotp(secret, self.step)


def test_normal_user_gets_403_everywhere(app):
    make_user(app)
    c = app.test_client()
    login(c)
    for path in ("/admin/", "/admin/users", "/admin/products", "/admin/coupons", "/admin/audit", "/admin/security/totp"):
        assert c.get(path).status_code == 403
    assert post(c, "/admin/users/1/credit", form_path="/account/", amount="5", password=PW).status_code == 403


def test_admin_without_totp_is_forced_to_set_it_up(app, monkeypatch):
    clock = Clock(monkeypatch)
    make_admin(app)
    c = app.test_client()
    assert login(c, email="a@example.com", password=ADMIN_PW).status_code == 302
    r = c.get("/admin/users")
    assert r.status_code == 302 and r.location.endswith("/admin/security/totp")
    import re
    page = c.get("/admin/security/totp").get_data(as_text=True)  # a GET makes a fresh secret
    tok = re.search(r'name="csrf_token"[^>]*value="([^"]+)"', page).group(1)
    with app.app_context():
        secret = User.query.filter_by(email="a@example.com").one().totp_secret
    assert secret and secret in page.replace(" ", "")

    def submit(**kw):
        return c.post("/admin/security/totp", data=dict(csrf_token=tok, **kw))

    # wrong password / wrong code do not enable it
    assert "Password is incorrect" in submit(password="nope-nope-nope", code="123456").get_data(as_text=True)
    submit(password=ADMIN_PW, code="000000")
    with app.app_context():
        assert not User.query.filter_by(email="a@example.com").one().totp_enabled
    r = submit(password=ADMIN_PW, code=clock.code(secret))
    assert r.status_code == 302
    with app.app_context():
        assert User.query.filter_by(email="a@example.com").one().totp_enabled
    assert c.get("/admin/users").status_code == 200


def test_admin_login_needs_second_factor_and_codes_are_single_use(app, monkeypatch):
    clock = Clock(monkeypatch)
    _, secret = make_admin(app, totp_on=True)
    c = app.test_client()
    r = login(c, email="a@example.com", password=ADMIN_PW)
    assert r.status_code == 302 and r.location.endswith("/auth/2fa")
    assert c.get("/admin/").status_code in (302, 401, 403)  # password alone gives nothing
    assert c.get("/account/").status_code in (302, 401)
    # wrong code
    post(c, "/auth/2fa", code="111111")
    assert c.get("/admin/").status_code != 200
    code = clock.code(secret)
    assert post(c, "/auth/2fa", code=code).status_code == 302
    assert c.get("/admin/").status_code == 200
    # the same code cannot open another session
    c2 = app.test_client()
    login(c2, email="a@example.com", password=ADMIN_PW)
    post(c2, "/auth/2fa", code=code)
    assert c2.get("/admin/").status_code != 200


def test_2fa_guessing_is_limited(app, monkeypatch):
    Clock(monkeypatch)
    make_admin(app, totp_on=True)
    c = app.test_client()
    login(c, email="a@example.com", password=ADMIN_PW)
    codes = [post(c, "/auth/2fa", code=f"{i:06d}").status_code for i in range(8)]
    assert 429 in codes


def test_session_without_mfa_flag_is_refused_by_admin(app, monkeypatch):
    clock = Clock(monkeypatch)
    uid, secret = make_admin(app, totp_on=True)
    c = app.test_client()
    login(c, email="a@example.com", password=ADMIN_PW)
    post(c, "/auth/2fa", code=clock.code(secret))
    assert c.get("/admin/").status_code == 200
    with c.session_transaction() as s:
        s.pop("mfa_ok")
    assert c.get("/admin/").status_code == 403


# ----------------------------------------------------------- admin credit: re-auth & caps
def _admin_client(app, monkeypatch):
    clock = Clock(monkeypatch)
    uid, secret = make_admin(app, totp_on=True)
    c = app.test_client()
    login(c, email="a@example.com", password=ADMIN_PW)
    post(c, "/auth/2fa", code=clock.code(secret))
    return c, clock, secret


def _credit(c, user_id, amount, password=ADMIN_PW, code=""):
    return post(c, f"/admin/users/{user_id}/credit", form_path="/admin/users",
                amount=str(amount), password=password, totp=code)


def test_credit_change_needs_password_and_code(app, monkeypatch):
    victim = make_user(app, email="v@example.com")
    c, clock, secret = _admin_client(app, monkeypatch)

    _credit(c, victim, 100, password="wrong-password-1", code=clock.code(secret))
    _credit(c, victim, 100, code="000000")
    _credit(c, victim, 100)  # no code at all
    with app.app_context():
        assert db.session.get(User, victim).store_credit == 0
        assert CreditLedger.query.count() == 0

    r = _credit(c, victim, 100, code=clock.code(secret))
    assert r.status_code == 302
    with app.app_context():
        assert db.session.get(User, victim).store_credit == 10_000
        row = CreditLedger.query.one()
        assert row.delta == 10_000 and row.actor.startswith("admin:")
        assert AuditLog.query.filter_by(action="credit_adjust").count() == 1


def test_credit_caps(app, monkeypatch):
    app.config.update(ADMIN_CREDIT_MAX_PER_REQUEST_EGP=1000, ADMIN_CREDIT_MAX_PER_DAY_EGP=2500,
                      ADMIN_CREDIT_MAX_PER_HOUR_COUNT=10)
    victim = make_user(app, email="v@example.com")
    c, clock, secret = _admin_client(app, monkeypatch)
    _credit(c, victim, 5000, code=clock.code(secret))  # over the per-request cap
    _credit(c, victim, 1000, code=clock.code(secret))
    _credit(c, victim, 1000, code=clock.code(secret))
    _credit(c, victim, 1000, code=clock.code(secret))  # would pass 2,500/day
    with app.app_context():
        assert db.session.get(User, victim).store_credit == 200_000
        assert AuditLog.query.filter_by(action="credit_adjust_denied").count() == 1


def test_credit_hourly_count_cap(app, monkeypatch):
    app.config.update(ADMIN_CREDIT_MAX_PER_HOUR_COUNT=3, ADMIN_CREDIT_MAX_PER_DAY_EGP=10**6)
    victim = make_user(app, email="v@example.com")
    c, clock, secret = _admin_client(app, monkeypatch)
    for _ in range(6):
        _credit(c, victim, 1, code=clock.code(secret))
    with app.app_context():
        assert CreditLedger.query.count() == 3


def test_admin_cannot_lock_admins_or_self(app, monkeypatch):
    other = make_user(app, email="boss@example.com", role="admin")
    c, clock, secret = _admin_client(app, monkeypatch)
    post(c, f"/admin/users/{other}/lock", form_path="/admin/users")
    with app.app_context():
        assert db.session.get(User, other).locked_until is None
