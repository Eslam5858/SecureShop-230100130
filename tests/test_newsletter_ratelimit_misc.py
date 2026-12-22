import os
import re
import sqlite3
import sys
import threading

from app import create_app, ratelimit
from app.extensions import db
from app.models import Coupon, CreditLedger, NewsletterSubscriber, Product, SecurityEvent, User
from conftest import KEY, PW, csrf, login, make_user, post


# ------------------------------------------------------------------------ newsletter
def _token_from_mail(app, n=-1):
    body = app.outbox[n].get_content()
    return re.search(r"/newsletter/confirm/(\S+)", body).group(1)


def test_newsletter_gives_nothing_until_the_mailbox_is_confirmed(app):
    c = app.test_client()
    post(c, "/coupons/newsletter", form_path="/", email="me@example.com")
    with app.app_context():
        assert Coupon.query.count() == 0 and NewsletterSubscriber.query.count() == 0
    assert len(app.outbox) == 1 and "confirm" in app.outbox[0]["Subject"].lower()
    token = _token_from_mail(app)
    assert c.get(f"/coupons/newsletter/confirm/{token}").status_code == 200  # GET = a button only
    with app.app_context():
        assert Coupon.query.count() == 0
    post(c, f"/coupons/newsletter/confirm/{token}", form_path=f"/coupons/newsletter/confirm/{token}")
    with app.app_context():
        assert Coupon.query.count() == 1 and NewsletterSubscriber.query.count() == 1
        assert Coupon.query.one().owner_email == "me@example.com"
    assert len(app.outbox) == 2 and "NEWS-" in app.outbox[1].get_content()


def test_plus_and_dot_aliases_do_not_multiply_coupons(app):
    c = app.test_client()
    for addr in ("user@gmail.com", "user+1@gmail.com", "u.s.e.r+promo@gmail.com", "user@googlemail.com"):
        ratelimit.reset_all()
        post(c, "/coupons/newsletter", form_path="/", email=addr)
    tokens = [_token_from_mail(app, i) for i in range(len(app.outbox))]
    for t in tokens:  # even if the attacker really owns every alias mailbox
        post(c, f"/coupons/newsletter/confirm/{t}", form_path="/")
    with app.app_context():
        assert Coupon.query.count() == 1


def test_confirmation_token_replay_and_garbage(app):
    c = app.test_client()
    post(c, "/coupons/newsletter", form_path="/", email="me@example.com")
    t = _token_from_mail(app)
    post(c, f"/coupons/newsletter/confirm/{t}", form_path="/")
    post(c, f"/coupons/newsletter/confirm/{t}", form_path="/")
    assert c.get("/coupons/newsletter/confirm/not-a-token").status_code == 302
    with app.app_context():
        assert Coupon.query.count() == 1


def test_newsletter_answer_is_uniform_and_mailbox_cannot_be_bombed(app):
    c = app.test_client()
    outs = set()
    for addr in ("me@example.com", "not-an-email", "me@example.com", "me@example.com"):
        r = post(c, "/coupons/newsletter", form_path="/", email=addr)
        outs.add((r.status_code, r.location))
    assert len(outs) == 1
    assert len(app.outbox) == 2  # per-mailbox cap: 2 mails per day


def test_coupon_apply_rate_limit_is_a_visible_redirect(app):
    make_user(app)
    c = app.test_client()
    login(c)
    codes = [post(c, "/coupons/apply", form_path="/cart/", code="NOPE-1234").status_code for _ in range(7)]
    assert set(codes) == {302}  # not "302 + 429" (browsers show a blank page for that)


# ----------------------------------------------------------------------- rate limiter
class FakeRedis:
    """Implements only the commands RedisBackend uses (sorted sets)."""

    def __init__(self):
        self.z = {}

    def pipeline(self):
        return _Pipe(self)

    def delete(self, k):
        self.z.pop(k, None)

    def scan_iter(self, pattern):
        return [k for k in list(self.z) if k.startswith(pattern.rstrip("*"))]


class _Pipe:
    def __init__(self, r):
        self.r, self.ops = r, []

    def zremrangebyscore(self, k, lo, hi):
        self.ops.append(lambda: self.r.z.__setitem__(k, {m: s for m, s in self.r.z.get(k, {}).items() if not lo <= s <= hi}))

    def zrange(self, k, a, b, withscores=False):
        self.ops.append(lambda: sorted(self.r.z.get(k, {}).items(), key=lambda kv: kv[1]))

    def zadd(self, k, mapping):
        self.ops.append(lambda: self.r.z.setdefault(k, {}).update(mapping))

    def expire(self, k, s):
        self.ops.append(lambda: True)

    def execute(self):
        return [op() for op in self.ops]


def test_redis_backend_behaves_like_memory(app):
    for mk in (lambda: ratelimit.MemoryBackend(), lambda: ratelimit.RedisBackend(FakeRedis())):
        ratelimit._backend = mk()
        assert not ratelimit.too_many("k", 3, 60)
        assert not ratelimit.too_many("k", 3, 60)
        assert not ratelimit.too_many("k", 3, 60)
        assert ratelimit.too_many("k", 3, 60)
        assert not ratelimit.too_many("other", 3, 60)
        ratelimit.clear("k")
        assert not ratelimit.too_many("k", 3, 60)
    ratelimit.init_limiter()


def test_app_picks_redis_when_a_client_is_provided(tmp_path):
    a = create_app({"TESTING": True, "SECRET_KEY": KEY, "SQLALCHEMY_DATABASE_URI": f"sqlite:///{tmp_path/'r.db'}",
                    "REDIS_CLIENT": FakeRedis(), "MAIL_OUTBOX": []})
    assert isinstance(ratelimit.backend(), ratelimit.RedisBackend)
    ratelimit.init_limiter()


def test_memory_limiter_is_bounded_and_thread_safe(monkeypatch):
    b = ratelimit.MemoryBackend()
    monkeypatch.setattr(ratelimit, "MAX_KEYS", 200)
    for i in range(1000):  # flood of unique keys (e.g. random emails)
        b.record(f"k{i}", 60)
    assert len(b._data) <= 400  # swept; the old version grew forever
    errs = []

    def work():
        try:
            for i in range(300):
                b.record("shared", 60)
                b.events("shared", 60)
        except Exception as e:  # pragma: no cover
            errs.append(e)

    ts = [threading.Thread(target=work) for _ in range(8)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert not errs and len(b.events("shared", 60)) == 2400


def test_old_entries_expire(monkeypatch):
    b = ratelimit.MemoryBackend()
    b.record("x", 1)
    real = ratelimit.time.time
    monkeypatch.setattr(ratelimit.time, "time", lambda: real() + 5)
    assert b.events("x", 1) == [] and "x" not in b._data


def test_forwarded_header_ignored_unless_proxy_is_trusted(tmp_path):
    def build(n):
        return create_app({"TESTING": True, "SECRET_KEY": KEY, "TRUSTED_PROXY_COUNT": n, "MAIL_OUTBOX": [],
                           "SQLALCHEMY_DATABASE_URI": f"sqlite:///{tmp_path/f'p{n}.db'}"})

    seen = {}
    for n in (0, 1):
        a = build(n)

        @a.route("/_ip")
        def _ip():
            from app.utils import client_ip
            return client_ip()

        r = a.test_client().get("/_ip", headers={"X-Forwarded-For": "9.9.9.9"}, environ_overrides={"REMOTE_ADDR": "10.1.1.1"})
        seen[n] = r.get_data(as_text=True)
    assert seen[0] == "10.1.1.1"  # spoofed header cannot dodge per-IP limits
    assert seen[1] == "9.9.9.9"  # behind a configured proxy the real client is used (not the proxy's IP)


# ------------------------------------------------------------------------- misc fixes
def test_search_percent_and_underscore_are_literal(app):
    with app.app_context():
        db.session.add(Product(name="100% Cotton", description="x", price=100, stock=1))
        db.session.add(Product(name="Under_score", description="x", price=100, stock=1))
        db.session.commit()
    c = app.test_client()
    html = c.get("/products/?q=%25").get_data(as_text=True)
    assert "100% Cotton" in html and "Wireless Mouse" not in html
    html = c.get("/products/?q=_").get_data(as_text=True)
    assert "Under_score" in html and "Wireless Mouse" not in html
    assert "Wireless Mouse" in c.get("/products/?q=mouse").get_data(as_text=True)


def test_detail_template_is_a_single_page(app):
    html = app.test_client().get("/products/1").get_data(as_text=True)
    assert html.count("<!doctype html>") == 1 and html.count("<h1>") == 1


def test_cli_scripts_use_hidden_prompt_and_write_audit(app, tmp_path, monkeypatch):
    import make_admin, setup_user, grant_credit, confirm_user
    db_uri = app.config["SQLALCHEMY_DATABASE_URI"]
    from app import config
    monkeypatch.setattr(config.Config, "SECRET_KEY", KEY)
    monkeypatch.setattr(config.Config, "SQLALCHEMY_DATABASE_URI", db_uri)
    answers = iter(["Sup3r-Secret-Pass", "Sup3r-Secret-Pass"])
    prompt = lambda _msg: next(answers)

    setup_user.main(["setup_user.py", "s@example.com", "250"], prompt=prompt)
    answers = iter(["An0ther-Long-Pass", "An0ther-Long-Pass"])
    make_admin.main(["make_admin.py", "adm@example.com"], prompt=lambda _m: next(answers))
    grant_credit.main(["grant_credit.py", "s@example.com", "100"])
    with app.app_context():
        u = User.query.filter_by(email="s@example.com").one()
        assert u.store_credit == 35_000 and u.check_password("Sup3r-Secret-Pass")
        assert [r.delta for r in CreditLedger.query.order_by(CreditLedger.id)] == [25_000, 10_000]
        assert {e.action for e in SecurityEvent.query.all()} >= {"setup_user", "make_admin", "grant_credit"}
        assert all(e.actor.startswith("cli:") for e in SecurityEvent.query.all())
        assert User.query.filter_by(email="adm@example.com").one().is_admin
    # a password on the command line is refused by design (old 4-argument form)
    try:
        setup_user.main(["setup_user.py", "s@example.com", "PlainPass12345", "5000"], prompt=prompt)
        assert False
    except SystemExit:
        pass
    # lost phone: reset TOTP
    with app.app_context():
        a = User.query.filter_by(email="adm@example.com").one()
        a.totp_secret, a.totp_enabled = "ABC", True
        db.session.commit()
    make_admin.main(["make_admin.py", "adm@example.com", "--reset-totp"])
    with app.app_context():
        a = User.query.filter_by(email="adm@example.com").one()
        assert not a.totp_enabled and a.totp_secret is None


def test_old_database_is_upgraded_in_place(tmp_path):
    path = tmp_path / "old.db"
    con = sqlite3.connect(path)
    con.executescript(
        """
        CREATE TABLE users (id INTEGER PRIMARY KEY, email VARCHAR(255) NOT NULL UNIQUE, password_hash VARCHAR(255) NOT NULL,
          role VARCHAR(20) NOT NULL, store_credit INTEGER NOT NULL, is_confirmed BOOLEAN NOT NULL,
          failed_logins INTEGER NOT NULL, locked_until DATETIME, created_at DATETIME NOT NULL);
        CREATE TABLE newsletter_subscribers (id INTEGER PRIMARY KEY, email VARCHAR(255) NOT NULL UNIQUE, created_at DATETIME NOT NULL);
        INSERT INTO users VALUES (1,'old@example.com','x','user',5000,1,0,NULL,'2024-01-01');
        INSERT INTO newsletter_subscribers VALUES (1,'a.b+x@gmail.com','2024-01-01'),(2,'ab@gmail.com','2024-01-02');
        """
    )
    con.commit()
    con.close()
    a = create_app({"TESTING": True, "SECRET_KEY": KEY, "SQLALCHEMY_DATABASE_URI": f"sqlite:///{path}", "MAIL_OUTBOX": []})
    with a.app_context():
        u = User.query.filter_by(email="old@example.com").one()
        assert u.store_credit == 5000 and u.totp_enabled is False
        canon = [r.canonical for r in NewsletterSubscriber.query.order_by(NewsletterSubscriber.id)]
        assert canon == ["ab@gmail.com", None]  # old duplicate alias kept but cannot re-subscribe
    create_app({"TESTING": True, "SECRET_KEY": KEY, "SQLALCHEMY_DATABASE_URI": f"sqlite:///{path}", "MAIL_OUTBOX": []})  # idempotent


def test_run_py_debug_is_off_by_default():
    src = open(os.path.join(os.path.dirname(os.path.dirname(__file__)), "run.py")).read()
    assert "debug=True" not in src and 'APP_DEBUG") == "1"' in src
