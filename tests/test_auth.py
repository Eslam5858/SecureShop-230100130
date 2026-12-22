import time

from app import ratelimit
from app.extensions import db
from app.models import User
from conftest import PW, csrf, login, make_user, post

EVIL = {"REMOTE_ADDR": "203.0.113.9"}
OTHER = {"REMOTE_ADDR": "198.51.100.7"}


def logged_in(client, path="/account/"):
    return client.get(path).status_code == 200


def test_wrong_passwords_from_one_ip_do_not_lock_the_victim_out(app, client):
    make_user(app)
    for _ in range(12):
        login(client, password="wrong-password-1", environ_overrides=EVIL)
    # the attacker is throttled ...
    assert login(client, password="wrong-password-1", environ_overrides=EVIL).status_code == 429
    # ... but the real user, from another IP, logs in fine and was never locked
    victim = app.test_client()
    r = login(victim, environ_overrides=OTHER)
    assert r.status_code == 302 and logged_in(victim)
    with app.app_context():
        assert User.query.filter_by(email="u@example.com").one().locked_until is None


def test_open_session_survives_attacker_failures(app, client):
    make_user(app)
    login(client, environ_overrides=OTHER)
    assert logged_in(client)
    attacker = app.test_client()
    for _ in range(10):
        login(attacker, password="nope-nope-nope", environ_overrides=EVIL)
    assert logged_in(client)  # old behaviour killed this session


def test_throttle_is_identical_for_known_and_unknown_email(app, client):
    make_user(app)
    codes = {}
    for who in ("u@example.com", "ghost@example.com"):
        c = app.test_client()
        seq = [login(c, email=who, password="bad-password-xx").status_code for _ in range(7)]
        codes[who] = seq
        ratelimit.reset_all()
    assert codes["u@example.com"] == codes["ghost@example.com"]


def test_generic_message_for_every_failure(app, client):
    make_user(app)
    make_user(app, email="unc@example.com", confirmed=False)
    msgs = set()
    for email, pw in [("u@example.com", "bad-password-xx"), ("nobody@example.com", "bad-password-xx"), ("unc@example.com", PW)]:
        c = app.test_client()
        r = login(c, email=email, password=pw)
        assert r.status_code == 200
        msgs.add("Invalid email or password." in r.get_data(as_text=True))
    assert msgs == {True}


def test_progressive_delay(app, client, monkeypatch):
    make_user(app)
    for _ in range(3):
        assert login(client, password="bad-password-xx").status_code == 200
    assert login(client, password="bad-password-xx").status_code == 429  # must wait ~2s
    real = time.time
    monkeypatch.setattr(ratelimit.time, "time", lambda: real() + 3)
    assert login(client, password="bad-password-xx").status_code == 200  # allowed again
    # the correct password (after the longer wait) works and resets the counter
    monkeypatch.setattr(ratelimit.time, "time", lambda: real() + 30)
    assert login(client).status_code == 302


def test_unknown_email_costs_one_hash(app, client):
    make_user(app)

    def timed(email):
        ts = []
        for i in range(5):
            c = app.test_client()
            t = time.perf_counter()
            login(c, email=email, password="bad-password-xx", environ_overrides={"REMOTE_ADDR": f"10.0.0.{i + 1}"})
            ts.append(time.perf_counter() - t)
        return sorted(ts)[2]

    known, unknown = timed("u@example.com"), timed("ghost@example.com")
    assert unknown > known * 0.6, (known, unknown)  # before the fix: unknown was ~instant


def test_admin_lock_ends_session_and_blocks_login(app, client):
    uid = make_user(app)
    login(client)
    assert logged_in(client)
    with app.app_context():
        from datetime import datetime, timedelta
        db.session.get(User, uid).locked_until = datetime.utcnow() + timedelta(days=30)
        db.session.commit()
    assert not logged_in(client)
    assert "Invalid email or password." in login(app.test_client(), environ_overrides=OTHER).get_data(as_text=True)


def test_password_change_kills_other_sessions(app):
    make_user(app)
    a, b = app.test_client(), app.test_client()
    login(a)
    login(b)
    assert logged_in(a) and logged_in(b)
    r = post(a, "/account/password", current_password=PW, new_password="Brand-New-Passw0rd", confirm="Brand-New-Passw0rd")
    assert r.status_code == 302
    assert logged_in(a)  # the session that changed it stays alive
    assert not logged_in(b)  # every other device is out
    assert login(app.test_client(), password="Brand-New-Passw0rd", environ_overrides=OTHER).status_code == 302


def test_register_same_response_and_rate_limit(app, client):
    make_user(app, email="taken@example.com")
    r1 = post(app.test_client(), "/auth/register", email="taken@example.com", password=PW, confirm=PW)
    r2 = post(app.test_client(), "/auth/register", email="fresh@example.com", password=PW, confirm=PW)
    assert r1.status_code == r2.status_code == 302 and r1.location == r2.location
    assert len(app.outbox) == 1 and app.outbox[0]["To"] == "fresh@example.com"  # no mail to existing owner
    c = app.test_client()
    codes = [post(c, "/auth/register", email=f"b{i}@example.com", password=PW, confirm=PW).status_code for i in range(8)]
    assert 429 in codes  # per-IP cap (5/hour)


def test_register_timing_is_flat(app):
    app.config["REGISTER_MIN_SECONDS"] = 0.4
    make_user(app, email="taken@example.com")

    def timed(email, i):
        c = app.test_client()
        t = time.perf_counter()
        post(c, "/auth/register", email=email, password=PW, confirm=PW)
        return time.perf_counter() - t

    ratelimit.reset_all()
    ex = sorted(timed("taken@example.com", i) for i in range(2))
    ratelimit.reset_all()
    new = sorted(timed(f"n{i}@example.com", i) for i in range(2))
    assert abs(ex[0] - new[0]) < 0.12, (ex, new)


def test_confirmation_get_is_safe_and_post_confirms(app):
    make_user(app, email="new@example.com", confirmed=False)
    c = app.test_client()
    from app.auth.tokens import make_token
    with app.app_context():
        u = User.query.filter_by(email="new@example.com").one()
        token = make_token(u.id, u.password_hash)
    assert c.get(f"/auth/confirm/{token}").status_code == 200
    with app.app_context():
        assert not User.query.filter_by(email="new@example.com").one().is_confirmed  # a scanner GET did nothing
    r = post(c, f"/auth/confirm/{token}", form_path=f"/auth/confirm/{token}", password=PW)
    assert r.status_code == 302
    with app.app_context():
        assert User.query.filter_by(email="new@example.com").one().is_confirmed
    # reuse is refused
    assert post(c, f"/auth/confirm/{token}", form_path="/auth/login").status_code == 302
    assert "resend" in c.get(f"/auth/confirm/{token}").location


def test_resend_confirmation(app):
    make_user(app, email="new@example.com", confirmed=False)
    make_user(app, email="done@example.com")
    c = app.test_client()
    outs = []
    for email in ("new@example.com", "done@example.com", "ghost@example.com"):
        r = post(c, "/auth/resend", email=email)
        outs.append((r.status_code, r.location))
    assert len(set(outs)) == 1  # identical answer
    assert [m["To"] for m in app.outbox] == ["new@example.com"]
    body = app.outbox[0].get_content()
    assert "/auth/confirm/" in body


def test_resend_is_rate_limited(app):
    make_user(app, email="new@example.com", confirmed=False)
    c = app.test_client()
    for _ in range(6):
        post(c, "/auth/resend", email="new@example.com")
    assert len(app.outbox) == 3  # per-mailbox cap


def test_confirmation_link_dies_when_password_changes(app):
    from app.auth.tokens import make_token
    uid = make_user(app, email="new@example.com", confirmed=False)
    with app.app_context():
        u = db.session.get(User, uid)
        token = make_token(u.id, u.password_hash)
        u.set_password("Another-Passw0rd-1")
        db.session.commit()
    c = app.test_client()
    r = c.get(f"/auth/confirm/{token}")
    assert r.status_code == 302


def test_open_redirect_blocked(app):
    make_user(app)
    for bad in ("//evil.com", "https://evil.com", "/\\evil.com"):
        c = app.test_client()
        r = login(c, path=f"/auth/login?next={bad}")
        assert r.status_code == 302 and "evil.com" not in r.location


def test_logout_revokes_a_copied_cookie(app, client):
    make_user(app)
    login(client)
    thief = app.test_client()
    thief.set_cookie("session", client.get_cookie("session").value)
    post(client, "/auth/logout", form_path="/account/")
    assert thief.get("/account/").status_code == 302


def test_foreign_host_is_rejected(client):
    assert client.get("/", headers={"Host": "evil.example"}).status_code == 400


def test_weak_passwords_are_rejected():
    from app.passwords import weakness
    for bad in ("1234567890", "aaaaaaaaaaaa", "Password123!", "qwertyuiop"):
        assert weakness(bad), bad
    assert weakness("CorrectHorse-Battery9") is None


def test_totp_secret_is_encrypted_in_the_database(app):
    uid = make_user(app)
    with app.app_context():
        u = db.session.get(User, uid)
        u.totp_secret = "JBSWY3DPEHPK3PXP"
        db.session.commit()
        raw = db.session.execute(db.text("select totp_secret from users")).scalar()
        assert raw.startswith("enc:") and "JBSWY3DP" not in raw
        assert u.totp_secret == "JBSWY3DPEHPK3PXP"
