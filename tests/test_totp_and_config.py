import base64

import pytest

from app import create_app, totp


def test_rfc6238_vectors():
    secret = base64.b32encode(b"12345678901234567890").decode().rstrip("=")
    # RFC 6238 appendix B (SHA-1), last 6 digits of the 8-digit values
    assert totp._hotp(secret, 59 // 30) == "287082"
    assert totp._hotp(secret, 1111111109 // 30) == "081804"
    assert totp._hotp(secret, 1234567890 // 30) == "005924"


def test_verify_window_and_replay():
    s = totp.new_secret()
    step = totp.current_step(1_000_000)
    code = totp._hotp(s, step)
    assert totp.verify(s, code, now=1_000_000) == step
    assert totp.verify(s, code, last_used_step=step, now=1_000_000) is None  # replay
    assert totp.verify(s, totp._hotp(s, step + 1), now=1_000_000) == step + 1  # drift
    assert totp.verify(s, totp._hotp(s, step + 5), now=1_000_000) is None
    assert totp.verify(s, "abc123", now=1_000_000) is None
    assert totp.verify("", "000000", now=1_000_000) is None


@pytest.mark.parametrize("key", [None, "", "short", "x" * 31, "change-me", "put-a-long-random-string-here"])
def test_refuses_weak_secret_key(tmp_path, key):
    with pytest.raises(RuntimeError, match="SECRET_KEY"):
        create_app({"TESTING": True, "SECRET_KEY": key, "SQLALCHEMY_DATABASE_URI": f"sqlite:///{tmp_path/'a.db'}"})


def test_production_needs_mail_and_secure_cookie(tmp_path):
    base = {"SECRET_KEY": "k" * 40, "SQLALCHEMY_DATABASE_URI": f"sqlite:///{tmp_path/'a.db'}", "IS_PRODUCTION": True}
    with pytest.raises(RuntimeError, match="MAIL_SERVER"):
        create_app(dict(base, SESSION_COOKIE_SECURE=True))
    with pytest.raises(RuntimeError, match="SESSION_COOKIE_SECURE"):
        create_app(dict(base, MAIL_SERVER="smtp.example.com", SESSION_COOKIE_SECURE=False))
    create_app(dict(base, MAIL_SERVER="smtp.example.com", SESSION_COOKIE_SECURE=True))


def test_security_headers_present(client):
    r = client.get("/")
    for h in ("Content-Security-Policy", "X-Frame-Options", "X-Content-Type-Options", "Referrer-Policy"):
        assert h in r.headers
