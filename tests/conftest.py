import os
import re
import sys
import tempfile

import pytest

# make `import app` work when running pytest from any directory
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from app import create_app, ratelimit  # noqa: E402
from app.extensions import db  # noqa: E402
from app.models import User  # noqa: E402

KEY = "k" * 48
PW = "CorrectHorse-Battery9"


@pytest.fixture()
def app(tmp_path):
    outbox = []
    app = create_app(
        {
            "TESTING": True,
            "SECRET_KEY": KEY,
            "SQLALCHEMY_DATABASE_URI": f"sqlite:///{tmp_path/'t.db'}",
            "WTF_CSRF_ENABLED": True,
            "MAIL_OUTBOX": outbox,
            "REGISTER_MIN_SECONDS": 0.05,
            "ADMIN_REQUIRE_TOTP": True,
        }
    )
    app.outbox = outbox
    ratelimit.reset_all()
    yield app
    ratelimit.reset_all()


@pytest.fixture()
def client(app):
    return app.test_client()


def csrf(client, path):
    html = client.get(path).get_data(as_text=True)
    m = re.search(r'name="csrf_token"[^>]*value="([^"]+)"', html) or re.search(
        r'value="([^"]+)"[^>]*name="csrf_token"', html
    )
    assert m, f"no csrf token on {path}"
    return m.group(1)


def make_user(app, email="u@example.com", password=PW, role="user", credit=0, confirmed=True):
    with app.app_context():
        u = User(email=email, role=role, is_confirmed=confirmed, store_credit=credit)
        u.set_password(password)
        db.session.add(u)
        db.session.commit()
        return u.id


def login(client, email="u@example.com", password=PW, path="/auth/login", **kw):
    tok = csrf(client, path)
    return client.post(path, data={"email": email, "password": password, "csrf_token": tok}, **kw)


def post(client, path, form_path=None, **data):
    tok = csrf(client, form_path or path)
    data["csrf_token"] = tok
    return client.post(path, data=data)
