from itsdangerous import URLSafeTimedSerializer, BadSignature, SignatureExpired
from flask import current_app

from ..utils import pw_fingerprint

SALT = "email-confirm"
MAX_AGE = 900  # 15 minutes


def _serializer():
    return URLSafeTimedSerializer(current_app.config["SECRET_KEY"])


def make_token(user_id: int, password_hash: str) -> str:
    # bound to the password: changing it kills outstanding links
    return _serializer().dumps({"uid": user_id, "ph": pw_fingerprint(password_hash)}, salt=SALT)


def read_token(token: str):
    try:
        return _serializer().loads(token, salt=SALT, max_age=MAX_AGE)
    except (BadSignature, SignatureExpired):
        return None
