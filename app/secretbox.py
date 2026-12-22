"""Encrypts small secrets stored in the database (key derived from SECRET_KEY)."""
import base64
import hashlib

from cryptography.fernet import Fernet, InvalidToken
from flask import current_app

PREFIX = "enc:"


def _fernet() -> Fernet:
    key = hashlib.sha256(b"totp-at-rest:" + current_app.config["SECRET_KEY"].encode()).digest()
    return Fernet(base64.urlsafe_b64encode(key))


def seal(value):
    return None if value is None else PREFIX + _fernet().encrypt(value.encode()).decode()


def unseal(value):
    if value is None or not value.startswith(PREFIX):
        return value  # row written before encryption; upgraded at start-up
    try:
        return _fernet().decrypt(value[len(PREFIX):].encode()).decode()
    except InvalidToken:
        return ""  # SECRET_KEY changed: fail closed, reset with make_admin.py --reset-totp
