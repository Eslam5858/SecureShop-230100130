"""Confirm a user by hand (e.g. when email is not set up).  python confirm_user.py email"""
import sys

from app import create_app
from app.extensions import db
from app.models import User
from cli_common import log_event


def main(argv):
    if len(argv) != 2:
        sys.exit("Usage: python confirm_user.py email")
    app = create_app()
    with app.app_context():
        user = User.query.filter_by(email=argv[1].strip().lower()).first()
        if user is None:
            sys.exit("User not found")
        user.is_confirmed = True
        user.failed_logins = 0
        user.locked_until = None
        log_event("confirm_user", user.email)
        db.session.commit()
        print(f"{user.email} confirmed and unlocked")


if __name__ == "__main__":
    main(sys.argv)
