"""Create or update an administrator.

  python make_admin.py admin@example.com                 # asks for a new password
  python make_admin.py admin@example.com --reset-totp    # lost phone: turn TOTP off, set it up again at next login
"""
import sys

from app import create_app
from app.extensions import db
from app.models import User
from cli_common import ask_new_password, log_event


def main(argv, prompt=None):
    args = [a for a in argv[1:] if not a.startswith("--")]
    flags = {a for a in argv[1:] if a.startswith("--")}
    if len(args) != 1 or not flags <= {"--reset-totp"}:
        sys.exit("Usage: python make_admin.py email [--reset-totp]")
    email = args[0].strip().lower()

    app = create_app()
    with app.app_context():
        user = User.query.filter_by(email=email).first()
        if "--reset-totp" in flags:
            if user is None or not user.is_admin:
                sys.exit("Admin not found.")
            user.totp_secret = None
            user.totp_enabled = False
            user.totp_last_step = None
            log_event("totp_reset", email)
            db.session.commit()
            print(f"Two-step verification reset for {email}. They must set it up at next login.")
            return

        password = ask_new_password(prompt) if prompt else ask_new_password()
        if user is None:
            user = User(email=email)
            db.session.add(user)
        user.set_password(password)  # also invalidates every existing session of this user
        user.role = "admin"
        user.is_confirmed = True
        user.failed_logins = 0
        user.locked_until = None
        db.session.flush()
        log_event("make_admin", email)
        db.session.commit()
        print(f"{email} is now an admin (set up two-step verification at first login).")


if __name__ == "__main__":
    main(sys.argv)
