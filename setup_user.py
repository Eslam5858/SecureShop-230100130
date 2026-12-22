"""Create or reset a confirmed test user.  python setup_user.py email credit_in_EGP"""
import sys

from app import create_app
from app.extensions import db
from app.models import User
from cli_common import ask_new_password, change_credit, log_event


def main(argv, prompt=None):
    if len(argv) != 3:
        sys.exit("Usage: python setup_user.py email credit_in_EGP   (password is asked, hidden)")
    email = argv[1].strip().lower()
    credit = int(argv[2])
    if credit < 0 or credit > 1_000_000:
        sys.exit("Credit must be between 0 and 1,000,000 EGP.")
    password = ask_new_password(prompt) if prompt else ask_new_password()

    app = create_app()
    with app.app_context():
        user = User.query.filter_by(email=email).first()
        if user is None:
            user = User(email=email)
            db.session.add(user)
        user.set_password(password)  # before the first flush: password_hash is NOT NULL
        db.session.flush()  # the ledger row needs user.id
        user.is_confirmed = True
        user.failed_logins = 0
        user.locked_until = None
        change_credit(user, credit * 100 - user.store_credit, "setup_user.py")
        log_event("setup_user", email, f"credit set to {credit} EGP")
        db.session.commit()
        print(f"{email} ready | credit {credit} EGP")


if __name__ == "__main__":
    main(sys.argv)
