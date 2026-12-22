"""Add (or remove) store credit.  python grant_credit.py email amount_in_EGP"""
import sys

from app import create_app
from app.extensions import db
from app.models import User
from cli_common import change_credit, log_event

MAX_EGP = 100_000


def main(argv):
    if len(argv) != 3:
        sys.exit("Usage: python grant_credit.py email amount_in_EGP")
    email = argv[1].strip().lower()
    amount = int(argv[2])
    if amount == 0 or abs(amount) > MAX_EGP:
        sys.exit(f"Amount must be non-zero and at most {MAX_EGP} EGP in absolute value.")

    app = create_app()
    with app.app_context():
        user = User.query.filter_by(email=email).first()
        if user is None:
            sys.exit("User not found")
        if user.store_credit + amount * 100 < 0:
            sys.exit("Balance cannot go below zero.")
        change_credit(user, amount * 100, "grant_credit.py")
        log_event("grant_credit", email, f"{amount:+d} EGP")
        db.session.commit()
        print(f"{email} now has {user.store_credit / 100:.2f} EGP")


if __name__ == "__main__":
    main(sys.argv)
