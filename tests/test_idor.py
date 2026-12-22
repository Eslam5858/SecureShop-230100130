from app.extensions import db
from app.models import Order, UserProfile
from conftest import login, make_user, post


def test_user_cannot_reach_other_users_data(app):
    victim = make_user(app, email="victim@example.com")
    make_user(app, email="attacker@example.com")
    with app.app_context():
        o = Order(user_id=victim, subtotal=100, discount=0, total=100)
        db.session.add(o)
        db.session.add(UserProfile(user_id=victim, full_name="Victim Secret", address="Secret St"))
        db.session.commit()
        oid, ref = o.id, o.public_id
    c = app.test_client()
    login(c, email="attacker@example.com")
    assert c.get(f"/orders/{ref}").status_code == 404  # even with the real reference
    assert c.get(f"/orders/{oid}").status_code == 404  # guessing numbers gets nothing
    owner = app.test_client()
    login(owner, email="victim@example.com")
    assert owner.get(f"/orders/{ref}").status_code == 200
    for path in ("/orders", "/account/", f"/account/?user_id={victim}"):
        html = c.get(path).get_data(as_text=True)
        assert "Victim Secret" not in html and ref not in html
    # injected user_id in the profile form must be ignored
    post(c, "/account/", full_name="x", user_id=str(victim), id="1")
    with app.app_context():
        assert UserProfile.query.filter_by(user_id=victim).one().full_name == "Victim Secret"
    for path in ("/admin/", "/admin/users", "/admin/audit"):
        assert c.get(path).status_code == 403
