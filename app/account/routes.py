from flask import render_template, redirect, url_for, flash, session
from flask_login import login_required, current_user

from . import bp
from .forms import ProfileForm, ChangePasswordForm
from ..extensions import db
from ..models import Order, UserProfile
from ..ratelimit import too_many
from ..utils import session_tag


def get_profile():
    profile = current_user.profile
    if profile is None:
        profile = UserProfile(user_id=current_user.id)
        db.session.add(profile)
        db.session.commit()
    return profile


@bp.route("/", methods=["GET", "POST"])
@login_required
def profile():
    # always the logged-in user's own data: no user id in the URL (no IDOR)
    prof = get_profile()
    form = ProfileForm(obj=prof)
    if form.validate_on_submit():
        prof.full_name = (form.full_name.data or "").strip()
        prof.phone = (form.phone.data or "").strip()
        prof.address = (form.address.data or "").strip()
        db.session.commit()
        flash("Profile updated.", "info")
        return redirect(url_for("account.profile"))

    recent = (
        Order.query.filter_by(user_id=current_user.id)
        .order_by(Order.id.desc())
        .limit(5)
        .all()
    )
    return render_template("account/profile.html", form=form, orders=recent)


@bp.route("/password", methods=["GET", "POST"])
@login_required
def password():
    form = ChangePasswordForm()
    if form.validate_on_submit():
        # stop someone with a hijacked session from guessing the current password
        if too_many(f"pw:{current_user.id}", limit=5, window_seconds=900):
            flash("Too many attempts. Try again later.", "danger")
            return render_template("account/password.html", form=form), 429

        if not current_user.check_password(form.current_password.data):
            flash("Current password is incorrect.", "danger")
        else:
            current_user.set_password(form.new_password.data)
            db.session.commit()
            # every OTHER session (and any old email link) dies; this one stays alive
            session["pwfp"] = session_tag(current_user)
            flash("Password changed. Other devices were logged out.", "info")
            return redirect(url_for("account.profile"))
    return render_template("account/password.html", form=form)