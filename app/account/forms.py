from flask_wtf import FlaskForm
from wtforms import StringField, PasswordField, SubmitField
from wtforms.validators import DataRequired, Length, EqualTo, Optional, Regexp, ValidationError
from flask_login import current_user

from ..passwords import weakness


class ProfileForm(FlaskForm):
    # only these three fields can ever be changed from this form
    full_name = StringField("Full name", validators=[Length(max=100)])
    phone = StringField(
        "Phone",
        validators=[Optional(), Regexp(r"^[0-9+\-\s]{7,20}$", message="Enter a valid phone number.")],
    )
    address = StringField("Address", validators=[Length(max=255)])
    submit = SubmitField("Save changes")


class ChangePasswordForm(FlaskForm):
    current_password = PasswordField("Current password", validators=[DataRequired(), Length(max=128)])
    new_password = PasswordField("New password", validators=[DataRequired(), Length(min=10, max=128)])
    confirm = PasswordField("Confirm new password", validators=[DataRequired(), EqualTo("new_password")])
    submit = SubmitField("Change password")

    def validate_new_password(self, field):
        reason = weakness(field.data or "", current_user.email)
        if reason:
            raise ValidationError(reason)