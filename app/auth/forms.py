from flask_wtf import FlaskForm
from wtforms import StringField, PasswordField, SubmitField
from wtforms.validators import DataRequired, Email, Length, EqualTo, ValidationError

from ..passwords import weakness


class RegisterForm(FlaskForm):
    email = StringField("Email", validators=[DataRequired(), Email(), Length(max=255)])
    password = PasswordField("Password", validators=[DataRequired(), Length(min=10, max=128)])
    confirm = PasswordField("Confirm password", validators=[DataRequired(), EqualTo("password")])
    submit = SubmitField("Create account")

    def validate_password(self, field):
        reason = weakness(field.data or "", self.email.data or "")
        if reason:
            raise ValidationError(reason)


class LoginForm(FlaskForm):
    email = StringField("Email", validators=[DataRequired(), Length(max=255)])
    password = PasswordField("Password", validators=[DataRequired(), Length(max=128)])
    submit = SubmitField("Log in")


class TotpForm(FlaskForm):
    code = StringField("Authenticator code", validators=[DataRequired(), Length(min=6, max=8)])
    submit = SubmitField("Verify")


class ResendForm(FlaskForm):
    email = StringField("Email", validators=[DataRequired(), Email(), Length(max=255)])
    submit = SubmitField("Send a new link")


class ConfirmForm(FlaskForm):
    password = PasswordField("Password", validators=[DataRequired(), Length(max=128)])
    submit = SubmitField("Confirm my account")
