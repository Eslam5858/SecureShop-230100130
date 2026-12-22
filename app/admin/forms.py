from flask_wtf import FlaskForm
from wtforms import (
    StringField, TextAreaField, DecimalField, IntegerField, BooleanField, SubmitField, PasswordField,
)
from wtforms.validators import (
    DataRequired, InputRequired, Length, NumberRange, Optional, Email, Regexp,
)


class ProductForm(FlaskForm):
    name = StringField("Name", validators=[DataRequired(), Length(max=120)])
    description = TextAreaField("Description", validators=[Length(max=2000)])
    price = DecimalField(
        "Price (EGP)", places=2,
        validators=[InputRequired(), NumberRange(min=0.01, max=1000000)],
    )
    stock = IntegerField("Stock", validators=[InputRequired(), NumberRange(min=0, max=100000)])
    is_active = BooleanField("Visible in shop")
    submit = SubmitField("Save")


class CouponForm(FlaskForm):
    code = StringField(
        "Code (leave empty to generate)",
        validators=[Optional(), Regexp(r"^[A-Za-z0-9-]{4,32}$", message="4-32 letters, digits or dashes.")],
    )
    percent = IntegerField("Discount %", validators=[InputRequired(), NumberRange(min=1, max=50)])
    days = IntegerField("Valid for (days)", validators=[InputRequired(), NumberRange(min=1, max=365)])
    max_uses = IntegerField("Max uses", validators=[InputRequired(), NumberRange(min=1, max=1000)])
    owner_email = StringField(
        "Only for this email (optional)", validators=[Optional(), Email(), Length(max=255)]
    )
    submit = SubmitField("Create coupon")


class TotpSetupForm(FlaskForm):
    password = PasswordField("Your password", validators=[DataRequired(), Length(max=128)])
    code = StringField("Code from the app", validators=[DataRequired(), Length(min=6, max=8)])
    submit = SubmitField("Turn on two-step verification")
