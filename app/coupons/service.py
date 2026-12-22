import re
from datetime import datetime, timezone

from ..extensions import db
from ..models import Coupon, CouponRedemption

CODE_RE = re.compile(r"^[A-Z0-9-]{4,32}$")


def now_utc():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def normalize(code):
    code = (code or "").strip().upper()
    return code if CODE_RE.match(code) else None


def validate_coupon(code, user):
    """Return a valid Coupon or None. Every failure looks the same to the caller."""
    code = normalize(code)
    if not code or not user.is_authenticated:
        return None
    coupon = Coupon.query.filter_by(code=code).first()
    if coupon is None or not coupon.is_active:
        return None
    if coupon.expires_at <= now_utc():
        return None
    if coupon.used_count >= coupon.max_uses:
        return None
    if coupon.owner_email and coupon.owner_email != user.email:
        return None
    already = CouponRedemption.query.filter_by(
        coupon_id=coupon.id, user_id=user.id
    ).first()
    if already:
        return None
    return coupon


def discount_for(total, coupon):
    # integer math, computed server-side from the stored percent
    return total * coupon.percent // 100