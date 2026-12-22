"""Rejects passwords that are long enough but easy to guess."""

COMMON = {
    "password", "passw0rd", "p@ssword", "p@ssw0rd", "qwerty", "qwertyuiop", "letmein",
    "welcome", "iloveyou", "admin", "administrator", "secureshop", "userpass",
    "adminpass", "football", "monkey", "dragon", "sunshine", "princess",
}
SEQUENCES = ("01234567890123456789", "abcdefghijklmnopqrstuvwxyz", "qwertyuiopasdfghjklzxcvbnm")


def weakness(password: str, email: str = ""):
    """Return why the password is weak, or None."""
    low = password.lower()
    core = low.strip("0123456789!@#$%^&*._- ")
    local = email.lower().split("@")[0]
    if low.isdigit():
        return "Do not use digits only."
    if len(set(low)) < 5:
        return "Use more different characters."
    if core in COMMON or low in COMMON or any(low in s or low in s[::-1] for s in SEQUENCES):
        return "This password is too common."
    if len(local) >= 4 and local in low:
        return "Do not include your email name."
    return None
