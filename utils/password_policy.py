"""Password policy for the knock password.

The knock sequence is derived from the password with plain SHA-256, so anyone who
guesses the password can compute the sequence. The policy rules out passwords that
appear in dictionaries.
"""

from config.settings import MIN_PASSWORD_LENGTH

COMMON_WORDS = ("password", "admin", "qwerty", "letmein", "welcome", "12345", "abc123")


def weak_reasons(password: str) -> list[str]:
    """Return why *password* is too weak (an empty list means it is acceptable)."""
    reasons = []
    if len(password) < MIN_PASSWORD_LENGTH:
        reasons.append(f"minimal {MIN_PASSWORD_LENGTH} karakter")
    if not any(c.islower() for c in password):
        reasons.append("harus memuat huruf kecil")
    if not any(c.isupper() for c in password):
        reasons.append("harus memuat huruf besar")
    if not any(c.isdigit() for c in password):
        reasons.append("harus memuat angka")
    if any(word in password.lower() for word in COMMON_WORDS):
        reasons.append("mengandung kata yang umum dipakai")
    return reasons
