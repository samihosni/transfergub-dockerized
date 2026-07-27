"""WebDAV app-password hashing + reversible storage.

App-passwords are high-entropy secrets WE generate (token_urlsafe). For *verification*
a salted pbkdf2-HMAC-SHA256 is ample (stored as pbkdf2_sha256$<iters>$<salt>$<hash>).
Per-user secrets are ALSO kept **encrypted at rest** (Fernet, key derived from
SESSION_SECRET) so the owner can reveal/copy their own password later instead of it
being lost after one showing — the recipient's own scoped, revocable credential.
The generated secret is URL/Basic-safe and contains no ':' (HTTP Basic splits on the
first colon).
"""
import base64
import hashlib
import hmac
import os
import secrets

from cryptography.fernet import Fernet, InvalidToken

from app.config import SESSION_SECRET

_ALGO = "pbkdf2_sha256"
_ITERATIONS = 200_000

# Fernet key derived from the server's SESSION_SECRET — app-passwords are encrypted
# at rest, never stored in plaintext. (Rotating SESSION_SECRET invalidates reveals,
# which is acceptable: users can always Reset to mint a fresh one.)
_fernet = Fernet(base64.urlsafe_b64encode(
    hashlib.sha256(("fex-webdav-apppw:" + (SESSION_SECRET or "")).encode()).digest()))


def encrypt(plaintext: str) -> str:
    return _fernet.encrypt(plaintext.encode("utf-8")).decode("ascii")


def decrypt(token: str):
    """Return the plaintext, or None if the token is missing/undecryptable."""
    if not token:
        return None
    try:
        return _fernet.decrypt(token.encode("ascii")).decode("utf-8")
    except (InvalidToken, Exception):
        return None


def generate() -> str:
    """A fresh ~20-char app-password (base64url alphabet: A-Za-z0-9_-, no colon)."""
    return secrets.token_urlsafe(15)


def hash_pw(password: str) -> str:
    salt = os.urandom(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, _ITERATIONS)
    return f"{_ALGO}${_ITERATIONS}${salt.hex()}${dk.hex()}"


def verify(password: str, stored: str) -> bool:
    if not password or not stored:
        return False
    try:
        algo, iters, salt_hex, hash_hex = stored.split("$", 3)
        if algo != _ALGO:
            return False
        dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"),
                                 bytes.fromhex(salt_hex), int(iters))
        return hmac.compare_digest(dk.hex(), hash_hex)
    except Exception:
        return False
