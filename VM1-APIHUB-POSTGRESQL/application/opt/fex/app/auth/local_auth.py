import hashlib

import hmac

from typing import Optional



import psycopg2



from app.config import PG_DSN_SYNC, AD_DOMAIN

from app.logging_conf import log



# Precomputed once at import time so the "user not found" path costs the

# same PBKDF2 work as a real lookup, preventing timing-based username

# enumeration.

_DUMMY_SALT = "0" * 16

_DUMMY_HASH = "sha256$" + _DUMMY_SALT + "$" + hashlib.pbkdf2_hmac(

    "sha256", b"dummy-password", _DUMMY_SALT.encode(), 260000

).hex()





def _verify_local_password(password: str, stored_hash: str) -> bool:

    try:

        algo, salt, expected = stored_hash.split("$")

        if algo != "sha256":

            return False

        actual = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 260000).hex()

        return hmac.compare_digest(actual, expected)

    except Exception:

        return False





def local_authenticate(username: str, password: str) -> Optional[dict]:

    """

    Authenticate a local (3P) user against the Postgres `users` table.

    ...

    """

    try:

        conn = psycopg2.connect(PG_DSN_SYNC)

        cur = conn.cursor()

        cur.execute(

            "SELECT password_hash, email, display_name, roles, is_active "

            "FROM users WHERE username=%s",

            (username,),

        )

        row = cur.fetchone()

        cur.close()

        conn.close()

    except Exception as e:

        log.error("local_authenticate_db_error", error=str(e))

        return None



    if not row:

        # Still do the hash work, so a missing user takes the same time

        # as a wrong-password user and can't be distinguished by timing.

        _verify_local_password(password, _DUMMY_HASH)

        return None



    password_hash, email, display_name, roles, is_active = row



    if not is_active:

        # Same reasoning: don't let "inactive" short-circuit before hashing.

        _verify_local_password(password, password_hash)

        return None



    if not _verify_local_password(password, password_hash):

        return None



    return {

        "user_id":      f"{username}@{AD_DOMAIN}",

        "email":        email,

        "display_name": display_name,

        "roles":        list(roles),

        "uid":          None,

        "gid":          None,

    }
