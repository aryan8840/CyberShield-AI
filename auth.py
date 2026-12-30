from pwdlib import PasswordHash
import jwt
import os
from datetime import datetime, timedelta, timezone

password_hash = PasswordHash.recommended()

ALGORITHM = "HS256"


def hash_password(password):
    return password_hash.hash(password)


def verify_password(password, hashed_password):
    return password_hash.verify(password, hashed_password)


def create_token(username):

    secret_key = os.environ["CYBERSHIELD_SECRET"]

    payload = {
        "sub": username,
        "exp": datetime.now(timezone.utc) + timedelta(hours=1)
    }

    return jwt.encode(
        payload,
        secret_key,
        algorithm=ALGORITHM
    )


def verify_token(token):

    secret_key = os.environ["CYBERSHIELD_SECRET"]

    try:
        payload = jwt.decode(
            token,
            secret_key,
            algorithms=[ALGORITHM],
            options={"require": ["sub", "exp"]}
        )

        return payload["sub"]

    except jwt.InvalidTokenError:
        return None