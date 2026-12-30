"""
security/authentication.py
--------------------------
Argon2 password verification and Flask session lifecycle helpers.
"""

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError, InvalidHashError
from flask import session

from database import repository

_ph = PasswordHasher()


def hash_password(plain_password: str) -> str:
    return _ph.hash(plain_password)


def verify_password(password_hash: str, plain_password: str) -> bool:
    if not password_hash or not plain_password:
        return False
    try:
        return _ph.verify(password_hash, plain_password)
    except (VerifyMismatchError, InvalidHashError):
        return False


def authenticate_user(username: str, password: str) -> dict | None:
    user = repository.get_user_by_username((username or "").strip())
    if not user or not user.get("is_active"):
        return None
    if not verify_password(user["password_hash"], password):
        return None
    repository.touch_user_login(user["id"])
    return {
        "id": user["id"],
        "username": user["username"],
        "email": user["email"],
        "role": user["role"],
        "permissions": user["permissions"],
    }


def login_user_session(user: dict) -> None:
    session.clear()
    session.permanent = True
    session["user_id"] = user["id"]
    session["username"] = user["username"]
    session["role"] = user["role"]


def logout_user_session() -> None:
    session.clear()


def get_current_user() -> dict | None:
    uid = session.get("user_id")
    username = session.get("username")
    role = session.get("role")
    if not uid or not username:
        return None
    return {"id": uid, "username": username, "role": role or "viewer"}
