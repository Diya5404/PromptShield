"""
security/authorization.py
-------------------------
Role-based access control (RBAC) decorators for protected routes and APIs.
"""

from functools import wraps
from flask import jsonify, redirect, request, url_for, flash

from security.authentication import get_current_user
from security.audit import audit_event


def _wants_json() -> bool:
    return (
        request.path.startswith("/api/")
        or request.is_json
        or request.accept_mimetypes.best == "application/json"
    )


def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        user = get_current_user()
        if not user:
            audit_event("ACCESS_DENIED", request.path, status="UNAUTHENTICATED")
            if _wants_json():
                return jsonify({"success": False, "error": "Authentication required."}), 401
            flash("Please sign in to access this page.")
            return redirect(url_for("login_page", next=request.path))
        return fn(*args, **kwargs)

    return wrapper


def roles_required(*allowed_roles):
    def decorator(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            user = get_current_user()
            if not user:
                audit_event("ACCESS_DENIED", request.path, status="UNAUTHENTICATED")
                if _wants_json():
                    return jsonify({"success": False, "error": "Authentication required."}), 401
                flash("Please sign in to access this resource.")
                return redirect(url_for("login_page", next=request.path))

            if user["role"] not in allowed_roles:
                audit_event(
                    "ACCESS_DENIED",
                    request.path,
                    status="FORBIDDEN",
                    details={"required_roles": list(allowed_roles), "user_role": user["role"]},
                )
                if _wants_json():
                    return jsonify({"success": False, "error": "Insufficient permissions."}), 403
                flash("Access denied: insufficient role privileges.")
                return redirect(url_for("index"))

            return fn(*args, **kwargs)

        return wrapper

    return decorator
