"""
security/csrf.py
----------------
Session-bound CSRF protection for HTML forms and authenticated browser requests.
"""

import hmac
import secrets
from flask import current_app, jsonify, redirect, request, session, url_for, flash, abort


def generate_csrf_token() -> str:
    token = session.get("_csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["_csrf_token"] = token
    return token


def validate_csrf_request() -> bool:
    """Validates CSRF token from form body or X-CSRF-Token header."""
    if not current_app.config.get("CSRF_ENABLED", True):
        return True
    expected = session.get("_csrf_token")
    provided = (
        request.form.get("csrf_token")
        or request.headers.get("X-CSRF-Token")
        or ""
    )
    if not expected or not provided:
        return False
    return hmac.compare_digest(str(expected), str(provided))


def require_csrf():
    """Enforces CSRF on form POSTs and browser-session state changes."""
    if request.method in ("GET", "HEAD", "OPTIONS", "TRACE"):
        return None
    if not current_app.config.get("CSRF_ENABLED", True):
        return None

    # Allow stateless API clients (no session cookie present) on public /api/analyze & /api/chat
    # unless a browser session cookie is active, while ALWAYS enforcing CSRF on form & admin routes.
    is_public_stateless_api = request.path in ("/api/analyze", "/api/chat") and not session.get("_csrf_token") and not session.get("user_id")
    if is_public_stateless_api and request.is_json:
        return None

    if not validate_csrf_request():
        if request.path.startswith("/api/") or request.is_json:
            return jsonify({"success": False, "error": "Invalid or missing CSRF token."}), 403
        abort(403, description="Invalid or missing CSRF token.")
    return None
