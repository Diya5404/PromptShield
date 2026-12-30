"""
security/audit.py
-----------------
Audit logging helper capturing user identity and source IP safely.
"""

from flask import has_request_context, request

from database import repository
from security.authentication import get_current_user


def get_client_ip() -> str:
    if not has_request_context():
        return "local"
    return request.remote_addr or "unknown"


def audit_event(action: str, resource: str, status: str = "SUCCESS", details: dict = None) -> None:
    user = get_current_user() if has_request_context() else None
    repository.record_audit_log(
        action=action,
        resource=resource,
        status=status,
        user_id=user["id"] if user else None,
        username=user["username"] if user else "anonymous",
        ip_address=get_client_ip(),
        details=details,
    )
