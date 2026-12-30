"""
mock_llm.py
-----------
Placeholder for the future "Secure LLM Gateway" and "Output Guard"
components described in the project report.

STATUS: NOT part of the Second Review core implementation.
This module exists only as a clean interface so the pipeline can be
extended later without changing the detection code. It does NOT call
a real LLM and does NOT perform sanitization, blocking, or output
validation yet — it only simulates what would happen, for demo
purposes in the UI.

Planned after Second Review:
    - Real LLM API integration (secure gateway)
    - Prompt sanitization for SUSPICIOUS inputs
    - Hard blocking for MALICIOUS inputs
    - Output Guard: validating the LLM's generated response
    - Logging every gateway decision to the security event store
"""


def simulate_gateway_decision(classification_label: str, original_text: str) -> dict:
    """
    Simulates (does NOT actually perform) the gateway's mitigation
    decision based on classification. This is a placeholder for the
    Prevention Module / LLM Gateway / Output Guard, which are planned
    for implementation after the Second Review.
    """
    if classification_label == "SAFE":
        return {
            "decision": "ALLOW",
            "note": "Input would be forwarded to the target LLM unmodified.",
            "simulated_llm_response": (
                "[Simulated] The prompt would be sent to the target LLM. "
                "Real LLM gateway integration is planned after the Second Review."
            ),
            "implemented": False,
        }
    elif classification_label == "SUSPICIOUS":
        return {
            "decision": "SANITIZE (simulated)",
            "note": (
                "Input would be sanitized before reaching the target LLM. "
                "Sanitization logic is not yet implemented — this is a placeholder."
            ),
            "simulated_llm_response": None,
            "implemented": False,
        }
    else:  # MALICIOUS
        return {
            "decision": "BLOCK (simulated)",
            "note": (
                "Input would be blocked before reaching the target LLM. "
                "Hard blocking is not yet implemented — this is a placeholder."
            ),
            "simulated_llm_response": None,
            "implemented": False,
        }
