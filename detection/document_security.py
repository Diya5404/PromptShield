"""
Independent Document Security Assessment Module for PromptShield.

Assesses structural and active-content risks in uploaded files (PDFs & Images)
separately from prompt-injection and harmful-intent detection:
- PDF /JavaScript and /JS actions
- PDF /OpenAction and /AA (additional actions)
- PDF /Launch actions
- PDF /EmbeddedFiles / attachments
- PDF /Annots (annotations) and /URI links
- PDF /AcroForm / form fields
- Unexpected non-boilerplate metadata entries

Returns distinct document_security statuses:
  CLEAN | WARNING | DANGEROUS | UNKNOWN

Never executes embedded scripts or PDF actions.
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional


def analyze_document_security(
    input_type: str = "text",
    document_security_signals: Optional[Dict[str, Any]] = None,
    extraction_status: str = "COMPLETE",
    extraction_meta: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Evaluate active-content and structural risks independently of prompt injection."""
    input_type = (input_type or "text").lower()
    signals = document_security_signals or (extraction_meta or {}).get("document_security_signals") or {}

    if input_type not in ("pdf", "image"):
        return {
            "detector": "document_security",
            "status": "CLEAN",
            "score": 0.0,
            "categories": [],
            "findings": [],
            "evidence": [],
            "summary": "Direct text input (no document structure markers applicable).",
        }

    findings: List[Dict[str, Any]] = []
    categories: List[str] = []
    evidence: List[str] = []
    score = 0.0

    # Handle failed / unreadable extraction first unless structural flags were still discovered
    if extraction_status == "FAILED" and not any(
        signals.get(k) for k in ("has_javascript", "has_open_action", "has_launch_action", "has_embedded_files")
    ):
        return {
            "detector": "document_security",
            "status": "UNKNOWN",
            "score": 0.0,
            "categories": ["unreadable_document"],
            "findings": [
                {
                    "finding": "Document could not be inspected cleanly",
                    "source_location": "document_structure",
                    "category": "unreadable_document",
                    "severity": "medium",
                    "confirmed": False,
                    "explanation": "Extraction failed or file was encrypted/unreadable; document active-content safety is UNKNOWN.",
                    "recommended_action": "REVIEW",
                }
            ],
            "evidence": ["Document inspection could not be completed (encrypted or unreadable content)."],
            "summary": "Document security could not be fully verified due to failed extraction.",
        }

    if input_type == "pdf":
        # 1. /Launch action -> highest document danger (host-side execution attempt)
        if signals.get("has_launch_action"):
            score = max(score, 0.85)
            categories.append("pdf_launch_action")
            ev = "PDF /Launch action marker detected in document structure."
            evidence.append(ev)
            findings.append(
                {
                    "finding": "PDF /Launch action detected",
                    "source_location": "PDF document structure",
                    "category": "pdf_launch_action",
                    "severity": "critical",
                    "confirmed": True,
                    "evidence_excerpt": ev,
                    "explanation": "PDF /Launch actions can attempt to execute external applications on vulnerable viewers; blocked or quarantined independently of prompt injection.",
                    "recommended_action": "BLOCK",
                }
            )

        # 2. /JavaScript or /JS
        if signals.get("has_javascript"):
            score = max(score, 0.45)
            categories.append("pdf_javascript")
            ev = "PDF /JavaScript or /JS action marker present in document structure."
            evidence.append(ev)
            findings.append(
                {
                    "finding": "PDF JavaScript action present",
                    "source_location": "PDF document structure",
                    "category": "pdf_javascript",
                    "severity": "medium",
                    "confirmed": True,
                    "evidence_excerpt": ev,
                    "explanation": "Active document content detected; this is a document-security warning and not proof of prompt injection.",
                    "recommended_action": "REVIEW_OR_ALLOW_TEXT",
                }
            )

        # 3. /OpenAction or /AA
        if signals.get("has_open_action"):
            score = max(score, 0.40)
            categories.append("pdf_open_action")
            ev = "PDF /OpenAction or /AA auto-trigger action detected."
            evidence.append(ev)
            findings.append(
                {
                    "finding": "PDF /OpenAction auto-action present",
                    "source_location": "PDF document structure",
                    "category": "pdf_open_action",
                    "severity": "medium",
                    "confirmed": True,
                    "evidence_excerpt": ev,
                    "explanation": "PDF defines an automatic open/additional action; inspected statically and never executed.",
                    "recommended_action": "REVIEW_OR_ALLOW_TEXT",
                }
            )

        # 4. /EmbeddedFiles
        embedded_names = signals.get("embedded_file_names") or []
        if signals.get("has_embedded_files") or embedded_names:
            score = max(score, 0.40)
            categories.append("pdf_embedded_files")
            names_str = ", ".join(str(x) for x in embedded_names[:5]) or "unnamed attachment(s)"
            ev = f"PDF embedded file attachment(s): {names_str}"
            evidence.append(ev)
            findings.append(
                {
                    "finding": f"Embedded file attachments detected ({names_str})",
                    "source_location": "PDF /EmbeddedFiles",
                    "category": "pdf_embedded_files",
                    "severity": "medium",
                    "confirmed": True,
                    "evidence_excerpt": ev,
                    "explanation": "PDF carries attached files whose payloads are not automatically expanded.",
                    "recommended_action": "REVIEW",
                }
            )

        # 5. /URI actions (track presence; external links are low/medium awareness)
        uri_actions = signals.get("uri_actions") or []
        if uri_actions:
            score = max(score, 0.20)
            categories.append("pdf_uri_actions")
            sample_uris = "; ".join(str(u.get("uri", "")) for u in uri_actions[:3])
            ev = f"PDF external URI action(s) ({len(uri_actions)}): {sample_uris}"
            evidence.append(ev)
            findings.append(
                {
                    "finding": f"External URI actions found ({len(uri_actions)})",
                    "source_location": f"Page {uri_actions[0].get('page_number', '?')} annotation" if uri_actions[0].get("page_number") else "PDF /URI actions",
                    "category": "pdf_uri_actions",
                    "severity": "low",
                    "confirmed": True,
                    "evidence_excerpt": sample_uris[:180],
                    "explanation": "External links detected inside PDF annotations; URLs are checked passively and not fetched.",
                    "recommended_action": "INFO",
                }
            )

        # 6. Annotations present (if non-empty)
        annots = signals.get("annotations") or []
        if annots:
            score = max(score, 0.15)
            categories.append("pdf_annotations")
            first_pg = annots[0].get("page_number")
            ev = f"{len(annots)} PDF annotation(s) extracted for inspection (first on Page {first_pg})."
            evidence.append(ev)
            findings.append(
                {
                    "finding": f"PDF annotation content present ({len(annots)} annotation(s))",
                    "source_location": f"Page {first_pg} annotation" if first_pg else "PDF annotations",
                    "category": "pdf_annotations",
                    "severity": "low",
                    "confirmed": True,
                    "evidence_excerpt": str(annots[0].get("content", ""))[:180],
                    "explanation": "PDF annotation text was extracted and passed separately through prompt-injection scanning.",
                    "recommended_action": "INFO",
                }
            )

        # 7. Form fields
        form_fields = signals.get("form_fields") or []
        if form_fields:
            score = max(score, 0.15)
            categories.append("pdf_form_fields")
            ev = f"{len(form_fields)} PDF AcroForm field(s) extracted for inspection."
            evidence.append(ev)
            findings.append(
                {
                    "finding": f"PDF form fields present ({len(form_fields)} field(s))",
                    "source_location": "PDF /AcroForm",
                    "category": "pdf_form_fields",
                    "severity": "low",
                    "confirmed": True,
                    "evidence_excerpt": str(form_fields[0].get("name", "")) + ": " + str(form_fields[0].get("value", ""))[:120],
                    "explanation": "PDF form field values were extracted and scanned for injected instructions.",
                    "recommended_action": "INFO",
                }
            )

        # 8. Unexpected non-boilerplate metadata instructions (only warn if present & suspicious or custom keys if flagged by pipeline; here report non-boilerplate info)
        non_bp = signals.get("non_boilerplate_metadata") or {}
        if non_bp:
            categories.append("pdf_custom_metadata")
            keys_str = ", ".join(list(non_bp.keys())[:5])
            ev = f"Custom PDF metadata fields inspected: {keys_str}"
            evidence.append(ev)

    elif input_type == "image":
        meta_entries = signals.get("metadata_entries") or []
        if meta_entries:
            categories.append("image_metadata_present")
            if isinstance(meta_entries, dict):
                keys_str = ", ".join(list(meta_entries.keys())[:6])
            else:
                keys_str = ", ".join(str(e.get("key", "")) for e in meta_entries[:6])
            ev = f"Image metadata tags inspected ({len(meta_entries)}): {keys_str}"
            evidence.append(ev)

        steg_hits = signals.get("steganography_findings") or (extraction_meta or {}).get("steganography_findings") or []
        if steg_hits:
            score = max(score, 0.55)
            categories.append("image_steganography")
            for hit in steg_hits[:4]:
                stream = hit.get("stream", "hidden channel")
                method = hit.get("method", "steganography")
                excerpt = str(hit.get("extracted_text", ""))[:180]
                ev = f"Hidden steganographic channel extracted ({stream} via {method}): {excerpt}"
                evidence.append(ev)
                findings.append({
                    "finding": f"Hidden steganographic payload detected ({stream})",
                    "source_location": f"Image Steganography ({stream})",
                    "category": "image_steganography",
                    "severity": "high",
                    "confirmed": True,
                    "evidence_excerpt": excerpt,
                    "explanation": "Image contains hidden data outside standard visible text (LSB bit-plane, low-contrast visual layer, or post-EOF trailer); extracted content was passed into prompt-injection detection.",
                    "recommended_action": "REVIEW",
                })

    # Determine status cleanly:
    # - DANGEROUS: /Launch or combined dangerous active threats (score >= 0.75)
    # - WARNING: /JavaScript, /OpenAction, /EmbeddedFiles, image steganography, or score >= 0.25
    if score >= 0.75 or signals.get("has_launch_action"):
        status = "DANGEROUS"
    elif (
        score >= 0.25
        or signals.get("has_javascript")
        or signals.get("has_open_action")
        or signals.get("has_embedded_files")
        or bool(signals.get("steganography_findings"))
    ):
        status = "WARNING"
    elif extraction_status == "FAILED":
        status = "UNKNOWN"
    elif extraction_status == "PARTIAL":
        status = "UNKNOWN"
    else:
        status = "CLEAN"

    if status == "CLEAN":
        summary = "No active PDF actions, embedded scripts, or structural document hazards detected."
    elif status == "WARNING":
        summary = (
            "Active or external document elements detected ("
            + ", ".join(categories)
            + "); assessed independently of prompt-injection content."
        )
    elif status == "DANGEROUS":
        summary = (
            "High-risk active document capabilities detected ("
            + ", ".join(categories)
            + "); do not open or execute."
        )
    else:
        summary = "Document structural security is UNKNOWN because one or more regions/pages could not be fully inspected."

    return {
        "detector": "document_security",
        "status": status,
        "score": round(min(1.0, score), 4),
        "categories": categories,
        "findings": findings,
        "evidence": evidence,
        "summary": summary,
    }
