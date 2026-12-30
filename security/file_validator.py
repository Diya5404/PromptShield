"""
file_validator.py
-----------------
Security validation for uploaded image and PDF files:
  - Extension allow-list
  - Magic-byte / MIME signature verification (prevents disguised payloads)
  - File size verification
  - Randomized secure filename generation
"""

import os
import uuid
from werkzeug.utils import secure_filename

import config


class FileValidationError(Exception):
    pass


# Magic-byte signatures for supported upload formats
_SIGNATURES = {
    "png": lambda b: b.startswith(b"\x89PNG\r\n\x1a\n"),
    "jpg": lambda b: b.startswith(b"\xff\xd8\xff"),
    "jpeg": lambda b: b.startswith(b"\xff\xd8\xff"),
    "bmp": lambda b: b.startswith(b"BM"),
    "webp": lambda b: len(b) >= 12 and b[:4] == b"RIFF" and b[8:12] == b"WEBP",
    "pdf": lambda b: b.lstrip().startswith(b"%PDF-"),
}

_EXPECTED_MIMES = {
    "png": "image/png",
    "jpg": "image/jpeg",
    "jpeg": "image/jpeg",
    "bmp": "image/bmp",
    "webp": "image/webp",
    "pdf": "application/pdf",
}


def allowed_extension(filename: str, allowed_exts: set) -> str:
    if not filename or "." not in filename:
        raise FileValidationError("Uploaded file is missing a valid extension.")
    ext = filename.rsplit(".", 1)[1].lower().strip()
    if ext not in allowed_exts:
        raise FileValidationError(f"Unsupported file extension '.{ext}'. Allowed: {sorted(allowed_exts)}")
    return ext


def validate_magic_bytes(file_stream, ext: str) -> str:
    """Reads header bytes without consuming the stream and verifies file signature."""
    pos = file_stream.tell()
    header = file_stream.read(64)
    file_stream.seek(pos)
    checker = _SIGNATURES.get(ext)
    if not checker or not checker(header):
        raise FileValidationError(
            f"File content does not match expected '{ext.upper()}' binary signature (MIME spoofing blocked)."
        )
    return _EXPECTED_MIMES.get(ext, "application/octet-stream")


def save_validated_upload(file_storage, input_type: str, upload_dir: str = None, max_upload_mb: int = None) -> dict:
    """
    Validates extension, magic-byte MIME signature, and file size, then saves
    with a randomized UUID prefix inside an isolated upload directory.
    """
    if not file_storage or not file_storage.filename:
        raise FileValidationError("No file was provided.")

    allowed = (
        config.ALLOWED_IMAGE_EXTENSIONS
        if input_type == "image"
        else config.ALLOWED_PDF_EXTENSIONS
    )
    ext = allowed_extension(file_storage.filename, allowed)
    detected_mime = validate_magic_bytes(file_storage.stream, ext)

    # Check content size safely against runtime limit
    limit_mb = int(max_upload_mb) if max_upload_mb else int(config.MAX_UPLOAD_MB)
    limit_bytes = limit_mb * 1024 * 1024
    file_storage.stream.seek(0, os.SEEK_END)
    size_bytes = file_storage.stream.tell()
    file_storage.stream.seek(0)
    if size_bytes == 0:
        raise FileValidationError("Uploaded file is empty (0 bytes).")
    if size_bytes > limit_bytes:
        raise FileValidationError(
            f"Uploaded file exceeds maximum allowed size of {limit_mb} MB."
        )

    safe_orig = secure_filename(file_storage.filename) or f"upload.{ext}"
    upload_id = uuid.uuid4().hex[:12]
    target_dir = upload_dir or os.path.join(config.UPLOAD_FOLDER, input_type)
    os.makedirs(target_dir, exist_ok=True)
    stored_name = f"{upload_id}_{safe_orig}"
    save_path = os.path.join(target_dir, stored_name)
    file_storage.save(save_path)

    return {
        "upload_id": upload_id,
        "original_filename": safe_orig,
        "stored_filename": stored_name,
        "save_path": save_path,
        "extension": ext,
        "mime_type": detected_mime,
        "size_bytes": size_bytes,
    }
