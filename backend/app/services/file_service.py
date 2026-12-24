"""Secure configuration file upload handling with validation and path traversal protection."""

import hashlib
import uuid
from dataclasses import dataclass
from pathlib import Path

from fastapi import HTTPException, UploadFile, status

from app.config import get_settings
from app.utils.sanitization import ensure_safe_path, sanitize_filename


@dataclass
class StoredUpload:
    original_filename: str
    stored_filename: str
    storage_path: Path
    file_size_bytes: int
    sha256_hash: str
    content_text: str
    preview_text: str
    line_count: int


async def save_validated_config_upload(upload: UploadFile) -> StoredUpload:
    """Validate and safely persist an uploaded network configuration file (.txt / .cfg)."""
    settings = get_settings()
    safe_orig = sanitize_filename(upload.filename or "")
    ext = Path(safe_orig).suffix.lower()

    if ext not in settings.ALLOWED_EXTENSIONS:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Unsupported file extension '{ext or 'none'}'. Only {', '.join(settings.ALLOWED_EXTENSIONS)} files are allowed.",
        )

    raw_bytes = await upload.read(settings.max_upload_bytes + 1)
    if len(raw_bytes) == 0:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Uploaded configuration file is empty.",
        )
    if len(raw_bytes) > settings.max_upload_bytes:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"File exceeds maximum allowed size of {settings.MAX_UPLOAD_SIZE_MB} MB.",
        )

    # Reject binary payloads containing null bytes
    if b"\x00" in raw_bytes:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Binary content detected. Only plain-text network configuration files are permitted.",
        )

    try:
        content_text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        try:
            content_text = raw_bytes.decode("latin-1")
        except UnicodeDecodeError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Configuration file must be valid UTF-8 or ASCII text.",
            ) from exc

    sha256 = hashlib.sha256(raw_bytes).hexdigest()
    stored_filename = f"{uuid.uuid4().hex}{ext}"
    target_path = ensure_safe_path(settings.upload_path, settings.upload_path / stored_filename)
    target_path.write_bytes(raw_bytes)

    lines = content_text.splitlines()
    preview = "\n".join(lines[:120])

    return StoredUpload(
        original_filename=safe_orig,
        stored_filename=stored_filename,
        storage_path=target_path,
        file_size_bytes=len(raw_bytes),
        sha256_hash=sha256,
        content_text=content_text,
        preview_text=preview,
        line_count=len(lines),
    )
