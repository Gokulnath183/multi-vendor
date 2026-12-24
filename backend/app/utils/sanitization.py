"""Sanitization utilities to protect AI prompts, logs, and storage from untrusted config data."""

import re
from pathlib import Path

# Redact obvious plaintext secrets/hashes before sending normalized config context to Gemini
_SECRET_PATTERNS = [
    re.compile(r"(password\s+[0-9]?\s*)(\S+)", re.IGNORECASE),
    re.compile(r"(secret\s+[0-9]?\s*)(\S+)", re.IGNORECASE),
    re.compile(r"(auth\s+(?:md5|sha|sha256|sha512)\s+)(\S+)", re.IGNORECASE),
    re.compile(r"(priv\s+(?:des|3des|aes\s+\d+)\s+)(\S+)", re.IGNORECASE),
    re.compile(r"(set\s+password\s+ENC\s+)(\S+)", re.IGNORECASE),
    re.compile(r"(community\s+)(\S+)(\s+(?:RO|RW))", re.IGNORECASE),
]

_CONTROL_CHAR_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def sanitize_filename(filename: str) -> str:
    """Strip directory components and dangerous characters from uploaded filenames."""
    base = Path(filename or "config.txt").name
    cleaned = re.sub(r"[^A-Za-z0-9._-]", "_", base).strip("._")
    return cleaned or "config.txt"


def sanitize_text_for_ai(text: str, max_length: int = 3000) -> str:
    """Strip control characters, redact obvious secrets, and cap length for AI inputs."""
    if not text:
        return ""
    cleaned = _CONTROL_CHAR_RE.sub("", str(text))
    for pattern in _SECRET_PATTERNS:
        if pattern.groups == 3:
            cleaned = pattern.sub(r"\1[REDACTED]\3", cleaned)
        else:
            cleaned = pattern.sub(r"\1[REDACTED]", cleaned)
    return cleaned[:max_length]


def ensure_safe_path(base_dir: Path, candidate: Path) -> Path:
    """Prevent path traversal by verifying resolved path remains inside base_dir."""
    resolved_base = base_dir.resolve()
    resolved_candidate = candidate.resolve()
    try:
        resolved_candidate.relative_to(resolved_base)
    except ValueError as exc:
        raise ValueError("Unsafe file path outside allowed directory.") from exc
    return resolved_candidate
