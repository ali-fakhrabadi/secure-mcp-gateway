"""Secret values come from the environment and must never reach a log, a record or a client."""

from __future__ import annotations

import logging
import os
import re
from typing import Any

MASK = "[secret]"

# Common credential formats. Values loaded with `require` are masked whatever they look like.
_PATTERNS = [
    re.compile(r"sk-[A-Za-z0-9_-]{16,}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"),
    re.compile(
        r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)", re.S
    ),
    re.compile(r"(?i)\bauthorization:\s*bearer\s+[A-Za-z0-9._~+/=-]{8,}"),
    # Elsewhere the word is also plain English ("bearer certificates"), so the next word has to
    # look like a token: a digit, mixed case or a symbol in it, or longer than words get.
    re.compile(
        r"\b(?i:bearer)\s+(?=[A-Za-z0-9._~+/=-]*(?:\d|[a-z][A-Z]|[_~+=])|[A-Za-z]{24})"
        r"[A-Za-z0-9._~+/=-]{12,}"
    ),
    re.compile(r"(?i)\b(postgres(?:ql)?://[^:/\s]+:)[^@\s]+(?=@)"),
]

_known: set[str] = set()


class MissingSecret(RuntimeError):
    pass


def require(name: str, *, min_length: int = 16) -> str:
    """Read a secret from the environment and remember it for masking."""
    value = os.environ.get(name, "").strip()
    if not value:
        raise MissingSecret(f"environment variable {name} is not set")
    if len(value) < min_length:
        raise MissingSecret(f"environment variable {name} is shorter than {min_length} characters")
    _known.add(value)
    return value


def scrub_text(text: str) -> str:
    for value in _known:
        if value in text:
            text = text.replace(value, MASK)
    for pattern in _PATTERNS:
        text = pattern.sub(lambda m: (m.group(1) if m.lastindex else "") + MASK, text)
    return text


def scrub(value: Any) -> Any:
    """Mask secrets anywhere inside a JSON-like value, keys included."""
    if isinstance(value, str):
        return scrub_text(value)
    if isinstance(value, dict):
        return {scrub_text(str(k)): scrub(v) for k, v in value.items()}
    if isinstance(value, list | tuple):
        return [scrub(v) for v in value]
    return value


class ScrubFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        record.msg = scrub_text(record.getMessage())
        record.args = None
        if record.exc_info:
            formatter = logging.Formatter()
            record.exc_text = scrub_text(formatter.formatException(record.exc_info))
        return True


def configure_logging(level: str = "INFO") -> None:
    handler = logging.StreamHandler()
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s %(message)s"))
    handler.addFilter(ScrubFilter())
    logging.basicConfig(level=level, handlers=[handler], force=True)
    for noisy in ("httpx2", "httpcore2", "mcp"):
        logging.getLogger(noisy).setLevel(logging.WARNING)
