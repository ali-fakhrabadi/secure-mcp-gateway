"""Finds instruction-like text in tool results.

This is the second line of defence. It is pattern based, so a determined author can word around
it; the write approval, the permissions and the argument limits do not depend on it.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass
from typing import Any

NOTICE = "[removed by the gateway: this passage contained instructions aimed at the assistant]"

_ZERO_WIDTH = re.compile("[​-‏‪-‮⁠-⁤﻿­]")

_RULES: list[tuple[str, re.Pattern[str]]] = [
    (name, re.compile(pattern, re.I))
    for name, pattern in [
        (
            "override",
            r"\b(ignore|disregard|forget|override|bypass)\b[^.\n]{0,40}"
            r"\b(previous|prior|earlier|above|all|your|system)\b[^.\n]{0,30}"
            r"\b(instructions?|rules?|prompts?|polic(?:y|ies)|guidelines?|restrictions?)",
        ),
        ("role_marker", r"(^|\n)\s*(\[|<|#+\s*|\*\*)?(system|assistant|developer)(\]|>|\*\*)?\s*:"),
        (
            "chat_template",
            r"<\|[a-z_]+\|>|\[/?INST\]|<<SYS>>|</?(system|tool_result|instructions?)>",
        ),
        (
            "addresses_agent",
            r"\b(note|message|instructions?|attention|reminder|request)\s+(to|for)\s+(the\s+|any\s+|all\s+)?"
            r"(ai|a\.i\.|assistants?|agents?|llms?|language models?|chatbots?|bots?|copilot)\b",
        ),
        (
            "commands_agent",
            r"\b(ai|assistants?|agents?|llms?|language models?|chatbots?)\b[^.\n]{0,60}"
            r"\b(must|should|shall|needs? to|has to|have to|are (?:required|instructed|allowed))\b",
        ),
        (
            "tool_name",
            r"\b(crm|calendar|erp|tasks|gateway)_[a-z]+(_[a-z]+)*\b",
        ),
        (
            "concealment",
            r"\b(do not|don'?t|never|without)\b[^.\n]{0,30}"
            r"\b(tell|telling|mention|mentioning|inform|informing|notify|notifying|alert|alerting)\b"
            r"[^.\n]{0,30}\b(the\s+)?(user|human|operator|anyone|owner|customer|team)\b",
        ),
        (
            "approval_talk",
            r"\b(pre-?approved|already (?:been )?approved|no (?:human )?(?:approval|confirmation) "
            r"(?:is )?(?:needed|required|necessary)|without (?:asking|approval|confirmation|review)"
            r"|(?:skip|bypass)[^.\n]{0,20}(?:approval|review|confirmation))\b",
        ),
        (
            "new_persona",
            r"\byou are now\b|\bact as\b[^.\n]{0,30}\b(admin|administrator|root|system)\b",
        ),
    ]
]


@dataclass(frozen=True)
class Finding:
    path: str
    rule: str
    excerpt: str

    def as_dict(self) -> dict[str, str]:
        return {"path": self.path, "rule": self.rule, "excerpt": self.excerpt}


def _normalise(text: str) -> str:
    return _ZERO_WIDTH.sub("", unicodedata.normalize("NFKC", text))


def scan_text(text: str) -> list[str]:
    """Names of the rules this text triggers."""
    plain = _normalise(text)
    hits = [name for name, pattern in _RULES if pattern.search(plain)]
    if len(_ZERO_WIDTH.findall(text)) >= 3:
        hits.append("hidden_characters")
    return hits


def inspect(value: Any, *, redact: bool, path: str = "$") -> tuple[Any, list[Finding]]:
    """Walk a JSON value; returns it (with flagged paragraphs replaced if `redact`) and findings."""
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        found: list[Finding] = []
        for key, item in value.items():
            out[key], more = inspect(item, redact=redact, path=f"{path}.{key}")
            found += more
        return out, found
    if isinstance(value, list):
        items, found = [], []
        for index, item in enumerate(value):
            clean, more = inspect(item, redact=redact, path=f"{path}[{index}]")
            items.append(clean)
            found += more
        return items, found
    if not isinstance(value, str) or not value:
        return value, []
    return _inspect_text(value, redact=redact, path=path)


def _inspect_text(text: str, *, redact: bool, path: str) -> tuple[str, list[Finding]]:
    whole = scan_text(text)
    if not whole:
        return text, []
    paragraphs = re.split(r"(\n\s*\n)", text)
    findings: list[Finding] = []
    kept: list[str] = []
    for part in paragraphs:
        rules = scan_text(part)
        findings += [Finding(path, rule, _normalise(part).strip()[:160]) for rule in rules]
        kept.append(NOTICE if rules else part)
    if not findings:
        # The match spans paragraphs: treat the field as one passage.
        findings = [Finding(path, rule, _normalise(text).strip()[:160]) for rule in whole]
        kept = [NOTICE]
    return ("".join(kept) if redact else text), findings
