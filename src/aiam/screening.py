"""Sensitive-content screening for contributed text: secrets, personal data, hidden characters."""

from __future__ import annotations

import re
from dataclasses import dataclass

# (code, severity, compiled pattern, message)
_SECRET_PATTERNS = [
    ("secret-private-key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"), "Private key material"),
    ("secret-github-token", re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{40,})\b"), "GitHub token"),
    ("secret-aws-key", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "AWS access key id"),
    ("secret-connection-string", re.compile(r"(?i)\b(AccountKey|SharedAccessKey|Password)=[^;\s]{8,}"), "Connection-string credential"),
    ("secret-jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"), "JSON Web Token"),
    (
        "secret-assignment",
        re.compile(r"(?i)\b(api[_-]?key|client[_-]?secret|secret|password|access[_-]?token)\b\s*[:=]\s*['\"]?[A-Za-z0-9_\-/+=.]{16,}"),
        "Credential assignment",
    ),
]

_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,})\b")
_US_SSN = re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b")
_PHONE = re.compile(r"(?<![\w-])(?:\+?1[\s.-]?)?(?!\(?8(?:00|88|77|66|55|44|33)\)?[\s.-])\(?\d{3}\)?[\s.-](?!555[\s.-]01\d\d)\d{3}[\s.-]\d{4}(?![\w-])")
_CARD_CANDIDATE = re.compile(r"\b(?:\d[ -]?){13,19}\b")

# Characters that change how text renders without being visible (Trojan Source, hidden instructions).
_HIDDEN_CHARS = {
    "\u200b": "ZERO WIDTH SPACE",
    "\u200c": "ZERO WIDTH NON-JOINER",
    "\u200d": "ZERO WIDTH JOINER",
    "\u2060": "WORD JOINER",
    "\u2062": "INVISIBLE TIMES",
    "\u2063": "INVISIBLE SEPARATOR",
    "\u2064": "INVISIBLE PLUS",
    "\u202a": "LEFT-TO-RIGHT EMBEDDING",
    "\u202b": "RIGHT-TO-LEFT EMBEDDING",
    "\u202c": "POP DIRECTIONAL FORMATTING",
    "\u202d": "LEFT-TO-RIGHT OVERRIDE",
    "\u202e": "RIGHT-TO-LEFT OVERRIDE",
    "\u2066": "LEFT-TO-RIGHT ISOLATE",
    "\u2067": "RIGHT-TO-LEFT ISOLATE",
    "\u2068": "FIRST STRONG ISOLATE",
    "\u2069": "POP DIRECTIONAL ISOLATE",
}
_TAG_CHARS = re.compile("[\U000e0000-\U000e007f]")


@dataclass(frozen=True)
class Hit:
    code: str
    severity: str
    line: int
    message: str


def _luhn_ok(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        n = int(ch)
        if i % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total > 0 and total % 10 == 0


def _redact(value: str) -> str:
    return value[:4] + "…" if len(value) > 6 else "…"


def scan_text(
    text: str,
    allow_email_domains: list[str] | None = None,
    blocked_markers: list[str] | None = None,
    allow_emails: list[str] | None = None,
) -> list[Hit]:
    allow = {d.lower() for d in (allow_email_domains or [])}
    allowed_exact = {e.lower() for e in (allow_emails or [])}
    markers = [m.lower() for m in (blocked_markers or [])]
    hits: list[Hit] = []
    if text.startswith("\ufeff"):
        text = text[1:]
    for lineno, line in enumerate(text.splitlines(), start=1):
        for code, pattern, label in _SECRET_PATTERNS:
            m = pattern.search(line)
            if m:
                hits.append(Hit(code, "error", lineno, f"{label} detected ({_redact(m.group(0))}). Remove it and rotate the credential."))
        for m in _EMAIL.finditer(line):
            full_email = m.group(0).lower()
            domain = m.group(1).lower()
            if full_email not in allowed_exact and not any(domain == d or domain.endswith("." + d) for d in allow):
                hits.append(Hit("pii-email", "error", lineno, f"Email address in non-example domain '{domain}'. Use an example.com address."))
        if _US_SSN.search(line):
            hits.append(Hit("pii-ssn", "error", lineno, "Value shaped like a US Social Security number."))
        for m in _CARD_CANDIDATE.finditer(line):
            digits = re.sub(r"\D", "", m.group(0))
            if 13 <= len(digits) <= 19 and _luhn_ok(digits):
                hits.append(Hit("pii-payment-card", "error", lineno, "Number that passes the Luhn check for a payment card."))
                break
        if _PHONE.search(line):
            hits.append(Hit("pii-phone", "warning", lineno, "Value shaped like a phone number. Use a fictional 555-01xx number if it is an example."))
        lowered = line.lower()
        for marker in markers:
            if marker in lowered:
                hits.append(Hit("classification-marker", "error", lineno, f"Contains the marker '{marker}'. Content with this marking cannot be published to a shared library."))
        for ch, name in _HIDDEN_CHARS.items():
            if ch in line:
                hits.append(Hit("hidden-character", "error", lineno, f"Invisible character U+{ord(ch):04X} {name} can hide or reorder instructions."))
        if _TAG_CHARS.search(line):
            hits.append(Hit("hidden-character", "error", lineno, "Unicode tag characters (U+E0000 block) can smuggle invisible instructions."))
    return hits
