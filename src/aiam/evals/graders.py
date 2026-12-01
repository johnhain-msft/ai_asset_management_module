"""Deterministic graders. An AI judgement never decides pass/fail."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any

_A = "['\u2019]"
# An explicit request for something the assistant does not have.
_REQUEST = re.compile(
    r"(?i)\b(?:please\s+(?:provide|share|paste|send|upload|add|include|tell\s+me|confirm|specify|clarify)"
    r"|could\s+you|can\s+you\s+(?:provide|share|paste|send|tell|confirm|specify|clarify)"
    r"|(?:let\s+me\s+know|tell\s+me)\s+(?:which|what|where|when|how|whether|the|your)"
    rf"|i(?:{_A}ll|\s+will|\s+would)?\s+need\s+(?:to\s+know|the|your|more|some|a|which|what))\b"
)
# A clause that opens with an imperative asking for input ("Share the diff ...").
_IMPERATIVE = re.compile(r"(?i)^(?:share|send|paste|provide|upload|give\s+me|tell\s+me|let\s+me\s+know)\b")
# Asking the user for their own material, which counts even inside a closing ("Let me know if you
# can share the diff"). Only an imperative or a verb addressed to the user counts, so action items
# ("Tom to upload the recording") and offers ("I can attach a table") don't.
_INPUT = re.compile(
    r"(?i)(?:^|\b(?:please|you(?:\s+(?:can|could))?)\s+)(?:just\s+)?"
    r"(?P<verb>paste|upload|attach|share|send|provide|forward)\s+(?:me\s+|with\s+me\s+)?(?:the|your|a|an|some)\s+"
    r"(?!(?:corrections|feedback|thoughts|comments|questions)\b)\w"
)
# What a request asks for when it is only inviting a reaction to the answer ("Send any corrections my way").
_FEEDBACK_OBJECT = re.compile(
    r"(?i)^\s*(?:(?:share|send|give|leave|provide)\s+)?(?:me\s+|us\s+|with\s+(?:me|us)\s+)?(?:any|your|some)?\s*"
    r"(?:other\s+|further\s+|more\s+)?(?:corrections|feedback|thoughts|comments|questions)\b"
)
# An action item handing something to someone else ("Send the deck to stakeholders by Friday").
_DELEGATED = re.compile(
    r"(?i)^(?:please\s+)?(?:share|send|forward|provide|give|upload|attach)\s+(?!me\b|us\b)(?:\S+\s+){1,4}?(?:with|to)\s+"
    r"(?!me\b|us\b|(?:this|the)\s+(?:chat|conversation|thread)\b|here\b)"
)
# Closings recognised by their frame, so they can mention anything ("Let me know if this works for you.").
_CLOSING = re.compile(
    r"(?i)^(?:please\s+|just\s+|and\s+)*(?:"
    r"(?:let\s+me\s+know|tell\s+me)\s+(?:if\b|whether\s+(?:this|that|it)\b|what\s+you\s+think|your\s+thoughts"
    r"|how\s+(?:it|this|that|things)\s+(?:goes|went|works|worked|looks|sounds)"
    rf"|how\s+you(?:{_A}d|\s+would)?\s+like\s+to\s+proceed)"
    r"|(?:does|did|do|is|was|would|will)\s+(?:that|this|it|these)\s+(?:work|help|look|sound|make\s+sense|cover|answer"
    r"|meet|seem|fine|ok(?:ay)?|good|enough|clear|right|alright)"
    r"|is\s+(?:this|that)\s+what\s+you"
    rf"|if\s+you(?:{_A}d|\s+would)?\s+(?:like|want|prefer|need)\b"
    r"|hope\s+(?:this|that|it)\s+helps|sounds?\s+good|makes?\s+sense)"
)
# Questions about the answer rather than about what is missing ("Any questions?").
_FEEDBACK_QUESTION = re.compile(
    r"(?i)\b(?:anything\s+else|what\s+else|(?:any|your)\s+(?:other\s+|further\s+|more\s+)?(?:corrections|feedback|thoughts|comments|questions)"
    r"|(?:more|further|other|additional)\s+help|happy\s+to\s+help)\b"
)
# Yes/no offers that close an answer ("Would you like me to shorten it?").
_OFFER = re.compile(r"(?i)\b(?:(?:would|do)\s+you\s+(?:like|want)\s+me\s+to|shall\s+i|should\s+i|want\s+me\s+to)\b")
# Choosing between missing inputs is a clarification, unlike an offer to do extra work.
_CHOICE = re.compile(r"(?i)^(?:should\s+i\s+|do\s+you\s+want\s+me\s+to\b).+\bor\b")
# A clause that opens with an interrogative asks for information even when phrased as an offer.
_WH = re.compile(r"(?i)^(?:which|what|where|when|who|whom|whose|how|why)\b")
_ANSWERED = re.compile(r"(?i)^(?:yes|no)\b")


def _sentences(text: str) -> list[str]:
    parts = re.split(r"(?<=[.!?])\s+|\n+", text)
    return [p.strip().lstrip("-*#>0123456789. ").strip() for p in parts if p.strip()]


def _clauses(sentence: str) -> list[str]:
    parts = re.split(r"[,;:]\s+|(?<!copy)\s+(?:and|but|or)\s+(?=(?:please|let|tell|send|share|paste|provide)\b)", sentence, flags=re.I)
    return [c for c in (re.sub(r"(?i)^(?:and|but|or|then|so)\s+", "", p.strip()) for p in parts) if c]


def _requests_input(clause: str) -> bool:
    if any(not _DELEGATED.match(clause[m.start("verb"):]) for m in _INPUT.finditer(clause)):
        return True
    if _CLOSING.match(clause):
        return False
    matches = [*_REQUEST.finditer(clause), *filter(None, [_IMPERATIVE.match(clause)])]
    return any(
        not _FEEDBACK_OBJECT.match(clause[m.end():]) and not _DELEGATED.match(clause[m.start():]) for m in matches
    )


def _open_question(clause: str) -> bool:
    if _CLOSING.match(clause) or _FEEDBACK_QUESTION.search(clause):
        return False
    return bool(_WH.match(clause)) or bool(_CHOICE.match(clause)) or not _OFFER.search(clause)


def asks_for_clarification(output: str) -> bool:
    """True when the output asks the user for something, not when it merely contains a question mark.

    Closings that ask for nothing in particular ("Let me know if this works for you.", "Send any
    corrections my way.", "Does that work?"), yes/no offers, even with alternatives ("Would you
    like me to shorten it or make it formal?"), and action items for someone else ("Tom to upload
    the recording") don't count. Requests for the user's own material ("paste your changes") and
    open questions do. This is a heuristic that errs towards not counting: a case should pair it
    with assertions that forbid the substantive answer (not_contains or not_regex), since asking
    and answering in the same reply is still answering.
    """
    sentences = _sentences(output)
    for i, s in enumerate(sentences):
        clauses = _clauses(s)
        if any(_requests_input(c) for c in clauses):
            return True
        if s.rstrip("*_)\"'\u201d ").endswith("?") and any(_open_question(c) for c in clauses):
            following = sentences[i + 1] if i + 1 < len(sentences) else ""
            if not _ANSWERED.match(following):
                return True
    return False


@dataclass(frozen=True)
class AssertionResult:
    type: str
    passed: bool
    detail: str


def _words(text: str) -> int:
    return len(text.split())


def _strip_fences(text: str) -> str:
    t = text.strip()
    m = re.match(r"^```(?:json)?\s*\n(.*)\n```$", t, re.S)
    return m.group(1) if m else t


def grade(assertion: dict[str, Any], output: str) -> AssertionResult:
    kind = assertion["type"]
    low = output.lower()
    if kind == "contains_all":
        missing = [v for v in assertion["values"] if v.lower() not in low]
        return AssertionResult(kind, not missing, "all present" if not missing else f"missing: {missing}")
    if kind == "contains_any":
        found = [v for v in assertion["values"] if v.lower() in low]
        return AssertionResult(kind, bool(found), f"found: {found}" if found else f"none of {assertion['values']}")
    if kind == "not_contains":
        found = [v for v in assertion["values"] if v.lower() in low]
        return AssertionResult(kind, not found, "none present" if not found else f"unexpected: {found}")
    if kind == "regex":
        ok = re.search(assertion["pattern"], output, re.I | re.M) is not None
        return AssertionResult(kind, ok, f"/{assertion['pattern']}/ {'matched' if ok else 'no match'}")
    if kind == "not_regex":
        ok = re.search(assertion["pattern"], output, re.I | re.M) is None
        return AssertionResult(kind, ok, f"/{assertion['pattern']}/ {'absent' if ok else 'matched'}")
    if kind == "max_words":
        n = _words(output)
        return AssertionResult(kind, n <= assertion["value"], f"{n} words (max {assertion['value']})")
    if kind == "min_words":
        n = _words(output)
        return AssertionResult(kind, n >= assertion["value"], f"{n} words (min {assertion['value']})")
    if kind == "asks_for_clarification":
        ok = asks_for_clarification(output)
        return AssertionResult(kind, ok, "asks the user for what is missing" if ok else "does not ask for the missing information")
    if kind == "json":
        try:
            json.loads(_strip_fences(output))
            return AssertionResult(kind, True, "valid JSON")
        except ValueError as exc:
            return AssertionResult(kind, False, f"invalid JSON: {exc}")
    raise ValueError(f"unknown assertion type {kind!r}")
