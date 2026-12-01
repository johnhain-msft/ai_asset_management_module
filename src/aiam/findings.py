"""Findings produced by pipeline checks, with renderers for humans and CI."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass

SEVERITIES = ("error", "warning", "notice")


@dataclass(frozen=True)
class Finding:
    severity: str
    code: str
    message: str
    asset: str | None = None
    file: str | None = None
    line: int | None = None

    def __post_init__(self) -> None:
        if self.severity not in SEVERITIES:
            raise ValueError(f"unknown severity {self.severity!r}")


def has_errors(findings: list[Finding]) -> bool:
    return any(f.severity == "error" for f in findings)


def _escape_annotation(text: str) -> str:
    return text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def render(findings: list[Finding], fmt: str) -> str:
    if fmt == "json":
        return json.dumps([asdict(f) for f in findings], indent=2)
    if fmt == "github":
        lines = []
        for f in findings:
            props = []
            if f.file:
                props.append(f"file={f.file}")
            if f.line:
                props.append(f"line={f.line}")
            props.append(f"title={f.code}")
            lines.append(f"::{f.severity} {','.join(props)}::{_escape_annotation(f.message)}")
        return "\n".join(lines)
    if fmt == "text":
        if not findings:
            return "No findings."
        lines = []
        for f in findings:
            where = f.file or f.asset or "-"
            if f.line:
                where += f":{f.line}"
            lines.append(f"{f.severity.upper():8} {f.code:28} {where}\n         {f.message}")
        return "\n".join(lines)
    raise ValueError(f"unknown format {fmt!r}")


def markdown_summary(title: str, findings: list[Finding]) -> str:
    errors = sum(f.severity == "error" for f in findings)
    warnings = sum(f.severity == "warning" for f in findings)
    status = "❌ failed" if errors else "✅ passed"
    out = [f"### {title}: {status}", "", f"{errors} error(s), {warnings} warning(s).", ""]
    if findings:
        out += ["| Severity | Check | Location | Message |", "|---|---|---|---|"]
        for f in findings:
            where = (f.file or f.asset or "-") + (f":{f.line}" if f.line else "")
            msg = f.message.replace("|", "\\|").replace("\n", " ")
            out.append(f"| {f.severity} | `{f.code}` | `{where}` | {msg} |")
    return "\n".join(out) + "\n"
