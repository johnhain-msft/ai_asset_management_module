"""Turn a contribution submission into a proposed change (files + PR text).

Runs before anything is committed: schema validation, sensitive-content screening and the
same static checks CI runs, so secrets never reach git history and contributors get feedback
in seconds. The contributor's email is never written into the repository.
"""

from __future__ import annotations

import re
import uuid
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path
from typing import Any

import io

import jsonschema
from ruamel.yaml import YAML
from ruamel.yaml.comments import CommentedMap, CommentedSeq
from ruamel.yaml.scalarstring import DoubleQuotedScalarString, LiteralScalarString

from ..catalog import KIND_DIRS, Asset, Catalog, _parse_yaml_file
from ..config import Governance, load_schema
from ..governance import CODEOWNERS_PATH, generate_codeowners
from ..screening import scan_text
from ..semver import parse as parse_semver
from ..validate import ENTRYPOINT_BY_KIND, validate_asset

SURFACE_BY_KIND = {"prompt": "m365-prompt-gallery", "agent": "m365-copilot-agent"}
VIA_BY_SOURCE = {"teams-form": "teams-intake", "maker-export": "maker-export", "drift-capture": "drift-capture"}
ALLOWED_PATH = re.compile(r"^assets/(prompts|agents)/[a-z0-9]+(-[a-z0-9]+)*/[A-Za-z0-9._-]+$")


class SubmissionRejected(Exception):
    def __init__(self, message: str, problems: list[dict[str, Any]]):
        super().__init__(message)
        self.problems = problems


@dataclass
class ProposedChange:
    submission_id: str
    asset_id: str
    kind: str
    change: str  # new | improvement
    version: str
    branch: str
    files: dict[str, bytes]
    pr_title: str
    pr_body: str
    warnings: list[dict[str, Any]] = field(default_factory=list)
    # The base commit the change was computed from; the PR branch is built on it.
    base_sha: str | None = None
    # Where policy.yaml (`codeowners_path`) keeps the generated CODEOWNERS file: the one path a
    # change may write besides the asset directories. A provider checks it against the files.
    codeowners_path: str = CODEOWNERS_PATH


def slugify(title: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", title.lower()).strip("-")
    slug = re.sub(r"-{2,}", "-", slug)[:56].strip("-")
    return slug if len(slug) >= 3 else f"asset-{slug}".strip("-")


def normalize_submission(submission: dict[str, Any]) -> dict[str, Any]:
    """Forms send every field, so blank optional answers arrive as "". Drop them, and trim
    single-line answers, before validation; multi-line text keeps its inner layout."""
    out: dict[str, Any] = {}
    for key, value in submission.items():
        if isinstance(value, str):
            value = value.strip() if "\n" not in value.strip() else value.strip("\n").rstrip()
            if value == "":
                continue
        elif isinstance(value, dict):
            value = {k: v.strip() if isinstance(v, str) else v for k, v in value.items() if not (isinstance(v, str) and not v.strip())}
        elif isinstance(value, list):
            value = [v.strip() if isinstance(v, str) else v for v in value if not (isinstance(v, str) and not v.strip())]
            if not value:
                continue
        out[key] = value
    return out


def _schema_problems(submission: dict[str, Any], schema: dict[str, Any]) -> list[dict[str, Any]]:
    v = jsonschema.Draft202012Validator(schema)
    return [
        {"field": "/".join(str(p) for p in e.absolute_path) or "(submission)", "code": "submission-schema", "message": e.message}
        for e in sorted(v.iter_errors(submission), key=lambda e: list(e.absolute_path))
    ]


def _screen(submission: dict[str, Any], gov: Governance) -> tuple[list[dict], list[dict]]:
    cfg = gov.policy.get("sensitive_content", {})
    errors, warnings = [], []
    fields = ["title", "purpose", "display_prompt", "short_description", "content", "example_input", "expected_output", "change_summary"]
    texts = [(f, submission.get(f)) for f in fields] + [(f"conversation_starters/{i}", s) for i, s in enumerate(submission.get("conversation_starters") or [])]
    for name, text in texts:
        if not isinstance(text, str):
            continue
        for hit in scan_text(text, cfg.get("allow_email_domains"), cfg.get("blocked_markers")):
            item = {"field": name, "code": hit.code, "message": f"line {hit.line}: {hit.message}"}
            (errors if hit.severity == "error" else warnings).append(item)
    return errors, warnings


def _yaml() -> YAML:
    # Round-trip mode keeps an existing file's comments, quoting and flow lists, so an
    # improvement PR shows only the lines that changed. Indentation matches the samples.
    y = YAML()
    y.preserve_quotes = True
    y.width = 4096  # never fold: wrapped plain scalars leave trailing spaces
    y.indent(mapping=2, sequence=4, offset=2)
    return y


def _load_yaml(data: bytes) -> Any:
    return _yaml().load(data.decode("utf-8"))


def _dump_yaml(data: Any) -> bytes:
    buf = io.StringIO()
    _yaml().dump(data, buf)
    return buf.getvalue().encode("utf-8")


def _text(value: str) -> str:
    return LiteralScalarString(value.rstrip() + "\n") if "\n" in value.strip() else value


def _date(day: date) -> str:
    # Quoted so YAML keeps it a string, written the way the library's manifests write it.
    return DoubleQuotedScalarString(day.isoformat())


def _flow(items: list) -> CommentedSeq:
    seq = CommentedSeq(items)
    seq.fa.set_flow_style()
    return seq


def _seed_cases(submission: dict[str, Any], existing_ids: set[str], existing_inputs: set[str], seed_missing_info: bool) -> list[dict[str, Any]]:
    cases = []
    example = (submission.get("example_input") or "").strip()
    if example and example not in existing_inputs:
        cid, n = "contributed-example", 1
        while cid in existing_ids:
            n += 1
            cid = f"contributed-example-{n}"
        expected = (submission.get("expected_output") or "").strip()
        expect: list[dict[str, Any]] = [{"type": "min_words", "value": 10}]
        if expected:
            expect.append({"type": "max_words", "value": max(80, 3 * len(expected.split()))})
        case: dict[str, Any] = {
            "id": cid,
            "category": "representative",
            "description": "The contributor's example. Owners: replace the seeded assertions with task-specific ones.",
            "input": _text(example),
        }
        if expected:
            case["reference_output"] = _text(expected)
        case["expect"] = expect
        cases.append(case)
    if seed_missing_info:
        cases.append({
            "id": "no-input-provided",
            "category": "missing-information",
            "description": "The user runs it without supplying the material it needs.",
            "input": "",
            "expect": [{"type": "asks_for_clarification"}, {"type": "max_words", "value": 120}],
        })
    return cases


def _contributor(submission: dict[str, Any]) -> dict[str, Any]:
    c = submission["contributor"]
    out = {"name": c["name"]}
    if c.get("github"):
        out["github"] = c["github"]
    out["via"] = VIA_BY_SOURCE[submission.get("source", "teams-form")]
    return out


def prepare_change(submission: dict[str, Any], base: Catalog, gov: Governance, root: Path, today: date | None = None) -> ProposedChange:
    """Build the proposed change, or raise SubmissionRejected with every problem found."""
    today = today or date.today()
    submission = normalize_submission(submission)
    problems = _schema_problems(submission, load_schema(root, "submission"))
    if problems:
        raise SubmissionRejected("The submission is incomplete or invalid.", problems)
    errors, warnings = _screen(submission, gov)
    if errors:
        raise SubmissionRejected("The submission contains content that cannot be stored in the shared library.", errors)
    if gov.domain_owners(submission["domain"]) is None:
        raise SubmissionRejected("Unknown domain.", [{"field": "domain", "code": "unknown-domain", "message": f"'{submission['domain']}' is not a registered domain."}])

    kind = submission["kind"]
    change = submission.get("submission_type", "new")
    by_id = base.by_id()
    if change == "improvement":
        asset_id = submission["asset_id"]
        existing = by_id.get(asset_id)
        if existing is None or existing.manifest is None:
            raise SubmissionRejected("Unknown asset.", [{"field": "asset_id", "code": "unknown-asset", "message": f"No asset '{asset_id}' exists to improve."}])
        if existing.kind != kind:
            raise SubmissionRejected("Kind mismatch.", [{"field": "kind", "code": "kind-mismatch", "message": f"'{asset_id}' is a {existing.kind}, not a {kind}."}])
        files, version = _improvement_files(submission, existing, today)
    else:
        asset_id = slugify(submission["title"])
        n = 1
        candidate = asset_id
        while candidate in by_id:
            n += 1
            candidate = f"{asset_id}-{n}"
        asset_id = candidate
        files, version = _new_files(submission, asset_id, gov, today)

    asset_path = f"assets/{KIND_DIRS[kind]}/{asset_id}"
    asset = Asset(dir_name=asset_id, kind_dir=KIND_DIRS[kind], path=asset_path, files=files)
    asset.manifest, asset.manifest_error = _parse_yaml_file(files, "asset.yaml")
    asset.evals, asset.evals_error = _parse_yaml_file(files, "evals.yaml")
    findings = validate_asset(asset, gov, load_schema(root, "asset"), load_schema(root, "evals"))
    blocking = [f for f in findings if f.severity == "error"]
    if blocking:
        raise SubmissionRejected(
            "The submission would fail the library's checks.",
            [{"field": f.file or asset_id, "code": f.code, "message": f.message} for f in blocking],
        )
    warnings += [{"field": f.file or asset_id, "code": f.code, "message": f.message} for f in findings if f.severity == "warning"]

    out_files = {f"{asset_path}/{name}": data for name, data in files.items()}
    codeowners_path = gov.codeowners_path  # policy.yaml decides where CODEOWNERS lives, so the PR updates that file
    if change == "new":
        others = [a for a in base.assets if a.id != asset_id]
        out_files[codeowners_path] = generate_codeowners(Catalog([*others, asset], base.source_label), gov).encode("utf-8")
    for path in out_files:
        if path != codeowners_path and not ALLOWED_PATH.match(path):
            raise SubmissionRejected("Unsafe path.", [{"field": path, "code": "unsafe-path", "message": "Generated a path outside the asset directory."}])

    submission_id = uuid.uuid4().hex[:12]
    branch = f"intake/{asset_id}-{submission_id[:6]}"
    title, body = _pr_text(submission, asset_id, version, change, warnings)
    return ProposedChange(submission_id, asset_id, kind, change, version, branch, out_files, title, body, warnings, base_sha=base.revision, codeowners_path=codeowners_path)


def _new_files(submission: dict[str, Any], asset_id: str, gov: Governance, today: date) -> tuple[dict[str, bytes], str]:
    kind = submission["kind"]
    owners = gov.domain_owners(submission["domain"]) or []
    manifest: dict[str, Any] = {
        "id": asset_id,
        "kind": kind,
        "version": "1.0.0",  # Microsoft 365 rejects 0.x app versions
        "title": submission["title"],
        "description": _text(submission["purpose"]),
    }
    if kind == "prompt":
        manifest["display_prompt"] = submission["display_prompt"]
    else:
        manifest["short_description"] = submission["short_description"]
    manifest.update({
        "owner": owners[0] if owners else "",
        "domain": submission["domain"],
        "audience": submission["audience"],
        "surfaces": _flow([SURFACE_BY_KIND[kind]]),
        "data_classification": submission.get("data_classification", "general"),
        "capabilities": _flow([]),
        "entrypoint": ENTRYPOINT_BY_KIND[kind],
    })
    starters = submission.get("conversation_starters") or []
    if kind == "agent" and starters:
        manifest["conversation_starters"] = [{"text": s} for s in starters]
    manifest["contributors"] = [_contributor(submission)]
    manifest["changelog"] = [{"version": "1.0.0", "date": _date(today), "summary": submission.get("change_summary") or "Initial version."}]
    evals = {"cases": _seed_cases(submission, set(), set(), seed_missing_info=True)}
    files = {
        "asset.yaml": _dump_yaml(manifest),
        ENTRYPOINT_BY_KIND[kind]: (submission["content"].strip() + "\n").encode("utf-8"),
        "evals.yaml": _dump_yaml(evals),
    }
    return files, "1.0.0"


def _improvement_files(submission: dict[str, Any], existing: Asset, today: date) -> tuple[dict[str, bytes], str]:
    files = dict(existing.files)
    manifest = _load_yaml(existing.files["asset.yaml"])
    version = str(parse_semver(str(manifest["version"])).bump("minor"))
    manifest["version"] = version
    editable = ("title", "display_prompt") if existing.kind == "prompt" else ("title", "short_description")
    for key in editable:
        if submission.get(key):
            manifest[key] = submission[key]
    if submission.get("purpose") and submission["purpose"].strip() != str(manifest.get("description", "")).strip():
        manifest["description"] = _text(submission["purpose"])
    contributor = _contributor(submission)
    if manifest.get("contributors") is None:
        manifest["contributors"] = CommentedSeq()
    if not any(c.get("name") == contributor["name"] and c.get("via") == contributor["via"] for c in manifest["contributors"]):
        manifest["contributors"].append(contributor)
    summary = submission.get("change_summary") or f"Improvement submitted by {contributor['name']}."
    if manifest.get("changelog") is None:
        manifest["changelog"] = CommentedSeq()
    manifest["changelog"].append({"version": version, "date": _date(today), "summary": summary})
    entry = manifest["entrypoint"]
    files[entry] = (submission["content"].strip() + "\n").encode("utf-8")
    files["asset.yaml"] = _dump_yaml(manifest)

    evals = _load_yaml(existing.files["evals.yaml"]) if "evals.yaml" in existing.files else CommentedMap(cases=CommentedSeq())
    cases = evals.get("cases")
    if cases is None:
        cases = evals["cases"] = CommentedSeq()
    new_cases = _seed_cases(
        submission,
        {c.get("id") for c in cases},
        {str(c.get("input", "")).strip() for c in cases},
        seed_missing_info=not any(c.get("category") == "missing-information" for c in cases),
    )
    if new_cases:
        cases.extend(new_cases)
        files["evals.yaml"] = _dump_yaml(evals)
    return files, version


def _pr_text(submission: dict[str, Any], asset_id: str, version: str, change: str, warnings: list[dict]) -> tuple[str, str]:
    kind = submission["kind"]
    source = submission.get("source", "teams-form")
    if change == "new":
        title = f"[intake] New {kind}: {submission['title']}"
    else:
        title = f"[intake] Improve {asset_id} to {version}" + (f": {submission['change_summary']}" if submission.get("change_summary") else "")
    lines = [
        f"Opened by the intake service from a **{source}** submission by {submission['contributor']['name']}.",
        "",
        f"- **Asset:** `{asset_id}` ({kind}) → version {version}",
        f"- **Audience:** {submission['audience']}  ",
        f"- **Domain:** {submission['domain']}",
        "",
        "### Purpose",
        "",
        submission["purpose"],
    ]
    if submission.get("change_summary"):
        lines += ["", "### What changed", "", submission["change_summary"]]
    if submission.get("expected_output"):
        lines += ["", "### Contributor's expected output", "", "```", submission["expected_output"].strip(), "```"]
    if warnings:
        lines += ["", "### Warnings for reviewers", ""] + [f"- `{w['code']}` ({w['field']}): {w['message']}" for w in warnings]
    lines += [
        "",
        "### Reviewer checklist",
        "",
        "- [ ] The content does what the purpose says, for the stated audience",
        "- [ ] Seeded eval assertions replaced or confirmed as meaningful",
        "- [ ] No new capabilities or data access were requested through this form",
        "",
        "Merging approves the content only. Deployment to each destination is approved separately.",
    ]
    return title[:200], "\n".join(lines) + "\n"
