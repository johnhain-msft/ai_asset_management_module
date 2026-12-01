"""Run behavioral eval suites against the head and base versions of changed assets."""

from __future__ import annotations

import json
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from typing import Any

from ..catalog import Asset, Catalog, parse_frontmatter
from .graders import AssertionResult, grade
from .providers import Provider, ProviderError

PROMPT_HOST = (
    "You are Microsoft 365 Copilot, an AI assistant for workplace tasks. "
    "Follow the user's prompt. Never invent facts that are not in the material the user provides."
)
SKILL_HOST = (
    "You are GitHub Copilot, an AI coding assistant. The following skill is loaded for this task; "
    "follow its instructions when they apply.\n\n<skill name=\"{name}\">\n{body}\n</skill>"
)


def build_messages(asset: Asset, case: dict[str, Any]) -> list[dict[str, str]]:
    entry = asset.entry_text or ""
    user_input = str(case.get("input") or "")
    if asset.kind == "prompt":
        system = PROMPT_HOST
        user = entry.strip() + (f"\n\n{user_input.strip()}" if user_input.strip() else "")
    elif asset.kind == "agent":
        system = entry
        user = user_input
    elif asset.kind == "skill":
        _, body = parse_frontmatter(entry)
        system = SKILL_HOST.format(name=asset.id, body=body.strip())
        user = user_input
    else:
        raise ValueError(f"cannot evaluate kind {asset.kind!r}")
    if not user.strip():
        raise ValueError(f"case '{case.get('id')}' has no input to send")
    messages = [{"role": "system", "content": system}]
    tools = case.get("tool_results") or []
    if tools:
        block = "\n".join(f"- {t['tool']}: {t['result']}" for t in tools)
        messages.append({"role": "system", "content": "Results returned by tools the host application called for this request:\n" + block})
    messages.append({"role": "user", "content": user})
    return messages


@dataclass
class CaseResult:
    case_id: str
    category: str
    required: bool
    passed: bool
    assertions: list[AssertionResult] = field(default_factory=list)
    output: str = ""
    error: str | None = None


@dataclass
class VersionResult:
    version: str | None
    cases: list[CaseResult]

    def case(self, case_id: str) -> CaseResult | None:
        return next((c for c in self.cases if c.case_id == case_id), None)


@dataclass
class BaseCheck:
    """A base-version case the PR changed or removed, graded under the base's own definition."""

    case_id: str
    status: str  # "changed" or "removed"
    base: CaseResult
    head: CaseResult


@dataclass
class AssetEvalResult:
    asset_id: str
    kind: str
    model: str
    head: VersionResult
    base: VersionResult | None
    regressions: list[str]
    improvements: list[str]
    removed_cases: list[str]
    failures: list[str]
    changed_cases: list[str] = field(default_factory=list)
    base_checks: list[BaseCheck] = field(default_factory=list)

    @property
    def passed(self) -> bool:
        return not self.failures


def _grade_output(case: dict[str, Any], output: str) -> CaseResult:
    required = bool(case.get("required", True))
    results = [grade(a, output) for a in case["expect"]]
    return CaseResult(case["id"], case["category"], required, all(r.passed for r in results), results, output)


def _run_case(provider: Provider, asset: Asset, case: dict[str, Any]) -> CaseResult:
    try:
        output = provider.complete(build_messages(asset, case))
    except (ProviderError, ValueError) as exc:
        return CaseResult(case["id"], case["category"], bool(case.get("required", True)), False, [], "", str(exc))
    return _grade_output(case, output)


def _regrade(result: CaseResult, case: dict[str, Any]) -> CaseResult:
    if result.error:
        return CaseResult(case["id"], case["category"], bool(case.get("required", True)), False, [], "", result.error)
    return _grade_output(case, result.output)


def _submit_suite(provider: Provider, asset: Asset, cases: list[dict[str, Any]], pool: ThreadPoolExecutor):
    futures = [pool.submit(_run_case, provider, asset, c) for c in cases]
    return lambda: VersionResult(asset.version, [f.result() for f in futures])


def _cases(asset: Asset | None) -> list[dict[str, Any]]:
    if asset is None:
        return []
    return [c for c in (asset.evals or {}).get("cases", []) if isinstance(c, dict) and c.get("id")]


def _same_request(a: dict[str, Any], b: dict[str, Any]) -> bool:
    return str(a.get("input") or "") == str(b.get("input") or "") and (a.get("tool_results") or []) == (b.get("tool_results") or [])


def evaluate_assets(head: Catalog, base: Catalog | None, asset_ids: list[str], provider: Provider, fail_on_regression: bool = True, workers: int = 6) -> list[AssetEvalResult]:
    """Grade the head against its own cases and against every base case it changed or removed.

    The PR's eval file is contributor-controlled, so weakening or deleting a case must not hide a
    regression: each base case the head altered is also graded under the base's definition.
    """
    head_by_id = head.by_id()
    base_by_id = base.by_id() if base else {}
    results = []
    with ThreadPoolExecutor(max_workers=workers) as pool:
        for asset_id in asset_ids:
            asset = head_by_id[asset_id]
            cases = _cases(asset)
            head_cases = {c["id"]: c for c in cases}
            base_asset = base_by_id.get(asset_id)
            altered = [c for c in _cases(base_asset) if head_cases.get(c["id"]) != c]
            # Base cases whose request is unchanged re-grade the outputs below; the rest need their own runs.
            rerun = [c for c in altered if c["id"] not in head_cases or not _same_request(c, head_cases[c["id"]])]
            # The head's cases run against both versions, so new cases also expose base behaviour.
            head_pending = _submit_suite(provider, asset, cases, pool)
            base_pending = _submit_suite(provider, base_asset, cases, pool) if base_asset else None
            rerun_base = _submit_suite(provider, base_asset, rerun, pool) if rerun else None
            rerun_head = _submit_suite(provider, asset, rerun, pool) if rerun else None
            head_res = head_pending()
            base_res = base_pending() if base_pending else None
            rerun_results = {c.case_id: c for c in (rerun_base().cases if rerun_base else [])}
            rerun_head_results = {c.case_id: c for c in (rerun_head().cases if rerun_head else [])}

            failures, regressions, improvements = [], [], []
            for c in head_res.cases:
                if c.required and not c.passed:
                    failures.append(f"required case '{c.case_id}' failed" + (f" ({c.error})" if c.error else ""))
                b = base_res.case(c.case_id) if base_res else None
                if b and b.passed and not c.passed:
                    regressions.append(c.case_id)
                if b and not b.passed and c.passed:
                    improvements.append(c.case_id)
            if fail_on_regression and base_res:
                failures += [f"regression: '{r}' passed on {base_res.version} but fails on {head_res.version}" for r in regressions]

            checks = []
            for bc in altered:
                cid = bc["id"]
                if cid in rerun_results:
                    on_base, on_head = rerun_results[cid], rerun_head_results[cid]
                else:
                    on_base, on_head = _regrade(base_res.case(cid), bc), _regrade(head_res.case(cid), bc)
                checks.append(BaseCheck(cid, "changed" if cid in head_cases else "removed", on_base, on_head))
                if on_base.passed and not on_head.passed and cid not in regressions:
                    regressions.append(cid)
                    if fail_on_regression:
                        failures.append(f"regression: '{cid}' passed on {base_asset.version} but fails on {asset.version} under the base version's definition of the case")
            removed = sorted(c.case_id for c in checks if c.status == "removed")
            changed = sorted(c.case_id for c in checks if c.status == "changed")
            results.append(AssetEvalResult(asset_id, asset.kind, provider.describe(), head_res, base_res, regressions, improvements, removed, failures, changed, checks))
    return results


def _mark(c: CaseResult | None) -> str:
    if c is None:
        return "-"
    return "PASS" if c.passed else ("ERROR" if c.error else "FAIL")


def render_text(results: list[AssetEvalResult]) -> str:
    lines = []
    for r in results:
        base_v = r.base.version if r.base else "new"
        lines.append(f"{r.asset_id} ({r.kind}) {base_v} -> {r.head.version}   model {r.model}")
        lines.append(f"  {'case':32} {'category':20} {'base':6} {'head':6}")
        for c in r.head.cases:
            b = r.base.case(c.case_id) if r.base else None
            note = "  REGRESSION" if c.case_id in r.regressions else ("  improved" if c.case_id in r.improvements else "")
            lines.append(f"  {c.case_id:32} {c.category:20} {_mark(b):6} {_mark(c):6}{note}")
            if not c.passed:
                for a in c.assertions:
                    if not a.passed:
                        lines.append(f"      - {a.type}: {a.detail}")
                if c.error:
                    lines.append(f"      - error: {c.error}")
        if r.removed_cases:
            lines.append(f"  note: cases removed since base: {', '.join(r.removed_cases)}")
        if r.changed_cases:
            lines.append(f"  note: cases redefined since base: {', '.join(r.changed_cases)}")
        for chk in r.base_checks:
            note = "  REGRESSION" if chk.base.passed and not chk.head.passed else ""
            lines.append(f"  {chk.case_id + ' [base definition]':32} {chk.status:20} {_mark(chk.base):6} {_mark(chk.head):6}{note}")
            if not chk.head.passed:
                for a in chk.head.assertions:
                    if not a.passed:
                        lines.append(f"      - {a.type}: {a.detail}")
                if chk.head.error:
                    lines.append(f"      - error: {chk.head.error}")
        lines.append(f"  RESULT: {'PASS' if r.passed else 'FAIL'}" + ("" if r.passed else " - " + "; ".join(r.failures)))
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def render_markdown(results: list[AssetEvalResult]) -> str:
    if not results:
        return "### Behavioral evaluation: ✅ no changed assets to evaluate\n"
    ok = all(r.passed for r in results)
    out = [f"### Behavioral evaluation: {'✅ passed' if ok else '❌ failed'}", ""]
    for r in results:
        base_v = r.base.version if r.base else "new"
        out += [f"#### `{r.asset_id}` {base_v} → {r.head.version} ({r.model})", "", "| Case | Category | Base | Head | |", "|---|---|---|---|---|"]
        for c in r.head.cases:
            b = r.base.case(c.case_id) if r.base else None
            note = "**regression**" if c.case_id in r.regressions else ("improved" if c.case_id in r.improvements else "")
            out.append(f"| `{c.case_id}` | {c.category} | {_mark(b)} | {_mark(c)} | {note} |")
        failed = [c for c in r.head.cases if not c.passed]
        for chk in r.base_checks:
            note = "**regression**" if chk.base.passed and not chk.head.passed else ""
            out.append(f"| `{chk.case_id}` (base definition, {chk.status}) | {chk.base.category} | {_mark(chk.base)} | {_mark(chk.head)} | {note} |")
            if not chk.head.passed:
                failed.append(chk.head)
        for c in failed:
            reasons = [f"{a.type}: {a.detail}" for a in c.assertions if not a.passed] + ([c.error] if c.error else [])
            out += ["", f"<details><summary>{c.case_id}: {'; '.join(reasons)}</summary>", "", "```text", c.output[:3000], "```", "</details>"]
        if r.base_checks:
            out += ["", f"> Cases this change redefined or removed are also graded under the base version's definition: {', '.join(c.case_id for c in r.base_checks)}"]
        out.append("")
    out.append("_Deterministic graders decide pass/fail; model output is shown for reviewers, not as an approval._")
    return "\n".join(out) + "\n"


def to_json(results: list[AssetEvalResult]) -> str:
    return json.dumps([{**asdict(r), "passed": r.passed} for r in results], indent=2)


def changed_or_selected(head: Catalog, base: Catalog | None, selected: list[str] | None) -> list[str]:
    if selected:
        unknown = [s for s in selected if head.get(s) is None]
        if unknown:
            raise ValueError(f"unknown asset(s): {', '.join(unknown)}")
        return selected
    if base is None:
        return sorted(a.id for a in head.assets)
    base_by_id = base.by_id()
    return sorted(a.id for a in head.assets if a.id not in base_by_id or base_by_id[a.id].tree_hash() != a.tree_hash())
