"""Deploy, verify and drift-check a built release, one destination at a time.

Merging a PR approves content only. Deploying needs its own approval (`approved_by`, which
GitHub Actions takes from the destination environment's reviewer), and a deployment that would
put a capability live that the destination does not hold now additionally needs a security
reviewer's permission approval. Grants are computed against the destination's deployed state,
not against the previous release; when that state is unknown, every capability is a grant.
Each run writes a record under <release>/deployments/.
"""

from __future__ import annotations

import json
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .config import Governance
from .destinations import Check, Plan, get_adapter
from .release import Release


class DeployError(RuntimeError):
    pass


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _write_record(release: Release, name: str, record: dict[str, Any]) -> Path:
    target = release.dir / "deployments" / name
    target.parent.mkdir(parents=True, exist_ok=True)
    history = []
    if target.is_file():
        existing = json.loads(target.read_text(encoding="utf-8"))
        history = existing if isinstance(existing, list) else [existing]
    history.append(record)
    target.write_text(json.dumps(history, indent=2) + "\n", encoding="utf-8")
    return target


def capabilities_on(asset: dict[str, Any], destination: str, gov: Governance) -> set[str]:
    """The asset's capabilities that take effect on this destination. A capability the registry
    does not know is counted, so an unknown name can never slip past permission approval."""
    out = set()
    for name in asset.get("capabilities", []):
        spec = gov.capability(name)
        if spec is None or destination in (spec.get("surfaces") or {}):
            out.add(name)
    return out


def permission_grants(release: Release, destination: str, gov: Governance, options: dict[str, Any]) -> tuple[list[dict[str, Any]], str]:
    """Capabilities this deployment would newly put live, compared with what the destination holds
    now, not with the previous release: a release that was built but never deployed must not
    carry its grants past approval. When the live state is unknown, every capability is a grant."""
    hook = getattr(get_adapter(destination), "deployed_capabilities", None)
    live, source = hook(release, options) if hook else (None, f"{destination} does not report which capabilities are live")
    state = source if live is not None else f"unknown ({source}); every capability counts as newly granted"
    live = live or {}
    grants = []
    for asset in sorted(release.assets_for(destination), key=lambda a: a["id"]):
        now = capabilities_on(asset, destination, gov)
        before = set(live.get(asset["id"], ()))
        if now - before:
            grants.append({"asset": asset["id"], "granted": sorted(now - before), "revoked": sorted(before - now)})
    return grants, state


def deploy(
    release: Release,
    destination: str,
    gov: Governance,
    *,
    apply: bool = False,
    approved_by: str | None = None,
    permission_approved_by: str | None = None,
    options: dict[str, Any] | None = None,
) -> dict[str, Any]:
    options = dict(options or {})
    options["approved_by"] = approved_by
    adapter = get_adapter(destination)
    if not release.assets_for(destination) and not release.changes(destination).get("retired"):
        return {"destination": destination, "status": "nothing-to-deploy", "plan": [], "notes": []}

    plan: Plan = adapter.plan(release, options)
    grants, deployed_state = permission_grants(release, destination, gov, options)
    record: dict[str, Any] = {
        "release_id": release.release_id,
        "commit": release.commit,
        "destination": destination,
        "mode": "apply" if apply else "dry-run",
        "at": _now(),
        "approved_by": approved_by,
        "deployed_state": deployed_state,
        "permission_changes": grants,
        "permission_approved_by": permission_approved_by,
        "overwrite_drift": bool(options.get("overwrite_drift")),
        "plan": [asdict(i) for i in plan.items],
        "notes": plan.notes,
        "destination_blockers": plan.blockers,
    }
    blockers = plan.blockers + _blockers(grants, approved_by, permission_approved_by, gov)
    if not apply:
        record["status"] = "planned"
        record["blocked_on"] = blockers
        _write_record(release, f"{destination}.json", record)
        return record

    if blockers:
        record["status"] = "blocked"
        record["blocked_on"] = blockers
        _write_record(release, f"{destination}.json", record)
        raise DeployError("; ".join(blockers))

    result = adapter.apply(release, plan, options)
    record["status"] = result.get("status", "applied")
    record["result"] = result
    _write_record(release, f"{destination}.json", record)
    return record


def _blockers(grants, approved_by, permission_approved_by, gov: Governance) -> list[str]:
    out = []
    if not approved_by:
        out.append("deployment approval is required (--approved-by, set from the environment reviewer in CI)")
    if grants:
        summary = ", ".join(f"{g['asset']}: {'+'.join(g['granted'])}" for g in grants)
        if not permission_approved_by:
            out.append(f"this deployment puts capabilities live that the destination does not hold ({summary}); a security reviewer must approve permissions (--permission-approved-by)")
        elif permission_approved_by.lstrip("@").lower() not in gov.security_reviewers:
            out.append(f"{permission_approved_by} is not a security reviewer in governance/owners.yaml")
    return out


def verify(release: Release, destination: str, options: dict[str, Any] | None = None) -> Check:
    check = get_adapter(destination).verify(release, dict(options or {}))
    _write_record(release, f"{destination}.verify.json", {"release_id": release.release_id, "at": _now(), **asdict(check)})
    return check


def drift(release: Release, destination: str, options: dict[str, Any] | None = None) -> Check:
    adapter = get_adapter(destination)
    if not hasattr(adapter, "drift"):
        # not ok: "we could not look" must never read as "nothing changed"
        return Check(destination, False, "not-supported", [f"{destination} has no drift check; production edits there are not detected. Use verify."])
    check = adapter.drift(release, dict(options or {}))
    _write_record(release, f"{destination}.drift.json", {"release_id": release.release_id, "at": _now(), **asdict(check)})
    return check


def plan_text(record: dict[str, Any]) -> str:
    lines = [f"{record['destination']} — {record.get('mode', 'plan')} — status: {record['status']}"]
    for item in record.get("plan", []):
        ver = f" {item['version']}" if item.get("version") else ""
        lines.append(f"  {item['action']:9} {item['asset']}{ver}" + (f"  ({item['detail']})" if item.get("detail") else ""))
    for note in record.get("notes", []):
        lines.append(f"  note: {note}")
    if record.get("deployed_state"):
        lines.append(f"  deployed state: {record['deployed_state']}")
    for g in record.get("permission_changes", []):
        lines.append(f"  permission change: {g['asset']} grants {', '.join(g['granted'])}")
    for b in record.get("blocked_on", []) or []:
        lines.append(f"  BLOCKED: {b}")
    res = record.get("result")
    if res:
        lines.append("  result: " + json.dumps(res))
    return "\n".join(lines)


def check_text(check: Check) -> str:
    lines = [f"{check.destination} — {'OK' if check.ok else 'NOT OK'} — {check.status}"]
    lines += [f"  {d}" for d in check.details]
    return "\n".join(lines)
