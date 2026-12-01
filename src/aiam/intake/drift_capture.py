"""Bring production edits back into the library as contribution PRs.

The library stays the single source of truth: an edit an administrator made directly in the
Microsoft 365 admin center is not overwritten silently by the next release, nor accepted
silently. It becomes an improvement PR that goes through the same checks and review.
"""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING, Iterator

import yaml

from ..catalog import parse_frontmatter
from ..destinations import Check
from ..destinations import marketplace, prompt_gallery
from .providers import make_provider
from .service import SubmissionStore, submit

if TYPE_CHECKING:
    from ..release import Release

CAPTURE_CONTRIBUTOR = "Microsoft 365 admin center (production edit)"
MARKETPLACE_CAPTURE_CONTRIBUTOR = "GitHub Copilot marketplace (production edit)"


def drift_submissions(release: "Release", check: Check, base) -> Iterator[tuple[str, dict | None, str]]:
    """Yield (asset_id, submission or None, note) for each production modification."""
    by_id = base.by_id()
    released = {a["id"]: a for a in release.assets_for(check.destination)}
    for item in (check.data or {}).get("modified", []):
        asset_id = item["asset"]
        asset = by_id.get(asset_id)
        if asset is None or asset.manifest is None:
            yield asset_id, None, "skipped: the asset no longer exists in the library"
            continue
        m = asset.manifest
        exported = item["exported"]
        note = ""
        if released.get(asset_id, {}).get("version") != m.get("version"):
            note = f"the library moved from {released.get(asset_id, {}).get('version')} to {m.get('version')} since this release; reviewers must reconcile"
        submission = {
            "submission_type": "improvement",
            "asset_id": asset_id,
            "kind": asset.kind,
            "title": m["title"],
            "purpose": m["description"],
            "audience": m["audience"],
            "domain": m["domain"],
            "content": exported.get("Prompt Text", ""),
            "data_classification": m.get("data_classification", "general"),
            "source": "drift-capture",
            "contributor": {"name": CAPTURE_CONTRIBUTOR},
            "change_summary": (
                f"Captured an edit made directly in production after release {release.release_id} "
                f"({', '.join(item['columns'])} changed)." + (f" Note: {note}." if note else "")
            )[:500],
        }
        if exported.get("Display Prompt"):
            submission["display_prompt"] = exported["Display Prompt"]
        yield asset_id, submission, note


def _capture_marketplace(root: Path, release: "Release", check: Check, target: Path, provider, store: SubmissionStore) -> Iterator[str]:
    base = provider.load_base()
    by_id = base.by_id()
    released_files = marketplace.read_zip(release.artifact_path(marketplace.ARTIFACT))
    for path in (check.data or {}).get("modified", []):
        parts = path.split("/")
        if len(parts) != 4 or parts[0] != "plugins" or parts[2] != "agents" or parts[3] != f"{parts[1]}.agent.md":
            yield f"{path}: not auto-captured; copy the edit into a source PR"
            continue
        asset_id = parts[1]
        asset = by_id.get(asset_id)
        expected = released_files.get(path)
        live_path = target / Path(*parts)
        if asset is None or asset.kind != "agent" or asset.manifest is None or expected is None or not live_path.is_file():
            yield f"{path}: not auto-captured; the source asset or released file is unavailable"
            continue
        try:
            expected_front, _ = parse_frontmatter(expected.decode("utf-8"))
            live_front, content = parse_frontmatter(live_path.read_text(encoding="utf-8"))
        except (UnicodeDecodeError, yaml.YAMLError):
            yield f"{path}: not auto-captured; agent metadata is not valid UTF-8 frontmatter"
            continue
        if expected_front is None or live_front != expected_front:
            yield f"{path}: not auto-captured; generated agent metadata changed and needs a manual PR"
            continue
        manifest = asset.manifest
        released = {a["id"]: a for a in release.assets_for(marketplace.NAME)}
        old_version = released.get(asset_id, {}).get("version")
        version_note = ""
        if old_version != manifest.get("version"):
            version_note = f" The library moved from {old_version} to {manifest.get('version')} since release; reconcile before merge."
        submission = {
            "submission_type": "improvement",
            "asset_id": asset_id,
            "kind": "agent",
            "title": manifest["title"],
            "purpose": manifest["description"],
            "audience": manifest["audience"],
            "domain": manifest["domain"],
            "content": content,
            "data_classification": manifest.get("data_classification", "general"),
            "source": "drift-capture",
            "contributor": {"name": MARKETPLACE_CAPTURE_CONTRIBUTOR},
            "change_summary": f"Captured an instruction edit from marketplace release {release.release_id}.{version_note}",
        }
        record = submit(submission, provider, root, store)
        if record["status"] == "pr-opened":
            yield f"{asset_id}: captured as PR #{record['pr']['number']} ({record['pr']['url']}) -> {record['version']}"
        else:
            problems = "; ".join(f"{p['code']}: {p['message']}" for p in record["problems"])
            yield f"{asset_id}: capture rejected ({record['message']}) {problems}"
    for path in (check.data or {}).get("missing", []):
        yield f"{path}: deletion not auto-captured; remove the source file in a PR"
    for path in (check.data or {}).get("unmanaged", []):
        yield f"{path}: new marketplace file not auto-captured; add it to source in a PR"


def capture_drift(
    root: Path,
    release: "Release",
    check: Check,
    provider=None,
    store: SubmissionStore | None = None,
    target: Path | None = None,
) -> Iterator[str]:
    if check.destination not in (prompt_gallery.NAME, marketplace.NAME):
        yield f"capture is not supported for {check.destination}: fix the destination or re-deploy the release"
        return
    provider = provider or make_provider(root)
    store = store or SubmissionStore(getattr(provider, "state_dir", root / ".intake-state"))
    if check.destination == marketplace.NAME:
        if target is None:
            yield "marketplace capture requires --target with the publish-branch checkout"
            return
        yield from _capture_marketplace(root, release, check, Path(target), provider, store)
        return
    for asset_id, submission, note in drift_submissions(release, check, provider.load_base()):
        if submission is None:
            yield f"{asset_id}: {note}"
            continue
        record = submit(submission, provider, root, store)
        if record["status"] == "pr-opened":
            yield f"{asset_id}: captured as PR #{record['pr']['number']} ({record['pr']['url']}) -> {record['version']}" + (f" [{note}]" if note else "")
        else:
            problems = "; ".join(f"{p['code']}: {p['message']}" for p in record["problems"])
            yield f"{asset_id}: capture rejected ({record['message']}) {problems}"
    for title in (check.data or {}).get("unmanaged", []):
        yield f"unmanaged prompt '{title}': not captured automatically; submit it through the intake form if it should join the library"
