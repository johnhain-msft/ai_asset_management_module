"""Release: build versioned, destination-specific artifacts from one approved commit.

A release directory holds release-manifest.json, RELEASE_NOTES.md and one subdirectory per
destination. Every artifact's SHA-256 is recorded and re-checked whenever the release is
loaded, so a deployment can only ship bytes that were built from the approved commit.
Releases are full-state: each one describes the whole approved library, and its changes
are computed against the previous release.
"""

from __future__ import annotations

import json
import shutil
from collections import Counter
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .catalog import Catalog
from .config import Governance, load_governance, load_yaml
from .destinations import DESTINATIONS, BuildContext, get_adapter, sha256_file
from .repo import GitRefSource, git, head_sha, is_clean
from .semver import parse as parse_semver

FORMAT = "aiam-release/1"
MANIFEST_NAME = "release-manifest.json"
NOTES_NAME = "RELEASE_NOTES.md"


class ReleaseError(RuntimeError):
    pass


class Release:
    def __init__(self, directory: Path, data: dict[str, Any], schemas_root: Path):
        self.dir = directory
        self.data = data
        # The root of the repository being released. Destination adapters validate packages against
        # `<schemas_root>/schemas/vendor` when it exists and otherwise against the schemas bundled with aiam.
        self.schemas_root = schemas_root

    @classmethod
    def load(cls, path: Path, schemas_root: Path, verify: bool = True) -> "Release":
        directory = path.parent if path.name == MANIFEST_NAME else path
        manifest = directory / MANIFEST_NAME
        if not manifest.is_file():
            raise ReleaseError(f"no {MANIFEST_NAME} in {directory}")
        data = json.loads(manifest.read_text(encoding="utf-8"))
        if data.get("format") != FORMAT:
            raise ReleaseError(f"{manifest} is not an {FORMAT} manifest")
        release = cls(directory, data, schemas_root)
        if verify:
            release.verify_integrity()
        return release

    def verify_integrity(self) -> None:
        for art in self.data["artifacts"]:
            path = self._resolve(art["path"])
            if not path.is_file():
                raise ReleaseError(f"artifact missing: {art['path']}")
            if sha256_file(path) != art["sha256"]:
                raise ReleaseError(f"artifact {art['path']} does not match its recorded SHA-256; refusing to use a modified release")

    def _resolve(self, rel: str) -> Path:
        path = (self.dir / rel).resolve()
        if self.dir.resolve() not in path.parents:
            raise ReleaseError(f"artifact path escapes the release directory: {rel}")
        return path

    @property
    def release_id(self) -> str:
        return self.data["release_id"]

    @property
    def commit(self) -> str:
        return self.data["commit"]

    def assets_for(self, destination: str) -> list[dict[str, Any]]:
        return [a for a in self.data["assets"] if destination in a["surfaces"]]

    def artifacts_for(self, destination: str) -> list[dict[str, Any]]:
        return [a for a in self.data["artifacts"] if a["destination"] == destination]

    def artifact_path(self, rel: str) -> Path:
        record = next((a for a in self.data["artifacts"] if a["path"] == rel), None)
        if record is None:
            raise ReleaseError(f"{rel} is not an artifact of release {self.release_id}")
        path = self._resolve(rel)
        if sha256_file(path) != record["sha256"]:
            raise ReleaseError(f"artifact {rel} does not match its recorded SHA-256")
        return path

    def settings(self, destination: str) -> dict[str, Any]:
        return self.data["settings"].get(destination, {})

    def changes(self, destination: str) -> dict[str, Any]:
        return self.data["changes"]["destinations"].get(destination, {})


def _capabilities_on(asset: dict[str, Any] | None, destination: str, gov: Governance) -> set[str]:
    if not asset:
        return set()
    return {c for c in asset.get("capabilities", []) if destination in ((gov.capability(c) or {}).get("surfaces") or {})}


def compute_changes(previous: dict[str, Any] | None, assets: list[dict[str, Any]], gov: Governance) -> dict[str, Any]:
    prev_assets = {a["id"]: a for a in (previous or {}).get("assets", [])}
    out: dict[str, Any] = {"previous_release": (previous or {}).get("release_id"), "destinations": {}}
    for dest in DESTINATIONS:
        cur = {a["id"]: a for a in assets if dest in a["surfaces"]}
        old = {i: a for i, a in prev_assets.items() if dest in a["surfaces"]}
        both = set(cur) & set(old)
        perms = []
        for asset_id in sorted(cur):
            now = _capabilities_on(cur[asset_id], dest, gov)
            before = _capabilities_on(old.get(asset_id), dest, gov)
            if now != before:
                perms.append({"asset": asset_id, "granted": sorted(now - before), "revoked": sorted(before - now)})
        out["destinations"][dest] = {
            "added": sorted(set(cur) - set(old)),
            "updated": sorted(i for i in both if cur[i]["content_hash"] != old[i]["content_hash"]),
            "unchanged": sorted(i for i in both if cur[i]["content_hash"] == old[i]["content_hash"]),
            "retired": sorted(set(old) - set(cur)),
            "permission_changes": perms,
        }
    return out


def _check_version_bumps(previous: dict[str, Any] | None, assets: list[dict[str, Any]]) -> list[str]:
    errors = []
    prev = {a["id"]: a for a in (previous or {}).get("assets", [])}
    for a in assets:
        p = prev.get(a["id"])
        if p and p["content_hash"] != a["content_hash"] and parse_semver(a["version"]) <= parse_semver(p["version"]):
            errors.append(f"{a['id']} changed since release {previous['release_id']} but its version is still {a['version']} (was {p['version']})")
    return errors


def load_previous(path: Path | None) -> dict[str, Any] | None:
    if path is None:
        return None
    manifest = path / MANIFEST_NAME if path.is_dir() else path
    data = json.loads(manifest.read_text(encoding="utf-8"))
    if data.get("format") != FORMAT:
        raise ReleaseError(f"{manifest} is not an {FORMAT} manifest")
    return data


def build_release(root: Path, out_base: Path, previous: Path | None = None) -> Release:
    from .validate import validate_repo

    if not is_clean(root):
        raise ReleaseError("the worktree has uncommitted changes; releases are built only from a commit")
    errors = [f for f in validate_repo(root) if f.severity == "error"]
    if errors:
        raise ReleaseError("validation failed; fix these before releasing:\n  " + "\n  ".join(f"{f.code}: {f.message}" for f in errors[:20]))

    gov = load_governance(root)
    settings = load_yaml(root / "governance" / "destinations.yaml") or {}
    commit = head_sha(root)
    ts = int(git(root, "show", "-s", "--format=%ct", commit).strip())
    when = datetime.fromtimestamp(ts, tz=timezone.utc)
    release_id = f"r{when:%Y%m%d}-{commit[:7]}"
    catalog = Catalog.load(GitRefSource(root, commit))

    asset_records = [
        {
            "id": a.id,
            "kind": a.kind,
            "version": a.version,
            "title": a.manifest["title"],
            "owner": a.manifest["owner"],
            "domain": a.manifest["domain"],
            "data_classification": a.manifest["data_classification"],
            "surfaces": sorted(a.surfaces),
            "capabilities": sorted(a.capabilities),
            "content_hash": a.content_hash(),
        }
        for a in sorted(catalog.assets, key=lambda a: a.id)
    ]
    prev = load_previous(previous)
    bump_errors = _check_version_bumps(prev, asset_records)
    if bump_errors:
        raise ReleaseError("\n".join(bump_errors))
    changes = compute_changes(prev, asset_records, gov)

    out_dir = out_base / release_id
    if out_dir.exists():
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True)

    artifacts = []
    for dest in DESTINATIONS:
        dest_assets = [a for a in catalog.assets if dest in a.surfaces]
        if not dest_assets:
            continue
        ctx = BuildContext(
            root=root,
            gov=gov,
            settings=settings.get(dest, {}),
            assets=dest_assets,
            out_dir=out_dir,
            release_id=release_id,
            commit=commit,
            commit_date=(max(when.year, 1980), when.month, when.day, when.hour, when.minute, when.second),
            changes=changes["destinations"][dest],
        )
        artifacts += [asdict(r) for r in get_adapter(dest).build(ctx)]

    data = {
        "format": FORMAT,
        "release_id": release_id,
        "commit": commit,
        "commit_date": when.isoformat(),
        "built_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "assets": asset_records,
        "artifacts": artifacts,
        "settings": {d: settings.get(d, {}) for d in DESTINATIONS},
        "changes": changes,
    }
    (out_dir / MANIFEST_NAME).write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8", newline="\n")
    (out_dir / NOTES_NAME).write_text(release_notes(data), encoding="utf-8", newline="\n")
    return Release(out_dir, data, root)


def rebuild_mismatches(root: Path, release: Release, previous: Path | None, scratch: Path) -> list[str]:
    """Rebuild `release` from its commit (checked out at `root`) and list where it differs.

    The manifest's hashes only prove the artifacts match the manifest. Builds are reproducible,
    so rebuilding binds the manifest (assets and their capabilities, which deploy turns into
    grants) and every artifact to the reviewed commit. `previous` must be the manifest of the
    release this one was built against, because the change lists and import files depend on it.
    """
    head = head_sha(root)
    if head != release.commit:
        raise ReleaseError(f"release {release.release_id} was built from {release.commit}, but HEAD is {head}")
    expected = release.data.get("changes", {}).get("previous_release")
    got = (load_previous(previous) or {}).get("release_id")
    if got != expected:
        raise ReleaseError(f"release {release.release_id} was built against previous release {expected or 'none'}; pass that release's manifest, not {got or 'none'}")

    rebuilt = build_release(root, scratch, previous).data
    problems = []
    for key in sorted((set(release.data) | set(rebuilt)) - {"built_at", "assets", "artifacts"}):
        if release.data.get(key) != rebuilt.get(key):
            problems.append(f"manifest field '{key}' differs from a rebuild of {release.commit}")

    def by(items, field):
        items = items or []
        counts = Counter(i.get(field) for i in items)
        problems.extend(f"{field} {k} appears more than once in the published manifest" for k, n in sorted(counts.items(), key=str) if n > 1)
        return {i.get(field): i for i in items}

    published, built = by(release.data.get("assets"), "id"), by(rebuilt["assets"], "id")
    for asset_id in sorted(set(published) | set(built)):
        a, b = published.get(asset_id), built.get(asset_id)
        if a is None or b is None:
            where = "missing from the published manifest" if a is None else "in the published manifest but not in a rebuild"
            problems.append(f"asset {asset_id} is {where}")
            continue
        for field in sorted(k for k in set(a) | set(b) if a.get(k) != b.get(k)):
            problems.append(f"asset {asset_id}: {field} is {a.get(field)!r} in the published manifest but {b.get(field)!r} in a rebuild")

    published, built = by(release.data.get("artifacts"), "path"), by(rebuilt["artifacts"], "path")
    for path in sorted(set(published) | set(built)):
        if published.get(path) != built.get(path):
            what = "missing from the published release" if path not in published else "not produced by a rebuild" if path not in built else "different from a rebuild"
            problems.append(f"artifact {path} is {what}")
    if not problems and _canonical(release.data) != _canonical(rebuilt):
        problems.append(f"the published manifest differs from a rebuild of {release.commit}")
    return problems


def _canonical(data: dict[str, Any]) -> str:
    return json.dumps({k: v for k, v in data.items() if k != "built_at"}, sort_keys=True)


def release_notes(data: dict[str, Any]) -> str:
    by_id = {a["id"]: a for a in data["assets"]}
    prev = data["changes"]["previous_release"]
    lines = [
        f"# Release {data['release_id']}",
        "",
        f"Built from commit `{data['commit']}`" + (f"; changes are relative to `{prev}`." if prev else "; first release."),
        "",
    ]
    for dest, ch in data["changes"]["destinations"].items():
        if not any(ch[k] for k in ("added", "updated", "unchanged", "retired")):
            continue
        lines += [f"## {dest}", ""]
        for key, label in (("added", "Added"), ("updated", "Updated"), ("retired", "Retired")):
            for asset_id in ch[key]:
                a = by_id.get(asset_id)
                lines.append(f"- **{label}** `{asset_id}`" + (f" {a['version']} — {a['title']}" if a else ""))
        if ch["unchanged"]:
            lines.append(f"- Unchanged: {', '.join(f'`{i}`' for i in ch['unchanged'])}")
        if ch["permission_changes"]:
            lines += ["", "**Capability changes since the previous release** (each deployment recomputes grants against what is live and needs a security reviewer for any):"]
            for p in ch["permission_changes"]:
                lines.append(f"- `{p['asset']}` grants {', '.join(p['granted']) or 'nothing new'}" + (f"; revokes {', '.join(p['revoked'])}" if p["revoked"] else ""))
        lines.append("")
    lines += ["## Artifacts", "", "| Destination | File | SHA-256 |", "|---|---|---|"]
    for art in data["artifacts"]:
        lines.append(f"| {art['destination']} | `{art['path']}` | `{art['sha256'][:16]}…` |")
    return "\n".join(lines) + "\n"
