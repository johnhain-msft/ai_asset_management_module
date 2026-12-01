"""Destination adapters. Each one turns approved assets into release artifacts and
deploys, verifies and drift-checks one destination.

Adapter modules expose:
  NAME                                   destination id used in asset.yaml `surfaces`
  build(ctx) -> list[ArtifactRecord]     write artifacts under ctx.out_dir
  plan(release, options) -> Plan         what a deployment would change
  apply(release, plan, options) -> dict  perform the deployment
  verify(release, options) -> Check      confirm users get the released version
and optionally:
  drift(release, options) -> Check       production changes made outside the pipeline
  deployed_capabilities(release, options) -> (dict | None, str)
                                         capabilities live per asset, or None when unknown;
                                         without it every capability counts as a new grant
"""

from __future__ import annotations

import hashlib
import io
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..catalog import Asset
from ..config import Governance

DESTINATIONS = ("github-copilot-marketplace", "m365-copilot-agent", "m365-prompt-gallery", "m365-cowork-plugin")


class DestinationError(RuntimeError):
    pass


@dataclass
class BuildContext:
    root: Path
    gov: Governance
    settings: dict[str, Any]
    assets: list[Asset]
    out_dir: Path
    release_id: str
    commit: str
    commit_date: tuple[int, int, int, int, int, int]
    # This destination's changes against the previous release (see release.compute_changes).
    changes: dict[str, Any] = field(default_factory=dict)

    def domain_name(self, domain: str) -> str:
        d = self.gov.owners.get("domains", {}).get(domain) or {}
        return d.get("display_name") or domain

    def surface_capabilities(self, asset: Asset, destination: str) -> list[dict[str, Any]]:
        """The capability mappings (from governance/policy.yaml) honoured on this destination."""
        out = []
        for name in asset.capabilities:
            spec = (self.gov.capability(name) or {}).get("surfaces", {})
            if destination in spec:
                out.append({"capability": name, **(spec[destination] or {})})
        return out


@dataclass
class ArtifactRecord:
    destination: str
    path: str  # relative to the release directory, POSIX
    sha256: str
    assets: list[str]


@dataclass
class PlanItem:
    asset: str
    action: str  # add | update | unchanged | retire | manual
    detail: str = ""
    version: str | None = None


@dataclass
class Plan:
    destination: str
    items: list[PlanItem] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    # destination state that must be resolved before applying (e.g. hand edits on the publish branch)
    blockers: list[str] = field(default_factory=list)

    @property
    def changes(self) -> list[PlanItem]:
        return [i for i in self.items if i.action != "unchanged"]


@dataclass
class Check:
    destination: str
    ok: bool
    status: str
    details: list[str] = field(default_factory=list)
    data: dict[str, Any] = field(default_factory=dict)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def deterministic_zip(files: dict[str, bytes], date_time: tuple[int, int, int, int, int, int]) -> bytes:
    """Zip with sorted entries and fixed timestamps, so the same commit builds the same bytes."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name in sorted(files):
            info = zipfile.ZipInfo(name, date_time=date_time)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            info.create_system = 3
            zf.writestr(info, files[name])
    return buf.getvalue()


def read_zip(path: Path) -> dict[str, bytes]:
    with zipfile.ZipFile(path) as zf:
        out = {}
        for name in zf.namelist():
            if name.endswith("/"):
                continue
            if name.startswith("/") or ".." in name.split("/"):
                raise DestinationError(f"unsafe path in {path.name}: {name}")
            out[name] = zf.read(name)
        return out


def write_artifact(ctx: BuildContext, rel: str, data: bytes, destination: str, assets: list[str]) -> ArtifactRecord:
    target = ctx.out_dir / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(data)
    return ArtifactRecord(destination, rel, sha256_bytes(data), sorted(assets))


def get_adapter(name: str):
    if name == "github-copilot-marketplace":
        from . import marketplace as mod
    elif name == "m365-copilot-agent":
        from . import m365 as mod
    elif name == "m365-prompt-gallery":
        from . import prompt_gallery as mod
    elif name == "m365-cowork-plugin":
        from . import cowork as mod
    else:
        raise DestinationError(f"unknown destination {name!r}; expected one of {', '.join(DESTINATIONS)}")
    return mod
