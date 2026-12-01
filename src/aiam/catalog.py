"""The asset catalog: every prompt, skill and agent under assets/<kind>s/<id>/."""

from __future__ import annotations

import hashlib
import posixpath
from dataclasses import dataclass, field
from typing import Any

import yaml

from .repo import Source

KIND_DIRS = {"prompt": "prompts", "skill": "skills", "agent": "agents"}
DIR_KINDS = {v: k for k, v in KIND_DIRS.items()}
ASSETS_ROOT = "assets"
MANIFEST = "asset.yaml"
EVALS = "evals.yaml"
IGNORED_TOP_LEVEL = {".gitkeep", "README.md"}
SCRIPT_SUFFIXES = {".py", ".ps1", ".sh", ".bash", ".zsh", ".js", ".mjs", ".cjs", ".ts", ".cmd", ".bat", ".rb", ".pl"}


@dataclass
class Asset:
    dir_name: str
    kind_dir: str
    path: str
    files: dict[str, bytes]
    manifest: dict[str, Any] | None = None
    manifest_error: str | None = None
    evals: dict[str, Any] | None = None
    evals_error: str | None = None
    extras: dict[str, Any] = field(default_factory=dict)

    @property
    def id(self) -> str:
        if self.manifest and isinstance(self.manifest.get("id"), str):
            return self.manifest["id"]
        return self.dir_name

    @property
    def kind(self) -> str:
        if self.manifest and self.manifest.get("kind") in KIND_DIRS:
            return self.manifest["kind"]
        return DIR_KINDS.get(self.kind_dir, "unknown")

    @property
    def version(self) -> str | None:
        return (self.manifest or {}).get("version")

    @property
    def capabilities(self) -> list[str]:
        return list((self.manifest or {}).get("capabilities") or [])

    @property
    def surfaces(self) -> list[str]:
        return list((self.manifest or {}).get("surfaces") or [])

    def file_path(self, name: str) -> str:
        return f"{self.path}/{name}"

    def text(self, name: str) -> str | None:
        data = self.files.get(name)
        return None if data is None else data.decode("utf-8", errors="replace")

    @property
    def entry_text(self) -> str | None:
        entry = (self.manifest or {}).get("entrypoint")
        return self.text(entry) if isinstance(entry, str) else None

    def content_hash(self) -> str:
        """Hash the shipped asset files (manifest, entrypoint, scripts, dependencies), excluding evals.yaml."""
        h = hashlib.sha256()
        for name in sorted(n for n in self.files if n != EVALS):
            h.update(name.encode())
            h.update(b"\0")
            h.update(hashlib.sha256(self.files[name]).digest())
        return h.hexdigest()

    def tree_hash(self) -> str:
        """Hash every file in the asset directory, including evals.yaml."""
        h = hashlib.sha256()
        for name in sorted(self.files):
            h.update(name.encode())
            h.update(b"\0")
            h.update(hashlib.sha256(self.files[name]).digest())
        return h.hexdigest()

    def script_files(self) -> list[str]:
        return sorted(
            n
            for n, data in self.files.items()
            if n.startswith("scripts/")
            or posixpath.splitext(n)[1].lower() in SCRIPT_SUFFIXES
            or data.startswith(b"#!")
        )


def parse_frontmatter(text: str) -> tuple[dict[str, Any] | None, str]:
    """Split YAML frontmatter delimited by '---' lines. Returns (None, text) if absent."""
    normalized = text.replace("\r\n", "\n")
    if not normalized.startswith("---\n"):
        return None, text
    end = normalized.find("\n---", 4)
    if end == -1:
        return None, text
    raw = normalized[4:end]
    rest = normalized[end + 4 :]
    body = rest[1:] if rest.startswith("\n") else rest
    data = yaml.safe_load(raw)
    return (data if isinstance(data, dict) else None), body


class Catalog:
    def __init__(self, assets: list[Asset], source_label: str, revision: str | None = None):
        self.assets = assets
        self.source_label = source_label
        # Commit SHA the assets were read from, when the source is a fixed commit.
        self.revision = revision

    def by_id(self) -> dict[str, Asset]:
        return {a.id: a for a in self.assets}

    def get(self, asset_id: str) -> Asset | None:
        return self.by_id().get(asset_id)

    @classmethod
    def load(cls, source: Source) -> "Catalog":
        grouped: dict[tuple[str, str], dict[str, bytes]] = {}
        for path in source.list_files(ASSETS_ROOT):
            parts = path.split("/")
            if len(parts) < 4:
                continue
            _, kind_dir, dir_name = parts[:3]
            rel = "/".join(parts[3:])
            grouped.setdefault((kind_dir, dir_name), {})[rel] = source.read_bytes(path)

        assets = []
        for (kind_dir, dir_name), files in sorted(grouped.items()):
            asset = Asset(
                dir_name=dir_name,
                kind_dir=kind_dir,
                path=f"{ASSETS_ROOT}/{kind_dir}/{dir_name}",
                files=files,
            )
            asset.manifest, asset.manifest_error = _parse_yaml_file(files, MANIFEST)
            asset.evals, asset.evals_error = _parse_yaml_file(files, EVALS)
            assets.append(asset)
        return cls(assets, source.label)


def _parse_yaml_file(files: dict[str, bytes], name: str) -> tuple[dict[str, Any] | None, str | None]:
    if name not in files:
        return None, f"{name} is missing"
    try:
        data = yaml.safe_load(files[name].decode("utf-8"))
    except (yaml.YAMLError, UnicodeDecodeError) as exc:
        return None, f"{name} is not valid YAML: {exc}"
    if not isinstance(data, dict):
        return None, f"{name} must be a mapping"
    return data, None
