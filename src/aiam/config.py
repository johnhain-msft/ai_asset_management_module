"""Load governance policy, owners and JSON schemas from the repository.

JSON schemas are read from the repository's own `schemas/` directory when it has one and
otherwise from the copies bundled with this package (`aiam.schemas`), so a repository that
only holds assets and governance files needs no schemas of its own.
"""

from __future__ import annotations

import importlib.resources
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml


@dataclass(frozen=True)
class Governance:
    policy: dict[str, Any]
    owners: dict[str, Any]

    @property
    def classification_rank(self) -> list[str]:
        return list(self.policy["classification_rank"])

    def rank(self, classification: str) -> int:
        return self.classification_rank.index(classification)

    def capability(self, name: str) -> dict[str, Any] | None:
        return self.policy.get("capabilities", {}).get(name)

    def domain_owners(self, domain: str) -> list[str] | None:
        d = self.owners.get("domains", {}).get(domain)
        return None if d is None else list(d.get("owners", []))

    @property
    def security_reviewers(self) -> list[str]:
        return [r.lstrip("@").lower() for r in self.owners.get("security_reviewers", [])]

    @property
    def platform_owners(self) -> list[str]:
        return list(self.owners.get("platform_owners", []))

    def limit(self, scope: str, key: str) -> int | None:
        return self.policy.get("limits", {}).get(scope, {}).get(key)

    # --- Optional policy.yaml keys. Each default is what the toolkit hard-coded before the keys existed. ---

    @property
    def engine(self) -> dict[str, Any] | None:
        """The optional `engine` block (`package`, `source`, `ref`, `private`) describing where the toolkit is installed from."""
        engine = self.policy.get("engine")
        return dict(engine) if isinstance(engine, dict) else None

    @property
    def platform_paths(self) -> list[str]:
        """CODEOWNERS patterns owned by the platform owners (anchored at the repository root)."""
        raw = self.policy.get("platform_paths")
        if not isinstance(raw, (list, tuple)):
            return ["/governance/", "/schemas/", "/src/", "/tests/", "/.github/", "/integrations/", "/pyproject.toml"]
        return [str(p) for p in raw if isinstance(p, str) and p]

    @property
    def security_owned_paths(self) -> list[str]:
        """CODEOWNERS patterns owned by the security reviewers (anchored at the repository root)."""
        raw = self.policy.get("security_owned_paths")
        if not isinstance(raw, (list, tuple)):
            return ["/.github/workflows/", "/.github/actions/"]
        return [str(p) for p in raw if isinstance(p, str) and p]

    @property
    def governance_path_prefixes(self) -> tuple[str, ...]:
        """Changed paths that fire the `governance_changed` security-review trigger (relative, no leading slash)."""
        raw = self.policy.get("governance_path_prefixes")
        if not isinstance(raw, (list, tuple)):
            return ("governance/", ".github/", "schemas/", "src/", "tests/", "integrations/", "pyproject.toml")
        return tuple(str(p).lstrip("/") for p in raw if isinstance(p, str) and p.lstrip("/"))

    @property
    def codeowners_path(self) -> str:
        """Where the generated CODEOWNERS file lives, relative to the repository root."""
        raw = self.policy.get("codeowners_path")
        if not isinstance(raw, str) or not raw.strip().lstrip("/"):
            return ".github/CODEOWNERS"
        return raw.strip().lstrip("/")

    @property
    def governance_path_exempt(self) -> set[str]:
        """Changed paths that never fire `governance_changed`: by default only the generated CODEOWNERS file."""
        if "governance_path_exempt" in self.policy:
            raw = self.policy.get("governance_path_exempt")
            if isinstance(raw, (list, tuple, set)):
                return {str(p).lstrip("/") for p in raw if isinstance(p, str) and p.lstrip("/")}
        return {self.codeowners_path}


def load_yaml(path: Path) -> Any:
    with path.open("r", encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def load_governance(root: Path, ref: str | None = None) -> Governance:
    """Policy and owners from the worktree, or from a git ref.

    Approval gates pass the PR's base ref: a change is judged by the rules already approved,
    so a PR can't add its own security reviewer or switch off a trigger it would fire.
    """
    if ref is None:
        return Governance(
            policy=load_yaml(root / "governance" / "policy.yaml"),
            owners=load_yaml(root / "governance" / "owners.yaml"),
        )
    from .repo import git

    return Governance(
        policy=yaml.safe_load(git(root, "show", f"{ref}:governance/policy.yaml")),
        owners=yaml.safe_load(git(root, "show", f"{ref}:governance/owners.yaml")),
    )


def load_schema(root: Path, name: str, ref: str | None = None) -> dict[str, Any]:
    """A JSON schema by name (`asset`, `evals`, `submission`, `upstream-sync`).

    The repository's own `schemas/<name>.schema.json` wins when it exists, in the worktree or
    at `ref`; otherwise the copy bundled with this package is used. With `ref`, the schema comes
    from that ref so a pull request is judged by the schemas already approved.
    """
    filename = f"{name}.schema.json"
    if ref is None:
        local = root / "schemas" / filename
        if local.is_file():
            return json.loads(local.read_text(encoding="utf-8"))
    else:
        from .repo import GitRefSource

        source = GitRefSource(root, ref)
        if source.exists(f"schemas/{filename}"):
            return json.loads(source.read_text(f"schemas/{filename}"))
    return json.loads(importlib.resources.files("aiam.schemas").joinpath(filename).read_text(encoding="utf-8"))
