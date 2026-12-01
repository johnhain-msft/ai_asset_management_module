"""Repository access: locate the repo root and read files from the worktree or a git ref."""

from __future__ import annotations

import subprocess
from pathlib import Path, PurePosixPath

MARKER = PurePosixPath("governance/policy.yaml")


class RepoError(RuntimeError):
    pass


def find_root(start: Path | None = None) -> Path:
    here = (start or Path.cwd()).resolve()
    for candidate in (here, *here.parents):
        if (candidate / MARKER).is_file():
            return candidate
    raise RepoError(f"no asset repository (missing {MARKER}) at or above {here}")


def git(root: Path, *args: str, check: bool = True, input_bytes: bytes | None = None) -> str:
    proc = subprocess.run(
        ["git", "-C", str(root), *args],
        capture_output=True,
        input=input_bytes,
    )
    if check and proc.returncode != 0:
        raise RepoError(f"git {' '.join(args)} failed: {proc.stderr.decode(errors='replace').strip()}")
    return proc.stdout.decode("utf-8", errors="replace")


def git_bytes(root: Path, *args: str) -> bytes:
    proc = subprocess.run(["git", "-C", str(root), *args], capture_output=True)
    if proc.returncode != 0:
        raise RepoError(f"git {' '.join(args)} failed: {proc.stderr.decode(errors='replace').strip()}")
    return proc.stdout


def ref_exists(root: Path, ref: str) -> bool:
    proc = subprocess.run(
        ["git", "-C", str(root), "rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}"],
        capture_output=True,
    )
    return proc.returncode == 0


def head_sha(root: Path) -> str:
    return git(root, "rev-parse", "HEAD").strip()


def is_clean(root: Path) -> bool:
    return git(root, "status", "--porcelain").strip() == ""


def normalize_eol(data: bytes) -> bytes:
    """Present worktree text the way git stores it (`* text=auto eol=lf` in .gitattributes).

    Without this, a Windows checkout with core.autocrlf=true reads CRLF while the base ref holds
    LF, and every asset looks modified.
    """
    return data if b"\0" in data[:8000] else data.replace(b"\r\n", b"\n")


class Source:
    """Read-only view of repository files, keyed by POSIX relative path."""

    label: str

    def list_files(self, prefix: str) -> list[str]:
        raise NotImplementedError

    def read_bytes(self, path: str) -> bytes:
        raise NotImplementedError

    def exists(self, path: str) -> bool:
        raise NotImplementedError

    def read_text(self, path: str) -> str:
        return self.read_bytes(path).decode("utf-8")


class WorktreeSource(Source):
    def __init__(self, root: Path):
        self.root = root
        self.label = "worktree"

    def list_files(self, prefix: str) -> list[str]:
        base = self.root / prefix
        if not base.exists():
            return []
        out = []
        for p in base.rglob("*"):
            if p.is_file() and "__pycache__" not in p.parts:
                out.append(p.relative_to(self.root).as_posix())
        return sorted(out)

    def read_bytes(self, path: str) -> bytes:
        return normalize_eol((self.root / path).read_bytes())

    def exists(self, path: str) -> bool:
        return (self.root / path).is_file()


class GitRefSource(Source):
    def __init__(self, root: Path, ref: str):
        if not ref_exists(root, ref):
            raise RepoError(f"git ref not found: {ref}")
        self.root = root
        self.ref = ref
        self.label = ref
        self._files = set(
            line for line in git(root, "ls-tree", "-r", "--name-only", ref).splitlines() if line
        )
        self._cache: dict[str, bytes] = {}

    def _preload(self, paths: list[str]) -> None:
        """Read the listed blobs that are not cached yet with a single `git cat-file --batch` process.

        One `git show` process per file is the slow part of loading a catalog, most of all on
        Windows. `--batch` answers each `<ref>:<path>` request with a `<oid> <type> <size>` header
        line, then exactly `<size>` bytes of content and a newline; it answers an object it cannot
        find with `<name> missing` and no content.
        """
        missing = [p for p in dict.fromkeys(paths) if p not in self._cache and p in self._files]
        if not missing:
            return
        proc = subprocess.run(
            ["git", "-C", str(self.root), "cat-file", "--batch"],
            input="".join(f"{self.ref}:{p}\n" for p in missing).encode("utf-8"),
            capture_output=True,
        )
        if proc.returncode != 0:
            return  # read_bytes falls back to `git show` per file, which reports the failure
        out = proc.stdout
        pos = 0
        for path in missing:
            end = out.find(b"\n", pos)
            if end == -1:
                break
            header = out[pos:end].split(b" ")
            pos = end + 1
            if len(header) != 3 or not header[2].isdigit():
                continue  # "<name> missing": no content follows; read_bytes falls back to `git show`
            size = int(header[2])
            if pos + size > len(out):
                break
            self._cache[path] = out[pos : pos + size]
            pos += size + 1

    def list_files(self, prefix: str) -> list[str]:
        matched = sorted(f for f in self._files if f.startswith(prefix.rstrip("/") + "/"))
        self._preload(matched)
        return matched

    def read_bytes(self, path: str) -> bytes:
        if path not in self._cache:
            self._cache[path] = git_bytes(self.root, "show", f"{self.ref}:{path}")
        return self._cache[path]

    def exists(self, path: str) -> bool:
        return path in self._files
