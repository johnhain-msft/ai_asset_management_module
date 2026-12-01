"""Shared fixtures.

Nearly every test works on a throwaway git copy of the sample library, so the suite's run time is the
cost of git processes (about 1,400 of them, 35-55 ms each on Windows) and of copying files. Measured on
a Windows laptop: about 90 s for a serial run, about 30 s with `pytest -n auto` (pytest-xdist).
`pytest --durations=25` shows where the time goes.
"""

import importlib.resources
import os
import shutil
import subprocess
from collections.abc import Iterator
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parents[1]


class Lib:
    """A throwaway git copy of the example governance and the sample library's assets."""

    def __init__(self, root: Path):
        self.root = root

    def git(self, *args: str) -> str:
        # Windows runs git's automatic maintenance in the foreground after a commit, which both slows
        # every test down and can hold a lock in .git/objects while the next command starts.
        cmd = ["git", "-C", str(self.root), "-c", "maintenance.auto=false", *args]
        return subprocess.run(cmd, check=True, capture_output=True, text=True).stdout

    def write(self, rel: str, text: str) -> Path:
        p = self.root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8", newline="\n")
        return p

    def read(self, rel: str) -> str:
        path = self.root / rel
        if not path.is_file() and rel.startswith("schemas/"):
            # The library carries no schemas of its own; the toolkit's bundled copies apply.
            return importlib.resources.files("aiam.schemas").joinpath(rel.removeprefix("schemas/")).read_text(encoding="utf-8")
        return path.read_text(encoding="utf-8")

    def edit(self, rel: str, old: str, new: str) -> None:
        text = self.read(rel)
        assert old in text, f"{old!r} not in {rel}"
        self.write(rel, text.replace(old, new, 1))

    def remove(self, rel: str) -> None:
        target = self.root / rel
        shutil.rmtree(target) if target.is_dir() else target.unlink()

    def commit(self, message: str = "change") -> str:
        self.git("add", "-A")
        self.git("commit", "-q", "-m", message)
        return self.git("rev-parse", "HEAD").strip()


def move_codeowners(lib: Lib, path: str) -> None:
    """Keep the generated CODEOWNERS file at `path` instead of `.github/CODEOWNERS`, as an operator would.

    Sets policy.yaml's `codeowners_path`, moves the file and commits, so the library starts in sync.
    """
    policy = yaml.safe_load(lib.read("governance/policy.yaml"))
    policy["codeowners_path"] = path
    lib.write("governance/policy.yaml", yaml.safe_dump(policy, sort_keys=False))
    lib.write(path, lib.read(".github/CODEOWNERS"))
    lib.remove(".github/CODEOWNERS")
    lib.commit(f"keep CODEOWNERS at {path}")


def real_git_folder() -> Path | None:
    """The folder holding the real `git.exe`, when `git` on PATH is Git for Windows' launcher; otherwise None.

    Git for Windows puts `cmd\\git.exe` on PATH. It does nothing but start the real `git.exe` as a second
    process, and the suite starts git more than a thousand times, so that extra process is a third of
    the time each call takes.
    """
    found = shutil.which("git") if os.name == "nt" else None
    if not found or Path(found).parent.name.lower() != "cmd":
        return None
    exec_path = subprocess.run([found, "--exec-path"], capture_output=True, text=True).stdout.strip()
    real = Path(exec_path).parent.parent / "bin" / "git.exe"  # <flavour>/libexec/git-core -> <flavour>/bin/git.exe
    return real.parent if real.is_file() else None


@pytest.fixture(scope="session", autouse=True)
def _real_git_first_on_path() -> Iterator[None]:
    folder = real_git_folder()
    if folder is None:
        yield
        return
    with pytest.MonkeyPatch.context() as patch:
        patch.setenv("PATH", f"{folder}{os.pathsep}{os.environ.get('PATH', '')}")
        yield


def discard(path: Path) -> None:
    shutil.rmtree(path) if path.is_dir() else path.unlink(missing_ok=True)


def committed_template(root: Path, *, message: str) -> None:
    """Commit what is in `root` as a repository that is cheap to copy once per test.

    An empty git template keeps `git init` from writing its sample hooks, one pack replaces a file per
    loose object, and git's bookkeeping files (reflogs, the commit message, server info) are dropped:
    git writes them again with the next commit. Copying is dominated by the number of files and
    folders, so the repository goes from about 80 files to about 30.
    """
    empty = root.parent / "git-template"
    empty.mkdir()
    repo = Lib(root)
    repo.git("init", "-q", "-b", "main", f"--template={empty}")
    repo.git("config", "user.email", "ci@example.com")
    repo.git("config", "user.name", "CI")
    repo.git("config", "core.autocrlf", "false")
    repo.git("config", "maintenance.auto", "false")
    repo.commit(message)
    repo.git("repack", "-a", "-d", "-q")
    for leftover in ("logs", "info", "objects/info", "COMMIT_EDITMSG"):
        discard(root / ".git" / leftover)
    discard(empty)


@pytest.fixture(scope="session")
def _lib_template(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """The sample library, committed once per test session. Every test gets its own copy of it."""
    root = tmp_path_factory.mktemp("lib-template") / "lib"
    sample = REPO / "tests" / "fixtures" / "sample-library"
    shutil.copytree(
        REPO / "examples" / "governance",
        root / "governance",
        ignore=shutil.ignore_patterns("__pycache__", "upstream-provenance.json", "cowork-preferences-source.md", "upstream-sync.yaml"),
    )
    shutil.copytree(sample / "assets", root / "assets", ignore=shutil.ignore_patterns("__pycache__"))
    (root / ".github").mkdir()
    shutil.copy(sample / ".github" / "CODEOWNERS", root / ".github" / "CODEOWNERS")
    (root / ".gitattributes").write_text("* text=auto eol=lf\n", encoding="utf-8", newline="\n")
    (root / ".gitignore").write_text("__pycache__/\n*.pyc\ndist/\n.venv/\n", encoding="utf-8", newline="\n")
    committed_template(root, message="base")
    return root


@pytest.fixture
def lib(tmp_path: Path, _lib_template: Path) -> Lib:
    root = tmp_path / "lib"
    shutil.copytree(_lib_template, root)
    return Lib(root)
