"""Print commit subjects between two git refs, oldest first, skipping merge commits."""

import subprocess
import sys


def main() -> int:
    if len(sys.argv) != 3:
        print("usage: collect_commits.py <from-ref> <to-ref>", file=sys.stderr)
        return 2
    from_ref, to_ref = sys.argv[1], sys.argv[2]
    result = subprocess.run(
        ["git", "log", "--no-merges", "--reverse", "--format=%s", f"{from_ref}..{to_ref}"],
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        print(result.stderr.strip(), file=sys.stderr)
        return result.returncode
    print(result.stdout, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
