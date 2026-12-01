"""`aiam intake ...` commands."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from ..repo import find_root


def register(sub) -> None:
    p = sub.add_parser("intake", help="contribution intake: form service, submissions and local PRs")
    isub = p.add_subparsers(dest="intake_cmd", required=True)
    s = isub.add_parser("serve", help="run the contribution form and API")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8765)
    sb = isub.add_parser("submit", help="submit a JSON submission file (same path as the form)")
    sb.add_argument("--file", required=True)
    st = isub.add_parser("status", help="show a submission and its pull request")
    st.add_argument("--submission", required=True)
    isub.add_parser("prs", help="list pull requests opened by the local provider")
    rd = isub.add_parser("ready", help="local provider: mark a draft PR ready for review")
    rd.add_argument("--pr", type=int, required=True)
    mg = isub.add_parser("merge", help="local provider: merge an approved PR into the base branch")
    mg.add_argument("--pr", type=int, required=True)
    mg.add_argument("--merged-by", required=True)
    p.set_defaults(func=cmd_intake)


def cmd_intake(args: argparse.Namespace) -> int:
    from .providers import LocalGitProvider, ProviderError, make_provider
    from .server import IntakeApp, make_server
    from .service import SubmissionStore

    root = find_root(Path(args.root) if args.root else None)
    provider = make_provider(root)
    store = SubmissionStore(getattr(provider, "state_dir", None) or Path(os.environ.get("AIAM_INTAKE_STATE") or root / ".intake-state"))
    try:
        if args.intake_cmd == "serve":
            app = IntakeApp(root, provider, store, os.environ.get("AIAM_INTAKE_API_KEY"))
            try:
                server = make_server(app, args.host, args.port)
            except ValueError as exc:
                print(f"error: {exc}", file=sys.stderr)
                return 2
            print(f"Intake form on http://{args.host}:{server.server_address[1]}/ (provider: {provider.name})", flush=True)
            try:
                server.serve_forever()
            except KeyboardInterrupt:
                pass
            return 0
        if args.intake_cmd == "submit":
            from .service import submit

            submission = json.loads(Path(args.file).read_text(encoding="utf-8"))
            record = submit(submission, provider, root, store)
            print(json.dumps({**record, "contributor": {k: v for k, v in record["contributor"].items() if k != "email"}}, indent=2))
            return 0 if record["status"] == "pr-opened" else 1
        if args.intake_cmd == "status":
            record = store.get(args.submission)
            if record is None:
                print(f"unknown submission {args.submission}", file=sys.stderr)
                return 1
            if record.get("pr"):
                record["pr_status"] = provider.status(record["pr"]["number"])
            record["contributor"].pop("email", None)
            print(json.dumps(record, indent=2))
            return 0
        if not isinstance(provider, LocalGitProvider):
            print("prs, ready and merge are for the local provider; use GitHub for real pull requests", file=sys.stderr)
            return 2
        if args.intake_cmd == "prs":
            for pr in provider.list_prs():
                state = "merged" if pr["merged"] else ("draft" if pr["draft"] else pr["state"])
                print(f"#{pr['number']:<3} {state:<7} {pr['head']:<40} {pr['title']}")
            return 0
        if args.intake_cmd == "ready":
            provider.mark_ready(args.pr)
            print(f"PR #{args.pr} is ready for review")
            return 0
        sha = provider.merge(args.pr, args.merged_by)
        print(f"Merged PR #{args.pr} as {sha[:7]}")
        return 0
    except ProviderError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
