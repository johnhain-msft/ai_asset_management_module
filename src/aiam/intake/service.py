"""Submission lifecycle shared by the HTTP service, the CLI and drift capture."""

from __future__ import annotations

import json
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ..config import Governance, load_governance
from .core import SubmissionRejected, prepare_change

_LOCK = threading.Lock()  # one proposed change at a time: branch names and PR numbers stay unique


class SubmissionStore:
    """Submission records, kept by the intake service and never committed.

    The contributor's email lives only here, so a notification can be sent when the PR changes.
    """

    def __init__(self, state_dir: Path):
        self.dir = state_dir / "submissions"

    def save(self, record: dict[str, Any]) -> None:
        self.dir.mkdir(parents=True, exist_ok=True)
        (self.dir / f"{record['submission_id']}.json").write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")

    def get(self, submission_id: str) -> dict[str, Any] | None:
        if not submission_id.isalnum():
            return None
        path = self.dir / f"{submission_id}.json"
        return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else None


def submit(submission: dict[str, Any], provider, root: Path, store: SubmissionStore, gov: Governance | None = None) -> dict[str, Any]:
    """Validate, screen and open a PR. Always returns a record; status is 'pr-opened' or 'rejected'."""
    gov = gov or load_governance(root)
    received = datetime.now(timezone.utc).isoformat(timespec="seconds")
    contributor = submission.get("contributor") if isinstance(submission.get("contributor"), dict) else {}
    base_record = {
        "received_at": received,
        "source": submission.get("source", "teams-form"),
        "kind": submission.get("kind"),
        "title": submission.get("title"),
        "contributor": {k: contributor.get(k) for k in ("name", "email", "github") if contributor.get(k)},
    }
    with _LOCK:
        try:
            change = prepare_change(submission, provider.load_base(), gov, root)
        except SubmissionRejected as exc:
            record = {"submission_id": uuid.uuid4().hex[:12], **base_record, "status": "rejected", "message": str(exc), "problems": exc.problems}
            store.save(record)
            return record
        pr = provider.open_pr(change)
    record = {
        "submission_id": change.submission_id,
        **base_record,
        "status": "pr-opened",
        "asset_id": change.asset_id,
        "change": change.change,
        "version": change.version,
        "branch": change.branch,
        "warnings": change.warnings,
        "pr": {"number": pr["number"], "url": pr["url"], "draft": pr.get("draft", False)},
    }
    store.save(record)
    return record
