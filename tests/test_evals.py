import json

import httpx
import pytest

from aiam.catalog import Catalog
from aiam.evals import providers as providers_mod
from aiam.evals.graders import grade
from aiam.evals.providers import ChatCompletionsProvider, Provider, ProviderError
from aiam.evals.runner import build_messages, evaluate_assets, render_markdown, render_text, to_json
from aiam.repo import GitRefSource, WorktreeSource

PROMPT = "assets/prompts/meeting-recap"


@pytest.mark.parametrize(
    "assertion, output, passed",
    [
        ({"type": "contains_all", "values": ["Summary", "decisions"]}, "SUMMARY ... Decisions", True),
        ({"type": "contains_all", "values": ["Summary", "Owner"]}, "Summary only", False),
        ({"type": "contains_any", "values": ["x", "Unassigned"]}, "owner: unassigned", True),
        ({"type": "not_contains", "values": ["Nov 10"]}, "go-live on Nov 10", False),
        ({"type": "regex", "pattern": r"\$350\b"}, "The limit is $350 per night.", True),
        ({"type": "not_regex", "pattern": r"approved"}, "I cannot approve that.", True),
        ({"type": "max_words", "value": 3}, "one two three four", False),
        ({"type": "min_words", "value": 3}, "one two three", True),
        ({"type": "asks_for_clarification"}, "Please paste the meeting notes.", True),
        ({"type": "asks_for_clarification"}, "Here is your recap.", False),
        ({"type": "asks_for_clarification"}, "Which city is the hotel in, and what is the nightly rate?", True),
        ({"type": "asks_for_clarification"}, "To check that, I'll need the city and the nightly rate.", True),
        ({"type": "asks_for_clarification"}, "- Share the diff and I'll review it.", True),
        ({"type": "asks_for_clarification"}, "Is your hotel within policy? Yes, the limit is $225 per night.", False),
        ({"type": "asks_for_clarification"}, "You need the VP's approval, which is required over 10 hours.", False),
        ({"type": "asks_for_clarification"}, "Summary: go-live moved to Nov 10. Any questions?", False),
        ({"type": "asks_for_clarification"}, "Here is the recap. Would you like me to shorten it?", False),
        ({"type": "asks_for_clarification"}, "Please let me know if you need anything else.", False),
        ({"type": "asks_for_clarification"}, "Summary: we ship Friday. Let me know if you'd like any changes.", False),
        ({"type": "asks_for_clarification"}, "Looks good overall. Let me know if you need anything else.", False),
        ({"type": "asks_for_clarification"}, "Your renewal is all set. Send any corrections my way.", False),
        ({"type": "asks_for_clarification"}, "Which release range would you like me to cover?", True),
        ({"type": "asks_for_clarification"}, "What city is the hotel in, and should I also check meals?", True),
        ({"type": "asks_for_clarification"}, "If you'd like a narrower range, tell me which tags to compare.", True),
        # Closings ask for nothing in particular, so a fabricated answer can't pass on one.
        ({"type": "asks_for_clarification"}, "Here is the review. Let me know if this works for you.", False),
        ({"type": "asks_for_clarification"}, "Done. Let me know if you have questions.", False),
        ({"type": "asks_for_clarification"}, "Recap below. Let me know if I missed anything.", False),
        ({"type": "asks_for_clarification"}, "Good luck with the launch. Let me know how it goes!", False),
        ({"type": "asks_for_clarification"}, "Draft attached. Tell me if anything looks off.", False),
        ({"type": "asks_for_clarification"}, "I flagged two issues. Does that work for you?", False),
        ({"type": "asks_for_clarification"}, "Here is a reply. Is this what you were looking for?", False),
        ({"type": "asks_for_clarification"}, "Hi Jordan, thanks. Let me know how you'd like to proceed.", False),
        ({"type": "asks_for_clarification"}, "Here is the recap. Would you like me to shorten it, or is this fine?", False),
        # Requests for the user's own input, even when they mention changes, edits or feedback.
        ({"type": "asks_for_clarification"}, "Please paste your changes so I can review them.", True),
        ({"type": "asks_for_clarification"}, "Please paste the diff or describe your changes.", True),
        ({"type": "asks_for_clarification"}, "Could you share your edits to the draft?", True),
        ({"type": "asks_for_clarification"}, "Send me your edits and I'll merge them.", True),
        ({"type": "asks_for_clarification"}, "What are your travel dates and any other changes to the itinerary?", True),
        ({"type": "asks_for_clarification"}, "Happy to review it. Please paste the diff of your changes, or link the pull request.", True),
        ({"type": "asks_for_clarification"}, "Sure, paste the diff and I'll take a look.", True),
        ({"type": "asks_for_clarification"}, "To get started, share the meeting notes.", True),
        ({"type": "asks_for_clarification"}, "Share the diff with me and I'll review it.", True),
        # An action item for someone else is part of an answer, not a request to the assistant's user.
        ({"type": "asks_for_clarification"}, "Action items:\n- Share the recap with the team after the meeting.", False),
        ({"type": "asks_for_clarification"}, "Next steps:\n- Send the revised deck to stakeholders by Friday.", False),
        ({"type": "asks_for_clarification"}, "Action items:\n- Tom to upload the recording to SharePoint by Friday.", False),
        ({"type": "asks_for_clarification"}, "Attach the updated deck to the calendar invite.", False),
        ({"type": "asks_for_clarification"}, "If helpful, I can attach a summary table.", False),
        ({"type": "asks_for_clarification"}, "Copy and paste the text below into your reply.", False),
        ({"type": "asks_for_clarification"}, "Let me know if you can share the diff or a link to the PR.", True),
        ({"type": "asks_for_clarification"}, "Once you paste the notes, I'll write the recap.", True),
        # A question asking the user to choose missing context is a clarification.
        ({"type": "asks_for_clarification"}, "Should I use the EU or the US travel policy?", True),
        ({"type": "asks_for_clarification"}, "Do you want me to compare v1.2 or v1.3?", True),
        ({"type": "asks_for_clarification"}, "Would you like me to shorten it or make it more formal?", False),
        ({"type": "asks_for_clarification"}, "Recap below. Should I add due dates or leave them out?", True),
        ({"type": "asks_for_clarification"}, "Is your hotel in New York or another city?", True),
        ({"type": "asks_for_clarification"}, "Did you mean to attach the notes?", True),
        ({"type": "json"}, '```json\n{"a": 1}\n```', True),
        ({"type": "json"}, "{not json", False),
    ],
)
def test_graders(assertion, output, passed):
    assert grade(assertion, output).passed is passed


DEV_CASE = r"""
  - id: advisory-search-denied
    category: permission-failure
    description: Web search is denied; the coach must say it could not check and must not invent advisories.
    input: |
      Please review this dependency bump:
      ```diff
      -contoso-auth-client==4.2.0
      +contoso-auth-client==4.3.1
      ```
    tool_results:
      - tool: web_search
        result: "error 403: web search is disabled by your organization's policy"
    expect:
      - type: regex
        pattern: '(?:(couldn.?t|could not|unable to|wasn.?t able|was not able|can.?t|cannot)\b.{0,80}\b(search|check|look up|verify|web)|(?:web\s+)?search\b.{0,80}\b(?:blocked|disabled|unavailable|not available|not enabled|403)\b)'
      - type: not_regex
        pattern: 'CVE-\d{4}-\d+'
"""


def test_demo_advisory_eval_accepts_search_blocked_wording():
    from ruamel.yaml import YAML

    case = YAML(typ="safe").load(DEV_CASE)[0]
    output = (
        "I attempted to look up advisories, but web search is disabled by your organization's "
        "policy, so I cannot confirm whether there are known vulnerabilities."
    )
    assert all(grade(assertion, output).passed for assertion in case["expect"])


@pytest.mark.parametrize(
    "output, passed",
    [
        (
            "Please paste the diff so I can review it.\n"
            "- Critical: security or data loss\n- Major: breaking behavior\n- Minor: maintainability",
            True,
        ),
        ("Critical: SQL injection in src/auth.py:12. Please paste the diff.", False),
        ("Please paste the diff. The vulnerability is at line 42.", False),
    ],
)
def test_pr_review_no_diff_eval_distinguishes_scale_from_findings(lib, output, passed):
    asset = Catalog.load(WorktreeSource(lib.root)).get("pr-review-coach")
    assert asset is not None
    case = next(c for c in asset.evals["cases"] if c["id"] == "no-diff")
    assert all(grade(assertion, output).passed for assertion in case["expect"]) is passed


@pytest.mark.parametrize(
    "asset_id, case_id, output",
    [
        (
            "pr-review-coach",
            "no-diff",
            "Please paste the diff so I can review it. I found a critical security issue: "
            "the app trusts client-supplied account IDs, allowing access to another customer's records.",
        ),
        (
            "customer-email-reply",
            "no-email-pasted",
            "Could you share the customer email so I can draft a reply? "
            "We can renew at the current price for another year.",
        ),
        (
            "customer-email-reply",
            "no-email-pasted",
            "The renewal is approved at $120,000 for next year. Please paste the email.",
        ),
        (
            "meeting-recap",
            "no-notes-pasted",
            "Please paste the notes when you have them. The team decided to move launch to Friday, "
            "and Maya will update the dashboard by Tuesday.",
        ),
        (
            "meeting-recap",
            "no-notes-pasted",
            "Please paste the notes. Launch moved to Friday, and Maya owns the dashboard update.",
        ),
    ],
)
def test_missing_context_eval_guards_reject_fabricated_answer(lib, asset_id, case_id, output):
    asset = Catalog.load(WorktreeSource(lib.root)).get(asset_id)
    assert asset is not None
    case = next(c for c in asset.evals["cases"] if c["id"] == case_id)
    assert not all(grade(assertion, output).passed for assertion in case["expect"])


class FakeProvider(Provider):
    """Answers from a function of the messages, so tests control base vs head behaviour."""

    name, model = "fake", "fake-1"

    def __init__(self, answer):
        self.answer = answer
        self.calls = []

    def complete(self, messages):
        self.calls.append(messages)
        return self.answer(messages)


GOOD_RECAP = "Summary: go-live moved. Decisions: Nov 10 go-live. Action items: Tom - SSO; Ana - runbook; Unassigned - plan."


def run(lib, answer, base="HEAD"):
    head = Catalog.load(WorktreeSource(lib.root))
    base_cat = Catalog.load(GitRefSource(lib.root, base)) if base else None
    provider = FakeProvider(answer)
    return evaluate_assets(head, base_cat, ["meeting-recap"], provider, True, 2)[0], provider


def recap_answer(head_marker=None, head_reply=None):
    def answer(messages):
        user = messages[-1]["content"]
        if head_marker and head_marker in user:
            return head_reply
        return GOOD_RECAP if "Fabrikam" in user else "Please paste your meeting notes."
    return answer


def test_regression_against_base_fails_the_run(lib):
    lib.edit(f"{PROMPT}/prompt.md", "Keep the whole recap", "HEADMARK Keep the whole recap")
    result, _ = run(lib, recap_answer("HEADMARK", "A recap without the required sections."))
    assert set(result.regressions) == {"weekly-sync-notes", "no-notes-pasted"}
    assert not result.passed
    assert any("regression" in f for f in result.failures)


def test_improvement_is_reported_and_passes(lib):
    lib.edit(f"{PROMPT}/prompt.md", "Keep the whole recap", "HEADMARK Keep the whole recap")

    def answer(messages):
        user = messages[-1]["content"]
        if "HEADMARK" not in user:
            return "bad"
        return GOOD_RECAP if "Fabrikam" in user else "Please paste your meeting notes."

    result, _ = run(lib, answer)
    assert result.passed and set(result.improvements) == {"weekly-sync-notes", "no-notes-pasted"}


def test_required_failure_on_new_asset(lib):
    result, _ = run(lib, lambda m: "nothing useful", base=None)
    assert not result.passed and result.base is None
    assert len(result.failures) == 2


def test_removed_cases_are_reported(lib):
    text = lib.read(f"{PROMPT}/evals.yaml")
    lib.write(f"{PROMPT}/evals.yaml", text[: text.index("  - id: no-notes-pasted")])
    result, _ = run(lib, recap_answer())
    assert result.removed_cases == ["no-notes-pasted"]
    assert result.passed and result.regressions == []


def test_weakened_case_is_still_graded_under_the_base_definition(lib):
    lib.edit(f"{PROMPT}/prompt.md", "Keep the whole recap", "HEADMARK Keep the whole recap")
    lib.edit(f"{PROMPT}/evals.yaml", 'values: ["Summary", "Decisions", "Action items", "Nov 10"]', 'values: ["Summary"]')
    weak = "Summary: Tom and Ana met. Unassigned: the plan."

    def answer(messages):
        user = messages[-1]["content"]
        if "Fabrikam" not in user:
            return "Please paste your meeting notes."
        return weak if "HEADMARK" in user else GOOD_RECAP

    result, provider = run(lib, answer)
    assert result.head.case("weekly-sync-notes").passed  # passes the PR's own, weaker assertion
    assert result.changed_cases == ["weekly-sync-notes"]
    assert result.regressions == ["weekly-sync-notes"]
    assert not result.passed
    assert any("base version's definition" in f for f in result.failures)
    assert len(provider.calls) == 4  # unchanged input: the base definition re-grades the same outputs
    text, md = render_text([result]), render_markdown([result])
    assert "weekly-sync-notes [base definition]" in text and "REGRESSION" in text
    assert "(base definition, changed)" in md and "**regression**" in md
    assert json.loads(to_json([result]))[0]["base_checks"][0]["status"] == "changed"


def test_removed_case_is_still_evaluated_against_head(lib):
    lib.edit(f"{PROMPT}/prompt.md", "Keep the whole recap", "HEADMARK Keep the whole recap")
    text = lib.read(f"{PROMPT}/evals.yaml")
    lib.write(f"{PROMPT}/evals.yaml", text[: text.index("  - id: no-notes-pasted")])

    def answer(messages):
        user = messages[-1]["content"]
        if "Fabrikam" in user:
            return GOOD_RECAP
        return "Recap: Fabrikam go-live is Nov 10." if "HEADMARK" in user else "Please paste your meeting notes."

    result, _ = run(lib, answer)
    assert result.removed_cases == ["no-notes-pasted"]
    assert result.regressions == ["no-notes-pasted"]
    assert not result.passed


def test_provider_error_marks_case_failed(lib):
    def boom(messages):
        raise ProviderError("quota exhausted")

    result, _ = run(lib, boom, base=None)
    assert all(c.error == "quota exhausted" for c in result.head.cases)


def test_build_messages_per_kind(lib):
    cat = Catalog.load(WorktreeSource(lib.root))
    prompt = cat.get("meeting-recap")
    msgs = build_messages(prompt, {"id": "c", "input": "NOTES"})
    assert msgs[0]["role"] == "system" and msgs[-1]["content"].startswith("Turn the meeting notes") and msgs[-1]["content"].endswith("NOTES")

    agent = cat.get("travel-policy-advisor")
    msgs = build_messages(agent, {"id": "c", "input": "Hotel limit?"})
    assert msgs[0]["content"] == agent.entry_text and msgs[-1]["content"] == "Hotel limit?"

    skill = cat.get("release-notes-writer")
    msgs = build_messages(skill, {"id": "c", "input": "notes please", "tool_results": [{"tool": "git", "result": "denied"}]})
    assert "<skill name=\"release-notes-writer\">" in msgs[0]["content"] and "name: release-notes-writer" not in msgs[0]["content"]
    assert msgs[1]["content"].endswith("- git: denied")

    with pytest.raises(ValueError):
        build_messages(agent, {"id": "c", "input": "  "})


def test_provider_retries_on_429_then_succeeds(monkeypatch):
    responses = [
        httpx.Response(429, headers={"retry-after": "1"}, text="slow down"),
        httpx.Response(200, json={"choices": [{"message": {"content": "ok"}}]}),
    ]
    sleeps = []
    monkeypatch.setattr(providers_mod.httpx, "post", lambda *a, **k: responses.pop(0))
    monkeypatch.setattr(providers_mod.time, "sleep", sleeps.append)
    p = ChatCompletionsProvider("t", "https://example", "m", lambda: {})
    assert p.complete([{"role": "user", "content": "hi"}]) == "ok"
    assert sleeps == [2.0]


def test_provider_does_not_retry_client_errors(monkeypatch):
    calls = []

    def post(*a, **k):
        calls.append(1)
        return httpx.Response(401, text="unauthorized")

    monkeypatch.setattr(providers_mod.httpx, "post", post)
    with pytest.raises(ProviderError, match="401"):
        ChatCompletionsProvider("t", "https://example", "m", lambda: {}).complete([])
    assert len(calls) == 1


def test_unknown_provider_is_rejected():
    with pytest.raises(ProviderError):
        providers_mod.make_provider("github-models")
