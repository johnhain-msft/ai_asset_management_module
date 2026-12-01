---
name: release-notes-writer
description: Write user-facing release notes from git commits between two refs. Use when asked for release notes, a changelog entry, or "what changed since <tag>".
---

# Release notes writer

1. Get the commit subjects. If the user pasted them, use those. Otherwise run
   `python scripts/collect_commits.py <from-ref> <to-ref>` (see [the script](scripts/collect_commits.py));
   if you do not know the refs, ask the user which release range they want.
2. Group commits by conventional-commit type:
   - `feat:` → **Features**
   - `fix:` → **Fixes**
   - everything else (`docs:`, `chore:`, `refactor:`, untyped) → **Other changes**
3. Rewrite each subject for users: plain language, no commit hashes, no ticket prefixes.
4. Output Markdown with `### Features`, `### Fixes` and `### Other changes`, omitting empty sections.
5. Never invent changes that are not in the commits.
