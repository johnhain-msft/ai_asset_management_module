# Security policy

## Supported versions

Only the latest 0.1.x release receives security fixes.

## Reporting a vulnerability

Please do not report a vulnerability in a public issue, a pull request or a discussion.

If private vulnerability reporting is available for this repository, use it: open the repository's
[Security tab](https://github.com/johnhain-msft/ai_asset_management_module/security), choose
**Report a vulnerability**, and describe the problem there. Only the maintainers can read the report.

If the Security tab does not offer **Report a vulnerability**, open an
[issue](https://github.com/johnhain-msft/ai_asset_management_module/issues/new) that asks only for a private
contact channel. Put no details of the vulnerability in that issue, not even a summary. A maintainer will reply
with a way to send them privately.

## What to include

Whichever way the report reaches us, it helps to have:

- the version of `aiam` (`python -c "import aiam; print(aiam.__version__)"`) and how it was installed;
- the command, workflow or service that is affected, and what an attacker gains;
- steps to reproduce the problem, and any logs with secrets and personal data removed.
