# Notice: vendored Microsoft schemas

The JSON Schema files in this directory are copies of schemas that Microsoft publishes in
[microsoft/json-schemas](https://github.com/microsoft/json-schemas). The `m365-copilot-agent`
destination validates the packages it builds against them. They are not aiam source code: they keep
the copyright and the MIT license of the upstream repository, whose text is in the file
[LICENSE](LICENSE) next to this one.

| File | Upstream path | Upstream commit |
|---|---|---|
| `teams-manifest-v1.30.schema.json` | `teams/v1.30/MicrosoftTeams.schema.json` | `42329ec05a66dce71f7fc2bc9df2f645246fc488` |
| `declarative-agent-v1.9.schema.json` | `copilot/declarative-agent/v1.9/schema.json` | `8c5f599f32b169c1539a3ae435950526ffd8c61e` |

Each file is the upstream file at that commit, unmodified apart from its line endings, which were
normalised to LF.
