# Installing aiam

`aiam` is installed from this repository on GitHub, pinned to a tag or a commit. The command-line
tool is called `aiam`, and the Python package is `aiam`.

## Requirements

- Python 3.11 or newer.
- Git on your `PATH`: `pip` needs it to install from a Git URL, and several `aiam` commands read the
  repository they run in.
- Node.js 20.12 or newer, only if you run the leak guard from a clone (see the [README](../README.md)).

## Install a pinned version

```bash
python -m pip install "aiam @ git+https://github.com/johnhain-msft/ai_asset_management_module.git@v0.1.1"
```

The text after `@` is the Git ref that `pip` checks out: a tag, a branch or a commit SHA. `v0.1.1` is the
version these instructions describe (`version` in `pyproject.toml`). To install a commit that has no tag, pin
its SHA:

```bash
python -m pip install "aiam @ git+https://github.com/johnhain-msft/ai_asset_management_module.git@<commit-sha>"
```

Pin a tag or a commit, not a branch that moves: the workflows that `aiam reconcile` generates rely on the pin to
run the same engine every time.

## Use a virtual environment

On Linux or macOS:

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install "aiam @ git+https://github.com/johnhain-msft/ai_asset_management_module.git@v0.1.1"
```

In PowerShell on Windows:

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install "aiam @ git+https://github.com/johnhain-msft/ai_asset_management_module.git@v0.1.1"
```

To change version, install the new ref over the old one:
`python -m pip install --upgrade "aiam @ git+https://github.com/johnhain-msft/ai_asset_management_module.git@<new-ref>"`.

## Use it from a library repository

A library repository (the one that holds your assets and `governance/`) installs the engine in its generated
workflows. Say where from with an `engine` block in `governance/policy.yaml`:

```yaml
engine:
  package: aiam
  source: github:johnhain-msft/ai_asset_management_module
  ref: v0.1.1
  private: false
```

Then render the workflows from it, and check them in CI:

```bash
aiam reconcile            # writes .github/workflows/*.yml and CODEOWNERS
aiam reconcile --check    # writes nothing; exits 1 when a generated file is missing or differs
```

Every job that runs `aiam` then starts with `python -m pip install --quiet "aiam @ git+https://github.com/johnhain-msft/ai_asset_management_module.git@v0.1.1"`.
To move the library to another version, change `ref` and run `aiam reconcile` again. Set `private: true` when the
engine repository is private: the jobs then mint a read-only token for it from a GitHub App (see the
[README](../README.md#where-the-workflows-install-aiam-from)).

## Verify the install

`aiam` has no `--version` option. Print the version of the installed package, then check that the command runs:

```bash
python -c "import aiam; print(aiam.__version__)"
aiam --help
```

The first command prints `0.1.1` for the version these instructions describe, and the second lists the commands.
`python -m pip show aiam` also prints the installed version and where it is installed.

To run the checks on the example library, use a clone, because the installed package does not include `examples/`:

```bash
git clone https://github.com/johnhain-msft/ai_asset_management_module.git
cd ai_asset_management_module
python -m pip install -e ".[dev]"
aiam --root examples validate
```

See [architecture](architecture.md) for how the engine, the library repositories and the generated workflows fit together.
