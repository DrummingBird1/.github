# guard

A shared pull request check for the repositories of DrummingBird1 and Solvaris Studio.
Agent pull requests merge on their own when every check passes; this check makes sure
the ones that need a person's eyes wait for the owner instead.

## What it checks

| Check | Fails when a pull request… |
|---|---|
| Secrets | adds a secret that [gitleaks](https://github.com/gitleaks/gitleaks) recognizes. A repository's own `.gitleaks.toml`, `.gitleaksignore` and `gitleaks:allow` comments are ignored. |
| Sensitive paths | touches `.github/`, `.claude/`, agent instruction files (`AGENTS.md`, `CLAUDE.md` and similar), `LICENSE`, `SECURITY.md`, `CODEOWNERS`, `.gitattributes`, `.gitmodules` or the scanner's own settings. |
| Extension permissions | changes the permissions, host permissions or content script matches of a browser extension `manifest.json`. |
| Links | adds or changes a symbolic link or a submodule. |
| Large files | adds a file over 2 MiB. |

Everything except secrets can pass with the owner's approval of that exact commit:
a commit status named `owner-approved`, state `success`, set by the owner's account.
A new push needs a new approval.

The check never runs code from the pull request, and the guard itself always comes from this
repository's `main` branch. A pull request can still edit its own caller file, so auto-merge is
never turned on for a pull request that touches `.github/`; such a pull request waits for the owner.

## What it does not check

- **Personal data.** It is checked on the owner's computer before every push, so the
  patterns never appear in a public file.
- **Whether the code works.** That is each repository's own CI, which should also be a
  required check.

## Use it in a repository

Add `.github/workflows/guard.yml`:

```yaml
name: guard

on:
  pull_request:
    types: [opened, synchronize, reopened]

permissions:
  contents: read
  statuses: read

jobs:
  guard:
    uses: DrummingBird1/.github/.github/workflows/guard.yml@main
    # with:
    #   extra-sensitive: |
    #     store/*
    #   max-file-kb: 2048
```

Then make `guard / guard` a required status check on the default branch.

## Approve a flagged pull request

```sh
gh api repos/OWNER/REPO/statuses/SHA -f state=success -f context=owner-approved -f description="approved by the owner"
gh run rerun RUN_ID --failed
```

## Development

```sh
python3 -m unittest discover -s tests -v
bash tests/gitleaks-smoke.sh "$PWD/gitleaks.toml"
```

## License

[MIT](LICENSE)
