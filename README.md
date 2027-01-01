# GitDefender

![License: MIT](https://img.shields.io/badge/License-MIT-1f6feb?style=flat-square) ![Language: Python](https://img.shields.io/badge/Language-Python-3776ab?style=flat-square) ![AI: Gemini API](https://img.shields.io/badge/AI-Gemini%20API-4285f4?style=flat-square)

Lightweight composite GitHub Action that scans pull request and commit diffs with regex secret/risk checks and an optional Gemini review.

## Why this exists

- Catch common leaked credentials and risky code patterns before changes merge.
- Provide concise automated review feedback without heavy SaaS setup or paid tiers.
- Keep diffs compact by stripping lockfiles, binaries, and generated assets before review.
- Continue working via regex-only checks when the Gemini API key is absent or rate-limited.

## Architecture

| File | Role | Output |
| --- | --- | --- |
| `action.yml` | Composite GitHub Action entrypoint configuring Python 3.12 and inputs | Runs `scanner.py` with environment inputs |
| `scanner.py` | Stdlib-only diff parser, regex scanner with redaction, Gemini client, and PR commenter | Sticky PR comment (`<!-- GITDEFENDER:STICKY -->`) and Job Summary |
| `.github/workflows/self-test.yml` | CI self-check verifying Python syntax and running the local action | Workflow pass/fail status and self-test summary |

## Features

- Scans added lines in PR diffs (`base.sha...head.sha`) or push commit diffs (`before..after` / `HEAD~1..HEAD`).
- Detects common secret patterns (AWS keys, GitHub tokens, Google API keys, OpenAI-style keys, Slack tokens, private key blocks, hardcoded secret assignments) and redacts matches as `<redacted>`.
- Flags risky code patterns (`eval`, `exec`, `subprocess` with `shell=True`, `innerHTML`, `dangerouslySetInnerHTML`, `pickle.loads`).
- Optional Gemini (`gemini-2.5-flash`) review returning 3 concise bullet points on bugs, security risks, or missing checks, treating diffs strictly as untrusted data.
- Posts or updates a single sticky PR comment on pull requests and always writes findings to the GitHub Actions Job Summary.

## Inputs

| Input | Required | Default | Description |
| --- | --- | --- | --- |
| `gemini_api_key` | Yes | — | Gemini API key from Google AI Studio (falls back to regex-only checks if empty or quota fails) |
| `max_diff_chars` | No | `6000` | Maximum number of diff characters sent to Gemini (clamped between `500` and `30000`) |
| `github_token` | No | `${{ github.token }}` | GitHub token used to post or update the sticky PR comment |

## Quick start

Add `.github/workflows/gitdefender.yml` to any repository and configure `GEMINI_API_KEY` under **Settings -> Secrets and variables -> Actions**:

```yaml
name: GitDefender

on:
  pull_request:
    types: [opened, synchronize, reopened]
  push:
    branches: [main]

permissions:
  contents: read
  pull-requests: write

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0

      - uses: SamiaaZahid/GitDefender@main
        with:
          gemini_api_key: ${{ secrets.GEMINI_API_KEY }}
          max_diff_chars: "6000"
```

## Behavior & limits

- Excludes lockfiles (`package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `poetry.lock`, `Cargo.lock`, `pubspec.lock`, `*.lock`), images/SVGs, binaries, source maps, minified files, `dist/**`, and `build/**`.
- Truncates diffs to `max_diff_chars` before calling Gemini to stay within free-tier quotas.
- Redacts matched secret values before logging, commenting, or sending diffs to Gemini.
- Gracefully degrades to regex-only findings if `GEMINI_API_KEY` is missing, rate-limited, or unreachable.
- Uses the Python standard library only; no third-party pip packages are installed.

## License

MIT License. See [LICENSE](LICENSE).
