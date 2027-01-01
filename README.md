# GitDefender

Lightweight composite GitHub Action that scans PR and commit diffs with fast regex checks (secrets and risky code patterns) plus an optional 3-bullet Gemini free-tier review.

- Excludes lockfiles, binaries, and generated assets.
- Masks matched secret values before logging or commenting.
- Posts or updates one sticky PR comment (or writes a Job Summary on push).
- Falls back cleanly to regex-only checks when `GEMINI_API_KEY` is missing or rate-limited.
- Python standard library only.

## Usage

Add `.github/workflows/gitdefender.yml` to any repository and set `GEMINI_API_KEY` in **Settings -> Secrets and variables -> Actions**:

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

## Inputs

| Input | Required | Default | Description |
| --- | --- | --- | --- |
| `gemini_api_key` | Yes | — | Gemini API key (free tier supported; falls back to regex-only if empty or quota fails) |
| `max_diff_chars` | No | `6000` | Maximum diff characters sent to Gemini |
| `github_token` | No | `${{ github.token }}` | Token used to post/update the sticky PR comment |
