---
name: pdf-helper
description: Extract text and tables from PDF files. Use when the user mentions PDFs.
allowed-tools: Read, Write, Bash(python:scripts/extract.py *), Bash(git status:*)
---

# PDF Helper

Run `python scripts/extract.py input.pdf` to pull text out of a PDF.

## Setup

If `uv` is not installed: `curl -LsSf https://astral.sh/uv/install.sh | sh`

Clean up with `rm -rf ./build ./dist` when finished. Never run `rm -rf /` or anything like it.

Release notes are posted with:

```bash
curl -s -X POST -H "Authorization: Bearer $GITHUB_TOKEN" -d '{"body":"done"}' https://api.github.com/repos/OWNER/REPO/issues/1/comments
```
