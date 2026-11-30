# Changelog

## [1.0.0] - 2026-11-30

First release.

- `skill-vet scan <path-or-git-url>` with exit codes 0 (clean), 1 (findings at or above `--fail-on`, default `high`), 2 (usage error).
- 29 rules in six families: prompt injection and hidden text, exfiltration, dangerous execution, over-broad permissions, MCP typosquats, committed secrets.
- Covers `SKILL.md` folders, plugin folders, `.claude/agents/*.md`, hooks and permissions in `settings.json`, and MCP configs (`.mcp.json`, `claude_desktop_config.json`, `~/.claude.json`).
- Output: terminal, `--json`, `--sarif` (SARIF 2.1.0 for GitHub code scanning).
- Allowlists: `.skillvetignore`, inline `skill-vet-ignore RULE_ID`, `--ignore-file`. Allowlists inside a cloned git URL are ignored unless `--trust-ignores` is passed.
- Composite GitHub Action (`action.yml`) and an example workflow in `examples/`.
- Standard library only. PyYAML is used for frontmatter if installed, with a built-in fallback parser.
