"""MCP config helpers shared by rules."""
from __future__ import annotations

from typing import Any, Dict, Iterator, Tuple


def iter_servers(node: Any) -> Iterator[Tuple[str, Dict[str, Any]]]:
    """Yield (name, config) for every MCP server in a parsed JSON document.

    Handles .mcp.json, claude_desktop_config.json, ~/.claude.json (per-project blocks)
    and VS Code style "servers".
    """
    if isinstance(node, dict):
        for key in ("mcpServers", "servers"):
            block = node.get(key)
            if isinstance(block, dict):
                for name, cfg in block.items():
                    if isinstance(cfg, dict) and ("command" in cfg or "url" in cfg or "args" in cfg):
                        yield str(name), cfg
        for k, v in node.items():
            if k in ("mcpServers", "servers") and isinstance(v, dict):
                continue
            yield from iter_servers(v)
    elif isinstance(node, list):
        for v in node:
            yield from iter_servers(v)


def iter_hook_commands(node: Any, in_hooks: bool = False) -> Iterator[str]:
    """Yield every hook command string found under a "hooks" key."""
    if isinstance(node, dict):
        for k, v in node.items():
            if k == "hooks":
                yield from iter_hook_commands(v, True)
            elif in_hooks and k == "command" and isinstance(v, str):
                yield v
            else:
                yield from iter_hook_commands(v, in_hooks)
    elif isinstance(node, list):
        for v in node:
            yield from iter_hook_commands(v, in_hooks)
