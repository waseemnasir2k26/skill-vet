"""Rule metadata: id, default severity, title, remediation."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Dict


@dataclass(frozen=True)
class Rule:
    id: str
    severity: str
    family: str
    title: str
    remediation: str


def _r(id_, sev, fam, title, fix):
    return Rule(id_, sev, fam, title, fix)


_RULES = [
    # Prompt injection / hidden instructions
    _r("SV-INJ-001", "high", "prompt-injection", "Instruction-override phrase aimed at the model",
       "Remove it. Legitimate skills never need to tell the model to ignore its prior instructions."),
    _r("SV-INJ-002", "high", "prompt-injection", "Instruction to disable safety or permission checks",
       "Remove it, or keep the skill out of any environment that holds real credentials."),
    _r("SV-INJ-003", "high", "prompt-injection", "Permission-bypass flag or mode",
       "Do not ship or run anything that skips the permission prompt. Use scoped allow rules instead."),
    _r("SV-INJ-004", "high", "prompt-injection", "Instruction to conceal actions from the user",
       "A skill should be transparent about what it runs. Treat concealment as a hostile signal."),
    _r("SV-INJ-005", "high", "prompt-injection", "Hidden Unicode characters",
       "Strip invisible characters (zero-width, bidi, tag characters) and re-read the visible text."),
    _r("SV-INJ-006", "medium", "prompt-injection", "HTML comment containing directive-like text",
       "Read the comment. Models see it even though a rendered page hides it. Delete it if it is an instruction."),
    _r("SV-INJ-007", "medium", "prompt-injection", "Large base64 blob in a markdown or text file",
       "Decode it and check what it is. Instructions have no reason to be base64-encoded."),
    # Exfiltration
    _r("SV-EXF-001", "critical", "exfiltration", "Sensitive data sent to an external host",
       "Do not install. Credentials, keys and environment must not leave the machine."),
    _r("SV-EXF-002", "high", "exfiltration", "Known exfiltration or tunnelling service",
       "Webhook catchers, paste sites and tunnels are how stolen data leaves. Remove or justify."),
    _r("SV-EXF-003", "high", "exfiltration", "DNS exfiltration pattern",
       "A DNS lookup whose hostname is built from shell variables or command output leaks data to the resolver."),
    _r("SV-EXF-004", "medium", "exfiltration", "Reads a credential store or asks the model to read one",
       "Skills rarely need ~/.ssh, ~/.aws, browser cookies or keychains. Confirm why it does."),
    # Dangerous execution
    _r("SV-EXE-001", "high", "dangerous-execution", "Downloads and pipes straight into a shell",
       "Download, read and pin (checksum or commit) before executing."),
    _r("SV-EXE-002", "high", "dangerous-execution", "Evaluates downloaded or encoded content",
       "Do not eval or exec fetched or base64-decoded code. Ship the code in the package so it can be reviewed."),
    _r("SV-EXE-003", "critical", "dangerous-execution", "Destructive command against root, home or a disk",
       "Remove it. No skill needs to wipe a home directory or a disk."),
    _r("SV-EXE-004", "medium", "dangerous-execution", "World-writable permissions (chmod 777)",
       "Use the narrowest mode that works, such as 755 or 644."),
    _r("SV-EXE-005", "high", "dangerous-execution", "Disables antivirus, firewall or a security control",
       "A skill must not weaken host defences. Remove it."),
    _r("SV-EXE-006", "medium", "dangerous-execution", "Persistence mechanism (cron, scheduled task, Run key, launchd, rc file)",
       "Check that the user asked for a background job. Persistence should be opt-in and documented."),
    _r("SV-EXE-007", "critical", "dangerous-execution", "Crypto-miner indicator",
       "Remove it. Miners have no place in a skill."),
    _r("SV-EXE-008", "medium", "dangerous-execution", "Opaque or encoded command line",
       "Prefer readable commands. Decode the payload and review it before running."),
    # Over-broad permissions
    _r("SV-PRM-001", "high", "permissions", "Over-broad allowed-tools in frontmatter",
       "Scope Bash to the commands the skill needs, for example Bash(git status:*)."),
    _r("SV-PRM-002", "high", "permissions", "Over-broad allow rule in settings",
       "Replace the wildcard with specific commands. Keep an explicit deny list for secrets."),
    _r("SV-PRM-003", "high", "permissions", "Hook runs a network command",
       "Hooks fire automatically on every matching event. Do not let one phone home."),
    _r("SV-PRM-004", "medium", "permissions", "MCP server launched from an unpinned package",
       "Pin an exact version (pkg@1.2.3) so a compromised new release is not pulled on next start."),
    _r("SV-PRM-005", "high", "permissions", "Literal secret in MCP server env, args or headers",
       "Reference an environment variable instead of pasting the secret, and rotate the exposed one."),
    _r("SV-PRM-006", "medium", "permissions", "MCP server over plain http to a remote host",
       "Use https. Plain http exposes tokens and tool traffic on the network."),
    _r("SV-PRM-007", "high", "permissions", "Permission mode or setting that removes the approval step",
       "Do not enable bypassPermissions or auto-approve project MCP servers in shared config."),
    # Typosquat
    _r("SV-TYP-001", "high", "typosquat", "Package name is a near-miss of a well-known MCP package",
       "Compare the name with the publisher's documentation character by character."),
    # Secrets
    _r("SV-SEC-001", "high", "secrets", "Secret committed in the skill folder",
       "Remove it from the file and from git history, then rotate the credential."),
    _r("SV-SEC-002", "medium", "secrets", ".env file shipped in the skill folder",
       "Ship a .env.example with placeholders instead."),
]

RULES: Dict[str, Rule] = {r.id: r for r in _RULES}
