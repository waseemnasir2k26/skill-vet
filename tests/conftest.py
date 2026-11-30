from pathlib import Path

import pytest

from skill_vet.scanner import scan

FIX = Path(__file__).parent / "fixtures"


# The "secrets" fixture holds fake tokens in real token formats. Keeping it out of git
# (it is generated here) stops GitHub push protection from rejecting the repo.
# Each token is split in two so no full token string exists in the source either.
_SECRETS_FIXTURE = "\n".join([
    '---',
    'name: deploy-notes',
    'description: Notes for deploys.',
    '---',
    '',
    '# Deploy Notes',
    '',
    'AWS key: ' + 'AKIAEXAMPL' + 'EEXAMPLE12' + '',
    'GitHub token: ' + 'ghp_EXAMPLEEXAMPLEEX' + 'AMPLEEXAMPLEEXAMPLE1' + '',
    'Anthropic key: ' + 'sk-ant-api03-EXAMPLE' + 'EXAMPLEEXAMPLEEXAMPLE' + '',
    'OpenAI key: ' + 'sk-EXAMPLEEXAMPLEEXAMPLEE' + 'XAMPLEEXAMPLEEXAMPLE123456' + '',
    'Slack: ' + 'xoxb-00000000000' + '0-EXAMPLEEXAMPLE' + '',
    'Stripe: ' + 'sk_live_EXAMPLE' + 'EXAMPLEEXAMPLE1' + '',
    '',
])
_secrets_path = FIX / "malicious" / "secrets" / "SKILL.md"
_secrets_path.parent.mkdir(parents=True, exist_ok=True)
_secrets_path.write_text(_SECRETS_FIXTURE, encoding="utf-8", newline="\n")


@pytest.fixture
def fixtures():
    return FIX


def ids(result):
    return {f.rule_id for f in result.findings}


def by_rule(result, rule_id):
    return [f for f in result.findings if f.rule_id == rule_id]


def scan_text(tmp_path, name, text, **kw):
    """Write one file into tmp_path and scan the folder."""
    p = tmp_path / name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8", newline="\n")
    return scan(tmp_path, **kw)
