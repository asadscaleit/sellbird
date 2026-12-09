"""Every setting the code reads from the environment is described in .env.example.

Before this, the Twilio keys (texting) were read by the code and missing from the
template, so the only way to learn their names was to read the source.
"""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# Read from the environment but not Sellbird settings: the operating system, the
# user's own tools, or an internal switch documented where it is used.
NOT_SETTINGS = {
    "PATH", "HOME", "APPDATA", "LOCALAPPDATA", "SYSTEMROOT", "XDG_CONFIG_HOME", "XDG_DATA_HOME",
    "CLAUDE_CONFIG_DIR", "CODEX_HOME", "SELLBIRD_HOME", "SELLBIRD_HUMANIZER_SKILL", "SELLBIRD_READY",
    "CLAUDE_CODE_SAFE_MODE",    # set for the isolated Claude child process, never read as a setting
}

READ = re.compile(
    r"""(?:getenv|environ\.get|environ\[|\benv\.get|\benv\[|_env\.get)\(?\s*[\"']([A-Z][A-Z0-9_]{3,})[\"']""")


def _read_by_code():
    found = {}
    for path in (ROOT / "sellbird").rglob("*.py"):
        for name in READ.findall(path.read_text(encoding="utf-8")):
            found.setdefault(name, path.relative_to(ROOT).as_posix())
    return found


def _documented():
    text = (ROOT / ".env.example").read_text(encoding="utf-8")
    return set(re.findall(r"^#?\s*([A-Z][A-Z0-9_]{3,})=", text, re.M))


def test_every_environment_setting_is_in_the_template():
    missing = {name: where for name, where in _read_by_code().items()
               if name not in NOT_SETTINGS and name not in _documented()}
    assert not missing, f"read by the code but not in .env.example: {missing}"


def test_the_template_names_the_new_and_previously_missing_settings():
    documented = _documented()
    assert {"SMTP_SECURITY", "TWILIO_ACCOUNT_SID", "TWILIO_AUTH_TOKEN", "TWILIO_FROM_NUMBER",
            "TWILIO_MESSAGING_SERVICE_SID"} <= documented
