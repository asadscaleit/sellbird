"""Credential files are private from the moment they exist and are replaced atomically.

The old pattern, write_text() then chmod(0o600), left the file readable under the
process umask for a moment and could leave a half-written token behind. Windows has
no POSIX mode bits, so the mode assertions are skipped there.
"""

import json
import os
import stat
import sys
from types import SimpleNamespace

import pytest

from sellbird import secure_files
from sellbird.secure_files import tighten_permissions, write_private_file

posix_only = pytest.mark.skipif(sys.platform == "win32", reason="POSIX mode bits")


def _mode(path) -> int:
    return stat.S_IMODE(os.stat(path).st_mode)


@pytest.fixture
def open_umask():
    """A permissive umask: what made the old write_text() create world-readable files."""
    old = os.umask(0)
    yield
    os.umask(old)


@posix_only
def test_a_new_file_is_owner_only_even_under_a_permissive_umask(tmp_path, open_umask):
    target = tmp_path / "data" / "token.json"
    write_private_file(target, '{"refresh_token": "x"}')
    assert _mode(target) == 0o600
    assert json.loads(target.read_text()) == {"refresh_token": "x"}


@posix_only
def test_the_file_is_never_visible_with_loose_permissions(tmp_path, open_umask, monkeypatch):
    """The temp file is already 0600 when it is swapped into its final name."""
    target = tmp_path / "token.json"
    seen = {}
    real_replace = os.replace

    def spy(src, dst):
        seen["mode_before_publish"] = _mode(src)
        assert not os.path.exists(dst)  # nothing readable exists under the final name yet
        return real_replace(src, dst)

    monkeypatch.setattr(secure_files.os, "replace", spy)
    write_private_file(target, "secret")
    assert seen["mode_before_publish"] == 0o600


@posix_only
def test_an_existing_loose_file_is_replaced_by_a_private_one(tmp_path):
    target = tmp_path / "token.json"
    target.write_text("old")
    target.chmod(0o644)
    write_private_file(target, "new")
    assert target.read_text() == "new" and _mode(target) == 0o600


@posix_only
def test_a_symlink_is_refused_and_its_target_is_untouched(tmp_path):
    victim = tmp_path / "victim.txt"
    victim.write_text("keep me")
    link = tmp_path / "token.json"
    link.symlink_to(victim)
    with pytest.raises(OSError, match="symbolic link"):
        write_private_file(link, "secret")
    assert victim.read_text() == "keep me" and link.is_symlink()


def test_a_directory_in_the_way_is_refused(tmp_path):
    (tmp_path / "token.json").mkdir()
    with pytest.raises(OSError, match="not a regular file"):
        write_private_file(tmp_path / "token.json", "secret")


def test_a_failed_write_keeps_the_old_file_and_leaves_no_temp_files(tmp_path, monkeypatch):
    target = tmp_path / "token.json"
    target.write_text("old-token")

    def boom(fd):
        raise OSError("disk full")

    monkeypatch.setattr(secure_files.os, "fsync", boom)
    with pytest.raises(OSError, match="disk full"):
        write_private_file(target, "new-token")
    assert target.read_text() == "old-token"
    assert [p.name for p in tmp_path.iterdir()] == ["token.json"]


def test_bytes_and_text_are_both_accepted(tmp_path):
    write_private_file(tmp_path / "a", b"\x00\x01")
    write_private_file(tmp_path / "b", "héllo")
    assert (tmp_path / "a").read_bytes() == b"\x00\x01"
    assert (tmp_path / "b").read_text(encoding="utf-8") == "héllo"


@posix_only
def test_tighten_permissions_fixes_a_file_an_older_version_wrote(tmp_path):
    f = tmp_path / "token.json"
    f.write_text("{}")
    f.chmod(0o644)
    assert tighten_permissions(f) is True
    assert _mode(f) == 0o600
    assert tighten_permissions(f) is False            # already private
    assert tighten_permissions(tmp_path / "nope") is False  # missing is not an error


@posix_only
def test_tighten_permissions_never_follows_a_symlink(tmp_path):
    victim = tmp_path / "victim"
    victim.write_text("x")
    victim.chmod(0o644)
    link = tmp_path / "link"
    link.symlink_to(victim)
    assert tighten_permissions(link) is False
    assert _mode(victim) == 0o644


# ── The four places that hold credentials ──


@posix_only
@pytest.mark.parametrize("module_name,home_attr", [("gmail", "gmail_token_file"),
                                                   ("microsoft", "m365_token_file")])
def test_oauth_token_files_are_private_and_old_ones_are_tightened(
        tmp_path, open_umask, monkeypatch, module_name, home_attr):
    from sellbird.integrations import gmail, microsoft
    module = {"gmail": gmail, "microsoft": microsoft}[module_name]
    token_file = tmp_path / "data" / "token.json"
    monkeypatch.setattr(module, "current_home", lambda: SimpleNamespace(**{home_attr: token_file}))

    module._save_token({"refresh_token": "r1", "access_token": "a"})
    assert _mode(token_file) == 0o600
    assert module._load_token()["refresh_token"] == "r1"

    token_file.chmod(0o644)                    # as an older version left it
    assert module._load_token()["refresh_token"] == "r1"
    assert _mode(token_file) == 0o600          # tightened on load


@posix_only
def test_linkedin_cookies_are_private(tmp_path, open_umask, monkeypatch):
    from sellbird.integrations import linkedin
    cookies = tmp_path / "data" / "linkedin_cookies.json"
    monkeypatch.setattr(linkedin, "COOKIES_PATH", cookies)
    monkeypatch.setattr(linkedin, "ACTIVITY_PATH", tmp_path / "data" / "linkedin_activity.json")
    client = linkedin.LinkedInAutomation("someone@example.com", "not-a-real-password")
    client._save_cookies_sync([{"name": "li_at", "value": "x", "domain": ".example.com", "path": "/"}])
    assert _mode(cookies) == 0o600
    client._record("search_pages")
    assert _mode(tmp_path / "data" / "linkedin_activity.json") == 0o600


@posix_only
def test_the_setup_wizard_writes_env_private(tmp_path, open_umask, monkeypatch):
    from sellbird import setup
    env_file = tmp_path / ".env"
    env_file.write_text("EXISTING=1\n")
    env_file.chmod(0o644)
    monkeypatch.setattr(setup, "ENV_FILE", env_file)
    monkeypatch.setattr(setup, "_read_env_file", lambda: {"EXISTING": "1"})
    wizard = setup.SetupWizard.__new__(setup.SetupWizard)
    wizard.env_vars = {"HUNTER_API_KEY": "fake-key-for-test"}
    wizard._write_env()
    assert _mode(env_file) == 0o600
    assert "EXISTING=1" in env_file.read_text() and "HUNTER_API_KEY=fake-key-for-test" in env_file.read_text()
