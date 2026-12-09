"""The lock files pin exactly what pyproject.toml asks for, with hashes.

requirements.lock (runtime) and requirements-dev.lock (runtime + tests) are made by
`uv pip compile` (the command is in each header). requirements.txt mirrors the
runtime dependencies for quick installs. These checks are offline: CI's lock-in-sync
job re-resolves against the index; this one catches an edit to pyproject.toml that
forgot the lock, or a loose line in a lock, on every test run.
"""

import re
import tomllib
from pathlib import Path

import pytest
from packaging.requirements import Requirement
from packaging.version import Version

ROOT = Path(__file__).resolve().parent.parent


def _project():
    return tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]


def _lock_entries(name):
    """{package: version} from a lock file, plus the raw blocks for hash checks."""
    text = (ROOT / name).read_text(encoding="utf-8")
    entries, blocks = {}, {}
    for block in re.split(r"\n(?=[A-Za-z0-9][A-Za-z0-9._-]*==)", text):
        m = re.match(r"([A-Za-z0-9][A-Za-z0-9._-]*)==([^\s;\\]+)", block)
        if m:
            key = re.sub(r"[-_.]+", "-", m.group(1)).lower()
            entries[key] = m.group(2)
            blocks[key] = block
    return entries, blocks


def _canon(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def test_requirements_txt_mirrors_the_runtime_dependencies():
    listed = [line.strip() for line in (ROOT / "requirements.txt").read_text().splitlines()
              if line.strip() and not line.startswith("#")]
    assert sorted(listed) == sorted(_project()["dependencies"])


@pytest.mark.parametrize("lock,deps", [
    ("requirements.lock", lambda p: p["dependencies"]),
    ("requirements-dev.lock", lambda p: p["dependencies"] + p["optional-dependencies"]["dev"]),
])
def test_every_declared_dependency_is_pinned_inside_its_range(lock, deps):
    entries, _ = _lock_entries(lock)
    for spec in deps(_project()):
        req = Requirement(spec)
        # Platform-only packages (the menu-bar app) are in the lock with their marker.
        pinned = entries.get(_canon(req.name))
        assert pinned, f"{req.name} is in pyproject.toml but not in {lock}: regenerate it"
        assert req.specifier.contains(Version(pinned), prereleases=True), (
            f"{lock} pins {req.name}=={pinned}, outside {req.specifier}: regenerate it")


@pytest.mark.parametrize("lock", ["requirements.lock", "requirements-dev.lock"])
def test_every_pin_has_hashes_and_nothing_is_a_range(lock):
    entries, blocks = _lock_entries(lock)
    assert len(entries) > 20
    for name, block in blocks.items():
        assert "--hash=sha256:" in block, f"{name} has no hash in {lock}"
    body = (ROOT / lock).read_text(encoding="utf-8")
    assert not re.search(r"^[A-Za-z0-9][A-Za-z0-9._-]*\s*(>=|<=|~=|<|>)", body, re.M)
    assert not re.search(r"^(-e|git\+|https?://)", body, re.M)       # no editable or URL installs


def test_the_dev_lock_contains_the_whole_runtime_lock():
    runtime, _ = _lock_entries("requirements.lock")
    dev, _ = _lock_entries("requirements-dev.lock")
    assert runtime.items() <= dev.items()
    assert {"pytest", "pytest-asyncio"} <= dev.keys()


def test_the_pytest_pin_is_past_the_tmp_directory_advisory():
    # GHSA-6w46-j5rx-g56g: pytest through 9.0.2 trusts /tmp/pytest-of-<user>.
    dev, _ = _lock_entries("requirements-dev.lock")
    assert Version(dev["pytest"]) >= Version("9.0.3")


def test_the_dockerfile_installs_from_the_hashed_lock():
    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert "--require-hashes" in dockerfile and "requirements.lock" in dockerfile
    assert "pip install --no-cache-dir -r requirements.txt" not in dockerfile
    assert "!requirements.lock" in (ROOT / ".dockerignore").read_text(encoding="utf-8")
