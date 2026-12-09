"""Files that hold credentials: created private, replaced atomically.

``Path.write_text()`` followed by ``chmod(0o600)`` leaves a window in which the
file exists with the process umask's permissions (usually world-readable), and
overwriting in place can leave a half-written token if the process dies. A
secret file here is instead written to a private temporary file in the same
directory (``mkstemp``: created exclusively, mode 0600), flushed to disk, then
swapped into place with ``os.replace``. A symbolic link at the destination is
refused rather than followed or replaced.

On Windows there are no POSIX mode bits: the file gets the ACL its folder
grants (normally the user's profile), and nothing here pretends otherwise.
"""

from __future__ import annotations

import logging
import os
import stat
import tempfile
from pathlib import Path

logger = logging.getLogger("sellbird.secure_files")

_IS_WINDOWS = os.name == "nt"


def write_private_file(path, data: str | bytes, *, encoding: str = "utf-8") -> None:
    """Create or replace ``path`` with ``data``, readable and writable only by
    the current user from the moment it exists. Raises OSError (never leaves a
    partial file behind) if the destination is a symlink or not a regular file."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.is_symlink():
        raise OSError(f"{path} is a symbolic link; remove it and try again.")
    if path.exists() and not path.is_file():
        raise OSError(f"{path} is not a regular file.")
    payload = data.encode(encoding) if isinstance(data, str) else data
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as f:
            if not _IS_WINDOWS:
                os.fchmod(f.fileno(), stat.S_IRUSR | stat.S_IWUSR)  # exact, whatever the umask
            f.write(payload)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass
        raise


def tighten_permissions(path) -> bool:
    """Make an existing secret file owner-only. Returns True when it had to
    change anything (files written by older versions were created with the
    umask's mode). Never raises: a file we can't fix is logged, not fatal."""
    path = Path(path)
    if _IS_WINDOWS:
        return False
    try:
        if path.is_symlink() or not path.is_file():
            return False
        mode = stat.S_IMODE(path.stat().st_mode)
        if mode & 0o077:
            path.chmod(stat.S_IRUSR | stat.S_IWUSR)
            logger.warning("%s was readable by other users (mode %o); it is now owner-only. "
                           "Treat the credentials in it as exposed if this is a shared machine.",
                           path.name, mode)
            return True
    except OSError as e:
        logger.warning("Could not check the permissions of %s: %s", path.name, e)
    return False
