"""Making a new or renamed file's name last through a power cut."""

from __future__ import annotations

import errno
import os


def fsync_dir(folder: str) -> None:
    """Flush ``folder``'s list of names to disk, so a file made or renamed in
    it is still there after a power cut.

    On Windows a folder cannot be opened this way, and there is nothing to
    flush. Elsewhere a folder that cannot be opened is an error: the name
    is not known to be on disk. A file system that cannot flush a folder
    says so (EINVAL, ENOTSUP), and that is not an error.

    Raises:
      OSError: the folder could not be opened or flushed.
    """
    try:
        fd = os.open(folder or ".", os.O_RDONLY)
    except OSError:
        if os.name == "nt":
            return
        raise
    try:
        os.fsync(fd)
    except OSError as e:
        if e.errno not in (errno.EINVAL, errno.ENOTSUP):
            raise
    finally:
        os.close(fd)


def make_folders(folder: str, durable: bool = True) -> None:
    """Make ``folder`` and the folders above it that are missing (mode 700),
    each new one's name flushed in the folder that holds it when
    ``durable``."""
    parent = os.path.dirname(folder)
    if os.path.isdir(folder) or not parent or parent == folder:
        return
    make_folders(parent, durable)
    try:
        os.mkdir(folder, 0o700)
    except FileExistsError:
        return
    if durable:
        fsync_dir(parent)
