"""Reading a file that may be swapped for something else while a program runs."""

from __future__ import annotations

import os
import stat


def read_regular_file(path: str, limit: int) -> bytes:
    """What the file at ``path`` holds, at most ``limit`` + 1 bytes of it.

    A pipe would keep the caller waiting, and a device never ends. So it is
    opened without waiting, then looked at, and only a plain file is read.

    Raises:
      OSError: it cannot be opened.
      ValueError: it is not a file.
    """
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0))
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError("it is not a file")
        with open(fd, "rb", closefd=False) as handle:
            return handle.read(limit + 1)
    finally:
        os.close(fd)


__all__ = ["read_regular_file"]
