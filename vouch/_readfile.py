"""Reading a file that may be swapped for something else while a program runs."""

from __future__ import annotations

import os
import stat
from typing import Callable


def _settled(read: Callable[[], bytes]) -> bytes:
    """What ``read`` gives once it gives the same twice: the owner of a file may
    be writing it at this moment."""
    text = read()
    for _ in range(50):
        again = read()
        if again == text:
            break
        text = again
    return text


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

        def read() -> bytes:
            os.lseek(fd, 0, os.SEEK_SET)
            return os.read(fd, min(os.fstat(fd).st_size, limit) + 1)

        return _settled(read)
    finally:
        os.close(fd)


__all__ = ["read_regular_file"]
