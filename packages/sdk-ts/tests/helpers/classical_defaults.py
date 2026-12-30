"""The Python package's post-quantum opt-out, for the services these tests start.

The TypeScript tests that run a Python vitals service check job counting with
identities that hold an Ed25519 key alone (see ../pq-defaults-helper.ts). The
Python side gets the same opt-out its own tests use (tests/_classical.py), so
both sides sign and check the same way. This needs no pytest: CI installs the
package with the vitals extra only.
"""

import os
import sys
from typing import Any

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "..", ".."))


class _Setter:
    """The two calls of pytest's MonkeyPatch that tests/_classical.py makes."""

    def setitem(self, mapping: Any, name: str, value: Any) -> None:
        mapping[name] = value

    def setattr(self, target: Any, name: str, value: Any) -> None:
        setattr(target, name, value)


def apply() -> None:
    """Turn every post-quantum default of the package off for this process."""
    sys.path.append(os.path.join(REPO, "tests"))
    import _classical

    _classical.apply(_Setter())
