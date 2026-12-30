"""Old option names, refused with the new one.

Each option has one name. A caller who still passes an old one gets a
TypeError that names the option to use, for example
``trusted_roots was renamed: use trusted_root``, in place of Python's plain
"unexpected keyword argument". The option is never read under the old name.
"""

import functools
import inspect
from typing import Any, Callable, Dict, TypeVar

F = TypeVar("F", bound=Callable[..., Any])


def refuse_renamed(given: Dict[str, Any], renamed: Dict[str, str]) -> None:
    """Raise TypeError when ``given`` holds an old option name."""
    for old, new in renamed.items():
        if old in given:
            raise TypeError(f"{old} was renamed: use {new}")


def renamed(**old_to_new: str) -> Callable[[F], F]:
    """Refuse the old names of a function's options, naming the new ones.

    Example::

        @renamed(trusted_roots="trusted_root")
        def verify(credential, trusted_root=None): ...

        verify(c, trusted_roots=[...])  # TypeError: trusted_roots was renamed: use trusted_root
    """

    def wrap(fn: F) -> F:
        if inspect.iscoroutinefunction(fn):

            @functools.wraps(fn)
            async def run_async(*args: Any, **kwargs: Any) -> Any:
                refuse_renamed(kwargs, old_to_new)
                return await fn(*args, **kwargs)

            return run_async  # type: ignore[return-value]

        @functools.wraps(fn)
        def run(*args: Any, **kwargs: Any) -> Any:
            refuse_renamed(kwargs, old_to_new)
            return fn(*args, **kwargs)

        return run  # type: ignore[return-value]

    return wrap
