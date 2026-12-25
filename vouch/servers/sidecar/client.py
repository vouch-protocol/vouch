"""
A small client for a running signing sidecar.

The agent keeps no key: it asks the sidecar to sign what it is about to do,
and sends the credential with the call. To act under a grant, pass the grant
(or the grant chain, root first) as ``parent_credential``; the sidecar checks
the intent against it and builds the delegation links itself::

    from vouch.servers.sidecar import SidecarClient

    sidecar = SidecarClient()                       # http://127.0.0.1:8877
    credential = sidecar.sign(
        {"action": "read", "target": "reports", "resource": "https://api.example.com/reports/1"},
        parent_credential=grant,
    )

The token comes from ``VOUCH_SIDECAR_TOKEN``, else from ``~/.vouch/sidecar-token``
when that file exists (the sidecar saves it there when it lets the browser
extension in).
"""

from __future__ import annotations

import json
import logging
import os
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional, Union

from vouch._names import both_given, switch_of
from vouch.delegation.grants import ParentCredential
from vouch.delegation.grants import delegation_links as delegation_links

DEFAULT_URL = "http://127.0.0.1:8877"
TOKEN_ENV = "VOUCH_SIDECAR_TOKEN"
URL_ENV = "VOUCH_SIDECAR_URL"

#: How long a client waits for the sidecar when no time is given, in seconds.
#: It is this very object when ``timeout`` was left out.
_DEFAULT_TIMEOUT = 10.0

logger = logging.getLogger(__name__)


class SidecarError(RuntimeError):
    """The sidecar refused a request, or could not be reached.

    Attributes:
      status: the HTTP status (0 when the sidecar could not be reached).
      reason: the sidecar's reason, in its own words.
      help: what to do next, in one or two plain sentences from the help
        table for the reason (None when the table has nothing for it).
      code: one fixed word when a grant is the reason, for example
        ``scope_exceeds_parent`` (None otherwise). It is spelled the same in
        every language.
    """

    def __init__(self, status: int, reason: str) -> None:
        super().__init__(f"sidecar answered {status}: {reason}" if status else reason)
        self.status = status
        self.reason = reason

    @property
    def help(self) -> Optional[str]:
        """What to do next, or None. Fixed text, found from the reason."""
        from vouch._help import help_for

        return help_for(self.reason)

    @property
    def code(self) -> Optional[str]:
        """The fixed code when a grant is the reason, or None. Fixed text,
        found from the reason."""
        from vouch._help import code_for

        return code_for(self.reason)


def _saved_token() -> Optional[str]:
    """The token the sidecar saved, or None when there is none.

    The file is a secret: it is read only when it is the user's own and no
    other user can read or change it (checked on the opened file).

    Raises:
      KeyFileError: the token file breaks that rule.
    """
    from vouch.keys.keyfile import KeyFileError, read_private_file

    home = os.path.expanduser("~")
    if not os.path.isabs(home):
        return None  # no home folder: the current one is never taken for it
    path = os.path.join(home, ".vouch", "sidecar-token")
    try:
        raw = read_private_file(path, 4096)
    except FileNotFoundError:
        return None
    except KeyFileError as e:
        raise KeyFileError(f"~/.vouch/sidecar-token is not used: {e}") from None
    except PermissionError:
        if os.path.lexists(path):  # not when the folder is somebody else's
            # A sidecar that needs a token says so when it is asked.
            logger.warning(
                "~/.vouch/sidecar-token cannot be opened, so no token is sent: give it to your "
                "user (chown), or set VOUCH_SIDECAR_TOKEN"
            )
        return None
    except OSError:
        return None
    try:
        return raw[:4096].decode("utf-8").strip() or None
    except UnicodeDecodeError:
        return None


class SidecarClient:
    """Talks to one sidecar.

    Args:
      url: the sidecar's address (default ``VOUCH_SIDECAR_URL``, else
        http://127.0.0.1:8877).
      token: the bearer token (default ``VOUCH_SIDECAR_TOKEN``, else the saved
        token file, else none).
      timeout_seconds: seconds to wait for an answer (default 10). A sidecar
        started with ``--consent`` waits for a person, so give it longer.
        This is the name every Vouch Protocol SDK uses.
      timeout: the earlier name of ``timeout_seconds``, in seconds too. It
        means the same and keeps working. Give one of the two.

    Raises:
      TypeError: ``timeout_seconds`` and ``timeout`` are both given.
    """

    def __init__(
        self,
        url: Optional[str] = None,
        token: Optional[str] = None,
        timeout: float = _DEFAULT_TIMEOUT,
        *,
        timeout_seconds: Optional[float] = None,
    ) -> None:
        if timeout_seconds is not None:
            if timeout is not _DEFAULT_TIMEOUT:
                raise TypeError(both_given("timeout_seconds", "timeout"))
            timeout = timeout_seconds
        self.url = (url or os.environ.get(URL_ENV) or DEFAULT_URL).rstrip("/")
        self.token = token if token is not None else (os.environ.get(TOKEN_ENV) or _saved_token())
        self.timeout = timeout

    def sign(
        self,
        intent: Dict[str, Any],
        *,
        valid_seconds: Optional[int] = None,
        parent_credential: Optional[ParentCredential] = None,
        reputation_score: Optional[int] = None,
        credential_status: Optional[Dict[str, Any]] = None,
        hybrid: bool = False,
        post_quantum: Optional[bool] = None,
    ) -> Union[Dict[str, Any], List[Dict[str, Any]]]:
        """Ask the sidecar to sign ``intent``; returns the credential.

        A sidecar whose operator set ``VOUCH_GRANT`` signs under that grant, so
        leave ``parent_credential`` out. When ``intent`` names a ``delegatee``
        it then returns the whole grant chain (a list), ready to hand on.

        Without ``post_quantum`` the credential carries one signature
        (Ed25519). ``post_quantum=True`` asks for post-quantum signatures too
        (``/sign/hybrid``): a proof set, which is Ed25519 with ML-DSA-44, and
        SLH-DSA too when the sidecar's identity holds that key. ``hybrid`` is
        the earlier name of ``post_quantum``. It means the same and keeps
        working. Give one of the two.

        Raises:
          SidecarError: the sidecar refused (for example 403 with the reason
            an intent falls outside the grant), or could not be reached.
          TypeError: ``hybrid`` is true and ``post_quantum`` is given too.
        """
        hybrid = switch_of("post_quantum", post_quantum, "hybrid", hybrid)
        body: Dict[str, Any] = {"intent": intent}
        if valid_seconds is not None:
            body["validSeconds"] = valid_seconds
        if parent_credential is not None:
            body["parentCredential"] = (
                list(parent_credential)
                if isinstance(parent_credential, (list, tuple))
                else parent_credential
            )
        if reputation_score is not None:
            body["reputationScore"] = reputation_score
        if credential_status is not None:
            body["credentialStatus"] = credential_status
        return self._call("POST", "/sign/hybrid" if hybrid else "/sign", body)

    def sign_content(self, content: str) -> Dict[str, Any]:
        """Ask the sidecar to sign a piece of text (a sidecar started with
        ``--consent`` asks the person first). Returns the signature, the
        public key, the DID, the origin, the time and the content's hash."""
        return self._call("POST", "/sign/content", {"content": content})

    def health(self) -> Dict[str, Any]:
        """Readiness, the DID and the last signature time."""
        return self._call("GET", "/health")

    def did(self) -> Dict[str, Any]:
        """The DID and its verification method."""
        return self._call("GET", "/did")

    def public_keys(self) -> Dict[str, Any]:
        """The public keys in Multikey form."""
        return self._call("GET", "/pubkey")

    def _call(self, method: str, path: str, body: Optional[Dict[str, Any]] = None) -> Any:
        headers = {"Accept": "application/json"}
        data = None
        if body is not None:
            data = json.dumps(body, separators=(",", ":"), allow_nan=False).encode("utf-8")
            headers["Content-Type"] = "application/json"
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        request = urllib.request.Request(self.url + path, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:  # noqa: S310
                return json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            reason = e.read().decode("utf-8", "replace").strip() or e.reason
            raise SidecarError(e.code, str(reason)) from None
        except (urllib.error.URLError, OSError) as e:
            raise SidecarError(0, f"cannot reach the sidecar at {self.url}: {e}") from None


__all__: List[str] = ["DEFAULT_URL", "SidecarClient", "SidecarError", "delegation_links"]
