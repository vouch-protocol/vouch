"""Trust the one-off roots the media bridge signs under, in a test.

The media bridge signs each file under a fresh test root whose key it then
discards. Current c2pa releases report a manifest under a root nobody trusts
as untrusted, so a test that signs through the bridge and then verifies keeps
each root the bridge makes and trusts it: in its own verifiers and in the
server's /verify (through its --trust-anchors setting).
"""

from typing import List, Optional

from cryptography import x509
from cryptography.hazmat.primitives import serialization


class BridgeRoots:
    """Records the bridge's roots; ``anchors()`` is their PEM text."""

    def __init__(self, monkeypatch, bridge_mod, audio_mod, tmp_path) -> None:
        self._roots: List[bytes] = []
        self._file = tmp_path / "bridge-trust.pem"
        real = bridge_mod._generate_cert_chain_with_root

        def recorded(common_name):
            key, chain_pem, root_pem = real(common_name)
            root = x509.load_pem_x509_certificates(root_pem)[-1]
            self._roots.append(root.public_bytes(serialization.Encoding.PEM))
            self._file.write_bytes(b"".join(self._roots))
            from vouch.servers.media.config import configure

            configure(trust_anchors=str(self._file))
            bridge_mod._settings = None
            audio_mod._settings = None
            return key, chain_pem, root_pem

        monkeypatch.setattr(bridge_mod, "_generate_cert_chain_with_root", recorded)

    def anchors(self) -> Optional[bytes]:
        return b"".join(self._roots) or None
