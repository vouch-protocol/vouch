#!/usr/bin/env python3
"""
Telephony Gateway Example - PSTN Proxy Signing with Vouch Protocol.

Demonstrates the "Proxy Signing" pattern for Voice AI applications:
- A telephony gateway (Twilio, Vonage, etc.) receives calls from PSTN
- The caller is authenticated via phone number (Caller ID)
- The gateway signs the audio ON BEHALF of the verified caller: the signed
  credential carries a SHA-256 hash of the audio chunk, so the audio cannot be
  swapped after signing
- Signed audio is forwarded to the AI Agent for processing

This is the "Dumb Terminal" → "Smart Gateway" → "AI Agent" architecture
where the gateway provides identity bridging for legacy telephony.

Use Cases:
- IVR systems that authenticate callers by phone number
- Contact centers where agents dial from verified extensions
- Voice bots that need to know "who is speaking"

Prerequisites:
    pip install vouch-protocol

The gateway uses a did:key identity made on the spot, so there is nothing to
configure or host. In production you would load a saved identity instead.
"""

from __future__ import annotations

import hashlib
import time
from dataclasses import dataclass
from typing import Any, Dict, Optional

import vouch


@dataclass
class CallMetadata:
    """Metadata about an incoming phone call."""

    caller_id: str  # Caller's phone number
    called_number: str  # Destination number
    call_sid: str  # Call session ID (from Twilio/Vonage)
    timestamp: float  # Unix timestamp
    carrier: Optional[str] = None


@dataclass
class SignedAudioPacket:
    """Audio packet with a Vouch Protocol credential."""

    audio_data: bytes
    caller_id: str
    gateway_did: str
    timestamp: float
    credential: Optional[Dict[str, Any]] = None


class TelephonyGateway:
    """Simulated PSTN Gateway with Vouch Protocol Proxy Signing.

    This gateway:
    1. Receives calls from the public telephone network
    2. Authenticates callers via phone number (Caller ID)
    3. Signs audio streams with its OWN identity
    4. Includes the caller's phone number and the audio hash in the signed intent

    The downstream AI Agent can then verify:
    - The audio came from a trusted gateway
    - The caller's phone number was verified by the gateway

    Example:
        >>> gateway = TelephonyGateway()
        >>>
        >>> # Handle incoming call
        >>> call = CallMetadata(caller_id="+1555123456", ...)
        >>>
        >>> # Sign audio on behalf of caller
        >>> packet = gateway.process_audio_chunk(audio_bytes, call)
        >>>
        >>> # Send to AI Agent
        >>> agent.process(packet)
    """

    def __init__(self, agent: Optional[vouch.AgentIdentity] = None):
        """Initialize the telephony gateway.

        Args:
            agent: The gateway's identity. A fresh did:key identity (kept in
                memory) is made when none is given.
        """
        self._agent = agent or vouch.AgentIdentity(persist=False)

        # Simulated caller verification database
        self._verified_numbers: set[str] = {
            "+15551234567",
            "+15559876543",
            "+442071234567",
        }

    @property
    def did(self) -> str:
        return self._agent.did

    @property
    def public_key_jwk(self) -> str:
        return self._agent.public_key_jwk

    @property
    def mldsa_public_key(self) -> str:
        """The ML-DSA public key, which checks the post-quantum proof. A did:key
        names only the Ed25519 key, so the gateway shares this one too."""
        return self._agent.signer.public_key_mldsa_multikey()

    def verify_caller(self, caller_id: str) -> bool:
        """Verify if a caller ID is trusted.

        In production, this would check:
        - Known customer phone numbers
        - Employee directory
        - Verified callback numbers
        - STIR/SHAKEN attestation level

        Args:
            caller_id: The caller's phone number

        Returns:
            True if the caller is verified
        """
        # Basic verification - check against known numbers
        # In production: integrate with CRM, LDAP, or identity provider
        return caller_id in self._verified_numbers

    def process_audio_chunk(
        self,
        audio_bytes: bytes,
        call: CallMetadata,
    ) -> SignedAudioPacket:
        """Process and sign an audio chunk from a phone call.

        This is the core "Proxy Signing" operation:
        1. Verify the caller is known/trusted
        2. Hash the audio chunk
        3. Sign an intent that includes the caller metadata and the hash

        Args:
            audio_bytes: Raw audio data from the call
            call: Metadata about the call

        Returns:
            SignedAudioPacket ready to forward to AI Agent
        """
        # Step 1: Create packet
        packet = SignedAudioPacket(
            audio_data=audio_bytes,
            caller_id=call.caller_id,
            gateway_did=self.did,
            timestamp=time.time(),
        )

        # Step 2: Verify caller (log but don't block for this demo)
        is_verified = self.verify_caller(call.caller_id)

        # Step 3: Sign the intent. The action is forwarding this call's audio,
        # the target is the caller, and the resource is the call itself. The
        # audio hash binds the credential to exactly these bytes.
        packet.credential = self._agent.sign(
            {
                "action": "forward_call_audio",
                "target": call.caller_id,
                "resource": f"https://gateway.example.com/calls/{call.call_sid}",
                "caller_verified": is_verified,
                "audio_sha256": hashlib.sha256(audio_bytes).hexdigest(),
                "audio_size": len(audio_bytes),
            }
        )

        return packet


class AIAgentReceiver:
    """Simulated AI Agent that receives audio from the gateway.

    Demonstrates how the AI Agent verifies:
    1. The Vouch Protocol credential from a gateway it trusts
    2. That the audio matches the hash the gateway signed
    3. The caller identity embedded in the intent
    """

    def __init__(self, trusted_gateway_keys: Dict[str, Dict[str, str]]):
        """trusted_gateway_keys maps a gateway DID to its two public keys:
        {"ed25519": JWK, "mldsa": Multikey}."""
        self._trusted = trusted_gateway_keys

    def process_audio_packet(self, packet: SignedAudioPacket) -> dict:
        """Process an audio packet from the telephony gateway.

        Args:
            packet: Signed audio packet from gateway

        Returns:
            Processing result
        """
        result = {
            "caller_id": packet.caller_id,
            "gateway": packet.gateway_did,
            "audio_size": len(packet.audio_data),
            "signature_valid": False,
            "audio_matches": False,
        }

        keys = self._trusted.get(packet.gateway_did)
        if packet.credential is None or keys is None:
            return result

        is_valid, passport = vouch.verify(
            packet.credential, public_key=keys["ed25519"], mldsa_public_key=keys["mldsa"]
        )
        result["signature_valid"] = bool(is_valid)
        if is_valid and passport:
            signed_hash = passport.intent.get("audio_sha256")
            actual_hash = hashlib.sha256(packet.audio_data).hexdigest()
            result["audio_matches"] = signed_hash == actual_hash
            result["caller_verified"] = passport.intent.get("caller_verified")

        return result


# =============================================================================
# Main Example
# =============================================================================


def main():
    """Demonstrate telephony gateway with proxy signing."""
    print("=" * 60)
    print("Telephony Gateway - Proxy Signing Example")
    print("=" * 60)

    # Initialize gateway
    gateway = TelephonyGateway()

    # Initialize AI Agent receiver. It trusts this gateway's two keys.
    agent = AIAgentReceiver(
        {gateway.did: {"ed25519": gateway.public_key_jwk, "mldsa": gateway.mldsa_public_key}}
    )

    # Simulate incoming call
    call = CallMetadata(
        caller_id="+15551234567",  # Known/verified number
        called_number="+18001234567",
        call_sid="CA1234567890abcdef",
        timestamp=time.time(),
        carrier="Verizon",
    )

    print(f"\n1. Incoming call from: {call.caller_id}")
    print(f"   Call SID: {call.call_sid}")
    print("-" * 40)

    # Simulate audio chunk (normally from Twilio/Vonage stream)
    sample_audio = b"RIFF" + bytes(1000)  # Fake WAV-like data

    # Gateway processes and signs the audio
    print("\n2. Gateway processing audio chunk...")
    packet = gateway.process_audio_chunk(sample_audio, call)

    print(f"   Original audio size: {len(sample_audio)} bytes")
    print(f"   Signed audio size: {len(packet.audio_data)} bytes")
    print(f"   Has credential: {packet.credential is not None}")

    # AI Agent receives and verifies
    print("\n3. AI Agent receiving and verifying...")
    result = agent.process_audio_packet(packet)

    print(f"   Caller ID: {result['caller_id']}")
    print(f"   Gateway: {result['gateway']}")
    print(f"   Signature valid: {result['signature_valid']}")
    print(f"   Audio matches signed hash: {result['audio_matches']}")
    print(f"   Caller verified by gateway: {result.get('caller_verified')}")

    # Demonstrate with UNKNOWN caller
    print("\n4. Testing with UNKNOWN caller...")
    print("-" * 40)

    unknown_call = CallMetadata(
        caller_id="+15550000000",  # Not in verified list
        called_number="+18001234567",
        call_sid="CA9999999999xxxxxx",
        timestamp=time.time(),
    )

    packet2 = gateway.process_audio_chunk(sample_audio, unknown_call)
    result2 = agent.process_audio_packet(packet2)

    print(f"   Caller ID: {result2['caller_id']}")
    print(f"   Caller verified by gateway: {result2.get('caller_verified')}")
    # The signed intent carries "caller_verified": False, so the agent can
    # apply a different trust policy.

    # Swap the audio after signing: the hash no longer matches.
    print("\n5. Testing tampered audio...")
    print("-" * 40)
    packet3 = gateway.process_audio_chunk(sample_audio, call)
    packet3.audio_data = packet3.audio_data + b"injected"
    result3 = agent.process_audio_packet(packet3)
    print(f"   Signature valid: {result3['signature_valid']}")
    print(f"   Audio matches signed hash: {result3['audio_matches']}")

    print("\n" + "=" * 60)
    print("Example complete!")
    print("=" * 60)
    print("\nKey takeaways:")
    print("- Gateway signs on behalf of PSTN callers")
    print("- The signed credential carries a hash of the audio")
    print("- AI Agent can verify provenance of audio")
    print("- Caller verification status is included in the signed intent")


if __name__ == "__main__":
    main()
