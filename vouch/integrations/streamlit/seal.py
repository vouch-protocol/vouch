"""
Vouch Protocol Streamlit Integration.

Provides UI components for displaying verification status in Streamlit apps.
"""

import re
from typing import Optional

try:
    import streamlit as st

    STREAMLIT_AVAILABLE = True
except ImportError:
    STREAMLIT_AVAILABLE = False
    st = None


_MARKDOWN_SPECIAL = re.compile(r"([\\`*_{}\[\]()<>#+\-.!|~$&:@])")


def _escape(value: object) -> str:
    """Text for a Markdown cell: control characters dropped, Markdown and HTML
    punctuation backslash-escaped, so a name cannot become a link, an image or
    markup."""
    text = "".join(ch for ch in str(value) if ch.isprintable())
    return _MARKDOWN_SPECIAL.sub(r"\\\1", text)


def vouch_seal_component(
    is_verified: bool = False,
    agent_name: str = "Agent",
    agent_did: Optional[str] = None,
    show_details: bool = False,
) -> None:
    """
    Display a Vouch verification seal in a Streamlit app.

    This component only displays what the caller passes. It does not verify
    anything: ``is_verified`` is the caller's own boolean, so set it from a real
    check (for example ``vouch.Verifier.verify``), never from data the agent
    sent. The name and DID are escaped before they are shown.

    Args:
        is_verified: Whether the agent is verified (the caller's result).
        agent_name: Display name of the agent.
        agent_did: Optional DID to display.
        show_details: Whether to show additional details.

    Raises:
        ImportError: If streamlit is not installed.

    Example:
        >>> import streamlit as st
        >>> from vouch.integrations.streamlit import vouch_seal_component
        >>> vouch_seal_component(is_verified=True, agent_name="Finance Bot")
    """
    if not STREAMLIT_AVAILABLE:
        raise ImportError("Streamlit is not installed. Install with: pip install streamlit")

    if is_verified:
        st.success(f"✅ {_escape(agent_name)}: VOUCHED")
        if show_details and agent_did:
            st.caption(f"DID: {_escape(agent_did)}")
    else:
        st.error(f"⚠️ {_escape(agent_name)}: UNVERIFIED")
        if show_details:
            st.caption("This agent has not provided valid identity credentials.")


def vouch_verification_card(
    agent_name: str,
    agent_did: str,
    is_verified: bool,
    reputation_score: Optional[int] = None,
    payload: Optional[dict] = None,
) -> None:
    """
    Display a detailed verification card for an agent.

    Like :func:`vouch_seal_component`, this displays what the caller passes and
    verifies nothing; ``is_verified`` must come from a real check. The name and
    DID are escaped before they are shown.

    Args:
        agent_name: Display name of the agent.
        agent_did: The agent's DID.
        is_verified: Whether verification succeeded.
        reputation_score: Optional reputation score (0-100).
        payload: Optional signed payload to display.
    """
    if not STREAMLIT_AVAILABLE:
        raise ImportError("Streamlit is not installed")

    with st.container():
        col1, col2 = st.columns([1, 4])

        with col1:
            if is_verified:
                st.markdown("### ✅")
            else:
                st.markdown("### ⚠️")

        with col2:
            st.markdown(f"**{_escape(agent_name)}**")
            st.caption(_escape(agent_did))

            if is_verified and reputation_score is not None:
                st.progress(reputation_score / 100)
                st.caption(f"Reputation: {reputation_score}/100")

            if payload:
                with st.expander("Signed Payload"):
                    st.json(payload)
