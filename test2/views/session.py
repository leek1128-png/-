"""Helpers for the unlocked wallet held in Streamlit's server-side session."""

from typing import Any


def active_wallet() -> tuple[str | None, Any | None]:
    import streamlit as st

    return (
        st.session_state.get("active_wallet_id"),
        st.session_state.get("active_wallet_key"),
    )
