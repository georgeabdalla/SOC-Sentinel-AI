"""Shared pytest fixtures for isolating Streamlit bare-mode session state."""

from __future__ import annotations

from collections.abc import Generator

import pytest
import streamlit as st


@pytest.fixture(autouse=True)
def _isolate_streamlit_session_state() -> Generator[None]:
    """Clear bare-mode ``st.session_state`` before and after every test."""
    st.session_state.clear()
    yield
    st.session_state.clear()
