"""Entry point and navigation shell for SOC Sentinel AI (Streamlit front-end)."""

from __future__ import annotations

import streamlit as st

from components.data_loader import init_session_state
from components.navigation import build_navigation_pages
from components.ui import load_css, render_sidebar

st.set_page_config(
    page_title="SOC Sentinel AI",
    layout="wide",
    initial_sidebar_state="expanded",
)

# Primary per-session state initialization before sidebar and page execution.
# Individual pages also call init_session_state() idempotently so they remain
# runnable standalone in headless AppTest suites.
init_session_state()
load_css()

pages_dict = build_navigation_pages()
active_page = st.navigation(list(pages_dict.values()), position="hidden")
render_sidebar(pages_dict, active_page=active_page)
active_page.run()
