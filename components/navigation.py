"""Central page registry and programmatic navigation helpers."""

from __future__ import annotations

from dataclasses import dataclass

import streamlit as st
from streamlit.navigation.page import StreamlitPage

from components.state import select_alert, select_report

OVERVIEW_PAGE_PATH: str = "pages/1_Overview_Dashboard.py"
ALERTS_QUEUE_PAGE_PATH: str = "pages/2_Alerts_Queue.py"
INVESTIGATION_PAGE_PATH: str = "pages/3_Investigation_HITL.py"
REPORTS_PAGE_PATH: str = "pages/4_Reports_History.py"


@dataclass(frozen=True)
class PageSpec:
    """Declarative metadata for a registered Streamlit page."""

    key: str
    label: str
    path: str
    icon: str
    default: bool = False


PAGE_REGISTRY: tuple[PageSpec, ...] = (
    PageSpec(
        key="overview",
        label="Overview Dashboard",
        path=OVERVIEW_PAGE_PATH,
        icon=":material/dashboard:",
        default=True,
    ),
    PageSpec(
        key="alerts_queue",
        label="Alerts Queue",
        path=ALERTS_QUEUE_PAGE_PATH,
        icon=":material/warning:",
    ),
    PageSpec(
        key="investigation",
        label="Investigation & HITL",
        path=INVESTIGATION_PAGE_PATH,
        icon=":material/manage_search:",
    ),
    PageSpec(
        key="reports",
        label="Reports / History",
        path=REPORTS_PAGE_PATH,
        icon=":material/description:",
    ),
)


def build_navigation_pages() -> dict[str, StreamlitPage]:
    """Instantiate ``st.Page`` objects during an active Streamlit script run."""
    return {
        spec.label: st.Page(
            spec.path,
            title=spec.label,
            icon=spec.icon,
            default=spec.default,
        )
        for spec in PAGE_REGISTRY
    }


def go_to_overview() -> None:
    """Navigate to the Overview Dashboard page."""
    st.switch_page(OVERVIEW_PAGE_PATH)


def go_to_alerts_queue() -> None:
    """Navigate to the Alerts Queue page."""
    st.switch_page(ALERTS_QUEUE_PAGE_PATH)


def go_to_investigation(alert_id: str | None = None) -> None:
    """Optionally select ``alert_id`` and navigate to Investigation & HITL."""
    if alert_id is not None:
        select_alert(alert_id)
    st.switch_page(INVESTIGATION_PAGE_PATH)


def go_to_reports(report_id: str | None = None) -> None:
    """Optionally select ``report_id`` and navigate to Reports / History."""
    if report_id is not None:
        select_report(report_id)
    st.switch_page(REPORTS_PAGE_PATH)
