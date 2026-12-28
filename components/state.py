"""Centralized session-state keys and typed state accessors for SOC Sentinel AI."""

from __future__ import annotations

from collections.abc import Iterable
from typing import Literal

import streamlit as st

from components.types import Alert, Report

# Core session data & active record selection keys
ALERTS_KEY: str = "alerts"
REPORTS_KEY: str = "reports"
SELECTED_ALERT_ID_KEY: str = "selected_alert_id"
SELECTED_REPORT_ID_KEY: str = "selected_report_id"
DATA_LOAD_ERRORS_KEY: str = "soc_data_load_errors"

# One-shot feedback banner keys
QUEUE_FLASH_KEY: str = "queue_flash_message"
HITL_FLASH_KEY: str = "hitl_flash_message"
HITL_FEEDBACK_KEY: str = "hitl_inline_feedback"

# Demo ingestion & duplicate-import guard keys
TEST_ALERT_CURSOR_KEY: str = "queue_test_alert_cursor"
IMPORTED_CSV_FILE_IDS_KEY: str = "soc_imported_csv_file_ids"

# Overview Dashboard widget keys
OVERVIEW_TIMELINE_GRANULARITY_KEY: str = "overview_timeline_granularity"

# Alerts Queue filter, pagination, & uploader widget keys
QUEUE_SEARCH_KEY: str = "queue_search"
QUEUE_SEVERITY_KEY: str = "queue_severity"
QUEUE_STATUS_KEY: str = "queue_status"
QUEUE_ATTACK_TYPE_KEY: str = "queue_attack_type"
QUEUE_CONFIDENCE_KEY: str = "queue_confidence"
QUEUE_SORT_KEY: str = "queue_sort"
QUEUE_PAGE_KEY: str = "queue_current_page"
QUEUE_CSV_UPLOADER_KEY: str = "queue_csv_uploader"

# Investigation & HITL widget keys
HITL_ALERT_SELECTOR_KEY: str = "hitl_alert_selector"

# Reports / History filter widget keys
REPORTS_SEARCH_KEY: str = "reports_search"
REPORTS_DECISION_KEY: str = "reports_decision"
REPORTS_SEVERITY_KEY: str = "reports_severity"
REPORTS_SORT_KEY: str = "reports_sort"

FeedbackLevel = Literal["warning", "error"]

_FLASH_SCOPES: dict[str, str] = {
    "queue": QUEUE_FLASH_KEY,
    "hitl": HITL_FLASH_KEY,
    QUEUE_FLASH_KEY: QUEUE_FLASH_KEY,
    HITL_FLASH_KEY: HITL_FLASH_KEY,
}


def _resolve_flash_key(scope: str) -> str:
    """Map a logical flash scope or explicit key to its session-state key."""
    return _FLASH_SCOPES.get(scope, f"soc_flash_{scope}")


def get_alerts() -> list[Alert]:
    """Return the active list of normalized alert dicts from session state."""
    alerts = st.session_state.get(ALERTS_KEY, [])
    return alerts if isinstance(alerts, list) else []


def set_alerts(alerts: list[Alert]) -> None:
    """Replace the alerts list in session state."""
    st.session_state[ALERTS_KEY] = alerts


def get_reports() -> list[Report]:
    """Return the active list of normalized report dicts from session state."""
    reports = st.session_state.get(REPORTS_KEY, [])
    return reports if isinstance(reports, list) else []


def set_reports(reports: list[Report]) -> None:
    """Replace the reports list in session state."""
    st.session_state[REPORTS_KEY] = reports


def get_selected_alert_id() -> str | None:
    """Return the currently selected ``alert_id`` if set."""
    val = st.session_state.get(SELECTED_ALERT_ID_KEY)
    return str(val) if val else None


def select_alert(alert_id: str | None) -> None:
    """Update the active ``selected_alert_id`` in session state."""
    st.session_state[SELECTED_ALERT_ID_KEY] = alert_id


def get_selected_report_id() -> str | None:
    """Return the currently selected ``report_id`` if set."""
    val = st.session_state.get(SELECTED_REPORT_ID_KEY)
    return str(val) if val else None


def select_report(report_id: str | None) -> None:
    """Update the active ``selected_report_id`` in session state."""
    st.session_state[SELECTED_REPORT_ID_KEY] = report_id


def set_flash(scope: str, message: str) -> None:
    """Store a one-shot flash banner message to display on the next script run."""
    st.session_state[_resolve_flash_key(scope)] = message


def pop_flash(scope: str) -> str | None:
    """Pop and return a one-shot flash banner message if present."""
    val = st.session_state.pop(_resolve_flash_key(scope), None)
    return str(val) if val else None


def set_hitl_feedback(level: FeedbackLevel, message: str) -> None:
    """Queue an inline warning or error message for the HITL decision panel."""
    st.session_state[HITL_FEEDBACK_KEY] = (level, message)


def pop_hitl_feedback() -> tuple[FeedbackLevel, str] | None:
    """Pop and return any queued inline HITL feedback tuple."""
    raw = st.session_state.pop(HITL_FEEDBACK_KEY, None)
    if (
        isinstance(raw, tuple)
        and len(raw) == 2
        and raw[0] in ("warning", "error")
        and isinstance(raw[1], str)
    ):
        level: FeedbackLevel = "warning" if raw[0] == "warning" else "error"
        return (level, raw[1])
    return None


def queue_load_error(message: str) -> None:
    """Persist a data-loader error across a rerun boundary."""
    errors = st.session_state.get(DATA_LOAD_ERRORS_KEY)
    if not isinstance(errors, list):
        errors = []
    errors.append(message)
    st.session_state[DATA_LOAD_ERRORS_KEY] = errors


def pop_load_errors() -> list[str]:
    """Pop any queued data-loader error messages from session state."""
    errors = st.session_state.pop(DATA_LOAD_ERRORS_KEY, None)
    if not isinstance(errors, list):
        return []
    return [str(msg) for msg in errors if msg]


def clear_load_errors() -> None:
    """Clear any queued data-loader error messages."""
    st.session_state.pop(DATA_LOAD_ERRORS_KEY, None)


def next_test_alert_cursor() -> int:
    """Return and increment the synthetic test alert template cursor."""
    raw_cursor = st.session_state.get(TEST_ALERT_CURSOR_KEY, 0)
    try:
        cursor = int(raw_cursor)
    except (TypeError, ValueError):
        cursor = 0
    st.session_state[TEST_ALERT_CURSOR_KEY] = cursor + 1
    return cursor


def is_csv_file_imported(file_id: str) -> bool:
    """Return True if ``file_id`` has already been imported during this session."""
    imported = st.session_state.get(IMPORTED_CSV_FILE_IDS_KEY)
    return isinstance(imported, set) and file_id in imported


def mark_csv_file_imported(file_id: str) -> None:
    """Record ``file_id`` so the same uploaded CSV file cannot be imported twice."""
    imported = st.session_state.get(IMPORTED_CSV_FILE_IDS_KEY)
    updated: set[str] = set(imported) if isinstance(imported, set) else set()
    updated.add(file_id)
    st.session_state[IMPORTED_CSV_FILE_IDS_KEY] = updated


def clear_imported_csv_files() -> None:
    """Reset the set of tracked CSV upload IDs (called on demo reset)."""
    st.session_state.pop(IMPORTED_CSV_FILE_IDS_KEY, None)


def get_queue_page() -> int:
    """Return the 1-based page number for the Alerts Queue table."""
    raw_page = st.session_state.get(QUEUE_PAGE_KEY, 1)
    try:
        page = int(raw_page)
    except (TypeError, ValueError):
        return 1
    return max(1, page)


def set_queue_page(page: int) -> None:
    """Set the 1-based page number for the Alerts Queue table."""
    st.session_state[QUEUE_PAGE_KEY] = max(1, int(page))


def sync_widget_key(widget_key: str, value: object) -> None:
    """Synchronize a widget's session-state key prior to rendering."""
    st.session_state[widget_key] = value


def prune_multiselect_state(widget_key: str, valid_options: Iterable[str]) -> None:
    """Remove stale selections from a multiselect state key."""
    if widget_key in st.session_state and isinstance(
        st.session_state[widget_key], list
    ):
        allowed = set(valid_options)
        st.session_state[widget_key] = [
            item for item in st.session_state[widget_key] if item in allowed
        ]


def reset_queue_filters(default_sort: str) -> None:
    """Reset all Alerts Queue search, filter, and pagination states."""
    st.session_state[QUEUE_SEARCH_KEY] = ""
    st.session_state[QUEUE_SEVERITY_KEY] = []
    st.session_state[QUEUE_STATUS_KEY] = []
    st.session_state[QUEUE_ATTACK_TYPE_KEY] = []
    st.session_state[QUEUE_CONFIDENCE_KEY] = (0.0, 100.0)
    st.session_state[QUEUE_SORT_KEY] = default_sort
    st.session_state[QUEUE_PAGE_KEY] = 1


def reset_report_filters(default_sort: str) -> None:
    """Reset all Reports / History search and filter widget states."""
    st.session_state[REPORTS_SEARCH_KEY] = ""
    st.session_state[REPORTS_DECISION_KEY] = []
    st.session_state[REPORTS_SEVERITY_KEY] = []
    st.session_state[REPORTS_SORT_KEY] = default_sort


def hitl_analyst_key(alert_id: str) -> str:
    """Return the alert-scoped Analyst Name widget key."""
    return f"hitl_analyst_{alert_id}"


def hitl_notes_key(alert_id: str) -> str:
    """Return the alert-scoped Analyst Notes widget key."""
    return f"hitl_notes_{alert_id}"


def hitl_actions_key(alert_id: str) -> str:
    """Return the alert-scoped Actions Taken widget key."""
    return f"hitl_actions_{alert_id}"
