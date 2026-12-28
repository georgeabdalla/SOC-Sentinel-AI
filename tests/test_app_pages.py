"""Headless Streamlit AppTest suite for all four SOC Sentinel AI pages."""

from __future__ import annotations

import copy
from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

from components.data_loader import load_mock_alerts, load_mock_reports

PROJECT_ROOT = Path(__file__).resolve().parent.parent


@pytest.mark.parametrize(
    "page_rel_path",
    [
        "app.py",
        "pages/1_Overview_Dashboard.py",
        "pages/2_Alerts_Queue.py",
        "pages/3_Investigation_HITL.py",
        "pages/4_Reports_History.py",
    ],
)
def test_all_pages_load_with_zero_exceptions(page_rel_path: str) -> None:
    """Verify entrypoint and all four pages render cleanly without exceptions."""
    at = AppTest.from_file(str(PROJECT_ROOT / page_rel_path), default_timeout=20).run()
    assert not at.exception
    assert not at.error
    assert not at.warning


def test_empty_filter_states_render_cleanly() -> None:
    """Verify zero-match filters render clean empty states on Queue and Reports."""
    at_queue = AppTest.from_file(
        str(PROJECT_ROOT / "pages/2_Alerts_Queue.py"), default_timeout=20
    ).run()
    assert not at_queue.exception
    at_queue.text_input(key="queue_search").set_value("NO_MATCH_SENTINEL_XYZ").run()
    assert not at_queue.exception
    assert any("No Matching Alerts Found" in md.value for md in at_queue.markdown)

    at_reports = AppTest.from_file(
        str(PROJECT_ROOT / "pages/4_Reports_History.py"), default_timeout=20
    ).run()
    assert not at_reports.exception
    at_reports.text_input(key="reports_search").set_value(
        "NO_MATCH_REPORT_XYZ"
    ).run()
    assert not at_reports.exception
    assert any("No Matching Reports Found" in md.value for md in at_reports.markdown)


def test_hitl_decision_submission_updates_alert_and_creates_report() -> None:
    """Verify submitting a HITL decision updates alert status and creates a report."""
    at = AppTest.from_file(
        str(PROJECT_ROOT / "pages/3_Investigation_HITL.py"), default_timeout=20
    ).run()
    assert not at.exception
    assert at.session_state["selected_alert_id"] == "ALT-2026-003"

    # Empty notes trigger validation warning without creating a report
    at.button(key="hitl_submit_confirm_ALT-2026-003").click().run()
    assert not at.exception
    assert len(at.warning) == 1
    assert len(at.session_state["reports"]) == 5

    # Populated notes + actions update alert status and append a validated report
    at.text_area(key="hitl_notes_ALT-2026-003").set_value(
        "Verified HTTPS request flood against reverse proxy telemetry."
    )
    at.text_area(key="hitl_actions_ALT-2026-003").set_value(
        "Applied WAF rate limit\nChallenged suspicious TLS sessions"
    )
    at.button(key="hitl_submit_confirm_ALT-2026-003").click().run()

    assert not at.exception
    assert len(at.success) == 1
    assert len(at.session_state["reports"]) == 6

    updated_alert = next(
        a
        for a in at.session_state["alerts"]
        if a["alert_id"] == "ALT-2026-003"
    )
    assert updated_alert["status"] == "Confirmed"

    created_report = at.session_state["reports"][-1]
    assert created_report["alert_id"] == "ALT-2026-003"
    assert created_report["decision"] == "Confirmed"
    assert created_report["validation_status"] == "validated"
    assert created_report["actions_taken"] == [
        "Applied WAF rate limit",
        "Challenged suspicious TLS sessions",
    ]


def test_duplicate_alert_ids_do_not_crash_overview_page() -> None:
    """Verify duplicate alert_id entries in session state render safely on Overview."""
    alerts = load_mock_alerts()
    dup_urgent = copy.deepcopy(
        next(a for a in alerts if a["alert_id"] == "ALT-2026-003")
    )
    alerts.append(dup_urgent)

    at = AppTest.from_file(
        str(PROJECT_ROOT / "pages/1_Overview_Dashboard.py"), default_timeout=20
    )
    at.session_state["alerts"] = alerts
    at.session_state["reports"] = load_mock_reports()
    at.run()

    assert not at.exception
    dup_buttons = [
        btn.key
        for btn in at.button
        if btn.key and btn.key.startswith("overview_investigate_ALT-2026-003_")
    ]
    assert len(dup_buttons) == 2
    assert len(set(dup_buttons)) == 2
