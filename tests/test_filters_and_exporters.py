"""Unit tests for alert/report filtering, sorting, pagination, and report exports."""

from __future__ import annotations

import json

from components.data_loader import load_mock_alerts, load_mock_reports
from components.exporters import (
    build_report_json,
    build_report_markdown,
    build_reports_bundle_json,
)
from components.filters import (
    filter_and_sort_alerts,
    filter_and_sort_reports,
    get_attack_type_options,
    get_urgent_alerts,
    paginate_items,
)


def test_urgent_alerts_filtering_and_priority_ranking() -> None:
    """Verify urgent alerts include only Pending Critical/High sorted by priority."""
    alerts = load_mock_alerts()
    urgent = get_urgent_alerts(alerts)

    assert len(urgent) == 8
    assert all(a["status"] == "Pending" for a in urgent)
    assert all(a["severity"] in {"Critical", "High"} for a in urgent)
    assert [a["alert_id"] for a in urgent[:3]] == [
        "ALT-2026-003",
        "ALT-2026-007",
        "ALT-2026-006",
    ]


def test_filter_and_sort_alerts_and_pagination() -> None:
    """Verify multi-criteria alert filtering, sort modes, and 1-based pagination."""
    alerts = load_mock_alerts()
    attack_options = get_attack_type_options(alerts)
    assert "DDoS" in attack_options and "Benign" in attack_options

    mitre_matches = filter_and_sort_alerts(
        alerts=alerts,
        search_query="t1190",
        severities=[],
        statuses=[],
        attack_types=[],
        conf_range=(0.0, 100.0),
        sort_by="Highest Confidence",
    )
    assert [a["alert_id"] for a in mitre_matches] == [
        "ALT-2026-005",
        "ALT-2026-009",
        "ALT-2026-013",
    ]

    pending_high = filter_and_sort_alerts(
        alerts=alerts,
        search_query="",
        severities=["High"],
        statuses=["Pending"],
        attack_types=["Bot"],
        conf_range=(75.0, 95.0),
        sort_by="Lowest Confidence",
    )
    assert [a["alert_id"] for a in pending_high] == [
        "ALT-2026-016",
        "ALT-2026-006",
    ]

    oldest = filter_and_sort_alerts(
        alerts=alerts,
        search_query="",
        severities=[],
        statuses=[],
        attack_types=[],
        conf_range=(0.0, 100.0),
        sort_by="Oldest First",
    )
    newest = filter_and_sort_alerts(
        alerts=alerts,
        search_query="",
        severities=[],
        statuses=[],
        attack_types=[],
        conf_range=(0.0, 100.0),
        sort_by="Newest First",
    )
    assert oldest[0]["alert_id"] == "ALT-2026-001"
    assert newest[0]["alert_id"] == "ALT-2026-018"

    page_slice, cur_page, total_pages, start_n, end_n = paginate_items(
        alerts, page=99, page_size=10
    )
    assert cur_page == 2
    assert total_pages == 2
    assert (start_n, end_n) == (11, 18)
    assert len(page_slice) == 8


def test_filter_and_sort_reports() -> None:
    """Verify report keyword search, decision/severity filters, and sort modes."""
    reports = load_mock_reports()

    notes_match = filter_and_sort_reports(
        reports=reports,
        search_query="database admin",
        decisions=[],
        severities=[],
        sort_by="Newest Reviewed",
    )
    assert len(notes_match) == 1
    assert notes_match[0]["report_id"] == "RPT-2026-005"

    confirmed_only = filter_and_sort_reports(
        reports=reports,
        search_query="",
        decisions=["Confirmed"],
        severities=["Critical", "High"],
        sort_by="Oldest Reviewed",
    )
    assert [r["report_id"] for r in confirmed_only] == [
        "RPT-2026-001",
        "RPT-2026-003",
    ]

    by_id = filter_and_sort_reports(
        reports=reports,
        search_query="",
        decisions=[],
        severities=[],
        sort_by="Report ID",
    )
    assert by_id[0]["report_id"] == "RPT-2026-001"


def test_markdown_escaping_and_json_exporters() -> None:
    """Verify Markdown export escapes <, >, & and JSON exports serialize cleanly."""
    reports = load_mock_reports()

    malicious_report = {
        **reports[0],
        "incident_summary": "Detected <script>alert('xss')</script> & SQLi",
        "analyst_notes": "Checked flow 10.0.0.1 -> 10.0.0.2 & <img src=x>",
        "actions_taken": ["Blocked <bad-host> & notified SOC"],
    }
    md_text = build_report_markdown(malicious_report)
    assert "<script>" not in md_text
    assert "&lt;script&gt;alert('xss')&lt;/script&gt; &amp; SQLi" in md_text
    assert "10.0.0.1 -&gt; 10.0.0.2 &amp; &lt;img src=x&gt;" in md_text
    assert "- Blocked &lt;bad-host&gt; &amp; notified SOC" in md_text

    benign_report = {**reports[4], "actions_taken": []}
    benign_md = build_report_markdown(benign_report)
    assert "No MITRE ATT&CK Mapping (Benign / No Threat Pattern)" in benign_md
    assert "No actions recorded." in benign_md

    single_parsed = json.loads(build_report_json(reports[0]))
    assert single_parsed == reports[0]

    bundle_parsed = json.loads(build_reports_bundle_json(reports))
    assert len(bundle_parsed) == 5
    assert bundle_parsed[0]["report_id"] == "RPT-2026-001"
