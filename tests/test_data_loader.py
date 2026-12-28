"""Unit tests for data loading, normalization, and session-state mutations."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import streamlit as st

from components.constants import DEFAULT_ANALYST_NAME
from components.data_loader import (
    add_alerts,
    get_alert_by_id,
    get_alert_counts,
    get_report_by_alert_id,
    init_session_state,
    load_mock_alerts,
    load_mock_reports,
    normalize_alert,
    normalize_report,
    reset_demo_data,
    save_hitl_decision,
)


def test_load_baseline_mock_datasets_and_counts() -> None:
    """Verify baseline 18 alerts, 5 reports, and exact workflow/severity counts."""
    alerts = load_mock_alerts()
    reports = load_mock_reports()

    assert len(alerts) == 18
    assert len(reports) == 5

    init_session_state()
    counts = get_alert_counts()
    assert counts == {
        "total": 18,
        "pending": 13,
        "critical_high": 11,
        "confirmed": 2,
        "false_positive": 2,
        "escalated": 1,
    }
    assert st.session_state["selected_alert_id"] == "ALT-2026-003"
    assert st.session_state["selected_report_id"] == "RPT-2026-005"


def test_missing_malformed_and_non_dict_json_handled_gracefully(
    tmp_path: Path,
) -> None:
    """Verify missing files, broken JSON, non-list roots, and non-dict items do not crash."""
    missing_file = tmp_path / "missing.json"
    assert load_mock_alerts(missing_file) == []

    malformed_file = tmp_path / "malformed.json"
    malformed_file.write_text("{invalid json", encoding="utf-8")
    assert load_mock_alerts(malformed_file) == []

    wrong_root_file = tmp_path / "object_root.json"
    wrong_root_file.write_text(json.dumps({"records": []}), encoding="utf-8")
    assert load_mock_reports(wrong_root_file) == []

    baseline_alert = load_mock_alerts()[0]
    mixed_file = tmp_path / "mixed_items.json"
    mixed_file.write_text(
        json.dumps([123, "bad-entry", None, ["nested"], baseline_alert]),
        encoding="utf-8",
    )
    loaded = load_mock_alerts(mixed_file)
    assert len(loaded) == 1
    assert loaded[0]["alert_id"] == baseline_alert["alert_id"]


def test_normalize_alert_handles_malformed_fields() -> None:
    """Verify normalize_alert coerces dirty confidence, ports, severity, and timestamps."""
    normalized = normalize_alert(
        {
            "alert_id": "  ALT-2026-900  ",
            "timestamp": "not-a-valid-date",
            "src_ip": "nan",
            "dst_ip": "10.0.0.5",
            "src_port": "invalid",
            "dst_port": 99999,
            "protocol": "sctp",
            "flow_features": "not-a-dict",
            "predicted_label": "NAN",
            "confidence": "n/a",
            "severity": "unknown-tier",
            "summary": None,
            "mitre_tactic": "",
            "mitre_technique_id": float("nan"),
            "mitre_technique_name": "null",
            "recommended_action": "Isolate host",
            "status": "under review",
        }
    )

    assert normalized["alert_id"] == "ALT-2026-900"
    assert normalized["timestamp"] == ""
    assert normalized["src_ip"] == "0.0.0.0"
    assert normalized["dst_ip"] == "10.0.0.5"
    assert normalized["src_port"] == 0
    assert normalized["dst_port"] == 0
    assert normalized["protocol"] == "TCP"
    assert normalized["predicted_label"] == "Unknown"
    assert normalized["confidence"] == 0.0
    assert normalized["severity"] == "Low"
    assert normalized["status"] == "Pending"
    assert normalized["mitre_tactic"] == "N/A"
    assert normalized["mitre_technique_id"] == "N/A"
    assert normalized["mitre_technique_name"] == "N/A"
    assert normalized["flow_features"]["flow_duration_ms"] == 0

    with pytest.raises(TypeError):
        normalize_alert("not-a-mapping")  # type: ignore[arg-type]


def test_normalize_report_handles_malformed_fields() -> None:
    """Verify normalize_report sanitizes confidence, decisions, MITRE, and action lists."""
    normalized = normalize_report(
        {
            "report_id": "RPT-2026-900",
            "alert_id": "ALT-2026-900",
            "reviewed_at": "2026-12-25 08:30:00Z",
            "analyst_name": "   ",
            "predicted_label": "DDoS",
            "confidence": "n/a",
            "severity": "CRITICAL",
            "src_ip": "198.51.100.10",
            "dst_ip": "10.0.10.15",
            "dst_port": -20,
            "protocol": "udp",
            "mitre_mapping": None,
            "decision": "approved",
            "incident_summary": "Flood checked",
            "analyst_notes": "Verified counters",
            "actions_taken": "Blocked IP\n\n  Notified NetOps  \n",
            "validation_status": "",
        }
    )

    assert normalized["reviewed_at"] == "2026-12-25T08:30:00Z"
    assert normalized["analyst_name"] == DEFAULT_ANALYST_NAME
    assert normalized["confidence"] == 0.0
    assert normalized["severity"] == "Critical"
    assert normalized["dst_port"] == 0
    assert normalized["protocol"] == "UDP"
    assert normalized["decision"] == "Confirmed"
    assert normalized["mitre_mapping"] == {
        "tactic": "N/A",
        "technique_id": "N/A",
        "technique_name": "N/A",
    }
    assert normalized["actions_taken"] == ["Blocked IP", "Notified NetOps"]
    assert normalized["validation_status"] == "validated"

    with pytest.raises(TypeError):
        normalize_report(["not-a-mapping"])  # type: ignore[arg-type]


def test_add_alerts_appends_unique_and_rejects_duplicates() -> None:
    """Verify add_alerts normalizes valid records and raises ValueError on duplicate IDs."""
    init_session_state()

    added = add_alerts(
        [
            {
                "alert_id": "ALT-2026-777",
                "src_ip": "198.51.100.77",
                "dst_ip": "10.0.10.15",
                "src_port": 51234,
                "dst_port": 443,
                "protocol": "TCP",
                "predicted_label": "DDoS",
                "confidence": 91.2,
                "severity": "High",
                "status": "Pending",
            }
        ]
    )
    assert len(added) == 1
    assert get_alert_by_id("ALT-2026-777") is not None
    assert len(st.session_state["alerts"]) == 19

    with pytest.raises(ValueError, match="Duplicate alert_id 'ALT-2026-001'"):
        add_alerts([{"alert_id": "ALT-2026-001"}])

    assert len(st.session_state["alerts"]) == 19


def test_save_hitl_decision_create_update_and_errors() -> None:
    """Verify save_hitl_decision creates/updates reports and raises KeyError/ValueError."""
    init_session_state()

    created = save_hitl_decision(
        alert_id="ALT-2026-003",
        decision="Confirmed",
        analyst_name="  ",
        analyst_notes="Confirmed cache-busting GET flood in WAF logs.",
        actions_taken=["Throttled IP", "  ", "Alerted Tier 2"],
    )
    assert created["decision"] == "Confirmed"
    assert created["analyst_name"] == DEFAULT_ANALYST_NAME
    assert created["actions_taken"] == ["Throttled IP", "Alerted Tier 2"]
    assert created["validation_status"] == "validated"
    assert len(st.session_state["reports"]) == 6

    updated_alert = get_alert_by_id("ALT-2026-003")
    assert updated_alert is not None
    assert updated_alert["status"] == "Confirmed"

    # Updating an already-reviewed alert modifies its report in place
    updated = save_hitl_decision(
        alert_id="ALT-2026-001",
        decision="Escalated",
        analyst_name="Senior Analyst",
        analyst_notes="Re-opened for upstream ISP correlation.",
        actions_taken=["Escalated to NetOps"],
    )
    assert updated["report_id"] == "RPT-2026-001"
    assert updated["decision"] == "Escalated"
    assert len(st.session_state["reports"]) == 6
    assert get_report_by_alert_id("ALT-2026-001") == updated

    with pytest.raises(KeyError, match="ALT-DOES-NOT-EXIST"):
        save_hitl_decision(
            alert_id="ALT-DOES-NOT-EXIST",
            decision="Confirmed",
            analyst_name=DEFAULT_ANALYST_NAME,
            analyst_notes="Valid notes",
            actions_taken=[],
        )

    with pytest.raises(ValueError, match="Unsupported HITL decision"):
        save_hitl_decision(
            alert_id="ALT-2026-003",
            decision="Ignored",
            analyst_name=DEFAULT_ANALYST_NAME,
            analyst_notes="Valid notes",
            actions_taken=[],
        )

    with pytest.raises(ValueError, match="Analyst Notes cannot be empty"):
        save_hitl_decision(
            alert_id="ALT-2026-003",
            decision="Confirmed",
            analyst_name=DEFAULT_ANALYST_NAME,
            analyst_notes="   ",
            actions_taken=[],
        )

    reset_demo_data()
    assert len(st.session_state["alerts"]) == 18
    assert len(st.session_state["reports"]) == 5
