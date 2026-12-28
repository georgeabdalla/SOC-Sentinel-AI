"""Read-only mock data loader, record normalization, and session-state mutations.

All runtime modifications stay strictly inside ``st.session_state``.
JSON source files under ``data/`` are never overwritten.
"""

from __future__ import annotations

import json
import math
import re
from collections.abc import Iterable, Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path

import pandas as pd
import streamlit as st

from components.constants import (
    ALLOWED_PROTOCOLS,
    CANONICAL_SEVERITIES,
    CANONICAL_STATUSES,
    DEFAULT_ANALYST_NAME,
    DEFAULT_FLOW_FEATURES,
    PORT_MAX,
    PORT_MIN,
    VALID_DECISIONS,
)
from components.formatting import UTC_ISO_FMT, escape_markdown, safe_confidence
from components.state import (
    ALERTS_KEY,
    REPORTS_KEY,
    SELECTED_ALERT_ID_KEY,
    clear_imported_csv_files,
    clear_load_errors,
    get_alerts,
    get_reports,
    get_selected_report_id,
    pop_load_errors,
    queue_load_error,
    select_alert,
    select_report,
    set_alerts,
    set_queue_page,
    set_reports,
)
from components.types import (
    Alert,
    AlertCounts,
    FlowFeatures,
    MitreMapping,
    Report,
)

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = PROJECT_ROOT / "data"
MOCK_ALERTS_PATH = DATA_DIR / "mock_alerts.json"
MOCK_REPORTS_PATH = DATA_DIR / "mock_reports.json"

_REPORT_ID_RE = re.compile(r"^RPT-(\d{4})-(\d+)$")
_BLANK_TOKENS: frozenset[str] = frozenset({"", "nan", "none", "null", "<na>", "nat"})


def _clean_str(value: object, fallback: str = "") -> str:
    """Convert any value into a clean stripped string without ``'nan'`` artifacts."""
    if value is None or isinstance(value, bool):
        return fallback
    if isinstance(value, float) and math.isnan(value):
        return fallback
    text = str(value).strip()
    if text.lower() in _BLANK_TOKENS:
        return fallback
    return text


def _clean_port(value: object, fallback: int = 0) -> int:
    """Coerce a port value to an integer in ``0..65535``."""
    if value is None or isinstance(value, bool):
        return fallback
    if not isinstance(value, (int, float, str)):
        return fallback
    try:
        num = float(value.strip()) if isinstance(value, str) else float(value)
    except (TypeError, ValueError):
        return fallback
    if not math.isfinite(num):
        return fallback
    port = int(round(num))
    if PORT_MIN <= port <= PORT_MAX:
        return port
    return fallback


def _clean_nonneg_int(value: object, fallback: int = 0) -> int:
    """Coerce a numeric metric to a non-negative integer."""
    if value is None or isinstance(value, bool):
        return fallback
    if not isinstance(value, (int, float, str)):
        return fallback
    try:
        num = float(value.strip()) if isinstance(value, str) else float(value)
    except (TypeError, ValueError):
        return fallback
    if not math.isfinite(num) or num < 0:
        return fallback
    return int(round(num))


def _clean_nonneg_float(value: object, fallback: float = 0.0) -> float:
    """Coerce a numeric metric to a non-negative float."""
    if value is None or isinstance(value, bool):
        return fallback
    if not isinstance(value, (int, float, str)):
        return fallback
    try:
        num = float(value.strip()) if isinstance(value, str) else float(value)
    except (TypeError, ValueError):
        return fallback
    if not math.isfinite(num) or num < 0:
        return fallback
    return round(num, 2)


def _clean_timestamp(value: object) -> str:
    """Normalize a timestamp into UTC ISO-8601 ``YYYY-MM-DDTHH:MM:SSZ`` or ``''``."""
    text = _clean_str(value, "")
    if not text:
        return ""
    parsed = pd.to_datetime(text, utc=True, errors="coerce")
    if pd.isna(parsed):
        return ""
    return parsed.strftime(UTC_ISO_FMT)


def _clean_protocol(value: object, fallback: str = "TCP") -> str:
    """Normalize a network protocol to one of ``ALLOWED_PROTOCOLS``."""
    proto = _clean_str(value, "").upper()
    return proto if proto in ALLOWED_PROTOCOLS else fallback


def normalize_alert(raw: Mapping[str, object]) -> Alert:
    """Return a defensively normalized ``Alert`` matching the canonical schema."""
    if not isinstance(raw, Mapping):
        raise TypeError(f"Expected alert mapping, got {type(raw).__name__}")

    raw_ff = raw.get("flow_features")
    ff_map: Mapping[str, object] = raw_ff if isinstance(raw_ff, Mapping) else {}

    flow_features: FlowFeatures = {
        "flow_duration_ms": _clean_nonneg_int(
            ff_map.get("flow_duration_ms"),
            DEFAULT_FLOW_FEATURES["flow_duration_ms"],
        ),
        "total_fwd_packets": _clean_nonneg_int(
            ff_map.get("total_fwd_packets"),
            DEFAULT_FLOW_FEATURES["total_fwd_packets"],
        ),
        "total_bwd_packets": _clean_nonneg_int(
            ff_map.get("total_bwd_packets"),
            DEFAULT_FLOW_FEATURES["total_bwd_packets"],
        ),
        "flow_bytes_per_sec": _clean_nonneg_float(
            ff_map.get("flow_bytes_per_sec"),
            DEFAULT_FLOW_FEATURES["flow_bytes_per_sec"],
        ),
        "flow_packets_per_sec": _clean_nonneg_float(
            ff_map.get("flow_packets_per_sec"),
            DEFAULT_FLOW_FEATURES["flow_packets_per_sec"],
        ),
        "syn_flag_count": _clean_nonneg_int(
            ff_map.get("syn_flag_count"),
            DEFAULT_FLOW_FEATURES["syn_flag_count"],
        ),
        "ack_flag_count": _clean_nonneg_int(
            ff_map.get("ack_flag_count"),
            DEFAULT_FLOW_FEATURES["ack_flag_count"],
        ),
        "avg_packet_size": _clean_nonneg_float(
            ff_map.get("avg_packet_size"),
            DEFAULT_FLOW_FEATURES["avg_packet_size"],
        ),
    }

    severity_key = _clean_str(raw.get("severity"), "").lower()
    status_key = _clean_str(raw.get("status"), "").lower()

    return {
        "alert_id": _clean_str(raw.get("alert_id"), "ALT-UNKNOWN"),
        "timestamp": _clean_timestamp(raw.get("timestamp")),
        "src_ip": _clean_str(raw.get("src_ip"), "0.0.0.0"),
        "dst_ip": _clean_str(raw.get("dst_ip"), "0.0.0.0"),
        "src_port": _clean_port(raw.get("src_port"), 0),
        "dst_port": _clean_port(raw.get("dst_port"), 0),
        "protocol": _clean_protocol(raw.get("protocol"), "TCP"),
        "flow_features": flow_features,
        "predicted_label": _clean_str(raw.get("predicted_label"), "Unknown"),
        "confidence": round(safe_confidence(raw.get("confidence"), 0.0), 2),
        "severity": CANONICAL_SEVERITIES.get(severity_key, "Low"),
        "summary": _clean_str(raw.get("summary"), ""),
        "mitre_tactic": _clean_str(raw.get("mitre_tactic"), "N/A"),
        "mitre_technique_id": _clean_str(raw.get("mitre_technique_id"), "N/A"),
        "mitre_technique_name": _clean_str(raw.get("mitre_technique_name"), "N/A"),
        "recommended_action": _clean_str(raw.get("recommended_action"), ""),
        "status": CANONICAL_STATUSES.get(status_key, "Pending"),
    }


def normalize_report(raw: Mapping[str, object]) -> Report:
    """Return a defensively normalized ``Report`` matching the canonical schema."""
    if not isinstance(raw, Mapping):
        raise TypeError(f"Expected report mapping, got {type(raw).__name__}")

    raw_mitre = raw.get("mitre_mapping")
    mitre_src: Mapping[str, object] = (
        raw_mitre if isinstance(raw_mitre, Mapping) else {}
    )
    mitre_mapping: MitreMapping = {
        "tactic": _clean_str(mitre_src.get("tactic"), "N/A"),
        "technique_id": _clean_str(mitre_src.get("technique_id"), "N/A"),
        "technique_name": _clean_str(mitre_src.get("technique_name"), "N/A"),
    }

    raw_actions = raw.get("actions_taken")
    actions_taken: list[str] = []
    if isinstance(raw_actions, (list, tuple)):
        for item in raw_actions:
            cleaned = _clean_str(item, "")
            if cleaned:
                actions_taken.append(cleaned)
    elif isinstance(raw_actions, str):
        for line in raw_actions.splitlines():
            cleaned = _clean_str(line, "")
            if cleaned:
                actions_taken.append(cleaned)

    severity_key = _clean_str(raw.get("severity"), "").lower()
    decision_raw = _clean_str(raw.get("decision"), "").lower()
    mapped_decision = CANONICAL_STATUSES.get(decision_raw, "Confirmed")
    decision = mapped_decision if mapped_decision in VALID_DECISIONS else "Confirmed"

    return {
        "report_id": _clean_str(raw.get("report_id"), "RPT-UNKNOWN"),
        "alert_id": _clean_str(raw.get("alert_id"), "ALT-UNKNOWN"),
        "reviewed_at": _clean_timestamp(raw.get("reviewed_at")),
        "analyst_name": _clean_str(raw.get("analyst_name"), DEFAULT_ANALYST_NAME),
        "predicted_label": _clean_str(raw.get("predicted_label"), "Unknown"),
        "confidence": round(safe_confidence(raw.get("confidence"), 0.0), 2),
        "severity": CANONICAL_SEVERITIES.get(severity_key, "Low"),
        "src_ip": _clean_str(raw.get("src_ip"), "0.0.0.0"),
        "dst_ip": _clean_str(raw.get("dst_ip"), "0.0.0.0"),
        "dst_port": _clean_port(raw.get("dst_port"), 0),
        "protocol": _clean_protocol(raw.get("protocol"), "TCP"),
        "mitre_mapping": mitre_mapping,
        "decision": decision,
        "incident_summary": _clean_str(raw.get("incident_summary"), ""),
        "analyst_notes": _clean_str(raw.get("analyst_notes"), ""),
        "actions_taken": actions_taken,
        "validation_status": _clean_str(raw.get("validation_status"), "validated"),
    }


def _load_json_list(
    path: Path,
    *,
    dataset_label: str = "mock data",
    persist_error: bool = False,
) -> list[dict[str, object]]:
    """Safely load a JSON array of dict records from disk without crashing."""
    safe_label = escape_markdown(dataset_label)
    safe_name = escape_markdown(path.name)
    err_msg: str | None = None

    try:
        with path.open("r", encoding="utf-8") as handle:
            data = json.load(handle)

        if not isinstance(data, list):
            raise ValueError("Top-level JSON structure must be an array.")
    except FileNotFoundError:
        err_msg = f"Could not find {safe_label} file '{safe_name}'."
    except json.JSONDecodeError:
        err_msg = (
            f"Could not parse {safe_label} file '{safe_name}' "
            "due to invalid JSON syntax."
        )
    except ValueError:
        err_msg = (
            f"Invalid structure in '{safe_name}': "
            f"expected a JSON array of {safe_label} records."
        )
    except OSError:
        err_msg = f"Unable to read {safe_label} file '{safe_name}' from disk."

    if err_msg is not None:
        st.error(err_msg)
        if persist_error:
            queue_load_error(err_msg)
        return []

    return [item for item in data if isinstance(item, dict)]


def load_mock_alerts(
    path: Path | None = None,
    *,
    persist_error: bool = False,
) -> list[Alert]:
    """Return normalized alert copies from ``data/mock_alerts.json``."""
    target = path if path is not None else MOCK_ALERTS_PATH
    records = _load_json_list(
        target, dataset_label="mock alerts", persist_error=persist_error
    )
    return [normalize_alert(record) for record in records]


def load_mock_reports(
    path: Path | None = None,
    *,
    persist_error: bool = False,
) -> list[Report]:
    """Return normalized report copies from ``data/mock_reports.json``."""
    target = path if path is not None else MOCK_REPORTS_PATH
    records = _load_json_list(
        target, dataset_label="mock reports", persist_error=persist_error
    )
    return [normalize_report(record) for record in records]


def _default_selected_alert_id(alerts: Sequence[Alert]) -> str | None:
    """Return the first alert with status ``Pending``, or fall back to the first alert."""
    valid_alerts = [a for a in alerts if isinstance(a, dict)]
    for alert in valid_alerts:
        if str(alert.get("status", "")).strip() == "Pending":
            return str(alert["alert_id"]) if alert.get("alert_id") else None
    if valid_alerts and valid_alerts[0].get("alert_id"):
        return str(valid_alerts[0]["alert_id"])
    return None


def _newest_report_id(reports: Sequence[Report]) -> str | None:
    """Return the ``report_id`` with the most recent ``reviewed_at`` timestamp."""
    valid_reports = [r for r in reports if isinstance(r, dict) and r.get("report_id")]
    if not valid_reports:
        return None
    best = max(
        valid_reports,
        key=lambda r: (str(r.get("reviewed_at", "")), str(r.get("report_id", ""))),
    )
    return str(best["report_id"])


def init_session_state() -> None:
    """Idempotently initialize and normalize required session-state keys.

    Called primarily in ``app.py`` before navigation and retained as a fast,
    idempotent guard at the entry of each page module so pages can also run
    standalone in headless tests without uninitialized state.
    """
    for queued_err in pop_load_errors():
        st.error(queued_err)

    if ALERTS_KEY not in st.session_state or not isinstance(
        st.session_state.get(ALERTS_KEY), list
    ):
        set_alerts(load_mock_alerts())
    else:
        set_alerts(
            [
                normalize_alert(item)
                for item in st.session_state[ALERTS_KEY]
                if isinstance(item, Mapping)
            ]
        )

    if REPORTS_KEY not in st.session_state or not isinstance(
        st.session_state.get(REPORTS_KEY), list
    ):
        set_reports(load_mock_reports())
    else:
        set_reports(
            [
                normalize_report(item)
                for item in st.session_state[REPORTS_KEY]
                if isinstance(item, Mapping)
            ]
        )

    alerts = get_alerts()
    if SELECTED_ALERT_ID_KEY not in st.session_state:
        select_alert(_default_selected_alert_id(alerts))

    reports = get_reports()
    valid_report_ids = {str(r.get("report_id", "")) for r in reports}
    current_report_id = get_selected_report_id()
    if not current_report_id or current_report_id not in valid_report_ids:
        select_report(_newest_report_id(reports))


def reset_demo_data() -> None:
    """Reload fresh normalized copies of mock alerts and reports into session state."""
    clear_load_errors()
    clear_imported_csv_files()
    set_queue_page(1)
    alerts = load_mock_alerts(persist_error=True)
    reports = load_mock_reports(persist_error=True)
    set_alerts(alerts)
    set_reports(reports)
    select_alert(_default_selected_alert_id(alerts))
    select_report(_newest_report_id(reports))


def add_alerts(alerts_list: Iterable[Mapping[str, object]]) -> list[Alert]:
    """Normalize and append new alerts to session state, rejecting duplicate IDs."""
    current_alerts = list(get_alerts())
    existing_ids = {
        str(alert.get("alert_id", "")).strip()
        for alert in current_alerts
        if isinstance(alert, Mapping) and str(alert.get("alert_id", "")).strip()
    }

    added: list[Alert] = []
    for raw_item in alerts_list:
        if not isinstance(raw_item, Mapping):
            continue
        normalized = normalize_alert(raw_item)
        alert_id = normalized["alert_id"]
        if alert_id in existing_ids:
            raise ValueError(
                f"Duplicate alert_id '{alert_id}' already exists in session state."
            )
        existing_ids.add(alert_id)
        current_alerts.append(normalized)
        added.append(normalized)

    set_alerts(current_alerts)
    if st.session_state.get(SELECTED_ALERT_ID_KEY) is None and current_alerts:
        select_alert(_default_selected_alert_id(current_alerts))
    return added


def get_alert_counts() -> AlertCounts:
    """Compute live alert workflow and severity counters from session state."""
    alerts = get_alerts()

    pending = 0
    critical_high = 0
    confirmed = 0
    false_positive = 0
    escalated = 0

    for alert in alerts:
        if not isinstance(alert, Mapping):
            continue
        status = str(alert.get("status", "")).strip().lower()
        severity = str(alert.get("severity", "")).strip().lower()

        if status in {"pending", "under review"}:
            pending += 1
        elif status in {"confirmed", "approved"}:
            confirmed += 1
        elif status == "false positive":
            false_positive += 1
        elif status == "escalated":
            escalated += 1

        if severity in {"critical", "high"}:
            critical_high += 1

    return {
        "total": len(alerts),
        "pending": pending,
        "critical_high": critical_high,
        "confirmed": confirmed,
        "false_positive": false_positive,
        "escalated": escalated,
    }


def get_alert_by_id(alert_id: str | None) -> Alert | None:
    """Look up a single alert record in session state by ``alert_id``."""
    if not alert_id:
        return None
    for alert in get_alerts():
        if isinstance(alert, dict) and alert.get("alert_id") == alert_id:
            return alert
    return None


def get_report_by_alert_id(alert_id: str | None) -> Report | None:
    """Look up an existing investigation report in session state by ``alert_id``."""
    if not alert_id:
        return None
    for report in get_reports():
        if isinstance(report, dict) and report.get("alert_id") == alert_id:
            return report
    return None


def _next_report_id(
    reports: Sequence[Mapping[str, object]],
    year: int | None = None,
) -> str:
    """Compute the next sequential ``RPT-YYYY-NNN`` identifier dynamically."""
    target_year = year if year is not None else datetime.now(UTC).year
    existing_ids = {
        str(r.get("report_id", "")).strip() for r in reports if isinstance(r, Mapping)
    }
    max_num = 0
    for report_id in existing_ids:
        match = _REPORT_ID_RE.match(report_id)
        if match and int(match.group(1)) == target_year:
            max_num = max(max_num, int(match.group(2)))

    next_num = max_num + 1
    candidate = f"RPT-{target_year}-{next_num:03d}"
    while candidate in existing_ids:
        next_num += 1
        candidate = f"RPT-{target_year}-{next_num:03d}"
    return candidate


def save_hitl_decision(
    alert_id: str,
    decision: str,
    analyst_name: str,
    analyst_notes: str,
    actions_taken: list[str],
) -> Report:
    """Persist an analyst HITL decision strictly in ``st.session_state``.

    Updates the matching alert's ``status`` in place and creates or updates the
    corresponding report matching the exact ``data/mock_reports.json`` schema.
    """
    if decision not in VALID_DECISIONS:
        valid_str = ", ".join(sorted(VALID_DECISIONS))
        raise ValueError(
            f"Unsupported HITL decision '{decision}'; expected one of: {valid_str}."
        )

    cleaned_notes = analyst_notes.strip()
    if not cleaned_notes:
        raise ValueError("Analyst Notes cannot be empty.")

    alert = get_alert_by_id(alert_id)
    if alert is None:
        raise KeyError(f"Alert '{alert_id}' was not found in session state.")

    alert["status"] = decision

    reports = get_reports()
    if REPORTS_KEY not in st.session_state or not isinstance(
        st.session_state.get(REPORTS_KEY), list
    ):
        set_reports(reports)

    existing_report = get_report_by_alert_id(alert_id)
    report_id = (
        str(existing_report["report_id"])
        if existing_report is not None
        else _next_report_id(reports)
    )
    reviewed_at = datetime.now(UTC).strftime(UTC_ISO_FMT)

    report_payload = normalize_report(
        {
            "report_id": report_id,
            "alert_id": alert_id,
            "reviewed_at": reviewed_at,
            "analyst_name": analyst_name.strip() or DEFAULT_ANALYST_NAME,
            "predicted_label": alert.get("predicted_label", "Unknown"),
            "confidence": safe_confidence(alert.get("confidence"), 0.0),
            "severity": alert.get("severity", "Low"),
            "src_ip": alert.get("src_ip", "0.0.0.0"),
            "dst_ip": alert.get("dst_ip", "0.0.0.0"),
            "dst_port": alert.get("dst_port", 0),
            "protocol": alert.get("protocol", "TCP"),
            "mitre_mapping": {
                "tactic": str(alert.get("mitre_tactic", "N/A")),
                "technique_id": str(alert.get("mitre_technique_id", "N/A")),
                "technique_name": str(alert.get("mitre_technique_name", "N/A")),
            },
            "decision": decision,
            "incident_summary": str(alert.get("summary", "")),
            "analyst_notes": cleaned_notes,
            "actions_taken": [item.strip() for item in actions_taken if item.strip()],
            "validation_status": "validated",
        }
    )

    if existing_report is not None:
        existing_report.clear()
        existing_report.update(report_payload)
        saved_report = existing_report
    else:
        reports.append(report_payload)
        set_reports(reports)
        saved_report = report_payload

    select_report(report_id)
    return saved_report
