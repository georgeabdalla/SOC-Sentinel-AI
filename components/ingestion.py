"""Synthetic test alert generation and strict CSV flow ingestion."""

from __future__ import annotations

import ipaddress
import math
import re
from collections.abc import Iterable, Mapping, Sequence
from datetime import UTC, datetime
from typing import BinaryIO, TextIO

import pandas as pd
from streamlit.typing import UploadedFile

from components.constants import (
    ALLOWED_PROTOCOLS,
    CANONICAL_STATUSES,
    CONFIDENCE_MAX,
    CONFIDENCE_MIN,
    DEFAULT_EPHEMERAL_SRC_PORT,
    MAX_CSV_UPLOAD_ROWS,
    PORT_MAX,
    PORT_MIN,
    STRICT_SEVERITY_MAP,
)
from components.data_loader import normalize_alert
from components.formatting import UTC_ISO_FMT
from components.state import next_test_alert_cursor
from components.types import Alert, FlowFeatures, RejectedRow

REQUIRED_CSV_COLUMNS: list[str] = [
    "src_ip",
    "dst_ip",
    "dst_port",
    "protocol",
    "predicted_label",
    "confidence",
    "severity",
]

_ALERT_ID_RE = re.compile(r"^ALT-(\d{4})-(\d+)$")
_BLANK_CELL_TOKENS: frozenset[str] = frozenset(
    {"", "nan", "none", "null", "<na>", "nat"}
)

_CSV_DEFAULT_FLOW_FEATURES: dict[str, tuple[int | float, bool]] = {
    "flow_duration_ms": (5000, False),
    "total_fwd_packets": (120, False),
    "total_bwd_packets": (85, False),
    "flow_bytes_per_sec": (14200.0, True),
    "flow_packets_per_sec": (41.0, True),
    "syn_flag_count": (12, False),
    "ack_flag_count": (188, False),
    "avg_packet_size": (346.3, True),
}

TEST_ALERT_TEMPLATES: list[dict[str, object]] = [
    {
        "src_ip": "198.51.100.145",
        "dst_ip": "10.0.10.22",
        "src_port": 54108,
        "dst_port": 443,
        "protocol": "TCP",
        "flow_features": {
            "flow_duration_ms": 7420,
            "total_fwd_packets": 92,
            "total_bwd_packets": 118,
            "flow_bytes_per_sec": 54210.8,
            "flow_packets_per_sec": 28.3,
            "syn_flag_count": 4,
            "ack_flag_count": 204,
            "avg_packet_size": 1915.4,
        },
        "predicted_label": "Web Attack - SQL Injection",
        "confidence": 95.4,
        "severity": "Critical",
        "summary": (
            "Burst HTTPS POST requests targeting login and search endpoints on "
            "10.0.10.22:443 with elevated SQL syntax anomaly indicators."
        ),
        "mitre_tactic": "Initial Access",
        "mitre_technique_id": "T1190",
        "mitre_technique_name": "Exploit Public-Facing Application",
        "recommended_action": (
            "Block 198.51.100.145 at WAF, inspect API query logs for injection "
            "payloads, and correlate with ALT-2026-005."
        ),
    },
    {
        "src_ip": "203.0.113.164",
        "dst_ip": "10.0.10.15",
        "src_port": 61240,
        "dst_port": 80,
        "protocol": "TCP",
        "flow_features": {
            "flow_duration_ms": 11900,
            "total_fwd_packets": 5120,
            "total_bwd_packets": 84,
            "flow_bytes_per_sec": 348220.0,
            "flow_packets_per_sec": 437.3,
            "syn_flag_count": 4980,
            "ack_flag_count": 76,
            "avg_packet_size": 796.2,
        },
        "predicted_label": "DDoS",
        "confidence": 97.6,
        "severity": "Critical",
        "summary": (
            "High-rate SYN flood burst from 203.0.113.164 targeting edge web "
            "server 10.0.10.15:80 with extreme forward-to-backward ratio."
        ),
        "mitre_tactic": "Impact",
        "mitre_technique_id": "T1498",
        "mitre_technique_name": "Network Denial of Service",
        "recommended_action": (
            "Apply edge rate limiting and temporary source IP block, then "
            "monitor socket queue saturation."
        ),
    },
    {
        "src_ip": "192.0.2.178",
        "dst_ip": "10.0.30.14",
        "src_port": 43812,
        "dst_port": 22,
        "protocol": "TCP",
        "flow_features": {
            "flow_duration_ms": 51800,
            "total_fwd_packets": 740,
            "total_bwd_packets": 698,
            "flow_bytes_per_sec": 21940.5,
            "flow_packets_per_sec": 27.8,
            "syn_flag_count": 118,
            "ack_flag_count": 1296,
            "avg_packet_size": 790.1,
        },
        "predicted_label": "SSH-Patator",
        "confidence": 89.2,
        "severity": "High",
        "summary": (
            "Automated SSH password-guessing sequence directed at jump host "
            "10.0.30.14:22 from external source 192.0.2.178."
        ),
        "mitre_tactic": "Credential Access",
        "mitre_technique_id": "T1110.001",
        "mitre_technique_name": "Brute Force: Password Guessing",
        "recommended_action": (
            "Audit auth.log for accepted sessions, block 192.0.2.178, and "
            "verify key-only SSH enforcement."
        ),
    },
    {
        "src_ip": "10.0.40.73",
        "dst_ip": "198.51.100.222",
        "src_port": 52790,
        "dst_port": 8080,
        "protocol": "TCP",
        "flow_features": {
            "flow_duration_ms": 162400,
            "total_fwd_packets": 134,
            "total_bwd_packets": 130,
            "flow_bytes_per_sec": 1720.4,
            "flow_packets_per_sec": 1.6,
            "syn_flag_count": 2,
            "ack_flag_count": 260,
            "avg_packet_size": 1058.7,
        },
        "predicted_label": "Bot",
        "confidence": 81.5,
        "severity": "High",
        "summary": (
            "Periodic outbound beacon flow from internal endpoint 10.0.40.73 "
            "to external host 198.51.100.222:8080 resembling C2 keepalive traffic."
        ),
        "mitre_tactic": "Command and Control",
        "mitre_technique_id": "T1071",
        "mitre_technique_name": "Application Layer Protocol",
        "recommended_action": (
            "Check initiating process on 10.0.40.73, inspect DNS history, and "
            "quarantine host if unauthorized."
        ),
    },
    {
        "src_ip": "192.0.2.231",
        "dst_ip": "10.0.10.5",
        "src_port": 46210,
        "dst_port": 3389,
        "protocol": "TCP",
        "flow_features": {
            "flow_duration_ms": 1840,
            "total_fwd_packets": 298,
            "total_bwd_packets": 14,
            "flow_bytes_per_sec": 9820.3,
            "flow_packets_per_sec": 169.6,
            "syn_flag_count": 295,
            "ack_flag_count": 10,
            "avg_packet_size": 57.9,
        },
        "predicted_label": "PortScan",
        "confidence": 68.4,
        "severity": "Medium",
        "summary": (
            "Short external TCP SYN sweep probing RDP port 3389 on DMZ host "
            "10.0.10.5 with borderline classifier confidence."
        ),
        "mitre_tactic": "Discovery",
        "mitre_technique_id": "T1046",
        "mitre_technique_name": "Network Service Discovery",
        "recommended_action": (
            "Confirm RDP exposure is restricted to VPN and monitor for "
            "follow-on authentication probes."
        ),
    },
    {
        "src_ip": "10.0.40.31",
        "dst_ip": "10.0.10.12",
        "src_port": 51094,
        "dst_port": 443,
        "protocol": "TCP",
        "flow_features": {
            "flow_duration_ms": 5120,
            "total_fwd_packets": 41,
            "total_bwd_packets": 48,
            "flow_bytes_per_sec": 15480.0,
            "flow_packets_per_sec": 17.4,
            "syn_flag_count": 2,
            "ack_flag_count": 87,
            "avg_packet_size": 890.2,
        },
        "predicted_label": "Benign",
        "confidence": 61.9,
        "severity": "Low",
        "summary": (
            "Internal HTTPS transfer flagged with low confidence near benign "
            "boundary for analyst spot verification."
        ),
        "mitre_tactic": "N/A",
        "mitre_technique_id": "N/A",
        "mitre_technique_name": "N/A",
        "recommended_action": (
            "Verify normal user activity and close as false positive if authorized."
        ),
    },
]

SAMPLE_CSV_CONTENT: str = (
    "src_ip,dst_ip,src_port,dst_port,protocol,predicted_label,confidence,severity,"
    "mitre_tactic,mitre_technique_id,mitre_technique_name,summary\n"
    "198.51.100.240,10.0.10.18,54881,443,TCP,DoS Hulk,93.8,High,"
    "Impact,T1499,Endpoint Denial of Service,"
    "Elevated randomized HTTPS GET burst targeting public web tier.\n"
    "203.0.113.55,10.0.30.12,48120,22,TCP,SSH-Patator,76.4,Medium,"
    "Credential Access,T1110.001,Brute Force: Password Guessing,"
    "Moderate-rate SSH login retries detected from external test address.\n"
)


def _extract_cell_text(val: object) -> str | None:
    """Return stripped cell text, or ``None`` if blank, missing, or NaN-like."""
    if val is None or isinstance(val, bool):
        return None
    try:
        if bool(pd.isna(val)):
            return None
    except (TypeError, ValueError):
        pass

    text = str(val).strip()
    if text.lower() in _BLANK_CELL_TOKENS:
        return None
    return text


def next_alert_id(
    alerts: Iterable[Mapping[str, object]],
    year: int | None = None,
    reserved_ids: set[str] | None = None,
) -> str:
    """Compute the next unique sequential ``ALT-YYYY-NNN`` identifier dynamically."""
    target_year = year if year is not None else datetime.now(UTC).year
    existing_ids: set[str] = set(reserved_ids or ())
    max_num = 0
    for alert in alerts:
        if not isinstance(alert, Mapping):
            continue
        aid = str(alert.get("alert_id", "")).strip()
        if not aid:
            continue
        existing_ids.add(aid)
        match = _ALERT_ID_RE.match(aid)
        if match and int(match.group(1)) == target_year:
            max_num = max(max_num, int(match.group(2)))

    for rid in existing_ids:
        match = _ALERT_ID_RE.match(rid)
        if match and int(match.group(1)) == target_year:
            max_num = max(max_num, int(match.group(2)))

    next_num = max_num + 1
    candidate = f"ALT-{target_year}-{next_num:03d}"
    while candidate in existing_ids:
        next_num += 1
        candidate = f"ALT-{target_year}-{next_num:03d}"
    return candidate


def build_synthetic_alert(
    alerts: Sequence[Mapping[str, object]],
    cursor: int | None = None,
) -> Alert:
    """Build the next realistic synthetic alert normalized to the canonical schema."""
    idx = cursor if cursor is not None else next_test_alert_cursor()
    template = TEST_ALERT_TEMPLATES[idx % len(TEST_ALERT_TEMPLATES)]
    raw_ff = template.get("flow_features")
    ff_copy = {**raw_ff} if isinstance(raw_ff, Mapping) else {}
    now_utc = datetime.now(UTC).strftime(UTC_ISO_FMT)

    return normalize_alert(
        {
            "alert_id": next_alert_id(alerts),
            "timestamp": now_utc,
            "src_ip": template["src_ip"],
            "dst_ip": template["dst_ip"],
            "src_port": template["src_port"],
            "dst_port": template["dst_port"],
            "protocol": template["protocol"],
            "flow_features": ff_copy,
            "predicted_label": template["predicted_label"],
            "confidence": template["confidence"],
            "severity": template["severity"],
            "summary": template["summary"],
            "mitre_tactic": template["mitre_tactic"],
            "mitre_technique_id": template["mitre_technique_id"],
            "mitre_technique_name": template["mitre_technique_name"],
            "recommended_action": template["recommended_action"],
            "status": "Pending",
        }
    )


def read_uploaded_csv(
    source: UploadedFile | BinaryIO | TextIO,
) -> tuple[pd.DataFrame | None, str | None]:
    """Read an uploaded CSV stream safely and return user-friendly parse errors."""
    try:
        if hasattr(source, "seek"):
            source.seek(0)
        raw_df = pd.read_csv(source, dtype=str, keep_default_na=False)
        raw_df.columns = [str(col).strip().lower() for col in raw_df.columns]
    except pd.errors.EmptyDataError:
        return (
            None,
            "The uploaded CSV file is empty or contains no column headers.",
        )
    except pd.errors.ParserError:
        return (
            None,
            "Could not parse the uploaded CSV file. Verify comma delimiters "
            "and quoted text fields.",
        )
    except UnicodeDecodeError:
        return (
            None,
            "The uploaded CSV file could not be decoded. Save the file as "
            "UTF-8 text and try again.",
        )
    except (ValueError, OSError):
        return (
            None,
            "Unable to read the uploaded CSV file. Verify the file format "
            "and try again.",
        )

    return raw_df, None


def cap_csv_dataframe(
    df: pd.DataFrame,
    max_rows: int = MAX_CSV_UPLOAD_ROWS,
) -> tuple[pd.DataFrame, int]:
    """Cap a CSV DataFrame at ``max_rows`` and return ``(capped_df, dropped_count)``."""
    total_rows = len(df)
    if total_rows <= max_rows:
        return df, 0
    return df.iloc[:max_rows].copy(), total_rows - max_rows


def validate_csv_columns(df: pd.DataFrame) -> list[str]:
    """Return any required column names missing from ``df``."""
    present = {str(col).strip().lower() for col in df.columns}
    return [col for col in REQUIRED_CSV_COLUMNS if col not in present]


def _validate_port_value(
    raw_val: object,
    field_name: str,
    *,
    required: bool,
    default_port: int = DEFAULT_EPHEMERAL_SRC_PORT,
) -> tuple[int | None, str | None]:
    """Validate that a CSV port value is an integer within ``0–65535``."""
    text = _extract_cell_text(raw_val)
    if text is None:
        if required:
            return None, f"Missing required '{field_name}'"
        return default_port, None

    try:
        num = float(text)
    except ValueError:
        return None, f"Invalid {field_name} '{text}' (must be an integer 0–65535)"

    if not math.isfinite(num) or not num.is_integer():
        return None, f"Invalid {field_name} '{text}' (must be an integer 0–65535)"

    port = int(num)
    if not (PORT_MIN <= port <= PORT_MAX):
        return None, f"Port out of range for {field_name}: {port} (must be 0–65535)"

    return port, None


def _validate_ip_value(
    raw_val: object,
    field_name: str,
) -> tuple[str | None, str | None]:
    """Validate that a CSV IP address parses cleanly via ``ipaddress.ip_address``."""
    text = _extract_cell_text(raw_val)
    if text is None:
        return None, f"Missing required '{field_name}'"
    try:
        canonical_ip = str(ipaddress.ip_address(text))
    except ValueError:
        return None, f"Invalid IP address for {field_name}: '{text}'"
    return canonical_ip, None


def _validate_confidence_value(raw_val: object) -> tuple[float | None, str | None]:
    """Validate that a CSV confidence value is a finite number in ``0–100``."""
    text = _extract_cell_text(raw_val)
    if text is None:
        return None, "Missing required 'confidence'"

    cleaned = text[:-1].strip() if text.endswith("%") else text
    try:
        num = float(cleaned)
    except ValueError:
        return None, f"Invalid confidence '{text}' (must be numeric 0–100)"

    if not math.isfinite(num) or not (CONFIDENCE_MIN <= num <= CONFIDENCE_MAX):
        return None, f"Confidence out of range: '{text}' (must be 0–100)"

    return round(num, 1), None


def _parse_optional_flow_features(
    row: Mapping[str, object],
) -> tuple[FlowFeatures, list[str]]:
    """Parse optional CSV flow feature columns or populate clean defaults."""
    parsed_values: dict[str, int | float] = {}
    errors: list[str] = []

    for key, (default_val, is_float) in _CSV_DEFAULT_FLOW_FEATURES.items():
        text = _extract_cell_text(row.get(key))
        if text is None:
            parsed_values[key] = default_val
            continue

        try:
            num = float(text)
        except ValueError:
            errors.append(f"Invalid {key} '{text}' (must be numeric >= 0)")
            continue

        if not math.isfinite(num) or num < 0:
            errors.append(f"Invalid {key} '{text}' (must be >= 0)")
            continue

        if is_float:
            parsed_values[key] = round(num, 1)
        else:
            if not num.is_integer():
                errors.append(f"Invalid {key} '{text}' (must be an integer >= 0)")
                continue
            parsed_values[key] = int(num)

    features: FlowFeatures = {
        "flow_duration_ms": int(parsed_values.get("flow_duration_ms", 5000)),
        "total_fwd_packets": int(parsed_values.get("total_fwd_packets", 120)),
        "total_bwd_packets": int(parsed_values.get("total_bwd_packets", 85)),
        "flow_bytes_per_sec": float(parsed_values.get("flow_bytes_per_sec", 14200.0)),
        "flow_packets_per_sec": float(parsed_values.get("flow_packets_per_sec", 41.0)),
        "syn_flag_count": int(parsed_values.get("syn_flag_count", 12)),
        "ack_flag_count": int(parsed_values.get("ack_flag_count", 188)),
        "avg_packet_size": float(parsed_values.get("avg_packet_size", 346.3)),
    }
    return features, errors


def parse_csv_alerts(
    df: pd.DataFrame,
    existing_alerts: Sequence[Mapping[str, object]],
    *,
    max_rows: int = MAX_CSV_UPLOAD_ROWS,
) -> tuple[list[Alert], list[RejectedRow]]:
    """Strictly validate up to ``max_rows`` CSV rows and return valid/rejected sets."""
    capped_df, _ = cap_csv_dataframe(df, max_rows=max_rows)
    normalized_df = capped_df.copy()
    normalized_df.columns = [str(col).strip().lower() for col in normalized_df.columns]

    missing_cols = validate_csv_columns(normalized_df)
    if missing_cols:
        raise ValueError("Missing required CSV columns: " + ", ".join(missing_cols))

    existing_ids: set[str] = {
        str(alert.get("alert_id", "")).strip()
        for alert in existing_alerts
        if isinstance(alert, Mapping) and str(alert.get("alert_id", "")).strip()
    }
    explicit_csv_ids: set[str] = set()
    if "alert_id" in normalized_df.columns:
        for val in normalized_df["alert_id"]:
            extracted = _extract_cell_text(val)
            if extracted:
                explicit_csv_ids.add(extracted)

    seen_ids: set[str] = set(existing_ids)
    reserved_for_autogen: set[str] = existing_ids | explicit_csv_ids
    working_alerts: list[Mapping[str, object]] = list(existing_alerts)

    valid_alerts: list[Alert] = []
    rejected_rows: list[RejectedRow] = []
    now_iso = datetime.now(UTC).strftime(UTC_ISO_FMT)

    for row_number, (_, series_row) in enumerate(normalized_df.iterrows(), start=1):
        row = series_row.to_dict()
        errors: list[str] = []

        raw_id_text = _extract_cell_text(row.get("alert_id"))
        if raw_id_text is not None and raw_id_text in seen_ids:
            errors.append(f"Duplicate alert_id '{raw_id_text}' already exists")

        src_ip, src_ip_err = _validate_ip_value(row.get("src_ip"), "src_ip")
        if src_ip_err:
            errors.append(src_ip_err)

        dst_ip, dst_ip_err = _validate_ip_value(row.get("dst_ip"), "dst_ip")
        if dst_ip_err:
            errors.append(dst_ip_err)

        src_port, src_port_err = _validate_port_value(
            row.get("src_port"), "src_port", required=False
        )
        if src_port_err:
            errors.append(src_port_err)

        dst_port, dst_port_err = _validate_port_value(
            row.get("dst_port"), "dst_port", required=True
        )
        if dst_port_err:
            errors.append(dst_port_err)

        proto_text = _extract_cell_text(row.get("protocol"))
        protocol: str | None = None
        if proto_text is None:
            errors.append("Missing required 'protocol'")
        else:
            candidate_proto = proto_text.upper()
            if candidate_proto not in ALLOWED_PROTOCOLS:
                allowed_str = ", ".join(ALLOWED_PROTOCOLS)
                errors.append(
                    f"Unsupported protocol '{proto_text}' (allowed: {allowed_str})"
                )
            else:
                protocol = candidate_proto

        predicted_label = _extract_cell_text(row.get("predicted_label"))
        if predicted_label is None:
            errors.append("Missing required 'predicted_label'")

        confidence, conf_err = _validate_confidence_value(row.get("confidence"))
        if conf_err:
            errors.append(conf_err)

        sev_text = _extract_cell_text(row.get("severity"))
        severity: str | None = None
        if sev_text is None:
            errors.append("Missing required 'severity'")
        else:
            severity = STRICT_SEVERITY_MAP.get(sev_text.lower())
            if severity is None:
                errors.append(
                    f"Unknown severity '{sev_text}' "
                    "(allowed: Critical, High, Medium, Low)"
                )

        raw_ts_text = _extract_cell_text(row.get("timestamp"))
        timestamp = now_iso
        if raw_ts_text is not None:
            parsed_ts = pd.to_datetime(raw_ts_text, utc=True, errors="coerce")
            if pd.isna(parsed_ts):
                errors.append(f"Invalid timestamp '{raw_ts_text}'")
            else:
                timestamp = parsed_ts.strftime(UTC_ISO_FMT)

        raw_status_text = _extract_cell_text(row.get("status"))
        status = "Pending"
        if raw_status_text is not None:
            mapped_status = CANONICAL_STATUSES.get(raw_status_text.lower())
            if mapped_status is None:
                errors.append(
                    f"Unknown status '{raw_status_text}' "
                    "(allowed: Pending, Confirmed, False Positive, Escalated)"
                )
            else:
                status = mapped_status

        flow_features, ff_errors = _parse_optional_flow_features(row)
        errors.extend(ff_errors)

        if errors:
            rejected_rows.append(
                {
                    "row": row_number,
                    "alert_id": raw_id_text or "—",
                    "src_ip": _extract_cell_text(row.get("src_ip")) or "—",
                    "dst_ip": _extract_cell_text(row.get("dst_ip")) or "—",
                    "reason": "; ".join(errors),
                }
            )
            continue

        if raw_id_text is not None:
            alert_id = raw_id_text
        else:
            alert_id = next_alert_id(
                working_alerts, reserved_ids=reserved_for_autogen
            )

        seen_ids.add(alert_id)
        reserved_for_autogen.add(alert_id)

        summary = _extract_cell_text(row.get("summary")) or (
            f"Imported CSV flow alert classified as {predicted_label} "
            f"from {src_ip} toward {dst_ip}:{dst_port}."
        )
        mitre_tactic = _extract_cell_text(row.get("mitre_tactic")) or "N/A"
        mitre_technique_id = _extract_cell_text(row.get("mitre_technique_id")) or "N/A"
        mitre_technique_name = (
            _extract_cell_text(row.get("mitre_technique_name")) or "N/A"
        )
        recommended_action = _extract_cell_text(row.get("recommended_action")) or (
            "Review flow telemetry and validate source/destination context "
            "before taking containment action."
        )

        alert_record = normalize_alert(
            {
                "alert_id": alert_id,
                "timestamp": timestamp,
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "src_port": src_port,
                "dst_port": dst_port,
                "protocol": protocol,
                "flow_features": flow_features,
                "predicted_label": predicted_label,
                "confidence": confidence,
                "severity": severity,
                "summary": summary,
                "mitre_tactic": mitre_tactic,
                "mitre_technique_id": mitre_technique_id,
                "mitre_technique_name": mitre_technique_name,
                "recommended_action": recommended_action,
                "status": status,
            }
        )
        working_alerts.append(alert_record)
        valid_alerts.append(alert_record)

    return valid_alerts, rejected_rows
