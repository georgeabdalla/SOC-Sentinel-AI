"""Unit tests for synthetic alert generation and strict CSV flow ingestion."""

from __future__ import annotations

import io
from datetime import UTC, datetime

import pandas as pd
import pytest

from components.constants import MAX_CSV_UPLOAD_ROWS
from components.data_loader import load_mock_alerts
from components.ingestion import (
    SAMPLE_CSV_CONTENT,
    build_synthetic_alert,
    cap_csv_dataframe,
    next_alert_id,
    parse_csv_alerts,
    read_uploaded_csv,
    validate_csv_columns,
)


def test_next_alert_id_and_build_synthetic_alert() -> None:
    """Verify sequential ID generation, dynamic UTC year, and synthetic alert schema."""
    current_year = datetime.now(UTC).year
    assert next_alert_id([]) == f"ALT-{current_year}-001"
    assert next_alert_id([], year=2030) == "ALT-2030-001"

    baseline = load_mock_alerts()
    assert next_alert_id(baseline, year=2026) == "ALT-2026-019"
    assert (
        next_alert_id(baseline, year=2026, reserved_ids={"ALT-2026-019"})
        == "ALT-2026-020"
    )

    synthetic_0 = build_synthetic_alert(baseline, cursor=0)
    synthetic_1 = build_synthetic_alert(baseline, cursor=1)
    assert synthetic_0["status"] == "Pending"
    assert synthetic_0["predicted_label"] != synthetic_1["predicted_label"]
    assert set(synthetic_0.keys()) == set(baseline[0].keys())


def test_parse_csv_alerts_accepts_valid_sample_and_icmp() -> None:
    """Verify valid sample CSV rows and ICMP flows parse cleanly with zero rejections."""
    baseline = load_mock_alerts()
    sample_df, err = read_uploaded_csv(io.StringIO(SAMPLE_CSV_CONTENT))
    assert err is None
    assert sample_df is not None

    valid_alerts, rejected_rows = parse_csv_alerts(sample_df, baseline)
    assert len(valid_alerts) == 2
    assert rejected_rows == []

    icmp_csv = (
        "src_ip,dst_ip,dst_port,protocol,predicted_label,confidence,severity,summary\n"
        "198.51.100.88,10.0.10.5,0,ICMP,Ping Sweep,84.0,Low,NAN\n"
    )
    icmp_df, icmp_err = read_uploaded_csv(io.StringIO(icmp_csv))
    assert icmp_err is None
    assert icmp_df is not None
    icmp_valid, icmp_rejected = parse_csv_alerts(icmp_df, baseline)
    assert len(icmp_valid) == 1
    assert icmp_rejected == []
    assert icmp_valid[0]["protocol"] == "ICMP"
    assert "nan" not in icmp_valid[0]["summary"].lower()


def test_parse_csv_alerts_rejects_duplicates_and_invalid_cells() -> None:
    """Verify strict per-row rejection reasons for duplicates, blanks, IPs, ports, etc."""
    baseline = load_mock_alerts()
    mixed_csv = (
        "alert_id,src_ip,dst_ip,src_port,dst_port,protocol,"
        "predicted_label,confidence,severity\n"
        "ALT-2026-001,198.51.100.10,10.0.10.15,50000,443,TCP,DDoS,92.0,Critical\n"
        "ALT-2026-800,198.51.100.11,10.0.10.15,50000,443,TCP,DDoS,92.0,Critical\n"
        "ALT-2026-800,198.51.100.12,10.0.10.15,50000,443,TCP,DDoS,92.0,Critical\n"
        ",198.51.100.13,,50000,443,TCP,nan,92.0,High\n"
        ",999.999.0.1,10.0.10.15,50000,443,TCP,DDoS,92.0,High\n"
        ",198.51.100.14,10.0.10.15,50000,70000,TCP,DDoS,92.0,High\n"
        ",198.51.100.15,10.0.10.15,50000,443,SCTP,DDoS,92.0,High\n"
        ",198.51.100.16,10.0.10.15,50000,443,UDP,DDoS,92.0,Extreme\n"
        ",198.51.100.17,10.0.10.15,50000,443,UDP,DDoS,not_num,Medium\n"
    )
    df, err = read_uploaded_csv(io.StringIO(mixed_csv))
    assert err is None
    assert df is not None

    valid_alerts, rejected_rows = parse_csv_alerts(df, baseline)
    assert len(valid_alerts) == 1
    assert valid_alerts[0]["alert_id"] == "ALT-2026-800"
    assert len(rejected_rows) == 8

    reasons_by_row = {item["row"]: item["reason"] for item in rejected_rows}
    assert "Duplicate alert_id 'ALT-2026-001'" in reasons_by_row[1]
    assert "Duplicate alert_id 'ALT-2026-800'" in reasons_by_row[3]
    assert "Missing required 'dst_ip'" in reasons_by_row[4]
    assert "Missing required 'predicted_label'" in reasons_by_row[4]
    assert "Invalid IP address for src_ip" in reasons_by_row[5]
    assert "Port out of range for dst_port" in reasons_by_row[6]
    assert "Unsupported protocol 'SCTP'" in reasons_by_row[7]
    assert "Unknown severity 'Extreme'" in reasons_by_row[8]
    assert "Invalid confidence 'not_num'" in reasons_by_row[9]


def test_csv_500_row_upload_cap_and_missing_columns() -> None:
    """Verify the 500-row CSV ingestion cap and missing-column validation errors."""
    incomplete_df = pd.DataFrame([{"src_ip": "198.51.100.1", "dst_ip": "10.0.0.1"}])
    missing = validate_csv_columns(incomplete_df)
    assert "dst_port" in missing
    with pytest.raises(ValueError, match="Missing required CSV columns"):
        parse_csv_alerts(incomplete_df, [])

    oversized_rows = [
        {
            "src_ip": "198.51.100.50",
            "dst_ip": "10.0.10.18",
            "src_port": "51000",
            "dst_port": "443",
            "protocol": "TCP",
            "predicted_label": "DoS Hulk",
            "confidence": "90.0",
            "severity": "High",
        }
        for _ in range(MAX_CSV_UPLOAD_ROWS + 35)
    ]
    oversized_df = pd.DataFrame(oversized_rows)
    capped_df, dropped = cap_csv_dataframe(oversized_df)
    assert len(capped_df) == MAX_CSV_UPLOAD_ROWS
    assert dropped == 35

    valid_alerts, rejected_rows = parse_csv_alerts(oversized_df, [])
    assert len(valid_alerts) == MAX_CSV_UPLOAD_ROWS
    assert rejected_rows == []

    empty_df, empty_err = read_uploaded_csv(io.StringIO(""))
    assert empty_df is None
    assert empty_err is not None and "empty" in empty_err.lower()

    bad_utf8_df, utf8_err = read_uploaded_csv(io.BytesIO(b"\xff\xfe\x00\x81bad"))
    assert bad_utf8_df is None
    assert utf8_err is not None and "utf-8" in utf8_err.lower()
