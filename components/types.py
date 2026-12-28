"""TypedDict schemas for SOC Sentinel AI alerts, reports, and validation records."""

from __future__ import annotations

from typing import TypedDict


class FlowFeatures(TypedDict):
    """Packet and timing telemetry extracted from a network flow."""

    flow_duration_ms: int
    total_fwd_packets: int
    total_bwd_packets: int
    flow_bytes_per_sec: float
    flow_packets_per_sec: float
    syn_flag_count: int
    ack_flag_count: int
    avg_packet_size: float


class Alert(TypedDict):
    """Normalized network security alert record."""

    alert_id: str
    timestamp: str
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str
    flow_features: FlowFeatures
    predicted_label: str
    confidence: float
    severity: str
    summary: str
    mitre_tactic: str
    mitre_technique_id: str
    mitre_technique_name: str
    recommended_action: str
    status: str


class MitreMapping(TypedDict):
    """MITRE ATT&CK tactic and technique classification."""

    tactic: str
    technique_id: str
    technique_name: str


class Report(TypedDict):
    """Validated human-in-the-loop analyst triage report."""

    report_id: str
    alert_id: str
    reviewed_at: str
    analyst_name: str
    predicted_label: str
    confidence: float
    severity: str
    src_ip: str
    dst_ip: str
    dst_port: int
    protocol: str
    mitre_mapping: MitreMapping
    decision: str
    incident_summary: str
    analyst_notes: str
    actions_taken: list[str]
    validation_status: str


class RejectedRow(TypedDict):
    """Structured rejection detail for an invalid uploaded CSV row."""

    row: int
    alert_id: str
    src_ip: str
    dst_ip: str
    reason: str


class AlertCounts(TypedDict):
    """Aggregated workflow status and severity counts for session alerts."""

    total: int
    pending: int
    critical_high: int
    confirmed: int
    false_positive: int
    escalated: int
