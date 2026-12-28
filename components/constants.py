"""Single source of truth for SOC Sentinel AI domain constants and theme tokens."""

from __future__ import annotations

from components.types import FlowFeatures

THEME: dict[str, str] = {
    "bg_main": "#0E1117",
    "bg_card": "#161B26",
    "bg_hover": "#1E2536",
    "border": "#262D3D",
    "text_primary": "#F1F5F9",
    "text_secondary": "#94A3B8",
    "accent": "#38BDF8",
}

# Severity ordering, ranks, and badge palette
SEVERITY_ORDER: list[str] = ["Critical", "High", "Medium", "Low"]
SEVERITY_OPTIONS: list[str] = list(SEVERITY_ORDER)

SEVERITY_RANK: dict[str, int] = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
}
URGENT_SEVERITY_RANK: dict[str, int] = {
    "critical": 0,
    "high": 1,
}

STRICT_SEVERITY_MAP: dict[str, str] = {
    "critical": "Critical",
    "high": "High",
    "medium": "Medium",
    "low": "Low",
}
CANONICAL_SEVERITIES: dict[str, str] = {
    **STRICT_SEVERITY_MAP,
    "benign": "Low",
}

SEVERITY_HEX: dict[str, str] = {
    "Critical": "#EF4444",
    "High": "#F97316",
    "Medium": "#EAB308",
    "Low": "#22C55E",
}

SEVERITY_COLORS: dict[str, tuple[str, str, str]] = {
    "critical": ("#EF4444", "rgba(239, 68, 68, 0.14)", "rgba(239, 68, 68, 0.38)"),
    "high": ("#F97316", "rgba(249, 115, 22, 0.14)", "rgba(249, 115, 22, 0.38)"),
    "medium": ("#EAB308", "rgba(234, 179, 8, 0.14)", "rgba(234, 179, 8, 0.38)"),
    "low": ("#22C55E", "rgba(34, 197, 94, 0.14)", "rgba(34, 197, 94, 0.38)"),
    "benign": ("#22C55E", "rgba(34, 197, 94, 0.14)", "rgba(34, 197, 94, 0.38)"),
}

# Workflow statuses, HITL decisions, and badge palette
STATUS_OPTIONS: list[str] = ["Pending", "Confirmed", "False Positive", "Escalated"]
DECISION_OPTIONS: list[str] = ["Confirmed", "False Positive", "Escalated"]
VALID_DECISIONS: frozenset[str] = frozenset(DECISION_OPTIONS)

CANONICAL_STATUSES: dict[str, str] = {
    "pending": "Pending",
    "under review": "Pending",
    "confirmed": "Confirmed",
    "approved": "Confirmed",
    "false positive": "False Positive",
    "escalated": "Escalated",
}

STATUS_COLORS: dict[str, tuple[str, str, str]] = {
    "pending": ("#38BDF8", "rgba(56, 189, 248, 0.14)", "rgba(56, 189, 248, 0.38)"),
    "under review": (
        "#38BDF8",
        "rgba(56, 189, 248, 0.14)",
        "rgba(56, 189, 248, 0.38)",
    ),
    "confirmed": ("#22C55E", "rgba(34, 197, 94, 0.14)", "rgba(34, 197, 94, 0.38)"),
    "approved": ("#22C55E", "rgba(34, 197, 94, 0.14)", "rgba(34, 197, 94, 0.38)"),
    "false positive": (
        "#94A3B8",
        "rgba(148, 163, 184, 0.14)",
        "rgba(148, 163, 184, 0.36)",
    ),
    "escalated": ("#A855F7", "rgba(168, 85, 247, 0.14)", "rgba(168, 85, 247, 0.38)"),
}

FALLBACK_BADGE_COLORS: tuple[str, str, str] = (
    "#94A3B8",
    "rgba(148, 163, 184, 0.14)",
    "rgba(148, 163, 184, 0.36)",
)

# Classifier confidence thresholds & colors
CONFIDENCE_MIN: float = 0.0
CONFIDENCE_MAX: float = 100.0
CONFIDENCE_HIGH_THRESHOLD: float = 90.0
CONFIDENCE_MEDIUM_THRESHOLD: float = 70.0

CONFIDENCE_COLORS: dict[str, str] = {
    "high": "#38BDF8",
    "medium": "#EAB308",
    "low": "#F97316",
}

# Analyst, network constraints, upload caps, and queue pagination
DEFAULT_ANALYST_NAME: str = "SOC Analyst - Tier 1"
ALLOWED_PROTOCOLS: tuple[str, ...] = ("TCP", "UDP", "ICMP")
PORT_MIN: int = 0
PORT_MAX: int = 65535
DEFAULT_EPHEMERAL_SRC_PORT: int = 49152
MAX_CSV_UPLOAD_ROWS: int = 500
ALERTS_PAGE_SIZE: int = 25

# Flow feature schema & display metadata
FLOW_FEATURE_SPECS: list[tuple[str, str, str, bool]] = [
    ("flow_duration_ms", "Flow Duration", "ms", False),
    ("total_fwd_packets", "Total Forward Packets", "packets", False),
    ("total_bwd_packets", "Total Backward Packets", "packets", False),
    ("flow_bytes_per_sec", "Flow Bytes / Sec", "B/s", True),
    ("flow_packets_per_sec", "Flow Packets / Sec", "pkt/s", True),
    ("syn_flag_count", "SYN Flag Count", "", False),
    ("ack_flag_count", "ACK Flag Count", "", False),
    ("avg_packet_size", "Avg Packet Size", "bytes", True),
]

DEFAULT_FLOW_FEATURES: FlowFeatures = {
    "flow_duration_ms": 0,
    "total_fwd_packets": 0,
    "total_bwd_packets": 0,
    "flow_bytes_per_sec": 0.0,
    "flow_packets_per_sec": 0.0,
    "syn_flag_count": 0,
    "ack_flag_count": 0,
    "avg_packet_size": 0.0,
}
