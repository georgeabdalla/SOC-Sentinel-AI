"""Shared formatting, Markdown escaping, timestamp, confidence, and MITRE helpers."""

from __future__ import annotations

import math
import re
from collections.abc import Mapping

import pandas as pd

from components.constants import (
    CONFIDENCE_COLORS,
    CONFIDENCE_HIGH_THRESHOLD,
    CONFIDENCE_MAX,
    CONFIDENCE_MEDIUM_THRESHOLD,
    CONFIDENCE_MIN,
)

UTC_COMPACT_FMT: str = "%Y-%m-%d %H:%M"
UTC_FULL_FMT: str = "%Y-%m-%d %H:%M:%S UTC"
UTC_ISO_FMT: str = "%Y-%m-%dT%H:%M:%SZ"

_INVALID_TEXT_TOKENS: frozenset[str] = frozenset(
    {"", "n/a", "na", "nan", "none", "null", "<na>", "nat"}
)
_MARKDOWN_SPECIAL_RE = re.compile(r"([\\`*{}\[\]<>#~|$!])")


def escape_markdown(value: object) -> str:
    """Escape Markdown/HTML control characters in dynamic notification values."""
    return _MARKDOWN_SPECIAL_RE.sub(r"\\\1", str(value))


def safe_confidence(raw_conf: object, default: float = 0.0) -> float:
    """Safely coerce any confidence value to a finite float clamped to [0, 100]."""
    if raw_conf is None or isinstance(raw_conf, bool):
        return default

    candidate: object = raw_conf
    if isinstance(candidate, str):
        stripped = candidate.strip()
        if stripped.endswith("%"):
            stripped = stripped[:-1].strip()
        if not stripped or stripped.lower() in _INVALID_TEXT_TOKENS:
            return default
        candidate = stripped

    if not isinstance(candidate, (int, float, str)):
        return default

    try:
        value = float(candidate)
    except (TypeError, ValueError):
        return default

    if not math.isfinite(value):
        return default

    return max(CONFIDENCE_MIN, min(CONFIDENCE_MAX, value))


def confidence_color(conf: object) -> str:
    """Return the theme accent color corresponding to the confidence band."""
    score = safe_confidence(conf)
    if score >= CONFIDENCE_HIGH_THRESHOLD:
        return CONFIDENCE_COLORS["high"]
    if score >= CONFIDENCE_MEDIUM_THRESHOLD:
        return CONFIDENCE_COLORS["medium"]
    return CONFIDENCE_COLORS["low"]


def format_utc(ts: object, fmt: str = UTC_COMPACT_FMT) -> str:
    """Format an ISO-8601 timestamp into UTC text without raising on bad input."""
    if ts is None or isinstance(ts, bool):
        return "—"
    if isinstance(ts, float) and math.isnan(ts):
        return "—"

    raw_text = str(ts).strip()
    if not raw_text or raw_text.lower() in {"nan", "none", "null", "nat", "<na>"}:
        return "—"

    parsed = pd.to_datetime(raw_text, utc=True, errors="coerce")
    if pd.isna(parsed):
        return raw_text
    return parsed.strftime(fmt)


def timestamp_epoch(ts: object) -> int:
    """Convert a timestamp into integer UTC nanoseconds since epoch (0 if invalid)."""
    if ts is None or isinstance(ts, bool):
        return 0
    if isinstance(ts, float) and math.isnan(ts):
        return 0

    raw_text = str(ts).strip()
    if not raw_text or raw_text.lower() in {"nan", "none", "null", "nat", "<na>"}:
        return 0

    parsed = pd.to_datetime(raw_text, utc=True, errors="coerce")
    if pd.isna(parsed):
        return 0
    return int(parsed.value)


def _is_populated_mitre(value: object) -> bool:
    """Return True if a single MITRE field contains a meaningful non-placeholder string."""
    if value is None or isinstance(value, bool):
        return False
    if isinstance(value, float) and math.isnan(value):
        return False
    text = str(value).strip()
    return bool(text) and text.lower() not in _INVALID_TEXT_TOKENS


def has_mitre_mapping(
    tactic_or_record: object = None,
    technique_id: object = None,
    technique_name: object = None,
) -> bool:
    """Return True when tactic, technique_id, and technique_name are all valid.

    Accepts either three positional values ``(tactic, technique_id, technique_name)``
    or a single alert / ``mitre_mapping`` dictionary.
    """
    if (
        isinstance(tactic_or_record, Mapping)
        and technique_id is None
        and technique_name is None
    ):
        nested = tactic_or_record.get("mitre_mapping")
        if isinstance(nested, Mapping):
            tactic = nested.get("tactic")
            tech_id = nested.get("technique_id")
            tech_name = nested.get("technique_name")
        elif any(
            k in tactic_or_record
            for k in ("mitre_tactic", "mitre_technique_id", "mitre_technique_name")
        ):
            tactic = tactic_or_record.get("mitre_tactic")
            tech_id = tactic_or_record.get("mitre_technique_id")
            tech_name = tactic_or_record.get("mitre_technique_name")
        else:
            tactic = tactic_or_record.get("tactic")
            tech_id = tactic_or_record.get("technique_id")
            tech_name = tactic_or_record.get("technique_name")
    else:
        tactic = tactic_or_record
        tech_id = technique_id
        tech_name = technique_name

    return (
        _is_populated_mitre(tactic)
        and _is_populated_mitre(tech_id)
        and _is_populated_mitre(tech_name)
    )


def format_feature_value(raw_val: object, is_float: bool) -> str:
    """Format flow feature numeric values with thousands separators."""
    if raw_val is None or isinstance(raw_val, bool):
        return "—"
    if not isinstance(raw_val, (int, float, str)):
        return "—"
    try:
        num = float(raw_val)
    except (TypeError, ValueError):
        return "—"
    if not math.isfinite(num):
        return "—"
    if is_float:
        return f"{num:,.1f}"
    return f"{int(round(num)):,}"
