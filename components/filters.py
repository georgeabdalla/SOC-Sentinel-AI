"""Filtering, sorting, and pagination logic for alerts and investigation reports."""

from __future__ import annotations

import math
from collections.abc import Mapping, Sequence

from components.constants import (
    ALERTS_PAGE_SIZE,
    SEVERITY_RANK,
    URGENT_SEVERITY_RANK,
)
from components.formatting import safe_confidence, timestamp_epoch
from components.types import Alert, Report

ALERT_SORT_OPTIONS: list[str] = [
    "Highest Priority (Severity)",
    "Newest First",
    "Oldest First",
    "Highest Confidence",
    "Lowest Confidence",
]

REPORT_SORT_OPTIONS: list[str] = [
    "Newest Reviewed",
    "Oldest Reviewed",
    "Highest Severity",
    "Report ID",
]


def paginate_items[T](
    items: Sequence[T],
    page: int,
    page_size: int = ALERTS_PAGE_SIZE,
) -> tuple[list[T], int, int, int, int]:
    """Slice ``items`` into a 1-based page and return pagination bounds.

    Returns ``(page_items, current_page, total_pages, start_num, end_num)``.
    """
    safe_size = max(1, page_size)
    total_items = len(items)
    if total_items == 0:
        return [], 1, 1, 0, 0

    total_pages = max(1, math.ceil(total_items / safe_size))
    current_page = max(1, min(page, total_pages))
    start_idx = (current_page - 1) * safe_size
    end_idx = min(start_idx + safe_size, total_items)
    return (
        list(items[start_idx:end_idx]),
        current_page,
        total_pages,
        start_idx + 1,
        end_idx,
    )


def get_urgent_alerts(
    alerts: Sequence[Alert | Mapping[str, object]],
) -> list[Alert]:
    """Return Pending Critical/High alerts sorted by severity, confidence, and recency."""
    urgent: list[tuple[int, float, int, Alert]] = []

    for alert in alerts:
        if not isinstance(alert, Mapping):
            continue
        status = str(alert.get("status", "")).strip().lower()
        severity = str(alert.get("severity", "")).strip().lower()
        if status != "pending" or severity not in URGENT_SEVERITY_RANK:
            continue

        confidence = safe_confidence(alert.get("confidence"))
        epoch = timestamp_epoch(alert.get("timestamp"))
        copied: Alert = {**alert}  # type: ignore[typeddict-item]
        urgent.append((URGENT_SEVERITY_RANK[severity], -confidence, -epoch, copied))

    urgent.sort(key=lambda item: (item[0], item[1], item[2]))
    return [item[3] for item in urgent]


def get_attack_type_options(
    alerts: Sequence[Alert | Mapping[str, object]],
) -> list[str]:
    """Return sorted unique ``predicted_label`` options present in ``alerts``."""
    return sorted(
        {
            str(alert.get("predicted_label", "")).strip()
            for alert in alerts
            if isinstance(alert, Mapping)
            and str(alert.get("predicted_label", "")).strip()
        }
    )


def filter_and_sort_alerts(
    alerts: Sequence[Alert | Mapping[str, object]],
    search_query: str,
    severities: Sequence[str],
    statuses: Sequence[str],
    attack_types: Sequence[str],
    conf_range: tuple[float, float],
    sort_by: str,
) -> list[Alert]:
    """Filter alerts by active UI controls and apply the selected sort order."""
    q = search_query.strip().lower()
    sev_set = {s.lower() for s in severities}
    stat_set = {s.lower() for s in statuses}
    atk_set = set(attack_types)
    conf_min, conf_max = conf_range

    filtered: list[Alert] = []
    for alert in alerts:
        if not isinstance(alert, Mapping):
            continue

        if q:
            haystack = " ".join(
                [
                    str(alert.get("alert_id", "")),
                    str(alert.get("src_ip", "")),
                    str(alert.get("dst_ip", "")),
                    str(alert.get("predicted_label", "")),
                    str(alert.get("mitre_technique_id", "")),
                ]
            ).lower()
            if q not in haystack:
                continue

        if sev_set and str(alert.get("severity", "")).strip().lower() not in sev_set:
            continue

        if stat_set and str(alert.get("status", "")).strip().lower() not in stat_set:
            continue

        if atk_set and str(alert.get("predicted_label", "")).strip() not in atk_set:
            continue

        conf_val = safe_confidence(alert.get("confidence"))
        if not (conf_min <= conf_val <= conf_max):
            continue

        copied: Alert = {**alert}  # type: ignore[typeddict-item]
        filtered.append(copied)

    if sort_by == "Highest Priority (Severity)":
        filtered.sort(
            key=lambda a: (
                SEVERITY_RANK.get(str(a.get("severity", "")).strip().lower(), 4),
                -safe_confidence(a.get("confidence")),
                -timestamp_epoch(a.get("timestamp")),
            )
        )
    elif sort_by == "Newest First":
        filtered.sort(key=lambda a: -timestamp_epoch(a.get("timestamp")))
    elif sort_by == "Oldest First":
        filtered.sort(key=lambda a: timestamp_epoch(a.get("timestamp")))
    elif sort_by == "Highest Confidence":
        filtered.sort(
            key=lambda a: (
                -safe_confidence(a.get("confidence")),
                -timestamp_epoch(a.get("timestamp")),
            )
        )
    elif sort_by == "Lowest Confidence":
        filtered.sort(
            key=lambda a: (
                safe_confidence(a.get("confidence")),
                -timestamp_epoch(a.get("timestamp")),
            )
        )

    return filtered


def filter_and_sort_reports(
    reports: Sequence[Report | Mapping[str, object]],
    search_query: str,
    decisions: Sequence[str],
    severities: Sequence[str],
    sort_by: str,
) -> list[Report]:
    """Filter investigation reports across text/metadata fields and sort cleanly."""
    q = search_query.strip().lower()
    dec_set = {d.lower() for d in decisions}
    sev_set = {s.lower() for s in severities}

    filtered: list[Report] = []
    for report in reports:
        if not isinstance(report, Mapping):
            continue

        if q:
            haystack = " ".join(
                [
                    str(report.get("report_id", "")),
                    str(report.get("alert_id", "")),
                    str(report.get("predicted_label", "")),
                    str(report.get("src_ip", "")),
                    str(report.get("dst_ip", "")),
                    str(report.get("analyst_name", "")),
                    str(report.get("analyst_notes", "")),
                ]
            ).lower()
            if q not in haystack:
                continue

        if dec_set and str(report.get("decision", "")).strip().lower() not in dec_set:
            continue

        if sev_set and str(report.get("severity", "")).strip().lower() not in sev_set:
            continue

        copied: Report = {**report}  # type: ignore[typeddict-item]
        filtered.append(copied)

    if sort_by == "Newest Reviewed":
        filtered.sort(
            key=lambda r: (
                -timestamp_epoch(r.get("reviewed_at")),
                str(r.get("report_id", "")),
            )
        )
    elif sort_by == "Oldest Reviewed":
        filtered.sort(
            key=lambda r: (
                timestamp_epoch(r.get("reviewed_at")),
                str(r.get("report_id", "")),
            )
        )
    elif sort_by == "Highest Severity":
        filtered.sort(
            key=lambda r: (
                SEVERITY_RANK.get(str(r.get("severity", "")).strip().lower(), 4),
                -timestamp_epoch(r.get("reviewed_at")),
            )
        )
    elif sort_by == "Report ID":
        filtered.sort(key=lambda r: str(r.get("report_id", "")))

    return filtered
