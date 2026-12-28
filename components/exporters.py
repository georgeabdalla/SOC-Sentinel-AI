"""Markdown and JSON export builders for validated SOC investigation reports."""

from __future__ import annotations

import html
import json
from collections.abc import Mapping, Sequence

from components.constants import DEFAULT_ANALYST_NAME
from components.formatting import (
    UTC_FULL_FMT,
    format_utc,
    has_mitre_mapping,
    safe_confidence,
)
from components.types import Report


def _escape_markdown_html(text: str) -> str:
    """Escape ``&``, ``<``, and ``>`` so raw HTML tags cannot execute in Markdown."""
    return html.escape(text, quote=False)


def build_report_json(report: Report | Mapping[str, object]) -> str:
    """Serialize a single investigation report to formatted JSON."""
    return json.dumps({**report}, indent=2, ensure_ascii=False)


def build_reports_bundle_json(
    reports: Sequence[Report | Mapping[str, object]],
) -> str:
    """Serialize all investigation reports to a formatted JSON array."""
    payload = [{**r} for r in reports if isinstance(r, Mapping)]
    return json.dumps(payload, indent=2, ensure_ascii=False)


def build_report_markdown(report: Report | Mapping[str, object]) -> str:
    """Build a sanitized downloadable Markdown incident summary for one report."""
    report_id = _escape_markdown_html(str(report.get("report_id", "RPT")))
    alert_id = _escape_markdown_html(str(report.get("alert_id", "N/A")))
    reviewed_at = format_utc(report.get("reviewed_at"), UTC_FULL_FMT)
    raw_analyst = str(report.get("analyst_name", "")).strip() or DEFAULT_ANALYST_NAME
    analyst_name = _escape_markdown_html(raw_analyst)
    decision = _escape_markdown_html(str(report.get("decision", "N/A")))
    severity = _escape_markdown_html(str(report.get("severity", "N/A")))
    validation = _escape_markdown_html(
        str(report.get("validation_status", "validated"))
    )
    predicted_label = _escape_markdown_html(
        str(report.get("predicted_label", "Unknown"))
    )
    confidence = safe_confidence(report.get("confidence"))
    src_ip = _escape_markdown_html(str(report.get("src_ip", "—")))
    dst_ip = _escape_markdown_html(str(report.get("dst_ip", "—")))
    dst_port = _escape_markdown_html(str(report.get("dst_port", "—")))
    protocol = _escape_markdown_html(str(report.get("protocol", "")).strip().upper())

    raw_mitre = report.get("mitre_mapping")
    mitre: Mapping[str, object] = raw_mitre if isinstance(raw_mitre, Mapping) else {}
    raw_tactic = str(mitre.get("tactic", "N/A"))
    raw_tech_id = str(mitre.get("technique_id", "N/A"))
    raw_tech_name = str(mitre.get("technique_name", "N/A"))

    if has_mitre_mapping(raw_tactic, raw_tech_id, raw_tech_name):
        tactic = _escape_markdown_html(raw_tactic)
        tech_id = _escape_markdown_html(raw_tech_id)
        tech_name = _escape_markdown_html(raw_tech_name)
        mitre_section = (
            f"- **Technique ID:** `{tech_id}`\n"
            f"- **Technique Name:** {tech_name}\n"
            f"- **Tactic:** {tactic}"
        )
    else:
        mitre_section = "No MITRE ATT&CK Mapping (Benign / No Threat Pattern)"

    raw_actions = report.get("actions_taken")
    actions = (
        [
            _escape_markdown_html(str(item).strip())
            for item in raw_actions
            if str(item).strip()
        ]
        if isinstance(raw_actions, (list, tuple))
        else []
    )
    actions_section = (
        "\n".join(f"- {item}" for item in actions)
        if actions
        else "No actions recorded."
    )

    raw_summary = str(report.get("incident_summary", "")).strip()
    summary_text = (
        _escape_markdown_html(raw_summary) if raw_summary else "No summary recorded."
    )

    raw_notes = str(report.get("analyst_notes", "")).strip()
    notes_text = (
        _escape_markdown_html(raw_notes)
        if raw_notes
        else "No analyst notes recorded."
    )

    return (
        f"# SOC Sentinel AI — Incident Report `{report_id}`\n\n"
        "## Report Metadata\n"
        f"- **Report ID:** `{report_id}`\n"
        f"- **Linked Alert ID:** `{alert_id}`\n"
        f"- **Reviewed At:** {reviewed_at}\n"
        f"- **Analyst:** {analyst_name}\n"
        f"- **Decision:** {decision}\n"
        f"- **Severity:** {severity}\n"
        f"- **Validation Status:** `{validation}`\n\n"
        "## Network & Prediction\n"
        f"- **Flow:** `{src_ip}` → `{dst_ip}:{dst_port}` ({protocol})\n"
        f"- **Predicted Class:** {predicted_label}\n"
        f"- **Confidence:** `{confidence:.1f}%`\n\n"
        "## MITRE ATT&CK Mapping\n"
        f"{mitre_section}\n\n"
        "## Incident Summary\n"
        f"{summary_text}\n\n"
        "## Analyst Notes\n"
        f"{notes_text}\n\n"
        "## Actions Taken\n"
        f"{actions_section}\n"
    )
