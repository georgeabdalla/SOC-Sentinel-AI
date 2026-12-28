"""Reports / History — browse validated triage reports, inspect JSON, and export."""

from __future__ import annotations

import html
from collections.abc import Mapping, Sequence

import streamlit as st

from components.constants import (
    DECISION_OPTIONS,
    DEFAULT_ANALYST_NAME,
    SEVERITY_OPTIONS,
)
from components.data_loader import get_alert_by_id, init_session_state
from components.exporters import (
    build_report_json,
    build_report_markdown,
    build_reports_bundle_json,
)
from components.filters import REPORT_SORT_OPTIONS, filter_and_sort_reports
from components.formatting import (
    UTC_COMPACT_FMT,
    UTC_FULL_FMT,
    confidence_color,
    format_utc,
    safe_confidence,
)
from components.navigation import go_to_investigation
from components.state import (
    REPORTS_DECISION_KEY,
    REPORTS_SEARCH_KEY,
    REPORTS_SEVERITY_KEY,
    REPORTS_SORT_KEY,
    get_reports,
    get_selected_report_id,
    reset_report_filters,
    select_report,
)
from components.types import Report
from components.ui import (
    render_empty_state,
    render_mitre_block,
    render_page_header,
    render_result_line,
    render_severity_badge,
    render_status_badge,
)


def _handle_clear_report_filters() -> None:
    """Reset all Reports / History search and filter widgets safely."""
    reset_report_filters(REPORT_SORT_OPTIONS[0])


def render_header(total_reports: int) -> None:
    """Render the Reports / History page header and total report count chip."""
    report_noun = "Report" if total_reports == 1 else "Reports"
    render_page_header(
        title="Reports / History",
        subtitle=(
            "Browse validated analyst triage reports, inspect structured outputs, "
            "and export records."
        ),
        chip_text=f"{total_reports} {report_noun}",
    )


def render_filters(
    reports: Sequence[Report],
) -> tuple[str, list[str], list[str], str]:
    """Render the report search, export bundle button, and filter controls."""
    with st.container(key="soc_card_reports_filters"):
        top_search, top_export = st.columns([3.1, 1.15], vertical_alignment="bottom")
        with top_search:
            search_query = st.text_input(
                "Search Reports",
                placeholder=(
                    "Search by Report ID, Alert ID, attack type, IP address, "
                    "analyst, or notes..."
                ),
                key=REPORTS_SEARCH_KEY,
            )
        with top_export:
            all_reports_json = build_reports_bundle_json(reports)
            st.download_button(
                "Export All Reports (JSON)",
                data=all_reports_json,
                file_name="soc_sentinel_reports.json",
                mime="application/json",
                icon=":material/download:",
                key="reports_export_all_json",
                width="stretch",
            )

        f_dec, f_sev, f_sort, f_clr = st.columns(
            [1.2, 1.15, 1.15, 0.72], gap="small", vertical_alignment="bottom"
        )
        with f_dec:
            selected_decisions = st.multiselect(
                "Decision",
                options=DECISION_OPTIONS,
                placeholder="All decisions",
                key=REPORTS_DECISION_KEY,
            )
        with f_sev:
            selected_severities = st.multiselect(
                "Severity",
                options=SEVERITY_OPTIONS,
                placeholder="All severities",
                key=REPORTS_SEVERITY_KEY,
            )
        with f_sort:
            sort_by = st.selectbox(
                "Sort By",
                options=REPORT_SORT_OPTIONS,
                index=0,
                key=REPORTS_SORT_KEY,
            )
        with f_clr:
            st.button(
                "Clear Filters",
                key="reports_clear_filters",
                icon=":material/filter_alt_off:",
                on_click=_handle_clear_report_filters,
                width="stretch",
            )

    return search_query, selected_decisions, selected_severities, sort_by


def render_archive_list(
    filtered_reports: Sequence[Report],
    active_index: int,
) -> None:
    """Render the left-column report archive cards with selection callbacks."""
    st.markdown(
        '<div class="soc-section-heading" style="margin-top:0;">'
        "Report Archive</div>",
        unsafe_allow_html=True,
    )
    for idx, rpt in enumerate(filtered_reports):
        rpt_id = str(rpt.get("report_id", ""))
        rpt_alert_id = str(rpt.get("alert_id", ""))
        rpt_label = str(rpt.get("predicted_label", "Unknown"))
        rpt_ts = format_utc(rpt.get("reviewed_at"), UTC_COMPACT_FMT)
        rpt_dec = str(rpt.get("decision", ""))
        rpt_sev = str(rpt.get("severity", "Low"))
        is_selected = idx == active_index

        card_key = "soc_rpt_item_active" if is_selected else f"soc_rpt_item_{idx}"
        with st.container(key=card_key):
            card_html = (
                '<div class="soc-rpt-card-top">'
                f'<span class="soc-rpt-id">{html.escape(rpt_id)}</span>'
                f'<span class="soc-rpt-alert-id">{html.escape(rpt_alert_id)}</span>'
                "</div>"
                f'<div class="soc-rpt-label">{html.escape(rpt_label)}</div>'
                f'<div class="soc-rpt-ts">Reviewed {html.escape(rpt_ts)} UTC</div>'
                '<div class="soc-rpt-badges">'
                f"{render_status_badge(rpt_dec)}"
                f"{render_severity_badge(rpt_sev)}"
                "</div>"
            )
            st.markdown(card_html, unsafe_allow_html=True)

            btn_label = "Selected" if is_selected else "View Report"
            st.button(
                btn_label,
                key=f"reports_select_{rpt_id}_{idx}",
                disabled=is_selected,
                on_click=select_report,
                args=(rpt_id,),
                width="stretch",
            )


def render_report_viewer(active_report: Report) -> None:
    """Render the right-column selected report export bar and tabbed viewer."""
    st.markdown(
        '<div class="soc-section-heading" style="margin-top:0;">'
        "Selected Report Viewer</div>",
        unsafe_allow_html=True,
    )
    active_rpt_id = str(active_report.get("report_id", "RPT"))
    active_alert_id = str(active_report.get("alert_id", ""))
    active_reviewed_at = format_utc(
        active_report.get("reviewed_at"), UTC_FULL_FMT
    )
    active_analyst = (
        str(active_report.get("analyst_name", "")).strip() or DEFAULT_ANALYST_NAME
    )
    active_decision = str(active_report.get("decision", ""))
    active_severity = str(active_report.get("severity", "Low"))
    active_validation = str(active_report.get("validation_status", "validated"))
    active_src_ip = str(active_report.get("src_ip", "—"))
    active_dst_ip = str(active_report.get("dst_ip", "—"))
    active_dst_port = str(active_report.get("dst_port", "—"))
    active_protocol = str(active_report.get("protocol", "")).strip().upper()
    active_label = str(active_report.get("predicted_label", "Unknown"))
    active_conf = safe_confidence(active_report.get("confidence"))
    conf_color = confidence_color(active_conf)

    single_json = build_report_json(active_report)
    single_md = build_report_markdown(active_report)
    linked_alert_exists = get_alert_by_id(active_alert_id) is not None

    with st.container(key="soc_rpt_actions_bar"):
        act_json, act_md, act_open = st.columns([1, 1.15, 1.35], gap="small")
        with act_json:
            st.download_button(
                "Download JSON",
                data=single_json,
                file_name=f"{active_rpt_id}.json",
                mime="application/json",
                icon=":material/data_object:",
                key=f"reports_download_json_{active_rpt_id}",
                width="stretch",
            )
        with act_md:
            st.download_button(
                "Download Summary",
                data=single_md,
                file_name=f"{active_rpt_id}_summary.md",
                mime="text/markdown",
                icon=":material/article:",
                key=f"reports_download_md_{active_rpt_id}",
                width="stretch",
            )
        with act_open:
            if st.button(
                "Open Alert in Investigation →",
                key=f"reports_open_alert_{active_rpt_id}",
                disabled=not linked_alert_exists,
                help=(
                    "Open linked alert in Investigation & HITL Review."
                    if linked_alert_exists
                    else "Linked alert is not currently present in session state."
                ),
                width="stretch",
            ):
                go_to_investigation(active_alert_id)

    tab_formatted, tab_json = st.tabs(["Formatted Report", "Structured JSON"])

    with tab_formatted:
        with st.container(key="soc_card_rpt_detail"):
            header_html = (
                '<div class="soc-rpt-viewer-header">'
                "<div>"
                '<div class="soc-rpt-viewer-id">'
                f"{html.escape(active_rpt_id)}</div>"
                '<div class="soc-sub-meta">'
                'Linked Alert: <span class="soc-mono" style="color:#F1F5F9;">'
                f"{html.escape(active_alert_id)}</span>"
                ' · Reviewed: <span class="soc-mono">'
                f"{html.escape(active_reviewed_at)}</span>"
                ' · Analyst: <strong style="color:#F1F5F9;">'
                f"{html.escape(active_analyst)}</strong>"
                "</div></div>"
                '<div class="soc-rpt-badges" style="margin-bottom:0;">'
                f"{render_status_badge(active_decision)}"
                f"{render_severity_badge(active_severity)}"
                '<span class="soc-rpt-validated-pill">'
                f"● {html.escape(active_validation)}</span>"
                "</div></div>"
            )
            st.markdown(header_html, unsafe_allow_html=True)

            proto_badge = (
                '<span class="soc-proto-tag">'
                f"{html.escape(active_protocol)}</span>"
                if active_protocol
                else ""
            )
            meta_grid_html = (
                '<div class="soc-rpt-meta-grid">'
                '<div class="soc-rpt-meta-tile">'
                '<div class="soc-rpt-meta-k">Network Pair</div>'
                '<div class="soc-rpt-meta-v soc-mono" style="font-size:0.8rem;">'
                f'{html.escape(active_src_ip)} <span style="color:#38BDF8;">→</span> '
                f"{html.escape(active_dst_ip)}:{html.escape(active_dst_port)}"
                f"{proto_badge}"
                "</div></div>"
                '<div class="soc-rpt-meta-tile">'
                '<div class="soc-rpt-meta-k">ML Prediction</div>'
                f'<div class="soc-rpt-meta-v">{html.escape(active_label)}</div>'
                "</div>"
                '<div class="soc-rpt-meta-tile">'
                '<div class="soc-rpt-meta-k">Confidence</div>'
                f'<div class="soc-rpt-meta-v soc-mono" style="color:{conf_color};">'
                f"{active_conf:.1f}%</div>"
                "</div></div>"
            )
            st.markdown(meta_grid_html, unsafe_allow_html=True)

            raw_mitre = active_report.get("mitre_mapping")
            mitre_mapping: Mapping[str, object] = (
                raw_mitre if isinstance(raw_mitre, Mapping) else {}
            )
            render_mitre_block(
                str(mitre_mapping.get("tactic", "N/A")),
                str(mitre_mapping.get("technique_id", "N/A")),
                str(mitre_mapping.get("technique_name", "N/A")),
                variant="compact",
            )

            incident_summary = (
                str(active_report.get("incident_summary", "")).strip()
                or "No summary recorded."
            )
            st.markdown(
                '<div class="soc-rpt-block">'
                '<div class="soc-rpt-block-title">Incident Summary</div>'
                '<div class="soc-rpt-block-text">'
                f"{html.escape(incident_summary)}</div>"
                "</div>",
                unsafe_allow_html=True,
            )

            analyst_notes = (
                str(active_report.get("analyst_notes", "")).strip()
                or "No analyst notes recorded."
            )
            st.markdown(
                '<div class="soc-rpt-block">'
                '<div class="soc-rpt-block-title">Analyst Notes</div>'
                '<div class="soc-rpt-block-text">'
                f"{html.escape(analyst_notes)}</div>"
                "</div>",
                unsafe_allow_html=True,
            )

            raw_actions = active_report.get("actions_taken")
            actions_list = (
                [str(item).strip() for item in raw_actions if str(item).strip()]
                if isinstance(raw_actions, list)
                else []
            )
            if actions_list:
                items_html = "".join(
                    f"<li>{html.escape(item)}</li>" for item in actions_list
                )
                actions_inner = f'<ul class="soc-rpt-actions-list">{items_html}</ul>'
            else:
                actions_inner = (
                    '<div class="soc-rpt-block-text" '
                    'style="color:#94A3B8;font-style:italic;">'
                    "No actions recorded."
                    "</div>"
                )
            st.markdown(
                '<div class="soc-rpt-block">'
                '<div class="soc-rpt-block-title">Actions Taken</div>'
                f"{actions_inner}</div>",
                unsafe_allow_html=True,
            )

    with tab_json:
        st.code(single_json, language="json")


def main() -> None:
    """Orchestrate the Reports / History archive and viewer page."""
    # Idempotent safeguard for standalone page execution in headless tests.
    init_session_state()

    reports = get_reports()
    total_reports = len(reports)
    render_header(total_reports)

    if not reports:
        with st.container(key="soc_card_reports_empty"):
            render_empty_state(
                title="No Investigation Reports Available",
                message=(
                    "Review an alert in Investigation & HITL Review to generate "
                    "a validated report, or click Reset Demo Data in the sidebar."
                ),
            )
        return

    search_query, selected_decisions, selected_severities, sort_by = render_filters(
        reports
    )
    filtered_reports = filter_and_sort_reports(
        reports=reports,
        search_query=search_query,
        decisions=selected_decisions,
        severities=selected_severities,
        sort_by=sort_by,
    )

    active_filter_count = sum(
        [
            1 if search_query.strip() else 0,
            1 if selected_decisions else 0,
            1 if selected_severities else 0,
        ]
    )
    render_result_line(
        shown_count=len(filtered_reports),
        total_count=total_reports,
        noun="reports",
        sort_by=sort_by,
        active_filter_count=active_filter_count,
    )

    if not filtered_reports:
        with st.container(key="soc_card_reports_no_match"):
            render_empty_state(
                title="No Matching Reports Found",
                message=(
                    "Try clearing active filters or adjusting your search keywords."
                ),
            )
        return

    # Use a local displayed_id when filters temporarily hide the persisted
    # selected_report_id so clearing filters restores the analyst's prior choice.
    visible_ids = [str(r.get("report_id", "")) for r in filtered_reports]
    persisted_id = get_selected_report_id() or ""
    displayed_id = (
        persisted_id if persisted_id in visible_ids else visible_ids[0]
    )
    active_index = next(
        (
            i
            for i, r in enumerate(filtered_reports)
            if str(r.get("report_id", "")) == displayed_id
        ),
        0,
    )
    active_report = filtered_reports[active_index]

    left_col, right_col = st.columns([1.05, 1.55], gap="medium")
    with left_col:
        render_archive_list(filtered_reports, active_index=active_index)
    with right_col:
        render_report_viewer(active_report)


main()
