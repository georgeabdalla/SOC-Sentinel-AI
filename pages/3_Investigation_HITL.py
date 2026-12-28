"""Investigation & HITL Review — flow telemetry, AI analysis, and analyst sign-off."""

from __future__ import annotations

import functools
import html
from collections.abc import Mapping

import streamlit as st
from streamlit.delta_generator import DeltaGenerator

from components.constants import (
    CONFIDENCE_MEDIUM_THRESHOLD,
    DEFAULT_ANALYST_NAME,
    FLOW_FEATURE_SPECS,
)
from components.data_loader import (
    get_alert_by_id,
    get_report_by_alert_id,
    init_session_state,
    save_hitl_decision,
)
from components.formatting import (
    UTC_FULL_FMT,
    confidence_color,
    escape_markdown,
    format_feature_value,
    format_utc,
    safe_confidence,
)
from components.navigation import go_to_alerts_queue, go_to_reports
from components.state import (
    HITL_ALERT_SELECTOR_KEY,
    HITL_FLASH_KEY,
    get_alerts,
    get_selected_alert_id,
    hitl_actions_key,
    hitl_analyst_key,
    hitl_notes_key,
    pop_flash,
    pop_hitl_feedback,
    select_alert,
    set_flash,
    set_hitl_feedback,
    sync_widget_key,
)
from components.types import Alert, Report
from components.ui import (
    render_card_header,
    render_empty_state,
    render_mitre_block,
    render_page_header,
    render_severity_badge,
    render_status_badge,
)


def _sync_selected_alert_from_widget() -> None:
    """Push dropdown selection changes back to session state."""
    raw_selected = st.session_state.get(HITL_ALERT_SELECTOR_KEY)
    select_alert(str(raw_selected) if raw_selected else None)


def _format_alert_option(
    alert_id: str,
    alert_lookup: Mapping[str, Alert],
) -> str:
    """Format an alert dropdown entry with ID, class, severity, and status."""
    rec = alert_lookup.get(alert_id)
    if rec is None:
        return alert_id
    label = rec.get("predicted_label", "Unknown")
    sev = rec.get("severity", "Low")
    status = rec.get("status", "Pending")
    return f"{alert_id} | {label} | {sev} | {status}"


def _submit_hitl_decision_callback(alert_id: str, decision: str) -> None:
    """Validate form state and persist HITL decision via ``on_click`` callback."""
    analyst_name = str(
        st.session_state.get(hitl_analyst_key(alert_id), DEFAULT_ANALYST_NAME)
    )
    analyst_notes = str(st.session_state.get(hitl_notes_key(alert_id), ""))
    actions_raw = str(st.session_state.get(hitl_actions_key(alert_id), ""))

    if not analyst_notes.strip():
        set_hitl_feedback(
            "warning",
            "Please enter Analyst Notes summarizing the evidence reviewed "
            "before saving a decision.",
        )
        return

    actions_list = [line.strip() for line in actions_raw.splitlines() if line.strip()]
    try:
        saved = save_hitl_decision(
            alert_id=alert_id,
            decision=decision,
            analyst_name=analyst_name,
            analyst_notes=analyst_notes,
            actions_taken=actions_list,
        )
    except (KeyError, ValueError) as exc:
        detail = exc.args[0] if exc.args else str(exc)
        set_hitl_feedback(
            "error",
            f"Unable to save decision: {escape_markdown(detail)}",
        )
        return

    safe_dec = escape_markdown(saved["decision"])
    safe_aid = escape_markdown(alert_id)
    safe_rid = escape_markdown(saved["report_id"])
    safe_ts = escape_markdown(saved["reviewed_at"])
    set_flash(
        HITL_FLASH_KEY,
        f"Saved decision '{safe_dec}' for {safe_aid} "
        f"(Report {safe_rid} · {safe_ts}).",
    )


def _render_inline_feedback(feedback_slot: DeltaGenerator) -> None:
    """Render any queued validation warning or error inside ``feedback_slot``."""
    feedback = pop_hitl_feedback()
    if feedback is None:
        return
    level, message = feedback
    if level == "warning":
        feedback_slot.warning(message, icon=":material/warning:")
    else:
        feedback_slot.error(message, icon=":material/error:")


def render_header(current_id: str) -> None:
    """Render the page header and one-shot save confirmation banner."""
    render_page_header(
        title="Investigation & HITL Review",
        subtitle=(
            "Inspect flow telemetry, review AI triage analysis, "
            "and record analyst decisions."
        ),
        chip_text=current_id,
    )

    flash_msg = pop_flash(HITL_FLASH_KEY)
    if flash_msg:
        st.success(flash_msg, icon=":material/check_circle:")


def render_selector_bar(
    alert_ids: list[str],
    alert_lookup: Mapping[str, Alert],
    active_alert: Alert,
    existing_report: Report | None,
) -> str:
    """Render the synchronized alert selector card and return formatted UTC time."""
    option_formatter = functools.partial(
        _format_alert_option, alert_lookup=alert_lookup
    )

    with st.container(key="soc_card_hitl_selector"):
        sel_back, sel_drop = st.columns([0.92, 3.6], vertical_alignment="bottom")
        with sel_back:
            if st.button(
                "← Alerts Queue",
                key="hitl_back_to_queue",
                width="stretch",
            ):
                go_to_alerts_queue()
        with sel_drop:
            st.selectbox(
                "Selected Alert",
                options=alert_ids,
                format_func=option_formatter,
                key=HITL_ALERT_SELECTOR_KEY,
                on_change=_sync_selected_alert_from_widget,
            )

        severity = str(active_alert.get("severity", "Low"))
        status = str(active_alert.get("status", "Pending"))
        ts_utc = format_utc(active_alert.get("timestamp"), UTC_FULL_FMT)
        reviewed_html = ""
        if existing_report is not None:
            rpt_id = html.escape(str(existing_report.get("report_id", "")))
            rpt_ts = html.escape(
                format_utc(existing_report.get("reviewed_at"), UTC_FULL_FMT)
            )
            reviewed_html = (
                '<span class="soc-reviewed-pill">'
                f"Reviewed · {rpt_id} · {rpt_ts}</span>"
            )

        meta_strip = (
            '<div class="soc-hitl-meta-row">'
            f"{render_severity_badge(severity)}"
            f"{render_status_badge(status)}"
            f'<span class="soc-meta-ts">{html.escape(ts_utc)}</span>'
            f"{reviewed_html}"
            "</div>"
        )
        st.markdown(meta_strip, unsafe_allow_html=True)

    return ts_utc


def render_telemetry_section(
    current_id: str,
    active_alert: Alert,
    ts_utc: str,
) -> None:
    """Render Section A: Network Endpoint Tuple, ML Prediction, and Flow Features."""
    st.markdown(
        '<div class="soc-section-heading">'
        "Section A · Alert &amp; Flow Telemetry</div>",
        unsafe_allow_html=True,
    )

    net_col, pred_col = st.columns([1.08, 1], gap="medium")

    src_ip = str(active_alert.get("src_ip", "—"))
    src_port = str(active_alert.get("src_port", "—"))
    dst_ip = str(active_alert.get("dst_ip", "—"))
    dst_port = str(active_alert.get("dst_port", "—"))
    protocol = str(active_alert.get("protocol", "TCP")).strip().upper()
    predicted_label = str(active_alert.get("predicted_label", "Unknown"))
    confidence = safe_confidence(active_alert.get("confidence"))
    conf_color = confidence_color(confidence)

    with net_col:
        with st.container(key="soc_card_hitl_endpoint"):
            endpoint_html = (
                '<div class="soc-card-title">Network Endpoint Tuple</div>'
                '<div class="soc-endpoint-tuple">'
                f"{html.escape(src_ip)}:{html.escape(src_port)}"
                '<span class="soc-endpoint-arrow">→</span>'
                f"{html.escape(dst_ip)}:{html.escape(dst_port)}"
                f'<span class="soc-proto-tag">{html.escape(protocol)}</span>'
                "</div>"
                '<div class="soc-sub-meta">Alert ID: '
                '<span class="soc-mono" style="color:#38BDF8;">'
                f"{html.escape(current_id)}</span>"
                ' · Observed: <span class="soc-mono">'
                f"{html.escape(ts_utc)}</span></div>"
            )
            st.markdown(endpoint_html, unsafe_allow_html=True)

    with pred_col:
        with st.container(key="soc_card_hitl_prediction"):
            low_conf_html = (
                '<div class="soc-low-conf-note">'
                "Low model confidence (&lt;70%). Carefully verify raw flow "
                "telemetry and authorized activity before finalizing a triage "
                "decision."
                "</div>"
                if confidence < CONFIDENCE_MEDIUM_THRESHOLD
                else ""
            )
            prediction_html = (
                '<div class="soc-card-title">ML Classifier Prediction</div>'
                '<div class="soc-prediction-row">'
                '<span class="soc-prediction-label">'
                f"{html.escape(predicted_label)}</span>"
                f'<span class="soc-prediction-conf" style="color:{conf_color};">'
                f"{confidence:.1f}%</span>"
                "</div>"
                '<div class="soc-conf-track">'
                f'<div class="soc-conf-fill" style="width:{confidence:.1f}%;'
                f'background-color:{conf_color};"></div>'
                "</div>"
                f"{low_conf_html}"
            )
            st.markdown(prediction_html, unsafe_allow_html=True)

    st.markdown('<div class="soc-spacer-sm"></div>', unsafe_allow_html=True)

    raw_ff = active_alert.get("flow_features")
    flow_features: Mapping[str, object] = (
        raw_ff if isinstance(raw_ff, Mapping) else {}
    )
    tiles_markup: list[str] = []
    for feat_key, feat_label, feat_unit, is_float in FLOW_FEATURE_SPECS:
        formatted_val = format_feature_value(
            flow_features.get(feat_key), is_float
        )
        unit_html = (
            f'<span class="soc-feature-unit">{html.escape(feat_unit)}</span>'
            if feat_unit
            else ""
        )
        tiles_markup.append(
            '<div class="soc-feature-tile">'
            f'<div class="soc-feature-key" title="{html.escape(feat_key)}">'
            f"{html.escape(feat_label)}</div>"
            '<div class="soc-feature-val">'
            f"{html.escape(formatted_val)}{unit_html}</div>"
            "</div>"
        )

    features_card_html = (
        '<div class="soc-card-header">'
        "<div>"
        '<div class="soc-card-title">Flow Features</div>'
        '<div class="soc-card-subtitle">'
        "Extracted packet &amp; timing metrics for this network flow"
        "</div>"
        "</div>"
        "</div>"
        f'<div class="soc-features-grid">{"".join(tiles_markup)}</div>'
    )
    with st.container(key="soc_card_hitl_features"):
        st.markdown(features_card_html, unsafe_allow_html=True)


def render_analysis_section(active_alert: Alert) -> None:
    """Render Section B: Incident Summary, Recommended Action, and MITRE Mapping."""
    st.markdown(
        '<div class="soc-section-heading">'
        "Section B · AI Agent Analysis &amp; MITRE ATT&amp;CK Mapping</div>",
        unsafe_allow_html=True,
    )

    analysis_left, analysis_right = st.columns([1.3, 1], gap="medium")

    summary_text = (
        str(active_alert.get("summary", "")).strip() or "No summary provided."
    )
    rec_action_text = (
        str(active_alert.get("recommended_action", "")).strip()
        or "No recommended action provided."
    )
    mitre_tactic = str(active_alert.get("mitre_tactic", "N/A"))
    mitre_tech_id = str(active_alert.get("mitre_technique_id", "N/A"))
    mitre_tech_name = str(active_alert.get("mitre_technique_name", "N/A"))

    with analysis_left:
        with st.container(key="soc_card_hitl_summary"):
            summary_html = (
                '<div class="soc-card-title">Incident Summary</div>'
                f'<div class="soc-analysis-body">{html.escape(summary_text)}</div>'
                '<div class="soc-action-callout">'
                '<div class="soc-card-subtitle" '
                'style="color:#38BDF8;font-weight:600;text-transform:uppercase;'
                'letter-spacing:0.05em;font-size:0.68rem;">Recommended Action</div>'
                '<div class="soc-action-callout-text">'
                f"{html.escape(rec_action_text)}</div>"
                "</div>"
            )
            st.markdown(summary_html, unsafe_allow_html=True)

    with analysis_right:
        with st.container(key="soc_card_hitl_mitre"):
            render_mitre_block(
                mitre_tactic,
                mitre_tech_id,
                mitre_tech_name,
                variant="card",
            )


def render_decision_panel(
    current_id: str,
    existing_report: Report | None,
) -> None:
    """Render Section C: Human-in-the-Loop analyst review form and actions."""
    st.markdown(
        '<div class="soc-section-heading">'
        "Section C · Human-in-the-Loop (HITL) Decision Panel</div>",
        unsafe_allow_html=True,
    )

    default_analyst = (
        str(existing_report.get("analyst_name", DEFAULT_ANALYST_NAME))
        if existing_report is not None
        else DEFAULT_ANALYST_NAME
    )
    default_notes = (
        str(existing_report.get("analyst_notes", ""))
        if existing_report is not None
        else ""
    )
    default_actions = (
        "\n".join(str(x) for x in existing_report.get("actions_taken", []))
        if existing_report is not None
        and isinstance(existing_report.get("actions_taken"), list)
        else ""
    )

    with st.container(key="soc_card_hitl_decision"):
        panel_subtitle = (
            f"Editing existing report {existing_report['report_id']} — "
            "saving updates it in place inside session state."
            if existing_report is not None
            else (
                "Record your review notes and actions taken, then choose "
                "a final triage decision."
            )
        )
        render_card_header(
            title="Analyst Review & Disposition",
            subtitle=panel_subtitle,
        )

        st.text_input(
            "Analyst Name",
            value=default_analyst,
            key=hitl_analyst_key(current_id),
            placeholder=f"e.g., {DEFAULT_ANALYST_NAME}",
        )

        notes_col, actions_col = st.columns([1.15, 1], gap="medium")
        with notes_col:
            st.text_area(
                "Analyst Notes *",
                value=default_notes,
                key=hitl_notes_key(current_id),
                height=135,
                placeholder=(
                    "Document evidence checked (firewall/WAF logs, CMDB scan "
                    "window, auth.log, DNS history) and rationale for your "
                    "decision..."
                ),
            )
        with actions_col:
            st.text_area(
                "Actions Taken (one per line)",
                value=default_actions,
                key=hitl_actions_key(current_id),
                height=135,
                placeholder=(
                    "Blocked source IP at perimeter firewall\n"
                    "Verified host auth.log for unauthorized logins\n"
                    "Notified Network Operations team"
                ),
            )

        btn_confirm_col, btn_fp_col, btn_esc_col = st.columns(3, gap="small")
        feedback_slot = st.empty()
        _render_inline_feedback(feedback_slot)

        with btn_confirm_col:
            with st.container(key="hitl_btn_confirm"):
                st.button(
                    "Confirm Threat",
                    key=f"hitl_submit_confirm_{current_id}",
                    icon=":material/verified_user:",
                    on_click=_submit_hitl_decision_callback,
                    args=(current_id, "Confirmed"),
                    width="stretch",
                )
        with btn_fp_col:
            with st.container(key="hitl_btn_fp"):
                st.button(
                    "Mark False Positive",
                    key=f"hitl_submit_fp_{current_id}",
                    icon=":material/check_circle:",
                    on_click=_submit_hitl_decision_callback,
                    args=(current_id, "False Positive"),
                    width="stretch",
                )
        with btn_esc_col:
            with st.container(key="hitl_btn_escalate"):
                st.button(
                    "Escalate",
                    key=f"hitl_submit_escalate_{current_id}",
                    icon=":material/priority_high:",
                    on_click=_submit_hitl_decision_callback,
                    args=(current_id, "Escalated"),
                    width="stretch",
                )

        if existing_report is not None:
            st.markdown('<hr class="soc-header-divider">', unsafe_allow_html=True)
            rpt_info_col, rpt_btn_col = st.columns(
                [2.8, 1.2], vertical_alignment="center"
            )
            with rpt_info_col:
                rpt_id_safe = html.escape(str(existing_report.get("report_id", "")))
                rpt_dec_safe = html.escape(str(existing_report.get("decision", "")))
                stored_html = (
                    '<div class="soc-sub-meta">Stored report: '
                    '<span class="soc-mono" style="color:#38BDF8;font-weight:600;">'
                    f"{rpt_id_safe}</span>"
                    ' · Decision: <strong style="color:#F1F5F9;">'
                    f"{rpt_dec_safe}</strong>"
                    ' · Status: <span class="soc-mono">validated</span></div>'
                )
                st.markdown(stored_html, unsafe_allow_html=True)
            with rpt_btn_col:
                if st.button(
                    "View in Reports / History →",
                    key=f"hitl_view_report_{current_id}",
                    width="stretch",
                ):
                    go_to_reports(str(existing_report["report_id"]))


def main() -> None:
    """Orchestrate the Investigation & HITL Review page."""
    # Idempotent safeguard for standalone page execution in headless tests.
    init_session_state()

    alerts = get_alerts()
    alert_ids = list(
        dict.fromkeys(
            str(a.get("alert_id", ""))
            for a in alerts
            if str(a.get("alert_id", "")).strip()
        )
    )

    if not alerts or not alert_ids:
        render_page_header(
            title="Investigation & HITL Review",
            subtitle=(
                "Inspect flow telemetry, review AI triage analysis, "
                "and record analyst decisions."
            ),
            chip_text="No Alerts",
        )
        with st.container(key="soc_card_hitl_empty"):
            render_empty_state(
                title="No Alerts Available for Investigation",
                message=(
                    "Use Reset Demo Data in the sidebar to reload the mock dataset."
                ),
            )
        return

    current_id = get_selected_alert_id()
    if (
        not current_id
        or get_alert_by_id(current_id) is None
        or current_id not in alert_ids
    ):
        current_id = alert_ids[0]
        select_alert(current_id)

    sync_widget_key(HITL_ALERT_SELECTOR_KEY, current_id)

    alert_lookup: dict[str, Alert] = {}
    for item in alerts:
        aid = str(item.get("alert_id", ""))
        if aid and aid not in alert_lookup:
            alert_lookup[aid] = item

    active_alert = alert_lookup[current_id]
    existing_report = get_report_by_alert_id(current_id)

    render_header(current_id)
    ts_utc = render_selector_bar(
        alert_ids=alert_ids,
        alert_lookup=alert_lookup,
        active_alert=active_alert,
        existing_report=existing_report,
    )
    render_telemetry_section(current_id, active_alert, ts_utc)
    render_analysis_section(active_alert)
    render_decision_panel(current_id, existing_report)


main()
