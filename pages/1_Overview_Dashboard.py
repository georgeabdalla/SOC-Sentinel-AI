"""Overview Dashboard — live SOC posture KPIs, analytics, and urgent triage queue."""

from __future__ import annotations

from collections.abc import Sequence

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

from components.constants import SEVERITY_HEX, SEVERITY_ORDER, THEME
from components.data_loader import get_alert_counts, init_session_state
from components.filters import get_urgent_alerts
from components.navigation import go_to_alerts_queue, go_to_investigation
from components.state import (
    OVERVIEW_TIMELINE_GRANULARITY_KEY,
    get_alerts,
    get_reports,
)
from components.types import Alert, AlertCounts
from components.ui import (
    apply_plotly_dark_theme,
    render_alert_table,
    render_card_header,
    render_empty_state,
    render_kpi_card,
    render_page_header,
)

URGENT_COL_WIDTHS: list[float] = [
    1.06,
    1.22,
    1.12,
    1.04,
    1.48,
    0.68,
    0.9,
    1.14,
    1.18,
]


def _build_attack_type_chart(df: pd.DataFrame) -> go.Figure:
    """Build a horizontal bar chart of predicted attack labels sorted descending."""
    label_series = (
        df["predicted_label"].fillna("Unknown").astype(str)
        if "predicted_label" in df.columns
        else pd.Series(dtype=str)
    )
    counts_df = label_series.value_counts().reset_index()
    counts_df.columns = ["label", "count"]
    counts_df = counts_df.sort_values(
        by=["count", "label"], ascending=[True, False]
    ).reset_index(drop=True)

    colors = [
        "#22C55E" if str(lbl).strip().lower() == "benign" else THEME["accent"]
        for lbl in counts_df["label"]
    ]
    max_count = int(counts_df["count"].max()) if not counts_df.empty else 1

    fig = go.Figure(
        go.Bar(
            x=counts_df["count"],
            y=counts_df["label"],
            orientation="h",
            marker={
                "color": colors,
                "line": {"color": THEME["bg_card"], "width": 0.5},
            },
            text=counts_df["count"],
            textposition="outside",
            textfont={
                "family": "JetBrains Mono, Consolas, monospace",
                "color": THEME["text_primary"],
                "size": 11,
            },
            cliponaxis=False,
            hovertemplate="<b>%{y}</b><br>Alerts: %{x}<extra></extra>",
        )
    )
    apply_plotly_dark_theme(fig, height=295)
    fig.update_layout(
        margin={"l": 12, "r": 32, "t": 12, "b": 28},
        showlegend=False,
        xaxis={
            "range": [0, max(max_count * 1.22, 1.5)],
            "dtick": 1,
            "gridcolor": THEME["border"],
            "linecolor": THEME["border"],
            "zeroline": False,
            "tickfont": {
                "family": "JetBrains Mono, Consolas, monospace",
                "color": THEME["text_secondary"],
                "size": 11,
            },
            "title": {
                "text": "Alert Count",
                "font": {"color": THEME["text_secondary"], "size": 11},
            },
        },
        yaxis={
            "showgrid": False,
            "linecolor": THEME["border"],
            "tickfont": {"color": THEME["text_primary"], "size": 11},
            "automargin": True,
        },
    )
    return fig


def _build_severity_donut_chart(df: pd.DataFrame) -> go.Figure:
    """Build a donut chart of alert severity with total count centered inside."""
    sev_series = (
        df["severity"].fillna("Low").astype(str).str.strip().str.title()
        if "severity" in df.columns
        else pd.Series(dtype=str)
    )
    value_map = sev_series.value_counts().to_dict()

    labels = [sev for sev in SEVERITY_ORDER if value_map.get(sev, 0) > 0]
    values = [int(value_map[sev]) for sev in labels]
    colors = [SEVERITY_HEX[sev] for sev in labels]
    total_alerts = int(len(df))

    fig = go.Figure(
        go.Pie(
            labels=labels,
            values=values,
            hole=0.6,
            sort=False,
            marker={
                "colors": colors,
                "line": {"color": THEME["bg_card"], "width": 2},
            },
            textinfo="none",
            hovertemplate=(
                "<b>%{label}</b><br>Alerts: %{value} (%{percent})<extra></extra>"
            ),
        )
    )
    apply_plotly_dark_theme(fig, height=295)
    fig.update_layout(
        margin={"l": 12, "r": 12, "t": 12, "b": 46},
        showlegend=True,
        legend={
            "orientation": "h",
            "yanchor": "top",
            "y": -0.06,
            "xanchor": "center",
            "x": 0.5,
            "bgcolor": "rgba(0,0,0,0)",
            "font": {"color": THEME["text_secondary"], "size": 11},
        },
        annotations=[
            {
                "text": str(total_alerts),
                "x": 0.5,
                "y": 0.55,
                "showarrow": False,
                "font": {
                    "family": "JetBrains Mono, Consolas, monospace",
                    "size": 30,
                    "color": THEME["text_primary"],
                },
            },
            {
                "text": "TOTAL ALERTS",
                "x": 0.5,
                "y": 0.41,
                "showarrow": False,
                "font": {
                    "family": "Inter, system-ui, sans-serif",
                    "size": 10,
                    "color": THEME["text_secondary"],
                },
            },
        ],
    )
    return fig


def _build_timeline_chart(df: pd.DataFrame, granularity: str) -> go.Figure:
    """Build an interactive UTC alert volume area chart with 12H or Daily bins."""
    raw_timestamps = (
        df["timestamp"] if "timestamp" in df.columns else pd.Series(dtype=str)
    )
    ts_series = pd.to_datetime(raw_timestamps, utc=True, errors="coerce").dropna()
    if ts_series.empty:
        fig = go.Figure()
        apply_plotly_dark_theme(fig, height=255)
        return fig

    is_daily = granularity == "Daily"
    rule = "1D" if is_daily else "12h"
    counts = ts_series.dt.floor(rule).value_counts().sort_index()
    full_index = pd.date_range(
        start=counts.index.min(), end=counts.index.max(), freq=rule
    )
    timeline = counts.reindex(full_index, fill_value=0)

    if is_daily:
        tick_fmt = "%b %d"
        hover_labels = [t.strftime("%Y-%m-%d UTC") for t in timeline.index]
    else:
        tick_fmt = "%b %d\n%H:%M"
        hover_labels = [
            f"{t.strftime('%Y-%m-%d %H:%M')}–"
            f"{(t + pd.Timedelta(hours=12)).strftime('%H:%M')} UTC"
            for t in timeline.index
        ]

    max_y = int(timeline.max()) if not timeline.empty else 1
    x_pad = pd.Timedelta(hours=6 if is_daily else 3)
    x_min = timeline.index.min() - x_pad
    x_max = timeline.index.max() + x_pad

    fig = go.Figure(
        go.Scatter(
            x=timeline.index,
            y=timeline.values,
            mode="lines+markers",
            cliponaxis=False,
            line={"color": THEME["accent"], "width": 2.2},
            marker={
                "color": THEME["accent"],
                "size": 7,
                "line": {"color": THEME["bg_card"], "width": 1.5},
            },
            fill="tozeroy",
            fillcolor="rgba(56, 189, 248, 0.14)",
            customdata=hover_labels,
            hovertemplate="<b>%{customdata}</b><br>Alerts: %{y}<extra></extra>",
        )
    )
    apply_plotly_dark_theme(fig, height=255)
    fig.update_layout(
        margin={"l": 42, "r": 32, "t": 14, "b": 42},
        showlegend=False,
        xaxis={
            "range": [x_min, x_max],
            "tickmode": "array",
            "tickvals": list(timeline.index),
            "ticktext": [t.strftime(tick_fmt) for t in timeline.index],
            "gridcolor": THEME["border"],
            "linecolor": THEME["border"],
            "zeroline": False,
            "tickfont": {
                "family": "JetBrains Mono, Consolas, monospace",
                "color": THEME["text_secondary"],
                "size": 10,
            },
        },
        yaxis={
            "range": [0, max(max_y + 1, 2)],
            "dtick": 1,
            "gridcolor": THEME["border"],
            "linecolor": THEME["border"],
            "zerolinecolor": THEME["border"],
            "tickfont": {
                "family": "JetBrains Mono, Consolas, monospace",
                "color": THEME["text_secondary"],
                "size": 11,
            },
            "title": {
                "text": "Alerts",
                "font": {"color": THEME["text_secondary"], "size": 11},
            },
        },
    )
    return fig


def render_header(counts: AlertCounts) -> None:
    """Render the Overview Dashboard page header and live counter chip."""
    render_page_header(
        title="Overview Dashboard",
        subtitle="Operational posture, live alert volume, and urgent triage priorities.",
        chip_text=f"{counts['pending']} Pending · {counts['total']} Total",
    )


def render_kpi_strip(
    alerts: Sequence[Alert],
    counts: AlertCounts,
    total_reports: int,
) -> None:
    """Render the 5-column top KPI posture summary strip."""
    critical_count = sum(
        1 for a in alerts if str(a.get("severity", "")).strip().lower() == "critical"
    )
    high_count = sum(
        1 for a in alerts if str(a.get("severity", "")).strip().lower() == "high"
    )

    k1, k2, k3, k4, k5 = st.columns(5, gap="small")
    with k1:
        render_kpi_card(
            label="Total Alerts",
            value=counts["total"],
            subtext=f"{total_reports} reviewed reports",
            accent_color="#38BDF8",
        )
    with k2:
        render_kpi_card(
            label="Pending Review",
            value=counts["pending"],
            subtext="Awaiting analyst triage",
            accent_color="#38BDF8",
        )
    with k3:
        render_kpi_card(
            label="Critical & High",
            value=counts["critical_high"],
            subtext=f"{critical_count} Critical · {high_count} High",
            accent_color="#EF4444",
        )
    with k4:
        render_kpi_card(
            label="Confirmed Threats",
            value=counts["confirmed"],
            subtext=f"Escalated: {counts['escalated']}",
            accent_color="#22C55E",
        )
    with k5:
        render_kpi_card(
            label="False Positives",
            value=counts["false_positive"],
            subtext="Closed benign / authorized",
            accent_color="#94A3B8",
        )


def render_analytics_section(alerts: Sequence[Alert]) -> None:
    """Render the Attack Distribution, Severity Donut, and Volume Timeline charts."""
    alerts_df = pd.DataFrame(alerts) if alerts else pd.DataFrame()
    if alerts_df.empty:
        with st.container(key="soc_card_empty_analytics"):
            render_empty_state(
                title="No Alert Telemetry Available",
                message="Use Reset Demo Data in the sidebar to reload the mock dataset.",
            )
        return

    chart_left, chart_right = st.columns([1.35, 1], gap="medium")

    with chart_left:
        with st.container(key="soc_card_attack_dist"):
            render_card_header(
                title="Attack Type Distribution",
                subtitle="Alert counts by predicted traffic class",
            )
            attack_fig = _build_attack_type_chart(alerts_df)
            st.plotly_chart(
                attack_fig,
                width="stretch",
                theme=None,
                config={"displayModeBar": False},
                key="overview_attack_dist_chart",
            )

    with chart_right:
        with st.container(key="soc_card_severity_donut"):
            render_card_header(
                title="Severity Breakdown",
                subtitle="Distribution across risk tiers",
            )
            severity_fig = _build_severity_donut_chart(alerts_df)
            st.plotly_chart(
                severity_fig,
                width="stretch",
                theme=None,
                config={"displayModeBar": False},
                key="overview_severity_donut_chart",
            )

    st.markdown('<div class="soc-spacer-sm"></div>', unsafe_allow_html=True)

    with st.container(key="soc_card_timeline"):
        tl_header_col, tl_toggle_col = st.columns(
            [3.6, 1], vertical_alignment="center"
        )
        with tl_header_col:
            st.markdown(
                '<div class="soc-card-title">Alert Volume Timeline</div>'
                '<div class="soc-card-subtitle">'
                "Incoming alert frequency in UTC across the active window</div>",
                unsafe_allow_html=True,
            )
        with tl_toggle_col:
            granularity = st.segmented_control(
                "Timeline Granularity",
                options=["12H", "Daily"],
                default="12H",
                required=True,
                label_visibility="collapsed",
                key=OVERVIEW_TIMELINE_GRANULARITY_KEY,
                width="stretch",
            )
        active_granularity = granularity or "12H"
        timeline_fig = _build_timeline_chart(alerts_df, active_granularity)
        st.plotly_chart(
            timeline_fig,
            width="stretch",
            theme=None,
            config={"displayModeBar": False},
            key="overview_timeline_chart",
        )


def render_urgent_section(alerts: Sequence[Alert]) -> None:
    """Render the prioritized Critical/High Pending urgent triage table."""
    urgent_alerts = get_urgent_alerts(alerts)

    with st.container(key="soc_card_urgent_table"):
        hdr_left, hdr_right = st.columns([3.5, 1], vertical_alignment="center")
        with hdr_left:
            st.markdown(
                '<div class="soc-card-title">Urgent Alerts Requiring Triage</div>'
                '<div class="soc-card-subtitle">'
                f"{len(urgent_alerts)} pending Critical &amp; High alerts "
                "prioritized by severity, confidence, and recency</div>",
                unsafe_allow_html=True,
            )
        with hdr_right:
            if st.button(
                "View All Alerts →",
                key="overview_view_all_alerts",
                width="stretch",
            ):
                go_to_alerts_queue()

        if not urgent_alerts:
            render_empty_state(
                title="All Urgent Alerts Triaged",
                message=(
                    "No pending Critical or High severity alerts remain in the queue."
                ),
            )
            return

        render_alert_table(
            urgent_alerts,
            col_widths=URGENT_COL_WIDTHS,
            header_container_key="soc_urgent_header",
            row_key_prefix="soc_urgent_row",
            button_key_prefix="overview_investigate",
            on_investigate=go_to_investigation,
            include_ports=False,
            tint_confidence=False,
        )


def main() -> None:
    """Orchestrate the Overview Dashboard view."""
    # Idempotent safeguard for standalone page execution in headless tests.
    init_session_state()

    alerts = get_alerts()
    reports = get_reports()
    counts = get_alert_counts()

    render_header(counts)
    render_kpi_strip(alerts, counts, total_reports=len(reports))
    st.markdown('<div class="soc-spacer-sm"></div>', unsafe_allow_html=True)
    render_analytics_section(alerts)
    st.markdown('<div class="soc-spacer-sm"></div>', unsafe_allow_html=True)
    render_urgent_section(alerts)


main()
