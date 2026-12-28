"""Shared DRY UI components, dark theme utilities, and sidebar for SOC Sentinel AI."""

from __future__ import annotations

import html
import re
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Literal

import plotly.graph_objects as go
import streamlit as st
from streamlit.navigation.page import StreamlitPage

from components.constants import (
    FALLBACK_BADGE_COLORS,
    SEVERITY_COLORS,
    STATUS_COLORS,
    THEME,
)
from components.data_loader import get_alert_counts, reset_demo_data
from components.formatting import (
    UTC_COMPACT_FMT,
    confidence_color,
    format_utc,
    has_mitre_mapping,
    safe_confidence,
)
from components.state import get_reports
from components.types import Alert

PROJECT_ROOT = Path(__file__).resolve().parent.parent
STYLES_PATH = PROJECT_ROOT / "assets" / "styles.css"

_HEX_COLOR_RE = re.compile(r"^#[0-9A-Fa-f]{6}$")

_BRAND_SHIELD_SVG = (
    '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" '
    'stroke="currentColor" stroke-width="1.8" stroke-linecap="round" '
    'stroke-linejoin="round" aria-hidden="true">'
    '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>'
    '<circle cx="12" cy="11" r="2.8"/>'
    "</svg>"
)


def _safe_accent(accent_color: str) -> str:
    """Allow only valid 6-digit hex colors to prevent style injection."""
    return accent_color if _HEX_COLOR_RE.match(accent_color) else THEME["accent"]


@st.cache_data(show_spinner=False)
def _read_stylesheet(path_str: str, mtime_ns: int) -> str:
    """Read and cache global stylesheet text keyed by path and modification time."""
    _ = mtime_ns
    return Path(path_str).read_text(encoding="utf-8")


def load_css(styles_path: Path = STYLES_PATH) -> None:
    """Inject global SOC dark-theme stylesheet, warning cleanly if missing."""
    if not styles_path.is_file():
        st.warning(
            "Custom stylesheet 'assets/styles.css' was not found; "
            "using base dark theme.",
            icon=":material/warning:",
        )
        return
    try:
        css_text = _read_stylesheet(
            str(styles_path),
            styles_path.stat().st_mtime_ns,
        )
    except OSError:
        st.warning(
            "Unable to read 'assets/styles.css'; using base dark theme.",
            icon=":material/warning:",
        )
        return
    st.markdown(f"<style>{css_text}</style>", unsafe_allow_html=True)


def _build_badge(label: str, fg: str, bg: str, border: str) -> str:
    """Return escaped single-line HTML markup for a status or severity pill badge."""
    safe_label = html.escape(str(label))
    return (
        f'<span class="soc-badge" style="color:{fg};background-color:{bg};'
        f'border-color:{border};">'
        f'<span class="soc-badge-dot" style="background-color:{fg};"></span>'
        f"{safe_label}</span>"
    )


def render_severity_badge(severity: str) -> str:
    """Return escaped HTML pill badge markup for alert severity."""
    key = str(severity).strip().lower()
    fg, bg, border = SEVERITY_COLORS.get(key, FALLBACK_BADGE_COLORS)
    return _build_badge(severity, fg, bg, border)


def render_status_badge(status: str) -> str:
    """Return escaped HTML pill badge markup for workflow status."""
    key = str(status).strip().lower()
    fg, bg, border = STATUS_COLORS.get(key, FALLBACK_BADGE_COLORS)
    return _build_badge(status, fg, bg, border)


def render_kpi_card(
    label: str,
    value: str | int | float,
    subtext: str = "",
    accent_color: str = "#38BDF8",
) -> None:
    """Render a compact dark-themed KPI summary card."""
    safe_label = html.escape(str(label))
    safe_value = html.escape(str(value))
    safe_accent = _safe_accent(accent_color)
    subtext_html = (
        f'<div class="soc-kpi-subtext">{html.escape(str(subtext))}</div>'
        if subtext
        else ""
    )
    card_html = (
        f'<div class="soc-kpi-card" style="border-top-color:{safe_accent};">'
        f'<div class="soc-kpi-label">{safe_label}</div>'
        f'<div class="soc-kpi-value">{safe_value}</div>'
        f"{subtext_html}"
        "</div>"
    )
    st.markdown(card_html, unsafe_allow_html=True)


def render_page_header(title: str, subtitle: str = "", chip_text: str = "") -> None:
    """Render a consistent SOC page header bar."""
    safe_title = html.escape(title)
    subtitle_html = (
        f'<p class="soc-page-subtitle">{html.escape(subtitle)}</p>'
        if subtitle
        else ""
    )
    chip_html = (
        f'<span class="soc-header-chip">{html.escape(chip_text)}</span>'
        if chip_text
        else ""
    )
    header_html = (
        '<div class="soc-page-header">'
        f'<div><h1 class="soc-page-title">{safe_title}</h1>{subtitle_html}</div>'
        f"{chip_html}"
        "</div>"
    )
    st.markdown(header_html, unsafe_allow_html=True)


def render_card_header(title: str, subtitle: str = "") -> None:
    """Render a standardized dark card header with optional subtitle."""
    safe_title = html.escape(title)
    subtitle_html = (
        f'<div class="soc-card-subtitle">{html.escape(subtitle)}</div>'
        if subtitle
        else ""
    )
    header_html = (
        '<div class="soc-card-header">'
        f'<div><div class="soc-card-title">{safe_title}</div>{subtitle_html}</div>'
        "</div>"
    )
    st.markdown(header_html, unsafe_allow_html=True)


def render_empty_state(title: str, message: str) -> None:
    """Render a dashed dark empty-state callout box."""
    empty_html = (
        '<div class="soc-empty-state">'
        f'<div class="soc-empty-state-title">{html.escape(title)}</div>'
        f'<div class="soc-empty-state-text">{html.escape(message)}</div>'
        "</div>"
    )
    st.markdown(empty_html, unsafe_allow_html=True)


def render_result_line(
    shown_count: int,
    total_count: int,
    noun: str,
    sort_by: str,
    active_filter_count: int = 0,
    range_label: str | None = None,
) -> None:
    """Render the filter result summary line above an archive or queue list."""
    filter_word = "filter" if active_filter_count == 1 else "filters"
    filter_pill_html = (
        f'<span class="soc-result-pill">{active_filter_count} '
        f"{filter_word} active</span>"
        if active_filter_count > 0
        else ""
    )
    shown_display = (
        html.escape(range_label) if range_label is not None else str(shown_count)
    )
    safe_noun = html.escape(noun)
    safe_sort = html.escape(sort_by)
    line_html = (
        '<div class="soc-result-line">'
        '<div>Showing <strong class="soc-mono" style="color:#F1F5F9;">'
        f"{shown_display}</strong> of "
        f'<strong class="soc-mono" style="color:#F1F5F9;">{total_count}</strong> '
        f"{safe_noun}{filter_pill_html}</div>"
        f'<div style="color:#64748B;font-size:0.75rem;">Sorted by {safe_sort}</div>'
        "</div>"
    )
    st.markdown(line_html, unsafe_allow_html=True)


def render_mitre_block(
    tactic: str,
    technique_id: str,
    technique_name: str,
    *,
    variant: Literal["card", "compact"] = "card",
) -> None:
    """Render a MITRE ATT&CK tactic/technique block or benign fallback state."""
    is_mapped = has_mitre_mapping(tactic, technique_id, technique_name)
    safe_tactic = html.escape(tactic)
    safe_id = html.escape(technique_id)
    safe_name = html.escape(technique_name)

    if variant == "compact":
        if is_mapped:
            inner_html = (
                '<div class="soc-mitre-row">'
                f'<span class="soc-mitre-id-badge">{safe_id}</span>'
                f'<span class="soc-mitre-detail"><strong>{safe_name}</strong>'
                ' · <span style="color:#94A3B8;">Tactic:</span> '
                f'<strong style="color:#F1F5F9;">{safe_tactic}</strong></span>'
                "</div>"
            )
        else:
            inner_html = (
                '<div class="soc-mitre-empty" style="margin-top:0.25rem;">'
                "No MITRE ATT&amp;CK Mapping (Benign / No Threat Pattern)"
                "</div>"
            )
        block_html = (
            '<div class="soc-rpt-block">'
            '<div class="soc-rpt-block-title">MITRE ATT&amp;CK Mapping</div>'
            f"{inner_html}</div>"
        )
        st.markdown(block_html, unsafe_allow_html=True)
        return

    if is_mapped:
        card_html = (
            '<div class="soc-card-title">MITRE ATT&amp;CK Mapping</div>'
            '<div class="soc-card-subtitle">'
            "Mapped adversarial tactic and technique</div>"
            '<div class="soc-mitre-row">'
            f'<span class="soc-mitre-id-badge">{safe_id}</span>'
            f'<span class="soc-mitre-detail"><strong>{safe_name}</strong></span>'
            "</div>"
            '<div class="soc-mitre-tactic-line">'
            f'Tactic: <strong style="color:#F1F5F9;">{safe_tactic}</strong>'
            "</div>"
        )
    else:
        card_html = (
            '<div class="soc-card-title">MITRE ATT&amp;CK Mapping</div>'
            '<div class="soc-mitre-empty">'
            "No MITRE ATT&amp;CK Mapping (Benign / No Threat Pattern)"
            "</div>"
        )
    st.markdown(card_html, unsafe_allow_html=True)


def render_alert_table(
    alerts: Sequence[Alert],
    *,
    col_widths: Sequence[float],
    header_container_key: str,
    row_key_prefix: str,
    button_key_prefix: str,
    on_investigate: Callable[[str], None],
    include_ports: bool = False,
    tint_confidence: bool = False,
    row_offset: int = 0,
) -> None:
    """Render a dark card-styled alert action table for Overview or Alerts Queue."""
    src_header = "Source" if include_ports else "Source IP"
    dst_header = "Destination" if include_ports else "Destination IP"
    headers = [
        "Alert ID",
        "Timestamp (UTC)",
        src_header,
        dst_header,
        "Attack Type",
        "Conf.",
        "Severity",
        "Status",
        "Action",
    ]

    with st.container(key=header_container_key):
        header_cols = st.columns(
            list(col_widths), gap="small", vertical_alignment="center"
        )
        for col, label in zip(header_cols, headers, strict=True):
            with col:
                st.markdown(
                    f'<div class="soc-table-header">{html.escape(label)}</div>',
                    unsafe_allow_html=True,
                )
    st.markdown('<hr class="soc-header-divider">', unsafe_allow_html=True)

    for idx, alert in enumerate(alerts):
        row_index = row_offset + idx
        alert_id = str(alert.get("alert_id", ""))
        ts_compact = format_utc(alert.get("timestamp"), UTC_COMPACT_FMT)
        if include_ports:
            src_text = f"{alert.get('src_ip', '—')}:{alert.get('src_port', '—')}"
            dst_text = f"{alert.get('dst_ip', '—')}:{alert.get('dst_port', '—')}"
            protocol = str(alert.get("protocol", "")).strip().upper()
        else:
            src_text = str(alert.get("src_ip", "—"))
            dst_text = str(alert.get("dst_ip", "—"))
            protocol = ""

        attack_label = str(alert.get("predicted_label", "Unknown"))
        confidence = safe_confidence(alert.get("confidence"))
        severity = str(alert.get("severity", "Low"))
        status = str(alert.get("status", "Pending"))

        safe_id = html.escape(alert_id)
        safe_ts = html.escape(ts_compact)
        safe_src = html.escape(src_text)
        safe_dst = html.escape(dst_text)
        safe_proto = html.escape(protocol)
        safe_attack = html.escape(attack_label)
        proto_tag = (
            f'<span class="soc-proto-tag">{safe_proto}</span>' if safe_proto else ""
        )

        with st.container(key=f"{row_key_prefix}_{idx}"):
            row_cols = st.columns(
                list(col_widths), gap="small", vertical_alignment="center"
            )
            with row_cols[0]:
                st.markdown(
                    f'<div class="soc-cell soc-cell-id">{safe_id}</div>',
                    unsafe_allow_html=True,
                )
            with row_cols[1]:
                st.markdown(
                    '<div class="soc-cell soc-cell-mono soc-cell-muted">'
                    f"{safe_ts}</div>",
                    unsafe_allow_html=True,
                )
            with row_cols[2]:
                src_title = f' title="{safe_src}"' if include_ports else ""
                st.markdown(
                    f'<div class="soc-cell soc-cell-mono"{src_title}>'
                    f"{safe_src}</div>",
                    unsafe_allow_html=True,
                )
            with row_cols[3]:
                dst_title = f' title="{safe_dst}"' if include_ports else ""
                st.markdown(
                    f'<div class="soc-cell soc-cell-mono"{dst_title}>'
                    f"{safe_dst}{proto_tag}</div>",
                    unsafe_allow_html=True,
                )
            with row_cols[4]:
                st.markdown(
                    f'<div class="soc-cell" title="{safe_attack}">'
                    f"{safe_attack}</div>",
                    unsafe_allow_html=True,
                )
            with row_cols[5]:
                if tint_confidence:
                    conf_col = confidence_color(confidence)
                    conf_html = (
                        '<div class="soc-cell soc-cell-mono" '
                        f'style="color:{conf_col};font-weight:600;">'
                        f"{confidence:.1f}%</div>"
                    )
                else:
                    conf_html = (
                        '<div class="soc-cell soc-cell-mono">'
                        f"{confidence:.1f}%</div>"
                    )
                st.markdown(conf_html, unsafe_allow_html=True)
            with row_cols[6]:
                st.markdown(
                    '<div class="soc-badge-cell">'
                    f"{render_severity_badge(severity)}</div>",
                    unsafe_allow_html=True,
                )
            with row_cols[7]:
                st.markdown(
                    '<div class="soc-badge-cell">'
                    f"{render_status_badge(status)}</div>",
                    unsafe_allow_html=True,
                )
            with row_cols[8]:
                if st.button(
                    "Investigate",
                    key=f"{button_key_prefix}_{alert_id}_{row_index}",
                    width="stretch",
                ):
                    on_investigate(alert_id)

        if idx < len(alerts) - 1:
            st.markdown('<hr class="soc-row-divider">', unsafe_allow_html=True)


def apply_plotly_dark_theme(
    fig: go.Figure,
    title: str | None = None,
    height: int | None = None,
) -> go.Figure:
    """Apply SOC Sentinel AI dark color tokens and typography to a Plotly figure."""
    layout_kwargs: dict[str, object] = {
        "paper_bgcolor": THEME["bg_card"],
        "plot_bgcolor": THEME["bg_card"],
        "font": {
            "family": "Inter, system-ui, sans-serif",
            "color": THEME["text_secondary"],
            "size": 12,
        },
        "margin": {"l": 44, "r": 20, "t": 44 if title else 24, "b": 40},
        "hoverlabel": {
            "bgcolor": THEME["bg_hover"],
            "bordercolor": THEME["border"],
            "font": {
                "family": "Inter, system-ui, sans-serif",
                "color": THEME["text_primary"],
                "size": 12,
            },
        },
        "legend": {
            "bgcolor": "rgba(0,0,0,0)",
            "borderwidth": 0,
            "font": {"color": THEME["text_secondary"], "size": 11},
        },
        "xaxis": {
            "gridcolor": THEME["border"],
            "linecolor": THEME["border"],
            "zerolinecolor": THEME["border"],
            "tickfont": {"color": THEME["text_secondary"], "size": 11},
            "title": {"font": {"color": THEME["text_secondary"], "size": 12}},
        },
        "yaxis": {
            "gridcolor": THEME["border"],
            "linecolor": THEME["border"],
            "zerolinecolor": THEME["border"],
            "tickfont": {"color": THEME["text_secondary"], "size": 11},
            "title": {"font": {"color": THEME["text_secondary"], "size": 12}},
        },
    }

    if title is not None:
        layout_kwargs["title"] = {
            "text": title,
            "font": {
                "family": "Inter, system-ui, sans-serif",
                "color": THEME["text_primary"],
                "size": 14,
            },
            "x": 0.01,
            "xanchor": "left",
        }

    if height is not None:
        layout_kwargs["height"] = height

    fig.update_layout(**layout_kwargs)
    return fig


def render_sidebar(
    pages_dict: Mapping[str, StreamlitPage],
    active_page: StreamlitPage | None = None,
) -> None:
    """Render the persistent custom SOC sidebar with live counts and 4 page links."""
    counts = get_alert_counts()
    report_count = len(get_reports())

    with st.sidebar:
        brand_html = (
            '<div class="soc-brand">'
            f'<div class="soc-brand-icon">{_BRAND_SHIELD_SVG}</div>'
            "<div>"
            '<div class="soc-brand-title">SOC Sentinel AI</div>'
            '<div class="soc-brand-subtitle">AI-Assisted Triage Console</div>'
            "</div>"
            "</div>"
        )
        st.markdown(brand_html, unsafe_allow_html=True)

        pending_html = (
            '<div class="soc-pending-banner">'
            '<span class="soc-pending-label">'
            '<span class="soc-pending-dot"></span>'
            "Pending Review"
            "</span>"
            f'<span class="soc-pending-count">{counts["pending"]}</span>'
            "</div>"
        )
        st.markdown(pending_html, unsafe_allow_html=True)

        counters_html = (
            '<div class="soc-mini-stats">'
            '<div class="soc-mini-stat">'
            '<div class="soc-mini-stat-label">Total Alerts</div>'
            f'<div class="soc-mini-stat-value">{counts["total"]}</div>'
            "</div>"
            '<div class="soc-mini-stat">'
            '<div class="soc-mini-stat-label">Reports</div>'
            f'<div class="soc-mini-stat-value">{report_count}</div>'
            "</div>"
            "</div>"
        )
        st.markdown(counters_html, unsafe_allow_html=True)

        st.markdown(
            '<div class="soc-nav-section-label">Workspace</div>',
            unsafe_allow_html=True,
        )

        active_url_path = (
            getattr(active_page, "url_path", None) if active_page else None
        )
        for idx, (label, page) in enumerate(pages_dict.items()):
            page_url_path = getattr(page, "url_path", None)
            is_active = active_page is not None and (
                page is active_page
                or (active_url_path is not None and page_url_path == active_url_path)
            )
            nav_key = "soc_nav_active" if is_active else f"soc_nav_{idx}"
            with st.container(key=nav_key):
                st.page_link(page, label=label, width="stretch")

        st.markdown('<hr class="soc-sidebar-divider">', unsafe_allow_html=True)

        st.button(
            "Reset Demo Data",
            key="soc_reset_demo_data",
            icon=":material/restart_alt:",
            help="Reload fresh mock alerts and reports into session state.",
            on_click=reset_demo_data,
            width="stretch",
        )

        st.markdown(
            '<div class="soc-sidebar-footnote">'
            "Demo mode · In-memory session state only."
            "</div>",
            unsafe_allow_html=True,
        )
