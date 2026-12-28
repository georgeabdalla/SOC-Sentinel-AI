"""Alerts Queue — search, filter, sort, paginate, and ingest demo alerts."""

from __future__ import annotations

from collections.abc import Sequence

import pandas as pd
import streamlit as st
from streamlit.typing import UploadedFile

from components.constants import (
    ALERTS_PAGE_SIZE,
    MAX_CSV_UPLOAD_ROWS,
    SEVERITY_OPTIONS,
    STATUS_OPTIONS,
)
from components.data_loader import add_alerts, get_alert_counts, init_session_state
from components.filters import (
    ALERT_SORT_OPTIONS,
    filter_and_sort_alerts,
    get_attack_type_options,
    paginate_items,
)
from components.formatting import escape_markdown
from components.ingestion import (
    SAMPLE_CSV_CONTENT,
    build_synthetic_alert,
    cap_csv_dataframe,
    next_alert_id,
    parse_csv_alerts,
    read_uploaded_csv,
    validate_csv_columns,
)
from components.navigation import go_to_investigation
from components.state import (
    QUEUE_ATTACK_TYPE_KEY,
    QUEUE_CONFIDENCE_KEY,
    QUEUE_CSV_UPLOADER_KEY,
    QUEUE_FLASH_KEY,
    QUEUE_SEARCH_KEY,
    QUEUE_SEVERITY_KEY,
    QUEUE_SORT_KEY,
    QUEUE_STATUS_KEY,
    get_alerts,
    get_queue_page,
    is_csv_file_imported,
    mark_csv_file_imported,
    pop_flash,
    prune_multiselect_state,
    reset_queue_filters,
    set_flash,
    set_queue_page,
)
from components.types import Alert, AlertCounts
from components.ui import (
    render_alert_table,
    render_empty_state,
    render_page_header,
    render_result_line,
)

QUEUE_COL_WIDTHS: list[float] = [
    1.02,
    1.18,
    1.38,
    1.34,
    1.26,
    0.62,
    0.88,
    1.24,
    1.16,
]


def _handle_clear_filters() -> None:
    """Clear all Alerts Queue search, filter, and pagination states."""
    reset_queue_filters(ALERT_SORT_OPTIONS[0])


def _change_queue_page(delta: int) -> None:
    """Advance or rewind the current Alerts Queue page number."""
    set_queue_page(get_queue_page() + delta)


def _resolve_upload_file_id(uploaded_file: UploadedFile) -> str:
    """Extract a stable session-unique identifier for an uploaded CSV file."""
    raw_id = getattr(uploaded_file, "file_id", None)
    if raw_id:
        return str(raw_id)
    return f"{uploaded_file.name}:{uploaded_file.size}"


def _handle_add_test_alert() -> None:
    """Generate and append one synthetic test alert via ``on_click`` callback."""
    new_alert = build_synthetic_alert(get_alerts())
    try:
        add_alerts([new_alert])
    except ValueError:
        set_flash(
            QUEUE_FLASH_KEY,
            "ERROR:Could not add synthetic test alert because its ID already exists.",
        )
        return

    safe_id = escape_markdown(new_alert["alert_id"])
    safe_label = escape_markdown(new_alert["predicted_label"])
    safe_sev = escape_markdown(new_alert["severity"])
    set_flash(
        QUEUE_FLASH_KEY,
        f"Added test alert {safe_id} ({safe_label} · {safe_sev}) "
        "to the session queue.",
    )


def _handle_load_csv_rows(
    valid_alerts: list[Alert],
    rejected_count: int,
    file_id: str,
) -> None:
    """Import validated CSV rows once per uploaded ``file_id`` via callback."""
    if is_csv_file_imported(file_id) or not valid_alerts:
        return

    try:
        imported_alerts = add_alerts(valid_alerts)
    except ValueError:
        set_flash(
            QUEUE_FLASH_KEY,
            "ERROR:Could not import CSV rows because one or more alert IDs "
            "already exist in the session queue.",
        )
        return

    mark_csv_file_imported(file_id)
    row_word = "row" if len(imported_alerts) == 1 else "rows"
    rejected_word = "row" if rejected_count == 1 else "rows"
    rejected_note = (
        f" ({rejected_count} invalid {rejected_word} skipped)"
        if rejected_count > 0
        else ""
    )
    set_flash(
        QUEUE_FLASH_KEY,
        f"Imported {len(imported_alerts)} alert {row_word} "
        f"from CSV into the session queue{rejected_note}.",
    )


def render_header(counts: AlertCounts) -> None:
    """Render the Alerts Queue page header and one-shot notification banners."""
    render_page_header(
        title="Alerts Queue",
        subtitle="Filter, search, sort, and triage incoming network security alerts.",
        chip_text=f"{counts['pending']} Pending · {counts['total']} Total",
    )

    flash_msg = pop_flash(QUEUE_FLASH_KEY)
    if flash_msg:
        if flash_msg.startswith("ERROR:"):
            st.error(flash_msg.removeprefix("ERROR:"), icon=":material/error:")
        else:
            st.success(flash_msg, icon=":material/check_circle:")


def render_filters(
    attack_type_options: list[str],
) -> tuple[str, list[str], list[str], list[str], tuple[float, float], str]:
    """Render the search and multi-criteria filter panel."""
    with st.container(key="soc_card_queue_filters"):
        top_row_search, top_row_sort, top_row_clear = st.columns(
            [2.7, 1.35, 0.72], vertical_alignment="bottom"
        )
        with top_row_search:
            search_query = st.text_input(
                "Search Alerts",
                placeholder=(
                    "Search by Alert ID, IP address, attack type, "
                    "or MITRE ID (e.g. T1190)..."
                ),
                key=QUEUE_SEARCH_KEY,
            )
        with top_row_sort:
            sort_by = st.selectbox(
                "Sort By",
                options=ALERT_SORT_OPTIONS,
                index=0,
                key=QUEUE_SORT_KEY,
            )
        with top_row_clear:
            st.button(
                "Clear Filters",
                key="queue_clear_filters",
                icon=":material/filter_alt_off:",
                on_click=_handle_clear_filters,
                width="stretch",
            )

        f_sev, f_stat, f_atk, f_conf = st.columns(
            [1.05, 1.1, 1.35, 1.25], gap="small"
        )
        with f_sev:
            selected_severities = st.multiselect(
                "Severity",
                options=SEVERITY_OPTIONS,
                placeholder="All severities",
                key=QUEUE_SEVERITY_KEY,
            )
        with f_stat:
            selected_statuses = st.multiselect(
                "Status",
                options=STATUS_OPTIONS,
                placeholder="All statuses",
                key=QUEUE_STATUS_KEY,
            )
        with f_atk:
            selected_attack_types = st.multiselect(
                "Attack Type",
                options=attack_type_options,
                placeholder="All attack types",
                key=QUEUE_ATTACK_TYPE_KEY,
            )
        with f_conf:
            conf_range = st.slider(
                "Confidence %",
                min_value=0.0,
                max_value=100.0,
                value=(0.0, 100.0),
                step=1.0,
                key=QUEUE_CONFIDENCE_KEY,
            )

    return (
        search_query,
        selected_severities,
        selected_statuses,
        selected_attack_types,
        conf_range,
        sort_by,
    )


def render_pagination_controls(
    current_page: int,
    total_pages: int,
    start_num: int,
    end_num: int,
    total_filtered: int,
) -> None:
    """Render compact Previous / Next pagination controls when multiple pages exist."""
    if total_pages <= 1:
        return

    st.markdown('<hr class="soc-header-divider">', unsafe_allow_html=True)
    prev_col, info_col, next_col = st.columns(
        [1, 2.8, 1], vertical_alignment="center"
    )
    with prev_col:
        st.button(
            "← Previous",
            key="queue_prev_page",
            disabled=current_page <= 1,
            on_click=_change_queue_page,
            args=(-1,),
            width="stretch",
        )
    with info_col:
        info_html = (
            '<div class="soc-sub-meta" style="text-align:center;">'
            'Page <strong class="soc-mono" style="color:#F1F5F9;">'
            f"{current_page}</strong> of "
            '<strong class="soc-mono" style="color:#F1F5F9;">'
            f"{total_pages}</strong> · Rows "
            f'<span class="soc-mono">{start_num}–{end_num}</span> '
            f'of <span class="soc-mono">{total_filtered}</span>'
            "</div>"
        )
        st.markdown(info_html, unsafe_allow_html=True)
    with next_col:
        st.button(
            "Next →",
            key="queue_next_page",
            disabled=current_page >= total_pages,
            on_click=_change_queue_page,
            args=(1,),
            width="stretch",
        )


def render_queue_table(
    filtered_alerts: Sequence[Alert],
    total_alerts: int,
    sort_by: str,
    active_filter_count: int,
) -> None:
    """Render the result summary line, paginated alerts table, and page controls."""
    page_items, current_page, total_pages, start_num, end_num = paginate_items(
        filtered_alerts,
        page=get_queue_page(),
        page_size=ALERTS_PAGE_SIZE,
    )
    if current_page != get_queue_page():
        set_queue_page(current_page)

    if total_pages > 1:
        render_result_line(
            shown_count=len(page_items),
            total_count=len(filtered_alerts),
            noun="matching alerts",
            sort_by=sort_by,
            active_filter_count=active_filter_count,
            range_label=f"{start_num}–{end_num}",
        )
    else:
        render_result_line(
            shown_count=len(filtered_alerts),
            total_count=total_alerts,
            noun="alerts",
            sort_by=sort_by,
            active_filter_count=active_filter_count,
        )

    with st.container(key="soc_card_queue_table"):
        if not filtered_alerts:
            render_empty_state(
                title="No Matching Alerts Found",
                message=(
                    "Try clearing active filters, widening the confidence range, "
                    "or updating your search query."
                ),
            )
            return

        row_offset = (current_page - 1) * ALERTS_PAGE_SIZE
        render_alert_table(
            page_items,
            col_widths=QUEUE_COL_WIDTHS,
            header_container_key="soc_queue_header",
            row_key_prefix="soc_queue_row",
            button_key_prefix="queue_investigate",
            on_investigate=go_to_investigation,
            include_ports=True,
            tint_confidence=True,
            row_offset=row_offset,
        )
        render_pagination_controls(
            current_page=current_page,
            total_pages=total_pages,
            start_num=start_num,
            end_num=end_num,
            total_filtered=len(filtered_alerts),
        )


def render_ingestion_panel(alerts: Sequence[Alert]) -> None:
    """Render the collapsible mock alert generator and strict CSV upload panel."""
    with st.expander("Mock Data Ingestion (Demo Only)", expanded=False):
        ing_left, ing_right = st.columns([1, 1.45], gap="large")

        with ing_left:
            st.markdown(
                '<div class="soc-ingestion-title">Add Test Alert</div>'
                '<div class="soc-ingestion-desc">'
                "Append a realistic synthetic alert (in-memory only) cycling through "
                "SQL injection, DDoS, SSH brute-force, Bot C2, PortScan, and Benign "
                "edge cases. Disk files under <code>data/</code> are never modified."
                "</div>",
                unsafe_allow_html=True,
            )
            next_id_preview = next_alert_id(alerts)
            st.caption(f"Next generated ID: `{next_id_preview}` · Status: `Pending`")

            st.button(
                "Add Test Alert",
                key="queue_add_test_alert",
                type="primary",
                icon=":material/add_alert:",
                on_click=_handle_add_test_alert,
                width="stretch",
            )

        with ing_right:
            hdr_c, dl_c = st.columns([2.2, 1.2], vertical_alignment="center")
            with hdr_c:
                st.markdown(
                    '<div class="soc-ingestion-title">Upload CSV Flows</div>'
                    '<div class="soc-ingestion-desc">'
                    "Upload a <code>.csv</code> file (max "
                    f"{MAX_CSV_UPLOAD_ROWS} rows) with columns: "
                    "<code>src_ip</code>, <code>dst_ip</code>, "
                    "<code>dst_port</code>, <code>protocol</code>, "
                    "<code>predicted_label</code>, <code>confidence</code>, "
                    "<code>severity</code>."
                    "</div>",
                    unsafe_allow_html=True,
                )
            with dl_c:
                st.download_button(
                    "Download Sample CSV",
                    data=SAMPLE_CSV_CONTENT,
                    file_name="sample_soc_alerts.csv",
                    mime="text/csv",
                    icon=":material/download:",
                    key="queue_download_sample_csv",
                    width="stretch",
                )

            uploaded_file = st.file_uploader(
                "Upload CSV flows",
                type=["csv"],
                label_visibility="collapsed",
                key=QUEUE_CSV_UPLOADER_KEY,
            )

            if uploaded_file is None:
                return

            raw_df, parse_error = read_uploaded_csv(uploaded_file)
            if parse_error is not None or raw_df is None:
                st.error(
                    parse_error or "Could not parse the uploaded CSV file.",
                    icon=":material/error:",
                )
                return

            missing_cols = validate_csv_columns(raw_df)
            if missing_cols:
                cols_formatted = ", ".join(f"`{col}`" for col in missing_cols)
                st.error(
                    f"Missing required CSV columns: {cols_formatted}",
                    icon=":material/error:",
                )
                return

            if raw_df.empty:
                st.warning(
                    "The uploaded CSV contains zero data rows.",
                    icon=":material/warning:",
                )
                return

            capped_df, dropped_count = cap_csv_dataframe(
                raw_df, max_rows=MAX_CSV_UPLOAD_ROWS
            )
            if dropped_count > 0:
                st.warning(
                    f"Uploaded CSV contains {len(raw_df):,} rows. "
                    f"Ingestion is capped at the first {MAX_CSV_UPLOAD_ROWS} rows "
                    f"({dropped_count:,} excess rows ignored).",
                    icon=":material/warning:",
                )

            st.dataframe(
                capped_df,
                width="stretch",
                hide_index=True,
                height=min(220, 40 + 35 * len(capped_df)),
            )

            file_id = _resolve_upload_file_id(uploaded_file)
            already_imported = is_csv_file_imported(file_id)
            if already_imported:
                st.info(
                    "This uploaded CSV file has already been imported into the "
                    "session queue. Upload a different file or reset demo data "
                    "to import again.",
                    icon=":material/info:",
                )
                st.button(
                    "CSV Already Imported",
                    key="queue_load_csv_rows",
                    type="primary",
                    icon=":material/check:",
                    disabled=True,
                    width="stretch",
                )
                return

            valid_alerts, rejected_rows = parse_csv_alerts(capped_df, alerts)

            if rejected_rows:
                rej_word = "row" if len(rejected_rows) == 1 else "rows"
                st.warning(
                    f"{len(rejected_rows)} of {len(capped_df)} CSV {rej_word} "
                    "failed validation and will not be imported.",
                    icon=":material/warning:",
                )
                rejected_df = pd.DataFrame(rejected_rows).rename(
                    columns={
                        "row": "Row #",
                        "alert_id": "Alert ID",
                        "src_ip": "Source IP",
                        "dst_ip": "Destination IP",
                        "reason": "Rejection Reason",
                    }
                )
                st.dataframe(
                    rejected_df,
                    width="stretch",
                    hide_index=True,
                    height=min(220, 40 + 35 * len(rejected_df)),
                )

            st.button(
                f"Load CSV Rows into Queue ({len(valid_alerts)})",
                key="queue_load_csv_rows",
                type="primary",
                icon=":material/upload_file:",
                disabled=len(valid_alerts) == 0,
                on_click=_handle_load_csv_rows,
                args=(valid_alerts, len(rejected_rows), file_id),
                width="stretch",
            )


def main() -> None:
    """Orchestrate the Alerts Queue page."""
    # Idempotent safeguard for standalone page execution in headless tests.
    init_session_state()

    alerts = get_alerts()
    counts = get_alert_counts()
    attack_type_options = get_attack_type_options(alerts)
    prune_multiselect_state(QUEUE_ATTACK_TYPE_KEY, attack_type_options)

    render_header(counts)
    (
        search_query,
        selected_severities,
        selected_statuses,
        selected_attack_types,
        conf_range,
        sort_by,
    ) = render_filters(attack_type_options)

    filtered_alerts = filter_and_sort_alerts(
        alerts=alerts,
        search_query=search_query,
        severities=selected_severities,
        statuses=selected_statuses,
        attack_types=selected_attack_types,
        conf_range=conf_range,
        sort_by=sort_by,
    )
    active_filter_count = sum(
        [
            1 if search_query.strip() else 0,
            1 if selected_severities else 0,
            1 if selected_statuses else 0,
            1 if selected_attack_types else 0,
            1 if conf_range != (0.0, 100.0) else 0,
        ]
    )

    render_queue_table(
        filtered_alerts=filtered_alerts,
        total_alerts=len(alerts),
        sort_by=sort_by,
        active_filter_count=active_filter_count,
    )
    st.markdown('<div class="soc-spacer-sm"></div>', unsafe_allow_html=True)
    render_ingestion_panel(alerts)


main()
