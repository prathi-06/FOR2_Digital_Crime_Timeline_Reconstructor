"""ChronoTrust Final · read-only forensic timeline workspace."""

import hashlib
import os
import sqlite3
from collections import Counter
from html import escape
from pathlib import Path

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

from eval.evaluate import run
from eval.provenance import comparison_for, memberships, reference_row, summary
from eval.records import flag_ids, read_db
from export.report import report
from export.timeline import MODES, chart, timeline_rows
from export.timesketch import csv_text, manifest, manifest_csv, rows
from ui.overview import overview_html
from ingest.live_import import (
    COMMON_TIMESTAMP_FORMATS,
    COMMON_TIMEZONES,
    build_and_run_live_investigation,
    validate_and_preview_upload,
)

ROOT = Path(__file__).resolve().parent
FIXTURE = ROOT / "fixtures/sample.db"
REAL = ROOT / "data/chronotrust.db"
PUBLIC_DB = ROOT / "datasets/public/chronotrust_public.db"
UPLOADS_DIR = ROOT / "datasets/uploads"
SAMPLE_KEY = ROOT / "fixtures/sample_ground_truth.json"
st.set_page_config(
    page_title="ChronoTrust · Forensic investigation", layout="wide", page_icon="◷"
)
st.html("<style>" + (ROOT / "ui/styles.css").read_text(encoding="utf-8") + "</style>")


def text(value):
    return escape(str(value)) if value is not None else "—"


def heading(name):
    st.html(f'<div class="paneltitle">{text(name)}</div>')


def table(records, keys=None):
    if records:
        df = pd.DataFrame(records)
        if keys:
            df = df.reindex(columns=keys)
        st.dataframe(df, hide_index=True, width="stretch")
    else:
        st.caption("No records available in this selection.")


def raw_card(db, i):
    e = db.events[i]
    index_type = (
        "record" if str(e.get("file_name")).lower().endswith(".json") else "line"
    )
    st.html(
        f"<strong>{text(i)} &nbsp; · &nbsp; {text(e.get('file_name'))} &nbsp; / &nbsp; {index_type} {text(e.get('line_no'))}</strong>"
    )
    st.code(
        e.get("raw_text") or "Raw record unavailable", language=None, wrap_lines=True
    )
    if index_type == "record":
        st.caption(
            "JSON array index starts at 1. The backend reserializes this object. The hash covers the original file."
        )
    st.caption("Source SHA-256 as recorded")
    st.code(
        db.sources[e["source_id"]].get("sha256") or "Unavailable",
        language=None,
        wrap_lines=True,
    )


def inspect_event(db, ids):
    heading("Evidence inspector")
    if not ids:
        st.info("No events in this source selection.")
        return
    sorted_ids = sorted(ids)
    if len(sorted_ids) > 300:
        page_size = 100
        total_pages = (len(sorted_ids) + page_size - 1) // page_size
        page = st.number_input("Event list page", min_value=1, max_value=total_pages, value=1, step=1)
        start_i = (int(page) - 1) * page_size
        page_ids = sorted_ids[start_i : start_i + page_size]
        st.caption(f"Showing events {start_i + 1}–{min(start_i + page_size, len(sorted_ids))} of {len(sorted_ids)}")
    else:
        page_ids = sorted_ids
    selected = st.selectbox(
        "Event ID",
        page_ids,
        format_func=lambda i: f"{i}   ·   {db.events[i].get('message', '')}",
    )
    ev = db.evidence(selected)
    e = ev["event"]
    if e.get("clock_status") == "conflicting":
        st.warning(
            "This event is quarantined from ordering and export. Any recorded estimate or bounds below remain disputed."
        )
    elif len(ev["candidates"]) > 1:
        st.info(
            "Alternative intervals are listed separately. A gap between alternatives is excluded."
        )
    elif e.get("time_basis") == "bounded" and not e.get("best_utc"):
        st.info(
            "Sequence bounds only. No representative time is available. This record stays out of the point-time CSV."
        )
    with st.container(border=True):
        raw_card(db, selected)
        cols = st.columns(2)
        for n, key in enumerate(
            (
                "raw_timestamp",
                "normalized_utc",
                "clock_status",
                "time_basis",
                "best_utc",
                "sequence_value",
            )
        ):
            label = {
                "best_utc": "Representative estimate (UTC)",
                "normalized_utc": "UTC before correction",
            }.get(key, key.replace("_", " ").capitalize())
            cols[n % 2].html(
                f'<div class="eyebrow">{label}</div><div style="overflow-wrap:anywhere">{text(e.get(key))}</div>'
            )
        with st.expander("Recorded entities"):
            st.code(e.get("entities_json") or "{}", language="json", wrap_lines=True)
    st.markdown("**Final candidates · UTC**")
    if ev["candidates"]:
        table(
            [
                dict(
                    candidate_id=c,
                    start_inclusive=a.isoformat(),
                    end_exclusive=b.isoformat(),
                    width_s=(b - a).total_seconds(),
                    segment_id=s,
                )
                for a, b, c, s in ev["candidates"]
            ]
        )
    else:
        st.warning("No defensible final interval available.")
    st.markdown("**Event anchors**")
    table([a for a in memberships(db, [e["source_id"]]) if a["event_id"] == selected])
    st.markdown("**Applicable clock segments**")
    table(ev["segments"])
    st.markdown("**Relationships**")
    st.caption(
        "Only order edges constrain time. Associations indicate shared attributes alone."
    )
    table(ev["edges"])
    st.caption(
        "Incident edges only. Validation follows multi-step order paths and excludes conflicts. A missing direct edge does not rule out an indirect path."
    )
    st.markdown("**Findings and reasons**")
    for f in ev["flags"]:
        st.text(f"{f.get('flag_type')} · {f.get('explanation')}")
    if not ev["flags"]:
        st.caption("No flag references this record.")


def clocks(db, sources, segments, anchors):
    heading("Clock analysis")
    st.caption(
        "Signed seconds added to normalized UTC. Amber marks uncertain boundaries. Validated counts include policy-approved anchors, even when a robust fit rejects an outlier."
    )
    st.caption("Clock offsets rely on observed anchors and declared trust policies. Corrections beyond the last anchor are assumption-dependent; hidden changes may remain undetected. Continuous drift is not modeled.")
    provenance = summary(db, sources)
    st.html(
        '<div class="stats">'
        + "".join(
            f'<div class="stat"><div>{k}</div><strong style="color:{color}">{text(provenance[field])}</strong></div>'
            for k, field, color in [
                ("Candidates", "candidates", "#eef2fc"),
                ("Validated", "validated", "#669bff"),
                ("Policy rejected", "policy_rejected", "#ffc078"),
                ("Fit inliers", "inliers", "#57d3a1"),
                ("Fit outliers", "fit_rejected", "#ff8193"),
                ("Unassigned", "unassigned", "#a9bbd1"),
            ]
        )
        + "</div>"
    )
    st.caption(
        "Anchor counts refer to observations. One event may supply several. A dash means the fit membership was not recorded."
    )
    if any(r.get("boundary_uncertain") and r.get("start_seq") is None for r in segments):
        st.warning(
            "Several clock offsets fit the evidence. Without a trusted record sequence, "
            "the offsets are alternatives. Unanchored records have no single time estimate."
        )
    if any(r.get("boundary_uncertain") and r.get("start_seq") is not None for r in segments):
        st.warning(
            "Overlapping sequence ranges indicate uncertain boundaries. A record in the overlap can have separate alternatives."
        )
    plotted = [s for s in segments if isinstance(s.get("offset_s"), (int, float))]
    if plotted:
        fig = go.Figure()
        for s in plotted:
            x = s["offset_s"]
            bounds = (
                ("candidate offset" if s.get("boundary_uncertain") else "all records")
                if s.get("start_seq") is None and s.get("end_seq") is None
                else f"{s.get('start_seq')} – {s.get('end_seq')}"
            )
            y = f"{escape(s['source_id'])}   /   {bounds}"
            color = "#ffc078" if s.get("boundary_uncertain") else "#57d3a1"
            fig.add_trace(
                go.Scatter(
                    x=[0, x],
                    y=[y, y],
                    mode="lines+markers",
                    line=dict(color=color, width=3),
                    marker=dict(size=[0, 11]),
                    name=str(s.get("segment_id")),
                    hovertext=escape(str(s.get("evidence_text"))),
                    hovertemplate="%{x} s · %{hovertext}<extra></extra>",
                )
            )
        fig.update_layout(
            showlegend=False,
            height=185 + len(plotted) * 37,
            xaxis_title="Correction (seconds)",
            margin=dict(l=140, t=10, b=58),
            yaxis_automargin=True,
            paper_bgcolor="rgba(0,0,0,0)",
            plot_bgcolor="#0b1320",
            font_color="#aab8cd",
            xaxis_gridcolor="#22304a",
            yaxis_gridcolor="#22304a",
        )
        st.plotly_chart(fig, theme=None, config={"displayModeBar": False})
    for s in sources:
        valid = [a for a in anchors if db.events[a["event_id"]]["source_id"] == s]
        with st.container(border=True):
            st.html(
                f"<strong>{text(s)}</strong> &nbsp; · &nbsp; {text(db.sources[s].get('clock_state'))} &nbsp; · &nbsp; {len(valid)} validated anchors"
            )
            records = [
                {
                    **r,
                    "validated_anchors": sum(
                        db.events[a["event_id"]].get("segment_id")
                        == r.get("segment_id")
                        for a in valid
                    ),
                }
                for r in segments
                if r["source_id"] == s
            ]
            table(
                records,
                [
                    "segment_id",
                    "start_seq",
                    "end_seq",
                    "offset_s",
                    "validated_anchors",
                    "method",
                    "boundary_uncertain",
                ],
            )
            for r in records:
                st.text(f"{r.get('segment_id')} · {r.get('evidence_text')}")
            with st.expander("Anchor records · " + s):
                table(
                    memberships(db, [s]),
                    [
                        "anchor_id",
                        "event_id",
                        "fit",
                        "field_used",
                        "trusted_utc",
                        "skew_s",
                        "validated",
                    ],
                )


def contradictions(db, flags):
    heading("Contradiction inspector")
    st.warning(
        "Inconsistencies warrant review. They do not prove deliberate manipulation."
    )
    if not flags:
        st.info("No findings reference these sources.")
        return
    shown_flags = flags
    if len(flags) > 50:
        page_size = 25
        total_pages = (len(flags) + page_size - 1) // page_size
        fpage = st.number_input("Contradictions page", min_value=1, max_value=total_pages, value=1, step=1)
        start_f = (int(fpage) - 1) * page_size
        shown_flags = flags[start_f : start_f + page_size]
        st.caption(f"Showing findings {start_f + 1}–{min(start_f + page_size, len(flags))} of {len(flags)}")
    for kind, count in sorted(
        Counter(f.get("flag_type", "Unknown") for f in shown_flags).items()
    ):
        st.markdown(f"**{kind.replace('_', ' ').capitalize()} · {count}**")
        for f in shown_flags:
            if f.get("flag_type", "Unknown") != kind:
                continue
            ids = flag_ids(f)
            with st.expander(
                str(f.get("flag_id")) + "   /   " + ", ".join(ids),
                expanded=len(flags) <= 3,
            ):
                st.text(f.get("explanation") or "No explanation recorded.")
                for i in ids:
                    raw_card(db, i)
                direct = [
                    r
                    for r in db.edges
                    if r["edge_type"] == "order"
                    and {r["src_event"], r["dst_event"]} <= set(ids)
                ]
                st.markdown("**Order edges between affected events**")
                if not direct:
                    st.caption(
                        "No internal order edge was retained for this finding. The backend may suppress contradictory edges. See the recorded reason and raw records above."
                    )
                else:
                    table(direct)
                with st.expander("Other incident order edges"):
                    table(
                        [
                            r
                            for r in db.edges
                            if r["edge_type"] == "order"
                            and r not in direct
                            and set(ids).intersection([r["src_event"], r["dst_event"]])
                        ]
                    )


def _investigation_stats(db):
    """Display honest descriptive statistics when no ground_truth.json is available."""
    st.markdown("**Investigation statistics · no ground truth required**")
    st.caption(
        "No ground_truth.json is present for this investigation. Showing factual reconstruction counts rather than accuracy metrics."
    )
    basis_counts = Counter(e.get("time_basis") or "unknown" for e in db.events.values())
    status_counts = Counter(e.get("clock_status") or "unknown" for e in db.events.values())
    c1, c2 = st.columns(2)
    with c1:
        st.markdown("**Events by time basis**")
        table([{"time_basis": k, "count": v} for k, v in sorted(basis_counts.items())])
    with c2:
        st.markdown("**Events by clock status**")
        table([{"clock_status": k, "count": v} for k, v in sorted(status_counts.items())])
    st.markdown("**Anchor decisions · all sources**")
    table([summary(db, db.sources)])
    if db.runs:
        st.markdown("**Pipeline runtime · run_metrics**")
        table(db.runs)


def validation(db, path, fixture):
    heading("Validation dashboard")
    default_key = SAMPLE_KEY if fixture else path.with_name("ground_truth.json")
    has_default_key = default_key.is_file()
    if not has_default_key:
        _investigation_stats(db)
        if path == PUBLIC_DB or UPLOADS_DIR in path.parents:
            return
    st.caption(
        (
            "Fixture evaluation · Hand-authored cases. These scores do not measure pipeline quality."
            if fixture
            else "Pipeline database · Supply a matching synthetic ground_truth.json if available."
        )
        + " All cases and sources are scored together."
    )
    target = st.text_input(
        "Evaluation truth file",
        str(default_key),
        key="truth-" + str(path),
    )
    try:
        key = Path(target).expanduser().resolve()
        if not key.is_file() or key.suffix.lower() != ".json":
            if not has_default_key:
                st.info("Ground truth is optional for live or public-log investigations.")
                return
            raise ValueError("Select a JSON file.")
        # A different snapshot or truth file invalidates the previous report.
        identity = (
            str(path),
            hashlib.sha256(repr(vars(db)).encode()).hexdigest(),
            str(key),
            key.stat().st_mtime_ns,
            key.stat().st_size,
        )
        if st.button("Run evaluation", type="primary"):
            st.session_state.pop("computed", None)
            with st.spinner("Comparing eligible within-case pairs…"):
                scored = run(db, key)
                if (
                    not fixture
                    and (ROOT / "baseline/v1/data/chronotrust.db").is_file()
                    and (ROOT / "baseline/v2/data/chronotrust.db").is_file()
                ):
                    scored["comparison"] = comparison_for(db, key, ROOT, scored)
                st.session_state.computed = (identity, scored)
        saved = st.session_state.get("computed")
        if not saved or saved[0] != identity:
            st.info("Run evaluation to compute metrics and add them to the report.")
            return
        result = saved[1]
    except (
        OSError,
        ValueError,
        TypeError,
        AttributeError,
        KeyError,
        OverflowError,
    ) as exc:
        st.warning(f"Validation unavailable · {exc}")
        return
    methods = [*result["methods"][:-1], reference_row(result), result["methods"][-1]]
    if result.get("comparison"):
        st.markdown("**V1 versus V2 · same evidence**")
        table(result["comparison"])
        st.caption(
            "Selected is the open database. Containment counts events with final bounds. Widths measure individual candidates."
        )
    st.caption(
        "global_skew requires validated anchors. global_skew_ref keeps declared reference clocks at zero correction."
    )
    mode_note = (
        f"SAMPLED ({result['sample_size']:,} of {result['population_eligible_pairs']:,} pairs, seed={result['sample_seed']})"
        if result.get("evaluation_mode") == "sampled"
        else f"EXACT ({methods[0]['eligible_pairs']:,} eligible pairs)"
    )
    st.text(
        f"{result['event_count']} events   /   {result['case_count']} cases (max case {result.get('max_case_events', 'N/A')})   /   {mode_note}"
    )
    if result.get("evaluation_mode") == "sampled":
        st.warning(
            f"Sampled evaluation: {result['sample_size']:,} pairs drawn via stratified seeded sampling (seed={result['sample_seed']}) out of {result['population_eligible_pairs']:,} eligible pairs. Results are estimates."
        )
    fig = go.Figure()
    for k, color in [
        ("ordering_precision", "#57d3a1"),
        ("ordering_coverage", "#9c82ff"),
    ]:
        fig.add_trace(
            go.Bar(
                name=k.replace("_", " ").title(),
                x=["Raw", "UTC", "Global", "Global + ref", "ChronoTrust"],
                y=[m[k] for m in methods],
                marker_color=color,
                texttemplate="%{y:.1%}",
            )
        )
    fig.update_layout(
        height=280,
        margin=dict(t=5, b=5),
        legend_orientation="h",
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="#0b1320",
        font_color="#aab8cd",
        yaxis=dict(tickformat=".0%", range=[0, 1.05]),
    )
    st.plotly_chart(fig, theme=None, config={"displayModeBar": False})

    def show(keys):
        formatted = []
        for m in methods:
            row = {"Method": m["method"]}
            for k in keys:
                v = m[k]
                fmt = (
                    ".2%"
                    if k.endswith(("precision", "recall", "accuracy", "coverage"))
                    else ",.6f"
                    if k == "evaluation_s"
                    else ",.3f"
                    if isinstance(v, float)
                    else ","
                )
                row[k.replace("_", " ").capitalize()] = (
                    "N/A" if v is None else format(v, fmt)
                )
            formatted.append(row)
        table(formatted)

    show(
        [
            "pairwise_order_accuracy",
            "ordering_precision",
            "ordering_coverage",
            "correct_pairs",
            "asserted_pairs",
        ]
    )
    show(
        [
            "skew_error_s",
            "comparable_segments",
            "anomaly_precision",
            "anomaly_recall",
            "clean_case_false_flags",
        ]
    )
    st.caption(
        f"Skew error is the mean absolute error over comparable segments out of {result['truth_segments']}. N/A indicates an undefined or inapplicable metric."
    )
    ct = next(m for m in methods if m["method"] == "chronotrust")
    st.info(
        f"ChronoTrust asserted {ct['asserted_pairs']} pairs, including {ct['incorrect_pairs']} errors, and abstained on {ct['abstained_pairs']}. Precision covers asserted pairs only."
    )
    with st.expander("Pair counts by case and method"):
        table(
            result["by_case"],
            [
                "case_id",
                "method",
                "eligible_pairs",
                "asserted_pairs",
                "correct_pairs",
                "incorrect_pairs",
                "abstained_pairs",
            ],
        )
    with st.expander("Clock correction comparison and baseline assumptions"):
        shared = result["shared_skew"]
        st.caption(
            "Exact sequence endpoints are required for matching estimated segments. Uncertain overlaps can be excluded."
        )
        if shared["segment_count"]:
            st.text(
                f"On {shared['segment_count']} shared segments · global skew {shared['global_skew_error_s']:,.3f} s · ChronoTrust {shared['chronotrust_error_s']:,.3f} s"
            )
        table(result["segment_errors"])
        st.caption(
            "Global skew abstains on sources without validated anchors, including declared reference clocks. The sensitivity check below allows those reference clocks a zero correction."
        )
        if result["reference_clock_sensitivity"]:
            table([result["reference_clock_sensitivity"]])
    check = result["interval_audit"]
    st.markdown("**Final interval containment**")
    st.text(
        f"{check['contained']} of {check['events_with_intervals']} bounded records contain the labeled time. {len(check['without_intervals'])} have no final interval."
    )
    non = check["non_conflicting"]
    st.caption(
        f"Non-conflicting · {non['contained']} of {non['events_with_intervals']} with bounds, {non['without_intervals']} without bounds, {non['total']} total."
    )
    st.markdown("**Individual candidate widths · seconds**")
    table([check["candidate_width_s"]])
    st.markdown("**Anchor decisions · all cases**")
    table([result["anchors"]])
    if check["outside"]:
        st.warning(
            f"{len(check['outside'])} records miss their labeled time. Correct pair order can coexist with inaccurate bounds."
        )
        with st.expander("Review missed intervals"):
            table(
                [
                    dict(
                        event_id=i,
                        case_id=db.cases[i],
                        status=db.events[i].get("clock_status"),
                    )
                    for i in check["outside"]
                ]
            )
    st.markdown("**Evaluation runtime**")
    show(["evaluation_s", "events_per_second"])
    st.caption(
        "Measured in memory, including pair scoring. Small samples have unstable timing."
    )
    st.markdown("**Pipeline runtime · run_metrics**")
    table(result["pipeline_runs"])
    return result


def live_import_view():
    """End-to-end New Investigation workflow for uploading and reconstructing live CSV/JSON evidence."""
    heading("New Investigation · Live Evidence Import")
    st.caption(
        "Upload CSV, JSON, or JSONL evidence files. Uploaded content is validated and hashed without code execution. "
        "Enable trust only with independent support. An approved offset can extend past the last anchor."
    )
    case_name = st.text_input("Investigation / Case ID", value="live_case_01")
    uploaded = st.file_uploader(
        "Upload evidence files (CSV, JSON, JSONL)",
        type=["csv", "json", "jsonl"],
        accept_multiple_files=True,
    )
    if not uploaded:
        st.info("Upload one or more CSV, JSON, or JSONL evidence files to preview records and configure source profiles.")
        return

    previews = []

    for up in uploaded:
        raw_bytes = up.getvalue()
        try:
            prev = validate_and_preview_upload(up.name, raw_bytes)
            previews.append((up.name, prev, raw_bytes))
        except ValueError as exc:
            st.error(f"Rejected '{up.name}': {exc}")
            return

    st.markdown("**1. Validated files & record previews**")
    files_and_configs = []
    approved_fields = {}

    for ordinal, (orig_name, prev, payload) in enumerate(previews, start=1):
        # Bind trust decisions to the selected content, even after a removal or reorder.
        idx = f"{ordinal}_{prev.sha256}_{hashlib.sha256(orig_name.encode()).hexdigest()}"
        with st.container(border=True):
            st.html(
                f"<strong>{text(prev.safe_filename)}</strong> &nbsp; · &nbsp; {text(prev.file_format.upper())} "
                f"&nbsp; · &nbsp; {prev.record_count} records &nbsp; · &nbsp; SHA-256 <code>{text(prev.sha256[:16])}...</code>"
            )
            table(prev.preview_rows)
            cols = prev.columns
            c1, c2, c3 = st.columns(3)
            sid = c1.text_input("Source ID", value=f"src_{ordinal}_{Path(prev.safe_filename).stem[:16]}", key=f"li_sid_{idx}")
            stype = c2.text_input("Source category", value="uploaded_log", key=f"li_stype_{idx}")
            tz_choice = c3.selectbox(
                "Timezone (select None if unknown)",
                COMMON_TIMEZONES,
                index=0,
                format_func=lambda x: "None (unknown — do not guess)" if x is None else x,
                key=f"li_tz_{idx}",
            )

            c4, c5, c6 = st.columns(3)
            ts_default = next((c for c in cols if "time" in c.lower() or "sent" in c.lower() or "date" in c.lower()), cols[0])
            ts_field = c4.selectbox("Timestamp field", cols, index=cols.index(ts_default), key=f"li_tsf_{idx}")
            msg_default = next((c for c in cols if "msg" in c.lower() or "message" in c.lower()), cols[-1])
            msg_field = c5.selectbox("Message field", cols, index=cols.index(msg_default), key=f"li_msgf_{idx}")
            fmt_selected = c6.multiselect(
                "Timestamp formats",
                COMMON_TIMESTAMP_FORMATS,
                default=["%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%d %H:%M:%S"],
                key=f"li_fmts_{idx}",
            )
            custom_fmt = st.text_input("Optional custom strptime format", value="", key=f"li_cfmt_{idx}")
            if custom_fmt.strip():
                fmt_selected = [*fmt_selected, custom_fmt.strip()]

            c7, c8, c9 = st.columns(3)
            gran_s = c7.number_input("Granularity (seconds)", min_value=0.000001, value=1.0, format="%.6f", key=f"li_gran_{idx}")
            rounding = c8.selectbox("Rounding", ["floor", "round", "ceil"], index=0, key=f"li_rnd_{idx}")
            seq_field = c9.selectbox("Optional sequence field", ["(none)", *cols], index=0, key=f"li_seqf_{idx}")

            t1, t2 = st.columns(2)
            # Explicit opt-in only — never auto-trusted
            ref_clock = t1.checkbox("Declare as trusted reference clock", value=False, key=f"li_ref_{idx}")
            seq_trusted = t2.checkbox("Trust monotonic sequence ordering", value=False, key=f"li_seqt_{idx}")

            anc_fields = st.multiselect(
                "Eligible anchor timestamp fields (if any)",
                [c for c in cols if c != ts_field],
                default=[],
                key=f"li_anc_{idx}",
            )
            approved_here = []
            for af in anc_fields:
                a1, a2, a3 = st.columns([2, 1, 1])
                approve_af = a1.checkbox(f"Approve '{af}' in anchor policy", value=False, key=f"li_ap_{idx}_{af}")
                dmin = a2.number_input(f"Delay min (s) · {af}", value=0.0, key=f"li_dmin_{idx}_{af}")
                dmax = a3.number_input(f"Delay max (s) · {af}", value=3.0, key=f"li_dmax_{idx}_{af}")
                if approve_af:
                    limits = {"delay_min_s": float(dmin), "delay_max_s": float(dmax)}
                    if dmin > dmax or (af in approved_fields and limits != approved_fields[af]):
                        st.error("Use ordered, consistent delay limits for each approved field name.")
                        return
                    approved_fields[af] = limits
                    approved_here.append(af)

            ent_fields = {}
            with st.expander("Optional entity & event-code mappings"):
                e1, e2, e3 = st.columns(3)
                ev_id_col = e1.selectbox("Event ID field", ["(auto)", *cols], index=0, key=f"li_eid_{idx}")
                role_col = e2.selectbox("Role field (request/response)", ["(none)", *cols], index=0, key=f"li_role_{idx}")
                code_col = e3.selectbox("Event code field (e.g. 4616)", ["(none)", *cols], index=0, key=f"li_code_{idx}")
                tce_codes = st.text_input("Time-change event codes (comma-separated)", value="", key=f"li_tce_{idx}")
                for ek in ("user", "ip", "session", "host", "request_id"):
                    guess = next((c for c in cols if ek in c.lower()), None)
                    picked = st.selectbox(
                        f"Entity · {ek}",
                        ["(none)", *cols],
                        index=(cols.index(guess) + 1) if guess in cols else 0,
                        key=f"li_ent_{idx}_{ek}",
                    )
                    if picked != "(none)":
                        ent_fields[ek] = picked

            files_and_configs.append(
                (
                    payload,
                    {
                        "original_filename": orig_name,
                        "source_id": sid,
                        "source_type": stype,
                        "tz": tz_choice,
                        "timestamp_field": ts_field,
                        "timestamp_formats": fmt_selected,
                        "granularity_s": float(gran_s),
                        "rounding": rounding,
                        "sequence_field": None if seq_field == "(none)" else seq_field,
                        "sequence_trusted": bool(seq_trusted),
                        "reference_clock": bool(ref_clock),
                        "eligible_anchor_fields": approved_here,
                        "message_field": msg_field,
                        "event_id_field": None if ev_id_col == "(auto)" else ev_id_col,
                        "role_field": None if role_col == "(none)" else role_col,
                        "event_code_field": None if code_col == "(none)" else code_col,
                        "time_change_event_codes": [c.strip() for c in tce_codes.split(",") if c.strip()],
                        "entity_fields": ent_fields,
                    },
                )
            )

    st.markdown("**2. Explicit Anchor Policy**")
    p1, p2, p3 = st.columns(3)
    min_anc = p1.number_input("Min anchors per segment", min_value=1, value=2, step=1)
    max_iqr = p2.number_input("Max anchor disagreement IQR (s)", min_value=0.1, value=15.0)
    out_thr = p3.number_input("Outlier threshold (s)", min_value=1.0, value=30.0)

    if st.button("Run Forensic Reconstruction", type="primary"):
        try:
            res = build_and_run_live_investigation(
                uploads_root=UPLOADS_DIR,
                case_name=case_name,
                files_and_configs=files_and_configs,
                anchor_policy_cfg={
                    "min_anchors_per_segment": int(min_anc),
                    "max_anchor_iqr_s": float(max_iqr),
                    "outlier_threshold_s": float(out_thr),
                    "approved_fields": approved_fields,
                },
                schema_path=ROOT / "schema.sql",
            )
            st.session_state.pending_investigation = res["db_path"]
            st.success(
                f"Reconstructed {res['event_count']} events across {res['source_count']} sources in {res['elapsed_s']:.3f}s -> {res['db_path']}"
            )
            st.rerun()
        except Exception as exc:
            st.error(f"Reconstruction failed: {exc}")


def main():
    if next_path := st.session_state.pop("pending_investigation", None):
        st.session_state.db_path = next_path
        st.session_state.workspace_mode = "Inspect Investigation"
    with st.sidebar:
        st.html("""<div class="brand"><div>Chrono<span>Trust</span></div></div><div class="brand-note">Digital forensic investigation</div>""")
        workspace_mode = st.radio(
            "Workspace",
            ["Inspect Investigation", "New Investigation"],
            horizontal=False,
            key="workspace_mode",
        )
        initial = os.getenv("CHRONOTRUST_DB") or str(
            REAL if REAL.is_file() else FIXTURE
        )

        def demo():
            st.session_state.db_path = str(FIXTURE)

        def load_real():
            st.session_state.db_path = str(REAL)

        def load_public():
            st.session_state.db_path = str(PUBLIC_DB)

        if "db_path" not in st.session_state:
            st.session_state.db_path = initial

        if workspace_mode == "New Investigation":
            st.info("Configure and run a new isolated investigation in the main pane.")
        else:
            with st.expander(
                "Database connection", expanded=not Path(st.session_state.db_path).is_file()
            ):
                st.text_input("SQLite path", key="db_path")
                st.button("Use fixture demo", on_click=demo, width="stretch")
                if REAL.is_file():
                    st.button("Original 68-event DB", on_click=load_real, width="stretch")
                if PUBLIC_DB.is_file():
                    st.button("Public logs DB", on_click=load_public, width="stretch")
                benchmark_paths = {
                    f"{n:,} events": ROOT / "datasets" / "synthetic" / f"scale_{n}" / "chronotrust.db"
                    for n in (100, 500, 1000, 5000, 10000)
                }
                benchmark_paths = {k: v for k, v in benchmark_paths.items() if v.is_file()}
                if benchmark_paths:
                    picked = st.selectbox("Synthetic benchmark", list(benchmark_paths))
                    st.button(
                        "Open selected benchmark",
                        on_click=lambda selected_path: setattr(st.session_state, "db_path", str(selected_path)),
                        args=(benchmark_paths[picked],),
                        width="stretch",
                    )
    if workspace_mode == "New Investigation":
        live_import_view()
        return

    with st.sidebar:
        try:
            path = Path(st.session_state.db_path).expanduser().resolve()
            db = read_db(path)
        except (ValueError, sqlite3.Error, OSError) as exc:
            st.error(f"Cannot open database · {exc}")
            st.info("Choose an existing SQLite file or use the fixture demo.")
            return
        fixture = path == FIXTURE or (
            FIXTURE.is_file()
            and path.stat().st_size == FIXTURE.stat().st_size
            and path.read_bytes() == FIXTURE.read_bytes()
        )
        st.html('<div class="eyebrow">Investigation</div>')
        cases = sorted({s["case_id"] for s in db.sources.values()})
        if not cases:
            st.info("No cases available. Choose a populated v1 database.")
            return
        case = st.selectbox("Case", cases)
        options = sorted(i for i, s in db.sources.items() if s["case_id"] == case)
        sources = (
            st.multiselect(
                "Evidence sources",
                options,
                placeholder="All sources",
                key="src-" + str(path) + case,
            )
            or options
        )
        ids = [i for i, e in db.events.items() if e["source_id"] in sources]
        segments = [s for s in db.segments if s["source_id"] in sources]
        selected = set(ids)
        anchors = [
            a
            for a in db.anchors
            if a["event_id"] in selected and a.get("validated") == 1
        ]
        flags = [f for f in db.flags if selected.intersection(flag_ids(f))]
        st.divider()
        st.html('<div class="eyebrow">Timeline filters</div>')
        query = st.text_input(
            "Search records",
            placeholder="Message or event ID",
            label_visibility="collapsed",
        )
        statuses = st.multiselect(
            "Clock status",
            sorted(
                {
                    db.events[i]["clock_status"]
                    for i in ids
                    if db.events[i].get("clock_status")
                }
            ),
            placeholder="All statuses",
        )
        bases = st.multiselect(
            "Time basis",
            sorted(
                {
                    db.events[i]["time_basis"]
                    for i in ids
                    if db.events[i].get("time_basis")
                }
            ),
            placeholder="All bases",
        )
        dates = None
        if st.checkbox("Limit date range"):
            dates = st.date_input("Start and end dates", value=(), format="YYYY-MM-DD")
            if len(dates) != 2:
                st.caption("Select both dates to apply the range.")
                dates = None
        st.divider()
        st.html('<div class="eyebrow">Case exports</div>')
        downloads = st.container()

    tag = (
        "Fixture demo" if fixture
        else "Public evidence · no accuracy labels" if path == PUBLIC_DB
        else "Synthetic benchmark" if ROOT / "datasets" / "synthetic" in path.parents or path == REAL
        else "Live investigation" if UPLOADS_DIR in path.parents
        else "Imported database"
    )
    case_label = case.replace("_", " ").strip().capitalize()
    st.html(
        f'<div class="heading"><div><div class="eyebrow">Investigation workspace</div>'
        f'<div class="case">{text(case_label)}</div>'
        f'<div class="ct-sub">Case ID: {text(case)}</div></div>'
        f'<div class="tag {" " if fixture else "real"}">{text(tag)}</div></div>'
    )
    if db.missing or db.bad or db.skipped:
        st.warning(
            f"Partial snapshot · Missing tables {', '.join(sorted(db.missing)) or 'none'} · Invalid interval sets {len(db.bad)} · Omitted rows {db.skipped or 'none'}. Counts reflect available records only."
        )
    # Read-only presentation layer; no new temporal or suspicious-activity inference.
    overview, timeline, inspector, clock, issues, score = st.tabs(
        [
            "Overview",
            "Timeline",
            "Evidence",
            "Clocks",
            f"Contradictions ({len(flags)})",
            "Validation",
        ]
    )
    with overview:
        st.html(overview_html(db, ids, sources, segments, flags))
    with timeline:
        heading("Timeline workbench")
        mode = (
            st.segmented_control(
                "View", MODES, default=MODES[0], label_visibility="collapsed"
            )
            or MODES[0]
        )
        filtered = [
            i
            for i in ids
            if (not statuses or db.events[i].get("clock_status") in statuses)
            and (not bases or db.events[i].get("time_basis") in bases)
            and query.casefold()
            in (i + " " + str(db.events[i].get("message", ""))).casefold()
        ]
        plotted, missing = timeline_rows(db, filtered, mode, dates)
        if mode == MODES[0]:
            st.caption(
                "Final UTC intervals · Each marker starts a candidate. Red marks disputed records excluded from ordering. Drag to zoom."
            )
        elif mode == MODES[1]:
            st.caption(
                "Before correction · UTC readings may be unreliable. Colors describe final findings."
            )
        else:
            st.caption(
                "Local wall times · Time zones differ. Colors describe final findings. Recorded readings cannot establish absolute order."
            )
        if plotted:
            max_chart_events = 250
            unique_ev_ids = list(dict.fromkeys(r["event_id"] for r in plotted))
            plotted_view = plotted
            if len(unique_ev_ids) > max_chart_events:
                cap = st.slider(
                    "Max events rendered in chart",
                    min_value=50,
                    max_value=min(500, len(unique_ev_ids)),
                    value=250,
                    step=50,
                )
                allowed_ids = set(unique_ev_ids[:cap])
                plotted_view = [r for r in plotted if r["event_id"] in allowed_ids]
                st.caption(
                    f"Showing first {cap} of {len(unique_ev_ids)} matching events in chart for UI responsiveness; use search/filters to narrow."
                )
            with st.container(border=True):
                start = min(r["start"] for r in plotted_view)
                end = max(r["end"] or r["start"] for r in plotted_view)
                stamp = start.strftime("%d %b %Y") + (
                    " – " + end.strftime("%d %b %Y")
                    if start.date() != end.date()
                    else ""
                )
                st.html(
                    f'<div class="heading"><div class="eyebrow">{stamp} &nbsp; / &nbsp; {"Wall time" if mode == MODES[2] else "UTC"}</div><span style="color:#aabdd6;font-size:13px">{len(set(r["event_id"] for r in plotted_view))} events &nbsp; · &nbsp; {len(plotted_view)} plotted readings</span></div>'
                )
                st.plotly_chart(
                    chart(plotted_view, mode),
                    theme=None,
                    config={"displayModeBar": False, "scrollZoom": False},
                )
            with st.expander("Plotted records and exact bounds"):
                sorted_plotted = sorted(plotted, key=lambda v: v["start"])
                if len(sorted_plotted) > 200:
                    p_page = st.number_input(
                        "Plotted table page",
                        min_value=1,
                        max_value=(len(sorted_plotted) + 99) // 100,
                        value=1,
                        step=1,
                    )
                    sorted_plotted = sorted_plotted[(int(p_page) - 1) * 100 : int(p_page) * 100]
                table(
                    [
                        {
                            **r,
                            "start": r["start"].isoformat(),
                            "end": r["end"].isoformat() if r["end"] else None,
                        }
                        for r in sorted_plotted
                    ]
                )
        else:
            st.info(
                "No plottable records in this view. Check the filters or switch time modes."
            )
        special = [
            r
            for r in manifest(db, filtered)
            if r["candidate_count"] > 1 or r["time_basis"] == "bounded"
        ]
        if special:
            with st.expander(
                f"Ambiguous and bounded events · {len(special)}", expanded=True
            ):
                st.caption(
                    "Full candidate sets for matching records, independent of view dates. Each OR separates distinct possibilities."
                )
                table(
                    special,
                    ["event_id", "disposition", "candidate_count", "final_candidates"],
                )
        st.markdown(f"**Unresolved events · {len(missing)}**")
        st.caption(
            "Without final absolute bounds. These records stay visible across date ranges and may have a recorded reading."
        )
        missing_view = missing
        if len(missing) > 200:
            mpage = st.number_input(
                "Unresolved table page",
                min_value=1,
                max_value=(len(missing) + 99) // 100,
                value=1,
                step=1,
            )
            missing_view = missing[(int(mpage) - 1) * 100 : int(mpage) * 100]
        table(
            [db.events[i] for i in missing_view],
            [
                "event_id",
                "source_id",
                "message",
                "raw_timestamp",
                "clock_status",
                "time_basis",
            ],
        )
    with inspector:
        inspect_event(db, ids)
    with clock:
        clocks(db, sources, segments, anchors)
    with issues:
        contradictions(db, flags)
    with score:
        results = validation(db, path, fixture)
    with downloads:
        count = sum(1 for _ in rows(db, ids))
        st.download_button(
            "Timesketch CSV",
            csv_text(db, ids),
            "chronotrust.csv",
            "text/csv",
            width="stretch",
            icon=":material/download:",
            on_click="ignore",
        )
        st.download_button(
            "Investigation report",
            report(db, case, sources, fixture, results),
            "investigation.html",
            "text/html",
            width="stretch",
            icon=":material/description:",
            on_click="ignore",
        )
        st.download_button(
            "Export manifest",
            manifest_csv(db, ids),
            "manifest.csv",
            "text/csv",
            width="stretch",
            icon=":material/list_alt:",
            on_click="ignore",
        )
        st.caption(
            f"Selected sources · {count} of {len(ids)} events eligible for CSV. Timeline filters apply to the chart and its tables only."
        )
        st.caption("Evidence snapshot · Read-only SQLite")


if __name__ == "__main__":
    main()
