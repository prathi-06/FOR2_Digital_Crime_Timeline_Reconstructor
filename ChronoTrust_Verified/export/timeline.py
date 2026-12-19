"""View data only. The original view puts local wall readings on a timezone-free axis."""

from datetime import timedelta
from html import escape

import plotly.graph_objects as go

from eval.records import utc, wall

MODES = ["Reconstructed", "UTC normalized", "Original recorded"]
COLORS = {
    "Conflict": "#ff8193",
    "Uncertain": "#ffc078",
    "Validated anchor": "#57d3a1",
    "Corrected": "#9c82ff",
    "Explicit": "#669bff",
}
SYMBOL = {
    "Conflict": "x",
    "Uncertain": "diamond",
    "Validated anchor": "diamond",
    "Corrected": "circle",
    "Explicit": "circle",
}


def timeline_rows(db, ids, mode, dates=None):
    rows = []
    missing = []
    for i in ids:
        e = db.events[i]
        candidates = db.spans(i)
        if not candidates:
            missing.append(i)
        if mode == MODES[0]:
            values = candidates
        elif mode == MODES[1]:
            t = utc(e.get("normalized_utc"))
            values = db.spans(i, "normalized") or ([(t, None, None, None)] if t else [])
        else:
            t = wall(e.get("local_time_naive")) or wall(e.get("raw_timestamp"))
            values = [(t, None, None, None)] if t else []
        if e.get("clock_status") == "conflicting":
            label = "Conflict"
        elif (
            len(candidates) != 1 or e.get("time_basis") == "bounded" or len(values) > 1
        ):
            label = "Uncertain"
        elif e.get("clock_status") == "anchor_verified":
            label = "Validated anchor"
        elif e.get("time_basis") == "corrected":
            label = "Corrected"
        else:
            label = "Explicit" if e.get("time_basis") == "explicit" else "Uncertain"
        for lo, hi, cid, _ in values:
            if dates and (
                lo.date() > dates[1]
                or (hi - timedelta(microseconds=1) if hi else lo).date() < dates[0]
            ):
                continue
            rows.append(
                dict(
                    event_id=i,
                    source=e["source_id"],
                    start=lo,
                    end=hi,
                    candidate=cid,
                    label=label,
                    message=e.get("message") or "",
                    raw=e.get("raw_timestamp"),
                )
            )
    return rows, missing


def chart(rows, mode):
    fig = go.Figure()
    sources = sorted({r["source"] for r in rows})
    # Numeric elapsed seconds preserve sub-millisecond widths during zoom.
    origin = min(r["start"] for r in rows)
    extent = max(r["end"] or r["start"] for r in rows)
    duration = (extent - origin).total_seconds()
    step = next(
        (
            v
            for v in (
                0.000001,
                0.00001,
                0.0001,
                0.001,
                0.01,
                0.1,
                0.5,
                1,
                2,
                5,
                10,
                15,
                30,
                60,
                120,
                300,
                600,
                1800,
                3600,
                7200,
                14400,
                21600,
                43200,
                86400,
                604800,
            )
            if v >= duration / 8
        ),
        max(1, duration / 6),
    )
    ticks = [j * step for j in range(int(duration / step) + 1)]
    fmt = (
        "%H:%M:%S.%f"
        if step < 1
        else "%H:%M:%S"
        if origin.date() == extent.date()
        else "%b %d<br>%H:%M:%S"
    )
    # Stack coincident or very close readings vertically without shifting their timestamps.
    positions = {}
    for n, source in enumerate(sources):
        group = sorted(
            [r for r in rows if r["source"] == source], key=lambda r: r["start"]
        )
        levels = []
        for r in group:
            start = (r["start"] - origin).total_seconds()
            stop = (r["end"] or r["start"]) - origin
            level = next((j for j, v in enumerate(levels) if start > v), len(levels))
            if level == len(levels):
                levels.append(0)
            levels[level] = max(stop.total_seconds(), start + duration * 0.016)
            positions[id(r)] = level
        for r in group:
            positions[id(r)] = n + (positions[id(r)] - (len(levels) - 1) / 2) * min(
                0.34, 0.78 / max(1, len(levels) - 1)
            )
    for label, color in COLORS.items():
        batch = [r for r in rows if r["label"] == label]
        if not batch:
            continue
        x = [(r["start"] - origin).total_seconds() for r in batch]
        widths = [
            (r["end"] - r["start"]).total_seconds() if r["end"] else 0 for r in batch
        ]
        y = [positions[id(r)] for r in batch]
        tips = []
        for r in batch:
            span = (
                f"[{r['start'].isoformat()}, {r['end'].isoformat()})"
                if r["end"]
                else r["start"].isoformat()
            )
            tips.append(
                f"<b>{escape(r['event_id'])} · {escape(r['message'])}</b><br>{label} · {escape(r['source'])}<br>{span}<br>Recorded {escape(str(r['raw'] or '—'))}"
                + (
                    f"<br>Candidate {escape(str(r['candidate']))}"
                    if r["candidate"]
                    else ""
                )
            )
        common = dict(
            name=label,
            legendgroup=label,
            y=y,
            hovertext=tips,
            hovertemplate="%{hovertext}<extra></extra>",
        )
        if any(widths):
            fig.add_trace(
                go.Bar(
                    **common,
                    x=widths,
                    base=x,
                    width=0.24,
                    orientation="h",
                    marker_color=color,
                    showlegend=False,
                )
            )
        fig.add_trace(
            go.Scatter(
                **common,
                x=x,
                mode="markers",
                marker=dict(
                    color=color,
                    size=11,
                    symbol=SYMBOL[label],
                    line=dict(width=1, color="#0b1320"),
                ),
            )
        )
    fig.update_layout(
        height=max(285, 66 * len(sources) + 94),
        margin=dict(l=115, r=25, t=12, b=8),
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="#0b1320",
        barmode="overlay",
        font=dict(color="#aab8cd", size=12),
        hoverlabel=dict(bgcolor="#172238", font_color="white"),
        legend=dict(orientation="h", x=0, y=-0.16, font_size=12),
        dragmode="zoom",
        xaxis=dict(
            range=[
                -max(duration * 0.045, 0.000001),
                duration + max(duration * 0.045, 0.000001),
            ],
            tickvals=ticks,
            ticktext=[(origin + timedelta(seconds=t)).strftime(fmt) for t in ticks],
            gridcolor="#22304a",
            zeroline=False,
            fixedrange=False,
        ),
        yaxis=dict(
            automargin=True,
            range=[len(sources) - 0.5, -0.5],
            tickvals=list(range(len(sources))),
            ticktext=[escape(s) + "  " for s in sources],
            gridcolor="#22304a",
            zeroline=False,
            fixedrange=True,
        ),
    )
    return fig
