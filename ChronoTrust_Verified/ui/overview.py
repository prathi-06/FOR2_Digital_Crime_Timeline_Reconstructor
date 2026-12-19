"""Render an investigation overview from the selected read-only snapshot.

This module displays existing evidence, not a new inference algorithm.
"""
from collections import Counter
from html import escape

from eval.records import flag_ids


def _text(value):
    return escape(str(value)) if value is not None else "—"


def _short(value, limit=92):
    value = str(value or "No description recorded")
    return value if len(value) <= limit else value[:limit - 1] + "…"


def _time(value):
    # Include the UTC date and keep fractional precision when the record has it.
    return value.isoformat(sep=" ").replace("+00:00", " UTC")


def status(db, event_id):
    e = db.events[event_id]
    spans = db.spans(event_id)
    if e.get("clock_status") == "conflicting":
        return "Disputed", "red"
    if not spans:
        return "Unresolved", "gray"
    if len(spans) > 1 or e.get("time_basis") == "bounded":
        return "Multiple candidates" if len(spans) > 1 else "Sequence bounds", "amber"
    if e.get("time_basis") == "corrected":
        return "Clock corrected", "violet"
    if e.get("time_basis") == "explicit":
        return "Recorded time", "blue"
    return "Bounded candidate", "amber"


def overview_data(db, ids, sources, segments, flags):
    """Derive counts and previews without asserting a total order or causation."""
    ids = list(dict.fromkeys(ids))
    ids_set = set(ids)
    source_counts = Counter(db.events[i]["source_id"] for i in ids)
    bounded = [i for i in ids if db.spans(i) and db.events[i].get("clock_status") != "conflicting"]
    preview_eligible = [i for i in bounded if len(db.spans(i)) == 1]
    preview_eligible.sort(key=lambda i: (db.spans(i)[0][0], i))
    # Show up to four early records. Display order is by start bound, not a chronology assertion.
    preview = preview_eligible[:4]
    recent = list(reversed(preview_eligible[-5:]))
    return {
        "total": len(ids),
        "sources": len(sources),
        "bounded": len(bounded),
        "unresolved": sum(not db.spans(i) for i in ids),
        "disputed": sum(db.events[i].get("clock_status") == "conflicting" for i in ids),
        "review": sum(not db.spans(i) or db.events[i].get("clock_status") == "conflicting" for i in ids),
        "flags": len(flags),
        "clock_changes": sum(f.get("flag_type") == "time_change_event" for f in flags),
        "uncertain_segments": sum(bool(s.get("boundary_uncertain")) for s in segments),
        "segments": len(segments),
        "preview": preview,
        "recent": recent,
        "source_counts": sorted(((s, source_counts[s]) for s in sources), key=lambda x: (-x[1], x[0])),
        "findings": [(f, [i for i in flag_ids(f) if i in ids_set]) for f in flags[:4]],
    }


def _metric(label, value, note, tone):
    return (
        f'<div class="ct-kpi {tone}"><div class="ct-kpi-label">{_text(label)}</div>'
        f'<strong>{value:,}</strong><div class="ct-kpi-note">{_text(note)}</div></div>'
    )


def overview_html(db, ids, sources, segments, flags):
    d = overview_data(db, ids, sources, segments, flags)
    kpis = "".join([
        _metric("Events received", d["total"], "Selected evidence", "violet"),
        _metric("Evidence sources", d["sources"], "Files in this selection", "blue"),
        _metric("Events with bounds", d["bounded"], "Non-conflicting candidates", "blue"),
        _metric("Needs time review", d["review"], f'{d["disputed"]:,} disputed · {d["unresolved"]:,} without bounds', "amber"),
    ])
    cards = []
    for i in d["preview"]:
        e = db.events[i]
        lo, hi, _, _ = db.spans(i)[0]
        label, tone = status(db, i)
        src = db.sources[e["source_id"]]
        name = str(src.get("file_name") or e["source_id"]).replace("\\", "/").rsplit("/", 1)[-1]
        cards.append(
            f'<article class="ct-event {tone}"><span class="ct-event-label">{_text(label)}</span>'
            f'<div class="ct-event-time">{_text(_time(lo))}</div>'
            f'<div class="ct-event-end">to {_text(_time(hi))} (exclusive)</div>'
            f'<div class="ct-event-message">{_text(_short(e.get("message")))}</div>'
            f'<div class="ct-sub">{_text(name)} · {_text(i)}</div></article>'
        )
    if not cards:
        cards.append('<p class="ct-sub">No non-conflicting, single-candidate time windows in this selection. Inspect unresolved and disputed records below.</p>')
    findings = []
    for f, event_ids in d["findings"]:
        kind = str(f.get("flag_type") or "Finding").replace("_", " ").capitalize()
        tone = "blue" if f.get("flag_type") == "time_change_event" else "amber"
        findings.append(
            f'<div class="ct-finding"><span class="ct-dot {tone}"></span><div>'
            f'<strong>{_text(kind)}</strong><p>{_text(_short(f.get("explanation"), 178))}</p>'
            f'<small>{len(event_ids)} selected record(s) · {_text(f.get("flag_id"))}</small></div></div>'
        )
    if not findings:
        findings.append('<p class="ct-sub">No recorded flags reference these sources. This is not proof that all clocks are reliable.</p>')
    bars = []
    for source, count in d["source_counts"][:8]:
        s = db.sources[source]
        file_name = str(s.get("file_name") or source).replace("\\", "/").rsplit("/", 1)[-1]
        percent = 100 * count / max(1, d["total"])
        bars.append(f'<div class="ct-source-row"><span title="{_text(source)}">{_text(file_name)}</span><div class="ct-bar-track"><div class="ct-bar-fill" style="width:{percent:.3f}%"></div></div><strong>{count:,}</strong></div>')
    if len(d["source_counts"]) > 8:
        bars.append(f'<p class="ct-sub">Showing 8 of {len(d["source_counts"])} sources.</p>')
    if not bars:
        bars.append('<p class="ct-sub">No evidence sources.</p>')
    rows = []
    for i in d["recent"]:
        e = db.events[i]
        lo, hi, _, _ = db.spans(i)[0]
        label, tone = status(db, i)
        rows.append(
            f'<div class="ct-record-row"><span class="ct-record-time">{_text(_time(lo))}<small>to {_text(_time(hi))}</small></span>'
            f'<span>{_text(_short(e.get("message"), 70))}<small>{_text(i)}</small></span>'
            f'<span class="ct-record-badge {tone}">{_text(label)}</span></div>'
        )
    if not rows:
        rows.append('<p class="ct-sub">No qualifying records.</p>')
    return (
        '<div class="ct-overview">'
        f'<div class="ct-kpi-grid">{kpis}</div>'
        '<div class="ct-overview-grid">'
        '<section class="ct-panel"><h2>What happened</h2>'
        '<p class="ct-sub">Evidence preview · sorted by earliest candidate start, not a guaranteed total order.</p>'
        f'<div class="ct-event-grid">{"".join(cards)}</div>'
        '<div class="ct-panel-note">Overlaps and separate candidates remain unresolved. Use Timeline and Evidence to inspect the full relationships.</div></section>'
        '<section class="ct-panel"><h2>Investigation findings</h2>'
        f'<div class="ct-finding-count"><span>{d["flags"]:,} recorded flags</span> <span>{d["uncertain_segments"]:,} uncertain boundaries</span></div>'
        f'{"".join(findings)}'
        '<div class="ct-panel-note">Clock or sequence contradictions require analyst review; they do not establish intent.</div></section>'
        '<section class="ct-panel"><h2>Evidence sources</h2>'
        '<p class="ct-sub">Selected record counts by file</p>'
        f'{"".join(bars)}</section>'
        '<section class="ct-panel"><h2>Recent bounded evidence</h2>'
        '<div class="ct-record-head"><span>UTC candidate window</span><span>Record</span><span>Interpretation</span></div>'
        f'{"".join(rows)}</section>'
        '</div></div>'
    )
