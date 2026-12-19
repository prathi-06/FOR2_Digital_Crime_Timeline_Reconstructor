"""Reproducible synthetic forensic dataset generator for ChronoTrust."""

from __future__ import annotations

import csv
import json
import random
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo
import yaml


ISO_FMT = "%Y-%m-%dT%H:%M:%S+00:00"


def to_iso_utc(dt: datetime) -> str:
    """Format a UTC datetime as ISO 8601 with +00:00."""
    return dt.astimezone(timezone.utc).strftime(ISO_FMT)


def _floor_dt(dt: datetime, granularity_s: float) -> datetime:
    if granularity_s <= 1.0:
        return dt.replace(microsecond=0)
    epoch = dt.timestamp()
    floored = (int(epoch) // int(granularity_s)) * int(granularity_s)
    return datetime.fromtimestamp(floored, tz=timezone.utc).astimezone(dt.tzinfo)


@dataclass
class TrueEvent:
    """Ground-truth event before evidence clock/format distortion."""

    event_id: str
    case_id: str
    source_id: str
    true_utc: datetime
    message: str
    user: str | None = None
    ip: str | None = None
    session: str | None = None
    host: str | None = None
    request_id: str | None = None
    seq: int | None = None
    role: str | None = None
    extra: dict[str, Any] = field(default_factory=dict)
    # Controlled distortion overrides (applied ONLY to evidence copy)
    offset_s: float = 0.0
    missing_ts: bool = False
    raw_ts_override: str | None = None


def _build_case_clean(rng: random.Random) -> tuple[list[TrueEvent], list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    """Case 1: Clean control case across all 4 source types, mixed TZs, minute granularity."""
    base = datetime(2026, 6, 15, 14, 0, 0, tzinfo=timezone.utc)
    events: list[TrueEvent] = []

    # Incident chain req-clean-1: proxy -> app -> win (minute granularity) -> mail
    events.extend([
        TrueEvent("ev_clean_proxy_001", "case_clean", "src_clean_proxy", base + timedelta(seconds=10),
                  "GET /api/login 200", user="alice", ip="10.0.1.15", session="sess-c1", host="proxy-nyc",
                  request_id="req-clean-1", role="request", extra={"method": "GET", "url": "/api/login", "status_code": 200}),
        TrueEvent("ev_clean_app_001", "case_clean", "src_clean_app", base + timedelta(seconds=12),
                  "Auth session created for alice", user="alice", ip="10.0.1.15", session="sess-c1", host="app-01",
                  request_id="req-clean-1", seq=1, role="response", extra={"level": "INFO", "service": "auth", "action_type": "auth_login"}),
        TrueEvent("ev_clean_win_001", "case_clean", "src_clean_win", base + timedelta(seconds=70),
                  "Account alice logged on interactively", user="alice", ip="10.0.1.15", session="sess-c1", host="win-blr",
                  request_id="req-clean-1", seq=101, extra={"EventID": 4624, "EventType": "Success"}),
        TrueEvent("ev_clean_win_002", "case_clean", "src_clean_win", base + timedelta(seconds=105),
                  "Sensitive privilege assigned to alice", user="alice", ip="10.0.1.15", session="sess-c1", host="win-blr",
                  request_id="req-clean-1", seq=102, extra={"EventID": 4672, "EventType": "Success"}),
        TrueEvent("ev_clean_mail_001", "case_clean", "src_clean_mail", base + timedelta(seconds=135),
                  "Security alert email sent for alice login", user="alice", ip="10.0.1.50", session="sess-c1", host="mail-lon",
                  request_id="req-clean-1", extra={"sender": "soc@corp.local", "recipient": "sec@corp.local", "direction": "outbound", "subject": "Login Alert"}),
    ])

    # Second incident chain req-clean-2
    events.extend([
        TrueEvent("ev_clean_proxy_002", "case_clean", "src_clean_proxy", base + timedelta(seconds=210),
                  "POST /api/export 200", user="bob", ip="10.0.1.22", session="sess-c2", host="proxy-nyc",
                  request_id="req-clean-2", role="request", extra={"method": "POST", "url": "/api/export", "status_code": 200}),
        TrueEvent("ev_clean_app_002", "case_clean", "src_clean_app", base + timedelta(seconds=214),
                  "Export query executed by bob", user="bob", ip="10.0.1.22", session="sess-c2", host="app-01",
                  request_id="req-clean-2", seq=2, role="response", extra={"level": "INFO", "service": "db", "action_type": "db_query"}),
        TrueEvent("ev_clean_mail_002", "case_clean", "src_clean_mail", base + timedelta(seconds=240),
                  "Export confirmation sent to bob", user="bob", ip="10.0.1.50", session="sess-c2", host="mail-lon",
                  request_id="req-clean-2", extra={"sender": "noreply@corp.local", "recipient": "bob@corp.local", "direction": "outbound", "subject": "Export Ready"}),
    ])

    # Unrelated background events
    for idx in range(1, 5):
        t = base + timedelta(seconds=300 + idx * 45 + rng.randint(0, 10))
        events.append(TrueEvent(f"ev_clean_proxy_bg_{idx:02d}", "case_clean", "src_clean_proxy", t,
                                "GET /healthz 200", user="monitor", ip="10.0.9.9", host="proxy-nyc",
                                extra={"method": "GET", "url": "/healthz", "status_code": 200}))
        events.append(TrueEvent(f"ev_clean_app_bg_{idx:02d}", "case_clean", "src_clean_app", t + timedelta(seconds=2),
                                "Scheduled cache cleanup", user="system", host="app-01", seq=2 + idx,
                                extra={"level": "DEBUG", "service": "cache", "action_type": "maintenance"}))

    return events, [], [], []


def _build_case_offset_shift(rng: random.Random) -> tuple[list[TrueEvent], list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    """Case 2: ~3h clock offset, explicit time-change record, noisy/outlier anchors, req-resp."""
    base = datetime(2026, 6, 16, 9, 0, 0, tzinfo=timezone.utc)
    events: list[TrueEvent] = []
    approved_corr: list[dict[str, Any]] = []

    seg1_offset = -10812.0  # Device clock reads ~3h 0m 12s FAST
    seg2_offset = 30.0      # After clock correction, 30s SLOW

    # Reference events across proxy, app, mail
    ref_specs = [
        ("ev_off_proxy_001", "src_off_proxy", 10, "GET /portal 200", "eve", "192.168.10.5", "sess-o1", "proxy-01", "req-off-1", None, "request"),
        ("ev_off_app_001", "src_off_app", 15, "Token issued to eve", "eve", "192.168.10.5", "sess-o1", "app-02", "req-off-1", 1, "response"),
        ("ev_off_proxy_002", "src_off_proxy", 65, "POST /admin/shell 200", "eve", "192.168.10.5", "sess-o1", "proxy-01", "req-off-2", None, "request"),
        ("ev_off_app_002", "src_off_app", 125, "Privilege escalation query", "eve", "192.168.10.5", "sess-o1", "app-02", "req-off-2", 2, "response"),
        ("ev_off_mail_001", "src_off_mail", 250, "Alert dispatched to admin", "eve", "192.168.10.90", "sess-o1", "mail-ber", "req-off-3", None, "request"),
        ("ev_off_app_003", "src_off_app", 310, "Audit entry persisted", "eve", "192.168.10.5", "sess-o1", "app-02", "req-off-3", 3, "response"),
        ("ev_off_proxy_003", "src_off_proxy", 420, "GET /logout 200", "eve", "192.168.10.5", "sess-o1", "proxy-01", "req-off-4", None, "request"),
        ("ev_off_mail_002", "src_off_mail", 500, "Session summary emailed", "eve", "192.168.10.90", "sess-o1", "mail-ber", "req-off-4", None, "response"),
        # Background
        ("ev_off_proxy_bg1", "src_off_proxy", 700, "GET /favicon.ico 200", "guest", "192.168.10.88", None, "proxy-01", None, None, None),
    ]
    for eid, sid, dt_s, msg, usr, ip, sess, host, req, seq, role in ref_specs:
        extra: dict[str, Any] = {}
        if sid == "src_off_proxy":
            extra = {"method": "GET", "url": msg.split()[1] if len(msg.split()) > 1 else "/", "status_code": 200}
        elif sid == "src_off_app":
            extra = {"level": "INFO", "service": "core", "action_type": "audit"}
        elif sid == "src_off_mail":
            extra = {"sender": "soc@corp.local", "recipient": "admin@corp.local", "direction": "outbound", "subject": "Notice"}
        events.append(TrueEvent(eid, "case_offset_shift", sid, base + timedelta(seconds=dt_s),
                                msg, user=usr, ip=ip, session=sess, host=host, request_id=req, seq=seq, role=role, extra=extra))

    # Skewed Windows event log (seq 1..8 in Seg1, seq 9 explicit 4616 time change + Seg2 seq 9..14)
    # Segment 1: seq 1..8 (offset = -10812s)
    win_seg1 = [
        (1, 14, "Logon attempt for eve", 4624, +1.0, None, False),           # server_ack_utc (+1s noise)
        (2, 40, "Process spawned: cmd.exe", 4688, None, None, False),
        (3, 68, "Admin shell session started", 4624, -1.0, "ev_off_proxy_002", False),  # approved correspondence + ack
        (4, 100, "Registry key modified", 4657, None, None, False),
        (5, 128, "DB client handshake", 5156, +0.5, "ev_off_app_002", False),
        (6, 160, "Scheduled task queried", 4698, +420.0, None, False),       # Outlier anchor (+420s delay!)
        (7, 190, "Temp file written", 4663, None, None, True),               # Unapproved hint field only
        (8, 220, "Network share accessed", 5140, -0.5, None, False),
    ]
    for seq, dt_s, msg, ecode, ack_noise, corr_ref, unapproved_only in win_seg1:
        t_true = base + timedelta(seconds=dt_s)
        eid = f"ev_off_win_{seq:03d}"
        extra: dict[str, Any] = {"EventID": ecode, "EventType": "Audit"}
        if ack_noise is not None:
            extra["server_ack_utc"] = to_iso_utc(t_true + timedelta(seconds=1.5 + ack_noise))
        if unapproved_only:
            extra["untrusted_hint_utc"] = to_iso_utc(t_true + timedelta(seconds=900))
        if corr_ref is not None:
            approved_corr.append({
                "source_event_id": eid,
                "ref_event_id": corr_ref,
                "delay_min_s": -5.0,
                "delay_max_s": 0.0,
                "reason": "Validated host-to-reference correlation in synthetic scenario",
            })
        events.append(TrueEvent(eid, "case_offset_shift", "src_off_win", t_true, msg,
                                user="eve", ip="192.168.10.5", session="sess-o1", host="win-nyc",
                                seq=seq, offset_s=seg1_offset, extra=extra))

    # Explicit time-change event at seq 9 (starts Segment 2 with offset = +30s)
    t_chg = base + timedelta(seconds=245)
    events.append(TrueEvent(
        "ev_off_win_009", "case_offset_shift", "src_off_win", t_chg,
        "The system time was changed from 2026-06-16T12:04:17Z to 2026-06-16T09:03:35Z",
        user="SYSTEM", ip="127.0.0.1", session="sess-sys", host="win-nyc",
        seq=9, offset_s=seg2_offset, extra={"EventID": 4616, "EventType": "Security"}
    ))

    win_seg2 = [
        (10, 260, "Kerberos ticket renewed", 4769, +0.5),
        (11, 315, "Audit policy verified", 4719, None),
        (12, 360, "Security log archived", 1102, -1.0),
        (13, 425, "User eve logged off", 4634, +1.0),
        (14, 520, "Background defender scan completed", 1001, None),
    ]
    for seq, dt_s, msg, ecode, ack_noise in win_seg2:
        t_true = base + timedelta(seconds=dt_s)
        eid = f"ev_off_win_{seq:03d}"
        extra = {"EventID": ecode, "EventType": "Audit"}
        if ack_noise is not None:
            extra["server_ack_utc"] = to_iso_utc(t_true + timedelta(seconds=1.5 + ack_noise))
        events.append(TrueEvent(eid, "case_offset_shift", "src_off_win", t_true, msg,
                                user="eve" if seq < 14 else "SYSTEM", ip="192.168.10.5",
                                session="sess-o1" if seq < 14 else "sess-bg", host="win-nyc",
                                seq=seq, offset_s=seg2_offset, extra=extra))

    planted_flags = [
        {"flag_type": "time_change_event", "event_ids": ["ev_off_win_009"]},
    ]
    gt_segments = [
        {"source_id": "src_off_win", "start_seq": 1, "end_seq": 8, "true_offset_s": seg1_offset},
        {"source_id": "src_off_win", "start_seq": 9, "end_seq": 14, "true_offset_s": seg2_offset},
    ]
    return events, planted_flags, gt_segments, approved_corr


def _build_case_contradictions(rng: random.Random) -> tuple[list[TrueEvent], list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    """Case 3: sequence inversion, impossible order, order cycle, timezone mismatch, uncertain boundary, missing/ambiguous ts, insufficient anchors."""
    base = datetime(2026, 6, 17, 11, 0, 0, tzinfo=timezone.utc)
    events: list[TrueEvent] = []
    planted_flags: list[dict[str, Any]] = []

    # 1. Impossible request-response order between proxy and mail (both reference_clock)
    events.append(TrueEvent("ev_con_proxy_001", "case_contradictions", "src_con_proxy", base + timedelta(seconds=60),
                            "GET /api/transfer 200", user="mallory", ip="172.16.0.9", host="proxy-con",
                            request_id="req-imp-1", role="request",
                            extra={"method": "GET", "url": "/api/transfer", "status_code": 200}))
    events.append(TrueEvent("ev_con_mail_001", "case_contradictions", "src_con_mail", base + timedelta(seconds=120),
                            "Transfer receipt delivered", user="mallory", ip="172.16.0.9", host="mail-con",
                            request_id="req-imp-1", role="response",
                            raw_ts_override="2026-06-17T11:00:30Z",  # 30s BEFORE request 11:01:00Z!
                            extra={"sender": "pay@corp.local", "recipient": "mallory@corp.local", "direction": "outbound", "subject": "Receipt"}))
    planted_flags.append({"flag_type": "impossible_order", "event_ids": ["ev_con_proxy_001", "ev_con_mail_001"]})

    # 2. Sequence inversion on trusted-sequence app log
    events.append(TrueEvent("ev_con_app_001", "case_contradictions", "src_con_app", base + timedelta(seconds=300),
                            "Transaction started", user="mallory", host="app-con", seq=1,
                            extra={"level": "INFO", "service": "tx", "action_type": "tx_start"}))
    events.append(TrueEvent("ev_con_app_002", "case_contradictions", "src_con_app", base + timedelta(seconds=360),
                            "Transaction committed", user="mallory", host="app-con", seq=2,
                            raw_ts_override="2026-06-17T11:04:00Z",  # Earlier than seq 1 (11:05:00Z)!
                            extra={"level": "INFO", "service": "tx", "action_type": "tx_commit"}))
    planted_flags.append({"flag_type": "sequence_inversion", "event_ids": ["ev_con_app_001", "ev_con_app_002"]})

    # 3. Pure directed order cycle without timestamp contradiction (missing timestamps on cycle nodes)
    # app_003 (seq 3) -> app_004 (seq 4) -> proxy_002 (req-cyc-1 response) -> app_003 (req-cyc-2 response)
    # Wait: proxy_002 is response to req-cyc-1 (app_004 is request), and proxy_002 is request to req-cyc-2?
    # Let's use two distinct request_ids so role is unambiguous on each event!
    # app_003 (seq 3, role=response, req-cyc-2) -> app_004 (seq 4, role=request, req-cyc-1) -> mail_002 (role=response, req-cyc-1) -> mail_003?
    # Even simpler: app_003 (seq 3, role=response, req-cyc-2), app_004 (seq 4, role=request, req-cyc-1),
    # mail_002 (role=response, req-cyc-1), proxy_002 (role=request, req-cyc-2), and mail_002 -> proxy_002 via timestamp!
    events.append(TrueEvent("ev_con_app_003", "case_contradictions", "src_con_app", base + timedelta(seconds=500),
                            "Cycle step A (missing ts)", user="mallory", host="app-con", seq=3,
                            request_id="req-cyc-2", role="response", missing_ts=True,
                            extra={"level": "WARN", "service": "worker", "action_type": "step_a"}))
    events.append(TrueEvent("ev_con_app_004", "case_contradictions", "src_con_app", base + timedelta(seconds=510),
                            "Cycle step B (missing ts)", user="mallory", host="app-con", seq=4,
                            request_id="req-cyc-1", role="request", missing_ts=True,
                            extra={"level": "WARN", "service": "worker", "action_type": "step_b"}))
    events.append(TrueEvent("ev_con_mail_002", "case_contradictions", "src_con_mail", base + timedelta(seconds=520),
                            "Cycle step C", user="mallory", host="mail-con",
                            request_id="req-cyc-1", role="response",
                            extra={"sender": "a@corp.local", "recipient": "b@corp.local", "direction": "internal", "subject": "Cyc"}))
    events.append(TrueEvent("ev_con_proxy_002", "case_contradictions", "src_con_proxy", base + timedelta(seconds=530),
                            "POST /cycle 200", user="mallory", host="proxy-con",
                            request_id="req-cyc-2", role="request",
                            extra={"method": "POST", "url": "/cycle", "status_code": 200}))
    # Note: mail_002 is at 11:08:40Z, proxy_002 is at 11:08:50Z -> mail_002 < proxy_002 by timestamp,
    # proxy_002 -> app_003 (req-cyc-2), app_003 -> app_004 (seq 3 < 4), app_004 -> mail_002 (req-cyc-1)!
    planted_flags.append({"flag_type": "order_cycle", "event_ids": ["ev_con_app_003", "ev_con_app_004", "ev_con_mail_002", "ev_con_proxy_002"]})

    # 4. Windows source with uncertain anchor-shift boundary + missing timestamp bounded by sequence
    # seq 1..3: offset 0s (anchors at 1,2,3); seq 4..5: uncertain zone (no anchors, no 4616);
    # seq 6..9: offset -3600s (clock stepped 1h forward; anchors at 6,7,9; seq 8 missing timestamp!)
    win_rows = [
        (1, 700, 0.0, True, False, "Service initialized"),
        (2, 730, 0.0, True, False, "Driver loaded"),
        (3, 760, 0.0, True, False, "Policy applied"),
        (4, 790, 0.0, False, False, "Uncertain zone event 1"),
        (5, 820, -3600.0, False, False, "Uncertain zone event 2"),
        (6, 850, -3600.0, True, False, "Post-shift anchor 1"),
        (7, 880, -3600.0, True, False, "Post-shift anchor 2"),
        (8, 910, -3600.0, False, True, "Missing timestamp event bounded by seq 7 and 9"),
        (9, 940, -3600.0, True, False, "Post-shift anchor 3"),
    ]
    for seq, dt_s, off_s, has_ack, is_missing, msg in win_rows:
        t_true = base + timedelta(seconds=dt_s)
        extra = {"EventID": 4624, "EventType": "Audit"}
        if has_ack:
            extra["server_ack_utc"] = to_iso_utc(t_true + timedelta(seconds=1.5))
        events.append(TrueEvent(f"ev_con_win_{seq:03d}", "case_contradictions", "src_con_win", t_true, msg,
                                user="mallory", host="win-chi", seq=seq, offset_s=off_s, missing_ts=is_missing, extra=extra))

    # 5. Timezone mismatch: declared America/New_York, explicit timestamp carries +05:30
    events.append(TrueEvent("ev_con_tz_001", "case_contradictions", "src_con_tz", base + timedelta(seconds=1000),
                            "Timezone mismatched message", user="mallory", host="mail-tz",
                            raw_ts_override="2026-06-17T16:46:40+05:30",
                            extra={"sender": "x@corp.local", "recipient": "y@corp.local", "direction": "inbound", "subject": "TZ"}))
    planted_flags.append({"flag_type": "timezone_mismatch", "event_ids": ["ev_con_tz_001"]})

    # 6. Insufficient anchors + ambiguous date format (03/04/2026 matches both %m/%d/%Y and %d/%m/%Y)
    events.append(TrueEvent("ev_con_insuff_001", "case_contradictions", "src_con_insuff", base + timedelta(seconds=1100),
                            "GET /ambiguous 200", user="mallory", host="proxy-insuff",
                            raw_ts_override="03/04/2026 11:18:20",
                            extra={"method": "GET", "url": "/ambiguous", "status_code": 200,
                                   "external_ref_utc": to_iso_utc(base + timedelta(seconds=1100))}))
    events.append(TrueEvent("ev_con_insuff_002", "case_contradictions", "src_con_insuff", base + timedelta(seconds=1160),
                            "GET /unverified 200", user="mallory", host="proxy-insuff",
                            raw_ts_override="06/17/2026 11:19:20",
                            extra={"method": "GET", "url": "/unverified", "status_code": 200}))

    gt_segments = [
        {"source_id": "src_con_win", "start_seq": 1, "end_seq": 4, "true_offset_s": 0.0},
        {"source_id": "src_con_win", "start_seq": 5, "end_seq": 9, "true_offset_s": -3600.0},
    ]
    return events, planted_flags, gt_segments, []


def _build_case_untrusted_seq(rng: random.Random) -> tuple[list[TrueEvent], list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    """Case 4: Source without trusted sequence (single global offset) + source with missing timezone."""
    base = datetime(2026, 6, 18, 8, 0, 0, tzinfo=timezone.utc)
    events: list[TrueEvent] = []
    ut_offset = -600.0  # 10 min fast

    for idx in range(1, 5):
        t_true = base + timedelta(seconds=idx * 60)
        events.append(TrueEvent(f"ev_ut_ref_{idx:03d}", "case_untrusted_seq", "src_ut_ref", t_true,
                                f"Reference DB op {idx}", user="carol", host="app-ut", seq=idx,
                                extra={"level": "INFO", "service": "db", "action_type": "op"}))

        events.append(TrueEvent(f"ev_ut_proxy_{idx:03d}", "case_untrusted_seq", "src_ut_proxy", t_true + timedelta(seconds=5),
                                f"GET /item/{idx} 200", user="carol", host="proxy-ut", offset_s=ut_offset,
                                extra={"method": "GET", "url": f"/item/{idx}", "status_code": 200,
                                       "external_ref_utc": to_iso_utc(t_true + timedelta(seconds=6.5 + (idx % 2) * 0.5))}))

    # Source with tz: null (cannot normalize naive timestamp to UTC)
    events.append(TrueEvent("ev_ut_mail_001", "case_untrusted_seq", "src_ut_mail", base + timedelta(seconds=300),
                            "Mail with unknown timezone", user="carol", host="mail-ut",
                            extra={"sender": "a@corp.local", "recipient": "carol@corp.local", "direction": "inbound", "subject": "No TZ"}))

    gt_segments = [
        {"source_id": "src_ut_proxy", "start_seq": None, "end_seq": None, "true_offset_s": ut_offset},
    ]
    return events, [], gt_segments, []


def _format_evidence_timestamp(ev: TrueEvent, profile: dict[str, Any]) -> str | None:
    if ev.missing_ts:
        return None
    if ev.raw_ts_override is not None:
        return ev.raw_ts_override

    # Convert true_utc to device UTC: device_utc = true_utc - offset_s
    device_utc = ev.true_utc - timedelta(seconds=ev.offset_s)
    tz_name = profile.get("tz")
    if tz_name:
        local_dt = device_utc.astimezone(ZoneInfo(tz_name))
    else:
        local_dt = device_utc  # naive rendering when tz is unknown

    gran = float(profile.get("granularity_s", 1.0))
    if profile.get("rounding", "floor") == "floor":
        local_dt = _floor_dt(local_dt, gran)

    fmt = profile["timestamp_formats"][0]
    return local_dt.strftime(fmt)


def _write_source_file(
    path: Path,
    profile: dict[str, Any],
    ev_list: list[TrueEvent],
) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    stype = profile["source_type"]
    fmt = profile["format"]

    rows: list[dict[str, Any]] = []
    for ev in ev_list:
        ts_str = _format_evidence_timestamp(ev, profile)
        if stype == "web_proxy":
            row = {
                "event_id": ev.event_id,
                "timestamp": ts_str if ts_str is not None else "",
                "client_ip": ev.ip or "",
                "user": ev.user or "",
                "method": ev.extra.get("method", "GET"),
                "url": ev.extra.get("url", "/"),
                "host": ev.host or "",
                "status_code": ev.extra.get("status_code", 200),
                "session_id": ev.session or "",
                "request_id": ev.request_id or "",
                "role": ev.role or "",
                "external_ref_utc": ev.extra.get("external_ref_utc", ""),
                "message": ev.message,
            }
        elif stype == "app_db":
            row = {
                "event_id": ev.event_id,
                "seq_id": ev.seq,
                "timestamp": ts_str,
                "level": ev.extra.get("level", "INFO"),
                "service": ev.extra.get("service", "app"),
                "host": ev.host,
                "user": ev.user,
                "ip": ev.ip,
                "session": ev.session,
                "request_id": ev.request_id,
                "role": ev.role,
                "action_type": ev.extra.get("action_type", "event"),
                "external_ref_utc": ev.extra.get("external_ref_utc"),
                "message": ev.message,
            }
        elif stype == "windows_event":
            row = {
                "event_id": ev.event_id,
                "RecordNumber": ev.seq if ev.seq is not None else "",
                "TimeCreated": ts_str if ts_str is not None else "",
                "Computer": ev.host or "",
                "EventID": ev.extra.get("EventID", 4624),
                "AccountName": ev.user or "",
                "IpAddress": ev.ip or "",
                "SessionId": ev.session or "",
                "RequestId": ev.request_id or "",
                "EventType": ev.extra.get("EventType", "Audit"),
                "server_ack_utc": ev.extra.get("server_ack_utc", ""),
                "untrusted_hint_utc": ev.extra.get("untrusted_hint_utc", ""),
                "Message": ev.message,
            }
        elif stype == "email_msg":
            row = {
                "event_id": ev.event_id,
                "sent_at": ts_str,
                "sender": ev.extra.get("sender"),
                "recipient": ev.extra.get("recipient"),
                "user": ev.user,
                "host": ev.host,
                "ip": ev.ip,
                "session": ev.session,
                "request_id": ev.request_id,
                "role": ev.role,
                "direction": ev.extra.get("direction"),
                "header_received_utc": ev.extra.get("header_received_utc"),
                "subject": ev.extra.get("subject"),
                "message": ev.message,
            }
        else:
            raise ValueError(f"Unsupported source_type: {stype}")
        rows.append(row)

    if fmt == "csv":
        fieldnames = list(rows[0].keys()) if rows else []
        with path.open("w", encoding="utf-8", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            writer.writerows(rows)
    elif fmt == "json":
        path.write_text(json.dumps(rows, indent=2), encoding="utf-8")
    else:
        raise ValueError(f"Unsupported format: {fmt}")


def _build_profiles_dict(approved_corr: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "version": 1,
        "anchor_policy": {
            "min_anchors_per_segment": 2,
            "max_anchor_iqr_s": 15.0,
            "outlier_threshold_s": 30.0,
            "approved_fields": {
                "server_ack_utc": {"delay_min_s": 0.0, "delay_max_s": 3.0},
                "external_ref_utc": {"delay_min_s": 0.0, "delay_max_s": 3.0},
                "header_received_utc": {"delay_min_s": 0.0, "delay_max_s": 5.0},
            },
            "approved_correspondences": approved_corr,
            "allow_request_id_match": False,
        },
        "cases": {
            "case_clean": {
                "description": "Clean control case with all 4 source types, mixed timezones, and minute-level granularity",
                "sources": [
                    {
                        "source_id": "src_clean_proxy",
                        "source_type": "web_proxy",
                        "file_name": "case_clean/proxy.csv",
                        "format": "csv",
                        "tz": "America/New_York",
                        "timestamp_field": "timestamp",
                        "timestamp_formats": ["%Y-%m-%d %H:%M:%S"],
                        "granularity_s": 1.0,
                        "rounding": "floor",
                        "sequence_field": None,
                        "sequence_trusted": False,
                        "clock_domain": "clean-proxy",
                        "reference_clock": True,
                        "eligible_anchor_fields": [],
                        "message_field": "message",
                        "role_field": "role",
                        "entity_fields": {"user": "user", "ip": "client_ip", "session": "session_id", "host": "host", "request_id": "request_id"},
                    },
                    {
                        "source_id": "src_clean_app",
                        "source_type": "app_db",
                        "file_name": "case_clean/app.json",
                        "format": "json",
                        "tz": "UTC",
                        "timestamp_field": "timestamp",
                        "timestamp_formats": ["%Y-%m-%dT%H:%M:%SZ"],
                        "granularity_s": 1.0,
                        "rounding": "floor",
                        "sequence_field": "seq_id",
                        "sequence_trusted": True,
                        "clock_domain": "clean-app",
                        "reference_clock": True,
                        "eligible_anchor_fields": [],
                        "message_field": "message",
                        "role_field": "role",
                        "entity_fields": {"user": "user", "ip": "ip", "session": "session", "host": "host", "request_id": "request_id"},
                    },
                    {
                        "source_id": "src_clean_win",
                        "source_type": "windows_event",
                        "file_name": "case_clean/windows.csv",
                        "format": "csv",
                        "tz": "Asia/Kolkata",
                        "timestamp_field": "TimeCreated",
                        "timestamp_formats": ["%Y-%m-%d %H:%M"],
                        "granularity_s": 60.0,
                        "rounding": "floor",
                        "sequence_field": "RecordNumber",
                        "sequence_trusted": True,
                        "clock_domain": "clean-win",
                        "reference_clock": True,
                        "eligible_anchor_fields": [],
                        "message_field": "Message",
                        "event_code_field": "EventID",
                        "time_change_event_codes": ["4616"],
                        "entity_fields": {"user": "AccountName", "ip": "IpAddress", "session": "SessionId", "host": "Computer", "request_id": "RequestId"},
                    },
                    {
                        "source_id": "src_clean_mail",
                        "source_type": "email_msg",
                        "file_name": "case_clean/email.json",
                        "format": "json",
                        "tz": "Europe/London",
                        "timestamp_field": "sent_at",
                        "timestamp_formats": ["%Y-%m-%dT%H:%M:%S%z"],
                        "granularity_s": 1.0,
                        "rounding": "floor",
                        "sequence_field": None,
                        "sequence_trusted": False,
                        "clock_domain": "clean-mail",
                        "reference_clock": True,
                        "eligible_anchor_fields": [],
                        "message_field": "message",
                        "role_field": "role",
                        "entity_fields": {"user": "user", "ip": "ip", "session": "session", "host": "host", "request_id": "request_id"},
                    },
                ],
            },
            "case_offset_shift": {
                "description": "~3h clock offset with explicit EventID 4616 time-change, noisy anchors, and outlier",
                "sources": [
                    {
                        "source_id": "src_off_proxy",
                        "source_type": "web_proxy",
                        "file_name": "case_offset_shift/proxy.csv",
                        "format": "csv",
                        "tz": "UTC",
                        "timestamp_field": "timestamp",
                        "timestamp_formats": ["%Y-%m-%dT%H:%M:%SZ"],
                        "granularity_s": 1.0,
                        "rounding": "floor",
                        "sequence_field": None,
                        "sequence_trusted": False,
                        "clock_domain": "off-proxy",
                        "reference_clock": True,
                        "eligible_anchor_fields": [],
                        "message_field": "message",
                        "role_field": "role",
                        "entity_fields": {"user": "user", "ip": "client_ip", "session": "session_id", "host": "host", "request_id": "request_id"},
                    },
                    {
                        "source_id": "src_off_app",
                        "source_type": "app_db",
                        "file_name": "case_offset_shift/app.json",
                        "format": "json",
                        "tz": "UTC",
                        "timestamp_field": "timestamp",
                        "timestamp_formats": ["%Y-%m-%dT%H:%M:%SZ"],
                        "granularity_s": 1.0,
                        "rounding": "floor",
                        "sequence_field": "seq_id",
                        "sequence_trusted": True,
                        "clock_domain": "off-app",
                        "reference_clock": True,
                        "eligible_anchor_fields": [],
                        "message_field": "message",
                        "role_field": "role",
                        "entity_fields": {"user": "user", "ip": "ip", "session": "session", "host": "host", "request_id": "request_id"},
                    },
                    {
                        "source_id": "src_off_mail",
                        "source_type": "email_msg",
                        "file_name": "case_offset_shift/email.json",
                        "format": "json",
                        "tz": "Europe/Berlin",
                        "timestamp_field": "sent_at",
                        "timestamp_formats": ["%Y-%m-%d %H:%M:%S"],
                        "granularity_s": 1.0,
                        "rounding": "floor",
                        "sequence_field": None,
                        "sequence_trusted": False,
                        "clock_domain": "off-mail",
                        "reference_clock": True,
                        "eligible_anchor_fields": [],
                        "message_field": "message",
                        "role_field": "role",
                        "entity_fields": {"user": "user", "ip": "ip", "session": "session", "host": "host", "request_id": "request_id"},
                    },
                    {
                        "source_id": "src_off_win",
                        "source_type": "windows_event",
                        "file_name": "case_offset_shift/windows.csv",
                        "format": "csv",
                        "tz": "America/New_York",
                        "timestamp_field": "TimeCreated",
                        "timestamp_formats": ["%m/%d/%Y %I:%M:%S %p"],
                        "granularity_s": 1.0,
                        "rounding": "floor",
                        "sequence_field": "RecordNumber",
                        "sequence_trusted": True,
                        "clock_domain": "off-win",
                        "reference_clock": False,
                        "eligible_anchor_fields": ["server_ack_utc", "untrusted_hint_utc"],
                        "message_field": "Message",
                        "event_code_field": "EventID",
                        "time_change_event_codes": ["4616"],
                        "entity_fields": {"user": "AccountName", "ip": "IpAddress", "session": "SessionId", "host": "Computer", "request_id": "RequestId"},
                    },
                ],
            },
            "case_contradictions": {
                "description": "Sequence inversions, impossible req-resp, order cycle, timezone mismatch, uncertain boundary, insufficient anchors",
                "sources": [
                    {
                        "source_id": "src_con_proxy",
                        "source_type": "web_proxy",
                        "file_name": "case_contradictions/proxy.csv",
                        "format": "csv",
                        "tz": "UTC",
                        "timestamp_field": "timestamp",
                        "timestamp_formats": ["%Y-%m-%d %H:%M:%S"],
                        "granularity_s": 1.0,
                        "rounding": "floor",
                        "sequence_field": None,
                        "sequence_trusted": False,
                        "clock_domain": "con-proxy",
                        "reference_clock": True,
                        "eligible_anchor_fields": [],
                        "message_field": "message",
                        "role_field": "role",
                        "entity_fields": {"user": "user", "ip": "client_ip", "session": "session_id", "host": "host", "request_id": "request_id"},
                    },
                    {
                        "source_id": "src_con_mail",
                        "source_type": "email_msg",
                        "file_name": "case_contradictions/email.json",
                        "format": "json",
                        "tz": "UTC",
                        "timestamp_field": "sent_at",
                        "timestamp_formats": ["%Y-%m-%dT%H:%M:%SZ"],
                        "granularity_s": 1.0,
                        "rounding": "floor",
                        "sequence_field": None,
                        "sequence_trusted": False,
                        "clock_domain": "con-mail",
                        "reference_clock": True,
                        "eligible_anchor_fields": [],
                        "message_field": "message",
                        "role_field": "role",
                        "entity_fields": {"user": "user", "ip": "ip", "session": "session", "host": "host", "request_id": "request_id"},
                    },
                    {
                        "source_id": "src_con_app",
                        "source_type": "app_db",
                        "file_name": "case_contradictions/app.json",
                        "format": "json",
                        "tz": "UTC",
                        "timestamp_field": "timestamp",
                        "timestamp_formats": ["%Y-%m-%dT%H:%M:%SZ"],
                        "granularity_s": 1.0,
                        "rounding": "floor",
                        "sequence_field": "seq_id",
                        "sequence_trusted": True,
                        "clock_domain": "con-app",
                        "reference_clock": True,
                        "eligible_anchor_fields": [],
                        "message_field": "message",
                        "role_field": "role",
                        "entity_fields": {"user": "user", "ip": "ip", "session": "session", "host": "host", "request_id": "request_id"},
                    },
                    {
                        "source_id": "src_con_win",
                        "source_type": "windows_event",
                        "file_name": "case_contradictions/windows.csv",
                        "format": "csv",
                        "tz": "America/Chicago",
                        "timestamp_field": "TimeCreated",
                        "timestamp_formats": ["%Y-%m-%d %H:%M:%S"],
                        "granularity_s": 1.0,
                        "rounding": "floor",
                        "sequence_field": "RecordNumber",
                        "sequence_trusted": True,
                        "clock_domain": "con-win",
                        "reference_clock": False,
                        "eligible_anchor_fields": ["server_ack_utc"],
                        "message_field": "Message",
                        "event_code_field": "EventID",
                        "time_change_event_codes": ["4616"],
                        "entity_fields": {"user": "AccountName", "ip": "IpAddress", "session": "SessionId", "host": "Computer", "request_id": "RequestId"},
                    },
                    {
                        "source_id": "src_con_tz",
                        "source_type": "email_msg",
                        "file_name": "case_contradictions/email_tz.json",
                        "format": "json",
                        "tz": "America/New_York",
                        "timestamp_field": "sent_at",
                        "timestamp_formats": ["%Y-%m-%dT%H:%M:%S%z"],
                        "granularity_s": 1.0,
                        "rounding": "floor",
                        "sequence_field": None,
                        "sequence_trusted": False,
                        "clock_domain": "con-tz",
                        "reference_clock": True,
                        "eligible_anchor_fields": [],
                        "message_field": "message",
                        "role_field": "role",
                        "entity_fields": {"user": "user", "ip": "ip", "session": "session", "host": "host", "request_id": "request_id"},
                    },
                    {
                        "source_id": "src_con_insuff",
                        "source_type": "web_proxy",
                        "file_name": "case_contradictions/proxy_insuff.csv",
                        "format": "csv",
                        "tz": "UTC",
                        "timestamp_field": "timestamp",
                        "timestamp_formats": ["%m/%d/%Y %H:%M:%S", "%d/%m/%Y %H:%M:%S"],
                        "granularity_s": 1.0,
                        "rounding": "floor",
                        "sequence_field": None,
                        "sequence_trusted": False,
                        "clock_domain": "con-insuff",
                        "reference_clock": False,
                        "eligible_anchor_fields": ["external_ref_utc"],
                        "message_field": "message",
                        "role_field": "role",
                        "entity_fields": {"user": "user", "ip": "client_ip", "session": "session_id", "host": "host", "request_id": "request_id"},
                    },
                ],
            },
            "case_untrusted_seq": {
                "description": "Untrusted sequence source with single global offset and source with missing timezone",
                "sources": [
                    {
                        "source_id": "src_ut_ref",
                        "source_type": "app_db",
                        "file_name": "case_untrusted_seq/app_ref.json",
                        "format": "json",
                        "tz": "UTC",
                        "timestamp_field": "timestamp",
                        "timestamp_formats": ["%Y-%m-%dT%H:%M:%SZ"],
                        "granularity_s": 1.0,
                        "rounding": "floor",
                        "sequence_field": "seq_id",
                        "sequence_trusted": True,
                        "clock_domain": "ut-ref",
                        "reference_clock": True,
                        "eligible_anchor_fields": [],
                        "message_field": "message",
                        "role_field": "role",
                        "entity_fields": {"user": "user", "ip": "ip", "session": "session", "host": "host", "request_id": "request_id"},
                    },
                    {
                        "source_id": "src_ut_proxy",
                        "source_type": "web_proxy",
                        "file_name": "case_untrusted_seq/proxy.csv",
                        "format": "csv",
                        "tz": "Europe/London",
                        "timestamp_field": "timestamp",
                        "timestamp_formats": ["%Y-%m-%d %H:%M:%S"],
                        "granularity_s": 1.0,
                        "rounding": "floor",
                        "sequence_field": None,
                        "sequence_trusted": False,
                        "clock_domain": "ut-proxy",
                        "reference_clock": False,
                        "eligible_anchor_fields": ["external_ref_utc"],
                        "message_field": "message",
                        "role_field": "role",
                        "entity_fields": {"user": "user", "ip": "client_ip", "session": "session_id", "host": "host", "request_id": "request_id"},
                    },
                    {
                        "source_id": "src_ut_mail",
                        "source_type": "email_msg",
                        "file_name": "case_untrusted_seq/email_notz.json",
                        "format": "json",
                        "tz": None,
                        "timestamp_field": "sent_at",
                        "timestamp_formats": ["%Y-%m-%d %H:%M:%S"],
                        "granularity_s": 1.0,
                        "rounding": "floor",
                        "sequence_field": None,
                        "sequence_trusted": False,
                        "clock_domain": "ut-mail",
                        "reference_clock": False,
                        "eligible_anchor_fields": [],
                        "message_field": "message",
                        "role_field": "role",
                        "entity_fields": {"user": "user", "ip": "ip", "session": "session", "host": "host", "request_id": "request_id"},
                    },
                ],
            },
        },
    }


def generate_dataset(data_dir: str | Path = "data", seed: int = 42) -> dict[str, Any]:
    """Generate all reproducible synthetic cases, YAML profiles, and ground_truth.json."""
    rng = random.Random(seed)
    base_dir = Path(data_dir)
    cases_dir = base_dir / "cases"
    cases_dir.mkdir(parents=True, exist_ok=True)

    all_events: list[TrueEvent] = []
    all_flags: list[dict[str, Any]] = []
    all_segments: list[dict[str, Any]] = []
    all_corr: list[dict[str, Any]] = []

    for builder in (_build_case_clean, _build_case_offset_shift, _build_case_contradictions, _build_case_untrusted_seq):
        evs, flgs, segs, corr = builder(rng)
        all_events.extend(evs)
        all_flags.extend(flgs)
        all_segments.extend(segs)
        all_corr.extend(corr)

    profiles_dict = _build_profiles_dict(all_corr)
    profiles_path = base_dir / "source_profiles.yaml"
    profiles_path.write_text(yaml.safe_dump(profiles_dict, sort_keys=False), encoding="utf-8")

    # Group events by source_id and write evidence files
    by_source: dict[str, list[TrueEvent]] = {}
    for ev in all_events:
        by_source.setdefault(ev.source_id, []).append(ev)

    for case_body in profiles_dict["cases"].values():
        for prof in case_body["sources"]:
            sid = prof["source_id"]
            ev_list = by_source.get(sid, [])
            _write_source_file(cases_dir / prof["file_name"], prof, ev_list)

    # Compute per-case true_rank (1-based; simultaneous timestamps share rank)
    gt_events: list[dict[str, Any]] = []
    by_case: dict[str, list[TrueEvent]] = {}
    for ev in all_events:
        by_case.setdefault(ev.case_id, []).append(ev)

    for case_id, evs in by_case.items():
        evs_sorted = sorted(evs, key=lambda e: (e.true_utc, e.event_id))
        rank = 0
        prev_ts: datetime | None = None
        for idx, ev in enumerate(evs_sorted, start=1):
            if prev_ts is None or ev.true_utc != prev_ts:
                rank = idx
                prev_ts = ev.true_utc
            gt_events.append({
                "event_id": ev.event_id,
                "true_utc": to_iso_utc(ev.true_utc),
                "true_rank": rank,
            })

    clean_ids = [ev.event_id for ev in by_case.get("case_clean", [])]
    ground_truth = {
        "events": gt_events,
        "planted_flags": all_flags,
        "segments": all_segments,
        "clean_case_event_ids": clean_ids,
    }
    gt_path = base_dir / "ground_truth.json"
    gt_path.write_text(json.dumps(ground_truth, indent=2), encoding="utf-8")

    return {
        "profiles_path": str(profiles_path),
        "ground_truth_path": str(gt_path),
        "event_count": len(gt_events),
        "case_count": len(by_case),
    }


if __name__ == "__main__":
    summary = generate_dataset()
    print(json.dumps(summary, indent=2))
