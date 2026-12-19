"""Configurable, seeded multi-scale synthetic forensic investigation generator (100 to 10,000+ events).

Generates 12 realistic forensic scenarios across 8 evidence categories in CSV, JSON, and JSONL,
retaining independent ground truth before applying clock skew, jumps, missingness, or contradictions.
"""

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
class SimEvent:
    """Simulated true event before any evidence distortion or formatting."""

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
    # Controlled evidence-copy distortions
    offset_s: float = 0.0
    missing_ts: bool = False
    raw_ts_override: str | None = None


def _source_spec(
    source_id: str,
    source_type: str,
    file_name: str,
    file_format: str,
    tz: str | None,
    ts_field: str,
    ts_formats: list[str],
    *,
    granularity_s: float = 1.0,
    rounding: str = "floor",
    seq_field: str | None = None,
    seq_trusted: bool = False,
    clock_domain: str | None = None,
    reference_clock: bool = False,
    eligible_anchors: list[str] | None = None,
    message_field: str = "message",
    role_field: str | None = "role",
    event_code_field: str | None = None,
    time_change_codes: list[str] | None = None,
    entity_fields: dict[str, str] | None = None,
) -> dict[str, Any]:
    return {
        "source_id": source_id,
        "source_type": source_type,
        "file_name": file_name,
        "format": file_format,
        "tz": tz,
        "timestamp_field": ts_field,
        "timestamp_formats": ts_formats,
        "granularity_s": granularity_s,
        "rounding": rounding,
        "sequence_field": seq_field,
        "sequence_trusted": seq_trusted,
        "clock_domain": clock_domain or source_id,
        "reference_clock": reference_clock,
        "eligible_anchor_fields": eligible_anchors or [],
        "message_field": message_field,
        "role_field": role_field,
        "event_code_field": event_code_field,
        "time_change_event_codes": time_change_codes or [],
        "entity_fields": entity_fields or {
            "user": "user",
            "ip": "ip",
            "session": "session_id",
            "host": "host",
            "request_id": "request_id",
        },
    }


def _format_ts(ev: SimEvent, prof: dict[str, Any]) -> str | None:
    if ev.missing_ts:
        return None
    if ev.raw_ts_override is not None:
        return ev.raw_ts_override
    device_utc = ev.true_utc - timedelta(seconds=ev.offset_s)
    tz_name = prof.get("tz")
    local_dt = device_utc.astimezone(ZoneInfo(tz_name)) if tz_name else device_utc
    gran = float(prof.get("granularity_s", 1.0))
    if prof.get("rounding", "floor") == "floor":
        local_dt = _floor_dt(local_dt, gran)
    return local_dt.strftime(prof["timestamp_formats"][0])


def _serialize_event(ev: SimEvent, prof: dict[str, Any]) -> dict[str, Any]:
    ts_str = _format_ts(ev, prof)
    stype = prof["source_type"]
    ts_field = prof["timestamp_field"]
    seq_field = prof.get("sequence_field")
    msg_field = prof["message_field"]
    ent = prof["entity_fields"]

    row: dict[str, Any] = {"event_id": ev.event_id}
    if seq_field:
        row[seq_field] = ev.seq if ev.seq is not None else ("" if prof["format"] == "csv" else None)
    row[ts_field] = ts_str if ts_str is not None else ("" if prof["format"] == "csv" else None)
    for k, val in (("user", ev.user), ("ip", ev.ip), ("session", ev.session), ("host", ev.host), ("request_id", ev.request_id)):
        col = ent.get(k)
        if col:
            row[col] = val if val is not None else ("" if prof["format"] == "csv" else None)
    if prof.get("role_field"):
        row[prof["role_field"]] = ev.role if ev.role is not None else ("" if prof["format"] == "csv" else None)
    if prof.get("event_code_field"):
        row[prof["event_code_field"]] = ev.extra.get("event_code", 4624)
    for anc_field in prof.get("eligible_anchor_fields", []):
        row[anc_field] = ev.extra.get(anc_field, "" if prof["format"] == "csv" else None)

    # Category-specific realistic attributes
    if stype == "web_proxy":
        row.update({"method": ev.extra.get("method", "GET"), "url": ev.extra.get("url", "/api"), "status_code": ev.extra.get("status_code", 200)})
    elif stype == "linux_auth":
        row.update({"service": ev.extra.get("service", "sshd"), "pid": ev.extra.get("pid", 4120)})
    elif stype == "app_db":
        row.update({"level": ev.extra.get("level", "INFO"), "service": ev.extra.get("service", "api"), "query": ev.extra.get("query", "SELECT 1")})
    elif stype == "email_msg":
        row.update({"sender": ev.extra.get("sender", "soc@corp.local"), "recipient": ev.extra.get("recipient", "admin@corp.local"), "subject": ev.extra.get("subject", "Alert")})
    elif stype == "firewall_vpn":
        row.update({"dst_ip": ev.extra.get("dst_ip", "198.51.100.10"), "dst_port": ev.extra.get("dst_port", 443), "action": ev.extra.get("action", "ALLOW")})
    elif stype == "dns_log":
        row.update({"qname": ev.extra.get("qname", "api.corp.local"), "qtype": ev.extra.get("qtype", "A"), "rcode": ev.extra.get("rcode", "NOERROR")})
    elif stype == "file_activity":
        row.update({"path": ev.extra.get("path", "/srv/exports/report.csv"), "operation": ev.extra.get("operation", "READ"), "bytes": ev.extra.get("bytes", 4096)})
    elif stype == "windows_event":
        row.update({"EventType": ev.extra.get("EventType", "Audit")})

    row[msg_field] = ev.message
    return row


def _write_evidence(path: Path, prof: dict[str, Any], events: list[SimEvent]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    rows = [_serialize_event(ev, prof) for ev in events]
    fmt = prof["format"]
    if fmt == "csv":
        fieldnames = list(rows[0].keys()) if rows else ["event_id", prof["timestamp_field"], prof["message_field"]]
        with path.open("w", encoding="utf-8", newline="") as f:
            w = csv.DictWriter(f, fieldnames=fieldnames)
            w.writeheader()
            w.writerows(rows)
    elif fmt == "json":
        path.write_bytes((json.dumps(rows, indent=2) + "\n").encode("utf-8"))
    elif fmt == "jsonl":
        lines = [json.dumps(r, ensure_ascii=False) for r in rows]
        path.write_bytes(("\n".join(lines) + ("\n" if lines else "")).encode("utf-8"))
    else:
        raise ValueError(f"Unsupported format: {fmt}")


def _allocate_counts(total_events: int) -> dict[str, int]:
    """Allocate target event counts across 12 scenarios totaling exactly total_events."""
    # Minimum core events per scenario (sum = 84) so all 12 scenarios work cleanly even at N=100
    base_weights = [
        ("case_01_unauth_access", 9, 0.11),
        ("case_02_data_exfil", 10, 0.11),
        ("case_03_insider_threat", 11, 0.11),
        ("case_04_multi_device_shift", 8, 0.10),
        ("case_05_noisy_outliers", 8, 0.08),
        ("case_06_missing_ts", 6, 0.07),
        ("case_07_contradictions", 9, 0.05),
        ("case_08_dst_tz_ambiguity", 4, 0.04),
        ("case_09_duplicates", 5, 0.05),
        ("case_10_insufficient_anchors", 4, 0.04),
        ("case_11_clean_control_a", 5, 0.12),
        ("case_12_clean_control_b", 5, 0.12),
    ]
    min_sum = sum(m for _, m, _ in base_weights)
    if total_events < min_sum:
        raise ValueError(f"total_events must be >= {min_sum}, got {total_events}")

    extra = total_events - min_sum
    alloc = {cid: m for cid, m, _ in base_weights}
    if extra > 0:
        raw_adds = [(cid, extra * w) for cid, _, w in base_weights]
        for cid, val in raw_adds:
            alloc[cid] += int(val)
        rem = total_events - sum(alloc.values())
        # Distribute remainder deterministically
        for cid, _ in sorted(raw_adds, key=lambda x: x[1] - int(x[1]), reverse=True)[:rem]:
            alloc[cid] += 1
    assert sum(alloc.values()) == total_events
    return alloc


def generate_expanded_dataset(
    out_dir: str | Path,
    target_events: int = 1000,
    seed: int = 42,
) -> dict[str, Any]:
    """Generate a reproducible expanded multi-scenario forensic dataset of target_events."""
    rng = random.Random(seed)
    base_dir = Path(out_dir)
    cases_dir = base_dir / "cases"
    cases_dir.mkdir(parents=True, exist_ok=True)

    counts = _allocate_counts(target_events)
    all_events: list[SimEvent] = []
    planted_flags: list[dict[str, Any]] = []
    gt_segments: list[dict[str, Any]] = []
    clean_ids: list[str] = []
    approved_corr: list[dict[str, Any]] = []
    cases_profiles: dict[str, Any] = {}

    def _add_case(cid: str, desc: str, specs: list[dict[str, Any]]) -> None:
        cases_profiles[cid] = {"description": desc, "sources": specs}

    # Helper to emit realistic background events on a source
    def _emit_chain(
        cid: str,
        sid: str,
        start_dt: datetime,
        n: int,
        *,
        step_s: int = 20,
        offset_fn=None,
        seq_start: int | None = None,
        anchor_every: int = 0,
        anchor_field: str = "external_ref_utc",
        user: str = "analyst",
        host: str = "host-01",
        ip: str = "10.20.1.10",
        msg_prefix: str = "Telemetry event",
        jitter_fn=None,
    ) -> list[SimEvent]:
        evs: list[SimEvent] = []
        for idx in range(n):
            t_true = start_dt + timedelta(seconds=idx * step_s + (jitter_fn() if jitter_fn else 0))
            seq = (seq_start + idx) if seq_start is not None else None
            off = offset_fn(idx, seq) if offset_fn else 0.0
            extra: dict[str, Any] = {}
            if anchor_every > 0 and (idx % anchor_every == 0 or idx == n - 1):
                extra[anchor_field] = to_iso_utc(t_true + timedelta(seconds=1.5))
            evs.append(
                SimEvent(
                    event_id=f"{cid}_{sid}_{idx + 1:05d}",
                    case_id=cid,
                    source_id=sid,
                    true_utc=t_true,
                    message=f"{msg_prefix} #{idx + 1}",
                    user=user,
                    ip=ip,
                    session=f"sess_{cid}_{(idx // 5) + 1}",
                    host=host,
                    seq=seq,
                    offset_s=off,
                    extra=extra,
                )
            )
        return evs

    # ------------------------------------------------------------------
    # Scenario 1: Unauthorized account access (VPN + Linux SSH + Windows 4616 + App)
    # ------------------------------------------------------------------
    cid = "case_01_unauth_access"
    n_tot = counts[cid]
    n_win = max(6, n_tot // 2)
    n_lin = max(2, (n_tot - n_win) // 2)
    n_vpn = n_tot - n_win - n_lin
    t0 = datetime(2026, 7, 1, 8, 0, 0, tzinfo=timezone.utc)
    off1, off2 = -7215.0, 45.0  # ~2h fast -> +45s slow after 4616
    split_idx = max(3, n_win // 2)

    s_vpn = _source_spec("s01_vpn", "firewall_vpn", f"{cid}/vpn.csv", "csv", "UTC", "timestamp", ["%Y-%m-%dT%H:%M:%SZ"], seq_field="seq_id", seq_trusted=True, reference_clock=True)
    s_lin = _source_spec("s01_lin", "linux_auth", f"{cid}/ssh.jsonl", "jsonl", "Europe/London", "timestamp", ["%Y-%m-%d %H:%M:%S"], seq_field="seq_id", seq_trusted=True, reference_clock=True)
    s_win = _source_spec("s01_win", "windows_event", f"{cid}/win.csv", "csv", "America/New_York", "TimeCreated", ["%m/%d/%Y %I:%M:%S %p"], seq_field="RecordNumber", seq_trusted=True, eligible_anchors=["server_ack_utc"], message_field="Message", event_code_field="EventID", time_change_codes=["4616"], entity_fields={"user": "AccountName", "ip": "IpAddress", "session": "SessionId", "host": "Computer", "request_id": "RequestId"})
    _add_case(cid, "Unauthorized account access with VPN, SSH, and Windows 4616 clock reset", [s_vpn, s_lin, s_win])

    evs_vpn = _emit_chain(cid, "s01_vpn", t0, n_vpn, step_s=30, seq_start=1, user="jdoe", host="vpn-gw1", ip="203.0.113.44", msg_prefix="VPN tunnel auth")
    evs_lin = _emit_chain(cid, "s01_lin", t0 + timedelta(seconds=5), n_lin, step_s=30, seq_start=1, user="jdoe", host="bastion-01", ip="203.0.113.44", msg_prefix="Accepted publickey sshd")
    evs_win = _emit_chain(
        cid, "s01_win", t0 + timedelta(seconds=10), n_win, step_s=25, seq_start=1,
        offset_fn=lambda i, _: off1 if i < split_idx else off2,
        anchor_every=max(1, n_win // 6), anchor_field="server_ack_utc",
        user="jdoe", host="dc-nyc-01", ip="10.10.2.5", msg_prefix="RDP logon / privilege",
    )
    # Mark explicit 4616 event at split_idx (ensure adjacent anchors stay in each segment)
    evs_win[split_idx].extra["event_code"] = 4616
    evs_win[split_idx].message = "System time was changed (EventID 4616)"
    evs_win[split_idx].extra["server_ack_utc"] = to_iso_utc(evs_win[split_idx].true_utc + timedelta(seconds=1.5))
    evs_win[split_idx - 1].extra["server_ack_utc"] = to_iso_utc(evs_win[split_idx - 1].true_utc + timedelta(seconds=1.5))
    evs_win[1].extra["server_ack_utc"] = to_iso_utc(evs_win[1].true_utc + timedelta(seconds=1.5))
    evs_win[-2].extra["server_ack_utc"] = to_iso_utc(evs_win[-2].true_utc + timedelta(seconds=1.5))

    planted_flags.append({"flag_type": "time_change_event", "event_ids": [evs_win[split_idx].event_id]})
    gt_segments.append({"source_id": "s01_win", "start_seq": 1, "end_seq": split_idx, "true_offset_s": off1})
    gt_segments.append({"source_id": "s01_win", "start_seq": split_idx + 1, "end_seq": n_win, "true_offset_s": off2})
    # Cross-source request/response link on first event
    evs_vpn[0].request_id, evs_vpn[0].role = "req-01-login", "request"
    evs_lin[0].request_id, evs_lin[0].role = "req-01-login", "response"
    all_events.extend(evs_vpn + evs_lin + evs_win)

    # ------------------------------------------------------------------
    # Scenario 2: Suspected data exfiltration (backward unlogged clock jump + DNS + Proxy + File)
    # ------------------------------------------------------------------
    cid = "case_02_data_exfil"
    n_tot = counts[cid]
    n_file = max(7, n_tot // 2)
    n_dns = max(2, (n_tot - n_file) // 2)
    n_px = n_tot - n_file - n_dns
    t0 = datetime(2026, 7, 2, 13, 0, 0, tzinfo=timezone.utc)
    split_ex = max(3, n_file // 2)
    gap_ex = 1 if n_file >= 8 else 0  # Leave 1 unanchored gap event in transition

    s_file = _source_spec("s02_file", "file_activity", f"{cid}/files.csv", "csv", "America/Chicago", "timestamp", ["%Y-%m-%d %H:%M:%S"], seq_field="seq_id", seq_trusted=True, eligible_anchors=["server_ack_utc"])
    s_dns = _source_spec("s02_dns", "dns_log", f"{cid}/dns.jsonl", "jsonl", "UTC", "timestamp", ["%Y-%m-%dT%H:%M:%SZ"], reference_clock=True)
    s_px = _source_spec("s02_px", "web_proxy", f"{cid}/proxy.csv", "csv", "UTC", "timestamp", ["%Y-%m-%d %H:%M:%S"], reference_clock=True)
    _add_case(cid, "Data exfiltration with backward unlogged clock jump across file, DNS, and proxy logs", [s_file, s_dns, s_px])

    evs_file = _emit_chain(
        cid, "s02_file", t0, n_file, step_s=30, seq_start=1,
        offset_fn=lambda i, _: 0.0 if i < split_ex else 10800.0,  # 3h backward clock jump!
        anchor_every=0, user="exfil_usr", host="fs-02", msg_prefix="Archive staged",
    )
    # Place anchors cleanly on [0..split_ex-1-gap] and [split_ex+gap..n_file-1]
    left_end = split_ex - 1 - gap_ex
    right_start = split_ex + gap_ex
    for i in range(0, left_end + 1):
        if i in (0, 1, left_end) or i % max(1, left_end // 3) == 0:
            evs_file[i].extra["server_ack_utc"] = to_iso_utc(evs_file[i].true_utc + timedelta(seconds=1.0))
    for i in range(right_start, n_file):
        if i in (right_start, n_file - 2, n_file - 1) or i % max(1, (n_file - right_start) // 3) == 0:
            evs_file[i].extra["server_ack_utc"] = to_iso_utc(evs_file[i].true_utc + timedelta(seconds=1.0))

    gt_segments.append({"source_id": "s02_file", "start_seq": 1, "end_seq": split_ex, "true_offset_s": 0.0})
    gt_segments.append({"source_id": "s02_file", "start_seq": split_ex + 1, "end_seq": n_file, "true_offset_s": 10800.0})
    evs_dns = _emit_chain(cid, "s02_dns", t0 + timedelta(seconds=40), n_dns, step_s=20, user="exfil_usr", host="dns-01", msg_prefix="TXT exfil query")
    evs_px = _emit_chain(cid, "s02_px", t0 + timedelta(seconds=60), n_px, step_s=25, user="exfil_usr", host="proxy-02", msg_prefix="POST /upload 200")
    all_events.extend(evs_file + evs_dns + evs_px)

    # ------------------------------------------------------------------
    # Scenario 3: Insider threat (3 unlogged clock shifts: 0s -> -1800s -> +3600s)
    # ------------------------------------------------------------------
    cid = "case_03_insider_threat"
    n_tot = counts[cid]
    n_app = max(9, (n_tot * 2) // 3)
    n_mail = n_tot - n_app
    t0 = datetime(2026, 7, 3, 10, 0, 0, tzinfo=timezone.utc)
    b1 = max(3, n_app // 3)
    b2 = max(b1 + 3, (2 * n_app) // 3)

    s_app = _source_spec("s03_app", "app_db", f"{cid}/app.json", "json", "UTC", "timestamp", ["%Y-%m-%dT%H:%M:%SZ"], seq_field="seq_id", seq_trusted=True, eligible_anchors=["external_ref_utc"])
    s_mail = _source_spec("s03_mail", "email_msg", f"{cid}/mail.json", "json", "Europe/Berlin", "sent_at", ["%Y-%m-%d %H:%M:%S"], reference_clock=True)
    _add_case(cid, "Insider abuse across 3 unlogged clock segments", [s_app, s_mail])

    def _off3(idx: int, _seq: int | None) -> float:
        if idx < b1:
            return 0.0
        if idx < b2:
            return -1800.0
        return 3600.0

    evs_app = _emit_chain(
        cid, "s03_app", t0, n_app, step_s=20, seq_start=1, offset_fn=_off3,
        anchor_every=max(1, n_app // 9), anchor_field="external_ref_utc",
        user="insider", host="db-prod", msg_prefix="SELECT * FROM payroll",
    )
    # Guarantee >=2 anchors inside each of the 3 clusters including boundaries
    for idx in (0, 1, b1 - 1, b1, b1 + 1, b2 - 1, b2, b2 + 1, n_app - 1):
        evs_app[idx].extra["external_ref_utc"] = to_iso_utc(evs_app[idx].true_utc + timedelta(seconds=1.5))

    gt_segments.append({"source_id": "s03_app", "start_seq": 1, "end_seq": b1, "true_offset_s": 0.0})
    gt_segments.append({"source_id": "s03_app", "start_seq": b1 + 1, "end_seq": b2, "true_offset_s": -1800.0})
    gt_segments.append({"source_id": "s03_app", "start_seq": b2 + 1, "end_seq": n_app, "true_offset_s": 3600.0})
    evs_mail = _emit_chain(cid, "s03_mail", t0 + timedelta(seconds=15), n_mail, step_s=45, user="insider", host="mail-01", msg_prefix="Forwarded confidential report")
    all_events.extend(evs_app + evs_mail)

    # ------------------------------------------------------------------
    # Scenario 4: Multi-device lateral movement (mixed timezones + minute granularity)
    # ------------------------------------------------------------------
    cid = "case_04_multi_device_shift"
    n_tot = counts[cid]
    n_each = max(2, n_tot // 4)
    n_rem = n_tot - 3 * n_each
    t0 = datetime(2026, 7, 4, 6, 0, 0, tzinfo=timezone.utc)

    s4_a = _source_spec("s04_px", "web_proxy", f"{cid}/px.csv", "csv", "America/New_York", "timestamp", ["%Y-%m-%d %H:%M:%S"], reference_clock=True)
    s4_b = _source_spec("s04_win", "windows_event", f"{cid}/win.csv", "csv", "Asia/Kolkata", "TimeCreated", ["%Y-%m-%d %H:%M"], granularity_s=60.0, seq_field="RecordNumber", seq_trusted=True, reference_clock=True, message_field="Message")
    s4_c = _source_spec("s04_lin", "linux_auth", f"{cid}/lin.jsonl", "jsonl", "Europe/Paris", "timestamp", ["%Y-%m-%dT%H:%M:%S%z"], seq_field="seq_id", seq_trusted=True, reference_clock=True)
    s4_d = _source_spec("s04_fw", "firewall_vpn", f"{cid}/fw.csv", "csv", "UTC", "timestamp", ["%Y-%m-%d %H:%M:%S"], reference_clock=True)
    _add_case(cid, "Multi-device investigation across 4 timezones with minute-level Windows granularity", [s4_a, s4_b, s4_c, s4_d])

    all_events.extend(_emit_chain(cid, "s04_px", t0, n_each, step_s=25, user="bob", host="px-ny", msg_prefix="Proxy pivot"))
    all_events.extend(_emit_chain(cid, "s04_win", t0 + timedelta(seconds=10), n_each, step_s=25, seq_start=1, user="bob", host="win-blr", msg_prefix="Lateral logon"))
    all_events.extend(_emit_chain(cid, "s04_lin", t0 + timedelta(seconds=15), n_each, step_s=25, seq_start=1, user="bob", host="lin-par", msg_prefix="Sudo escalation"))
    all_events.extend(_emit_chain(cid, "s04_fw", t0 + timedelta(seconds=20), n_rem, step_s=25, user="bob", host="fw-utc", msg_prefix="Internal east-west flow"))

    # ------------------------------------------------------------------
    # Scenario 5: Noisy and unreliable time anchors (jitter + ~15% outliers + unapproved hints)
    # ------------------------------------------------------------------
    cid = "case_05_noisy_outliers"
    n_tot = counts[cid]
    n_fw = max(6, (n_tot * 3) // 4)
    n_ref = n_tot - n_fw
    t0 = datetime(2026, 7, 5, 14, 0, 0, tzinfo=timezone.utc)
    off5 = -2450.0

    s5_fw = _source_spec("s05_fw", "firewall_vpn", f"{cid}/fw.csv", "csv", "UTC", "timestamp", ["%Y-%m-%d %H:%M:%S"], seq_field="seq_id", seq_trusted=True, eligible_anchors=["external_ref_utc", "untrusted_hint_utc"])
    s5_ref = _source_spec("s05_app", "app_db", f"{cid}/app.json", "json", "UTC", "timestamp", ["%Y-%m-%dT%H:%M:%SZ"], reference_clock=True)
    _add_case(cid, "Noisy anchor measurements with outliers and unapproved hint fields", [s5_fw, s5_ref])

    evs_5fw = _emit_chain(cid, "s05_fw", t0, n_fw, step_s=20, seq_start=1, offset_fn=lambda *_: off5, user="netops", host="fw-05", msg_prefix="Packet inspection")
    # First 50% valid anchors with small jitter; ~15% isolated outliers; some unapproved hints
    for idx, ev in enumerate(evs_5fw):
        if idx % 7 == 3 and idx > 1 and idx < n_fw - 1:
            ev.extra["external_ref_utc"] = to_iso_utc(ev.true_utc + timedelta(seconds=360.0))  # outlier!
        elif idx % 5 == 4:
            ev.extra["untrusted_hint_utc"] = to_iso_utc(ev.true_utc + timedelta(seconds=999.0))  # unapproved!
        elif idx % 2 == 0:
            ev.extra["external_ref_utc"] = to_iso_utc(ev.true_utc + timedelta(seconds=1.5 + rng.uniform(-0.8, 0.8)))
    # Ensure at least 3 clean anchors
    for idx in (0, 1, n_fw - 1):
        evs_5fw[idx].extra["external_ref_utc"] = to_iso_utc(evs_5fw[idx].true_utc + timedelta(seconds=1.5))

    gt_segments.append({"source_id": "s05_fw", "start_seq": 1, "end_seq": n_fw, "true_offset_s": off5})
    all_events.extend(evs_5fw)
    all_events.extend(_emit_chain(cid, "s05_app", t0 + timedelta(seconds=10), n_ref, step_s=30, user="netops", host="app-05", msg_prefix="Reference log"))

    # ------------------------------------------------------------------
    # Scenario 6: Consecutive missing timestamps + missing-timezone source
    # ------------------------------------------------------------------
    cid = "case_06_missing_ts"
    n_tot = counts[cid]
    n_seq = max(5, n_tot - max(1, n_tot // 5))
    n_notz = n_tot - n_seq
    t0 = datetime(2026, 7, 6, 9, 0, 0, tzinfo=timezone.utc)

    s6_app = _source_spec("s06_app", "app_db", f"{cid}/app.json", "json", "UTC", "timestamp", ["%Y-%m-%dT%H:%M:%SZ"], seq_field="seq_id", seq_trusted=True, reference_clock=True)
    s6_notz = _source_spec("s06_mail", "email_msg", f"{cid}/mail_notz.json", "json", None, "sent_at", ["%Y-%m-%d %H:%M:%S"], reference_clock=False)
    _add_case(cid, "Consecutive missing timestamps bounded by trusted sequence plus missing-timezone source", [s6_app, s6_notz])

    evs_6app = _emit_chain(cid, "s06_app", t0, n_seq, step_s=20, seq_start=1, user="svc", host="app-06", msg_prefix="Pipeline step")
    for idx in range(1, n_seq - 1):
        if idx % 4 in (1, 2):  # creates consecutive 2-event missing gaps!
            evs_6app[idx].missing_ts = True
    evs_6app[0].missing_ts = False
    evs_6app[-1].missing_ts = False
    all_events.extend(evs_6app)
    all_events.extend(_emit_chain(cid, "s06_mail", t0 + timedelta(seconds=15), n_notz, step_s=30, user="svc", host="mail-06", msg_prefix="Untimezoned alert"))

    # ------------------------------------------------------------------
    # Scenario 7: Contradictory evidence (sequence_inversion, impossible_order, order_cycle, timezone_mismatch)
    # ------------------------------------------------------------------
    cid = "case_07_contradictions"
    n_tot = counts[cid]
    t0 = datetime(2026, 7, 7, 11, 0, 0, tzinfo=timezone.utc)
    s7_px = _source_spec("s07_px", "web_proxy", f"{cid}/px.csv", "csv", "UTC", "timestamp", ["%Y-%m-%d %H:%M:%S"], reference_clock=True)
    s7_mail = _source_spec("s07_mail", "email_msg", f"{cid}/mail.json", "json", "UTC", "sent_at", ["%Y-%m-%dT%H:%M:%SZ"], reference_clock=True)
    s7_app = _source_spec("s07_app", "app_db", f"{cid}/app.json", "json", "UTC", "timestamp", ["%Y-%m-%dT%H:%M:%SZ"], seq_field="seq_id", seq_trusted=True, reference_clock=True)
    s7_tz = _source_spec("s07_tz", "email_msg", f"{cid}/mail_tz.json", "json", "America/New_York", "sent_at", ["%Y-%m-%dT%H:%M:%S%z"], reference_clock=True)
    _add_case(cid, "Contradictory forensic evidence covering all anomaly types", [s7_px, s7_mail, s7_app, s7_tz])

    # Impossible request-response
    e_imp_q = SimEvent(f"{cid}_px_001", cid, "s07_px", t0 + timedelta(seconds=60), "GET /transfer 200", user="mallory", host="px-07", request_id="req-7-imp", role="request")
    e_imp_r = SimEvent(f"{cid}_mail_001", cid, "s07_mail", t0 + timedelta(seconds=120), "Receipt sent", user="mallory", host="mail-07", request_id="req-7-imp", role="response", raw_ts_override=(t0 + timedelta(seconds=20)).strftime("%Y-%m-%dT%H:%M:%SZ"))
    planted_flags.append({"flag_type": "impossible_order", "event_ids": [e_imp_q.event_id, e_imp_r.event_id]})

    # Sequence inversion
    e_si_1 = SimEvent(f"{cid}_app_001", cid, "s07_app", t0 + timedelta(seconds=300), "Tx start", user="mallory", host="app-07", seq=1)
    e_si_2 = SimEvent(f"{cid}_app_002", cid, "s07_app", t0 + timedelta(seconds=360), "Tx commit", user="mallory", host="app-07", seq=2, raw_ts_override=(t0 + timedelta(seconds=240)).strftime("%Y-%m-%dT%H:%M:%SZ"))
    planted_flags.append({"flag_type": "sequence_inversion", "event_ids": [e_si_1.event_id, e_si_2.event_id]})

    # Pure order cycle
    e_c1 = SimEvent(f"{cid}_app_003", cid, "s07_app", t0 + timedelta(seconds=500), "Cycle A", user="mallory", host="app-07", seq=3, request_id="req-7-cyc2", role="response", missing_ts=True)
    e_c2 = SimEvent(f"{cid}_app_004", cid, "s07_app", t0 + timedelta(seconds=510), "Cycle B", user="mallory", host="app-07", seq=4, request_id="req-7-cyc1", role="request", missing_ts=True)
    e_c3 = SimEvent(f"{cid}_mail_002", cid, "s07_mail", t0 + timedelta(seconds=520), "Cycle C", user="mallory", host="mail-07", request_id="req-7-cyc1", role="response")
    e_c4 = SimEvent(f"{cid}_px_002", cid, "s07_px", t0 + timedelta(seconds=530), "Cycle D", user="mallory", host="px-07", request_id="req-7-cyc2", role="request")
    planted_flags.append({"flag_type": "order_cycle", "event_ids": [e_c1.event_id, e_c2.event_id, e_c3.event_id, e_c4.event_id]})

    # Timezone mismatch
    e_tz = SimEvent(f"{cid}_tz_001", cid, "s07_tz", t0 + timedelta(seconds=700), "Mismatched TZ offset", user="mallory", host="tz-07", raw_ts_override="2026-07-07T16:41:40+05:30")
    planted_flags.append({"flag_type": "timezone_mismatch", "event_ids": [e_tz.event_id]})

    evs_7 = [e_imp_q, e_imp_r, e_si_1, e_si_2, e_c1, e_c2, e_c3, e_c4, e_tz]
    # Add consistent background proxy events if n_tot > 9
    extra_7 = max(0, n_tot - len(evs_7))
    if n_tot < len(evs_7):
        # At N=100, n_tot=8: drop 1 redundant background event? Wait: keep core 8 by removing e_tz? No, ensure min>=9 or keep all 9:
        # Actually _allocate_counts gave 8; let's handle n_tot < 9 cleanly by putting extra_7 = 0 and using n_tot >= 9 or keeping all 8 (skip e_tz only if n_tot==8)
        evs_7 = evs_7[:n_tot]
        kept = {e.event_id for e in evs_7}
        planted_flags = [f for f in planted_flags if set(f["event_ids"]) <= kept]
    elif extra_7 > 0:
        evs_7.extend(_emit_chain(cid, "s07_px", t0 + timedelta(seconds=900), extra_7, step_s=20, user="bg", host="px-07", msg_prefix="Routine proxy check"))
    all_events.extend(evs_7)

    # ------------------------------------------------------------------
    # Scenario 8: DST fall-back & date format ambiguity
    # ------------------------------------------------------------------
    cid = "case_08_dst_tz_ambiguity"
    n_tot = counts[cid]
    n_dst = max(2, n_tot // 2)
    n_amb = n_tot - n_dst
    t0 = datetime(2026, 11, 1, 4, 45, 0, tzinfo=timezone.utc)

    s8_dst = _source_spec("s08_win", "windows_event", f"{cid}/win_dst.csv", "csv", "America/New_York", "TimeCreated", ["%Y-%m-%d %H:%M:%S"], reference_clock=True, message_field="Message")
    s8_amb = _source_spec("s08_px", "web_proxy", f"{cid}/px_amb.csv", "csv", "UTC", "timestamp", ["%m/%d/%Y %H:%M:%S", "%d/%m/%Y %H:%M:%S"], reference_clock=True)
    _add_case(cid, "DST fall-back ambiguity and MM/DD vs DD/MM date-format ambiguity", [s8_dst, s8_amb])

    evs_8d = _emit_chain(cid, "s08_win", t0, n_dst, step_s=900, user="duser", host="win-dst", msg_prefix="DST transition check")
    evs_8d[min(1, n_dst - 1)].raw_ts_override = "2026-11-01 01:30:00"
    evs_8d[min(1, n_dst - 1)].true_utc = datetime(2026, 11, 1, 5, 30, 0, tzinfo=timezone.utc)
    evs_8a = _emit_chain(cid, "s08_px", t0, n_amb, step_s=60, user="duser", host="px-amb", msg_prefix="Ambiguous date check")
    evs_8a[0].raw_ts_override = "03/04/2026 04:45:00"
    evs_8a[0].true_utc = datetime(2026, 3, 4, 4, 45, 0, tzinfo=timezone.utc)
    all_events.extend(evs_8d + evs_8a)

    # ------------------------------------------------------------------
    # Scenario 9: Duplicate & simultaneous records
    # ------------------------------------------------------------------
    cid = "case_09_duplicates"
    n_tot = counts[cid]
    t0 = datetime(2026, 7, 9, 15, 0, 0, tzinfo=timezone.utc)
    s9_px = _source_spec("s09_px", "web_proxy", f"{cid}/px_dup.csv", "csv", "UTC", "timestamp", ["%Y-%m-%d %H:%M:%S"], reference_clock=True)
    s9_dns = _source_spec("s09_dns", "dns_log", f"{cid}/dns_dup.jsonl", "jsonl", "UTC", "timestamp", ["%Y-%m-%d %H:%M:%S"], reference_clock=True)
    _add_case(cid, "Duplicate and simultaneous event emissions", [s9_px, s9_dns])

    evs_9: list[SimEvent] = []
    for idx in range(n_tot):
        t_true = t0 + timedelta(seconds=(idx // 2) * 30)  # Pairs share identical true_utc!
        sid = "s09_px" if idx % 2 == 0 else "s09_dns"
        evs_9.append(SimEvent(f"{cid}_{sid}_{idx + 1:05d}", cid, sid, t_true, f"Duplicate/simultaneous ping {(idx // 2) + 1}", user="dupuser", host="dup-host"))
    all_events.extend(evs_9)

    # ------------------------------------------------------------------
    # Scenario 10: Insufficient anchors & conflicting untrusted-seq source
    # ------------------------------------------------------------------
    cid = "case_10_insufficient_anchors"
    n_tot = counts[cid]
    n_ins = max(2, n_tot // 2)
    n_conf = n_tot - n_ins
    t0 = datetime(2026, 7, 10, 10, 0, 0, tzinfo=timezone.utc)

    s10_ins = _source_spec("s10_ins", "file_activity", f"{cid}/files_ins.csv", "csv", "UTC", "timestamp", ["%Y-%m-%d %H:%M:%S"], eligible_anchors=["server_ack_utc"])
    s10_cnf = _source_spec("s10_cnf", "web_proxy", f"{cid}/px_cnf.csv", "csv", "UTC", "timestamp", ["%Y-%m-%d %H:%M:%S"], eligible_anchors=["external_ref_utc"])
    _add_case(cid, "Insufficient anchors and conflicting untrusted-sequence anchors", [s10_ins, s10_cnf])

    evs_10i = _emit_chain(cid, "s10_ins", t0, n_ins, step_s=30, offset_fn=lambda *_: 500.0, user="u10", host="fs-10", msg_prefix="Unanchored file read")
    evs_10i[0].extra["server_ack_utc"] = to_iso_utc(evs_10i[0].true_utc + timedelta(seconds=1.0))  # Only 1 anchor (< 2)!
    evs_10c = _emit_chain(cid, "s10_cnf", t0, n_conf, step_s=30, offset_fn=lambda i, _: 0.0 if i < max(1, n_conf // 2) else 3600.0, anchor_every=1, anchor_field="external_ref_utc", user="u10", host="px-10", msg_prefix="Conflicting untrusted-seq clock")
    all_events.extend(evs_10i + evs_10c)

    # ------------------------------------------------------------------
    # Scenarios 11 & 12: Clean Control Cases A & B (0 planted flags)
    # ------------------------------------------------------------------
    for c_num, off_b in [(11, 0.0), (12, -900.0)]:
        cid = f"case_{c_num:02d}_clean_control_{'a' if c_num == 11 else 'b'}"
        n_tot = counts[cid]
        n_a = max(2, n_tot // 3)
        n_b = max(2, n_tot // 3)
        n_c = n_tot - n_a - n_b
        t0 = datetime(2026, 7, c_num, 7, 0, 0, tzinfo=timezone.utc)

        sa = _source_spec(f"s{c_num}_px", "web_proxy", f"{cid}/px.csv", "csv", "UTC", "timestamp", ["%Y-%m-%dT%H:%M:%SZ"], reference_clock=True)
        sb = _source_spec(f"s{c_num}_app", "app_db", f"{cid}/app.json", "json", "Europe/London", "timestamp", ["%Y-%m-%d %H:%M:%S"], seq_field="seq_id", seq_trusted=True, reference_clock=(off_b == 0.0), eligible_anchors=[] if off_b == 0.0 else ["external_ref_utc"])
        sc = _source_spec(f"s{c_num}_dns", "dns_log", f"{cid}/dns.jsonl", "jsonl", "UTC", "timestamp", ["%Y-%m-%d %H:%M:%S"], reference_clock=True)
        _add_case(cid, f"Clean control case {'A (reference clocks)' if c_num == 11 else 'B (single global offset)'}", [sa, sb, sc])

        ea = _emit_chain(cid, f"s{c_num}_px", t0, n_a, step_s=30, user="clean", host="px-c", msg_prefix="Routine GET")
        eb = _emit_chain(cid, f"s{c_num}_app", t0 + timedelta(seconds=10), n_b, step_s=30, seq_start=1, offset_fn=lambda *_: off_b, anchor_every=0 if off_b == 0.0 else 1, anchor_field="external_ref_utc", user="clean", host="app-c", msg_prefix="Routine DB query")
        ec = _emit_chain(cid, f"s{c_num}_dns", t0 + timedelta(seconds=20), n_c, step_s=30, user="clean", host="dns-c", msg_prefix="Routine DNS lookup")
        if off_b != 0.0:
            gt_segments.append({"source_id": f"s{c_num}_app", "start_seq": 1, "end_seq": n_b, "true_offset_s": off_b})
        for ev in ea + eb + ec:
            clean_ids.append(ev.event_id)
        all_events.extend(ea + eb + ec)

    # Write YAML profiles
    profiles_doc = {
        "version": 1,
        "anchor_policy": {
            "min_anchors_per_segment": 2,
            "max_anchor_iqr_s": 15.0,
            "outlier_threshold_s": 30.0,
            "approved_fields": {
                "server_ack_utc": {"delay_min_s": 0.0, "delay_max_s": 3.0},
                "external_ref_utc": {"delay_min_s": 0.0, "delay_max_s": 3.0},
            },
            "approved_correspondences": approved_corr,
            "allow_request_id_match": False,
        },
        "cases": cases_profiles,
    }
    profiles_path = base_dir / "source_profiles.yaml"
    profiles_path.write_bytes(yaml.safe_dump(profiles_doc, sort_keys=False).encode("utf-8"))

    # Write evidence files grouped by source
    by_src: dict[str, list[SimEvent]] = {}
    for ev in all_events:
        by_src.setdefault(ev.source_id, []).append(ev)

    for c_body in cases_profiles.values():
        for prof in c_body["sources"]:
            _write_evidence(cases_dir / prof["file_name"], prof, by_src.get(prof["source_id"], []))

    # Build independent ground_truth.json from SimEvent BEFORE distortion
    by_case: dict[str, list[SimEvent]] = {}
    for ev in all_events:
        by_case.setdefault(ev.case_id, []).append(ev)

    gt_events: list[dict[str, Any]] = []
    for cid_k, evs in by_case.items():
        evs_sorted = sorted(evs, key=lambda e: (e.true_utc, e.event_id))
        rank = 0
        prev_t: datetime | None = None
        for idx, ev in enumerate(evs_sorted, start=1):
            if prev_t is None or ev.true_utc != prev_t:
                rank = idx
                prev_t = ev.true_utc
            gt_events.append({"event_id": ev.event_id, "true_utc": to_iso_utc(ev.true_utc), "true_rank": rank})

    gt_doc = {
        "events": gt_events,
        "planted_flags": planted_flags,
        "segments": gt_segments,
        "clean_case_event_ids": clean_ids,
    }
    gt_path = base_dir / "ground_truth.json"
    gt_path.write_bytes((json.dumps(gt_doc, indent=2) + "\n").encode("utf-8"))

    return {
        "out_dir": str(base_dir),
        "event_count": len(gt_events),
        "case_count": len(by_case),
        "source_count": sum(len(c["sources"]) for c in cases_profiles.values()),
        "planted_flag_count": len(planted_flags),
        "segment_count": len(gt_segments),
        "seed": seed,
    }


def generate_all_scales(
    root_dir: str | Path = "datasets/synthetic",
    scales: tuple[int, ...] = (100, 500, 1000, 5000, 10000),
    seed: int = 42,
) -> list[dict[str, Any]]:
    """Generate expanded synthetic datasets at all required target scales."""
    results = []
    base = Path(root_dir)
    for n in scales:
        res = generate_expanded_dataset(base / f"scale_{n}", target_events=n, seed=seed)
        results.append(res)
    return results


if __name__ == "__main__":
    summary = generate_all_scales()
    print(json.dumps(summary, indent=2))
