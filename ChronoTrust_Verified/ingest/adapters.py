"""Generic public-log parsing and conversion adapters preserving raw provenance."""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any


APACHE_ERR_RE = re.compile(r"^\[(?P<ts>[A-Za-z]{3}\s+[A-Za-z]{3}\s+\d+\s+\d{2}:\d{2}:\d{2}\s+\d{4})\]\s+\[(?P<level>[^\]]+)\]\s*(?P<msg>.*)$")
WIN_CBS_RE = re.compile(r"^(?P<ts>\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}),\s+(?P<level>\S+)\s+(?P<component>\S+)\s+(?P<msg>.*)$")
SYSLOG_RE = re.compile(r"^(?P<ts>[A-Za-z]{3}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+(?P<proc>[^:\s]+):\s*(?P<msg>.*)$")
BGL_RE = re.compile(r"^(?P<label>\S+)\s+(?P<epoch>\d+)\s+(?P<date>\S+)\s+(?P<node>\S+)\s+(?P<ts>\d{4}-\d{2}-\d{2}-\d{2}\.\d{2}\.\d{2}\.\d+)\s+\S+\s+(?P<fac>\S+)\s+(?P<subsys>\S+)\s+(?P<sev>\S+)\s+(?P<msg>.*)$")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def adapt_text_log_to_jsonl(
    raw_path: str | Path,
    out_jsonl_path: str | Path,
    pattern: re.Pattern[str],
    source_tag: str,
    *,
    ts_group: str = "ts",
    msg_group: str = "msg",
    extra_groups: tuple[str, ...] = (),
) -> dict[str, Any]:
    """Convert a line-oriented text log into JSONL using pattern, preserving original lines."""
    src = Path(raw_path)
    dst = Path(out_jsonl_path)
    dst.parent.mkdir(parents=True, exist_ok=True)

    raw_bytes = src.read_bytes()
    lines = raw_bytes.decode("utf-8", errors="replace").splitlines()
    out_lines: list[str] = []
    matched = 0
    unmatched = 0

    for idx, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        m = pattern.match(line)
        if m:
            matched += 1
            gd = m.groupdict()
            rec: dict[str, Any] = {
                "event_id": f"{source_tag}_{idx:05d}",
                "orig_line_no": idx,
                "timestamp": gd.get(ts_group),
                "message": (gd.get(msg_group) or "").strip(),
                "original_raw_line": line,
            }
            for g in extra_groups:
                if g in gd and gd[g] is not None:
                    rec[g] = gd[g].strip()
        else:
            unmatched += 1
            rec = {
                "event_id": f"{source_tag}_{idx:05d}",
                "orig_line_no": idx,
                "timestamp": None,
                "message": line.strip(),
                "original_raw_line": line,
            }
        out_lines.append(json.dumps(rec, ensure_ascii=False))

    out_bytes = ("\n".join(out_lines) + ("\n" if out_lines else "")).encode("utf-8")
    dst.write_bytes(out_bytes)
    return {
        "raw_file": str(src),
        "raw_sha256": sha256_bytes(raw_bytes),
        "converted_file": str(dst),
        "converted_sha256": sha256_bytes(out_bytes),
        "total_records": matched + unmatched,
        "matched": matched,
        "unmatched": unmatched,
    }


def adapt_apache_error_log(raw_path: str | Path, out_jsonl_path: str | Path, source_tag: str = "pub_apache") -> dict[str, Any]:
    return adapt_text_log_to_jsonl(raw_path, out_jsonl_path, APACHE_ERR_RE, source_tag, extra_groups=("level",))


def adapt_windows_cbs_log(raw_path: str | Path, out_jsonl_path: str | Path, source_tag: str = "pub_wincbs") -> dict[str, Any]:
    return adapt_text_log_to_jsonl(raw_path, out_jsonl_path, WIN_CBS_RE, source_tag, extra_groups=("level", "component"))


def adapt_syslog(raw_path: str | Path, out_jsonl_path: str | Path, source_tag: str = "pub_syslog") -> dict[str, Any]:
    return adapt_text_log_to_jsonl(raw_path, out_jsonl_path, SYSLOG_RE, source_tag, extra_groups=("host", "proc"))


def adapt_bgl_log(raw_path: str | Path, out_jsonl_path: str | Path, source_tag: str = "pub_bgl") -> dict[str, Any]:
    return adapt_text_log_to_jsonl(raw_path, out_jsonl_path, BGL_RE, source_tag, extra_groups=("node", "fac", "sev"))


def adapt_otrf_jsonl(
    raw_path: str | Path,
    out_jsonl_path: str | Path,
    source_tag: str = "otrf_win",
) -> dict[str, Any]:
    """Normalize OTRF JSONL telemetry without fabricating timestamps or relationships."""
    src = Path(raw_path)
    dst = Path(out_jsonl_path)
    dst.parent.mkdir(parents=True, exist_ok=True)

    raw_bytes = src.read_bytes()
    lines = raw_bytes.decode("utf-8", errors="replace").splitlines()
    out_lines: list[str] = []
    for idx, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        obj = json.loads(line)
        rec = dict(obj)
        rec["event_id"] = f"{source_tag}_{idx:05d}"
        rec["orig_line_no"] = idx
        if not rec.get("Message"):
            rec["Message"] = f"EventID {rec.get('EventID', 'N/A')} ({rec.get('SourceName', 'Windows')})"
        out_lines.append(json.dumps(rec, ensure_ascii=False))

    out_bytes = ("\n".join(out_lines) + ("\n" if out_lines else "")).encode("utf-8")
    dst.write_bytes(out_bytes)
    return {
        "raw_file": str(src),
        "raw_sha256": sha256_bytes(raw_bytes),
        "converted_file": str(dst),
        "converted_sha256": sha256_bytes(out_bytes),
        "total_records": len(out_lines),
        "matched": len(out_lines),
        "unmatched": 0,
    }
