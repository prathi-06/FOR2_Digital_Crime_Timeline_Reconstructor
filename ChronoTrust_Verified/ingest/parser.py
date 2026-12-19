"""CSV/JSON record ingestion, hashing, and interval-based timestamp normalization."""

from __future__ import annotations

import csv
import hashlib
import io
import json
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo

from ingest.profiles import SourceProfile


ISO_UTC_FMT = "%Y-%m-%dT%H:%M:%S+00:00"
ISO_UTC_MICRO_FMT = "%Y-%m-%dT%H:%M:%S.%f+00:00"


def format_utc(dt: datetime) -> str:
    """Format a UTC datetime as ISO 8601 string with +00:00."""
    dt_utc = dt.astimezone(timezone.utc)
    if dt_utc.microsecond:
        return dt_utc.strftime(ISO_UTC_MICRO_FMT)
    return dt_utc.strftime(ISO_UTC_FMT)


def parse_utc(ts_str: str) -> datetime:
    """Parse an ISO 8601 UTC timestamp string into a UTC-aware datetime."""
    s = ts_str.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    dt = datetime.fromisoformat(s)
    if dt.tzinfo is None:
        raise ValueError(f"Expected timezone-aware UTC timestamp, got naive: {ts_str}")
    return dt.astimezone(timezone.utc)


def sha256_file(path: str | Path) -> str:
    """Compute SHA-256 hex digest of a file."""
    h = hashlib.sha256()
    with Path(path).open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


@dataclass(frozen=True)
class RawRecord:
    """Raw source record preserving original text and 1-based line/record index."""

    line_no: int
    raw_text: str
    fields: dict[str, Any]


def read_source_records(path: str | Path, file_format: str) -> list[RawRecord]:
    """Read CSV, JSON array, or JSONL source records while preserving raw_text and line_no."""
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"Evidence file not found: {p}")

    fmt = file_format.lower()
    if fmt == "csv":
        raw_text_full = p.read_text(encoding="utf-8-sig")
        if not raw_text_full.strip():
            return []
        raw_lines = raw_text_full.splitlines()
        records: list[RawRecord] = []
        with p.open("r", encoding="utf-8-sig", newline="") as f:
            reader = csv.reader(f)
            try:
                fieldnames = next(reader)
            except StopIteration:
                return []
            if not fieldnames:
                return []
            prev_end_line = reader.line_num
            for row in reader:
                end_line = reader.line_num
                start_line = prev_end_line + 1
                prev_end_line = end_line
                if not row or all(cell == "" for cell in row):
                    continue
                row_dict = {
                    fieldnames[i]: (row[i] if i < len(row) else None)
                    for i in range(len(fieldnames))
                }
                raw_slice = "\n".join(raw_lines[start_line - 1 : end_line])
                records.append(RawRecord(line_no=start_line, raw_text=raw_slice, fields=row_dict))
        return records

    if fmt == "jsonl":
        raw_lines = p.read_text(encoding="utf-8-sig").splitlines()
        records = []
        for idx, line in enumerate(raw_lines, start=1):
            if not line.strip():
                continue
            obj = json.loads(line)
            if not isinstance(obj, dict):
                raise ValueError(f"JSONL line {idx} in {p} is not an object")
            records.append(RawRecord(line_no=idx, raw_text=line, fields=obj))
        return records

    if fmt == "json":
        text = p.read_text(encoding="utf-8-sig").strip()
        if not text:
            return []
        data = json.loads(text)
        if isinstance(data, list):
            records = []
            for idx, obj in enumerate(data, start=1):
                if not isinstance(obj, dict):
                    raise ValueError(f"JSON element {idx} in {p} is not an object")
                records.append(
                    RawRecord(
                        line_no=idx,
                        raw_text=json.dumps(obj, ensure_ascii=False),
                        fields=obj,
                    )
                )
            return records
        raise ValueError(f"JSON file {p} must contain a top-level list of event objects")

    raise ValueError(f"Unsupported format: {file_format}")


@dataclass(frozen=True)
class NormalizedInterval:
    """Single candidate UTC half-open interval [earliest_utc, latest_utc)."""

    candidate_id: str
    earliest_utc: datetime
    latest_utc: datetime


@dataclass(frozen=True)
class TimestampParseResult:
    """Result of uncertainty-preserving timestamp parsing and normalization."""

    raw_timestamp: str | None
    local_time_naive: str | None
    normalized_utc: str | None
    candidates: list[NormalizedInterval]
    timezone_mismatch: bool = False
    ambiguous_reason: str | None = None


def _interval_from_utc(utc_dt: datetime, granularity_s: float, rounding: str) -> tuple[datetime, datetime]:
    g = timedelta(seconds=granularity_s)
    if rounding == "floor":
        return utc_dt, utc_dt + g
    if rounding == "round":
        # Half-open nearest tick, on the microsecond lattice.
        half = timedelta(microseconds=round(g.total_seconds() * 1e6) // 2)
        return utc_dt - half, utc_dt - half + g
    if rounding == "ceil":
        # (t-g, t] expressed on datetime's discrete microsecond grid.
        tick = timedelta(microseconds=1)
        return utc_dt - g + tick, utc_dt + tick
    raise ValueError(f"Unsupported rounding: {rounding}")


def parse_and_normalize_timestamp(raw_ts: Any, profile: SourceProfile) -> TimestampParseResult:
    """Parse raw_ts using profile formats/tz/granularity without guessing ambiguity."""
    if raw_ts is None or (isinstance(raw_ts, str) and not raw_ts.strip()):
        return TimestampParseResult(
            raw_timestamp=None,
            local_time_naive=None,
            normalized_utc=None,
            candidates=[],
            ambiguous_reason="missing_timestamp",
        )

    raw_str = str(raw_ts).strip()
    parsed_matches: list[datetime] = []
    seen_keys: set[tuple[str, str | None]] = set()
    missing_year_only = False

    for fmt in profile.timestamp_formats:
        try:
            dt = datetime.strptime(raw_str, fmt)
            if fmt.endswith("Z") and raw_str.endswith("Z") and dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
        except ValueError:
            continue
        if "%Y" not in fmt and "%y" not in fmt:
            missing_year_only = True
            continue
        tz_key = str(dt.utcoffset()) if dt.tzinfo is not None else None
        key = (dt.replace(tzinfo=None).isoformat(), tz_key)
        if key not in seen_keys:
            seen_keys.add(key)
            parsed_matches.append(dt)

    if not parsed_matches:
        return TimestampParseResult(
            raw_timestamp=raw_str,
            local_time_naive=None,
            normalized_utc=None,
            candidates=[],
            ambiguous_reason="missing_year" if missing_year_only else "unparseable_format",
        )

    format_ambiguous = len(parsed_matches) > 1
    local_time_naive: str | None = None
    if not format_ambiguous:
        local_time_naive = parsed_matches[0].replace(tzinfo=None).isoformat()

    candidates: list[NormalizedInterval] = []
    tz_mismatch = False
    dst_ambiguous = False
    missing_tz = False
    nonexistent_local = False

    cand_idx = 0
    for dt in parsed_matches:
        if dt.tzinfo is not None:
            # Timestamp carries explicit offset
            utc_dt = dt.astimezone(timezone.utc)
            if profile.tz is not None:
                expected_offset = utc_dt.astimezone(ZoneInfo(profile.tz)).utcoffset()
                if expected_offset != dt.utcoffset():
                    tz_mismatch = True
            earliest, latest = _interval_from_utc(utc_dt, profile.granularity_s, profile.rounding)
            cand_idx += 1
            candidates.append(NormalizedInterval(f"c{cand_idx}", earliest, latest))
        else:
            # Naive local timestamp: requires profile.tz
            if profile.tz is None:
                missing_tz = True
                continue
            zi = ZoneInfo(profile.tz)
            dt0 = dt.replace(tzinfo=zi, fold=0)
            dt1 = dt.replace(tzinfo=zi, fold=1)
            u0 = dt0.astimezone(timezone.utc)
            u1 = dt1.astimezone(timezone.utc)

            # Check nonexistent wall-clock time (e.g., spring-forward gap)
            if u0.astimezone(zi).replace(tzinfo=None) != dt:
                nonexistent_local = True
                continue

            if u0 != u1:
                dst_ambiguous = True
                for u_cand in (u0, u1):
                    earliest, latest = _interval_from_utc(u_cand, profile.granularity_s, profile.rounding)
                    cand_idx += 1
                    candidates.append(NormalizedInterval(f"c{cand_idx}", earliest, latest))
            else:
                earliest, latest = _interval_from_utc(u0, profile.granularity_s, profile.rounding)
                cand_idx += 1
                candidates.append(NormalizedInterval(f"c{cand_idx}", earliest, latest))

    normalized_utc: str | None = None
    reason: str | None = None
    if format_ambiguous:
        reason = "ambiguous_date_format"
    elif dst_ambiguous:
        reason = "dst_ambiguous_time"
    elif missing_tz:
        reason = "missing_timezone"
    elif nonexistent_local:
        reason = "nonexistent_local_time"
    elif len(candidates) == 1:
        # Representative UTC timestamp before clock correction
        dt_only = parsed_matches[0]
        if dt_only.tzinfo is not None:
            normalized_utc = format_utc(dt_only.astimezone(timezone.utc))
        elif profile.tz is not None:
            normalized_utc = format_utc(dt_only.replace(tzinfo=ZoneInfo(profile.tz), fold=0).astimezone(timezone.utc))

    return TimestampParseResult(
        raw_timestamp=raw_str,
        local_time_naive=local_time_naive,
        normalized_utc=normalized_utc,
        candidates=candidates,
        timezone_mismatch=tz_mismatch,
        ambiguous_reason=reason,
    )
