"""Safe live evidence import, format validation, profile construction, and isolated execution."""

from __future__ import annotations

import csv
import hashlib
import io
import json
import re
import sqlite3
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from zoneinfo import available_timezones
import yaml

from ingest.pipeline import ingest_dataset
from trust.engine import run_forensic_reasoning


ALLOWED_EXTENSIONS = {".csv", ".json", ".jsonl"}
MAX_UPLOAD_BYTES = 25 * 1024 * 1024  # 25 MB per file
COMMON_TIMESTAMP_FORMATS = [
    "%Y-%m-%dT%H:%M:%SZ",
    "%Y-%m-%dT%H:%M:%S.%fZ",
    "%Y-%m-%dT%H:%M:%S%z",
    "%Y-%m-%dT%H:%M:%S.%f%z",
    "%Y-%m-%d %H:%M:%S",
    "%Y-%m-%d %H:%M:%S.%f",
    "%Y-%m-%d %H:%M",
    "%m/%d/%Y %I:%M:%S %p",
    "%m/%d/%Y %H:%M:%S",
    "%d/%m/%Y %H:%M:%S",
    "%a %b %d %H:%M:%S %Y",
]
COMMON_TIMEZONES = [
    None,
    "UTC",
    "America/New_York",
    "America/Chicago",
    "America/Los_Angeles",
    "Europe/London",
    "Europe/Berlin",
    "Europe/Paris",
    "Asia/Kolkata",
    "Asia/Tokyo",
    "Australia/Sydney",
]


def sanitize_identifier(raw: str, fallback: str = "investigation") -> str:
    """Sanitize a user-supplied case or source identifier to safe ASCII characters."""
    cleaned = re.sub(r"[^A-Za-z0-9_-]+", "_", (raw or "").strip()).strip("_")
    return (cleaned or fallback)[:64]


def sanitize_filename(raw_name: str) -> str:
    """Sanitize an uploaded filename, preventing path traversal and enforcing allowed extensions."""
    base = Path(raw_name or "").name
    if not base or base in (".", ".."):
        raise ValueError("Invalid filename.")
    stem = Path(base).stem
    suffix = Path(base).suffix.lower()
    if suffix not in ALLOWED_EXTENSIONS:
        raise ValueError(f"Unsupported file extension '{suffix}'. Allowed: {', '.join(sorted(ALLOWED_EXTENSIONS))}")
    safe_stem = re.sub(r"[^A-Za-z0-9._-]+", "_", stem).strip("._-") or "evidence"
    return f"{safe_stem[:80]}{suffix}"


@dataclass(frozen=True)
class UploadedPreview:
    """Validated preview of an uploaded evidence file."""

    safe_filename: str
    file_format: str
    sha256: str
    size_bytes: int
    record_count: int
    columns: list[str]
    preview_rows: list[dict[str, Any]]


def _unique_keys(pairs):
    if len(dict(pairs)) != len(pairs):
        raise ValueError("Duplicate JSON key")
    return dict(pairs)


def _invalid_constant(value):
    raise ValueError(f"Invalid JSON number {value}")


def validate_and_preview_upload(raw_name: str, raw_bytes: bytes, max_preview: int = 5) -> UploadedPreview:
    """Validate uploaded bytes safely (no code execution) and extract preview rows."""
    safe_name = sanitize_filename(raw_name)
    if not raw_bytes:
        raise ValueError(f"Uploaded file '{safe_name}' is empty.")
    if len(raw_bytes) > MAX_UPLOAD_BYTES:
        raise ValueError(f"Uploaded file '{safe_name}' exceeds {MAX_UPLOAD_BYTES // (1024 * 1024)} MB limit.")
    if b"\x00" in raw_bytes:
        raise ValueError(f"Uploaded file '{safe_name}' contains binary NUL bytes.")

    try:
        text = raw_bytes.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise ValueError(f"Uploaded file '{safe_name}' must be valid UTF-8 text.") from exc

    suffix = Path(safe_name).suffix.lower()
    file_format = suffix.lstrip(".")
    sha = hashlib.sha256(raw_bytes).hexdigest()

    rows: list[dict[str, Any]] = []
    columns: list[str] = []

    if file_format == "csv":
        try:
            reader = iter(list(csv.reader(io.StringIO(text, newline=""), strict=True)))
        except csv.Error as exc:
            raise ValueError(f"Malformed CSV in {safe_name}: {exc}") from exc
        try:
            header = next(reader)
        except StopIteration as exc:
            raise ValueError(f"CSV file '{safe_name}' has no header row.") from exc
        columns = list(header)
        if len(set(columns)) != len(columns) or any(not c.strip() for c in columns):
            raise ValueError("Duplicate or blank CSV column")
        if not columns or any(not c for c in columns):
            raise ValueError(f"CSV file '{safe_name}' has empty column names.")
        for row in reader:
            if not row or all(cell == "" for cell in row):
                continue
            if len(row) != len(columns):
                raise ValueError("CSV row width differs from header")
            rows.append({columns[i]: (row[i] if i < len(row) else None) for i in range(len(columns))})
        if not rows:
            raise ValueError(f"CSV file '{safe_name}' contains no data records.")
    elif file_format == "json":
        try:
            data = json.loads(text, object_pairs_hook=_unique_keys, parse_constant=_invalid_constant)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Invalid JSON in '{safe_name}': {exc}") from exc
        if not isinstance(data, list) or not data or not all(isinstance(x, dict) for x in data):
            raise ValueError(f"JSON file '{safe_name}' must be a non-empty array of JSON objects.")
        rows = data
        col_set: list[str] = []
        seen: set[str] = set()
        for r in rows:
            for k in r.keys():
                ks = str(k)
                if ks not in seen:
                    seen.add(ks)
                    col_set.append(ks)
        columns = col_set
    elif file_format == "jsonl":
        for idx, line in enumerate(text.splitlines(), start=1):
            if not line.strip():
                continue
            try:
                obj = json.loads(line, object_pairs_hook=_unique_keys, parse_constant=_invalid_constant)
            except json.JSONDecodeError as exc:
                raise ValueError(f"Invalid JSON on line {idx} of '{safe_name}': {exc}") from exc
            if not isinstance(obj, dict):
                raise ValueError(f"Line {idx} of '{safe_name}' must be a JSON object.")
            rows.append(obj)
        if not rows:
            raise ValueError(f"JSONL file '{safe_name}' contains no records.")
        col_set = []
        seen = set()
        for r in rows:
            for k in r.keys():
                ks = str(k)
                if ks not in seen:
                    seen.add(ks)
                    col_set.append(ks)
        columns = col_set
    else:
        raise ValueError(f"Unsupported format: {file_format}")

    if not columns or any(not c.strip() for c in columns):
        raise ValueError("At least one named field is required")
    return UploadedPreview(
        safe_filename=safe_name,
        file_format=file_format,
        sha256=sha,
        size_bytes=len(raw_bytes),
        record_count=len(rows),
        columns=columns,
        preview_rows=rows[:max_preview],
    )


def build_and_run_live_investigation(
    uploads_root: str | Path,
    case_name: str,
    files_and_configs: list[tuple[bytes, dict[str, Any]]],
    anchor_policy_cfg: dict[str, Any],
    schema_path: str | Path = "schema.sql",
) -> dict[str, Any]:
    """Persist uploaded evidence in an isolated folder, build YAML profiles, and run reconstruction."""
    if not files_and_configs:
        raise ValueError("At least one evidence file is required.")

    safe_case = sanitize_identifier(case_name, fallback="live_case")
    inv_id = f"{safe_case}_{uuid.uuid4().hex}"
    inv_dir = Path(uploads_root) / inv_id
    ev_dir = inv_dir / "evidence"
    ev_dir.mkdir(parents=True, exist_ok=False)

    sources_yaml: list[dict[str, Any]] = []
    seen_sources: set[str] = set()
    used_filenames: set[str] = set()
    manifest_uploads: list[dict[str, Any]] = []

    for idx, (raw_bytes, cfg) in enumerate(files_and_configs, start=1):
        preview = validate_and_preview_upload(cfg["original_filename"], raw_bytes)
        fname = preview.safe_filename
        serial = idx
        while fname.casefold() in used_filenames:
            fname = f"{serial}_{preview.safe_filename}"
            serial += 1
        used_filenames.add(fname.casefold())
        if cfg.get("sequence_trusted") and not cfg.get("sequence_field"):
            raise ValueError("Select a sequence field before trusting sequence order.")

        dest_file = ev_dir / fname
        with dest_file.open("xb") as out:
            out.write(raw_bytes)

        sid = sanitize_identifier(cfg.get("source_id") or f"src_{idx}", fallback=f"src_{idx}")
        base_sid = sid
        serial = idx
        while sid in seen_sources:
            sid = f"{base_sid}_{serial}"
            serial += 1
        seen_sources.add(sid)

        tz_val = cfg.get("tz") or None
        if tz_val is not None and tz_val not in available_timezones():
            raise ValueError(f"Unknown timezone '{tz_val}' for source '{sid}'.")

        ts_formats = [str(f).strip() for f in cfg.get("timestamp_formats", []) if str(f).strip()]
        if not ts_formats:
            raise ValueError(f"At least one timestamp format is required for source '{sid}'.")

        # Never auto-trust sequence numbers or reference clocks unless explicitly opted in
        sources_yaml.append({
            "source_id": sid,
            "source_type": str(cfg.get("source_type") or "uploaded_log").strip() or "uploaded_log",
            "file_name": fname,
            "format": preview.file_format,
            "tz": tz_val,
            "timestamp_field": str(cfg["timestamp_field"]),
            "timestamp_formats": ts_formats,
            "granularity_s": float(cfg.get("granularity_s", 1.0)),
            "rounding": str(cfg.get("rounding", "floor")),
            "sequence_field": cfg.get("sequence_field") or None,
            "sequence_trusted": bool(cfg.get("sequence_trusted", False)),
            "clock_domain": sid,
            "reference_clock": bool(cfg.get("reference_clock", False)),
            "eligible_anchor_fields": [str(f) for f in cfg.get("eligible_anchor_fields", []) if str(f).strip()],
            "message_field": str(cfg["message_field"]),
            "event_id_field": cfg.get("event_id_field") or None,
            "role_field": cfg.get("role_field") or None,
            "event_code_field": cfg.get("event_code_field") or None,
            "time_change_event_codes": [str(c).strip() for c in cfg.get("time_change_event_codes", []) if str(c).strip()],
            "entity_fields": {k: v for k, v in (cfg.get("entity_fields") or {}).items() if v},
        })
        manifest_uploads.append({
            "source_id": sid,
            "file_name": fname,
            "sha256": preview.sha256,
            "size_bytes": preview.size_bytes,
            "record_count": preview.record_count,
        })

    profiles_doc = {
        "version": 1,
        "anchor_policy": {
            "min_anchors_per_segment": int(anchor_policy_cfg.get("min_anchors_per_segment", 2)),
            "max_anchor_iqr_s": float(anchor_policy_cfg.get("max_anchor_iqr_s", 15.0)),
            "outlier_threshold_s": float(anchor_policy_cfg.get("outlier_threshold_s", 30.0)),
            "approved_fields": anchor_policy_cfg.get("approved_fields", {}),
            "approved_correspondences": anchor_policy_cfg.get("approved_correspondences", []),
            "allow_request_id_match": False,
        },
        "cases": {
            safe_case: {
                "description": f"Live imported investigation ({inv_id})",
                "sources": sources_yaml,
            }
        },
    }
    profiles_path = inv_dir / "source_profiles.yaml"
    profiles_path.write_bytes(yaml.safe_dump(profiles_doc, sort_keys=False).encode("utf-8"))

    db_path = inv_dir / "chronotrust.db"
    t0 = time.perf_counter()
    config, ingested = ingest_dataset(
        profiles_path=profiles_path,
        cases_root=ev_dir,
        db_path=db_path,
        schema_path=schema_path,
    )
    run_forensic_reasoning(db_path=db_path, config=config, ingested_records=ingested)
    elapsed_s = time.perf_counter() - t0

    with sqlite3.connect(str(db_path)) as conn:
        conn.execute(
            "INSERT INTO run_metrics (run_id, event_count, elapsed_s) VALUES (?, ?, ?)",
            (f"live_{uuid.uuid4().hex[:10]}", len(ingested), elapsed_s),
        )
        conn.commit()

    return {
        "investigation_id": inv_id,
        "case_id": safe_case,
        "investigation_dir": str(inv_dir),
        "db_path": str(db_path),
        "profiles_path": str(profiles_path),
        "event_count": len(ingested),
        "source_count": len(sources_yaml),
        "elapsed_s": elapsed_s,
        "uploads": manifest_uploads,
    }
