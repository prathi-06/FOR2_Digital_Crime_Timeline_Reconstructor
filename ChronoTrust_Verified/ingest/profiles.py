"""Profile and anchor-policy definitions for ChronoTrust."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError
import yaml


VALID_FORMATS = {"csv", "json", "jsonl"}
VALID_ROUNDING = {"floor", "round", "ceil"}


@dataclass(frozen=True)
class ApprovedCorrespondence:
    """Explicitly approved cross-source event correspondence for anchor validation."""

    source_event_id: str
    ref_event_id: str
    delay_min_s: float = 0.0
    delay_max_s: float = 5.0
    reason: str = ""


@dataclass(frozen=True)
class AnchorPolicy:
    """Policy governing anchor discovery, approval, and segment offset acceptance."""

    min_anchors_per_segment: int = 2
    max_anchor_iqr_s: float = 15.0
    outlier_threshold_s: float = 30.0
    approved_fields: dict[str, tuple[float, float]] = field(default_factory=dict)
    approved_correspondences: list[ApprovedCorrespondence] = field(default_factory=list)
    allow_request_id_match: bool = False


@dataclass(frozen=True)
class SourceProfile:
    """Declarative YAML profile for a single forensic evidence source."""

    source_id: str
    case_id: str
    source_type: str
    file_name: str
    file_format: str
    tz: str | None
    timestamp_field: str
    timestamp_formats: list[str]
    granularity_s: float
    rounding: str
    sequence_field: str | None
    sequence_trusted: bool
    clock_domain: str
    reference_clock: bool
    eligible_anchor_fields: list[str]
    message_field: str
    event_id_field: str | None = "event_id"
    entity_fields: dict[str, str] = field(default_factory=dict)
    role_field: str | None = None
    event_code_field: str | None = None
    time_change_event_codes: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class DatasetConfig:
    """Complete loaded YAML configuration across all cases."""

    anchor_policy: AnchorPolicy
    sources: list[SourceProfile]


def _validate_tz(tz: str | None, source_id: str) -> None:
    if tz is None:
        return
    try:
        ZoneInfo(tz)
    except ZoneInfoNotFoundError as exc:
        raise ValueError(f"Source '{source_id}' has unknown timezone '{tz}'") from exc


def load_profiles(yaml_path: str | Path) -> DatasetConfig:
    """Load and validate source profiles and anchor policy from YAML."""
    path = Path(yaml_path)
    if not path.exists():
        raise FileNotFoundError(f"Profile YAML not found: {path}")

    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("Top-level YAML profile must be a mapping")

    raw_policy = raw.get("anchor_policy", {})
    approved_fields: dict[str, tuple[float, float]] = {}
    for field_name, bounds in raw_policy.get("approved_fields", {}).items():
        if isinstance(bounds, dict):
            dmin = float(bounds.get("delay_min_s", 0.0))
            dmax = float(bounds.get("delay_max_s", 0.0))
        else:
            dmin, dmax = 0.0, 0.0
        if dmin > dmax:
            raise ValueError("Invalid delay bounds")
        approved_fields[str(field_name)] = (dmin, dmax)

    correspondences: list[ApprovedCorrespondence] = []
    for item in raw_policy.get("approved_correspondences", []):
        correspondences.append(
            ApprovedCorrespondence(
                source_event_id=str(item["source_event_id"]),
                ref_event_id=str(item["ref_event_id"]),
                delay_min_s=float(item.get("delay_min_s", 0.0)),
                delay_max_s=float(item.get("delay_max_s", 5.0)),
                reason=str(item.get("reason", "")),
            )
        )

    policy = AnchorPolicy(
        min_anchors_per_segment=int(raw_policy.get("min_anchors_per_segment", 2)),
        max_anchor_iqr_s=float(raw_policy.get("max_anchor_iqr_s", 15.0)),
        outlier_threshold_s=float(raw_policy.get("outlier_threshold_s", 30.0)),
        approved_fields=approved_fields,
        approved_correspondences=correspondences,
        allow_request_id_match=bool(raw_policy.get("allow_request_id_match", False)),
    )

    sources: list[SourceProfile] = []
    seen_source_ids: set[str] = set()
    cases: dict[str, Any] = raw.get("cases", {})
    if not isinstance(cases, dict) or not cases:
        raise ValueError("YAML profile must define a non-empty 'cases' mapping")

    for case_id, case_body in cases.items():
        for s in case_body.get("sources", []):
            source_id = str(s["source_id"])
            if source_id in seen_source_ids:
                raise ValueError(f"Duplicate source_id: {source_id}")
            seen_source_ids.add(source_id)

            file_format = str(s["format"]).lower()
            if file_format not in VALID_FORMATS:
                raise ValueError(f"Unsupported format '{file_format}' in {source_id}")

            source_type = str(s["source_type"]).strip()
            if not source_type:
                raise ValueError(f"source_type must be a non-empty string in {source_id}")

            rounding = str(s.get("rounding", "floor")).lower()
            if rounding not in VALID_ROUNDING:
                raise ValueError(f"Unsupported rounding '{rounding}' in {source_id}")

            tz = s.get("tz")
            if tz is not None:
                tz = str(tz)
            _validate_tz(tz, source_id)

            granularity_s = float(s.get("granularity_s", 1.0))
            if granularity_s < 0.000001:
                raise ValueError(f"granularity_s must be at least one microsecond in {source_id}")

            ts_formats = s.get("timestamp_formats")
            if not ts_formats or not isinstance(ts_formats, list):
                raise ValueError(f"timestamp_formats must be a non-empty list in {source_id}")

            sources.append(
                SourceProfile(
                    source_id=source_id,
                    case_id=str(case_id),
                    source_type=source_type,
                    file_name=str(s["file_name"]),
                    file_format=file_format,
                    tz=tz,
                    timestamp_field=str(s["timestamp_field"]),
                    timestamp_formats=[str(f) for f in ts_formats],
                    granularity_s=granularity_s,
                    rounding=rounding,
                    sequence_field=str(s["sequence_field"]) if s.get("sequence_field") else None,
                    sequence_trusted=bool(s.get("sequence_trusted", False)),
                    clock_domain=str(s["clock_domain"]),
                    reference_clock=bool(s.get("reference_clock", False)),
                    eligible_anchor_fields=[str(f) for f in s.get("eligible_anchor_fields", [])],
                    message_field=str(s["message_field"]),
                    event_id_field=str(s.get("event_id_field", "event_id")) if s.get("event_id_field", "event_id") else None,
                    entity_fields={str(k): str(v) for k, v in s.get("entity_fields", {}).items()},
                    role_field=str(s["role_field"]) if s.get("role_field") else None,
                    event_code_field=str(s["event_code_field"]) if s.get("event_code_field") else None,
                    time_change_event_codes=[str(c) for c in s.get("time_change_event_codes", [])],
                )
            )

    return DatasetConfig(anchor_policy=policy, sources=sources)
