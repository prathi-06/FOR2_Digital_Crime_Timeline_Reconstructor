"""Scalability and performance profiler across dataset volumes and single-case sizes."""

from __future__ import annotations

import json
import sqlite3
import tempfile
import tracemalloc
import uuid
from pathlib import Path
from time import perf_counter

from eval.evaluate import run
from eval.records import read_db
from export.timeline import MODES, timeline_rows
from gen.expanded_generator import generate_expanded_dataset
from ingest.pipeline import ingest_dataset
from trust.anchors import discover_and_validate_anchors
from trust.ordering import reconstruct_partial_order
from trust.segments import compute_clock_segments_and_correct


def profile_dataset(
    base_dir: str | Path,
    db_out: str | Path | None = None,
    schema_path: str | Path = "schema.sql",
    label: str = "",
) -> dict[str, object]:
    base = Path(base_dir)
    prof_yaml = base / "source_profiles.yaml"
    cases_dir = base / "cases"
    gt_path = base / "ground_truth.json"
    db_path = Path(db_out) if db_out else (base / "chronotrust.db")

    # 1. Timed run (no tracemalloc overhead)
    t_ing0 = perf_counter()
    cfg, recs = ingest_dataset(prof_yaml, cases_dir, db_path, schema_path=schema_path)
    t_ingest_norm = perf_counter() - t_ing0

    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        t_clk0 = perf_counter()
        ancs = discover_and_validate_anchors(conn, cfg, recs)
        inv = compute_clock_segments_and_correct(conn, cfg, recs, ancs)
        t_clock = perf_counter() - t_clk0

        t_ord0 = perf_counter()
        reconstruct_partial_order(conn, cfg, recs, inv)
        t_order = perf_counter() - t_ord0

        total_recon = t_ingest_norm + t_clock + t_order
        conn.execute(
            "INSERT INTO run_metrics (run_id, event_count, elapsed_s) VALUES (?, ?, ?)",
            (f"prof_{uuid.uuid4().hex[:10]}", len(recs), total_recon),
        )
        conn.commit()
    finally:
        conn.close()

    # 2. Evaluation & UI row preparation timing
    snap = read_db(db_path)
    t_ev0 = perf_counter()
    eval_res = run(snap, gt_path)
    t_eval = perf_counter() - t_ev0

    t_ui0 = perf_counter()
    timeline_rows(snap, list(snap.events.keys()), MODES[0])
    t_ui_rows = perf_counter() - t_ui0

    # 3. Separate peak-memory measurement via tracemalloc in temp DB
    with tempfile.TemporaryDirectory() as tmp:
        tmp_db = Path(tmp) / "mem.db"
        tracemalloc.start()
        cfg_m, recs_m = ingest_dataset(prof_yaml, cases_dir, tmp_db, schema_path=schema_path)
        cm = sqlite3.connect(str(tmp_db))
        cm.row_factory = sqlite3.Row
        am = discover_and_validate_anchors(cm, cfg_m, recs_m)
        im = compute_clock_segments_and_correct(cm, cfg_m, recs_m, am)
        reconstruct_partial_order(cm, cfg_m, recs_m, im)
        cm.commit()
        cm.close()
        _, peak_bytes = tracemalloc.get_traced_memory()
        tracemalloc.stop()

    ct = next(m for m in eval_res["methods"] if m["method"] == "chronotrust")
    nc = eval_res["interval_audit"]["non_conflicting"]
    return {
        "label": label or base.name,
        "event_count": len(recs),
        "case_count": eval_res["case_count"],
        "max_case_events": eval_res["max_case_events"],
        "source_count": len(cfg.sources),
        "ingest_norm_s": round(t_ingest_norm, 4),
        "clock_corr_s": round(t_clock, 4),
        "partial_order_s": round(t_order, 4),
        "total_recon_s": round(total_recon, 4),
        "recon_events_per_s": round(len(recs) / max(1e-9, total_recon), 1),
        "eval_s": round(t_eval, 4),
        "eval_mode": eval_res["evaluation_mode"],
        "eval_sample_size": eval_res["sample_size"],
        "eval_total_possible_pairs": eval_res["total_possible_pairs"],
        "ui_timeline_rows_s": round(t_ui_rows, 4),
        "peak_memory_mb": round(peak_bytes / (1024 * 1024), 2),
        "db_size_kb": round(db_path.stat().st_size / 1024, 1),
        "ordering_precision": ct["ordering_precision"],
        "ordering_coverage": ct["ordering_coverage"],
        "anomaly_precision": ct["anomaly_precision"],
        "anomaly_recall": ct["anomaly_recall"],
        "clean_case_false_flags": ct["clean_case_false_flags"],
        "skew_error_s": ct["skew_error_s"],
        "non_conflicting_contained": f"{nc['contained']}/{nc['events_with_intervals']}",
    }


def main() -> None:
    results = []
    # Original 68-event benchmark (profile into temp DB so data/chronotrust.db stays untouched)
    with tempfile.TemporaryDirectory() as tmp:
        results.append(profile_dataset("data", db_out=Path(tmp) / "orig.db", label="orig_68"))

    # Expanded multi-case scales (writing persistent chronotrust.db into each scale folder)
    for scale in (100, 500, 1000, 5000, 10000):
        base = Path(f"datasets/synthetic/scale_{scale}")
        if (base / "prof_tmp.db").exists():
            (base / "prof_tmp.db").unlink()
        results.append(profile_dataset(base, label=f"scale_{scale}"))

    # Single-case scalability stress test (1,500 events concentrated in ONE investigation)
    with tempfile.TemporaryDirectory() as tmp:
        sc_dir = Path(tmp) / "single_large"
        sc_cases = sc_dir / "cases"
        sc_cases.mkdir(parents=True)
        from datetime import datetime, timedelta, timezone
        import csv, yaml
        base_t = datetime(2026, 8, 1, 0, 0, 0, tzinfo=timezone.utc)
        gt_evs = []
        with (sc_cases / "single.csv").open("w", encoding="utf-8", newline="") as f:
            w = csv.writer(f)
            w.writerow(["event_id", "seq", "ts", "ack", "msg"])
            for idx in range(1, 1501):
                t_true = base_t + timedelta(seconds=idx * 5)
                off = -1200.0 if idx <= 750 else 300.0
                local_t = t_true - timedelta(seconds=off)
                ack = (t_true + timedelta(seconds=1)).strftime("%Y-%m-%dT%H:%M:%SZ") if idx % 10 == 1 else ""
                eid = f"sc_{idx:05d}"
                w.writerow([eid, idx, local_t.strftime("%Y-%m-%d %H:%M:%S"), ack, f"Single-case event {idx}"])
                gt_evs.append({"event_id": eid, "true_utc": t_true.strftime("%Y-%m-%dT%H:%M:%S+00:00"), "true_rank": idx})
        (sc_dir / "source_profiles.yaml").write_bytes(
            yaml.safe_dump({
                "version": 1,
                "anchor_policy": {"min_anchors_per_segment": 2, "max_anchor_iqr_s": 15.0, "outlier_threshold_s": 30.0, "approved_fields": {"ack": {"delay_min_s": 0.0, "delay_max_s": 2.0}}},
                "cases": {"single_case": {"sources": [{"source_id": "sc_src", "source_type": "windows_event", "file_name": "single.csv", "format": "csv", "tz": "UTC", "timestamp_field": "ts", "timestamp_formats": ["%Y-%m-%d %H:%M:%S"], "granularity_s": 1.0, "rounding": "floor", "sequence_field": "seq", "sequence_trusted": True, "clock_domain": "sc", "reference_clock": False, "eligible_anchor_fields": ["ack"], "message_field": "msg"}]}},
            }, sort_keys=False).encode("utf-8")
        )
        (sc_dir / "ground_truth.json").write_bytes(json.dumps({"events": gt_evs, "planted_flags": [], "segments": [{"source_id": "sc_src", "start_seq": 1, "end_seq": 750, "true_offset_s": -1200.0}, {"source_id": "sc_src", "start_seq": 751, "end_seq": 1500, "true_offset_s": 300.0}], "clean_case_event_ids": []}).encode("utf-8"))
        results.append(profile_dataset(sc_dir, db_out=sc_dir / "sc.db", label="single_case_1500"))

    out_dir = Path("benchmarks")
    out_dir.mkdir(exist_ok=True)
    (out_dir / "scale_profile.json").write_bytes((json.dumps(results, indent=2) + "\n").encode("utf-8"))

    md = [
        "# ChronoTrust Expanded — Scalability & Benchmark Profile",
        "",
        "All timings measured on local hardware without `tracemalloc` overhead; peak memory measured in an isolated second pass.",
        "Exhaustive exact pairwise evaluation is used up to 250,000 pairs; larger workloads use stratified seeded sampling (`seed=42`, `sample_size=50,000`) and disclose this explicitly.",
        "",
        "| Dataset | Events | Cases (Max Case) | Ingest+Norm (s) | Clock Corr (s) | Partial Order (s) | Total Recon (s) | Throughput (ev/s) | Eval (s) | Mode | Peak Mem (MB) | DB Size (KB) | Prec | Cov | Contained |",
        "|---|---:|---|---:|---:|---:|---:|---:|---:|---|---:|---:|---:|---:|---|",
    ]
    for r in results:
        md.append(
            f"| `{r['label']}` | {r['event_count']:,} | {r['case_count']} ({r['max_case_events']}) | "
            f"{r['ingest_norm_s']:.3f} | {r['clock_corr_s']:.3f} | {r['partial_order_s']:.3f} | "
            f"{r['total_recon_s']:.3f} | {r['recon_events_per_s']:,.1f} | {r['eval_s']:.3f} | {r['eval_mode']} | "
            f"{r['peak_memory_mb']:.2f} | {r['db_size_kb']:,.1f} | "
            f"{r['ordering_precision']:.2%} | {r['ordering_coverage']:.2%} | {r['non_conflicting_contained']} |"
        )
    (out_dir / "SCALE_PROFILE.md").write_bytes(("\n".join(md) + "\n").encode("utf-8"))
    print("\n".join(md))


if __name__ == "__main__":
    main()
