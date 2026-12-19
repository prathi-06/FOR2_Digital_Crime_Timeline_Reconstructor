"""Tests for Phase 1 (expanded datasets), Phase 2 (public adapters), Phase 3 (live import), and Phase 4 (scalability)."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

from eval.evaluate import evaluate, run
from eval.records import read_db
from gen.expanded_generator import generate_expanded_dataset
from ingest.adapters import (
    adapt_apache_error_log,
    adapt_otrf_jsonl,
    adapt_syslog,
    adapt_windows_cbs_log,
)
from ingest.live_import import (
    build_and_run_live_investigation,
    sanitize_filename,
    validate_and_preview_upload,
)
from ingest.parser import parse_and_normalize_timestamp
from ingest.pipeline import ingest_dataset
from ingest.profiles import SourceProfile
from trust.engine import run_forensic_reasoning


ROOT = Path(__file__).resolve().parents[2]


@pytest.mark.parametrize("seed", [7, 99, 2027])
def test_expanded_generator_unseen_seeds_and_no_truth_leak(tmp_path: Path, seed: int):
    out = tmp_path / f"exp_{seed}"
    summary = generate_expanded_dataset(out, target_events=120, seed=seed)
    assert summary["event_count"] == 120
    assert summary["case_count"] == 12

    # Remove ground_truth.json before running reconstruction to guarantee zero leakage
    gt_text = (out / "ground_truth.json").read_text(encoding="utf-8")
    (out / "ground_truth.json").unlink()

    db_path = out / "recon.db"
    cfg, recs = ingest_dataset(out / "source_profiles.yaml", out / "cases", db_path, schema_path=ROOT / "schema.sql")
    run_forensic_reasoning(db_path, cfg, recs)
    assert len(recs) == 120

    # Restore truth only for evaluation
    (out / "ground_truth.json").write_text(gt_text, encoding="utf-8")
    res = run(read_db(db_path), out / "ground_truth.json")
    ct = next(m for m in res["methods"] if m["method"] == "chronotrust")
    assert ct["ordering_precision"] == 1.0
    assert ct["anomaly_precision"] == 1.0
    assert ct["anomaly_recall"] == 1.0
    assert ct["clean_case_false_flags"] == 0
    assert res["interval_audit"]["non_conflicting"]["contained"] == res["interval_audit"]["non_conflicting"]["events_with_intervals"]


def test_public_adapters_and_missing_year_guard(tmp_path: Path):
    apache_raw = tmp_path / "apache.log"
    apache_raw.write_text("[Sun Dec 04 04:47:44 2005] [notice] workerEnv.init() ok\n", encoding="utf-8")
    ap_info = adapt_apache_error_log(apache_raw, tmp_path / "apache.jsonl")
    assert ap_info["matched"] == 1

    win_raw = tmp_path / "win.log"
    win_raw.write_text("2016-09-28 04:30:30, Info                  CBS    Loaded Servicing Stack\n", encoding="utf-8")
    win_info = adapt_windows_cbs_log(win_raw, tmp_path / "win.jsonl")
    assert win_info["matched"] == 1

    ssh_raw = tmp_path / "ssh.log"
    ssh_raw.write_text("Dec 10 06:55:46 LabSZ sshd[24200]: Invalid user webmaster\n", encoding="utf-8")
    ssh_info = adapt_syslog(ssh_raw, tmp_path / "ssh.jsonl")
    assert ssh_info["matched"] == 1

    # Yearless syslog format must NOT invent year 1900
    prof_yearless = SourceProfile(
        source_id="s_ssh", case_id="c", source_type="linux_sshd_syslog",
        file_name="ssh.jsonl", file_format="jsonl", tz="UTC",
        timestamp_field="timestamp", timestamp_formats=["%b %d %H:%M:%S"],
        granularity_s=1.0, rounding="floor", sequence_field=None,
        sequence_trusted=False, clock_domain="d", reference_clock=False,
        eligible_anchor_fields=[], message_field="message",
    )
    res_yl = parse_and_normalize_timestamp("Dec 10 06:55:46", prof_yearless)
    assert res_yl.local_time_naive is None
    assert res_yl.normalized_utc is None
    assert res_yl.ambiguous_reason == "missing_year"

    otrf_raw = tmp_path / "otrf.jsonl"
    otrf_raw.write_text('{"TimeCreated":"2020-10-28T07:19:03.511Z","Hostname":"WS1","EventID":1102}\n', encoding="utf-8")
    otrf_info = adapt_otrf_jsonl(otrf_raw, tmp_path / "otrf_out.jsonl")
    assert otrf_info["matched"] == 1


def test_public_db_provenance_if_present():
    pub_db = ROOT / "datasets/public/chronotrust_public.db"
    if not pub_db.is_file():
        pytest.skip("Public DB not acquired")
    snap = read_db(pub_db)
    assert len(snap.events) == 8238
    assert not snap.missing and not snap.bad and not snap.skipped
    # OTRF vault explicit Z events have bounds; Loghub yearless/tzless stay conservatively unknown
    assert snap.events["otrf_vault_creds_00001"]["time_basis"] == "explicit"
    assert snap.events["loghub_openssh_00001"]["local_time_naive"] is None
    assert snap.events["loghub_apache_00001"]["time_basis"] == "unknown"


def test_live_upload_security_and_isolation(tmp_path: Path):
    # Path traversal and disallowed extensions rejected safely
    assert sanitize_filename("../../etc/evil?.csv") == "evil.csv"
    with pytest.raises(ValueError):
        sanitize_filename("exploit.py")
    with pytest.raises(ValueError):
        validate_and_preview_upload("bad.json", b'{"not": "a list"}')
    with pytest.raises(ValueError):
        validate_and_preview_upload("null.csv", b"a,b\n1,\x002\n")

    csv_bytes = (
        b"ts,seq,msg,ack\n"
        b"2026-08-01 10:00:00,1,First event,2026-08-01T10:00:00Z\n"
        b"2026-08-01 10:01:00,2,Second event,2026-08-01T10:01:00Z\n"
    )
    prev = validate_and_preview_upload("host_log.csv", csv_bytes)
    assert prev.record_count == 2
    assert prev.columns == ["ts", "seq", "msg", "ack"]

    # Default non-trusting config (sequence_trusted=False, reference_clock=False, no approved_fields)
    res_untrusted = build_and_run_live_investigation(
        uploads_root=tmp_path / "uploads",
        case_name="../My Case! 01",
        files_and_configs=[(
            csv_bytes,
            {
                "original_filename": "host_log.csv",
                "source_id": "s1",
                "tz": "UTC",
                "timestamp_field": "ts",
                "timestamp_formats": ["%Y-%m-%d %H:%M:%S"],
                "message_field": "msg",
                "sequence_field": "seq",
                "sequence_trusted": False,
                "reference_clock": False,
                "eligible_anchor_fields": ["ack"],
            },
        )],
        anchor_policy_cfg={"approved_fields": {}},
        schema_path=ROOT / "schema.sql",
    )
    db_u = read_db(res_untrusted["db_path"])
    assert not (Path(res_untrusted["investigation_dir"]) / "ground_truth.json").exists()
    assert all(e["time_basis"] == "unknown" for e in db_u.events.values())

    # Explicitly trusted config reconstructs properly without ground_truth.json
    res_trusted = build_and_run_live_investigation(
        uploads_root=tmp_path / "uploads",
        case_name="TrustedCase",
        files_and_configs=[(
            csv_bytes,
            {
                "original_filename": "host_log.csv",
                "source_id": "s1",
                "tz": "UTC",
                "timestamp_field": "ts",
                "timestamp_formats": ["%Y-%m-%d %H:%M:%S"],
                "message_field": "msg",
                "sequence_field": "seq",
                "sequence_trusted": True,
                "reference_clock": False,
                "eligible_anchor_fields": ["ack"],
            },
        )],
        anchor_policy_cfg={"approved_fields": {"ack": {"delay_min_s": 0.0, "delay_max_s": 0.0}}},
        schema_path=ROOT / "schema.sql",
    )
    db_t = read_db(res_trusted["db_path"])
    assert all(e["time_basis"] == "corrected" for e in db_t.events.values())


def test_sampled_evaluation_disclosure_and_ui_no_truth(tmp_path: Path, monkeypatch):
    # Verify sampled evaluation explicitly sets evaluation_mode='sampled' and seed/size
    out = tmp_path / "exp_sample"
    generate_expanded_dataset(out, target_events=120, seed=42)
    db_path = out / "recon.db"
    cfg, recs = ingest_dataset(out / "source_profiles.yaml", out / "cases", db_path, schema_path=ROOT / "schema.sql")
    run_forensic_reasoning(db_path, cfg, recs)
    gt = json.loads((out / "ground_truth.json").read_text(encoding="utf-8"))
    res = evaluate(read_db(db_path), gt, max_exact_pairs=100, sample_size=60, sample_seed=99)
    assert res["evaluation_mode"] == "sampled"
    assert res["sample_seed"] == 99
    assert 1 <= res["sample_size"] <= res["total_possible_pairs"]
    assert abs(res["sample_size"] - 60) <= 12
    assert res["total_possible_pairs"] > 100

    # Verify Streamlit Validation tab shows factual statistics when ground_truth.json is absent
    (out / "ground_truth.json").unlink()
    monkeypatch.setenv("CHRONOTRUST_DB", str(db_path))
    app = AppTest.from_file(str(ROOT / "app.py"), default_timeout=20).run()
    assert not app.exception
    assert any("no ground truth required" in md.value.lower() for md in app.markdown)
    # Switch to New Investigation mode cleanly
    app.radio[0].set_value("New Investigation").run()
    assert not app.exception
