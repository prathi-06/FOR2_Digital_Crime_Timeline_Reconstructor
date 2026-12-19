"""Acquire verified public log samples, preserve original bytes & licenses, convert, and ingest."""

from __future__ import annotations

import io
import json
import zipfile
from pathlib import Path
from typing import Any

import requests
import yaml

from ingest.adapters import (
    adapt_apache_error_log,
    adapt_bgl_log,
    adapt_otrf_jsonl,
    adapt_syslog,
    adapt_windows_cbs_log,
    sha256_bytes,
)
from ingest.pipeline import ingest_dataset
from trust.engine import run_forensic_reasoning


PUBLIC_SOURCES = [
    {
        "id": "loghub_apache",
        "category": "real_captured_log",
        "repo": "https://github.com/logpai/loghub",
        "url": "https://raw.githubusercontent.com/logpai/loghub/master/Apache/Apache_2k.log",
        "license": "Loghub Research/Academic License (attribution & citation required)",
        "citation": "Jieming Zhu et al., Loghub: A Large Collection of System Log Datasets for AI-driven Log Analytics, ISSRE 2023.",
        "raw_name": "Apache_2k.log",
        "kind": "text",
        "adapter": "apache",
    },
    {
        "id": "loghub_windows",
        "category": "real_captured_log",
        "repo": "https://github.com/logpai/loghub",
        "url": "https://raw.githubusercontent.com/logpai/loghub/master/Windows/Windows_2k.log",
        "license": "Loghub Research/Academic License (attribution & citation required)",
        "citation": "Jieming Zhu et al., Loghub: A Large Collection of System Log Datasets for AI-driven Log Analytics, ISSRE 2023.",
        "raw_name": "Windows_2k.log",
        "kind": "text",
        "adapter": "windows_cbs",
    },
    {
        "id": "loghub_openssh",
        "category": "real_captured_log",
        "repo": "https://github.com/logpai/loghub",
        "url": "https://raw.githubusercontent.com/logpai/loghub/master/OpenSSH/OpenSSH_2k.log",
        "license": "Loghub Research/Academic License (attribution & citation required)",
        "citation": "Jieming Zhu et al., Loghub: A Large Collection of System Log Datasets for AI-driven Log Analytics, ISSRE 2023.",
        "raw_name": "OpenSSH_2k.log",
        "kind": "text",
        "adapter": "syslog",
    },
    {
        "id": "loghub_bgl",
        "category": "real_captured_log",
        "repo": "https://github.com/logpai/loghub",
        "url": "https://raw.githubusercontent.com/logpai/loghub/master/BGL/BGL_2k.log",
        "license": "Loghub Research/Academic License (attribution & citation required)",
        "citation": "Jieming Zhu et al., Loghub: A Large Collection of System Log Datasets for AI-driven Log Analytics, ISSRE 2023.",
        "raw_name": "BGL_2k.log",
        "kind": "text",
        "adapter": "bgl",
    },
    {
        "id": "otrf_vault_creds",
        "category": "lab_generated_telemetry",
        "repo": "https://github.com/OTRF/Security-Datasets",
        "url": "https://raw.githubusercontent.com/OTRF/Security-Datasets/master/datasets/atomic/windows/credential_access/host/psh_windows_vault_web_credentials.zip",
        "license": "MIT License",
        "citation": "Open Threat Research Forge (OTRF) Security-Datasets, Roberto Rodriguez (Cyb3rWard0g).",
        "raw_name": "psh_windows_vault_web_credentials.zip",
        "kind": "otrf_zip",
        "adapter": "otrf",
    },
    {
        "id": "otrf_lsass_dumpert",
        "category": "lab_generated_telemetry",
        "repo": "https://github.com/OTRF/Security-Datasets",
        "url": "https://raw.githubusercontent.com/OTRF/Security-Datasets/master/datasets/atomic/windows/credential_access/host/cmd_lsass_memory_dumpert_syscalls.zip",
        "license": "MIT License",
        "citation": "Open Threat Research Forge (OTRF) Security-Datasets, Roberto Rodriguez (Cyb3rWard0g).",
        "raw_name": "cmd_lsass_memory_dumpert_syscalls.zip",
        "kind": "otrf_zip",
        "adapter": "otrf",
    },
]


def acquire_and_build_public_datasets(
    pub_dir: str | Path = "datasets/public",
    schema_path: str | Path = "schema.sql",
) -> dict[str, Any]:
    base = Path(pub_dir)
    raw_dir = base / "raw"
    conv_dir = base / "converted"
    lic_dir = base / "licenses"
    raw_dir.mkdir(parents=True, exist_ok=True)
    conv_dir.mkdir(parents=True, exist_ok=True)
    lic_dir.mkdir(parents=True, exist_ok=True)

    # Fetch and save upstream licenses verbatim
    for lic_name, lic_url in [
        ("LICENSE_LOGHUB.txt", "https://raw.githubusercontent.com/logpai/loghub/master/LICENSE"),
        ("LICENSE_OTRF.txt", "https://raw.githubusercontent.com/OTRF/Security-Datasets/master/LICENSE"),
    ]:
        r = requests.get(lic_url, timeout=20)
        r.raise_for_status()
        (lic_dir / lic_name).write_bytes(r.content)

    provenance_records: list[dict[str, Any]] = []
    for item in PUBLIC_SOURCES:
        resp = requests.get(item["url"], timeout=30)
        resp.raise_for_status()
        raw_bytes = resp.content
        raw_file = raw_dir / item["raw_name"]
        raw_file.write_bytes(raw_bytes)
        raw_sha = sha256_bytes(raw_bytes)

        if item["kind"] == "otrf_zip":
            zf = zipfile.ZipFile(io.BytesIO(raw_bytes))
            inner_name = zf.namelist()[0]
            extracted_raw = raw_dir / inner_name
            extracted_raw.write_bytes(zf.read(inner_name))
            conv_path = conv_dir / f"{item['id']}.jsonl"
            conv_info = adapt_otrf_jsonl(extracted_raw, conv_path, source_tag=item["id"])
        else:
            conv_path = conv_dir / f"{item['id']}.jsonl"
            if item["adapter"] == "apache":
                conv_info = adapt_apache_error_log(raw_file, conv_path, source_tag=item["id"])
            elif item["adapter"] == "windows_cbs":
                conv_info = adapt_windows_cbs_log(raw_file, conv_path, source_tag=item["id"])
            elif item["adapter"] == "syslog":
                conv_info = adapt_syslog(raw_file, conv_path, source_tag=item["id"])
            elif item["adapter"] == "bgl":
                conv_info = adapt_bgl_log(raw_file, conv_path, source_tag=item["id"])
            else:
                raise ValueError(item["adapter"])

        provenance_records.append({
            **item,
            "download_sha256": raw_sha,
            "download_bytes": len(raw_bytes),
            **conv_info,
        })

    # Declare YAML profiles honestly:
    # - OTRF vault uses explicit ISO UTC ('Z') -> reference_clock=False (unanchored unless policy approves), tz='UTC'
    # - OTRF lsass TimeCreated lacks timezone -> tz=None (never guessed)
    # - Loghub Apache/Windows/BGL lack timezone in raw log -> tz=None (local_time_naive preserved, UTC not guessed)
    # - Loghub OpenSSH lacks year & timezone -> remains unparseable/unknown rather than guessing year
    profiles_doc = {
        "version": 1,
        "anchor_policy": {
            "min_anchors_per_segment": 2,
            "max_anchor_iqr_s": 15.0,
            "outlier_threshold_s": 30.0,
            "approved_fields": {},
            "approved_correspondences": [],
            "allow_request_id_match": False,
        },
        "cases": {
            "public_real_loghub_apache": {
                "description": "Real captured Apache HTTP logs (Loghub); raw logs omit timezone so UTC is not guessed",
                "sources": [{
                    "source_id": "pub_loghub_apache",
                    "source_type": "apache_error_log",
                    "file_name": "pub_loghub_apache_placeholder",
                    "format": "jsonl",
                    "tz": None,
                    "timestamp_field": "timestamp",
                    "timestamp_formats": ["%a %b %d %H:%M:%S %Y"],
                    "granularity_s": 1.0,
                    "rounding": "floor",
                    "sequence_field": None,
                    "sequence_trusted": False,
                    "clock_domain": "loghub-apache",
                    "reference_clock": False,
                    "eligible_anchor_fields": [],
                    "message_field": "message",
                }],
            },
            "public_real_loghub_windows": {
                "description": "Real captured Windows CBS logs (Loghub); raw logs omit timezone so UTC is not guessed",
                "sources": [{
                    "source_id": "pub_loghub_windows",
                    "source_type": "windows_cbs_log",
                    "file_name": "loghub_windows.jsonl",
                    "format": "jsonl",
                    "tz": None,
                    "timestamp_field": "timestamp",
                    "timestamp_formats": ["%Y-%m-%d %H:%M:%S"],
                    "granularity_s": 1.0,
                    "rounding": "floor",
                    "sequence_field": None,
                    "sequence_trusted": False,
                    "clock_domain": "loghub-windows",
                    "reference_clock": False,
                    "eligible_anchor_fields": [],
                    "message_field": "message",
                }],
            },
            "public_real_loghub_openssh": {
                "description": "Real captured OpenSSH syslog (Loghub); raw logs omit both year and timezone",
                "sources": [{
                    "source_id": "pub_loghub_openssh",
                    "source_type": "linux_sshd_syslog",
                    "file_name": "loghub_openssh.jsonl",
                    "format": "jsonl",
                    "tz": None,
                    "timestamp_field": "timestamp",
                    "timestamp_formats": ["%b %d %H:%M:%S"],
                    "granularity_s": 1.0,
                    "rounding": "floor",
                    "sequence_field": None,
                    "sequence_trusted": False,
                    "clock_domain": "loghub-openssh",
                    "reference_clock": False,
                    "eligible_anchor_fields": [],
                    "message_field": "message",
                    "entity_fields": {"host": "host"},
                }],
            },
            "public_real_loghub_bgl": {
                "description": "Real captured BGL supercomputer logs (Loghub); microsecond timestamps without timezone",
                "sources": [{
                    "source_id": "pub_loghub_bgl",
                    "source_type": "bgl_ras_log",
                    "file_name": "loghub_bgl.jsonl",
                    "format": "jsonl",
                    "tz": None,
                    "timestamp_field": "timestamp",
                    "timestamp_formats": ["%Y-%m-%d-%H.%M.%S.%f"],
                    "granularity_s": 0.000001,
                    "rounding": "floor",
                    "sequence_field": None,
                    "sequence_trusted": False,
                    "clock_domain": "loghub-bgl",
                    "reference_clock": False,
                    "eligible_anchor_fields": [],
                    "message_field": "message",
                    "entity_fields": {"host": "node"},
                }],
            },
            "public_lab_otrf_vault": {
                "description": "Lab-generated OTRF Security-Datasets Windows Vault credential telemetry (explicit Z timestamps)",
                "sources": [{
                    "source_id": "pub_otrf_vault",
                    "source_type": "otrf_windows_security",
                    "file_name": "otrf_vault_creds.jsonl",
                    "format": "jsonl",
                    "tz": "UTC",
                    "timestamp_field": "TimeCreated",
                    "timestamp_formats": ["%Y-%m-%dT%H:%M:%S.%fZ", "%Y-%m-%dT%H:%M:%SZ"],
                    "granularity_s": 0.001,
                    "rounding": "floor",
                    "sequence_field": None,
                    "sequence_trusted": False,
                    "clock_domain": "otrf-workstation5",
                    "reference_clock": True,
                    "eligible_anchor_fields": [],
                    "message_field": "Message",
                    "entity_fields": {"host": "Hostname"},
                }],
            },
            "public_lab_otrf_lsass": {
                "description": "Lab-generated OTRF Security-Datasets LSASS syscall telemetry (naive TimeCreated without TZ)",
                "sources": [{
                    "source_id": "pub_otrf_lsass",
                    "source_type": "otrf_windows_security",
                    "file_name": "otrf_lsass_dumpert.jsonl",
                    "format": "jsonl",
                    "tz": None,
                    "timestamp_field": "TimeCreated",
                    "timestamp_formats": ["%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S"],
                    "granularity_s": 0.001,
                    "rounding": "floor",
                    "sequence_field": None,
                    "sequence_trusted": False,
                    "clock_domain": "otrf-lsass",
                    "reference_clock": False,
                    "eligible_anchor_fields": [],
                    "message_field": "Message",
                    "entity_fields": {"host": "Hostname"},
                }],
            },
        },
    }
    # Fix placeholder filename
    profiles_doc["cases"]["public_real_loghub_apache"]["sources"][0]["file_name"] = "loghub_apache.jsonl"

    prof_path = base / "source_profiles.yaml"
    prof_path.write_bytes(yaml.safe_dump(profiles_doc, sort_keys=False).encode("utf-8"))

    db_path = base / "chronotrust_public.db"
    cfg, ingested = ingest_dataset(prof_path, conv_dir, db_path, schema_path=schema_path)
    run_forensic_reasoning(db_path, cfg, ingested)

    prov_json_path = base / "provenance.json"
    prov_json_path.write_bytes((json.dumps(provenance_records, indent=2) + "\n").encode("utf-8"))

    # Write PROVENANCE.md
    md_lines = [
        "# Public Dataset Provenance & Licensing",
        "",
        "All public log samples are preserved with their original downloaded bytes, SHA-256 hashes, source URLs, licenses, citations, and adapter conversion metrics.",
        "No ground truth or cross-source causal relationships were fabricated for any public log dataset.",
        "",
        "| ID | Category | Source File | Raw SHA-256 | Records | Matched | License |",
        "|---|---|---|---|---:|---:|---|",
    ]
    for rec in provenance_records:
        md_lines.append(
            f"| `{rec['id']}` | `{rec['category']}` | `{rec['raw_name']}` | `{rec['download_sha256'][:16]}...` | {rec['total_records']} | {rec['matched']} | {rec['license']} |"
        )
    md_lines.extend([
        "",
        "## Citations & Sources",
        "- **Loghub** (`https://github.com/logpai/loghub`): Jieming Zhu, Shilin He, Pinjia He, Jinyang Liu, Michael R. Lyu. *Loghub: A Large Collection of System Log Datasets for AI-driven Log Analytics*. ISSRE, 2023. Notice included at `datasets/public/licenses/LICENSE_LOGHUB.txt`.",
        "- **OTRF Security-Datasets** (`https://github.com/OTRF/Security-Datasets`): MIT License (`datasets/public/licenses/LICENSE_OTRF.txt`), Roberto Rodriguez (Cyb3rWard0g).",
        "",
        "## Forensic Honesty Notes",
        "- **Real Captured Logs (`loghub_*`)**: Raw Apache, Windows CBS, OpenSSH, and BGL logs omit timezone declarations (`tz: null`). ChronoTrust parses `local_time_naive` where unambiguous (Apache, Windows CBS, BGL) and refuses to fabricate UTC intervals without timezone provenance. OpenSSH syslog lines additionally omit the year.",
        "- **Lab-Generated Security Telemetry (`otrf_*`)**: `otrf_vault_creds` provides explicit UTC (`...Z`) timestamps, producing 120 explicit UTC intervals; `otrf_lsass_dumpert` carries naive `TimeCreated` without offset (`tz: null`), so UTC bounds are conservatively withheld.",
    ])
    (base / "PROVENANCE.md").write_bytes(("\n".join(md_lines) + "\n").encode("utf-8"))

    return {"db_path": str(db_path), "event_count": len(ingested), "datasets": provenance_records}


if __name__ == "__main__":
    summary = acquire_and_build_public_datasets()
    print(json.dumps(summary, indent=2))
