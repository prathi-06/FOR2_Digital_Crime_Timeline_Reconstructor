# ChronoTrust Expanded — Dataset Catalogue

ChronoTrust Expanded strictly separates **four evaluation categories** so synthetic benchmarks, lab-generated telemetry, real captured logs, and user-uploaded investigations are never conflated.

## 1. Original Benchmark (`data/`) — Unchanged V1/Final Baseline
- **Path**: `data/` (`chronotrust.db`, `ground_truth.json`, `source_profiles.yaml`, `cases/`)
- **Scale**: 68 events across 4 cases (`case_clean`, `case_offset_shift`, `case_contradictions`, `case_untrusted_seq`), 17 sources.
- **Purpose**: Preserved frozen baseline for regression verification against `ChronoTrust_Final`.

## 2. Expanded Synthetic Benchmarks (`datasets/synthetic/`)
Generated reproducibly from `gen/expanded_generator.py` (`seed=42`) before applying any clock distortions, missingness, or formatting errors.

- **Scales**:
  - `datasets/synthetic/scale_100/` (`100` events, `12` cases, `32` sources)
  - `datasets/synthetic/scale_500/` (`500` events, `12` cases, `32` sources)
  - `datasets/synthetic/scale_1000/` (`1,000` events, `12` cases, `32` sources)
  - `datasets/synthetic/scale_5000/` (`5,000` events, `12` cases, `32` sources)
  - `datasets/synthetic/scale_10000/` (`10,000` events, `12` cases, `32` sources)
- **12 Investigation Scenarios**:
  1. `case_01_unauth_access` — Unauthorized VPN + SSH + Windows 4616 clock reset
  2. `case_02_data_exfil` — Suspected data exfiltration with backward unlogged clock jump
  3. `case_03_insider_threat` — Insider privilege abuse with 3 unlogged clock shifts (`0 -> -1800 -> +3600`)
  4. `case_04_multi_device_shift` — Multi-device 4-timezone lateral movement with minute granularity
  5. `case_05_noisy_outliers` — Noisy anchors (~15% outlier spikes) + unapproved hints
  6. `case_06_missing_ts` — Consecutive missing timestamps + missing-timezone source
  7. `case_07_contradictions` — `sequence_inversion`, `impossible_order`, `order_cycle`, `timezone_mismatch`
  8. `case_08_dst_tz_ambiguity` — DST fall-back (`America/New_York`) & `MM/DD` vs `DD/MM` ambiguity
  9. `case_09_duplicates` — Simultaneous & duplicate event emissions
  10. `case_10_insufficient_anchors` — Insufficient & conflicting untrusted-sequence anchors
  11. `case_11_clean_control_a` — Clean reference-clock control case
  12. `case_12_clean_control_b` — Clean single-offset control case
- **8 Evidence Categories**: `windows_event` (CSV), `linux_auth` (JSONL), `web_proxy` (CSV), `app_db` (JSON), `email_msg` (JSON), `firewall_vpn` (CSV), `dns_log` (JSONL), `file_activity` (CSV).

## 3. Public Real Captured Logs (`datasets/public/`, Category: `real_captured_log`)
- **Source**: Loghub (`https://github.com/logpai/loghub`), license notice at `datasets/public/licenses/LICENSE_LOGHUB.txt`.
- **Samples**: `Apache_2k.log` (2,000 events), `Windows_2k.log` (2,000 events), `OpenSSH_2k.log` (2,000 events), `BGL_2k.log` (2,000 events).
- **Ground Truth**: **None** (never fabricated). Raw logs lack timezone declarations (`tz: null`); `OpenSSH_2k.log` also lacks year (`missing_year`).

## 4. Public Lab-Generated Security Telemetry (`datasets/public/`, Category: `lab_generated_telemetry`)
- **Source**: OTRF Security-Datasets (`https://github.com/OTRF/Security-Datasets`), MIT License at `datasets/public/licenses/LICENSE_OTRF.txt`.
- **Samples**: `psh_windows_vault_web_credentials` (120 events, explicit UTC `Z`), `cmd_lsass_memory_dumpert_syscalls` (118 events, naive `TimeCreated`, `tz: null`).
- **Ground Truth**: **None** (never fabricated).

## 5. Live Imported Investigations (`datasets/uploads/`)
- Isolated per-investigation directories created through the Streamlit **New Investigation** workflow (`ingest/live_import.py`).
- No `ground_truth.json` required; descriptive statistics are shown instead of accuracy metrics.
