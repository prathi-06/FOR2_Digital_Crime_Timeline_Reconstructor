# Public Dataset Provenance & Licensing

All public log samples are preserved with their original downloaded bytes, SHA-256 hashes, source URLs, licenses, citations, and adapter conversion metrics.
No ground truth or cross-source causal relationships were fabricated for any public log dataset.

| ID | Category | Source File | Raw SHA-256 | Records | Matched | License |
|---|---|---|---|---:|---:|---|
| `loghub_apache` | `real_captured_log` | `Apache_2k.log` | `c7efa3eb686e3a96...` | 2000 | 2000 | Loghub Research/Academic License (attribution & citation required) |
| `loghub_windows` | `real_captured_log` | `Windows_2k.log` | `372fb809464a6d60...` | 2000 | 2000 | Loghub Research/Academic License (attribution & citation required) |
| `loghub_openssh` | `real_captured_log` | `OpenSSH_2k.log` | `1e4912727fa88245...` | 2000 | 2000 | Loghub Research/Academic License (attribution & citation required) |
| `loghub_bgl` | `real_captured_log` | `BGL_2k.log` | `2a819ea540909db6...` | 2000 | 2000 | Loghub Research/Academic License (attribution & citation required) |
| `otrf_vault_creds` | `lab_generated_telemetry` | `psh_windows_vault_web_credentials.zip` | `09a374a4d4346540...` | 120 | 120 | MIT License |
| `otrf_lsass_dumpert` | `lab_generated_telemetry` | `cmd_lsass_memory_dumpert_syscalls.zip` | `a28dbf708685a80e...` | 118 | 118 | MIT License |

## Citations & Sources
- **Loghub** (`https://github.com/logpai/loghub`): Jieming Zhu, Shilin He, Pinjia He, Jinyang Liu, Michael R. Lyu. *Loghub: A Large Collection of System Log Datasets for AI-driven Log Analytics*. ISSRE, 2023. Notice included at `datasets/public/licenses/LICENSE_LOGHUB.txt`.
- **OTRF Security-Datasets** (`https://github.com/OTRF/Security-Datasets`): MIT License (`datasets/public/licenses/LICENSE_OTRF.txt`), Roberto Rodriguez (Cyb3rWard0g).

## RC1 verification

Four missing Loghub raw files were recovered from the recorded URLs and verified against the original download hashes. See benchmarks/public.json. The BGL adapter uses the local text field. It retains the separate epoch-like token in the original line. OTRF Vault is a declared reference-clock assumption. Its UTC suffix alone cannot validate clock accuracy.

## Forensic Honesty Notes
- **Real Captured Logs (`loghub_*`)**: Raw Apache, Windows CBS, OpenSSH, and BGL logs omit timezone declarations (`tz: null`). ChronoTrust parses `local_time_naive` where unambiguous (Apache, Windows CBS, BGL) and refuses to fabricate UTC intervals without timezone provenance. OpenSSH syslog lines additionally omit the year.
- **Lab-Generated Security Telemetry (`otrf_*`)**: `otrf_vault_creds` provides explicit UTC (`...Z`) timestamps, producing 120 explicit UTC intervals; `otrf_lsass_dumpert` carries naive `TimeCreated` without offset (`tz: null`), so UTC bounds are conservatively withheld.
