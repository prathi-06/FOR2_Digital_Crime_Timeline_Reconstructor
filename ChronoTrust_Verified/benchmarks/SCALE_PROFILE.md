# ChronoTrust Expanded — Scalability & Benchmark Profile

All timings measured on local hardware without `tracemalloc` overhead; peak memory measured in an isolated second pass.
Exhaustive exact pairwise evaluation is used up to 250,000 pairs; larger workloads use stratified seeded sampling (`seed=42`, `sample_size=50,000`) and disclose this explicitly.

| Dataset | Events | Cases (Max Case) | Ingest+Norm (s) | Clock Corr (s) | Partial Order (s) | Total Recon (s) | Throughput (ev/s) | Eval (s) | Mode | Peak Mem (MB) | DB Size (KB) | Prec | Cov | Contained |
|---|---:|---|---:|---:|---:|---:|---:|---:|---|---:|---:|---:|---:|---|
| `orig_68` | 68 | 4 (23) | 1.475 | 0.078 | 0.006 | 1.559 | 43.6 | 0.020 | exact | 0.58 | 180.0 | 100.00% | 72.79% | 56/56 |
| `scale_100` | 100 | 12 (13) | 2.653 | 0.015 | 0.004 | 2.673 | 37.4 | 0.006 | exact | 1.13 | 312.0 | 100.00% | 81.91% | 86/86 |
| `scale_500` | 500 | 12 (57) | 0.251 | 0.034 | 0.022 | 0.308 | 1,625.7 | 0.079 | exact | 2.77 | 1,108.0 | 100.00% | 92.92% | 464/464 |
| `scale_1000` | 1,000 | 12 (115) | 0.265 | 0.058 | 0.064 | 0.387 | 2,585.0 | 0.221 | exact | 5.68 | 2,080.0 | 100.00% | 94.55% | 937/937 |
| `scale_5000` | 5,000 | 12 (595) | 0.687 | 0.292 | 0.250 | 1.229 | 4,068.7 | 1.320 | sampled | 30.29 | 9,772.0 | 100.00% | 95.72% | 4721/4721 |
| `scale_10000` | 10,000 | 12 (1195) | 1.171 | 0.541 | 0.507 | 2.219 | 4,505.8 | 5.526 | sampled | 56.35 | 19,368.0 | 100.00% | 95.91% | 9451/9451 |
| `single_case_1500` | 1,500 | 1 (1500) | 0.284 | 0.133 | 0.067 | 0.485 | 3,095.5 | 0.727 | sampled | 9.90 | 1,320.0 | 100.00% | 100.00% | 1500/1500 |
