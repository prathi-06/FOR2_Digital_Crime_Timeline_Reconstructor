# ChronoTrust | Verified clock fix

**Current release** · See [verification results and limitations](docs/VERIFIED.md). The audit report and earlier redesign notes are historical. The current code stores separate candidate intervals when clock corrections disagree and a sequence is unavailable.

HACKDAY 2.0 · ForensicTech · FOR02 Digital Crime Timeline Reconstructor

An analyst can compare scattered CSV, JSON and JSONL records even when clocks disagree. ChronoTrust keeps every defensible time window, uses approved time anchors and independent ordering constraints, and shows the record behind each finding. Conclusions depend on source policies. Use this local prototype for academic demonstrations with synthetic uploads and the included research logs.

Read [the audit and release decision](AUDIT_REPORT.md), [metric definitions and architecture](docs/ARCHITECTURE.md) and [public provenance](datasets/public/PROVENANCE.md). The frozen SQLite schema and contract are unchanged. All demo databases are included.

## Dashboard

![ChronoTrust Overview showing clock corrections, investigation findings and evidence sources](docs/ChronoTrust_Dashboard.png)

This screenshot shows the running app with the synthetic unauthorized-access case. It includes 1,100 events from Windows, SSH and VPN logs. The Overview flags a clock change and shows which event times were corrected.

To reproduce this view, open **Database connection**, use `datasets/synthetic/scale_10000/chronotrust.db` and select `case_01_unauth_access` under **Case**.

## Run on Windows

Extract the archive first. Open PowerShell in the folder containing app.py. Python 3.12 is the tested version. Use Python 3.11 or newer.

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m streamlit run app.py --server.address 127.0.0.1
```

On Linux or macOS run the following in the same project folder.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m streamlit run app.py --server.address 127.0.0.1
```

Use the local address Streamlit prints. Installation needs a package index. The demonstration runs offline after installation. Commands below assume the virtual environment is active. On Windows the same commands work with `.\.venv\Scripts\python.exe` in place of `python`. The observed Linux dependency versions are in docs/tested-environment.txt.

## Redesigned investigation interface

The default **Overview** presents dynamic counts, evidence windows, source distributions and existing forensic findings for the selected case and sources. Its preview is sorted by candidate start, not a claimed total order; the full Timeline and Evidence panels retain uncertainty and original record links. The other five investigation tabs and the upload/download paths are retained. The navy, violet and blue theme is applied to Streamlit and the timeline, with amber for uncertainty and red for disputes.

Select **Database connection → Synthetic benchmark → Open selected benchmark** to load any of the bundled 100–10,000-event datasets without typing a path. The **Validation** workflow is unchanged and identifies sampled results when applicable. The clock page explicitly discloses that anchor extrapolation is assumption-dependent. No FOR04 suspicious-activity detector is included.

The [UI redesign notes](docs/UI_REDESIGN.md) cover the earlier presentation release. See [current changes](docs/VERIFIED.md) for the later clock handling and database updates.

## Five-minute demonstration

1. The default investigation contains the original 68 synthetic events. Under **Database connection**, choose **1,000 events** and click **Open selected benchmark**. Alternatively paste the database path into **SQLite path**. CHRONOTRUST_DB can set the initial path.
2. Select **case_02_data_exfil**. Compare the recorded, normalized and final views. Inspect the uncertain gap in **Clocks**. Use **case_08_dst_tz_ambiguity** to show separated candidates. Never treat the gap as possible time.
3. In **case_07_contradictions** open a flag and inspect both raw records and their references. A conflict warrants investigation. It cannot establish deliberate manipulation. In **Validation**, select **Run evaluation** for the whole database. On the large scales the UI reports sampled ordering estimates.
4. Choose **New Investigation**. Upload the three files in `samples/live/` together. Keep the automatic time and message fields. Only for `reader.csv`, select **seq** as the optional sequence field and enable reference clock and sequence trust. This source is declared reliable for the exercise. Keep both other sources untrusted. The Z suffix declares UTC. Leave the timezone unknown. Run reconstruction. Expect six records, one sequence inversion, two untrusted records and two CSV-eligible estimates. The two disputed readings remain available for review.
5. Download the Timesketch CSV, HTML report and disposition manifest. The manifest covers every selected record. Open CSVs as text, with spreadsheet formula evaluation disabled. The Timesketch file uses representative estimates and omits unresolved, disputed and interval-only events. Choose **Public logs DB** to demonstrate timezone abstention and descriptive statistics without an answer key.

## Live evidence policy

Use UTF-8 with a CSV header, a JSON array of objects, or one object per JSONL line. Maximum 25 MiB per file. Confirm all field selections and use a custom Python strptime format if necessary. Specify source precision, rounding and timezone only with support. A zone specifies how to read a clock. A reference declaration asserts that its readings are reliable. Enable sequence ordering only for unique, monotonic integer identifiers. Confirm the semantics of request IDs and roles before mapping them. Only approve independent timestamp fields with justified delay limits. A fitted correction can extend beyond the last anchor. A hidden later jump may produce wrong orders.

Uploaded bytes, profiles and databases persist under `datasets/uploads/`, in a separate directory per run. The generated directory name appears in **Database connection**. Failed runs can leave partial local folders. Keep this app on a trusted local machine. Separate folders prevent accidental mixing and provide no access control. The path selectors read server-local files. Do not deploy as a shared upload service. The 25 MiB input limit cannot bound graph size, JSON memory or report size. Avoid large groups with a shared request ID.

## Reproduce the audit

Run from the project folder. The verifier creates temporary databases. It leaves the bundled snapshots intact. JSON output contains actual measured timings for the current host. The exact evaluation can take longer than the UI sample.

```bash
python -m pytest -q
python -m eval.evaluate --db datasets/synthetic/scale_10000/chronotrust.db --truth datasets/synthetic/scale_10000/ground_truth.json --exact
python -m verification.rebuild rerun.json
python -m verification.sampled rerun.json
python -m verification.probes probes.json
python -m verification.holdout
python -m verification.generator
python -m verification.public
python -m verification.single
python -m verification.oracle
python -m verification.summary
```

The oracle independently scores the supplied databases against benchmarks/verified_exact.json and refreshes benchmarks/verified_oracle.json. The summary streams CSV for the archived runs. For upstream byte checks use `python -m verification.public --online`. The upstream branches may change. No download is needed for offline verification. For optional browser QA use a disposable extraction, install Playwright separately with `python -m pip install playwright` and `python -m playwright install chromium`, start the local app on port 8518, then run `python verification/browser.py` in a second terminal. CT_CHROMIUM optionally selects a local Chromium executable. The browser test creates synthetic investigations.

The historic V1 and V2 implementations are under baseline/. Their comparison and the 68-event audit are historical. Expanded-era CHANGELOG.md, benchmarks/SCALE_PROFILE.md and scale_profile.json record the author's earlier run. Use benchmarks/ChronoTrust_Benchmarks.csv and the current audit for RC measurements. The original generation and profiling entry points can overwrite their output files. Use a disposable copy when running those.

## Research basis

The prototype draws on the following work. It uses deterministic Python, SQLite, NetworkX, NumPy, pandas, PyYAML, zoneinfo, Streamlit and Plotly. It makes no claim of novel algorithms, forensic certification or real-world accuracy.

- Hornung et al., [A Formal Model for Forensically Sound Timestamp Normalization](https://doi.org/10.4230/OASIcs.TIME.2026.10).
- Dreier et al., [Beyond timestamps](https://doi.org/10.1016/j.fsidi.2024.301755).
- Vanini et al., [Was the clock correct?](https://doi.org/10.1016/j.fsidi.2024.301759).

The included public records have separate upstream terms. Keep both notices under datasets/public/licenses/ and the citations in PROVENANCE.md with the data. Loghub is supplied for research or academic work.
