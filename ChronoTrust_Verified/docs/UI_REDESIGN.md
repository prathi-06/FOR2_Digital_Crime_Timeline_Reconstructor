# RC1 UI redesign

This separate presentation release is built from the audited ChronoTrust_RC.zip. It deliberately does not include the optional FOR04 detector or change the forensic reasoning algorithm.

## Summary

- Original, near-black navy layout with violet selection, electric blue data marks, muted slate panels, amber time uncertainty and red contradictions.
- New default Overview tab with selected-case/source KPIs, a bounded evidence preview, actual stored flags, source-count bars and recent bounded records. It does not claim a total order, fabricate precision, or turn anomalies into criminal conclusions.
- Existing Timeline, Evidence, Clocks, Contradictions and Validation tabs, live imports and three report downloads are retained.
- Synthetic benchmark selector in Database connection (100/500/1,000/5,000/10,000).
- Explicit warning on anchor extrapolation and unsupported continuous drift; no backend logic changed. The RC1 hidden-clock-change limitation remains.

## File scope

Modified: app.py, .streamlit/config.toml, export/timeline.py (palette only), README.md, tests/ui/test_views.py (intentional overview navigation expectation), verification/browser.py (select Timeline after live import because Overview is now default).

Added: ui/__init__.py, ui/overview.py, ui/styles.css, tests/ui/test_overview_redesign.py, docs/UI_REDESIGN.md.

The archive hash manifest is regenerated for this release. The original audit and benchmark artifacts are retained as RC1 evidence and are not new performance claims.

## Validation

- Python 3.12 / Streamlit 1.68.0 / Plotly 6.9.0 / NetworkX 3.7.
- 122 automated tests passed; the original UI tab-count assertions were updated from five to six and three focused overview regression tests were added.
- Chromium: Overview displayed dynamic data, Timeline/Evidence/Clocks/Validation navigation and benchmark shortcut worked, no Streamlit exceptions, and no document horizontal overflow at 1440, 1280, or 1024 px viewports.
- Backend, schema, evaluator, database snapshots, datasets and original reports are checked byte-for-byte against the input RC1 archive at packaging time.
- The inherited browser harness was also rerun in a disposable copy: malformed input rejection, duplicate filenames, live reconstruction, chart/table pagination, evidence/clock/contradiction views, descriptive validation, Timesketch/HTML/manifest downloads, separate investigations, file-specific anchor approval and the public evidence shortcut passed.
