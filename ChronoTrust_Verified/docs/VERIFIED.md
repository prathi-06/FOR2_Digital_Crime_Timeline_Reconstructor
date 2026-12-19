# ChronoTrust | Clock fix verification

19 December 2026 · FOR02 · Supervised academic demo

## Which version to run

ChronoTrust_Verified is a separate build based on ChronoTrust_RC_UI_clockfix. The two original ZIPs were preserved. This build keeps the clock patch's ordering decisions in all six controlled runs. It also preserves gaps between incompatible time windows in the database, UI and evidence manifest.

If a record could have occurred at 10:00 or 11:00, it now has two separate intervals. The earlier patch stored one continuous interval spanning both times. That included 10:30 even when neither correction supported it. The event's outer limits still summarize its range, but event_intervals contains the separate alternatives. There is no single time estimate and no invented midpoint correction. The clock view distinguishes alternatives from established periods.

## Controlled comparison

The synthetic [EvidenceForge SOC Team Demo](https://github.com/ammaarquadri/EvidenceForge-Generated-Dataset/tree/d9ca0339114941c8d383c377ee528e3f54f444aa/soc-team-demo/data) supplied nine host logs and one Zeek sensor. Connections were matched without timestamps. Of 5,938 selected connections, 614 supplied calibration readings and 5,324 were withheld for scoring. A separate scorer compared predicted graph paths to sensor order. Network observation time is a proxy. These results do not establish physical event times in a real investigation.

All rows below use the same 11,365,784 cross-host pairs. Accuracy equals correct divided by eligible. Reversed and unresolved pairs both count against accuracy. Precision excludes unresolved pairs. The close subset contains 72,679 pairs separated by at most 60 seconds on the sensor. It is part of the full set.

| Condition | Ordinary sort accuracy | Original accuracy | Verified accuracy | Verified reversed | Verified unresolved |
|---|---:|---:|---:|---:|---:|
| Original readings | 99.9968% | 99.9660% | 99.9660% | 0 | 3,860 |
| Fixed clock differences | 98.5068% | 99.9660% | 99.9660% | 0 | 3,860 |
| Reversed fixed differences | 98.5149% | 99.9660% | 99.9660% | 0 | 3,860 |
| Clock jumps without sequence | 98.5527% | 98.3520% | 96.1098% | 0 | 442,150 |
| Same jumps with trusted sequence | 98.5527% | 99.9357% | 99.9357% | 0 | 7,306 |
| Fixed differences, no anchors or sequence | 98.5068% | 0% | 0% | 0 | 11,365,784 |

Each clock was shifted by a fixed one to five minutes in either direction. In the jump tests the shift reversed sign halfway through each host log. Trusted sequence was simulated from original per-host row positions before perturbation. This prior order is extra evidence. Never assume a real upload has this property.

### What changed without trusted sequence

| Set and version | Correct | Reversed | Unresolved | Accuracy |
|---|---:|---:|---:|---:|
| Full, original | 11,178,477 | 184,489 | 2,818 | 98.35% |
| Full, clockfix and Verified | 10,923,634 | 0 | 442,150 | 96.11% |
| Close, original | 43,880 | 28,177 | 622 | 60.38% |
| Close, clockfix and Verified | 20,084 | 0 | 52,595 | 27.63% |

The patch prevents wrong assertions here by leaving more pairs unresolved. It does not establish the order of every pair. On the same close pairs with trusted sequence and calibration, ChronoTrust scored 93.34% versus 50.27% for time sorting and 61.07% for one median correction per host. Without sequence, sorting had higher accuracy than the patched app. With no usable support, no assertions means precision is undefined.

## What was checked

- The uploaded archive had 368 files and 112 directory entries. ZIP integrity and the internal hashes passed. Its only production logic change relative to RC_UI was in trust/segments.py.
- All 128 tests passed on the uploaded version. Two of its six new tests failed against the original backend as expected. One older policy test was deliberately revised. The revised expectation is reasonable when each event has an approved observation, no trusted boundaries are invented and unresolved events lack a point estimate. The implementation fits a group correction to anchored events. It does not necessarily copy a sensor timestamp exactly.
- Two additional tests exposed the gap problem on the uploaded version. They check separate alternatives, source references, missing point estimates and export behavior with two or three offset groups. All 130 tests passed in the separate Verified build. The test runner reported a dependency deprecation warning.
- Predictions were rebuilt from identical evidence for RC_UI, the uploaded patch and Verified. The original six prediction hashes matched the earlier clock package. The control conditions and trusted-sequence run matched the original results. All order edges and event summaries matched between the patch and Verified. A second counter confirmed all full-set results. The separate scoring reference was made available to the scorer after prediction.
- All 5,324 unanchored events in the no-sequence jump run have two final alternatives each in Verified. The uploaded version had one broad interval each. Streamlit AppTest opened both rebuilt jump scenarios with six tabs and no app exceptions. Timesketch exports only representative times. Use the manifest for the other records. No live Timesketch server or Windows browser test was performed here.
- The engine still needs adequate independent observations. A second period with only one anchor can look like an outlier. Close offsets, gradual drift, invalid trust assumptions and changes after the last anchor can still give wrong results. Zero reversals in this benchmark is not a general guarantee.

## Packaged synthetic workloads

Four precomputed databases had retained the old case 10 decisions. They were refreshed for 500, 1,000, 5,000 and 10,000 events. The 100-event, original 68-event and public-log databases matched their replays. No input evidence, truth labels or schema were changed. All five synthetic scales were scored exhaustively. The in-app validation may sample larger workloads.

| Events | Eligible pairs | Correct | Reversed | Unresolved | Accuracy |
|---:|---:|---:|---:|---:|---:|
| 100 | 398 | 326 | 0 | 72 | 81.910% |
| 500 | 11,292 | 10,538 | 0 | 754 | 93.323% |
| 1,000 | 46,196 | 43,868 | 0 | 2,328 | 94.961% |
| 5,000 | 1,176,816 | 1,131,178 | 0 | 45,638 | 96.122% |
| 10,000 | 4,718,593 | 4,542,730 | 0 | 175,863 | 96.273% |

The 10,000-event workload comprises 12 synthetic cases. Historical audit figures describe older builds. For this version see benchmarks/verified_exact.json and benchmarks/verified_oracle.json. The clock comparisons use a different dataset and denominator.
