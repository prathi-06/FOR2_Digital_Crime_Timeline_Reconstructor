# Independent integration audit

## Decision for the demonstration

Use the integrated backend. On the supplied 68 events, the integrated version preserves V2's improvements in interval containment. It gives up one V1 ordering assertion where uncertainty makes the direction ambiguous. On an additional test with an uneven clock jump, the integrated copy recovered both periods while the original V2 missed the shorter one. Continuous drift remains unsupported.

## Reproducibility

The supplied V1 and V2 raw files, profiles, answer key, schema, contract and generator were byte-identical. The baseline directories contain the respective original executable source and database. All 17 evidence hashes and 68 CSV line or JSON object references matched. All eight tables passed the SQLite schema comparison and integrity check.

We measured the same four cases with the same evaluation code. A separate implementation in tests/ui/test_backend_integration.py uses all candidate combinations, set-based Warshall reachability, truth rank checks, independent anchor medians and exact anomaly signatures. We ran its ordering, skew and independence checks against both original databases as well as Final. The integrated suite also verifies widths and containment directly from SQL.

Five clean replays for each of three versions regenerated all seven evidence and reasoning tables. Their sorted row hashes matched the respective saved databases in every run. Volatile run IDs and timings were excluded. Each child process imported its own backend after installing a hook that rejects attempts to open the ground-truth file. Runs alternated between absent and deliberately invalid decoy keys. The original evidence and YAML were the only dataset inputs copied to each fresh working directory. The engine has no answer-key argument. The generator produces synthetic labels, and the evaluation stage reads them separately. The checks show no answer-key dependency in the exercised reconstruction paths. They do not prove isolation against arbitrary new code. Reference clocks, selected correspondences and synthetic scenario descriptions are curated inputs, which limits generalization.

## Ordering

All rows use 599 eligible pairs. The first four baseline rows were identical across versions. There were no truth ties. Rates are rounded to two decimals.

| Method | Correct | Incorrect | Abstained | Accuracy | Precision | Coverage |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Raw string sort | 278 | 250 | 71 | 46.41% | 52.65% | 88.15% |
| UTC flat sort | 405 | 115 | 79 | 67.61% | 77.88% | 86.81% |
| Global skew, strict | 77 | 48 | 474 | 12.85% | 61.60% | 20.87% |
| Global skew, preserve references | 391 | 114 | 94 | 65.28% | 77.43% | 84.31% |
| ChronoTrust V1 | 437 | 0 | 162 | 72.95% | 100% | 72.95% |
| ChronoTrust V2 | 436 | 0 | 163 | 72.79% | 100% | 72.79% |
| ChronoTrust Final | 436 | 0 | 163 | 72.79% | 100% | 72.79% |

Precision of 100% applies only to asserted pairs. The 163 abstentions remain in the accuracy denominator. Final asserted 120/120 clean pairs, 252/253 offset-shift pairs, 36/190 contradiction pairs and 28/36 untrusted-sequence pairs. Accuracy on the contradictions case alone was 18.95%. The small synthetic sample cannot establish general superiority.

**Correction to the supplied V2 report.** With consistent conflict filtering V1 has 437 correct assertions, not 447. V2 has 436, not 437. The only lost pair was ev_off_win_001 versus ev_off_app_001 on June 16, 2026. The Windows interval changed from [09:00:13.5, 09:00:14.5) to [09:00:12, 09:00:16) UTC. The application record spans [09:00:15, 09:00:16). These now overlap and there is no independent path establishing their direction. Abstention is warranted.

## Containment and widths

Containment counts events where the labeled instant falls inside at least one final half-open interval. There are 62 events with bounds and 6 without. Of 59 non-conflicting events, 56 have bounds and 3 do not. Nine events are conflicting. The two disjoint records each contribute two widths, making 64 individual candidates. Gaps between candidates are never measured as uncertainty width.

| Version | Contained / with bounds | Non-conflicting / with bounds | Non-conflicting / all | Min (s) | Median (s) | Mean (s) | Max (s) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| V1 | 54/62 (87.10%) | 50/56 (89.29%) | 50/59 (84.75%) | 1 | 1 | 3.78125 | 61 |
| V2 | 60/62 (96.77%) | 56/56 (100%) | 56/59 (94.92%) | 1 | 1 | 5.546875 | 66 |
| Final | 60/62 (96.77%) | 56/56 (100%) | 56/59 (94.92%) | 1 | 1 | 5.546875 | 66 |

Using all events as the denominator gives 54/68 for V1 and 60/68 for V2 and Final. The remaining two interval misses are disputed records ev_con_mail_001 and ev_con_app_002. The six newly contained Windows records are ev_off_win_009 through ev_off_win_014.

### Was the widening defensible?

The independent calculation in eval/uncertainty.py uses raw anchor readings, declared delay ranges, local intervals and reference precision without reading the answer key. For each fitted segment, the independently recomputed intersection was nonempty. The verifier checked 28 corrected candidates against their calculated endpoints, 35 unchanged reference candidates and one transitive bound. No empirical fallback was used on these five fitted segments.

| Source and sequence | Inliers | Offset range (s) | Final candidate width (s) |
| --- | ---: | ---: | ---: |
| src_off_win 1–8 | 6 | −10814 to −10811 | 4 |
| src_off_win 9–14 | 3 | 28 to 31 | 4 |
| src_con_win 1–5 | 3 | −3 to 2 | 6 |
| src_con_win 4–9 | 3 | −3603 to −3598 | 6 |
| src_ut_proxy, all | 4 | −602 to −598 | 5 |

For example, the later Windows segment has a one-second local interval and a three-second range of permissible corrections. Its four-second width follows from those inputs. The longest interval is the missing record bounded by its neighbors, with no point estimate. These are conservative outer bounds under the stated clock, precision, rounding and delay assumptions. They can include times that joint constraints would rule out. Wider intervals buy containment at the measurable cost of one ordering assertion. They are not probability intervals or proof of calibration on other datasets.

## Skew and flags

Of 22 candidate anchor observations, 20 passed policy, two failed policy, 19 were fitted and one validated observation was excluded by the fit. The outlier ev_off_win_006 has a 420 s residual. There are 18 distinct validated events. Anchor membership is read from segment evidence by anchor ID. V1 lacks explicit fit membership, so the application leaves those counts unavailable.

Global skew medians were −10811.5 s, −1800.5 s and −600 s for src_off_win, src_con_win and src_ut_proxy. Both global variants have a mean absolute error of 2,888.4 s across five truth segments. No other source has validated offsets, which severely limits the strict variant. The reference-preserving variant keeps explicitly declared reference clocks at zero. Raw and UTC-flat sort estimate no correction.

For each ChronoTrust version, mean absolute error was 0.333 s over three exact boundary matches. On those **same three segments**, both global variants had 3,614.0 s mean absolute error. src_con_win estimated sequences 1–5 and 4–9 against labeled 1–4 and 5–9. Neither overlapping estimate is scored as an exact boundary match. This prevents choosing a favorable offset after seeing truth. The comparison does not establish accurate boundary localization.

All three versions matched all five planted flag signatures with five detections, for 100% precision and recall. There were zero flags touching the 16 clean records. Each anomaly type occurs once. The sorting methods have no anomaly detector.

## Measured runtime

Five fresh processes per variant ran in rotated order on this Linux Python 3.12 environment. Medians are shown below. The pipeline timer runs from profile ingestion through the reasoning commit. Full elapsed time also includes temporary input staging, process launch, imports, run-metric persistence, output copying and cleanup. Both measures start with existing evidence. They exclude dataset generation, evaluation, the browser and network setup.

| Version | Pipeline seconds | Pipeline events/s | Full seconds | Full events/s |
| --- | ---: | ---: | ---: | ---: |
| V1 | 0.04909 | 1,385.28 | 0.25430 | 267.40 |
| V2 | 0.05036 | 1,350.19 | 0.26166 | 259.88 |
| Final | 0.05030 | 1,351.96 | 0.28234 | 240.84 |

The bundled Final database records its own separate 0.06437 s reconstruction. V1 and V2 retain the producer's original run rows. The UI reports those rows and separately times in-memory scoring. Machine conditions and small input size dominate the measurements. No speedup is claimed. Full runs and fingerprints are in benchmarks/comparison.json.

## Fresh scenarios and limitations

Independent inputs use new times, offsets, event IDs and a Berlin DST fold. The tests create temporary CSV files and profiles. Expected labels stay outside the engine. The same harness ran against original V2 and Final.

| Probe | Original V2 | Integrated Final |
| --- | --- | --- |
| Backward jump, four anchors per side | 8/8 contained | 8/8 contained |
| Four unlogged periods with three anchors each | 12/12, four offsets recovered | Same |
| Uneven backward jump, six anchors then three | 6/9, false inversion | 9/9, two segments, no false flag |
| 1 ms source and reference, fixed 17 ms delay | 5/5 in 3 ms intervals | Same |
| Berlin fall-back, two wall readings | Two alternatives per reading, no representative | Same |
| Three consecutive missing timestamps | Three 173 s bounds, no midpoint | Same |
| Quoted multiline CSV | Correct physical start lines 2 and 4 | Same |
| Randomized IDs and five shuffled input orders | Same remapped outcomes | Same |
| Strong linear drift, untrusted sequence | Abstained | Abstained |
| Slow linear drift, untrusted sequence | Fitted one constant correction | Same |

**Integration change.** Original V2 accepted a majority cluster before evaluating a credible shorter run of rejected anchors. The six-plus-three example lost an offset change from +23 to +4133 s. Final considers the existing dynamic program when at least two successive independent anchor positions, and at least the configured minimum, are wholly rejected. It adopts a valid partition only when segment count plus rejection count is no worse than the single fit. An isolated outlier alone cannot trigger this reconsideration. Additional tests cover 8+2, 2+7 and 5+3+6 records. Only trust/segments.py changed in the integrated backend. Original copies remain in baseline/. The fix is a heuristic, and correlated bad anchors can still look like a real clock change.

**Limits.** Continuous drift is unsupported. Slow drift can pass the constant-offset checks and produce a misleading fit. Empty intersections elsewhere can use an empirical envelope without a deterministic guarantee. A naive local reading in a misconfigured zone can resemble skew. The multiline CSV parser retains logical text and starting lines but normalizes embedded line endings. JSON array records are reserialized. File hashes refer to original bytes. Distinct order constraints can remain redundant after graph merging. A trusted-sequence edge can still touch a conflicting event, which the scorer quarantines. The Timesketch CSV was checked against the supplied schema and downloaded in Chromium. Live ingestion into a Timesketch server was not tested.
