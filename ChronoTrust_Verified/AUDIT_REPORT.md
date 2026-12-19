# ChronoTrust Expanded · independent release audit

19 December 2026 · HACKDAY 2.0 · ForensicTech FOR02

**Decision — use RC1 for a supervised academic demonstration. Withhold Expanded as submitted.** The original live workflow could lose evidence under duplicate names and could fail at the transition into inspection. The proposed release also corrects missed clock periods, unsafe time-bound propagation and biased sampling. The packaged synthetic benchmarks have identical forensic outputs on both versions. Evidence outside those templates exposes limits that the headline scores hide.

**Scope and custody.** The untouched Expanded ZIP has SHA-256 `dc1f28374c04639fbc77bf38cfbfa9a9ba1b09bea06e2180bcff956f134660e6`. All 325 original file entries matched the extracted baseline byte for byte after the audit. Browser reproduction used a disposable copy. The preceding Final ZIP has SHA-256 `c5708acd7afbdd4cd7ce9a18c89aa0d993b114b873e4cf7698ff12f8aa09c831`. The contract and schema match Final. RC1 preserves the supplied synthetic files, answer keys, generator, shipped databases and all existing tests. The release includes a code diff and an internal hash manifest. The original upload stays separate.

## Findings that changed the release

| Priority | Reproduction and cause | RC1 action |
|---|---|---|
| Blocker | Two relay.csv uploads showed distinct preview hashes but both stored files contained the second payload. A filename-keyed dictionary replaced the first value. One-pass renaming could also collide with an existing prefixed filename. | Carry bytes alongside each preview, allocate unused case-insensitive names, create files exclusively and use distinct run directories. |
| Blocker | After writing SQLite, Streamlit raised a workspace_mode mutation error. A user could reasonably believe that reconstruction failed. | Apply the pending path and page before constructing the radio widget on the next run. |
| High | The approved-fields map was global by field name. Approval on one file could validate a second file's eligible but unapproved field. Widget decisions could follow a different upload at the same index. | Bind form state to name, payload hash and ordinal. Only approved fields enter that file's anchor profile. Reject inconsistent delay limits for a shared field. Unapproved live fields thus do not enter candidate counts. |
| High | A 24 s shift between two groups of 32 anchors vanished when a two-position rolling median changed by only 12 s twice, below the 15 s threshold. Short stable shifts inside the 30 s outlier limit could also pass a majority fit. | Check independent positions on both sides of a discontinuity before accepting the global fit. Require locally stable windows and acceptable clusters. Include non-overlapping median changes in candidate cuts. |
| High | A missing record inherited a lower bound through a conflicting middle record. The DP ignored the middle record's own time but forwarded its predecessor's time. | Isolate conflicting vertices during propagation. Retain observed sequence evidence for inspection. The scorer excludes conflicts from paths. |
| Conditional | With an excluded pair between otherwise comparable vertices, early termination using a blocked witness omitted an independent edge. This direct function input is unusual because the full engine ordinarily marks inversion endpoints conflicting. | Continue past a witness with excluded successors. Use early termination only when that witness can cover the suffix. |
| High | Raw case sizes set sample quotas before truth ties were excluded. Rounding and mandatory minima changed the sample size. Reversing input order changed seeded pairs. | Use exact eligible counts, canonical IDs, randomized proportional rounding and uniform unique ranks per case. Report populations and estimates separately. |
| High | A terminal ISO Z parsed as a strptime literal lost UTC semantics with an unknown profile zone. Correcting a non-reference source could also overwrite a timezone conflict. | Respect explicit Z, withhold conflicting evidence from anchor votes and correction, align preview and engine BOM handling and keep ceil/round representatives in half-open intervals on a microsecond grid. |

Other evidence safeguards reject malformed CSV widths, duplicate or blank keys, invalid JSON constants, empty objects without fields, duplicate trusted sequence numbers and reversed anchor delay bounds. Raw file hashes cover original bytes. CSV snippets normalize line separators and JSON arrays use reserialized one-based records. Live and public HTML reports use neutral evidence labels. Sampled reports identify their denominators. The evaluator stores descendant sets as packed bits to reduce memory. No AI or label lookup participates in reconstruction.

## Optimized order and bound checks

In verification/probes.py independent nested comparisons require every candidate end of A to be at or before every candidate start of B. Times are half-open. A missing interval supplies no interval comparison. A DFS over SQLite order edges checks every reachable direction and minimality of the pure interval graph. All records share a session, so using association as chronology would fail these checks.

Both versions passed 338,480 directed checks across 250 seeded cases, each in two shuffled orders. Inputs include exact touches, overlaps, holes, disjoint alternatives and missing data. A second oracle enumerated all trusted-sequence predecessors and successors and independently reproduced 3,721 missing time bounds. It uses the maximum predecessor lower bound and minimum successor upper bound, with both sides required. Forced impossible requests and cycles were detected. A conflict-barrier probe and blocked-witness probe separately failed on Expanded and passed on RC1. The broad randomized checks cover interval orders and sequence chains. They do not prove equivalence for every mixed graph.

Expanded recovered 2 of 7 constructed period patterns and RC1 recovered 7 of 7. Examples include 62+2, 2+62, 31+2+31 and 3+61+5 positions. In the 62+2 case the old single offset could still contain all 64 labels because of a wide residual envelope. Containment alone cannot establish correct segmentation. The cut search above 60 positions remains heuristic. No guarantee covers noisy transitions, single-anchor periods, correlated anchors or continuous drift.

## Generator integrity and generalization

Regenerating seed 42 reproduced all 34 input files at each of five scales, including profiles and labels. Changing the seed to 509713, 671311 or 190901 changed **at most one of the 32 evidence files** at a scale, the case 05 firewall data. At 100 events one of those seeds changed nothing. The only random draw in the generator controls anchor jitter. Scenarios, event IDs, relationships, offsets, labels, clock changes and clean controls remain fixed.

The prior development account describes edits after missed flags and a two-pair failure. There is no version-control history or intermediate generator snapshot in Expanded. Attribution to particular edits or intent cannot be established. The final code sets a nine-event minimum in case 07, with a stale unreachable branch that would drop the timezone example below nine. It forces anchors around changes, guarantees clean anchors in the noisy case, explicitly sets the two case 08 true times and records fixed affected IDs for the planted anomalies. The cycle is constructed from roles, missing times and a timed link. Some faults are simulated by overriding raw evidence. The generator formats reference times to whole seconds, discarding fractional parts. A 1.5 s delay becomes a 1 s reading while the correction uses the delay midpoint. This helps explain the recurring 0.5 s error.

These are curated regression workloads. Five flags repeat at each scale. Neither sample size nor an unseen seed makes them independent anomaly trials. Treat the author scores as in-template measurements. Review found no case-ID-specific decisions or hardcoded answer rows in ingestion or reasoning. For every scale, rebuilding with the key removed and with invalid contents under a file-open guard reproduced the seven forensic tables in each version. These tests cover the exercised Python paths. They cannot prove absence of every possible dependency.

Only one inherited test assertion changed from Final. A rejected outlier on an unsequenced source changed from single_source to conflicting. Quarantine is defensible when the clock period cannot be established. A rejected anchor may itself be wrong. This label warrants review and does not prove the underlying record false. The additional perfect-score tests on reused templates provide weak evidence of generalization. RC1 preserves the assertions.

### Independently generated stress results

Six fresh seeds produced irregular millisecond instants, randomized source names, IDs and fields, JSONL clocks with uneven periods, CSV sequence inversions and missing runs, multiline text and a separate JSON reference stream. The generator in verification/holdout.py shares no scenario code with Expanded. Each run was also repeated in shuffled and unshuffled order, and without and with an invalid truth file. The observations below pool six runs once per condition. A second condition changes the last eight unanchored readings on the same traces by 53 s. These are paired conditions on the same 836 events.

| Version and condition | Events | Eligible | Correct | Wrong | Abstain | Precision | Accuracy | Coverage | Exact segment matches |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Expanded, observed changes |836|58,008|52,093|0|5,915|100%|89.803%|89.803%|6/18|
| RC1, observed changes |836|58,008|56,126|0|1,882|100%|96.756%|96.756%|18/18|
| Expanded, hidden last change |836|58,008|51,892|201|5,915|99.614%|89.457%|89.803%|0/24|
| RC1, hidden last change |836|58,008|55,925|201|1,882|99.642%|96.409%|96.756%|12/24|

In both conditions Expanded matched 6 of 12 detections against 6 planted inversions, giving 50% precision and 100% recall. RC1 matched 6 of 6, giving 100% for each on that narrow label set. The unlogged step has no planted flag type. Both versions contained 830/836 times with observed shifts and 782/836 with the hidden shift. All comparable offsets had zero error here. Expanded has no comparable segment in the hidden condition. The apparent zero error excludes unmatched segments.

**Residual risk.** An offset extrapolated past its last anchor can be wrong, even with a stable sequence. No trigger exposed the last change to either engine. A forced split based on these labels would tailor the engine to the test. Treat unanchored tails as assumption-dependent. These are stress probes created during this audit and target the discovered failure modes. External validation remains open.

## Exact performance on the five packaged scales

An independent SQL implementation reads final candidates, creates all defensible pair edges, adds admissible order constraints, then applies event-only Warshall closure. It never uses best_utc to establish order. It computes separate baseline keys, validated-anchor medians, exact flag signatures, candidate widths and exact-boundary segment errors. All five methods agreed with the production evaluator for all scales, including both versions' default samples at 5,000 and 10,000. Pair identities were checked by digest. Staging, labels, user interface, downloads and evaluation are excluded from reconstruction timing. Reconstruction includes reading and hashing files, schema initialization, parsing, reasoning and commit. The table gives three-run medians from a warm Python 3.12 Linux process. Evaluation is a separate single wall-clock measurement over all methods with a loaded database and labels.

| Total / evaluated events | Largest case | Within-case pairs | Eligible scored exactly | Correct | Wrong | Abstained | Accuracy and coverage | RC1 reconstruction s | Events/s | Exact evaluation s |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
|100 / 100|13|410|398|326|0|72|81.910%|0.0585|1,710|0.0047|
|500 / 500|57|11,342|11,292|10,493|0|799|92.924%|0.0858|5,826|0.0382|
|1,000 / 1,000|115|46,292|46,196|43,678|0|2,518|94.549%|0.1373|7,284|0.1263|
|5,000 / 5,000|595|1,177,292|1,176,816|1,126,228|0|50,588|95.701%|0.5754|8,689|2.8046|
|10,000 / 10,000|1,195|4,719,542|4,718,593|4,522,830|0|195,763|95.851%|1.2370|8,084|11.0466|

Each packaged workload has 12 cases. Precision among asserted pairs is 100% at each scale. Accuracy and coverage coincide because there were no incorrect assertions here. Exact anomaly precision and recall are both 5/5 per scale with zero flags touching the labeled clean controls. Smaller workloads used no sampling. Expanded took 1.2505 s for the 10,000-event median reconstruction and 14.1293 s for exact evaluation. Small timing differences cannot support general speed claims. The supplied profiler's separate single-case 1,500-event workload also ran exhaustively. It yielded 1,124,250 correct pairs out of 1,124,250 with a trusted, complete sequential chain. Only one of its two offset segments matched exactly. It is an easy ordering case.

| Method at 10,000 | Correct | Wrong | Abstained | Precision | Accuracy | Coverage |
|---|---:|---:|---:|---:|---:|---:|
|Raw strings|2,959,904|1,540,055|218,634|65.776%|62.729%|95.367%|
|Flat UTC|4,032,283|416,786|269,524|90.632%|85.455%|94.288%|
|Global skew, strict|754,864|153,710|3,810,019|83.082%|15.998%|19.255%|
|Global skew, preserve references|4,117,075|332,071|269,447|92.536%|87.252%|94.290%|
|ChronoTrust|4,522,830|0|195,763|100%|95.851%|95.851%|

Pairs are unordered, within-case and exclude ties in either true time or rank. Accuracy divides correct by eligible, precision divides correct by asserted, and coverage divides asserted by eligible. Abstaining scores no success. An event without absolute bounds can still have independent sequence support. Contradictory endpoints are quarantined by the scorer. Association edges provide no order. Baseline anomaly detection is inapplicable. The strict global baseline abstains on reference sources without validated anchors, explaining its low coverage. Both global variants have 2,606.833 s mean absolute error across nine labeled segments at 10,000. On the seven shared segments the strict global error is 1,808.786 s and RC1 error is 0.500 s. Equal weighting per segment gives no extra weight to long periods.

### Intervals

| Events | Contained / bounded | Without bounds | Non-conflicting contained / bounded / all | Candidates | Min / median / mean / max width s | Offset MAE s and matched / labeled |
|---|---:|---:|---:|---:|---|---|
|100|90 / 92|8|86 / 86 / 89|96|1 / 1 / 4.979 / 61|0.5 on 9 / 9|
|500|468 / 470|30|464 / 464 / 481|491|1 / 1 / 5.487 / 61|0.5 on 7 / 9|
|1,000|941 / 943|57|937 / 937 / 971|974|1 / 1 / 5.513 / 61|0.5 on 7 / 9|
|5,000|4,725 / 4,727|273|4,721 / 4,721 / 4,891|4,838|1 / 1 / 5.590 / 61|0.5 on 7 / 9|
|10,000|9,455 / 9,457|543|9,451 / 9,451 / 9,791|9,668|1 / 1 / 5.599 / 61|0.5 on 7 / 9|

Containment tests the union of half-open final alternatives, once per event. Widths are per candidate. Two deliberately contradictory readings fall outside their labeled times at every scale. At 10,000, 340 non-conflicting events lack bounds. The two unmatched case 02 segments have uncertain boundaries. They contribute no skew error measurement. RC1 did not widen any interval in the distributed snapshots.

### Sampling audit

Expanded allocated quotas by possible pairs, rounded per case with a minimum of one, then rejected ties and duplicates with a retry cap. Pooled scoring ignored unequal inclusion probabilities. In a two-case test with 100 records per case and 90 tied in one, that case has 945 of 5,895 eligible pairs. At a target of 600, Expanded always drew 300 from it over 200 seeds. RC1 averaged 96.195 against the expected 96.183. It drew 96 or 97 per run.

RC1 counts eligible pairs with inclusion-exclusion for shared timestamps and ranks. A random common remainder rounds cumulative proportional quotas to exactly the target or the available population, whichever is smaller. Uniform distinct ranks within each case give each eligible pair the same marginal selection probability over seeds. This is a pair-weighted estimate. Large cases can therefore dominate. Precision is a ratio of sampled counts and can have finite-sample bias. Small cases can get zero samples. Per-case eligible counts in sampled method rows refer to the draw. Full populations are separately reported. The same sampled pairs are reused across methods. No performance confidence intervals are claimed.

| Edition | Total / labeled | Events in draw | Eligible population | Draw | Correct | Sample coverage | Exact coverage | Evaluation s |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
|Expanded|5,000 / 5,000|5,000|1,176,816|50,000|47,858|95.716%|95.701%|0.916|
|RC1|5,000 / 5,000|5,000|1,176,816|50,000|47,831|95.662%|95.701%|0.379|
|Expanded|10,000 / 10,000|9,984|4,718,593|49,999|47,956|95.914%|95.851%|3.769|
|RC1|10,000 / 10,000|9,983|4,718,593|50,000|47,920|95.840%|95.851%|0.614|

Seed 42 repeated exactly in a fixed order for both. Reversing record order changed the baseline sample and preserved the RC1 sample. All-event anomaly, containment and skew calculations remain exhaustive even when ordering is sampled. See the accompanying CSV for the remaining methods and both versions. Empty entries mean not applicable or undefined. Widths are in seconds. Rates are fractions in the CSV.

## Public evidence

Four Loghub raw logs were missing from Expanded despite its preservation claim. The candidate restores their exact bytes. All six upstream downloads and two notices were fetched independently and compared byte for byte. SHA-256 matched the recorded downloads, OTRF ZIP members and derived files. Verification checked line or object content, original record number, message, timestamp, precision, converted record and database source hash. No replacement decoding was needed. The distribution includes the [Loghub repository](https://github.com/logpai/loghub) notice for research or academic use and the [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets) MIT notice. Retain notices and required citations. See datasets/public/PROVENANCE.md and benchmarks/public.json. These hashes establish correspondence to retrieved snapshots. They do not authenticate the original collection process.

| Source | Ingested / available | Parsed full local time | UTC / unresolved | Recorded precision |
|---|---:|---:|---:|---|
|Apache|2,000 / 2,000|2,000|0 / 2,000|seconds|
|Windows CBS|2,000 / 2,000|2,000|0 / 2,000|seconds|
|OpenSSH|2,000 / 2,000|0|0 / 2,000|seconds, missing year|
|BGL|2,000 / 2,000|2,000|0 / 2,000|microseconds|
|OTRF Vault|120 / 120|120|120 / 0|milliseconds|
|OTRF Dumpert|118 / 118|118|0 / 118|milliseconds|

8,238/8,238 ingested. All timestamp strings were retained. Full date and clock parsing succeeded for 6,238/8,238 (75.72%). 120/8,238 (1.46%) have absolute bounds under the supplied profiles. OpenSSH receives no invented year. The selected BGL local field lacks a zone. A separate epoch-like token differs from its wall reading interpreted as UTC by −25,200 s on 1,522 records and −28,800 s on 478. It remains in the raw record. Its meaning has not been independently established. The Vault profile explicitly trusts that clock. A Z suffix establishes a time standard. Device accuracy requires separate support. The UI displays hashes of converted JSONL. Use the provenance mapping for original files. No independent public ordering, clock or anomaly labels exist here. No public accuracy was calculated.

## Live demonstration and verification

The unchanged baseline passed 97 tests despite the browser blockers. RC1 passed all 119 tests, including the inherited 97 without changes. A Chromium session used the actual Streamlit file picker. It rejected malformed JSON, then accepted two distinct same-name CSVs, one JSON array and one JSONL file. A fresh case name and marker were checked against the new SQLite output. The resulting 311 events had two conflicting and three untrusted records. The browser exercised the 250-event chart cap, second pages of plotted data and evidence, the clock and contradiction views and descriptive validation. The chart is capped. Its record table is paginated. Each original upload hash matched disk and SQLite. Download checks found 306 eligible estimated times, 311 manifest IDs and an escaped HTML report with the case and inversion. No Timesketch server import was tested.

A second run with the same case name contained only the new event. A third run with two same-name anchor fields corrected only the explicitly approved source. The public shortcut opened without a score. QA used Linux Chromium and Streamlit 1.68.0. Windows and other browser engines were not tested. Shared access requires additional controls.

### Reproduction record

- README.md contains demo steps and commands. verification/ contains the independent checks. benchmarks/ contains JSON, CSV and browser results. The seven logical fingerprints exclude run_metrics, which changes across runs. The original shipped databases retain their author's timings.
- Run the standard checks offline from the extracted project. The reconstruction verifier starts fresh databases from the raw case files or converted public inputs. The public verifier traces those inputs to originals. The generator verifier exercises the answer-key guard.
- To audit the preserved baseline again, extract it separately and run the release's verification scripts by absolute path with the baseline root as working directory and PYTHONPATH pointing to that root. Use a separate output file. The baseline lacks the four restored raw logs. The scripts that verify the original download chain run from RC1.
- A 10,000-event collection across 12 cases does not establish single-case capacity at that size. Dense interval antichains with dense covers, many shared IDs, highly variable anchor runs and transitive reachability can still require quadratic storage or work. Empirical offset envelopes are assumption-dependent. Continuous drift, forged anchor provenance, arbitrary malformed encodings and production chain-of-custody requirements remain outside this prototype.
