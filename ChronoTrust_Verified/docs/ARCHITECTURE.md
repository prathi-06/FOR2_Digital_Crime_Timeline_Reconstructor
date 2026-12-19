# Architecture and algorithms

## Evidence flow

```mermaid
flowchart TD
  G["Synthetic generator"] --> S["Cases and profiles"]
  G --> T["Evaluation labels"]
  S --> I["Ingestion and hashing"]
  I --> N["Candidate normalization"]
  N --> A["Anchor validation"]
  A --> C["Clock segmentation"]
  C --> O["Order and contradictions"]
  O --> D["SQLite snapshot"]
  D --> U["Read-only workspace"]
  D --> P["Five ordering comparisons"]
  P --> E["Scoring"]
  T --> E
  E --> U
  U --> X["CSV, manifest and report"]
```

The primary replay entry point is `python -m eval.replay`. The parent stages cases and YAML in a temporary folder and invokes a fresh interpreter. The child imports one backend, initializes an empty SQLite database, runs ingestion and reasoning, and commits run metrics. It denies file opens containing the answer-key filename. The parent copies the result to a new path. The original `run_pipeline.py` also calls the synthetic generator. This extra step writes labels for later evaluation.

The workspace opens SQLite in URI read-only mode, enables query-only access and reads all tables in one transaction. It isolates cases by the source of each event and discards dangling and cross-case relations. The evaluation CLI refuses partial snapshots, inconsistent links, malformed intervals or unmatched event-ID sets. File locations in the sidebar refer to the host machine.

## Storage and uncertainty

The eight frozen tables are sources, events, event_intervals, anchors, clock_segments, flags, edges and run_metrics. The primary keys, enums, output paths and data semantics are in [the contract](../CONTRACT.md). Each event retains its source name, line or record index, raw text, raw timestamp, entity metadata and status. SHA-256 is calculated before parsing. File hashes are integrity references, not proof of a chain of custody. Check the actual bytes when reviewing a case.

Only configured timestamp formats and zones are used. A local wall time in a DST fold may have two UTC candidates. A nonexistent time or missing zone can prevent normalization. The raw view is a comparison of readings on local clocks. Only normalized and final views use UTC. The same local text can refer to different absolute times.

For granularity g, a floor reading t represents [t, t+g), a rounded reading represents [t−g/2, t+g/2), and the implementation models a ceiling reading as [t−g, t). The normalized rows precede clock correction. Final rows are authoritative. Summary columns describe only an envelope. Multiple alternatives are drawn individually and checked separately against labels. Where readings coincide, they are separated vertically without altering the horizontal time. A record without a final row remains unresolved in the final view even when it has a raw or normalized reading. Unresolved time and a conflict can coexist.

### Clock evidence

1. Gather allowed anchor fields and explicitly approved same-case correspondences to a reference source. Do not infer a clock link merely from a shared entity.
2. Point correction equals delay-adjusted trusted UTC minus normalized device UTC. Let the local normalized interval be [L0,L1), the reference interval [R0,R1), and allowed delay [d0,d1]. The conservative outer offsets are R0−d1−L1 and R1−d0−L0. Field precision follows the number of fractional digits. Correspondences use the reference interval.
3. A reference clock keeps its declared zero correction. A source without trusted sequence can receive one robust offset. For trusted sequence, split at declared time changes and fit each partition. Candidate clusters need the configured minimum of validated anchors. Two anchors use their full absolute disagreement. Larger groups reject distant offsets, require strict majority support and check spread against the configured limit.
4. If the whole fit fails, the dynamic program considers contiguous groups of anchors by trusted sequence. Boundary groups require inlier support and adjacent estimated offsets must differ beyond the configured spread. The objective penalizes both the number of segments and rejected anchors, with fewer segments and lower spread as tie breakers. Final also reconsiders a viable majority fit when a sustained rejected run may be a genuine shorter clock period. See [the audit](../AUDIT_REPORT.md).
5. Intersect accepted offset ranges. Use the fitted median clipped to the intersection for the representative correction. When the intersection is empty, the fallback half-width is the larger of maximum absolute residual and median anchor half-width. This fallback is empirical. It is not a deterministic error guarantee. For interval [a,b) and range [p,q], store [a+p,b+q). In an uncertain boundary gap, preserve both candidate shifts, with no single estimate.
6. Fit membership and rejected observations are recorded in segment evidence text. Consumers reconcile those anchor IDs with the anchor table. If the text is absent, the UI marks unassigned validated observations separately. One event can contribute multiple observations. A rejected observation does not invalidate every other observation from that event.

## Partial order

- Build each case separately. Only directed order edges are temporal. Shared session and request identifiers can create association edges. A request-response constraint additionally requires the declared roles.
- A precedes B on intervals alone only when every candidate upper endpoint of A is at or before every candidate lower endpoint of B. Half-open intervals allow touching endpoints. This universal comparison can use the latest end and earliest start without filling any gap. Touching candidates are not merged.
- The backend reduces the interval subgraph, joins sequence and role constraints, identifies incompatible request orders and cycles, and retains supporting reasons. Final bounds for missing times use transitive predecessors and successors. No midpoint is fabricated.
- For evaluation, quarantine conflicting events and members of impossible order or cycle flags. Block co-flagged inversion and timezone-mismatch pairs. Remove cyclic components and rebuild reachability. A recorded time change alone does not prove an ordering conflict. Interval boundary nodes allow efficient representation of all unambiguous precedences. The evaluator follows paths, ignoring associations and best_utc. If neither direction is established, abstain. An event without absolute bounds may still have independently supported relative order.
- Tests independently construct every admissible interval pair and compute transitive closure without the evaluator's graph implementation. Outcomes are checked against the complete set of eligible within-case comparisons. Full pairwise scoring and segmentation are designed for small synthetic investigations. They can become expensive on long logs.

## Evaluation definitions

Raw sort compares original supported strings lexicographically. A parsed local field can establish support for non-ISO formats and is never the raw sort key. UTC flat sort compares normalized UTC before correction. Global skew uses the median of policy-validated anchor offsets per source. It uses no fitted segment or outlier labels. The strict method abstains if the source lacks an anchor correction. The extra reference-preserving variant keeps declared reference clocks at zero correction. All sort methods abstain on absent or equal comparable keys. ChronoTrust uses the partial order above.

| Quantity | Computation |
| --- | --- |
| Eligible pairs | Unordered event pairs from one case, excluding tied true instants or ranks. True UTC supplies direction. |
| Pair accuracy | Correct / eligible. Abstentions earn no credit. |
| Ordering precision | Correct / asserted. |
| Ordering coverage | Asserted / eligible. |
| Flag precision and recall | Exact type plus unordered affected ID set. Deduplicate equal signatures. Divide matches by detections and by planted labels respectively. |
| Clean false flags | Distinct detected signatures touching a labeled clean record. |
| Clock error | Mean absolute difference in seconds of signed offsets, equally weighted by comparable labeled segment. Global methods use the source estimate. ChronoTrust requires a unique exact source and endpoint match. |
| Containment | Event counts once if its true time lies in any final candidate. Separate bounded, non-conflicting and total denominators are retained. |
| Width | End minus start in seconds for each individual final candidate. Never measure the gap between alternatives. |
| Throughput | Event count divided by observed elapsed seconds. Database pipeline runtime, isolated wall time and evaluation time are different measurements. |

Undefined ratios and inapplicable metrics are null. Ground truth is loaded only by scoring and audit code. The presentation layer never uses evaluation misses to change an event's disposition.

## Exports

The Timesketch CSV uses the nine frozen columns. A row needs a database representative in a final candidate, consistent envelope metadata, an eligible basis and a resolved, non-conflicting clock. The exported basis is estimated. The description records the original basis and UTC alternatives. The manifest accounts for each selected event and lists the inclusion or withholding reason. Conflict takes precedence over missing bounds when assigning one manifest reason. The report includes disputed evidence, absent and alternative intervals, segment reasons, anchors, flags and raw references. A validation run adds a clearly labeled database-wide comparison. Treat CSV contents as evidence text.

## Reproducing the comparison

Run the commands in the root README. The two baseline trees use separate isolated imports and the exact shared evidence, profiles and answer key. The comparison JSON includes SHA-256 fingerprints of the raw files, database files and canonical rows. Canonical table hashes preserve duplicates and ignore row iteration order. The seven compared tables exclude run_metrics because each run is independently timed and identified. The uploaded V2 snapshot and integrated snapshot have identical logical forensic rows on the provided dataset. The independent uneven-jump probe demonstrates why the code change matters.

## RC1 addendum

The order engine sorts comparable intervals by minimum start and binary-searches each latest end. It retains successors until a valid intervening witness can reach the suffix. A witness with blocked successors requires further checks. Safe topological passes collect the largest reachable lower bound and smallest reachable upper bound. Conflicting evidence cannot forward bounds. Observed constraints can still be visible in the inspector. The evaluator uses a time-cut graph and integer bitsets for descendants. Runtime and memory depend on case size and graph density.

A stable step requires two non-overlapping windows of at least two independent sequence positions, a local discontinuity, sufficient difference in medians, internally stable windows and valid segment fits. This check precedes acceptance of a single global fit. Larger anchor sets retain a pruned dynamic program for more difficult cases. It is heuristic. No continuous drift model is fitted.

Above 250,000 possible within-case pairs, the default evaluator selects up to 50,000 distinct eligible pairs by proportional randomized case quotas and eligible rank. The root audit explains the distinction between population and sampled counts. Use --exact to override sampling.

Live import stores source bytes in per-run folders. The source profile specifies mappings and explicit trust. Public acquisition retains original log files separately from their derived JSONL records. The database and UI reference the converted sources. Validation of bundled public data and live uploads is descriptive only.
