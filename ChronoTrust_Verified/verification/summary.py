"""Flatten archived benchmark evidence. All rates are fractions. Null metrics stay empty."""

import csv, json, sys
from pathlib import Path
from statistics import median


def load(name):
    return json.loads(Path("benchmarks", name + ".json").read_bytes())


def rows():
    for edition in ("expanded", "release"):
        data = load(edition + "_replay")
        data["single_case_1500"] = load(
            "single" if edition == "release" else "expanded_single"
        )
        for size in ("100", "500", "1000", "5000", "10000", "single_case_1500"):
            run = data[size]
            exact = run["exact"]
            for key in ("exact", "default"):
                if key not in run:
                    continue
                sample = run[key]
                audit = sample["interval_audit"]
                shared = sample["shared_skew"]
                nc = audit["non_conflicting"]
                for row in [
                    *sample["methods"],
                    dict(
                        sample["reference_clock_sensitivity"], method="global_skew_ref"
                    ),
                ]:
                    ct = row["method"] == "chronotrust"
                    yield dict(
                        edition=edition,
                        workload=size,
                        mode=sample["evaluation_mode"],
                        method=row["method"],
                        total_events=run["events"],
                        labeled_events=sample["event_count"],
                        events_in_scored_pairs=run.get("sample_events")
                        if key == "default"
                        else sample["event_count"],
                        cases=sample["case_count"],
                        largest_case=sample["max_case_events"],
                        within_case_pairs=sample["total_possible_pairs"],
                        population_eligible_pairs=exact["methods"][0]["eligible_pairs"],
                        sampled_pairs=sample["sample_size"],
                        seed=sample["sample_seed"],
                        scored_pairs=row["eligible_pairs"],
                        **{
                            k: row.get(k)
                            for k in [
                                "asserted_pairs",
                                "correct_pairs",
                                "incorrect_pairs",
                                "abstained_pairs",
                                "ordering_precision",
                                "pairwise_order_accuracy",
                                "ordering_coverage",
                                "matched_flags",
                                "detected_flags",
                                "planted_flags",
                                "anomaly_precision",
                                "anomaly_recall",
                                "clean_case_false_flags",
                                "skew_error_s",
                                "comparable_segments",
                            ]
                        },
                        labeled_segments=sample["truth_segments"],
                        shared_skew_n=shared["segment_count"]
                        if ct or row["method"] == "global_skew"
                        else None,
                        shared_skew_mae_s=shared.get(row["method"] + "_error_s"),
                        contained=audit["contained"] if ct else None,
                        bounded=audit["events_with_intervals"] if ct else None,
                        unresolved=len(audit["without_intervals"]) if ct else None,
                        nc_contained=nc["contained"] if ct else None,
                        nc_bounded=nc["events_with_intervals"] if ct else None,
                        nc_total=nc["total"] if ct else None,
                        **{
                            "width_" + k: (v if ct else None)
                            for k, v in audit["candidate_width_s"].items()
                        },
                        reconstruction_median_s=median(run["rebuild_seconds"]),
                        reconstruction_eps=run["reconstruction_eps"],
                        evaluation_all_methods_s=run[key + "_seconds"],
                        evaluation_method_s=row["evaluation_s"],
                    )


if __name__ == "__main__":
    results = list(rows())
    writer = csv.DictWriter(
        sys.stdout, fieldnames=list(results[0]), lineterminator="\n"
    )
    writer.writeheader()
    writer.writerows(results)
