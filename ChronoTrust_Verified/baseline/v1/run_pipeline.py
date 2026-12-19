"""End-to-end ChronoTrust synthetic generation, ingestion, and reconstruction runner."""

from __future__ import annotations

import time
import uuid
import sqlite3
from pathlib import Path

from gen.generator import generate_dataset
from ingest.pipeline import ingest_dataset
from trust.engine import run_forensic_reasoning


def run_all(
    data_dir: str | Path = "data",
    schema_path: str | Path = "schema.sql",
    seed: int = 42,
) -> dict[str, object]:
    """Run synthetic dataset generation, ingestion/normalization, and trust reasoning."""
    base = Path(data_dir)
    generate_dataset(data_dir=base, seed=seed)

    profiles_path = base / "source_profiles.yaml"
    cases_dir = base / "cases"
    db_path = base / "chronotrust.db"

    t0 = time.perf_counter()
    config, ingested = ingest_dataset(
        profiles_path=profiles_path,
        cases_root=cases_dir,
        db_path=db_path,
        schema_path=schema_path,
    )
    run_forensic_reasoning(
        db_path=db_path,
        config=config,
        ingested_records=ingested,
    )
    elapsed_s = time.perf_counter() - t0

    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute(
            "INSERT INTO run_metrics (run_id, event_count, elapsed_s) VALUES (?, ?, ?)",
            (f"run_{uuid.uuid4().hex[:12]}", len(ingested), elapsed_s),
        )
        conn.commit()
    finally:
        conn.close()

    return {
        "db_path": str(db_path),
        "event_count": len(ingested),
        "elapsed_s": elapsed_s,
        "source_count": len(config.sources),
    }


if __name__ == "__main__":
    result = run_all()
    print(
        f"ChronoTrust pipeline completed: {result['event_count']} events across "
        f"{result['source_count']} sources in {result['elapsed_s']:.4f}s -> {result['db_path']}"
    )
