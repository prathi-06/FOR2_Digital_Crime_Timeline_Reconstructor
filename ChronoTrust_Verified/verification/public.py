"""Check upstream bytes, raw-to-derived record fidelity and SQLite references."""

import hashlib
import json
import sqlite3
import sys
import zipfile
from collections import Counter
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path


def sha(b):
    return hashlib.sha256(b).hexdigest()


def audit(online=False):
    root = Path("datasets/public")
    hashes = {}
    if online:
        import requests

        def remote(url):
            r = requests.get(url, timeout=45)
            r.raise_for_status()
            return r.content

    for key, repo in [("LOGHUB", "logpai/loghub"), ("OTRF", "OTRF/Security-Datasets")]:
        data = (root / f"licenses/LICENSE_{key}.txt").read_bytes()
        url = f"https://raw.githubusercontent.com/{repo}/master/LICENSE"
        if online:
            assert data == remote(url)
        hashes[key] = dict(url=url, sha256=sha(data))
    result = dict(upstream_fetched=online, licenses=hashes, sources=[])
    with closing(sqlite3.connect(root / "chronotrust_public.db")) as c:
        c.row_factory = sqlite3.Row
        assert c.execute("select count(*) from events").fetchone()[0] == 8238
        for meta in json.loads((root / "provenance.json").read_bytes()):
            tag = meta["id"]
            src = root / "raw" / meta["raw_name"]
            if online:
                assert src.read_bytes() == remote(meta["url"])
            assert meta["download_sha256"] == sha(src.read_bytes())
            if src.suffix == ".zip":
                with zipfile.ZipFile(src) as z:
                    (name,) = z.namelist()
                    src = root / "raw" / name
                    assert src.read_bytes() == z.read(name)
            assert sha(src.read_bytes()) == meta["raw_sha256"]
            lines = src.read_bytes().decode().splitlines()
            derived = root / "converted" / (tag + ".jsonl")
            s = c.execute(
                "select * from sources where file_name=?", (derived.name,)
            ).fetchone()
            assert sha(derived.read_bytes()) == meta["converted_sha256"] == s["sha256"]
            entries = list(
                c.execute(
                    "select * from events where source_id=? order by line_no",
                    (s["source_id"],),
                )
            )
            assert len(entries) == len(lines) == meta["total_records"]
            widths = Counter()
            epoch = Counter()
            for i, (raw, txt, e) in enumerate(
                zip(
                    lines,
                    derived.read_bytes().decode().splitlines(),
                    entries,
                    strict=True,
                ),
                1,
            ):
                obj = json.loads(txt)
                assert (
                    obj["orig_line_no"] == i == e["line_no"]
                    and e["event_id"] == obj["event_id"]
                    and txt == e["raw_text"]
                )
                if tag.startswith("loghub"):
                    assert obj["original_raw_line"] == raw
                    ts = obj["timestamp"]
                    assert (
                        ts in raw
                        and raw.rstrip().endswith(obj["message"])
                        and obj["message"] == e["message"]
                    )
                    if "apache" in tag:
                        assert ts == raw[1 : raw.index("]")]
                        dt = datetime.strptime(ts, "%a %b %d %H:%M:%S %Y")
                    elif "windows" in tag:
                        assert ts == raw[:19]
                        dt = datetime.fromisoformat(ts)
                    elif "bgl" in tag:
                        assert ts == raw.split()[4]
                        dt = datetime.strptime(ts, "%Y-%m-%d-%H.%M.%S.%f")
                        epoch[
                            int(dt.replace(tzinfo=UTC).timestamp())
                            - int(raw.split()[1])
                        ] += 1
                    else:
                        assert ts == raw[:15]
                        dt = None
                else:
                    orig = json.loads(raw)
                    assert all(obj[k] == v for k, v in orig.items())
                    ts = orig["TimeCreated"]
                    dt = datetime.fromisoformat(ts)
                    assert obj["Message"] == e["message"]
                assert e["raw_timestamp"] == ts
                assert e["local_time_naive"] == (
                    dt.replace(tzinfo=None).isoformat() if dt else None
                )
                digits = len(ts.rstrip("Z").rsplit(".", 1)[1]) if "." in ts else 0
                widths[digits] += 1
                assert s["granularity_s"] == 10 ** (-digits)
                if dt and dt.tzinfo:
                    assert (
                        datetime.fromisoformat(e["normalized_utc"])
                        == dt
                        == datetime.fromisoformat(e["earliest_utc"])
                    )
                    assert (
                        datetime.fromisoformat(e["latest_utc"]) - dt
                    ).total_seconds() == s["granularity_s"]
                else:
                    assert all(
                        e[k] is None
                        for k in [
                            "normalized_utc",
                            "earliest_utc",
                            "latest_utc",
                            "best_utc",
                        ]
                    )
            result["sources"].append(
                dict(
                    dataset=tag,
                    download=meta["download_sha256"],
                    raw=meta["raw_sha256"],
                    derived=s["sha256"],
                    rows=len(entries),
                    local=sum(bool(e["local_time_naive"]) for e in entries),
                    normalized=sum(bool(e["normalized_utc"]) for e in entries),
                    unresolved=sum(not e["earliest_utc"] for e in entries),
                    fraction_digits=widths,
                    wall_minus_epoch_s=epoch,
                )
            )
    return result


if __name__ == "__main__":
    print(json.dumps(audit("--online" in sys.argv), indent=2))
