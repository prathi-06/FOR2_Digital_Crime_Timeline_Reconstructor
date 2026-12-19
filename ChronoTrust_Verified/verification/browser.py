import csv
import hashlib
import io
import json
import os
import sqlite3
from pathlib import Path

from playwright.sync_api import sync_playwright

p = sync_playwright().start()
b = p.chromium.launch(
    executable_path=os.environ.get("CT_CHROMIUM"), args=["--no-sandbox"]
)
pg = b.new_page(viewport={"width": 1540, "height": 960}, accept_downloads=True)
pg.set_default_timeout(13000)
pg.goto("http://127.0.0.1:8518")
txt = lambda x: pg.get_by_text(x, exact=True)
wait = lambda: pg.wait_for_timeout(800)
txt("New Investigation").click()
inputfile = pg.locator("input[type=file]").first
file = lambda name, data: dict(
    name=name,
    mimeType="text/csv" if name.endswith(".csv") else "application/json",
    buffer=data,
)
import tempfile
import uuid
from datetime import datetime, timedelta

key = "audit_" + uuid.uuid4().hex[:9]
root = Path("datasets/uploads")


def files_for_case():
    order = list(range(308))
    order[3], order[4] = 4, 3
    t = datetime(2029, 3, 2, 1)
    csvfile = "seq,time,msg\r\n" + "".join(
        f"{i},{t + timedelta(seconds=v):%Y-%m-%dT%H:%M:%SZ},{key}_{i}\r\n"
        for i, v in enumerate(order)
    )
    data = [{"time": "2029-03-02T01:10:01Z", "msg": "other_" + key}]
    return [
        file("relay.csv", csvfile.encode()),
        file("relay.csv", b"time,msg\n2029-03-02T01:09:00Z,second-copy\n"),
        file("memo.json", json.dumps(data).encode()),
        file("queue.jsonl", b'{"time":"2029-03-02T02:00:00Z","msg":"unknown"}\n'),
    ]


def action(label):
    txt(label).first.click()
    wait()


def set_case(case):
    field = pg.get_by_label("Investigation / Case ID", exact=True).first
    field.fill(case)
    field.press("Enter")
    wait()


def combo(label, n, value):
    box = pg.get_by_role("combobox", name=label, exact=True).nth(n)
    box.click()
    wait()
    pg.keyboard.type(value)
    wait()
    pg.keyboard.press("Enter")
    wait()


def body():
    return pg.locator("body").inner_text()


def run():
    set_case(key)
    inputfile.set_input_files(file("error.json", b"[broken"))
    pg.get_by_text("Rejected", exact=False).first.wait_for()
    assert not list(root.glob(key + "*"))
    print("Malformed file rejected")
    pg.get_by_role("button", name="Remove error.json").first.click()
    wait()
    files = files_for_case()
    for f in files:
        inputfile.set_input_files(f)
        wait()
    txt("Run Forensic Reconstruction").wait_for()
    wait()
    print("Form ready")
    combo("Optional sequence field", 0, "seq")
    action("Trust monotonic sequence ordering")
    action("Declare as trusted reference clock")
    action("Run Forensic Reconstruction")
    txt("Contradictions (1)").wait_for()
    wait()
    assert "What happened" in body()
    action("Timeline")
    assert "Showing first 250" in body()
    action("Plotted records and exact bounds")
    field = pg.get_by_label("Plotted table page", exact=True).first
    field.fill("2")
    field.press("Enter")
    wait()
    assert field.input_value() == "2"
    action("Evidence")
    field = pg.get_by_label("Event list page", exact=True).first
    field.fill("2")
    field.press("Enter")
    wait()
    assert "101–200 of 311" in body()
    action("Clocks")
    assert "Fit inliers" in body()
    action("Contradictions (1)")
    assert "Sequence inversion" in body() and "Trusted sequence order" in body()
    action("Validation")
    assert "no ground truth required" in body().lower()
    print(
        "Timeline, pagination, inspector, clocks, contradictions, descriptive validation OK"
    )
    (inv,) = root.glob(key + "*")
    assert not (inv / "ground_truth.json").exists()
    db = sqlite3.connect(inv / "chronotrust.db")
    assert db.execute("select count(*) from events").fetchone()[0] == 311
    assert (
        db.execute(
            "select count(*) from events where clock_status='conflicting'"
        ).fetchone()[0]
        == 2
    )
    actual = {
        hashlib.sha256((inv / "evidence" / f).read_bytes()).hexdigest(): v
        for f, v in db.execute("select file_name,sha256 from sources")
    }
    assert all(
        actual.get(k) == k
        for k in [hashlib.sha256(f["buffer"]).hexdigest() for f in files]
    )
    estimates = dict(
        db.execute("select event_id,best_utc from events where best_utc is not null")
    )
    with tempfile.TemporaryDirectory() as tmp:
        for label in ["Timesketch CSV", "Investigation report", "Export manifest"]:
            with pg.expect_download() as dl:
                txt(label).first.click()
            path = Path(tmp) / dl.value.suggested_filename
            dl.value.save_as(path)
            data = path.read_text(encoding="utf-8-sig")
            if path.suffix == ".html":
                assert (
                    key in data and "sequence_inversion" in data and "unknown" in data
                )
            else:
                rows = list(csv.DictReader(io.StringIO(data)))
                if path.name == "manifest.csv":
                    assert (
                        len(rows) == 311 and len({r["event_id"] for r in rows}) == 311
                    )
                else:
                    assert len(rows) == len(estimates) == 306
                    assert all(
                        r["datetime"] == estimates[r["event_id"]]
                        and r["time_basis"] == "estimated"
                        for r in rows
                    )
            print("Download", path.name, path.stat().st_size)
    db.close()
    action("New Investigation")
    set_case(key)
    inputfile.set_input_files(
        file("solo.jsonl", b'{"time":"2028-02-02T09:00:00Z","msg":"isolation"}\n')
    )
    txt("Run Forensic Reconstruction").wait_for()
    wait()
    action("Run Forensic Reconstruction")
    txt("Contradictions (0)").wait_for()
    wait()
    (other,) = set(root.glob(key + "*")) - {inv}
    with sqlite3.connect(other / "chronotrust.db") as second:
        assert second.execute("select message, best_utc from events").fetchall() == [
            ("isolation", None)
        ]
    print("Isolation and untrusted defaults OK")
    action("New Investigation")
    set_case(key)
    for name in ["opted.csv", "other.csv"]:
        inputfile.set_input_files(
            file(
                name,
                b"time,msg,ack\n2030-05-01T00:00:00Z,start,2030-05-01T00:00:21Z\n2030-05-01T00:00:03Z,end,2030-05-01T00:00:24Z\n",
            )
        )
        wait()
    txt("Run Forensic Reconstruction").wait_for()
    for n in [1, 0]:
        combo("Eligible anchor timestamp fields (if any)", n, "ack")
        pg.keyboard.press("Escape")
        wait()
    action("Approve 'ack' in anchor policy")
    action("Run Forensic Reconstruction")
    txt("Contradictions (0)").wait_for()
    wait()
    (third,) = set(root.glob(key + "*")) - {inv, other}
    with sqlite3.connect(third / "chronotrust.db") as db3:
        pairs = db3.execute(
            "select file_name,time_basis,count(*) from events group by 1,2 order by 1"
        ).fetchall()
        assert pairs == [("opted.csv", "corrected", 2), ("other.csv", "unknown", 2)], (
            pairs
        )
        assert db3.execute("select sum(validated) from anchors").fetchone()[0] == 2
    print("Explicit anchor approval is limited to its selected file")
    action("Database connection")
    action("Public logs DB")
    action("Validation")
    assert (
        "no ground truth required" in body().lower() and "Run evaluation" not in body()
    )
    print("Public logs open without scoring")


try:
    run()
except Exception:
    print(body()[-1100:])
    print(
        pg.locator("button").evaluate_all(
            "xs=>xs.map(x=>x.getAttribute('aria-label')).filter(Boolean).slice(-18)"
        )
    )
    raise
finally:
    b.close()
    p.stop()
