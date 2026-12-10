"""The scan log: stage lines, engine segments, agent units, and their cleanup.

Offline. The endpoint is called in-process against a temporary project store.
"""

import pathlib
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import _env  # noqa: F401
from core import audit, pipeline, proc, projects, stages

FAILED: list[str] = []


def check(name: str, ok: bool, detail="") -> None:
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else f"  -> {detail}"))
    if not ok:
        FAILED.append(name)


def main() -> int:
    with tempfile.TemporaryDirectory() as d:
        tmp = pathlib.Path(d)
        src = tmp / "src"
        src.mkdir()
        (src / "a.py").write_text("import os\nos.system(input())\n", encoding="utf-8")
        real_store = projects.STORE
        real_dir = stages.DIR
        projects.STORE, stages.DIR = tmp / "store", tmp / "stages"
        try:
            ctl = proc.Control(task_id="t1")
            proc.use(ctl)
            proc.stage("第一阶段")
            proc.record("languages", kind="engine", segment="languages", seconds=1.25, hits=3, resumed=False, ok=True)
            events = stages.events("t1")
            check("a stage line is kept with its time", events[0]["kind"] == "stage" and events[0]["text"] == "第一阶段" and events[0]["at"], events)
            check("an engine segment keeps name, time, hits and resume state",
                  events[1]["segment"] == "languages" and events[1]["seconds"] == 1.25 and events[1]["hits"] == 3 and events[1]["resumed"] is False, events[1:])
            for i in range(205):
                proc.stage(f"step {i}")
            kept = stages.events("t1")
            check("a task keeps the last 200 entries", len(kept) == 200 and kept[-1]["text"] == "step 204", len(kept))
            stages.record("../x", "no")
            check("an id that could leave the directory is ignored", stages._file("../x") is None and not (tmp / "x.json").exists())
            proc.use(None)

            # A real source scan writes one engine segment per part.
            ctl2 = proc.Control(task_id="t2")
            proc.use(ctl2)
            res = pipeline.scan(str(src))
            proc.use(None)
            engines = [e for e in stages.events("t2") if e["kind"] == "engine"]
            check("the source scan records its engine segments",
                  res["ok"] and engines and {"segment", "seconds", "hits", "resumed", "ok"} <= set(engines[0]), engines)

            p = projects.add(str(src), name="T")
            pid = p["project"]["id"]
            audit._update(str(src), lambda data: data["units"].update({"u1": {
                "id": "u1", "kind": "sink", "title": "反向追链 a.py", "state": "done", "note": "确认 1 条",
                "at": "2026-12-10 10:00:00", "seconds": 4, "reads": 2,
                "read_files": ["a.py", "b.py"], "usage": {"in": 10}}}))
            from web import server
            real_list = server.manager.list
            server.manager.list = lambda project_id="": [{"id": "t1", "state": "done", "label": "源码扫描"}]
            try:
                out = server.scanlog(pid)
            finally:
                server.manager.list = real_list
            check("the endpoint returns tasks with their events",
                  out["ok"] and len(out["tasks"][0]["events"]) == 200
                  and out["tasks"][0]["events"][-1]["text"] == "step 204", out["tasks"][0]["events"][:2])
            unit = out["units"][0]
            check("the endpoint returns agent units with their conclusion and files read",
                  unit["note"] == "确认 1 条" and unit["read_files"] == ["a.py", "b.py"] and "items" not in unit, unit)

            stages.remove("t1")
            check("removing a task removes its log", stages.events("t1") == [])
        finally:
            projects.STORE, stages.DIR = real_store, real_dir

    print("FAILED: " + ", ".join(FAILED) if FAILED else "ALL PASS")
    return 1 if FAILED else 0


if __name__ == "__main__":
    raise SystemExit(main())
