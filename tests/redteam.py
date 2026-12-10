"""Red team mode: keep the paths to severe findings, name what was left out.

Offline. The scan artifacts are written by hand so the plan is the only thing
being tested.
"""

import json
import pathlib
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import _env  # noqa: F401
from core import audit, gaps, pipeline, projects

FAILED: list[str] = []


def check(name: str, ok: bool, detail="") -> None:
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else f"  -> {str(detail)[:700]}"))
    if not ok:
        FAILED.append(name)


def record(rule: str, line: int, severity: str, complete: bool) -> dict:
    return {"rule_id": rule, "file": "app.py", "line": line, "message": f"{rule} 在这里", "severity": severity,
            "status": "needs_review", "source_tool": "opengrep", "trace_complete": complete,
            "trace": [{"file": "app.py", "line": 1, "kind": "source", "text": "request"},
                      {"file": "app.py", "line": line, "kind": "sink", "text": "eval(x)"}],
            "suppress_key": f"key-{rule}-{line}"}


def artifact(root: str, kind: str, recs: list[dict]) -> None:
    f = pathlib.Path(pipeline.SCANS_DIR) / f"{kind}.json"
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text(json.dumps(recs, ensure_ascii=False), encoding="utf-8")
    projects.save_artifact(root, kind, {"artifacts": {"findings_json": str(f)}, "complete": True})


def main() -> int:
    with tempfile.TemporaryDirectory() as d:
        tmp = pathlib.Path(d)
        src = tmp / "app"
        src.mkdir()
        (src / "app.py").write_text(
            "from flask import Flask, request\n"
            "app = Flask(__name__)\n"
            "\n"
            "@app.get('/run')\n"
            "def run():\n"
            "    return eval(request.args.get('x', ''))\n",
            encoding="utf-8",
        )
        real_store, real_scans = projects.STORE, pipeline.SCANS_DIR
        projects.STORE, pipeline.SCANS_DIR = tmp / "store", tmp / "scans"
        real_units = gaps.units
        try:
            p = projects.add(str(src), name="Red")["project"]
            root = p["path"]
            artifact(root, "sast", [
                record("sql-critical", 3, "critical", True),
                record("sql-medium", 4, "medium", True),
                record("cmd-high", 5, "high", False),
                record("cmd-medium", 6, "medium", False),
            ])
            artifact(root, "secrets", [{
                "rule_id": "hardcoded", "file": "app.py", "line": 2, "message": "硬编码凭据", "severity": "high",
                "status": "needs_review", "trace": [], "suppress_key": "secret-1",
            }])
            projects.save_artifact(root, "triage", {
                "kept": [
                    {"group": "g", "dependency": "low-direct", "version": "1.0", "cve": "CVE-1", "cvss": 5.0},
                    {"group": "g", "dependency": "big-transitive", "version": "2.0", "cve": "CVE-2", "cvss": 9.8, "usage": "transitive"},
                    {"group": "g", "dependency": "epss-hot", "version": "3.0", "cve": "CVE-3", "cvss": 5.0, "percentile": 0.96},
                    {"group": "g", "dependency": "guessed", "version": "4.0", "cve": "CVE-4", "cvss": 9.9, "guessed": True},
                ],
                "ignored": [], "complete": True,
            })
            gaps.units = lambda root: [
                {"title": "没有结论的依赖", "items": [], "files": [], "gap": {"engine": "sca", "type": "deps", "text": "x"}},
                {"title": "引擎没扫到的文件", "items": [], "files": [], "gap": {"engine": "sast", "type": "files", "text": "y"}},
            ]

            full = audit.plan(root)
            red = audit.plan(root, redteam=True)
            red_kinds = [u["kind"] for u in red]
            check("red team mode has no secret units", "secret" not in red_kinds and "secret" in [u["kind"] for u in full], red_kinds)
            check("chain units are all kept",
                  [u["items"] for u in red if u["kind"] == "chain"] == [u["items"] for u in full if u["kind"] == "chain"], red)
            check("review keeps only severe and high findings",
                  {f["rule_id"] for u in red if u["kind"] == "review" for f in u["findings"]} == {"sql-critical"}
                  and {f["rule_id"] for u in full if u["kind"] == "review" for f in u["findings"]} == {"sql-critical", "sql-medium"},
                  [u.get("findings") for u in red if u["kind"] == "review"])
            check("endpoints, sinks and the open round are all kept",
                  red_kinds.count("endpoint") == [u["kind"] for u in full].count("endpoint")
                  and red_kinds.count("sink") == [u["kind"] for u in full].count("sink")
                  and {"rules", "map"} <= set(red_kinds), red_kinds)

            deps = [u for u in red if u["kind"] == "dependency"]
            names = {n for u in deps for n in u["dependency"]["names"]}
            check("dependency units keep only CVSS >= 9 or EPSS >= 0.95",
                  names == {"big-transitive", "epss-hot"} and "low-direct" not in names and "guessed" not in names, names)
            check("their gaps are the only ones red team mode leaves out",
                  [u["gap"]["type"] for u in red if u["kind"] == "gap"] == ["files"], [u for u in red if u["kind"] == "gap"])

            # Agent findings are reviewed by severity too, not only the ones in the plan.
            for rule, sev in (("agent-high", "high"), ("agent-medium", "medium")):
                rec = {"rule_id": rule, "file": "app.py", "line": 6, "message": rule, "severity": sev,
                       "status": "needs_review", "trace": [], "trace_complete": False}
                rec["suppress_key"] = audit._key(rec, root)
                audit._update(root, lambda data, rec=rec: data["findings"].append(rec))
            due = audit._due(root, redteam=True)
            check("red team mode reviews only severe and high agent findings",
                  due and all(r.get("severity") in ("critical", "high") for j in due for r in j["recs"]), due)

            audit.refresh(root, redteam=True)
            audit._update(root, lambda data: data["units"].update({"u1": {"id": "u1", "kind": "sink", "title": "x", "state": "done",
                                                                           "items": [], "file": "app.py"}}))
            prog = audit.progress(root)
            check("progress names what red team mode did not do",
                  prog["redteam"] and prog["untreated_total"] >= 4
                  and {"secret", "dependency", "gap", "review"} <= set(prog["untreated"]), prog["untreated"])
            check("an untreated unit is never counted as covered",
                  not audit.summary(root)["complete"] and "红队模式下未处理" in " ".join(audit.gaps(root)), audit.summary(root))

            audit.refresh(root, redteam=False)
            prog = audit.progress(root)
            check("a normal plan has no untreated units", not prog["redteam"] and prog["untreated_total"] == 0, prog.get("untreated"))

            from core import decisions, tasks
            import web.server as server
            real_dec, real_list = decisions.FILE, tasks.manager.list
            decisions.FILE = tmp / "decisions.json"
            task = {"id": "t1", "project_id": p["id"], "project": p["name"], "kind": "audit", "state": "done",
                    "created_ts": 1.0, "params": {"redteam": True}}
            tasks.manager.list = lambda project_id="": [dict(task)]
            try:
                check("the project list knows its last scan was red team",
                      server.projects_list()["projects"][0]["redteam_last"])
                d = json.loads(server._export_now(p, "sast", "json", "application/json").body.decode("utf-8"))
                check("a red team export carries only severe and high findings",
                      d["redteam"] and d["findings"] and all(r.get("severity") in ("critical", "high") for r in d["findings"])
                      and not any(r.get("severity") == "medium" for r in d["findings"]), d["findings"])
                md = server._export_now(p, "sast", "md", "text/markdown").body.decode("utf-8")
                check("and says so at the top of a report", md.startswith("> **红队模式：只包含严重和高危**"), md[:80])
                f = server.findings(project_id=p["id"], severity="critical,high")
                check("the findings page can ask for a set of severities, not just one",
                      f["total"] and all(r.get("severity") in ("critical", "high") for r in f["items"])
                      and not any(r.get("severity") == "medium" for r in f["items"]), f["items"])
            finally:
                decisions.FILE, tasks.manager.list = real_dec, real_list
        finally:
            projects.STORE, pipeline.SCANS_DIR, gaps.units = real_store, real_scans, real_units

    print("FAILED: " + ", ".join(FAILED) if FAILED else "ALL PASS")
    return 1 if FAILED else 0


if __name__ == "__main__":
    raise SystemExit(main())
