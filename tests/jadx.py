"""jar projects: decompile, inventory, agent fill, and the scan that follows.

Offline. jadx is replaced by a small script, and the agent answer is a dict, so
the cache, the write guard and the task wiring are what is tested.
"""

import json
import pathlib
import sys
import tempfile
import zipfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import _env  # noqa: F401
from core import jadx, pipeline, projects, tasks, toolset

FAILED: list[str] = []


def check(name: str, ok: bool, detail="") -> None:
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else f"  -> {str(detail)[:700]}"))
    if not ok:
        FAILED.append(name)


FAKE = r'''
import pathlib, sys
out = pathlib.Path(sys.argv[sys.argv.index("-d") + 1])
(out / "com" / "a").mkdir(parents=True, exist_ok=True)
(out / "com" / "a" / "A.java").write_text("package com.a; public class A { void run() {} }", encoding="utf-8")
(out / "com" / "a" / "B.java").write_text("package com.a; // JADX ERROR: Method not decompiled\npublic class B {}", encoding="utf-8")
(out / "BOOT-INF" / "classes" / "com" / "e").mkdir(parents=True, exist_ok=True)
(out / "BOOT-INF" / "classes" / "com" / "e" / "E.java").write_text("package com.e; public class E {}", encoding="utf-8")
'''


def make_jar(tmp: pathlib.Path) -> pathlib.Path:
    jar = tmp / "demo.jar"
    with zipfile.ZipFile(jar, "w") as zf:
        for name in ("com/a/A.class", "com/a/B.class", "com/a/B$Inner.class", "com/a/C.class"):
            zf.writestr(name, b"x")
        zf.writestr("BOOT-INF/classes/com/d/D.class", b"x")
        zf.writestr("BOOT-INF/classes/com/e/E.class", b"x")
        zf.writestr("module-info.class", b"x")
        zf.writestr("META-INF/maven/g/a/pom.xml", "<project><artifactId>a</artifactId></project>")
    return jar


def main() -> int:
    with tempfile.TemporaryDirectory() as d:
        tmp = pathlib.Path(d)
        jar = make_jar(tmp)
        fake = tmp / "fake_jadx.py"
        fake.write_text(FAKE, encoding="utf-8")
        real = (jadx.WORK, jadx.binary, jadx._argv, jadx._version, jadx.agents.run,
                jadx.agents.ready, jadx.agents.access, projects.STORE,
                toolset.auto_scan, pipeline.tabby_audit, jadx.prepare_project)
        calls = []
        jadx.WORK = tmp / "jadx"
        jadx.binary = lambda: str(fake)
        jadx._argv = lambda: [sys.executable, str(fake)]
        jadx._version = "test"
        jadx.agents.ready = lambda: (True, "")
        jadx.agents.access = lambda: "shell"
        jadx.agents.run = lambda spec: (calls.append(spec), {"ok": True, "value": {
            "files": [
                {"path": "com/a/B.java", "content": "package com.a; public class B { void run() {} }"},
                {"path": "com/a/C.java", "content": "package com.a; public class C {}"},
                {"path": "com/d/D.java", "content": "package com.d; public class D {}"},
            ], "missing": [], "notes": ""}})[-1]
        try:
            rows = jadx.classes(str(jar))
            check("top-level classes are found, inner and module-info are not",
                  [r["path"] for r in rows] == ["com/a/A.java", "com/a/B.java", "com/a/C.java", "com/d/D.java", "com/e/E.java"], rows)
            check("jadx errors are recognized, info is not",
                  jadx._errors("INFO - ok\nERROR - failed to decompile x\n") == ["ERROR - failed to decompile x"])

            first = jadx.prepare_jar(str(jar))
            src = pathlib.Path(first["root"])
            check("jadx output becomes the project source root",
                  first["ok"] and src.is_dir() and (src / "com/a/A.java").is_file(), first)
            check("embedded poms survive --no-resources",
                  (src / "META-INF/maven/g/a/pom.xml").is_file())
            check("BOOT-INF/classes output is flattened to package paths",
                  (src / "com/e/E.java").is_file() and not (src / "BOOT-INF").exists())
            check("the agent receives the missing and broken inventory",
                  calls and set(calls[0]["inventory"]["missing"]) == {"com/a/C.java", "com/d/D.java"}
                  and calls[0]["inventory"]["broken"] == ["com/a/B.java"], calls[0] if calls else None)
            check("its files are written into the decompiled tree",
                  "class C" in (src / "com/a/C.java").read_text(encoding="utf-8")
                  and "class D" in (src / "com/d/D.java").read_text(encoding="utf-8"))
            check("nothing remains to report", first["gaps"] == [] and first["recovered"] == 3, first)

            again = jadx.prepare_jar(str(jar))
            check("the same jar content is not decompiled or filled again",
                  again["reused"] and len(calls) == 1, (again, len(calls)))
            jadx.binary = lambda: ""
            cached = jadx.prepare_jar(str(jar))
            check("an existing tree is usable even if jadx was removed since",
                  cached["ok"] and cached["reused"], cached)
            jadx.binary = lambda: str(fake)

            proj = {"path": str(src), "jar": str(jar), "decompiled": True}
            check("a project points at the same prepared tree",
                  jadx.prepare_project(proj)["root"] == str(src))

            touched, bad = jadx._write(src, str(jar), [
                {"path": "com/a/X.java", "content": "class X {}"},
                {"path": "../evil.java", "content": "class Evil {}"},
                {"path": "com/a/A.java", "content": "class A {}"},
            ])
            check("only paths of classes in the jar are written",
                  touched == 1 and len(bad) == 2 and not (tmp / "evil.java").exists(), (touched, bad))
            check("the original decompiled file can be replaced by a repaired one",
                  (src / "com/a/A.java").read_text(encoding="utf-8") == "class A {}")

            task = jadx.task({"jar": str(jar), "root": str(src), "inventory": {}})
            value, why = task.validate({"files": [{"path": "com/a/B.java", "content": "class B {}"}], "missing": []})
            check("the submit validator accepts a class that is in the jar", value is not None and value["files"], why)
            value, why = task.validate({"files": [{"path": "com/a/Nope.java", "content": "class Nope {}"}], "missing": []})
            check("the submit validator refuses a path outside the jar", value is None and "不对应" in why, why)

            empty = tmp / "empty.jar"
            with zipfile.ZipFile(empty, "w") as zf:
                zf.writestr("com/a/A.class", b"x")
            jadx.WORK = tmp / "jadx-missing"
            jadx.binary = lambda: ""
            missing = jadx.prepare_jar(str(empty))
            check("a missing jadx is an error, not an empty source tree",
                  not missing["ok"] and "jadx" in missing["error"], missing)

            projects.STORE = tmp / "projects"
            jadx.WORK = tmp / "jadx-add"
            jadx.binary = lambda: str(fake)
            added = projects.add(str(jar))
            p = added.get("project") or {}
            check("adding a jar creates a managed source project",
                  added["ok"] and p.get("decompiled") and p.get("origin") == str(jar.resolve())
                  and p.get("jar") == str(jar.resolve()) and p.get("name") == "demo"
                  and p.get("path", "").endswith("src") and pathlib.Path(p["path"]).is_dir(), added)

            seen = []
            jadx.prepare_project = lambda project, force=False: {"ok": True, "root": "/decompiled", "gaps": ["缺 1 个类"],
                                                                 "decompiled": True, "jar": str(jar)}
            toolset.auto_scan = lambda root, lang="auto": (seen.append(root), {"ok": True, "complete": True,
                                                                              "incomplete_reasons": []})[-1]
            s = tasks._sast(p, {})
            check("source scan runs on the decompiled root and carries its gap",
                  seen == ["/decompiled"] and s["complete"] is False and s["incomplete_reasons"] == ["缺 1 个类"], s)

            graph_seen = []
            jadx.prepare_project = lambda project, force=False: {"ok": True, "root": "/graph-root", "gaps": [],
                                                                  "decompiled": True, "jar": str(jar)}
            real_graph = toolset.asset_graph_build
            toolset.asset_graph_build = lambda root, **kw: (graph_seen.append(root), {"ok": True, "incomplete_reasons": []})[-1]
            try:
                g = tasks._graph({**p, "path": tmp / "project"}, {})
                check("the attack-surface task also uses the decompiled root",
                      graph_seen == ["/graph-root"] and g["ok"], (graph_seen, g))
            finally:
                toolset.asset_graph_build = real_graph

            tabby_seen = []
            jadx.prepare_project = lambda project, force=False: {"ok": True, "root": "/tabby-root", "gaps": ["缺 1 个类"],
                                                                  "decompiled": True, "jar": str(jar)}
            pipeline.tabby_audit = lambda target, *a, **k: (tabby_seen.append(target), {
                "ok": True, "complete": True, "incomplete_reasons": []})[-1]
            t = tasks._tabby({**p, "path": tmp / "project", "build": ""}, {})
            check("the call graph still reads the original jar and reports the same gap",
                  tabby_seen == [str(jar.resolve())] and t["complete"] is False and t["incomplete_reasons"] == ["缺 1 个类"], t)
        finally:
            (jadx.WORK, jadx.binary, jadx._argv, jadx._version, jadx.agents.run,
             jadx.agents.ready, jadx.agents.access, projects.STORE,
             toolset.auto_scan, pipeline.tabby_audit, jadx.prepare_project) = real
    print("FAILED: " + ", ".join(FAILED) if FAILED else "ALL PASS")
    return 1 if FAILED else 0


if __name__ == "__main__":
    raise SystemExit(main())
