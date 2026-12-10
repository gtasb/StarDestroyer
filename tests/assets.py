"""The asset graph: what the project is made of, derived from existing results.

Offline. Nodes come from the index, endpoints, endpoint verdicts, triage and
findings; the browser side is checked for the one thing that would turn an
audited path into markup.
"""

import pathlib
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import _env  # noqa: F401
from core import assets, audit, endpoints, projects

FAILED: list[str] = []


def check(name: str, ok: bool, detail="") -> None:
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else f"  -> {detail}"))
    if not ok:
        FAILED.append(name)


def main() -> int:
    with tempfile.TemporaryDirectory() as d:
        tmp = pathlib.Path(d)
        src = tmp / "src"
        (src / "pkg").mkdir(parents=True)
        (src / "app.py").write_text(
            "from flask import Flask, request\n"
            "app = Flask(__name__)\n"
            "\n"
            "@app.get('/admin/upload')\n"
            "def upload():\n"
            "    return eval(request.args.get('x', ''))\n"
            "\n"
            "@app.get('/health')\n"
            "def health():\n"
            "    return 'ok'\n",
            encoding="utf-8",
        )
        (src / "pkg" / "mod.py").write_text("def helper(x):\n    return x\n", encoding="utf-8")

        real_store = projects.STORE
        projects.STORE = tmp / "store"
        try:
            p = projects.add(str(src), name="AssetApp")["project"]
            pid = p["id"]
            eps = endpoints.cached(str(src), max_age=0)
            upload = next(e for e in eps if e["path"] == "/admin/upload")
            health = next(e for e in eps if e["path"] == "/health")
            key = lambda e: f"{e['file']}|{e['method']} {e['path']}"

            # A complete engine lead inside the handler, plus the endpoint verdicts
            # an agent session would have written. It is not exactly on the route's
            # line: the route above it is the endpoint it belongs to.
            body = upload["line"] + 2
            rec = {
                "rule_id": "py-eval", "file": upload["file"], "line": body,
                "message": "代码执行：请求参数进入 eval", "severity": "critical",
                "status": "needs_review", "trace_complete": True,
                "trace": [{"file": upload["file"], "line": upload["line"] + 1, "kind": "source", "text": "request.args"},
                          {"file": upload["file"], "line": body, "kind": "sink", "text": "eval(...)"}],
            }
            rec["suppress_key"] = audit._key(rec, str(src))
            dep_rec = {
                "rule_id": "agent-dependency", "file": "pkg/mod.py", "line": 1,
                "message": "CVE-2024-0001 可触达：org.demo 1.2.3 vulnerableApi", "severity": "critical",
                "status": "needs_review", "trace_complete": True,
                "trace": [{"file": "pkg/mod.py", "line": 1, "kind": "source", "text": "helper"},
                          {"file": "pkg/mod.py", "line": 2, "kind": "sink", "text": "demo-lib call"}],
            }
            dep_rec["suppress_key"] = audit._key(dep_rec, str(src))
            audit._update(str(src), lambda data: (data["findings"].extend([rec, dep_rec]), data["endpoints"].update({
                key(upload): {"verdict": "vulnerable", "note": "参数直接进 eval", "auth": "anonymous"},
                key(health): {"verdict": "ok", "note": "只返回常量"},
            })))

            projects.save_artifact(str(src), "triage", {
                "kept": [{"group": "org.demo", "dependency": "demo-lib", "version": "1.2.3",
                          "cve": "CVE-2024-0001", "cvss": 9.8, "summary": "远程代码执行"}],
                "ignored": [{"group": "org.safe", "dependency": "safe-lib", "version": "2.0",
                             "cve": "CVE-2024-0002", "cvss": 5.0, "summary": "低危"}],
                "stats": {"dependencies": 2, "kept": 1, "ignored": 1, "unresolved": 0},
            })

            out = assets.build(p)
            nodes = {n["id"]: n for n in out["nodes"]}
            by_type = lambda t: [n for n in out["nodes"] if n["type"] == t]
            check("the graph has an app root, modules, endpoints and dependencies",
                  out["ok"] and by_type("app") and by_type("module") and by_type("endpoint") and by_type("dependency"),
                  {t: len(by_type(t)) for t in ("app", "module", "endpoint", "dependency")})
            check("a nested file gets its package as the module, a top-level file the root",
                  any(n["label"] == "pkg" for n in by_type("module")) and any(n["label"] == "（根目录）" for n in by_type("module")),
                  [n["label"] for n in by_type("module")])

            ep = next(n for n in by_type("endpoint") if n["path"] == "/admin/upload")
            check("an agent's endpoint verdict colours the endpoint", ep["status"] == "vuln" and ep["auth"] == "anonymous", ep)
            check("a finding in the handler is attached to the route above it, not made its own node",
                  len(ep["findings"]) == 1 and ep["findings"][0]["rule_id"] == "py-eval" and not any(n["id"] == "py-eval" for n in out["nodes"]), ep)
            check("an endpoint with an ok verdict is ok",
                  next(n for n in by_type("endpoint") if n["path"] == "/health")["status"] == "ok")

            dep = next(n for n in by_type("dependency") if n["dependency"] == "demo-lib")
            check("a kept dependency carries its CVE, label and count",
                  dep["status"] == "vuln" and dep["cve_count"] == 1 and dep["cves"][0]["cve"] == "CVE-2024-0001"
                  and dep["label"] == "demo-lib 1.2.3" and dep["group"] == "org.demo", dep)
            check("a CVE finding is attached to the dependency by name and version",
                  len(dep["findings"]) == 1 and dep["findings"][0]["rule_id"] == "agent-dependency", dep.get("findings"))
            safe = next(n for n in by_type("dependency") if n["dependency"] == "safe-lib")
            check("an ignored dependency is kept but marked ok", safe["status"] == "ok" and safe["cve_count"] == 0, safe)

            ids = {n["id"] for n in out["nodes"]}
            check("every edge points at a node that exists and is unique",
                  all(e["src"] in ids and e["dst"] in ids for e in out["edges"])
                  and len(out["edges"]) == len({(e["src"], e["dst"]) for e in out["edges"]}), out["edges"][:3])
            check("the summary counts what the page shows",
                  out["stats"]["endpoints"] == len(by_type("endpoint")) and out["stats"]["dependencies"] == 2
                  and out["stats"]["findings"] == 2, out["stats"])

            # A path taken from audited source must stay a string all the way to the
            # drawing code. If any of these appears, an endpoint could become markup.
            js = (ROOT / "web" / "static" / "assets.js").read_text(encoding="utf-8")
            html = (ROOT / "web" / "index.html").read_text(encoding="utf-8")
            check("the graph never writes HTML or evaluates audited strings",
                  not any(x in js for x in ("innerHTML", "insertAdjacentHTML", "outerHTML", "eval(", "new Function")),
                  "assets.js uses an HTML or eval sink")
            check("the vendored force layout is loaded before the module app",
                  html.index("d3-force.min.js") < html.index("app.js")
                  and all(f"vendor/d3-{n}.min.js" in html for n in ("quadtree", "dispatch", "timer", "force")))
            check("the force layout is part of the tree, not fetched from a CDN",
                  (ROOT / "web" / "static" / "vendor" / "d3-force.min.js").is_file()
                  and "https://" not in html)

            # The acceptance case: a route from audited source that looks like
            # markup stays a string; Canvas fillText and h() text nodes never parse it.
            evil = '<img src=x onerror=alert(1)>'
            real_cached = assets.endpoints.cached
            assets.endpoints.cached = lambda root, max_age=120: [dict(upload, path=evil)]
            try:
                hostile = assets.build(p)
            finally:
                assets.endpoints.cached = real_cached
            hnode = next(n for n in hostile["nodes"] if n["type"] == "endpoint")
            check("a markup-looking endpoint path is kept verbatim as a string",
                  hnode["path"] == evil and hnode["label"] == f"GET {evil}", hnode)
            check("every label on the graph is a plain string",
                  all(isinstance(n.get("label"), str) for n in hostile["nodes"]))

            for name in ("assets.js", "projects.js"):
                text = (ROOT / "web" / "static" / name).read_text(encoding="utf-8")
                check(f"{name} has no HTML-parsing or eval sink", not any(
                    x in text for x in ("innerHTML", "insertAdjacentHTML", "outerHTML", "eval(", "new Function")))

            from web import server
            out2 = server.asset_view(pid)
            check("the console endpoint returns the same graph",
                  out2["ok"] and out2["stats"]["endpoints"] == out["stats"]["endpoints"], out2.get("stats"))
        finally:
            projects.STORE = real_store

    print("FAILED: " + ", ".join(FAILED) if FAILED else "ALL PASS")
    return 1 if FAILED else 0


if __name__ == "__main__":
    raise SystemExit(main())
