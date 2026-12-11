"""The asset graph as the internal agents read it: one project's graph, read-only.

Offline. The graph is built from stubbed profile / dependency / endpoint results so
the query surface is the only thing under test.
"""

import pathlib
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import _env  # noqa: F401
from core import agent_tool, asset_graph

FAILED: list[str] = []


def check(name: str, ok: bool, detail="") -> None:
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else f"  -> {str(detail)[:700]}"))
    if not ok:
        FAILED.append(name)


def main() -> int:
    with tempfile.TemporaryDirectory() as d:
        tmp = pathlib.Path(d)
        src = tmp / "app"
        src.mkdir()
        (src / "app.py").write_text("x = 1\n", encoding="utf-8")
        real = (asset_graph.DB_DIR, asset_graph.endpoints.scan, asset_graph.profile.profile,
                asset_graph.sca.components)
        asset_graph.DB_DIR = tmp / "graphs"
        asset_graph.endpoints.scan = lambda root: {"endpoints": [
            {"method": "GET", "path": "/admin/upload", "file": "app.py", "line": 4, "features": ["文件上传", "管理后台"]},
            {"method": "GET", "path": "/health", "file": "app.py", "line": 9, "features": []},
        ], "files": 1, "truncated": False}
        asset_graph.profile.profile = lambda root: {"ok": True, "frameworks": ["Flask"], "file_counts": {"python": 1}}
        asset_graph.sca.components = lambda root: {"source": "opensca", "components": [{
            "name": "demo-lib", "version": "1.2.3", "direct": True, "language": "python",
            "cves": [{"id": "CVE-2024-0001", "score": 9.8, "summary": "Remote code execution"}],
        }]}
        try:
            built = asset_graph.build(str(src), findings=[{
                "rule_id": "py-eval", "file": "app.py", "line": 5, "status": "needs_review",
            }], lookup_cves=False)
            check("the project's graph is at the path agents resolve", built["ok"] and asset_graph.db_for(str(src)) == pathlib.Path(built["db"]))
            d = asset_graph.report(str(src))
            check("a summary counts what the graph holds",
                  d["ok"] and d["counts"]["Endpoint"] == 2 and d["counts"]["Dependency"] == 1
                  and d["counts"]["NDay"] == 1 and d["counts"]["Finding"] == 1, d.get("counts"))
            admin = next(e for e in d["endpoints"] if e["path"] == "/admin/upload")
            check("an endpoint carries its features and the findings that cover it",
                  set(admin["features"]) == {"管理后台", "文件上传"} and any("py-eval app.py:5" in x for x in admin["findings"]), admin)
            check("a dependency carries its N-day",
                  d["dependencies"][0]["cves"][0]["cve"] == "CVE-2024-0001", d["dependencies"])
            check("a finding says which endpoints it covers",
                  "GET /admin/upload" in d["findings"][0]["endpoints"], d["findings"])
            check("the vulnerability class is inferred from the N-day text",
                  any(v["name"] == "代码执行" for v in d["classes"]), d["classes"])
            check("a filter narrows one section",
                  [e["path"] for e in asset_graph.report(str(src), "endpoints", "health")["endpoints"]] == ["/health"])
            limited = asset_graph.report(str(src), "endpoints", limit=1)
            check("a limit says what it left out", len(limited["endpoints"]) == 1 and limited["truncated"]["endpoints"] == 1, limited)
            check("an unknown view is refused", not asset_graph.report(str(src), "everything")["ok"])
            check("a project with no graph says so", not asset_graph.report(str(tmp / "nope"))["ok"])

            text = agent_tool.sd_asset_graph(str(src))
            check("the agent tool reads the graph as text",
                  "资产图" in text and "事实等级" in text and "Flask" in text and "/admin/upload" in text
                  and "CVE-2024-0001" in text and "py-eval" in text, text)
            only = agent_tool.sd_asset_graph(str(src), "endpoints", "health")
            check("the agent can ask for one section", "/health" in only and "/admin/upload" not in only, only)
            check("a missing graph is an error the agent can act on", agent_tool.sd_asset_graph(str(tmp / "nope")).startswith("错误"))
        finally:
            asset_graph.DB_DIR, asset_graph.endpoints.scan, asset_graph.profile.profile, asset_graph.sca.components = real

    print("FAILED: " + ", ".join(FAILED) if FAILED else "ALL PASS")
    return 1 if FAILED else 0


if __name__ == "__main__":
    raise SystemExit(main())
