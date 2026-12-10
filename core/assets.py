"""The console's asset view: one graph of what the project is made of.

Derived on request from data the other tabs already produced. Findings are
properties of the endpoint or dependency they belong to, never nodes of their
own, so the picture stays small enough to read.
"""

import pathlib
from collections import defaultdict

from . import audit, codeintel, endpoints, profile, projects

STATUS = {"vulnerable": "vuln", "suspicious": "suspicious", "ok": "ok"}


def _module(rel: str) -> str:
    parts = [p for p in str(rel).replace("\\", "/").split("/") if p]
    return "/".join(parts[:-1][:2]) if len(parts) > 1 else "（根目录）"


def _endpoint_for(rows: list[tuple[int, str]], line: int | None) -> str:
    """The route a finding in this file belongs to: the nearest one above it."""
    line = line or 0
    before = [r for r in rows if r[0] <= line]
    return before[-1][1] if before else rows[0][1]


def build(project: dict) -> dict:
    root = project["path"]
    base = pathlib.Path(root).resolve()
    name = project.get("name") or base.name
    pid = project.get("id") or projects.project_id(root)
    idx = codeintel.index(root)
    data = audit.load(root)
    judged = data.get("endpoints") or {}
    recs = projects.findings(root, "sast") + projects.findings(root, "agent")
    tri = projects.load_artifact(root, "triage") or {}
    prof = profile.profile(root)

    nodes: dict[str, dict] = {"app": {"id": "app", "type": "app", "label": name}}
    edges: dict[tuple, dict] = {}

    def edge(a: str, b: str, kind: str) -> None:
        edges[(a, b)] = {"src": a, "dst": b, "kind": kind}

    modules: dict[str, int] = defaultdict(int)
    for rel in idx.files:
        modules[_module(rel)] += 1
    for mod, count in modules.items():
        mid = f"mod:{mod}"
        nodes[mid] = {"id": mid, "type": "module", "label": mod, "files": count}
        edge("app", mid, "contains")

    for fam in prof.get("frameworks") or []:
        tid = f"tech:{fam}"
        nodes[tid] = {"id": tid, "type": "tech", "label": fam}
        edge("app", tid, "uses")

    # Endpoints first: findings in a controller belong to the route above them,
    # so each file's routes are indexed before any finding is placed.
    ep_index: dict[str, list[tuple[int, str]]] = defaultdict(list)
    seen_eps = set()
    for e in endpoints.cached(root):
        key = (e["method"], e["path"], e["file"], e["line"])
        if key in seen_eps:
            continue
        seen_eps.add(key)
        eid = f"ep:{e['file']}:{e['line']}:{e['method']} {e['path']}"
        verdict = judged.get(f"{e['file']}|{e['method']} {e['path']}") or {}
        status = STATUS.get(verdict.get("verdict"), "unaudited")
        mod = f"mod:{_module(e['file'])}"
        if mod not in nodes:
            nodes[mod] = {"id": mod, "type": "module", "label": _module(e["file"]), "files": 0}
            edge("app", mod, "contains")
        nodes[eid] = {"id": eid, "type": "endpoint", "label": f"{e['method']} {e['path']}", "method": e["method"],
                      "path": e["path"], "file": e["file"], "line": e["line"], "status": status,
                      "features": e.get("features") or [], "auth": verdict.get("auth"),
                      "auth_default": verdict.get("auth_default"), "note": verdict.get("note"),
                      "findings": []}
        ep_index[e["file"]].append((e["line"] or 0, eid))
        edge(mod, eid, "exposes")
    for rows in ep_index.values():
        rows.sort()

    deps: dict[str, dict] = {}
    for risk, rows in (("kept", tri.get("kept") or []), ("ignored", tri.get("ignored") or [])):
        for row in rows:
            label = f"{row.get('dependency')} {row.get('version')}"
            did = f"dep:{label}"
            node = deps.setdefault(did, {"id": did, "type": "dependency", "label": label, "dependency": row.get("dependency"),
                                         "group": row.get("group"), "version": row.get("version"), "status": "ok",
                                         "cves": [], "findings": []})
            if risk == "kept":
                node["status"] = "vuln"
                node["cves"].append({k: row.get(k) for k in ("cve", "cvss", "summary", "family") if row.get(k) is not None})
    for did, node in deps.items():
        node["cves"] = node["cves"][:20]
        node["cve_count"] = len(node["cves"])
        nodes[did] = node
        edge("app", did, "depends")

    # Findings are attributes, not nodes. A trace may cross several files, so a
    # finding can belong to more than one endpoint; the same one is not repeated.
    for rec in recs:
        if rec.get("status") == "rejected":
            continue
        item = {**rec, "project_id": pid, "project": name}
        targets: list[str] = []
        steps = [{"file": rec.get("file"), "line": rec.get("line")}, *(rec.get("trace") or [])]
        for step in steps:
            rows = ep_index.get(step.get("file") or "")
            if not rows:
                continue
            eid = _endpoint_for(rows, step.get("line"))
            if eid not in targets:
                targets.append(eid)
        for eid in targets:
            node = nodes[eid]
            if item.get("suppress_key") not in {x.get("suppress_key") for x in node["findings"]} and len(node["findings"]) < 20:
                node["findings"].append(item)
        msg = str(rec.get("message") or "")
        for node in deps.values():
            dep, ver, group = node.get("dependency") or "", node.get("version") or "", node.get("group") or ""
            named = dep and dep in msg and (not ver or ver in msg)
            # Agent CVE findings name the vendor and version; the artifact may not
            # carry the package name in its message.
            grouped = group and ver and f"{group} {ver}" in msg
            if (named or grouped) and len(node["findings"]) < 20:
                node["findings"].append(item)

    return {"ok": True, "nodes": list(nodes.values()), "edges": list(edges.values()),
            "stats": {"nodes": len(nodes), "edges": len(edges), "endpoints": len(seen_eps),
                      "findings": sum(len(x["findings"]) for x in nodes.values()
                                      if x["type"] in ("endpoint", "dependency")),
                      "dependencies": len(deps)}}
