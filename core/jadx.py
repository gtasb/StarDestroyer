"""Decompile a jar for source audit, then let an agent fill what jadx missed.

jadx is fast but not complete: some classes are absent and some methods come out
as `JADX ERROR` / `not decompiled`. The audit still needs a source tree, so the
gap is made explicit: an agent compares the original jar (javap) with the jadx
output, rewrites what it can prove, and what remains is recorded as a gap.

The decompiled tree is the project path for a jar project. The original jar stays
in the project record for Tabby, which wants bytecode, not source.
"""

import hashlib
import os
import pathlib
import re
import shutil
import subprocess
import uuid
import zipfile

from . import agents, logging, proc, store

WORK = pathlib.Path(__file__).resolve().parents[1] / ".work" / "jadx"
ARCHIVES = (".jar", ".war")
FILL_VERSION = "1"
TIMEOUT_S = 3600
BAD = re.compile(r"JADX ERROR|Failed to decompile|Method not decompiled|not decompiled", re.I)
MAX_FILE = 300_000
MAX_FILES = 200


def _default_binary() -> str:
    exe = "jadx.bat" if os.name == "nt" else "jadx"
    cand = pathlib.Path(__file__).resolve().parents[1] / ".work" / "jadx" / "bin" / exe
    return str(cand) if cand.exists() else ""


def binary() -> str:
    return os.environ.get("JADX_BIN") or _default_binary() or (shutil.which("jadx") or "")


def available() -> bool:
    exe = binary()
    return bool(exe) and (pathlib.Path(exe).is_file() if os.path.isabs(exe) else bool(shutil.which(exe)))


def _java() -> str:
    home = os.environ.get("BUILD_JAVA_HOME") or ""
    if home:
        exe = pathlib.Path(home) / "bin" / ("java.exe" if os.name == "nt" else "java")
        if exe.is_file():
            return str(exe)
    return shutil.which("java") or ""


def _argv() -> list[str]:
    exe = binary()
    if not exe:
        raise RuntimeError("没有找到 jadx：运行 tools/setup.ps1 或 tools/setup.sh，或在设置里填 JADX_BIN")
    java = _java()
    if exe.lower().endswith(".jar") and java:
        return [java, "-jar", exe]
    lib = pathlib.Path(exe).parent.parent / "lib"
    jars = sorted(lib.glob("jadx-*-all.jar")) or sorted(lib.glob("jadx-*.jar"))
    if jars and java:
        return [java, "-jar", str(jars[0])]
    if os.name == "nt" and exe.lower().endswith((".bat", ".cmd")):
        return [os.environ.get("COMSPEC", "cmd.exe"), "/d", "/c", exe]
    return [exe]


_version: str | None = None


def version() -> str:
    global _version
    if _version is not None:
        return _version
    try:
        r = proc.run(_argv() + ["--version"], timeout=30)
        _version = (r.stdout or r.stderr or "").strip().splitlines()[0][:80] or "unknown"
    except (OSError, RuntimeError, subprocess.SubprocessError, IndexError):
        _version = "unknown"
    return _version


def is_archive(path: str) -> bool:
    p = pathlib.Path(path)
    return p.is_file() and p.suffix.lower() in ARCHIVES


def _safe_name(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", text).strip("._")[:40] or "jar"


def work_root_for_jar(jar: str) -> pathlib.Path:
    p = pathlib.Path(jar).resolve()
    key = hashlib.sha256(str(p).encode("utf-8")).hexdigest()[:8]
    return WORK / f"{_safe_name(p.stem)}-{key}"


def source_dir_for_jar(jar: str) -> pathlib.Path:
    return work_root_for_jar(jar) / "src"


def _sha256(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _content(jar: pathlib.Path) -> str:
    return f"{_sha256(jar)}|{jar.stat().st_size}"


def _key(jar: pathlib.Path) -> str:
    return f"{_content(jar)}|{version()}|{FILL_VERSION}"


def _member(name: str) -> str:
    text = str(name).replace("\\", "/")
    if text.startswith("/") or (len(text) > 1 and text[1] == ":"):
        raise ValueError(f"jar 里有绝对路径：{name}")
    parts = [x for x in text.split("/") if x not in ("", ".")]
    if any(x == ".." for x in parts):
        raise ValueError(f"jar 里有越界路径：{name}")
    return "/".join(parts)


def classes(jar: str) -> list[dict]:
    """Top-level classes in an application jar, as jar path -> expected source path."""
    out, seen = [], set()
    with zipfile.ZipFile(jar) as zf:
        for info in zf.infolist():
            if info.is_dir():
                continue
            name = _member(info.filename)
            if not name.endswith(".class") or name.endswith(("module-info.class", "package-info.class")):
                continue
            for prefix in ("BOOT-INF/classes/", "WEB-INF/classes/"):
                if name.startswith(prefix):
                    name = name[len(prefix):]
                    break
            if name.startswith("META-INF/versions/") or "$" in name:
                continue
            rel = name[:-6] + ".java"
            if rel in seen:
                continue
            seen.add(rel)
            out.append({"path": rel, "class": rel[:-5].replace("/", "."), "classfile": info.filename})
    return sorted(out, key=lambda x: x["path"])


def _source_files(src: pathlib.Path):
    for f in src.rglob("*.java"):
        if "META-INF" in f.parts:
            continue
        yield f


def inventory(src: pathlib.Path, jar: str) -> dict:
    rows = classes(jar)
    missing, broken = [], []
    for row in rows:
        f = src / row["path"]
        try:
            if not f.is_file() or f.stat().st_size < 20:
                missing.append(row)
        except OSError:
            missing.append(row)
    for f in list(_source_files(src))[:20_000]:
        try:
            text = f.read_text(encoding="utf-8", errors="replace")[:MAX_FILE]
        except OSError:
            continue
        if BAD.search(text):
            broken.append({"path": f.relative_to(src).as_posix()})
    return {"classes": len(rows), "missing": missing, "broken": broken}


def _flatten(src: pathlib.Path) -> None:
    """jadx may keep BOOT-INF/classes or WEB-INF/classes; the ledger expects package paths."""
    for prefix in ("BOOT-INF/classes", "WEB-INF/classes"):
        d = src / prefix
        if not d.is_dir():
            continue
        for f in list(d.rglob("*")):
            if f.is_file():
                out = src / f.relative_to(d)
                out.parent.mkdir(parents=True, exist_ok=True)
                if not out.exists():
                    shutil.move(str(f), str(out))
        shutil.rmtree(d, ignore_errors=True)
        top = d.parent
        try:
            if top != src and not any(top.iterdir()):
                top.rmdir()
        except OSError:
            pass


def _extract_poms(jar: pathlib.Path, src: pathlib.Path) -> int:
    """jadx is run without resources; embedded poms keep dependency scanning alive."""
    n = 0
    with zipfile.ZipFile(jar) as zf:
        for info in zf.infolist():
            if info.is_dir():
                continue
            name = _member(info.filename)
            for prefix in ("BOOT-INF/classes/", "WEB-INF/classes/"):
                if name.startswith(prefix):
                    name = name[len(prefix):]
                    break
            if not re.fullmatch(r"META-INF/maven/[^/]+/[^/]+/pom\.xml", name):
                continue
            if info.file_size > 2_000_000:
                continue
            out = src / name
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_bytes(zf.read(info))
            n += 1
    return n


def _names(rows: list[dict], n: int = 6) -> str:
    return "、".join(str(r["path"]) for r in rows[:n]) + ("…" if len(rows) > n else "")


def _recovered_gaps(src: pathlib.Path, jar: str) -> tuple[list[str], dict]:
    now = inventory(src, jar)
    gaps = []
    if now["missing"]:
        gaps.append(f"反编译后仍有 {len(now['missing'])} 个类缺失（{_names(now['missing'])}）")
    if now["broken"]:
        gaps.append(f"{len(now['broken'])} 个反编译文件仍含失败标记（{_names(now['broken'])}）")
    return gaps, now


def _write(src: pathlib.Path, jar: str, files) -> tuple[int, list[str]]:
    allowed = {c["path"] for c in classes(jar)}
    written, bad = 0, []
    base = src.resolve()
    for item in files if isinstance(files, list) else []:
        if not isinstance(item, dict):
            continue
        rel = str(item.get("path") or "").replace("\\", "/").lstrip("/")
        text = item.get("content")
        if rel not in allowed or not isinstance(text, str) or not text.strip() or len(text) > MAX_FILE:
            bad.append(rel or "（没有路径）")
            continue
        target = (src / rel).resolve()
        if base not in target.parents or target.suffix != ".java":
            bad.append(rel)
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
        written += 1
    return written, bad


def _fill(jar: pathlib.Path, src: pathlib.Path, inv: dict) -> tuple[list[str], int]:
    """Ask an agent to compare jar and jadx output. Never writes outside the tree."""
    errors = [str(x)[:300] for x in (inv.get("errors") or [])][:40]
    if not inv["missing"] and not inv["broken"] and not errors:
        return [], 0
    ok, why = agents.ready()
    if not ok:
        return [f"没有 agent 比对补全：{why}"], 0
    if agents.access() == "readonly":
        return ["没有 agent 比对补全：readonly 档没有 shell，无法用 javap 读原始 jar"], 0
    proc.stage("agent 比对 jar 与反编译结果")
    spec = {"type": "jadx", "root": str(src), "jar": str(jar),
            "inventory": {"classes": inv["classes"],
                          "missing": [x["path"] for x in inv["missing"][:80]],
                          "broken": [x["path"] for x in inv["broken"][:80]],
                          "errors": errors,
                          "missing_total": len(inv["missing"]), "broken_total": len(inv["broken"]),
                          "errors_total": len(errors)}}
    got = agents.run(spec)
    if not got.get("ok"):
        return [f"agent 比对补全没有完成：{str(got.get('error') or '')[:300]}"], 0
    value = got.get("value") or {}
    written, bad = _write(src, str(jar), value.get("files"))
    gaps = []
    if bad:
        gaps.append(f"agent 返回的 {len(bad)} 个文件不在可补全范围，已丢弃（{_names([{'path': x} for x in bad[:6]])}）")
    rest, _ = _recovered_gaps(src, str(jar))
    if errors and not written and not rest:
        rest.append(f"jadx 报告了 {len(errors)} 条反编译错误，未生成可确认的补全")
    return gaps + rest, written


def _errors(stderr: str) -> list[str]:
    return [line.strip()[:300] for line in (stderr or "").splitlines()
            if re.search(r"\bERROR\b|failed to decompile|can't decompile|not decompiled", line, re.I)][:40]


def _fill_state(gaps: list[str]) -> str:
    if any("没有 agent 比对补全" in g or "readonly" in g for g in gaps):
        return "skipped"
    if any("agent 比对补全没有完成" in g for g in gaps):
        return "failed"
    return "done"


def prepare_jar(jar: str, source_dir: str | pathlib.Path | None = None, force: bool = False) -> dict:
    """Decompile once per jar content; reuse the tree, including agent repairs."""
    j = pathlib.Path(jar).resolve()
    if not is_archive(str(j)):
        return {"ok": False, "error": f"不是 jar/war 文件：{jar}"}
    src = pathlib.Path(source_dir) if source_dir else source_dir_for_jar(str(j))
    work = src.parent
    work.mkdir(parents=True, exist_ok=True)
    state_file = work / "state.json"
    with store.lock(state_file):
        state = store.read(state_file, {})
        content = _content(j)
        same_tool = not available() or not state.get("key") or state["key"] == f"{content}|{version()}|{FILL_VERSION}"
        if not force and same_tool and state.get("content") == content and src.is_dir() and any(_source_files(src)):
            gaps = list(state.get("gaps") or [])
            if gaps and state.get("fill") in ("skipped", "failed"):
                inv = inventory(src, j)
                inv["errors"] = list(state.get("errors") or [])
                again, written = _fill(j, src, inv)
                if again:
                    gaps = again
                else:
                    gaps, now = _recovered_gaps(src, str(j))
                    state["classes"] = now["classes"]
                state.update(recovered=state.get("recovered", 0) + written, gaps=gaps, fill=_fill_state(gaps))
                store.write(state_file, state)
                return {"ok": True, "root": str(src), "jar": str(j), "reused": True,
                        "classes": state.get("classes", 0), "recovered": state.get("recovered", 0),
                        "gaps": gaps, "decompiled": True}
            return {"ok": True, "root": str(src), "jar": str(j), "reused": True,
                    "classes": state.get("classes", 0), "recovered": state.get("recovered", 0),
                    "gaps": gaps, "decompiled": True}
        if not available():
            return _failed("没有找到 jadx：运行 tools/setup.ps1 或 tools/setup.sh，或在设置里填 JADX_BIN")
        key = _key(j)
        tmp = work / f"src-{uuid.uuid4().hex[:8]}"
        proc.stage(f"反编译 {j.name}")
        try:
            r = proc.run(_argv() + ["--no-resources", "--show-bad-code", "-d", str(tmp), str(j)], timeout=TIMEOUT_S)
        except subprocess.TimeoutExpired:
            shutil.rmtree(tmp, ignore_errors=True)
            return _failed(f"jadx 超时（{TIMEOUT_S}s）")
        except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
            shutil.rmtree(tmp, ignore_errors=True)
            return _failed(f"jadx 运行失败：{exc}")
        made = len(list(_source_files(tmp))) if tmp.is_dir() else 0
        tail = (r.stderr or "").strip().splitlines()[-10:]
        if not made:
            shutil.rmtree(tmp, ignore_errors=True)
            return _failed(f"jadx 没有产出源码（exit={r.returncode}）", tail=tail)
        old = work / f"old-{uuid.uuid4().hex[:8]}"
        try:
            if src.exists():
                src.rename(old)
            tmp.rename(src)
        except OSError as exc:
            shutil.rmtree(tmp, ignore_errors=True)
            if old.exists() and not src.exists():
                old.rename(src)
            return _failed(f"反编译结果不能放到项目目录：{exc}")
        shutil.rmtree(old, ignore_errors=True)
        try:
            _flatten(src)
            _extract_poms(j, src)
            inv = inventory(src, j)
            inv["errors"] = _errors(r.stderr)
            gaps, written = _fill(j, src, inv)
        except (OSError, ValueError, zipfile.BadZipFile) as exc:
            return _failed(f"jar 内容无法解析：{exc}")
        if made and not inv["missing"] and not inv["broken"]:
            gaps = []
        logging.info("jadx", "decompiled", jar=str(j), classes=inv["classes"], files=made,
                     recovered=written, gaps=len(gaps))
        store.write(state_file, {"key": key, "content": content, "jar": str(j), "at": time_text(),
                                 "classes": inv["classes"], "recovered": written, "gaps": gaps,
                                 "errors": inv.get("errors") or [], "fill": _fill_state(gaps)})
        return {"ok": True, "root": str(src), "jar": str(j), "reused": False,
                "classes": inv["classes"], "recovered": written, "gaps": gaps, "decompiled": True}


def _failed(error: str, **extra) -> dict:
    logging.warn("jadx", "decompile failed", error=error[:300])
    return {"ok": False, "error": error, **extra}


def prepare_project(project: dict, force: bool = False) -> dict:
    """The source root a task should scan. A plain source project is left alone."""
    path = pathlib.Path(project.get("path") or "")
    if project.get("decompiled") and project.get("jar"):
        if not is_archive(str(project["jar"])):
            return {"ok": False, "error": f"反编译项目的「编译产物」需要 jar / war 文件：{project['jar']}"}
        return prepare_jar(str(project["jar"]), source_dir=path, force=force)
    if is_archive(str(path)):
        got = prepare_jar(str(path), force=force)
        if got.get("ok"):
            got["legacy"] = True
        return got
    if not path.exists():
        return {"ok": False, "error": f"路径不存在: {path}"}
    return {"ok": True, "root": str(path), "gaps": [], "decompiled": False, "reused": True}


def forget(project: dict) -> None:
    """A removed jar project leaves no decompiled tree behind; a source project is untouched."""
    path = pathlib.Path(project.get("path") or "").resolve()
    root = WORK.resolve()
    if project.get("decompiled") and (path == root or root in path.parents):
        shutil.rmtree(path.parent if path.name == "src" else path, ignore_errors=True)


def time_text() -> str:
    import time
    return time.strftime("%Y-%m-%d %H:%M:%S")


# ---- the fill task ------------------------------------------------------------
SYSTEM = """你负责补全 Java 反编译结果。原始 jar 是唯一事实来源，jadx 输出只是线索。

你有 shell，可以运行：
- `jar tf <jar>`：看 jar 里有哪些类文件
- `javap -p -c -classpath <jar> <完整类名>`：读字节码
- 读反编译目录里的 .java 对照

要做的事：
1. 找出 jadx 输出缺失的顶层类，以及含 `JADX ERROR` / `Method not decompiled` 的文件。
2. 只用字节码能证实的行为重写缺失或失败的方法/类。保持包名、类名、方法签名、字段名不变；
   能确定的语句才写，不要把猜测写成结论，不要补业务含义。
3. 无法可靠恢复的，写进 missing，说明缺哪些方法、为什么。

补全文件以完整 Java 源码返回，path 是相对反编译目录的 .java 路径，必须对应 jar 里的一个顶层类。
不要修改任何文件，不要运行被审项目的代码，不要联网。最后用 sd_submit 提交。

答案必须是 JSON：
{"files":[{"path":"com/x/A.java","content":"package com.x; ...","reason":"..."}],
 "missing":[{"class":"com.x.B","methods":["run"],"why":"..."}],
 "notes":"..."}"""

SCHEMA = {"type": "object", "required": ["files", "missing"], "properties": {
    "files": {"type": "array", "items": {"type": "object", "required": ["path", "content"], "properties": {
        "path": {"type": "string"}, "content": {"type": "string"}, "reason": {"type": "string"}}}},
    "missing": {"type": "array", "items": {"type": "object", "properties": {
        "class": {"type": "string"}, "methods": {"type": "array", "items": {"type": "string"}}, "why": {"type": "string"}}}},
    "notes": {"type": "string"}}}


def task(spec: dict) -> agents.Task:
    jar = str(spec["jar"])
    try:
        allowed = {c["path"] for c in classes(jar)}
    except (OSError, ValueError, zipfile.BadZipFile):
        allowed = set()
    inv = spec.get("inventory") or {}
    java = _java()
    tools = f"\njavap / jar 在 {pathlib.Path(java).parent}；PATH 里没有时用绝对路径。" if java else ""
    prompt = (f"原始 jar：{jar}\n反编译目录：{spec['root']}\n"
              f"jadx 输出共 {inv.get('classes', 0)} 个顶层类；缺失 {inv.get('missing_total', 0)} 个，"
              f"含失败标记 {inv.get('broken_total', 0)} 个。\n"
              f"缺失类（最多列出 80 个）：{', '.join(inv.get('missing') or []) or '无'}\n"
              f"含失败标记的文件：{', '.join(inv.get('broken') or []) or '无'}\n"
              f"jadx 报告的错误（最多 40 条）：{' | '.join(inv.get('errors') or []) or '无'}\n"
              "先用 jar tf / javap 自己核对，再决定补哪些。" + tools)

    def validate(raw: dict) -> tuple:
        if not isinstance(raw, dict):
            return None, "答案必须是 JSON 对象"
        files, bad = [], []
        for item in raw.get("files") if isinstance(raw.get("files"), list) else []:
            if not isinstance(item, dict):
                continue
            rel = str(item.get("path") or "").replace("\\", "/").lstrip("/")
            text = item.get("content")
            if rel not in allowed or not rel.endswith(".java"):
                bad.append(f"{rel or '（没有路径）'} 不对应 jar 里的类")
            elif not isinstance(text, str) or not text.strip() or len(text) > MAX_FILE:
                bad.append(f"{rel} 的内容为空或超过 {MAX_FILE} 字")
            elif len(files) >= MAX_FILES:
                bad.append(f"一次最多补 {MAX_FILES} 个文件")
            else:
                files.append({"path": rel, "content": text, "reason": str(item.get("reason") or "")[:300]})
        if bad:
            return None, "；".join(bad[:6])
        missing = []
        for item in raw.get("missing") if isinstance(raw.get("missing"), list) else []:
            if isinstance(item, dict):
                missing.append({"class": str(item.get("class") or "")[:200],
                                "methods": [str(x)[:120] for x in (item.get("methods") or [])[:30]],
                                "why": str(item.get("why") or "")[:500]})
        return {"files": files, "missing": missing[:200], "notes": str(raw.get("notes") or "")[:1000]}, ""

    return agents.Task("jadx", SYSTEM, prompt, SCHEMA, validate)
