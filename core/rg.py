"""ripgrep, for the audit sessions and the console.

An audited project may ship .gitignore, .rgignore or .ignore; none of them may
hide a file from the audit. Secret files are excluded here rather than left to
the session guard, so even an unguarded session cannot read them. No option that
writes files or runs a program is ever passed.
"""

import json
import os
import pathlib
import shutil
import subprocess

MAX_RESULTS = 200

# Matched against the basename at any depth. The guard knows the same names.
SECRET_GLOBS = ("!.env", "!.env.*", "!*.pem", "!*.key", "!*.p12", "!*.pfx", "!*.jks", "!*.keystore",
                "!id_rsa*", "!id_ed25519*", "!.npmrc", "!.pypirc", "!.netrc", "!.git-credentials",
                "!credentials", "!credentials.json")


def binary() -> str:
    """RG_BIN, then PATH, then the copy the setup script puts in .work/rg."""
    env = os.environ.get("RG_BIN", "").strip()
    if env:
        return env
    found = shutil.which("rg")
    if found:
        return found
    exe = "rg.exe" if os.name == "nt" else "rg"
    here = pathlib.Path(__file__).resolve()
    for base in (here.parents[1], here.parents[2]):
        local = base / ".work" / "rg" / exe
        if local.is_file():
            return str(local)
    return ""


def available() -> bool:
    return bool(binary())


def _inside(base: pathlib.Path, given: str) -> bool:
    # Textual first: resolving //host/share would connect to it.
    root = os.path.normcase(str(base)).rstrip("\\/")
    want = os.path.normcase(os.path.abspath(os.path.join(str(base), given)))
    return want == root or want.startswith(root + os.sep)


def _target(root, path) -> tuple[pathlib.Path, pathlib.Path]:
    base = pathlib.Path(root).resolve()
    rel = str(path or ".").strip() or "."
    if "\x00" in rel:
        raise ValueError("路径不合法")
    if not _inside(base, rel):
        raise ValueError("路径越界")
    full = pathlib.Path(rel) if os.path.isabs(rel) else base / rel
    target = full.resolve()
    if target != base and base not in target.parents:
        raise ValueError("路径越界")
    if not target.exists():
        raise ValueError(f"路径不存在：{rel}")
    return base, target


def search(root, pattern, path="", include="", case_sensitive=False, max_results=MAX_RESULTS) -> dict:
    """Matches as {file, line, text}; `truncated` says the cap was reached."""
    pattern = str(pattern or "")
    if not pattern.strip():
        return {"ok": False, "error": "搜索内容不能为空"}
    if len(pattern) > 500:
        return {"ok": False, "error": "搜索内容太长"}
    exe = binary()
    if not exe:
        return {"ok": False, "error": "没有安装 ripgrep"}
    include = str(include or "").strip()
    if include.startswith("!") or "\x00" in include:
        return {"ok": False, "error": "include 只能是包含规则，如 *.java"}
    if len(include) > 200:
        return {"ok": False, "error": "include 太长"}
    try:
        base, target = _target(root, path)
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}
    limit = max(1, min(int(max_results or MAX_RESULTS), MAX_RESULTS))

    cmd = [exe, "--json", "--no-ignore", "--hidden", "--no-messages", "--no-config",
           "--glob", "!.git", "--glob", "!.git/**"]
    if include:
        cmd += ["--glob", include]
    for glob in SECRET_GLOBS:  # last, so an include cannot bring them back
        cmd += ["--glob", glob]
    if not case_sensitive:
        cmd.append("--ignore-case")
    cmd += ["-e", pattern, "--", str(target)]

    hits, truncated = [], False
    try:
        proc = subprocess.Popen(cmd, cwd=str(base), stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    except OSError as exc:
        return {"ok": False, "error": f"ripgrep 无法启动：{exc}"}
    try:
        for raw in proc.stdout:
            try:
                event = json.loads(raw)
            except ValueError:
                continue
            if event.get("type") != "match":
                continue
            data = event.get("data") or {}
            text = str((data.get("lines") or {}).get("text") or "").rstrip("\r\n").replace("\r", " ").replace("\n", " ")
            try:
                rel = pathlib.Path(str((data.get("path") or {}).get("text") or "")).resolve().relative_to(base).as_posix()
            except ValueError:
                rel = str((data.get("path") or {}).get("text") or "")
            hits.append({"file": rel, "line": int(data.get("line_number") or 0), "text": text[:400]})
            if len(hits) > limit:
                hits.pop()
                truncated = True
                break
    finally:
        if proc.poll() is None:
            proc.kill()
        proc.wait()
    return {"ok": True, "hits": hits, "truncated": truncated, "limit": limit}
