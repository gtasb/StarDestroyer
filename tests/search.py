"""Code search: ripgrep over the audited tree, with the project's own ignore
files unable to hide anything and secret files never searched.

Offline. Skips with a reason when ripgrep is not installed.
"""

import json
import os
import pathlib
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import _env  # noqa: F401
from core import rg

FAILED: list[str] = []


def check(name: str, ok: bool, detail="") -> None:
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else f"  -> {detail}"))
    if not ok:
        FAILED.append(name)


def write(base: pathlib.Path, files: dict[str, str]) -> pathlib.Path:
    for rel, text in files.items():
        f = base / rel
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(text, encoding="utf-8")
    return base


def main() -> int:
    if not rg.available():
        print("SKIP: 没有安装 ripgrep（RG_BIN、PATH 和 .work/rg 里都没有）")
        return 0
    with tempfile.TemporaryDirectory() as d:
        tmp = pathlib.Path(d)
        src = write(tmp / "tree", {
            "normal.java": "class N { String a = \"TOKEN\"; String b = \"TOKEN\"; String c = \"TOKEN\"; }\n",
            "ignored.java": "class I { String a = \"TOKEN\"; }\n",
            ".hidden.java": "class H { String a = \"TOKEN\"; }\n",
            ".gitignore": "ignored.java\n",
            ".rgignore": ".hidden.java\n",
            "ripgreprc": "--glob=!normal.java\n",
            ".env": "TOKEN=secret\n",
            "deploy/key.pem": "TOKEN\n",
            "credentials.json": "{\"token\": \"TOKEN\"}\n",
        })
        outside = write(tmp / "outside", {"other.java": "TOKEN\n"})

        got = rg.search(src, "TOKEN")
        check("a search runs", got["ok"], got)
        files = {h["file"] for h in got["hits"]}
        check(".gitignore cannot hide a file", "ignored.java" in files, files)
        check(".rgignore and ripgreprc cannot hide a file (and hidden files are searched)",
              ".hidden.java" in files and "normal.java" in files, files)
        check("secret files are never returned", files == {"normal.java", "ignored.java", ".hidden.java"}, files)
        check("line numbers and text come back",
              all(h["line"] == 1 and "TOKEN" in h["text"] for h in got["hits"]), got["hits"][:2])

        os.environ["RIPGREP_CONFIG_PATH"] = str(src / "ripgreprc")
        try:
            got = rg.search(src, "TOKEN")
            check("a config file pointed at by the environment is not read", "normal.java" in {h["file"] for h in got["hits"]}, got)
        finally:
            os.environ.pop("RIPGREP_CONFIG_PATH", None)

        capped = rg.search(src, "TOKEN", max_results=2)
        check("the result cap is honoured and reported", capped["truncated"] and len(capped["hits"]) == 2, capped)

        only_java = rg.search(src, "TOKEN", include="*.java")
        check("include narrows the search", only_java["ok"] and {h["file"] for h in only_java["hits"]} == files, only_java)

        check("no match is not an error", rg.search(src, "NO_SUCH_TOKEN") == {"ok": True, "hits": [], "truncated": False, "limit": 200})
        check("a path outside the project is refused", "越界" in rg.search(src, "TOKEN", path="../outside")["error"])
        check("an absolute path outside the project is refused", "越界" in rg.search(src, "TOKEN", path=str(outside))["error"])
        check("an include cannot turn into an exclusion", "include" in rg.search(src, "TOKEN", include="!*.java").get("error", ""))

        real = rg.binary
        try:
            rg.binary = lambda: ""
            missing = rg.search(src, "TOKEN")
            check("no ripgrep is said plainly", not missing["ok"] and missing["error"] == "没有安装 ripgrep", missing)
        finally:
            rg.binary = real

        env = {**os.environ, "SD_AUDIT_ROOT": str(src), "STARDESTROYER_PYTHON": sys.executable}
        tool = ROOT / "core" / "agent_tool.py"

        def call(args):
            return subprocess.run([sys.executable, "-X", "utf8", str(tool), "sd_grep"],
                                  input=json.dumps(args), capture_output=True, text=True, encoding="utf-8",
                                  errors="replace", env=env, cwd=str(ROOT), timeout=120)
        out = call({"pattern": "TOKEN", "path": str(src)})
        check("sd_grep searches the audited tree", "normal.java" in out.stdout and "key.pem" not in out.stdout, out.stdout[:300])
        out = call({"pattern": "TOKEN", "path": str(outside)})
        check("sd_grep refuses a path outside the root", "路径越界" in out.stdout, out.stdout[:300])
        out = call({"pattern": "TOKEN", "path": str(src), "include": "*.java"})
        check("sd_grep takes an include", "normal.java" in out.stdout and ".env" not in out.stdout, out.stdout[:300])

    print("FAILED: " + ", ".join(FAILED) if FAILED else "ALL PASS")
    return 1 if FAILED else 0


if __name__ == "__main__":
    raise SystemExit(main())
