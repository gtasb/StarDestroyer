"""Check what this machine still needs, and say how to fix each item."""

import pathlib
import shutil
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

FAILED: list[str] = []


def run(cmd: list[str]) -> tuple[bool, str]:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=15)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, str(exc)
    text = (p.stdout or p.stderr or "").strip().splitlines()
    return p.returncode == 0, text[0] if text else ""


def found(given: str) -> str:
    if not given:
        return ""
    p = pathlib.Path(given)
    if p.is_file():
        return str(p)
    return shutil.which(given) or ""


def check(name: str, ok: bool, detail: str, fix: str) -> None:
    print(("OK    " if ok else "缺失  ") + f"{name:<12} {detail}")
    if not ok:
        print(f"      修复：{fix}")
        FAILED.append(name)


def main() -> int:
    from core import config, providers
    from core import rg, jadx
    from core import sca
    from core.engines import opengrep, tabby
    from core import agents, hardcoded

    config.apply()

    check("Python", sys.version_info >= (3, 11), ".".join(map(str, sys.version_info[:3])), "安装 Python 3.11 或更高：https://www.python.org/downloads/")

    node = shutil.which("node")
    ok, version = run([node, "--version"]) if node else (False, "没有找到")
    major = 0
    if ok and version.startswith("v"):
        try:
            major = int(version[1:].split(".")[0])
        except ValueError:
            major = 0
    check("Node.js", bool(node) and major >= 18, version if node else "没有找到", "安装 Node.js 18 或更高：https://nodejs.org/")

    java = shutil.which("java")
    ok, version = run([java, "-version"]) if java else (False, "没有找到")
    check("Java", bool(java) and ok, version if java else "没有找到", "jadx 反编译、Tabby 调用图和 Java 自动编译需要 JDK 17+；安装后把 BUILD_JAVA_HOME 指过去")

    tools = [
        ("Opengrep", opengrep.binary(), "OPENGREP_BIN", "python tools/install.py 或设置 OPENGREP_BIN"),
        ("Tabby", tabby.jar(), "TABBY_JAR", "python tools/install.py 或设置 TABBY_JAR 指向 tabby.jar"),
        ("gitleaks", hardcoded.binary(), "GITLEAKS_BIN", "python tools/install.py 或设置 GITLEAKS_BIN"),
        ("OpenSCA", sca.opensca_bin(), "OPENSCA_BIN", "python tools/install.py 或设置 OPENSCA_BIN"),
        ("ripgrep", rg.binary(), "RG_BIN", "python tools/install.py 或设置 RG_BIN"),
        ("jadx", jadx.binary(), "JADX_BIN", "python tools/install.py 或设置 JADX_BIN 指向 jadx 启动脚本"),
    ]
    for name, path, env, fix in tools:
        real = found(path)
        check(name, bool(real), real or "没有找到", f"{fix}（当前变量 {env}）")

    dsh = found(agents.dsh_bin())
    check("dsh", bool(dsh), dsh or "没有找到", "npm install -g @deepseek-ai/dsh，或设置 DSH_BIN")

    why = providers.why_not()
    check("模型服务商", not why, providers.label() if not why else why, "在控制台「设置」里选服务商并填 API key")

    print()
    if FAILED:
        print("还需要处理：" + "、".join(FAILED))
        return 1
    print("全部就绪。运行 python web/run.py，打开 http://127.0.0.1:8770")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
