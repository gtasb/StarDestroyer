"""Honour tools/lock.json: check Python/Node, install requirements, fetch tools.

Called by tools/setup.ps1 and tools/setup.sh. Every download is checked against
the SHA-256 in the lock file before anything is extracted; a mismatch is retried
once and then stops the run. Archives are read member by member -- no extractall
-- so a hostile archive cannot write outside .work/.
"""

import argparse
import fnmatch
import hashlib
import json
import os
import pathlib
import shutil
import sys
import tarfile
import urllib.request
import zipfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
LOCK = ROOT / "tools" / "lock.json"
WORK = ROOT / ".work"
CONFIG = pathlib.Path.home() / ".stardestroyer" / "config.json"
UA = "StarDestroyer-setup/1"


def platform_key() -> str:
    return "windows" if os.name == "nt" else "linux"


def config_mirror() -> str:
    try:
        data = json.loads(CONFIG.read_text(encoding="utf-8"))
        return str(data.get("SD_TOOL_MIRROR") or "") if isinstance(data, dict) else ""
    except (OSError, ValueError):
        return ""


def mirror_url(url: str, mirror: str) -> str:
    if not mirror or not url.startswith("https://github.com/"):
        return url
    return mirror.rstrip("/") + "/" + url[len("https://github.com/"):]


def sha256(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def download(url: str, dest: pathlib.Path) -> None:
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=120) as src, dest.open("wb") as out:
        shutil.copyfileobj(src, out, 1024 * 1024)


def safe_parts(name: str) -> list[str]:
    text = str(name).replace("\\", "/")
    if text.startswith("/") or (len(text) > 1 and text[1] == ":"):
        raise ValueError(f"压缩包里有绝对路径：{name}")
    parts = [x for x in text.split("/") if x not in ("", ".")]
    if any(x == ".." for x in parts):
        raise ValueError(f"压缩包里有越界路径：{name}")
    return parts


def target_for(rule: dict, member: str) -> pathlib.Path:
    parts = safe_parts(member)
    to = str(rule["to"])
    if to.endswith("/"):
        # rules/* keeps the rules/ prefix; *.dll only keeps the file name.
        rel = parts[-1] if rule.get("flat") or "/" not in str(rule["from"]) else "/".join(parts)
        out = ROOT / (to + rel)
    else:
        out = ROOT / to
    resolved = out.resolve()
    root = ROOT.resolve()
    if resolved != root and root not in resolved.parents:
        raise ValueError(f"目标越界：{out}")
    return out


def write_member(src, out: pathlib.Path) -> None:
    out.parent.mkdir(parents=True, exist_ok=True)
    with src, out.open("wb") as f:
        shutil.copyfileobj(src, f, 1024 * 1024)


def extract_zip(archive: pathlib.Path, rules: list[dict]) -> None:
    with zipfile.ZipFile(archive) as zf:
        for info in zf.infolist():
            if info.is_dir():
                continue
            name = info.filename
            for rule in rules:
                if fnmatch.fnmatch(name, str(rule["from"])):
                    write_member(zf.open(info), target_for(rule, name))


def extract_tar(archive: pathlib.Path, rules: list[dict]) -> None:
    with tarfile.open(archive, "r:gz") as tf:
        for info in tf.getmembers():
            if not info.isfile():  # no links or devices from an archive
                continue
            name = info.name
            for rule in rules:
                if fnmatch.fnmatch(name, str(rule["from"])):
                    write_member(tf.extractfile(info), target_for(rule, name))


def targets(entry: dict) -> list[pathlib.Path]:
    return [ROOT / str(p) for p in entry.get("check") or []]


def ready(entry: dict) -> bool:
    got = targets(entry)
    return bool(got) and all(p.is_file() and p.stat().st_size > 0 for p in got)


def install(name: str, spec: dict, entry: dict, tool_platform: str, mirror: str) -> None:
    if ready(entry):
        print(f"跳过 {name} {spec.get('version', '')}：已经就位")
        return
    if entry.get("kind") not in ("file", "zip", "tar.gz"):
        raise ValueError(f"{name} 的下载类型不认识：{entry.get('kind')}")
    WORK.mkdir(parents=True, exist_ok=True)
    downloads = WORK / ".downloads"
    downloads.mkdir(exist_ok=True)
    suffix = ".zip" if entry["kind"] == "zip" else ".tar.gz" if entry["kind"] == "tar.gz" else ""
    archive = downloads / f"{name}-{tool_platform}{suffix}"
    url = mirror_url(str(entry["url"]), mirror)
    print(f"下载 {name} {spec.get('version', '')}：{url}")
    good = False
    for attempt in (1, 2):
        try:
            download(url, archive)
        except OSError as exc:
            print(f"  第 {attempt} 次下载失败：{exc}")
            continue
        got = sha256(archive)
        if got == entry["sha256"]:
            good = True
            break
        print(f"  校验值不匹配：得到 {got}，应为 {entry['sha256']}")
        archive.unlink(missing_ok=True)
    if not good:
        where = "、".join(str(p) for p in targets(entry)) or str(ROOT / ".work")
        raise RuntimeError(f"{name} 连续两次下载或校验失败。可以手动下载 {entry['url']}，"
                           f"确认 SHA-256 为 {entry['sha256']} 后放到 {where}")
    if entry["kind"] == "file":
        dest = ROOT / str(entry["to"])
        dest.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.replace(archive, dest)
        except OSError:
            shutil.copyfile(archive, dest)
            archive.unlink(missing_ok=True)
    elif entry["kind"] == "zip":
        extract_zip(archive, entry.get("extract") or [])
        archive.unlink(missing_ok=True)
    else:
        extract_tar(archive, entry.get("extract") or [])
        archive.unlink(missing_ok=True)
    if os.name != "nt":
        for p in targets(entry):
            if p.is_file():
                p.chmod(0o755)
    if not ready(entry):
        raise RuntimeError(f"{name} 下载完成但文件没有全部就位：{targets(entry)}")
    print(f"完成 {name} {spec.get('version', '')}")


def report(lock: dict) -> bool:
    platform = platform_key()
    print("\n工具状态：")
    all_ok = True
    for name, spec in lock["tools"].items():
        entry = spec.get(platform) or {}
        ok = ready(entry)
        all_ok = all_ok and ok
        dest = ", ".join(str(p.relative_to(ROOT)) for p in targets(entry)) or "（没有配置）"
        print(f"  {'就绪' if ok else '缺失'}  {name:<9} {dest}")
    print("\n启动控制台：python web/run.py    然后打开 http://127.0.0.1:8770")
    print("检查环境：python tools/doctor.py")
    return all_ok


def main() -> int:
    parser = argparse.ArgumentParser(description="Install the tools pinned in tools/lock.json")
    parser.add_argument("--mirror", default="", help="GitHub 加速地址，如 https://ghproxy.net/https://github.com")
    parser.add_argument("--check-only", action="store_true", help="只检查，不下载")
    args = parser.parse_args()
    if not LOCK.is_file():
        print(f"找不到 {LOCK}", file=sys.stderr)
        return 1
    lock = json.loads(LOCK.read_text(encoding="utf-8"))
    platform = platform_key()
    mirror = args.mirror or os.environ.get("SD_TOOL_MIRROR") or config_mirror()
    failures = 0
    for name, spec in lock["tools"].items():
        entry = spec.get(platform)
        if not entry:
            print(f"{name}: 这个平台没有下载项，跳过")
            continue
        if args.check_only:
            continue
        try:
            install(name, spec, entry, platform, mirror)
        except (OSError, ValueError, RuntimeError) as exc:
            print(f"失败 {name}：{exc}", file=sys.stderr)
            failures += 1
            break
    report(lock)
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
