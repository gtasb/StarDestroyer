"""The installer: lock parsing, mirror rewrite, hash checks, safe archives.

Offline. Uses file:// URLs and temporary trees; nothing is downloaded.
"""

import hashlib
import importlib.util
import json
import pathlib
import shutil
import subprocess
import sys
import tarfile
import tempfile
import zipfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
FAILED: list[str] = []


def check(name: str, ok: bool, detail="") -> None:
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else f"  -> {detail}"))
    if not ok:
        FAILED.append(name)


def load_installer():
    spec = importlib.util.spec_from_file_location("sd_install", ROOT / "tools" / "install.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def main() -> int:
    inst = load_installer()
    check("the lock file is valid JSON with every tool",
          set(json.loads((ROOT / "tools" / "lock.json").read_text(encoding="utf-8"))["tools"]) ==
          {"opengrep", "tabby", "gitleaks", "opensca", "ripgrep", "jadx"})
    check("a mirror replaces the GitHub prefix, not the repository path",
          inst.mirror_url("https://github.com/o/r/releases/download/v1/x.zip", "https://ghproxy.net/https://github.com/")
          == "https://ghproxy.net/https://github.com/o/r/releases/download/v1/x.zip")
    check("no mirror leaves the official URL alone", inst.mirror_url("https://github.com/o/r/x.zip", "") == "https://github.com/o/r/x.zip")
    root = ROOT.resolve()
    check("the jadx lock entry places its launcher and fat jar",
          inst.target_for({"from": "bin/jadx", "to": ".work/jadx/bin/", "flat": True}, "bin/jadx") == root / ".work/jadx/bin/jadx"
          and inst.target_for({"from": "lib/*.jar", "to": ".work/jadx/lib/", "flat": True}, "lib/jadx-1.5.7-all.jar") == root / ".work/jadx/lib/jadx-1.5.7-all.jar")

    for bad in ("/etc/passwd", "C:/x", "../x", "a/../../x"):
        try:
            inst.safe_parts(bad)
            check(f"archive member {bad!r} is refused", False)
        except ValueError:
            check(f"archive member {bad!r} is refused", True)

    with tempfile.TemporaryDirectory() as d:
        tmp = pathlib.Path(d)
        real_root, real_work = inst.ROOT, inst.WORK
        inst.ROOT, inst.WORK = tmp, tmp / ".work"
        try:
            payload = b"#!/bin/sh\necho ok\n"
            src = tmp / "tool.bin"
            src.write_bytes(payload)
            entry = {"url": src.as_uri(), "sha256": sha(payload), "kind": "file", "to": ".work/bin/tool", "check": [".work/bin/tool"]}
            inst.install("plain", {"version": "1"}, entry, "linux", "")
            got = tmp / ".work" / "bin" / "tool"
            check("a single-file tool is downloaded, checked and placed", got.read_bytes() == payload, got)

            # Existing target: no download is attempted, even with an impossible URL.
            inst.install("plain", {"version": "1"}, {**entry, "url": "https://127.0.0.1:1/nope"}, "linux", "")
            check("a tool already in place is skipped", got.read_bytes() == payload)

            zip_path = tmp / "bundle.zip"
            with zipfile.ZipFile(zip_path, "w") as zf:
                zf.writestr("rules/sinks.json", '{"a":1}')
                zf.writestr("rules/sub/more.json", "{}")
                zf.writestr("bin/tool.exe", "exe")
                zf.writestr("pkg/lib/a.jar", "a")
                zf.writestr("pkg/lib/b.jar", "b")
            zentry = {"url": zip_path.as_uri(), "sha256": sha(zip_path.read_bytes()), "kind": "zip", "extract": [
                {"from": "rules/*", "to": "dist/"},
                {"from": "bin/tool.exe", "to": "dist/tool.exe"},
                {"from": "pkg/lib/*.jar", "to": "dist/lib/", "flat": True},
            ], "check": ["dist/rules/sinks.json", "dist/tool.exe", "dist/lib/a.jar", "dist/lib/b.jar"]}
            inst.install("bundle", {"version": "1"}, zentry, "windows", "")
            check("a zip keeps rules/ under the target directory", (tmp / "dist" / "rules" / "sinks.json").is_file())
            check("a zip file can name an exact target", (tmp / "dist" / "tool.exe").read_text() == "exe")
            check("flat extraction drops the archive's own directories",
                  (tmp / "dist" / "lib" / "a.jar").read_text() == "a" and (tmp / "dist" / "lib" / "b.jar").read_text() == "b")

            tar_path = tmp / "bundle.tar.gz"
            with tarfile.open(tar_path, "w:gz") as tf:
                info = tarfile.TarInfo("pkg-1/tool")
                data = b"tar-tool"
                info.size = len(data)
                tf.addfile(info, __import__("io").BytesIO(data))
            tentry = {"url": tar_path.as_uri(), "sha256": sha(tar_path.read_bytes()), "kind": "tar.gz",
                      "extract": [{"from": "*/tool", "to": "bin/tool"}], "check": ["bin/tool"]}
            inst.install("tarball", {"version": "1"}, tentry, "linux", "")
            check("a tar.gz member can be placed at an exact path", (tmp / "bin" / "tool").read_text() == "tar-tool")

            bad_path = tmp / "bad.zip"
            with zipfile.ZipFile(bad_path, "w") as zf:
                zf.writestr("../evil.txt", "x")
            try:
                inst.extract_zip(bad_path, [{"from": "*", "to": "out/"}])
                check("a zip that tries to escape is refused", False)
            except ValueError:
                check("a zip that tries to escape is refused", not (tmp / "evil.txt").exists() and not (tmp.parent / "evil.txt").exists())

            before = tmp / "before.bin"
            before.write_bytes(b"x")
            bad_entry = {"url": before.as_uri(), "sha256": "0" * 64, "kind": "file", "to": "bin/bad", "check": ["bin/bad"]}
            try:
                inst.install("bad", {"version": "1"}, bad_entry, "linux", "")
                check("a checksum mismatch stops before anything is placed", False)
            except RuntimeError as exc:
                check("a checksum mismatch stops before anything is placed",
                      not (tmp / "bin" / "bad").exists() and "SHA-256" in str(exc), str(exc))
        finally:
            inst.ROOT, inst.WORK = real_root, real_work

    doctor = subprocess.run([sys.executable, "-X", "utf8", str(ROOT / "tools" / "doctor.py")],
                            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=180)
    out = doctor.stdout
    check("doctor names every tool", all(n in out for n in ("Opengrep", "Tabby", "gitleaks", "OpenSCA", "ripgrep", "jadx")), out)
    check("doctor gives a fix for what is missing, or says all is ready",
          "修复：" in out or "全部就绪" in out, out)

    sh = subprocess.run(["bash", "-n", str(ROOT / "tools" / "setup.sh")], capture_output=True, text=True,
                        encoding="utf-8", errors="replace")
    check("setup.sh parses", sh.returncode == 0, sh.stderr)
    help_ = subprocess.run(["bash", str(ROOT / "tools" / "setup.sh"), "--help"], capture_output=True, text=True,
                           encoding="utf-8", errors="replace")
    check("setup.sh explains its options", help_.returncode == 0 and "--mirror" in (help_.stdout or ""), help_)

    print("FAILED: " + ", ".join(FAILED) if FAILED else "ALL PASS")
    return 1 if FAILED else 0


if __name__ == "__main__":
    raise SystemExit(main())
