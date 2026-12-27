"""Build a Windows x64 distribution from the native release workspace."""
import hashlib
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tempfile
import zipfile


ROOT = Path(__file__).resolve().parents[1]
BIN = ROOT / "_build/native/release/build/shop1111"
DEPS = ROOT / ".mooncakes"
ASSETS = ROOT / "scripts/windows"
SCENARIOS = {
    "no-api": 2,
    "singbox-tun-no-api": 8,
    "local-exits": 14,
    "auto-logs": 18,
    "tcp-evidence": 20,
}


def webview_sdk():
    if "MOONVIEW_WEBVIEW2_SDK_DIR" in os.environ:
        return Path(os.environ["MOONVIEW_WEBVIEW2_SDK_DIR"])
    moonview = DEPS / "Nanaloveyuki/moonview"
    local = moonview / ".tools/webview2"
    if (local / "build/native/x64/WebView2LoaderStatic.lib").is_file():
        return local
    # Use the same SDK as the static loader linked by moonview.
    builder = (moonview / "build.js").read_text(encoding="utf-8-sig")
    version = re.search(r'const WEBVIEW2_VERSION = "([\d.]+)"', builder)
    if not version:
        raise RuntimeError("Specify the SDK directory via MOONVIEW_WEBVIEW2_SDK_DIR")
    cache = Path(os.environ.get("MOONVIEW_WEBVIEW2_CACHE_DIR",
                                Path(os.environ["LOCALAPPDATA"]) / "moonview/webview2"))
    return cache / version[1]


def package(archive):
    # Explicit lists keep local databases, credentials and raw recordings out.
    for name in ("netwhere", "netwhered", "netwhere-tray", "netwhere-ui"):
        module = "netwhere-gui" if "-" in name else "netwhere/cmd"
        exe = (BIN / module / name / (name + ".exe")).read_bytes()
        pe = struct.unpack_from("<I", exe, 60)[0]
        if exe[:2] != b"MZ" or exe[pe:pe + 6] != b"PE\0\0\x64\x86":
            raise ValueError(f"{name}.exe is not Windows x64")
        archive.writestr(name + ".exe", exe)
    archive.write(ROOT / "rules/builtin.txt", "builtin-rules.txt")
    for name in SCENARIOS:
        for ext in (".manifest.json", ".ndjson"):
            path = "testdata/scenarios/" + name + ext
            archive.write(ROOT / path, path)
        report = f"testdata/scenarios/{name}.md"
        if (ROOT / report).is_file():
            archive.write(ROOT / report, report)
    for name in ("demo.cmd", "README.txt"):
        text = (ASSETS / name).read_text(encoding="utf-8-sig").replace("\n", "\r\n")
        archive.writestr(name, text.encode("utf-8-sig" if name.endswith(".txt") else "utf-8"))
    for doc in ("README.md", "LICENSE", "rules/LICENSE.v2fly"):
        archive.write(ROOT / doc, doc)
    core = Path(shutil.which("moonc")).resolve().parents[1] / "lib/core"
    for name in ("LICENSE", "NOTICE"):
        archive.write(core / name, "licenses/moonbitlang/core/" + name)
    for dep in ("moonbitlang/async", "moonbit-community/sqlite3", "justjavac/tray",
                "Nanaloveyuki/moonview", "Nanaloveyuki/ajni", "Nanaloveyuki/dynlib"):
        for name in ("LICENSE", "NOTICE", "THIRD_PARTY_NOTICES.md"):
            source = DEPS / dep / name
            if name == "LICENSE" or source.is_file():
                archive.write(source, f"licenses/{dep}/{name}")
    sdk = webview_sdk()
    for name in ("LICENSE.txt", "NOTICE.txt"):
        archive.write(sdk / name, "licenses/WebView2/" + name)


def smoke_test(path):
    # Run only extracted files from outside the checkout, without development tools.
    with tempfile.TemporaryDirectory(prefix="netwhere test ") as work:
        with zipfile.ZipFile(path) as archive:
            archive.extractall(work)
        env = {k: v for k, v in os.environ.items() if not k.upper().startswith("MOON")}
        system = Path(os.environ["SystemRoot"]) / "System32"
        env["PATH"] = str(system)
        for name, count in SCENARIOS.items():
            result = subprocess.run(
                [Path(work) / "netwhere.exe", "verify", f"testdata/scenarios/{name}.manifest.json"],
                cwd=work, env=env, check=True, capture_output=True, timeout=30,
            )
            if sum(line.startswith(b"PASS ") for line in result.stdout.splitlines()) != count:
                raise RuntimeError(f"{name}: expected {count} passes, got {result.stdout!r}")
        result = subprocess.run(
            [system / "cmd.exe", "/d", "/c", "demo.cmd"], cwd=work, env=env,
            input=b"Q\r\n", capture_output=True, timeout=20, check=True,
        )
        if b"bound-off-tun (certain)" not in result.stdout:
            raise RuntimeError(f"Demo failed: {result.stdout!r} {result.stderr!r}")
        print(f"Offline demo and {sum(SCENARIOS.values())} scenario checks passed")


if __name__ == "__main__":
    out = ROOT / "_build/dist/netwhere-windows-x64.zip"
    out.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED) as bundle:
        package(bundle)
    smoke_test(out)
    digest = hashlib.sha256(out.read_bytes()).hexdigest()
    out.with_suffix(".zip.sha256").write_bytes(f"{digest}  {out.name}\n".encode("ascii"))
    print(f"{out}  SHA256 {digest}")
