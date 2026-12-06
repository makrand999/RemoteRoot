#!/usr/bin/env python3
"""Generate UdpMsgIds.java, compile FfNetworkMonitorModule into classes.dex, and bundle dist/ff-network-monitor.zip."""
import json
import os
import shutil
import subprocess
import zipfile
from pathlib import Path
from typing import Optional

ROOT = Path(__file__).resolve().parent


def _first_existing(candidates):
    for p in candidates:
        if p and Path(p).exists():
            return Path(p)
    return None


def _find_bcore_root() -> Path:
    for parent in [ROOT, *ROOT.parents]:
        if (parent / "Bcore" / "build.gradle").is_file():
            return parent
        if (parent / "remoteroot" / "Bcore" / "build.gradle").is_file():
            return parent / "remoteroot"
    raise SystemExit("Could not locate RemoteRoot/Bcore directory")


def _find_toolchain_dir() -> Optional[Path]:
    for parent in [ROOT, *ROOT.parents]:
        tc = parent / "toolchain"
        if tc.is_dir():
            return tc
    return None


BCORE_ROOT = _find_bcore_root()
TOOLCHAIN = _find_toolchain_dir()

JAVAC = _first_existing([
    Path(os.environ["JAVA_HOME"]) / "bin" / ("javac.exe" if os.name == "nt" else "javac") if os.environ.get("JAVA_HOME") else None,
    TOOLCHAIN / "java" / "jdk-21.0.13.1+2" / "bin" / "javac.exe" if TOOLCHAIN else None,
    TOOLCHAIN / "java" / "jdk-17.0.21+9" / "bin" / "javac.exe" if TOOLCHAIN else None,
    shutil.which("javac"),
])
SDK_ROOT = _first_existing([
    os.environ.get("ANDROID_HOME"),
    os.environ.get("ANDROID_SDK_ROOT"),
    TOOLCHAIN / "android-sdk" if TOOLCHAIN else None,
])
D8 = _first_existing([
    *(sorted((SDK_ROOT / "build-tools").glob("*/d8.bat"), reverse=True) if (SDK_ROOT and os.name == "nt") else []),
    *(sorted((SDK_ROOT / "build-tools").glob("*/d8"), reverse=True) if SDK_ROOT else []),
    shutil.which("d8"),
])
ANDROID_JAR = _first_existing([
    *(sorted((SDK_ROOT / "platforms").glob("android-*/android.jar"), reverse=True) if SDK_ROOT else []),
])
BCORE_JAR = _first_existing([
    BCORE_ROOT / "Bcore" / "build" / "intermediates" / "compile_library_classes_jar" / "release" / "bundleLibCompileToJarRelease" / "classes.jar",
    BCORE_ROOT / "Bcore" / "build" / "intermediates" / "compile_library_classes_jar" / "debug" / "bundleLibCompileToJarDebug" / "classes.jar",
])
JDK_BIN = JAVAC.parent if JAVAC else Path(".")


def generate_msg_ids_java(out_dir: Path) -> Path:
    json_path = ROOT / "assets" / "udp_msg_ids.json"
    raw = json.loads(json_path.read_text(encoding="utf-8"))
    by_id = raw.get("by_id", raw)
    items = sorted(((int(k), str(v)) for k, v in by_id.items()), key=lambda x: x[0])

    # Split into chunks of 250 entries per helper method to stay well under JVM 64KB method bytecode limit.
    chunk_size = 250
    lines = [
        "package com.blackbox.ffnetmon;",
        "",
        "import java.util.HashMap;",
        "import java.util.Map;",
        "",
        "final class UdpMsgIds {",
        "    private UdpMsgIds() {}",
        "",
        "    static void populate(Map<Integer, String> out) {",
    ]
    num_chunks = (len(items) + chunk_size - 1) // chunk_size
    for ci in range(num_chunks):
        lines.append(f"        init{ci}(out);")
    lines.append("    }")
    for ci in range(num_chunks):
        lines.append(f"    private static void init{ci}(Map<Integer, String> out) {{")
        for mid, name in items[ci * chunk_size : (ci + 1) * chunk_size]:
            esc = name.replace("\\", "\\\\").replace('"', '\\"')
            lines.append(f'        out.put({mid}, "{esc}");')
        lines.append("    }")
    lines.append("}")

    pkg_dir = out_dir / "com" / "blackbox" / "ffnetmon"
    pkg_dir.mkdir(parents=True, exist_ok=True)
    java_path = pkg_dir / "UdpMsgIds.java"
    java_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return java_path


def main() -> int:
    build_dir = ROOT / "build"
    gen_dir = build_dir / "gen_src"
    classes_dir = build_dir / "classes"
    dex_dir = build_dir / "dex"
    dist_dir = ROOT / "dist"

    for d in (gen_dir, classes_dir, dex_dir, dist_dir):
        if d.exists():
            shutil.rmtree(d)
        d.mkdir(parents=True, exist_ok=True)

    gen_java = generate_msg_ids_java(gen_dir)

    src_files = [str(p) for p in (ROOT / "src").rglob("*.java")] + [str(gen_java)]
    cp = os.pathsep.join([str(ANDROID_JAR), str(BCORE_JAR)])
    subprocess.check_call([
        str(JAVAC), "-source", "11", "-target", "11", "-Xlint:unchecked",
        "-classpath", cp, "-d", str(classes_dir), *src_files
    ])

    class_files = [str(p) for p in classes_dir.rglob("*.class")]
    subprocess.check_call([
        str(D8), "--min-api", "26",
        "--lib", str(ANDROID_JAR),
        "--classpath", str(BCORE_JAR),
        "--output", str(dex_dir),
        *class_files
    ], env={**os.environ, "JAVA_HOME": str(JDK_BIN.parent)})

    dex_path = dex_dir / "classes.dex"
    if not dex_path.is_file():
        raise SystemExit("d8 did not produce classes.dex")

    zip_path = dist_dir / "ff-network-monitor.zip"
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.write(ROOT / "plugin.json", "plugin.json")
        zf.write(dex_path, "classes.dex")
        assets_dir = ROOT / "assets"
        if assets_dir.is_dir():
            for af in sorted(assets_dir.rglob("*")):
                if af.is_file():
                    zf.write(af, f"assets/{af.relative_to(assets_dir).as_posix()}")

    print(f"Built plugin ZIP: {zip_path} ({zip_path.stat().st_size:,} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
