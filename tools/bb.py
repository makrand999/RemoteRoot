#!/usr/bin/env python3
"""
bb.py — Zero-boilerplate, token-efficient BlackBox Agent Bridge CLI.
Auto-connects over Tailnet (100.75.49.7:5555) or local USB forward (127.0.0.1:15555),
handles JSON encoding via --b64 (immune to PowerShell quote mangling), and exposes
short 1-line commands for runs, memory, hooks, plugins, traffic, and file pull/push.
"""
import base64
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path


def _default_adb() -> str:
    env_adb = os.environ.get("BB_ADB", "").strip()
    if env_adb:
        return env_adb
    here = Path(__file__).resolve()
    exe = "adb.exe" if os.name == "nt" else "adb"
    for p in [here.parent, *here.parents]:
        cand = p / "toolchain" / "android-sdk" / "platform-tools" / exe
        if cand.is_file():
            return str(cand)
    for env_var in ("ANDROID_HOME", "ANDROID_SDK_ROOT"):
        root = os.environ.get(env_var, "").strip()
        if root:
            cand = Path(root) / "platform-tools" / exe
            if cand.is_file():
                return str(cand)
    return shutil.which("adb") or "adb"


ADB = _default_adb()
USB_SERIAL = os.environ.get("BB_USB_SERIAL", "10BF5X01P4002B1")
TAILNET_ADDR = os.environ.get("BB_TAILNET", "100.75.49.7:5555")
LOCAL_ADDR = "127.0.0.1:15555"
DEFAULT_PROBES = "sfi_audit,logcat,crash_exit,hooks_env,script_events"


def run_adb(args, check=False):
    return subprocess.run(
        [ADB] + args,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=check,
    )


def ensure_bridge():
    """Return the active BlackBox bridge ADB serial (local USB forward preferred when wired, else Tailnet)."""
    out = run_adb(["devices"]).stdout
    lines = [l.strip() for l in out.splitlines() if "\tdevice" in l]
    serials = [l.split("\t")[0] for l in lines]

    if LOCAL_ADDR in serials:
        return LOCAL_ADDR
    if TAILNET_ADDR in serials:
        return TAILNET_ADDR

    # Prefer fast local USB forward if phone is wired
    usb = USB_SERIAL if USB_SERIAL in serials else next(
        (s for s in serials if not s.startswith("127.0.0.1:") and ":" not in s), None
    )
    if usb:
        run_adb(["-s", usb, "forward", "tcp:15555", "tcp:15555"])
        res = run_adb(["connect", LOCAL_ADDR])
        if "connected" in (res.stdout + res.stderr).lower():
            return LOCAL_ADDR

    # Fallback to Tailnet wireless bridge
    res = run_adb(["connect", TAILNET_ADDR])
    if "connected" in (res.stdout + res.stderr).lower():
        return TAILNET_ADDR

    sys.stderr.write("error: could not connect to BlackBox bridge (USB or Tailnet)\n")
    sys.exit(1)


def bb_shell(cmd_str):
    serial = ensure_bridge()
    res = run_adb(["-s", serial, "shell", cmd_str])
    if res.stdout:
        sys.stdout.write(res.stdout)
    if res.stderr:
        sys.stderr.write(res.stderr)
    return res.returncode


def bb_cmd(command, params_dict):
    b64 = base64.b64encode(json.dumps(params_dict).encode("utf-8")).decode("ascii")
    return bb_shell(f"blackbox cmd {command} --b64 {b64}")


def parse_kv(tokens):
    obj = {}
    for tok in tokens:
        if "=" not in tok:
            continue
        k, v = tok.split("=", 1)
        vl = v.lower()
        if vl == "true":
            obj[k] = True
        elif vl == "false":
            obj[k] = False
        elif vl.isdigit() or (vl.startswith("-") and vl[1:].isdigit()):
            obj[k] = int(v)
        elif (v.startswith("{") and v.endswith("}")) or (v.startswith("[") and v.endswith("]")):
            try:
                obj[k] = json.loads(v)
            except Exception:
                obj[k] = v
        else:
            obj[k] = v
    return obj


def main():
    args = sys.argv[1:]
    if not args or args[0] in ("-h", "--help", "help"):
        print(
            "bb — Fast BlackBox Agent CLI\n"
            "  bb apps                                   List installed virtual apps\n"
            "  bb start <pkg> [probes]                   Start recorded run (default surgical probes)\n"
            "  bb status                                 Active run status\n"
            "  bb stop                                   Stop active run + stop guest app\n"
            "  bb query <run_id> [k=v ...]               Query run stream (e.g. stream=sfi contains=/proc limit=50)\n"
            "  bb timeline <run_id>                      Synchronized multi-layer timeline\n"
            "  bb maps <run_id> [base_run_id]            Memory maps / module diff\n"
            "  bb traffic <run_id>                       Captured network traffic\n"
            "  bb pull <remote> [local]                  Pull file (e.g. /runs/...)\n"
            "  bb push <local> <remote>                  Push file (e.g. plugin.zip /data/local/tmp/...)\n"
            "  bb mem maps [filter]                      Live guest memory maps\n"
            "  bb mem read <addr> [size]                 Live in-RAM memory read (no disk)\n"
            "  bb mem scan <query> [mode] [filter]       Live in-RAM memory scan\n"
            "  bb mem chain <lib> <off1,off2> [size]     Live pointer-chain read\n"
            "  bb mem write <addr> <hex> [patch]         Live memory write\n"
            "  bb hook inspect <pkg>                     Inspect active hooks\n"
            "  bb hook toggle <pkg> <hook_id> <on|off>   Toggle built-in hook\n"
            "  bb plugin <list|install|actions|invoke>   Manage/invoke plugins\n"
            "  bb cmd <bridge_cmd> [k=v ...]             Invoke any BridgeBroker command cleanly\n"
            "  bb sh <blackbox args...>                  Raw blackbox shell passthrough\n"
        )
        return 0

    sub = args[0]
    rest = args[1:]

    if sub == "apps":
        return bb_shell("pm list packages")
    if sub == "start":
        if not rest:
            sys.stderr.write("usage: bb start <pkg> [probes]\n")
            return 1
        pkg = rest[0]
        probes = rest[1] if len(rest) > 1 else DEFAULT_PROBES
        return bb_shell(f"blackbox runs start {pkg} --probes {probes}")
    if sub == "status":
        return bb_shell("blackbox runs status")
    if sub == "stop":
        return bb_shell("blackbox runs stop --stop-app")
    if sub == "query":
        if not rest:
            sys.stderr.write("usage: bb query <run_id> [stream=sfi] [contains=...] [limit=50]\n")
            return 1
        params = parse_kv(rest[1:])
        params["run_id"] = rest[0]
        return bb_cmd("runs_query", params)
    if sub == "timeline":
        return bb_shell(f"blackbox runs timeline {rest[0]}") if rest else 1
    if sub == "maps":
        if not rest:
            return 1
        extra = f" --compare {rest[1]}" if len(rest) > 1 else ""
        return bb_shell(f"blackbox runs maps {rest[0]}{extra}")
    if sub == "traffic":
        return bb_shell(f"blackbox runs traffic {rest[0]}") if rest else 1
    if sub == "pull":
        if not rest:
            return 1
        serial = ensure_bridge()
        res = run_adb(["-s", serial, "pull"] + rest)
        sys.stdout.write(res.stdout)
        sys.stderr.write(res.stderr)
        return res.returncode
    if sub == "push":
        if len(rest) < 2:
            return 1
        serial = ensure_bridge()
        res = run_adb(["-s", serial, "push"] + rest)
        sys.stdout.write(res.stdout)
        sys.stderr.write(res.stderr)
        return res.returncode
    if sub == "mem":
        if not rest:
            return 1
        m = rest[0]
        mr = rest[1:]
        if m == "maps":
            return bb_cmd("memory_maps", {"filter": mr[0] if mr else ""})
        if m == "read" and mr:
            return bb_cmd("memory_read", {"address": mr[0], "size": int(mr[1]) if len(mr) > 1 else 64})
        if m == "scan" and mr:
            p = {"query": mr[0], "mode": mr[1] if len(mr) > 1 else "aob"}
            if len(mr) > 2:
                p["filter"] = mr[2]
            return bb_cmd("memory_scan", p)
        if m == "chain" and len(mr) >= 2:
            p = {"library": mr[0], "offsets": mr[1].split(","), "size": int(mr[2]) if len(mr) > 2 else 8}
            return bb_cmd("memory_pointer_chain", p)
        if m == "write" and len(mr) >= 2:
            return bb_cmd("memory_write", {"address": mr[0], "hex": mr[1], "use_code_patch": len(mr) > 2 and mr[2].lower() in ("true", "1", "patch")})
        sys.stderr.write("usage: bb mem <maps|read|scan|chain|write> ...\n")
        return 1
    if sub == "hook":
        if not rest:
            return 1
        return bb_shell("blackbox hook " + " ".join(rest))
    if sub == "plugin":
        if not rest:
            return 1
        if rest[0] == "invoke" and len(rest) >= 3:
            params = parse_kv(rest[3:])
            pkg = params.pop("pkg", None)
            req = {"plugin_id": rest[1], "action_id": rest[2], "params": params}
            if pkg:
                req["package_name"] = pkg
            return bb_cmd("plugins_invoke", req)
        return bb_shell("blackbox plugin " + " ".join(rest))
    if sub == "cmd":
        if not rest:
            return 1
        return bb_cmd(rest[0], parse_kv(rest[1:]))
    if sub == "sh":
        return bb_shell("blackbox " + " ".join(rest))

    return bb_shell("blackbox " + " ".join(args))


if __name__ == "__main__":
    sys.exit(main())
