# BlackBox Agent-First Surgical Workbench — Vision & Expectations

> **Document status: Living Expectations (Non-Binding / Overridable)**
> This document captures the owner's current goals, mental model, and expectations for evolving BlackBox (`remoteroot`). None of the specific implementation details here are rigid mandates — **if an agent or engineer discovers a cleaner, stealthier, faster, or more maintainable design, or finds that a proposed piece is unnecessary, they are explicitly encouraged to override or refine it** (and document why).

---

## 1. North-Star Vision ("Surgeon & Patient")

Turn BlackBox from a basic virtual app container into an **inspectable, extensible runtime workbench** where:
- The **guest app is the patient**, stripped down to its skeleton so every layer can be observed vein-by-vein (Java/ART, Binder IPC, native libc/syscalls, linker/`dlopen`/`dlsym`, `/proc`/memory maps, files/SharedPrefs, network traffic, crashes/exits).
- **Humans and AI agents are the surgeons**, using modular tools, probes, floating debug panels, and visualizers without repeatedly rebuilding the base APK.

---

## 2. Core Design Principles

1. **Build the Base Once → Everything Else as Plugins**
   - Avoid rebuilding and reinstalling the BlackBox APK every time a new probe, hook, app-specific debug menu, or inspector is needed.
   - The base APK should provide stable runtime primitives, registries, and lifecycle hooks; actual features (recorders, custom hooks, Network Traffic Inspector, per-app floating debug menus) should be hot-loadable plugins/scripts.

2. **Agent-First + Human-UI Parity**
   - BlackBox already has a Tailnet-based remote agent connection (`AdbTailnetServer`, `AdbCommandExecutor`, `BridgeBrokerService`, `control-plane`).
   - **Connected phone Tailnet ADB bridge (`100.75.49.7:5555`):** ALWAYS use `adb connect 100.75.49.7:5555` and `adb -s 100.75.49.7:5555 shell "blackbox ..."` (NOT `uiautomator dump`, screen navigation, or simulated taps over USB ADB) for all plugin installs, run management, hook toggles, traffic reads, and app launches/stops.
   - **Every action must be directly controllable by remote agents via structured JSON/RPC/CLI — without taking screenshots, parsing UI XML, or simulating taps.**
   - The Android UI should be a thin client over the exact same `BridgeBrokerService` control plane so humans and agents share one source of truth.

3. **Zero-Footprint / Stealth When Idle**
   - Recording, verbose tracing, and floating overlays must be **opt-in per app / per launch**.
   - Keep recording finalizers, run storage, and (wherever possible) floating overlays out of the guest's virtual storage and isolated from guest anti-tamper checks.

4. **One Synchronized Clock Across All Probes**
   - All telemetry streams (SFI/syscalls, logcat, hooks, network traffic, plugin events) should share a single monotonic timestamp (`tsNs`, `CLOCK_MONOTONIC`) plus `tid` and `probeId`, enabling future visualizers to align cross-layer events accurately on one timeline.

---

## 3. Target Capabilities & Expectations

### 3.1 Per-App "Launch & Record" Run Sessions
- Before launching a specific app, the user (or an agent via RPC) can choose **what to record for that run**, e.g.:
  - Native / SFI Audit (`sfi-audit.jsonl`: syscalls, `dlsym`, `dl_iterate_phdr`, `/proc` spoofs, leak checks)
  - App + BlackBox `logcat` (including `crash` buffer)
  - Crash & Exit diagnostics (`ApplicationExitInfo`, uncaught exceptions, tombstones/native fault summary)
  - Active hooks & environment snapshot (loaded hooks/plugins, `/proc/self/maps`, permissions, SAF grants)
  - Network traffic recording *(future plugin/probe)*
  - Custom plugin/script telemetry streams
- **Auto-save on exit or crash:** When the guest process exits normally or crashes (detected out-of-process in `:black` via `binderDied`), BlackBox automatically finalizes and saves the selected artifacts into a timestamped **Run Bundle** (e.g., `/sdcard/Android/data/top.niunaijun.blackbox/files/runs/<pkg>/<runId>/` with a `manifest.json`).
- **Accessible without `run-as`:** Run bundles should be readable/exportable on release builds via USB/ADB, Share/Export ZIP in the UI, or Tailnet agent RPCs.
- **Run Management & Cleanup:**
  - Browse past runs per app (timestamp, duration, exit/crash status, size, enabled probes).
  - Export/share a run bundle to PC or directly to AI agents.
  - Query/filter run events remotely (e.g., *"last 5 seconds before crash"*) so agents don't always have to pull huge raw logs.
  - Delete individual runs, delete all old runs for an app, or configure an auto-retention cap.

### 3.2 User-Exposed Plugins, App-Specific Scripts & Floating Debug Panels
- Support **global plugins** and **app-specific plugins/scripts** (hot-install, update, enable/disable, configure, remove without rebuilding the APK).
- Plugins/scripts should be able to:
  - Attach Java, Service/Binder, Native, SharedPrefs, and SSL/Network hooks.
  - Emit structured events into the active Run Bundle (`context.emitEvent(...)`).
  - Generate **app-specific floating menus / debug panels** (toggles, live counters, action buttons, live log/traffic views).
  - Expose those **same panel actions & settings via RPC** (`plugins.actions`, `plugins.invoke`) so agents can invoke them headlessly.

### 3.3 Hook & Capability Inspector
- Users and agents should be able to see **what is actually active for a specific app**:
  - Built-in BlackBox hooks (Java service proxies, `ProxyStealthHook`, native `PltHook` symbols, `SeccompHook`, `LinkerHook`)
  - Installed & enabled user plugins/scripts
  - Live hit counts / status
- Ability to **toggle specific hooks/plugins per app** to quickly isolate crashes, compatibility issues, or detection triggers.

### 3.4 Planned Future Modules (Built as Plugins on Top of the Base)
- **Network Traffic Inspector & Recorder:** Live inspection + per-run recording (`.jsonl` / `.har`), plugging into the same Run Bundle & timeline.
- **Multiple Visualizers** (in-app and/or desktop/web workbench consuming standard Run Bundles):
  - Synchronized multi-layer **Timeline** (syscalls + hooks + logcat + network + crash)
  - **Syscall / File / `/proc` Explorer**
  - **Network Waterfall & Payload Viewer**
  - **Memory / `/proc/self/maps` & Module Diff Viewer**
  - **Active Hook & Call Summary**

---

## 4. Existing Primitives Already in `remoteroot` (Build On These)

Before creating new subsystems, reuse and extend what already exists in the codebase:
- **Remote Agent Control Plane:**
  - `app/src/main/java/top/niunaijun/blackboxa/bridge/AdbTailnetServer.java`
  - `app/src/main/java/top/niunaijun/blackboxa/bridge/AdbCommandExecutor.java`
  - `app/src/main/java/top/niunaijun/blackboxa/bridge/BrokerClient.java`
  - `Bcore/src/main/java/top/niunaijun/blackbox/bridge/BridgeBrokerService.java`
- **Dynamic Plugin / Script Runtime:**
  - `Bcore/src/main/java/top/niunaijun/blackbox/bridge/scripts/ScriptModule.java` & `ScriptContext.java`
  - `GuestScriptRuntime.java`, `BridgeScriptStore.java`, `GuestMiniScriptVm.java`
  - `GuestJavaHookBridge.java`, `ArtHookStubs.java`, `GuestNativeCallbackBridge.java`, `ScriptNativeHook.cpp`
  - `DynamicHookRuntime.java`, `BoundBinderInterceptor.java`, `BridgeHookStore.java`
- **Overlay, Traffic & Collectors:**
  - `GuestScriptOverlay.java`, `ScriptUiEngine.java`
  - `GuestTrafficCollector.java`, `ScriptSslHook.java`, `ScriptSharedPrefsHook.java`
  - `BridgeLogCollector.java`, `BridgeCrashReport.java`, `BridgeGuestInspector.java`, `BridgeGuestProfiler.java`, `GuestLaunchTrace.java`, `GuestBridgeMemory.java`, `SfiAudit.cpp`

---

## 5. Suggested Phased Path (Flexible)

1. **Phase 1 — Unified Run Engine + Agent RPCs (`runs.*`) + Run Manager UI**
   - Define the standard Run Bundle (`manifest.json` + monotonic `tsNs` streams).
   - Add a pluggable `RunProbe` registry starting with SFI Audit, Logcat/Crash/ExitInfo, and Active Hooks/Env Snapshot.
   - Auto-finalize on exit/crash in `:black`, expose full `runs.*` RPCs over Tailnet, and add the Launch Recorder Picker + Run Manager UI (Export ZIP / Delete old runs).
2. **Phase 2 — Plugin Base v1 & Hook Inspector (`plugins.*`, `hooks.*`)**
   - Standardize hot-loadable plugin bundles (`.zip`/`.dex` + `plugin.json`), `context.emitEvent(...)`, declarative floating debug panels with headless `plugins.invoke` parity, and a per-app Built-in + Plugin Hook Inspector.
3. **Phase 3 — Network Traffic Inspector Plugin**
   - Implement network/TLS/socket inspection and per-run recording as a module plugging directly into Phase 1/2.
4. **Phase 4 — Visualizers**
   - Build specialized visualizers (Timeline, Syscall/File, Network, Memory/Maps, Hooks) reading the standard Run Bundle format.

---

## 6. Guidance for Future Agents

- **Challenge assumptions freely:** If an in-process hook is risky for stealth, prefer out-of-process (`:black` / host) capture. If a proposed RPC or UI adds complexity without real debugging value, simplify or replace it.
- **Keep agent ergonomics first:** Prefer structured JSON responses, bounded queries/filters, and deterministic exit/crash notifications over large unstructured text dumps or UI automation.
- **Minimize APK churn:** Whenever a new inspection or debugging need arises, ask *"can the base expose a small primitive once so this lives as a plugin?"*
