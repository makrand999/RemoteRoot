# RemoteRoot — Rootless Android Virtualization, Testing Bridge & Runtime Instrumentation

**RemoteRoot** is a rootless Android virtualization engine, distributed testing bridge, and agent-first runtime instrumentation platform. It runs Android apps inside isolated virtual profiles (`:pN`) without root, exposes remote control over an outbound WebSocket/HTTP/MCP control plane and an ADB-over-Tailnet shell, and includes Frida-style Java/native scripting, virtual GMS/microG support, and multi-layer native stealth.

## Origin & Evolution

RemoteRoot was originally developed on top of [**NewBlackbox**](https://github.com/ALEX5402/NewBlackbox) (itself built on **BlackBox**), which focused on local, on-device app cloning and multi-account virtual spaces. Over time, the project diverged substantially and shifted its goal from an interactive local app cloner to a **remote, root-equivalent control and instrumentation platform** for stock, unrooted Android 10+ devices:

* **From local UI cloning to remote agent control**: Added an outbound WSS/HTTPS testing bridge, SQLite-backed Node.js control plane, 100-tool MCP server, and built-in ADB-over-Tailnet shell with the `blackbox` CLI so agents and CI runners can operate physical devices remotely without USB or root.
* **From foreground-only apps to headless automation**: Added private-display headless execution (`BridgeDisplay`), multi-window UI/accessibility inspection, `PixelCopy` screenshots, persistent cross-lease snapshots, and in-process plugins (`mock_location`, `permissions`, `network`, `biometric`).
* **From static containers to live runtime instrumentation**: Added a Frida-compatible Java/native scripting engine (`.bbscript.json`, `ArtJavaHook`, `DobbyHook`/`DobbyInstrument`, `GuestMiniScriptVm`, memory scanning/freezing, SSL tap/unpin), hot-pushable JSON rules and `InMemoryDexClassLoader` DEX hooks, virtual GMS/microG routing, and multi-layer `/proc`/linker/PLT/seccomp stealth with `SfiAudit` telemetry.

## Current Tool Status

| Area | Status | Details |
| --- | --- | --- |
| **Virtualization Core (`Bcore`)** | Active (`v4.0.3+`) | Rootless virtual users (`:black` broker + `:pN` guest processes) targeting `arm64-v8a` and `armeabi-v7a` (`minSdk 21`, `compileSdk 35`, `targetSdk 28`). |
| **Distributed Testing Bridge** | Active (Android 10+) | Outbound WSS (`newblackbox.test.v1`) + HTTPS artifact transport from `TransportService` to `control-plane/server.mjs` (SQLite WAL), with password or Tailscale auto-enrollment, exclusive fenced leases, rolling `auto_renew`, pool auto-selection, and recovery. |
| **Private-Display Headless Mode** | Active (Android 10+) | Runs new lease sessions off-screen on a private `720 × 1280` (`240 dpi`) virtual display (`BridgeDisplay`), supporting UI inspection, input, screenshots, scripting, memory tools, and tracing while locked/asleep. |
| **MCP Server & Protocol** | Active | Streamable HTTP MCP server (`control-plane/mcp.mjs`) exposing **100 MCP tools** and **2 schema resources** (`blackbox://schemas/commands`, `blackbox://schemas/script-v1`) across **86 validated bridge commands**, including one-step `start_session`, unified `get_context`/`observe`, synchronous `wait_ms`, automatic `failure_bundle` enrichment, and recording/replay. |
| **ADB-over-Tailnet Shell** | Active | Built-in `AdbTailnetServer` (ports `5555`, `15555`–`15557`) with `pm`, `am`, `input`, `uiautomator`, `screencap`, `logcat`, `dumpsys`, `ps`/`pidof`, `getprop`, scoped file commands, and the `blackbox` CLI (`status`, `arm`, `disarm`, `release`, `attach`, `launch`, `stop`, `ui`, `inspect`, `trace`, `threads`, `meminfo`, `proc`, `failure`, `notifications`, `netlogs`, `clone`, `snapshot`, `plugin`, `hook`, `script`, `gms`, `cmd`). |
| **UI, State & Plugins** | Active | Multi-window view/accessibility tree (`WindowInspector` + `AccessibilityNodeProvider` for Compose/WebView/Flutter), delta revisions, `PixelCopy` screenshots, scoped guest file R/W, persistent cross-lease snapshots, and in-process `mock_location`, `permissions`, `network` (capture/offline/HTTP stubs), and `biometric` plugins. |
| **Agent Scripts & Frida Engine** | Active | `.bbscript.json` (`newblackbox.script.v1`) bundles with live UI rules, 64-slot `ArtJavaHook`, 64-slot `DobbyHook` + 32 `DobbyInstrument` probes, `GuestMiniScriptVm` (Frida-compatible `Java`, `Interceptor`, `Module`, `Memory`), AOB/scalar memory scanner, pointer-chain resolver, 32-slot 25 ms `memory_freeze`, `CodePatch`, `libssl` tap/unpin, `ScriptManagerActivity`, and draggable `"S"` in-guest overlay. |
| **Hot-Pushable Runtime Hooks** | Active | `blackbox hook` / MCP hook tools push atomic JSON rules (`bound_binder`, `service_method`, `build_field`, `uncaught_exception_guard`) and `InMemoryDexClassLoader` DEX modules without rebuilding the APK. |
| **Virtual GMS / Embedded Auth** | Active | Dynamic routing between host GMS and in-container microG (`com.google.android.gms`, `com.android.vending`, `com.google.android.gsf`), signature spoofing, cross-process UID resolution, Binder parcel squashing, built-in `EmbeddedGoogleProvider` / `GmsVirtualAuthService` sign-in flow, and `blackbox gms` CLI/MCP management. |
| **Native Stealth & SFI Audit** | Active | Multi-layer `/proc`, path, linker, stack-trace, PLT (Android 15 + APS2 relocs), and seccomp BPF syscall interception (`IO.cpp`, `FileSystemHook`, `UnixFileSystemHook`, `PltHook`, `LinkerHook`, `SeccompHook`, `StackTraceHook`, `FaultTripwire`) with `SfiAudit` 8-layer telemetry reporting. |
| **Automated Test Suites** | Passing (CI) | `control-plane` (`node --test`: 9 integration/protocol tests across 4 files) and Android JVM unit tests (`./gradlew testDebugUnitTest`, 14 test classes across `Bcore/` & `app/`) run on every push/PR to `main`. |

## Documentation

*   [docs/distributed-android-testing-bridge.md](docs/distributed-android-testing-bridge.md) — Architecture, WSS/HTTPS device protocol, HTTP API, MCP ergonomics, headless private display, launch diagnostics, test hooks, and `TEST_MEMORY`.
*   [docs/agent-scripts-and-frida.md](docs/agent-scripts-and-frida.md) — `.bbscript.json` (`newblackbox.script.v1`) schema, `ArtJavaHook`, `DobbyHook`/`DobbyInstrument`, `GuestMiniScriptVm` Frida APIs, memory scanning/freezing, SSL unpinning/tap, and Script Manager UI.
*   [docs/runtime-hooks-and-virtual-gms.md](docs/runtime-hooks-and-virtual-gms.md) — `blackbox hook` declarative rules, dynamic `.dex` hook modules (`DynamicHookModule`), and `blackbox gms` virtual microG routing.
*   [Docs.md](Docs.md) — Core `Bcore` Java API documentation.

## Requirements

*   **Android Version**: Android 5.0 (API 21) minimum (`minSdk`); Android 10 (API 29) or higher required for the Test Bridge and headless private-display runner.
*   **RAM**: 2 GB minimum recommended.
*   **Architecture**: `arm64-v8a`, `armeabi-v7a` (plus universal APK).

## Build & Test Instructions

### Prerequisites

*   Android Studio (or Android SDK command-line tools)
*   JDK 21
*   Android SDK 35 (`platforms;android-35`)
*   NDK `29.0.13846066` (`ndk;29.0.13846066`)
*   Node.js 24+ (for `control-plane/`)

### Android App & Core (`app/` & `Bcore/`)

```bash
# Clone the repository
git clone https://github.com/makrand999/RemoteRoot.git
cd RemoteRoot

# Run Android JVM unit tests
./gradlew testDebugUnitTest

# Build Debug APK
./gradlew assembleDebug

# Build Release APK (and library AARs/JARs)
./gradlew assembleRelease :Bcore:assembleRelease :black-reflection:assemble :compiler:assemble
```

### Control Plane & MCP Server (`control-plane/`)

```bash
cd control-plane
npm ci
npm test

# Start the control plane + MCP endpoint with your private config
NEWBLACKBOX_BRIDGE_CONFIG=/path/to/private.json npm start
```

## Updates & CI Releases

Install BlackBox 4.0.1 or later once to enable in-app updates. BlackBox checks the Nginx `/apks/list/` index on launch and downloads newer builds from `/apks/`. On first use, allow BlackBox to install apps from this source in Android Settings, then confirm the update in Android's installer. **Settings → Check for BlackBox updates** runs a check on demand.

Pushes to `main` trigger `.github/workflows/build_and_telegram.yml`, which runs `control-plane` tests and `./gradlew testDebugUnitTest`, passes `-PciBuildNumber=$GITHUB_RUN_NUMBER` to Gradle so each build receives a strictly increasing `versionCode` and `versionName`, builds debug/release APKs and library artifacts, and publishes artifacts. For manual releases, update the base version in `build.gradle` and publish the universal APK signed with the same key.

## Integration

To embed BlackBox Core in another Android project, add the compiled AAR dependency from `Bcore/build/outputs/aar/`:

```gradle
dependencies {
    implementation fileTree(dir: "libs", include: ["*.aar"])
}
```

Refer to [Docs.md](Docs.md) for core API usage.

## Underlying Open-Source Projects

*   **Virtualization Framework**: VirtualApp, VirtualAPK, BlackBox, NewBlackbox
*   **Native Hooks**: Dobby, xDL
*   **Reflection**: BlackReflection, FreeReflection

## License

Copyright 2022 BlackBox

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

   http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
