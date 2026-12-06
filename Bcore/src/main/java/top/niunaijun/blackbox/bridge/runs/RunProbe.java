package top.niunaijun.blackbox.bridge.runs;

import org.json.JSONObject;

import java.util.List;

import top.niunaijun.blackbox.core.system.ProcessRecord;

/**
 * Pluggable recording probe attached to a {@link RunSession}.
 * Built-in probes and future dynamic probes implement this interface to record
 * synchronized telemetry into a Run Bundle using {@link System#nanoTime()} ({@code CLOCK_MONOTONIC}).
 */
public interface RunProbe {
    /** Stable identifier (e.g. {@code "sfi_audit"}, {@code "logcat"}, {@code "network_traffic"}). */
    String id();

    /** Human-readable name for UI probe pickers. */
    String displayName();

    /** Concise description of what this probe captures. */
    String description();

    /** Whether this probe is pre-selected by default when no per-app preset exists. */
    boolean defaultEnabled();

    /**
     * True if this probe installs additional in-guest hooks/patches (higher stealth footprint);
     * false if it captures out-of-process in {@code :black} or only toggles passive logging.
     */
    boolean requiresInGuestHook();

    /** Called in {@code :black} right before launching the app when the run session is armed. */
    default void onRunArmed(RunSession session, JSONObject probeConfig) {}

    /** Called in {@code :black} whenever a process belonging to the session's package+user attaches. */
    default void onProcessAttached(RunSession session, ProcessRecord record) {}

    /** Optional periodic tick (every ~2s while the session is recording) for streaming/draining probes. */
    default void onTick(RunSession session, List<ProcessRecord> liveProcesses) {}

    /** Called in {@code :black} when a process belonging to the session dies (normal exit or crash). */
    default void onProcessDied(RunSession session, ProcessRecord record) {}

    /**
     * Called in {@code :black} on a background thread when the run finishes (exit, crash, or manual stop).
     * Implementations should flush/move all artifacts into {@link RunSession#runDir()} and optionally
     * populate summary metrics into {@code summaryOut}.
     */
    default void onFinalize(RunSession session, JSONObject summaryOut) {}
}
