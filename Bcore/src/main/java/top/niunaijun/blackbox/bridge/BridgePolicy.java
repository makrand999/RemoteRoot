package top.niunaijun.blackbox.bridge;

import android.content.Context;
import android.os.Build;
import android.os.SystemClock;
import android.provider.Settings;
import android.util.AtomicFile;

import org.json.JSONObject;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;

public final class BridgePolicy {
    public static final int FIRST_USER = 10000;
    public static final int LAST_USER = 19999;
    public static final int REQUEST = 1;
    public static final String ACTION_TEST_HOOKS = "top.niunaijun.blackbox.bridge.TEST_HOOKS";
    public static final String ACTION_RESTART_GUEST = "top.niunaijun.blackbox.bridge.RESTART_GUEST";
    public static final String EXTRA_PACKAGE_NAME = "package_name";
    public static final String EXTRA_USER_ID = "user_id";

    /**
     * Canonical list of bridge commands supported by {@link BridgeBrokerService} and
     * advertised by {@code TransportService} during {@code device.hello}.
     */
    public static final String[] SUPPORTED_COMMANDS = {
            "install_apk", "launch", "stop", "reset_state",
            "get_ui_tree", "tap", "long_press", "swipe", "type", "set_text", "key", "scroll_to", "wait_for", "run_steps",
            "screenshot", "get_logs", "get_failure_bundle", "get_notifications", "get_network_logs",
            "inspect_guest", "sample_guest_threads", "get_guest_launch_trace",
            "list_guest_files", "read_guest_file", "write_guest_file", "delete_guest_file",
            "get_guest_meminfo", "list_guest_proc", "read_guest_proc",
            "create_snapshot", "list_snapshots", "delete_snapshot", "configure_plugins",
            "list_test_hooks", "set_test_hook", "stop_test_guest", "restart_test_guest",
            "list_hooks", "get_hook_status", "upsert_hook_rule", "delete_hook_rule",
            "install_hook_dex", "delete_hook_dex", "clear_hooks",
            "list_scripts", "get_script", "upsert_script", "set_script_enabled", "update_script_settings",
            "delete_script", "export_script", "import_script", "get_script_status", "reload_scripts",
            "inspect_guest_ui", "inspect_guest_classes", "inspect_guest_libs", "inspect_guest_prefs",
            "inspect_guest_instances", "invoke_guest_method", "inspect_guest_databases",
            "memory_maps", "memory_scan", "memory_read_bytes", "memory_write_bytes",
            "memory_pointer_chain", "memory_freeze", "native_patch",
            "get_native_trace", "get_ssl_logs", "trace_start", "trace_stop", "trace_read", "eval_script",
            "traffic_configure", "traffic_read", "traffic_clear", "traffic_export_har",
            "gms_status", "install_gms_apk", "uninstall_gms",
            "list_installed_apps", "attach_app", "list_host_apps", "clone_host_app", "send_broadcast",
            "memory_list", "memory_dump", "memory_read", "memory_write",
            "runs_probes", "runs_start", "runs_status", "runs_stop", "runs_list",
            "runs_get", "runs_query", "runs_traffic", "runs_timeline", "runs_maps", "runs_export_html", "runs_export_zip", "runs_delete",
            "runs_preset_get", "runs_preset_set",
            "hooks_inspect", "hooks_set_builtin",
            "plugins_install", "plugins_install_preset", "plugins_actions", "plugins_invoke", "plugins_export_zip"
    };

    private static final java.util.Set<String> READ_COMMANDS = new java.util.HashSet<>(java.util.Arrays.asList(
            "screenshot", "get_logs", "get_failure_bundle", "get_notifications",
            "get_network_logs", "wait_for", "get_ui_tree", "inspect_guest", "sample_guest_threads",
            "get_guest_launch_trace", "list_guest_files", "read_guest_file", "get_guest_meminfo",
            "list_guest_proc", "read_guest_proc", "list_installed_apps",
            "list_host_apps", "list_snapshots", "memory_list", "memory_dump", "memory_read",
            "list_hooks", "get_hook_status", "gms_status", "list_test_hooks",
            "list_scripts", "get_script", "export_script", "get_script_status",
            "inspect_guest_ui", "inspect_guest_classes", "inspect_guest_libs", "inspect_guest_prefs",
            "inspect_guest_instances", "inspect_guest_databases",
            "memory_maps", "memory_scan", "memory_read_bytes", "memory_pointer_chain",
            "get_native_trace", "get_ssl_logs", "trace_read", "traffic_read", "traffic_export_har",
            "runs_probes", "runs_status", "runs_list", "runs_get", "runs_query", "runs_traffic", "runs_timeline", "runs_maps", "runs_export_html", "runs_preset_get",
            "hooks_inspect", "plugins_actions", "plugins_export_zip"
    ));

    private BridgePolicy() {}

    public static boolean isReadCommand(String command) {
        return READ_COMMANDS.contains(command);
    }

    public static boolean isTestUser(int userId) {
        return userId >= FIRST_USER && userId <= LAST_USER;
    }

    public static boolean isTestHookCommand(String command) {
        return "list_test_hooks".equals(command) || "set_test_hook".equals(command)
                || "stop_test_guest".equals(command) || "restart_test_guest".equals(command);
    }

    public static boolean canLaunchInBackground(Context context) {
        return context != null && Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q
                && Settings.canDrawOverlays(context);
    }

    public static File directory(Context context) {
        return new File(context.getNoBackupFilesDir(), "test-bridge");
    }

    public static void setRunnerVisible(Context context, boolean visible) {
        File directory = directory(context);
        try {
            write(directory, "runner", new JSONObject()
                    .put("boot", bootCount(context))
                    .put("expires", visible ? SystemClock.elapsedRealtime() + 4500 : 0));
        } catch (Exception e) {
            new AtomicFile(new File(directory, "runner")).delete();
        }
    }

    public static boolean runnerVisible(Context context) {
        JSONObject runner = read(directory(context), "runner");
        return runner.optInt("boot", -2) == bootCount(context) &&
                runner.optLong("expires") > SystemClock.elapsedRealtime();
    }

    private static int bootCount(Context context) {
        return Settings.Global.getInt(context.getContentResolver(), "boot_count", -1);
    }

    static JSONObject read(File directory, String name) {
        try {
            return new JSONObject(new String(new AtomicFile(new File(directory, name)).readFully(),
                    StandardCharsets.UTF_8));
        } catch (Exception e) {
            return new JSONObject();
        }
    }

    static void write(File directory, String name, JSONObject value) throws IOException {
        if (!directory.isDirectory() && !directory.mkdirs()) throw new IOException("Bridge storage unavailable");
        AtomicFile file = new AtomicFile(new File(directory, name));
        FileOutputStream output = file.startWrite();
        try {
            output.write(value.toString().getBytes(StandardCharsets.UTF_8));
            file.finishWrite(output);
        } catch (IOException e) {
            file.failWrite(output);
            throw e;
        }
    }
}
