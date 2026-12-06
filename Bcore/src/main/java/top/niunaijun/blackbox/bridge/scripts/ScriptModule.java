package top.niunaijun.blackbox.bridge.scripts;

import org.json.JSONObject;

/**
 * Entry point interface implemented by compiled {@code .dex} script modules.
 */
public interface ScriptModule {
    void install(ScriptContext context) throws Throwable;

    /**
     * Called when this plugin is disabled, deleted, or reloaded off.
     * Override to release resources, unregister listeners, or unhook handles.
     */
    default void onUnload(ScriptContext context) throws Throwable {}

    /**
     * Called on hot-reload when this plugin remains enabled and its settings changed.
     */
    default void onSettingsChanged(ScriptContext context, JSONObject newSettings) throws Throwable {}
}
