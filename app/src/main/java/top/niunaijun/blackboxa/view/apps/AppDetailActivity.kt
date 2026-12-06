package top.niunaijun.blackboxa.view.apps

import android.content.Context
import android.content.Intent
import android.graphics.drawable.Drawable
import android.os.Bundle
import androidx.lifecycle.lifecycleScope
import com.afollestad.materialdialogs.MaterialDialog
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import top.niunaijun.blackbox.BlackBoxCore
import top.niunaijun.blackboxa.R
import top.niunaijun.blackboxa.bean.AppInfo
import top.niunaijun.blackboxa.databinding.ActivityAppDetailBinding
import top.niunaijun.blackboxa.util.ShortcutUtil
import top.niunaijun.blackboxa.util.toast
import top.niunaijun.blackboxa.view.base.LoadingActivity
import top.niunaijun.blackboxa.view.hooks.HookInspectorActivity
import top.niunaijun.blackboxa.view.runs.LaunchRecordDialog
import top.niunaijun.blackboxa.view.runs.RunManagerActivity
import top.niunaijun.blackboxa.view.scripts.ScriptManagerActivity
import top.niunaijun.blackboxa.view.traffic.NetworkInspectorActivity

class AppDetailActivity : LoadingActivity() {

    companion object {
        const val EXTRA_PACKAGE_NAME = "package_name"
        const val EXTRA_APP_NAME = "app_name"
        const val EXTRA_USER_ID = "user_id"
        const val EXTRA_SOURCE_DIR = "source_dir"
        const val EXTRA_IS_XP_MODULE = "is_xp_module"

        fun start(
            context: Context,
            packageName: String,
            appName: String,
            userId: Int,
            sourceDir: String = "",
            isXpModule: Boolean = false
        ) {
            val intent = Intent(context, AppDetailActivity::class.java)
                .putExtra(EXTRA_PACKAGE_NAME, packageName)
                .putExtra(EXTRA_APP_NAME, appName)
                .putExtra(EXTRA_USER_ID, userId)
                .putExtra(EXTRA_SOURCE_DIR, sourceDir)
                .putExtra(EXTRA_IS_XP_MODULE, isXpModule)
            context.startActivity(intent)
        }
    }

    private lateinit var binding: ActivityAppDetailBinding
    private var targetPackage: String = ""
    private var targetName: String = ""
    private var targetUserId: Int = 0
    private var targetSourceDir: String = ""
    private var isXpModule: Boolean = false
    private var loadedIcon: Drawable? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityAppDetailBinding.inflate(layoutInflater)
        setContentView(binding.root)

        targetPackage = intent.getStringExtra(EXTRA_PACKAGE_NAME).orEmpty()
        targetName = intent.getStringExtra(EXTRA_APP_NAME).orEmpty().ifEmpty { targetPackage }
        targetUserId = intent.getIntExtra(EXTRA_USER_ID, 0)
        targetSourceDir = intent.getStringExtra(EXTRA_SOURCE_DIR).orEmpty()
        isXpModule = intent.getBooleanExtra(EXTRA_IS_XP_MODULE, false)

        initToolbar(binding.toolbarLayout.toolbar, R.string.app_name, true)
        supportActionBar?.title = targetName
        binding.toolbarLayout.toolbar.title = targetName

        binding.appTitle.text = targetName
        binding.appPackage.text = targetPackage
        binding.appUserMeta.text = getString(R.string.user_id_label, targetUserId)

        loadAppIcon()
        wireOptions()
    }

    private fun loadAppIcon() {
        lifecycleScope.launch {
            val icon = withContext(Dispatchers.IO) {
                try {
                    val pm = BlackBoxCore.getPackageManager()
                    val apps = BlackBoxCore.get().getInstalledApplications(0, targetUserId)
                    val match = apps?.firstOrNull { it.packageName == targetPackage }
                    match?.loadIcon(pm)
                } catch (_: Throwable) {
                    null
                }
            }
            loadedIcon = icon
            if (icon != null) {
                binding.appIcon.setImageDrawable(icon)
            } else {
                binding.appIcon.setImageResource(R.mipmap.ic_launcher)
            }
        }
    }

    private fun wireOptions() {
        binding.optLaunchRecord.setOnClickListener {
            LaunchRecordDialog.show(
                context = this,
                scope = lifecycleScope,
                packageName = targetPackage,
                appName = targetName,
                userId = targetUserId,
                onLaunching = { showLoading() },
                onFinished = { hideLoading() }
            )
        }

        binding.optRuns.setOnClickListener {
            RunManagerActivity.start(this, targetPackage, targetName, targetUserId)
        }

        binding.optHooks.setOnClickListener {
            HookInspectorActivity.start(this, targetPackage, targetName, targetUserId)
        }

        binding.optTraffic.setOnClickListener {
            NetworkInspectorActivity.startLive(this, targetPackage, targetName, targetUserId)
        }

        binding.optScripts.setOnClickListener {
            ScriptManagerActivity.start(this, targetPackage, targetName, targetUserId)
        }

        binding.optStop.setOnClickListener {
            MaterialDialog(this).show {
                title(R.string.app_stop)
                message(text = getString(R.string.app_stop_hint, targetName))
                positiveButton(R.string.done) {
                    try {
                        BlackBoxCore.get().stopPackage(targetPackage, targetUserId)
                        toast(getString(R.string.is_stop, targetName))
                    } catch (e: Exception) {
                        toast("Stop failed: ${e.message}")
                    }
                }
                negativeButton(R.string.cancel)
            }
        }

        binding.optClear.setOnClickListener {
            MaterialDialog(this).show {
                title(R.string.app_clear)
                message(text = getString(R.string.app_clear_hint, targetName))
                positiveButton(R.string.done) {
                    showLoading()
                    lifecycleScope.launch {
                        val err = withContext(Dispatchers.IO) {
                            try {
                                BlackBoxCore.get().clearPackage(targetPackage, targetUserId)
                                null
                            } catch (e: Exception) {
                                e.message ?: "Clear failed"
                            }
                        }
                        hideLoading()
                        if (err == null) {
                            toast(R.string.clear_success)
                        } else {
                            toast("Clear failed: $err")
                        }
                    }
                }
                negativeButton(R.string.cancel)
            }
        }

        binding.optShortcut.setOnClickListener {
            val icon = loadedIcon ?: binding.appIcon.drawable
            val info = AppInfo(targetName, icon, targetPackage, targetSourceDir, isXpModule)
            ShortcutUtil.createShortcut(this, targetUserId, info)
        }

        binding.optRemove.setOnClickListener {
            if (isXpModule) {
                toast(R.string.uninstall_module_toast)
                return@setOnClickListener
            }
            MaterialDialog(this).show {
                title(R.string.uninstall_app)
                message(text = getString(R.string.uninstall_app_hint, targetName))
                positiveButton(R.string.done) {
                    showLoading()
                    lifecycleScope.launch {
                        val err = withContext(Dispatchers.IO) {
                            try {
                                BlackBoxCore.get().uninstallPackageAsUser(targetPackage, targetUserId)
                                null
                            } catch (e: Exception) {
                                e.message ?: "Uninstall failed"
                            }
                        }
                        hideLoading()
                        if (err == null) {
                            toast(R.string.uninstall_success)
                            finish()
                        } else {
                            toast("Uninstallation failed: $err")
                        }
                    }
                }
                negativeButton(R.string.cancel)
            }
        }

        binding.launchFab.setOnClickListener {
            showLoading()
            lifecycleScope.launch {
                val ok = withContext(Dispatchers.IO) {
                    try {
                        BlackBoxCore.get().launchApk(targetPackage, targetUserId)
                    } catch (_: Exception) {
                        false
                    }
                }
                hideLoading()
                if (!ok) {
                    toast(R.string.start_fail)
                }
            }
        }
    }
}
