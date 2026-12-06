package top.niunaijun.blackboxa.bridge

import android.content.Intent
import android.graphics.Typeface
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.provider.Settings
import android.view.WindowManager
import top.niunaijun.blackbox.bridge.BridgePolicy
import top.niunaijun.blackboxa.R
import top.niunaijun.blackboxa.databinding.ActivityBridgeRunnerBinding
import top.niunaijun.blackboxa.view.base.BaseActivity
import top.niunaijun.blackboxa.view.scripts.ScriptManagerActivity

class BridgeRunnerActivity : BaseActivity() {
    private val handler = Handler(Looper.getMainLooper())
    private val prefs by lazy { getSharedPreferences(EnrollmentActivity.SETTINGS, MODE_PRIVATE) }
    private lateinit var binding: ActivityBridgeRunnerBinding
    private var displayedArmed: Boolean? = null

    private val refresh = object : Runnable {
        override fun run() {
            val armed = TransportService.isRunnerArmed()
            val armedChanged = displayedArmed != armed
            if (armed || armedChanged) {
                BridgePolicy.setRunnerVisible(this@BridgeRunnerActivity, armed)
            }
            if (armedChanged) {
                displayedArmed = armed
                binding.runnerState.setText(if (armed) R.string.runner_armed else R.string.runner_disarmed)
                binding.runnerSummary.setText(
                    if (armed) R.string.runner_armed_summary else R.string.runner_disarmed_summary
                )
                binding.runnerAction.setText(if (armed) R.string.runner_disarm else R.string.runner_arm)
                applyWindowFlags(armed)
            }
            updateConnectionStatus()
            handler.postDelayed(this, 1500)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (Build.VERSION.SDK_INT < 29) {
            finish()
            return
        }
        binding = ActivityBridgeRunnerBinding.inflate(layoutInflater)
        setContentView(binding.root)
        initToolbar(binding.toolbarLayout.toolbar, R.string.test_runner, true)

        binding.runnerAction.setOnClickListener {
            setRunnerArmed(displayedArmed != true)
        }
        binding.headless.apply {
            isChecked = prefs.getBoolean(TransportService.HEADLESS, false)
            setOnCheckedChangeListener { _, checked ->
                prefs.edit().putBoolean(TransportService.HEADLESS, checked).apply()
                applyWindowFlags(TransportService.isRunnerArmed())
            }
        }
        binding.keepAwake.apply {
            isChecked = prefs.getBoolean("lab_keep_awake", false)
            setOnCheckedChangeListener { _, checked ->
                prefs.edit().putBoolean("lab_keep_awake", checked).apply()
                applyWindowFlags(TransportService.isRunnerArmed())
            }
        }
        binding.autoArm.apply {
            isChecked = prefs.getBoolean("lab_auto_arm", true)
            setOnCheckedChangeListener { _, checked ->
                prefs.edit().putBoolean("lab_auto_arm", checked).apply()
                if (checked) setRunnerArmed(true)
            }
        }
        binding.manageOverlay.setOnClickListener {
            startActivity(
                Intent(
                    Settings.ACTION_MANAGE_OVERLAY_PERMISSION,
                    Uri.parse("package:$packageName")
                )
            )
        }
        binding.configureVps.setOnClickListener {
            startActivity(Intent(this, EnrollmentActivity::class.java))
        }
        binding.manageTestHooks.setOnClickListener {
            if (supportFragmentManager.findFragmentByTag("test-hooks") == null) {
                TestHookManagerDialog().show(supportFragmentManager, "test-hooks")
            }
        }
        binding.manageScripts.setOnClickListener {
            ScriptManagerActivity.start(this)
        }
    }

    override fun onResume() {
        super.onResume()
        if (!::binding.isInitialized) return

        val overlayGranted = Settings.canDrawOverlays(this)
        binding.overlayStatus.setText(
            if (overlayGranted) R.string.runner_permission_granted else R.string.runner_permission_missing
        )
        binding.manageOverlay.setText(
            if (overlayGranted) R.string.runner_manage_permission else R.string.runner_grant_permission
        )
        refresh.run()
    }

    override fun onPause() {
        handler.removeCallbacks(refresh)
        if (::binding.isInitialized) BridgePolicy.setRunnerVisible(this, false)
        super.onPause()
    }

    private fun isEnrolled(): Boolean {
        val endpoint = prefs.getString("endpoint", "") ?: ""
        val deviceId = prefs.getString("device_id", "") ?: ""
        return EnrollmentActivity.validEndpoint(endpoint) != null && deviceId.isNotEmpty()
    }

    private fun setRunnerArmed(armed: Boolean) {
        if (armed) {
            TransportService.armRunner()
            ensureTransportStarted()
        } else {
            TransportService.disarmRunner()
        }
        handler.removeCallbacks(refresh)
        refresh.run()
    }

    private fun ensureTransportStarted() {
        try {
            startForegroundService(Intent(this, TransportService::class.java))
        } catch (ignored: Exception) {
        }
    }

    private fun applyWindowFlags(armed: Boolean) {
        val keepAwake = prefs.getBoolean("lab_keep_awake", false) && !prefs.getBoolean(TransportService.HEADLESS, false)
        if (keepAwake) {
            window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O_MR1) {
                setShowWhenLocked(true)
                setTurnScreenOn(true)
            }
        } else {
            window.clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O_MR1) {
                setShowWhenLocked(false)
                setTurnScreenOn(false)
            }
        }
        val params = window.attributes
        params.screenBrightness = if (keepAwake && armed) {
            0.01f
        } else {
            WindowManager.LayoutParams.BRIGHTNESS_OVERRIDE_NONE
        }
        window.attributes = params
    }

    private fun updateConnectionStatus() {
        val enrolled = getString(if (isEnrolled()) R.string.runner_vps_enrolled else R.string.runner_vps_not_enrolled)
        val vpsStatus = TransportService.getVpsStatus()
        val vpsText = if (vpsStatus.isEmpty()) enrolled else getString(R.string.runner_vps_status, enrolled, vpsStatus)
        if (binding.vpsStatus.text != vpsText) binding.vpsStatus.text = vpsText

        val adbAddress = TransportService.getAdbListenAddress()
        val localAddress = TransportService.getLocalAdbListenAddress()
        val hasCommand = adbAddress.isNotEmpty() || localAddress.isNotEmpty()
        val adbText = buildString {
            if (adbAddress.isNotEmpty()) {
                append(getString(R.string.runner_adb_command, adbAddress))
            } else {
                append(getString(R.string.runner_tailscale_waiting))
            }
            if (localAddress.isNotEmpty()) {
                append("\nLocal: adb forward tcp:15555 tcp:")
                append(localAddress.substringAfter(':'))
                append(" && adb connect ")
                append(localAddress)
            }
        }
        if (binding.adbStatus.text.toString() != adbText) {
            binding.adbStatus.typeface = if (hasCommand) Typeface.MONOSPACE else Typeface.DEFAULT
            binding.adbStatus.setTextIsSelectable(hasCommand)
            binding.adbStatus.text = adbText
        }
    }
}
