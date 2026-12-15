package com.p2p.messenger

import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.p2p.messenger.util.ltr
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.text.InputType
import android.view.LayoutInflater
import android.view.Menu
import android.view.MenuInflater
import android.view.MenuItem
import android.view.View
import android.view.ViewGroup
import android.widget.Button
import android.widget.EditText
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.TextView
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatDelegate
import androidx.core.os.LocaleListCompat
import androidx.core.view.MenuProvider
import androidx.fragment.app.Fragment
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import com.google.android.material.color.MaterialColors
import com.google.android.material.switchmaterial.SwitchMaterial
import com.p2p.messenger.ui.QrScanActivity
import com.p2p.messenger.util.ArchiveKeyManager
import com.p2p.messenger.service.P2PService
import com.p2p.messenger.ui.PendingMessagesActivity
import com.p2p.messenger.ui.StorageActivity
import com.p2p.messenger.util.AppLock
import com.p2p.messenger.util.AppRestarter
import com.p2p.messenger.util.AvatarUtil
import com.p2p.messenger.util.ImagePreview
import com.p2p.messenger.util.MAX_FOREIGN_URI_BYTES
import com.p2p.messenger.util.ChatListPrefs
import com.p2p.messenger.util.LanguagePicker
import com.p2p.messenger.util.NotificationPrefs
import com.p2p.messenger.util.Transcriber
import com.p2p.messenger.util.ThemePrefs
import com.p2p.messenger.util.max
import com.p2p.messenger.util.onSteps
import com.p2p.messenger.util.progress
import com.p2p.messenger.util.copyToCapped
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.UUID
import com.p2p.messenger.SettingsFragment.Companion.ACCOUNT_DELETE_WAIT_MS
import com.p2p.messenger.SettingsFragment.Companion.AVATAR_JPEG_QUALITY
import com.p2p.messenger.SettingsFragment.Companion.AVATAR_MAX_DIMENSION
import com.p2p.messenger.SettingsFragment.Companion.MAX_FONT_BYTES
import com.p2p.messenger.SettingsFragment.Companion.TEXT_SCALE_STEPS
import com.p2p.messenger.SettingsFragment.Companion.UI_SCALE_STEPS
import com.p2p.messenger.SettingsFragment.Companion.WALLPAPER_JPEG_QUALITY
import com.p2p.messenger.SettingsFragment.Companion.WALLPAPER_MAX_DIMENSION
import com.p2p.messenger.SettingsFragment.Companion.closestStepIndex

// SettingsFragment, network card: servers and the Tor status line.

/** Runs a core server setting; on failure shows it and puts the switch
 *  back, so it never shows ON while nothing is stored or routed. */
internal fun SettingsFragment.applyServerToggle(switch: android.widget.CompoundButton, checked: Boolean, change: () -> String) {
    if (revertingServerToggle) return
    // the core call (key creation, DB) must not run on the main thread.
    lifecycleScope.launch(Dispatchers.IO) {
        val result = try { change() } catch (e: Exception) { "Error: ${e.message}" }
        if (!result.startsWith("Error")) return@launch
        withContext(Dispatchers.Main) {
            Toast.makeText(switch.context, com.p2p.messenger.util.coreErrorText(switch.context, result), Toast.LENGTH_LONG).show()
            revertingServerToggle = true
            switch.isChecked = !checked
            revertingServerToggle = false
        }
    }
}

/** Polls Rust `torStatus()` and updates the label. If the reply is 'ready|<host>.onion', it shows the host too. */
internal fun SettingsFragment.startTorStatusPolling() {
    torStatusHandler.removeCallbacks(torStatusRunnable)
    torStatusHandler.post(torStatusRunnable)
}

internal fun SettingsFragment.updateTorStatusLabel() {
    val label = torStatusView ?: return
    if (torStatusInFlight) return
    torStatusInFlight = true
    // `torStatus()` is a JNI call that takes the core lock, so it is not run on the main thread.
    // The mode description's two JNI calls are read here too, on IO, instead of on the main
    // thread in updateTorModeDesc (which the 2 s poll used to call every tick).
    lifecycleScope.launch {
        try {
        val nativeLibDir = context?.applicationInfo?.nativeLibraryDir ?: return@launch
        val (raw, mode) = withContext(Dispatchers.IO) {
            val status = try {
                P2PLib.torStatus()
            } catch (e: Exception) {
                "failed"
            }
            val transport = try { P2PLib.torTransportAvailable(nativeLibDir) } catch (e: Exception) { false }
            val bridge = try { P2PLib.torBridgeInUse() } catch (e: Exception) { false }
            status to (transport to bridge)
        }
        if (torStatusView !== label) return@launch
        val state = raw.substringBefore('|')
        label.text = when (state) {
            "bootstrapping" -> getString(R.string.tor_status_bootstrapping)
            "ready" -> {
                val host = raw.substringAfter('|', "")
                if (host.isNotEmpty()) getString(R.string.tor_status_ready) + "\n" + host
                else getString(R.string.tor_status_ready)
            }
            "failed" -> getString(R.string.tor_status_failed)
            else -> getString(R.string.tor_status_disabled)
        }
        updateTorModeDesc(transportAvailable = mode.first, bridgeInUse = mode.second)
        } finally {
            torStatusInFlight = false
        }
    }
}

internal fun SettingsFragment.setupServers(view: View) {
    serversContainer = view.findViewById(R.id.servers_container)

    view.findViewById<Button>(R.id.btn_add_server).setOnClickListener {
        val intent = Intent(requireContext(), QrScanActivity::class.java)
        intent.putExtra(QrScanActivity.EXTRA_MODE, QrScanActivity.MODE_ADD_SERVER)
        scanServerLauncher.launch(intent)
    }

    view.findViewById<Button>(R.id.btn_add_server_paste).setOnClickListener {
        showPasteServerCodeDialog()
    }

    refreshServers()
}

internal fun SettingsFragment.showPasteServerCodeDialog() {
    val input = EditText(requireContext()).apply {
        hint = getString(R.string.dlg_add_server_hint)
        inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_URI
        setSingleLine(false)
        maxLines = 4
    }
    MaterialAlertDialogBuilder(requireContext())
        .setTitle(R.string.dlg_add_server_title)
        .setView(input)
        .setPositiveButton(android.R.string.ok) { _, _ ->
            val code = input.text.toString().trim()
            if (code.isEmpty()) return@setPositiveButton
            // Same disclosure as the other add-server doors: the history
            // warning only when this server would become the history server.
            lifecycleScope.launch {
                val historyServer = withContext(Dispatchers.IO) { P2PLib.nextServerStoresHistory(code) }
                if (!isAdded) return@launch
                MaterialAlertDialogBuilder(requireContext())
                    .setTitle(R.string.dlg_add_server_title)
                    .setMessage(
                        getString(R.string.msg_join_link_confirm, ltr(code)) +
                            if (historyServer) "\n\n" + getString(R.string.lbl_server_history_warn) + " " + getString(R.string.msg_server_history_upload) else ""
                    )
                    .setPositiveButton(android.R.string.ok) { _, _ -> addServer(code) }
                    .setNegativeButton(android.R.string.cancel, null)
                    .show()
            }
        }
        .setNegativeButton(android.R.string.cancel, null)
        .show()
}

internal fun SettingsFragment.addServer(code: String) {
    if (code.isEmpty()) return
    val ctx = requireContext().applicationContext
    // Writes to disk and starts a dial under the core lock.
    lifecycleScope.launch(Dispatchers.IO) {
        val result = try {
            P2PLib.addServer(code)
        } catch (e: Exception) {
            "Error: ${e.message}"
        }
        if (!result.startsWith("Error:")) ArchiveKeyManager.ensureIfHistoryOn(ctx)
        withContext(Dispatchers.Main) {
            if (result.startsWith("Error:")) {
                Toast.makeText(ctx, com.p2p.messenger.util.coreErrorText(ctx, result), Toast.LENGTH_LONG).show()
            } else {
                Toast.makeText(ctx, R.string.msg_server_added, Toast.LENGTH_SHORT).show()
                if (view != null) refreshServers()
            }
        }
    }
}

/**
 * Redraws the server rows.
 *
 * The number of rows varies, so they are built in code rather than fixed in XML. The look matches the other sections of the settings:
 * bold 14sp title, 12sp description at 70% opacity, `?attr/materialButtonOutlinedStyle` buttons, and `SwitchMaterial`.
 */
internal fun SettingsFragment.refreshServers() {
    if (serversContainer == null) return

    // `listServers()` JNI — off the main thread; rows are
    // built back on the main thread.
    lifecycleScope.launch(Dispatchers.IO) {
        val json = try {
            P2PLib.listServers()
        } catch (e: Exception) {
            "[]"
        }
        val arr = try {
            org.json.JSONArray(json)
        } catch (e: Exception) {
            org.json.JSONArray()
        }
        val rows = (0 until arr.length()).mapNotNull { arr.optJSONObject(it) }
        withContext(Dispatchers.Main) {
            val fresh = serversContainer ?: return@withContext
            // Cleared here, not before the read: two refreshes in flight
            // (screen opened + scan result) both appended their rows.
            fresh.removeAllViews()
            for (obj in rows) fresh.addView(buildServerRow(obj))
        }
    }
}

internal fun SettingsFragment.buildServerRow(obj: org.json.JSONObject): View {
    val serverId = obj.optString("server_id")
    val ctx = requireContext()
    val density = resources.displayMetrics.density
    fun dp(v: Int) = (v * density).toInt()

    val row = LinearLayout(ctx).apply {
        orientation = LinearLayout.VERTICAL
        setPadding(dp(12), dp(12), dp(12), dp(12))
        layoutParams = LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT
        ).apply { bottomMargin = dp(8) }
        setBackgroundColor(
            MaterialColors.getColor(this, com.google.android.material.R.attr.colorSurfaceContainerHigh)
        )
    }

    val name = obj.optString("name").ifEmpty { obj.optString("address") }
    row.addView(TextView(ctx).apply {
        text = name
        textSize = 14f
        setTypeface(typeface, android.graphics.Typeface.BOLD)
    })

    // Status: connected and registered, connecting, or not registered. Registration uses the join code the operator publishes. If it fails, the reason
    // is shown here (`last_error`).
    val connected = obj.optBoolean("connected")
    val enrolled = obj.optBoolean("enrolled")
    val lastError = obj.optString("last_error").takeIf { it.isNotEmpty() && it != "null" }
    val stateText = when {
        lastError != null -> lastError
        connected && enrolled -> getString(R.string.state_server_connected)
        connected -> getString(R.string.state_server_not_enrolled)
        else -> getString(R.string.state_server_connecting)
    }
    row.addView(TextView(ctx).apply {
        text = stateText
        textSize = 12f
        alpha = 0.7f
    })

    row.addView(SwitchMaterial(ctx).apply {
        text = getString(R.string.lbl_server_route)
        isChecked = obj.optBoolean("route_messages")
        setOnCheckedChangeListener { button, checked ->
            applyServerToggle(button, checked) { P2PLib.setServerRouting(serverId, checked) }
        }
    })

    row.addView(SwitchMaterial(ctx).apply {
        text = getString(R.string.lbl_server_history)
        isChecked = obj.optBoolean("store_history")
        setOnCheckedChangeListener { button, checked ->
            applyServerToggle(button, checked) {
                // The root archive key (ARK) is generated ONLY here (see ArchiveKeyManager). If it were generated at startup, a device that opened before getting the key
                // from its sibling would use its own random key, and the archive it uploaded would be unreadable on the other devices.
                if (checked && !revertingServerToggle && !ArchiveKeyManager.ensureCreated(ctx.applicationContext)) {
                    "Error: archive key unavailable"
                } else {
                    P2PLib.setServerHistory(serverId, checked)
                }
            }
        }
    })

    row.addView(TextView(ctx).apply {
        text = getString(R.string.lbl_server_history_warn)
        textSize = 12f
        alpha = 0.7f
    })

    // For a freshly set up device: the scroll-up flow assumes the chat is already visible, but here there are no messages and nothing to scroll.
    row.addView(Button(ctx, null, com.google.android.material.R.attr.materialButtonOutlinedStyle).apply {
        val self = this
        text = getString(R.string.action_restore_history)
        setOnClickListener {
            // One restore at a time: a repeat tap must not start a concurrent second restore.
            self.isEnabled = false
            lifecycleScope.launch(Dispatchers.IO) {
                val result = try {
                    P2PLib.restoreServerHistory()
                } catch (e: Exception) {
                    "Error: ${e.message}"
                }
                withContext(Dispatchers.Main) {
                    self.isEnabled = true
                    val msg = if (result.startsWith("Error:")) com.p2p.messenger.util.coreErrorText(ctx, result)
                    else ctx.getString(R.string.msg_restore_started)
                    Toast.makeText(ctx, msg, Toast.LENGTH_LONG).show()
                }
            }
        }
    })

    row.addView(Button(ctx, null, com.google.android.material.R.attr.materialButtonOutlinedStyle).apply {
        text = getString(R.string.action_remove_server)
        setTextColor(MaterialColors.getColor(this, com.google.android.material.R.attr.colorError))
        setOnClickListener {
            // Rejoining needs the operator's join code again: ask first.
            MaterialAlertDialogBuilder(ctx)
                .setMessage(getString(R.string.confirm_remove_server, if (obj.optString("name").isEmpty()) ltr(name) else name))
                .setNegativeButton(android.R.string.cancel, null)
                .setPositiveButton(R.string.action_remove_server) { _, _ ->
                    // `removeServer` JNI — off the main thread.
                    lifecycleScope.launch(Dispatchers.IO) {
                        val res = try {
                            P2PLib.removeServer(serverId)
                        } catch (e: Exception) {
                            "Error: ${e.message}"
                        }
                        withContext(Dispatchers.Main) {
                            if (res.startsWith("Error:")) {
                                Toast.makeText(ctx, com.p2p.messenger.util.coreErrorText(ctx, res), Toast.LENGTH_LONG).show()
                            } else {
                                Toast.makeText(ctx, R.string.msg_server_removed, Toast.LENGTH_SHORT).show()
                            }
                            refreshServers()
                        }
                    }
                }
                .show()
        }
    })

    return row
}

/** Which path is in use now: the bridges are a fallback (Rust `tor::watch_bridge_fallback`).
 *  Refreshed by the Tor status poll, which runs only while this screen is in the foreground. */
internal fun SettingsFragment.updateTorModeDesc(
    root: View? = view,
    transportAvailable: Boolean? = null,
    bridgeInUse: Boolean? = null,
) {
    val desc = root?.findViewById<TextView>(R.id.tor_mode_desc) ?: return
    // Precomputed values come from the IO poll; the null path (one-shot setup) reads them here.
    val available = transportAvailable
        ?: P2PLib.torTransportAvailable(requireContext().applicationInfo.nativeLibraryDir)
    val bridge = bridgeInUse ?: P2PLib.torBridgeInUse()
    desc.setText(when {
        !available -> R.string.tor_mode_unavailable
        bridge -> R.string.tor_state_bridge
        else -> R.string.tor_state_direct
    })
}

/** The Snowflake and obfs4 bridge lines (empty = built-in). A change is stored and the app restarts: arti reads
 *  it only at start (see util/AppRestarter.kt). */
internal fun SettingsFragment.setupTorMode(view: View) {
    updateTorModeDesc(view)
    val ctx = requireContext()
    val storedSnowflake = P2PService.getTorSnowflakeBridges(ctx)
    val storedObfs4 = P2PService.getTorBridges(ctx)
    // Off: Direct first, a bridge only once Direct is blocked. On: a censor never sees a Direct attempt.
    val storedAlways = P2PService.getTorAlwaysBridge(ctx)
    val snowflakeInput = view.findViewById<EditText>(R.id.input_tor_snowflake).apply { setText(storedSnowflake) }
    val obfs4Input = view.findViewById<EditText>(R.id.input_tor_obfs4).apply { setText(storedObfs4) }
    val alwaysBox = view.findViewById<android.widget.CheckBox>(R.id.tor_always_bridge).apply { isChecked = storedAlways }
    val errorView = view.findViewById<TextView>(R.id.tor_bridges_error)
    view.findViewById<Button>(R.id.btn_tor_save).setOnClickListener {
        val snowflake = snowflakeInput.text.toString().trim()
        val obfs4 = obfs4Input.text.toString().trim()
        val always = alwaysBox.isChecked
        // validateBridgeLines takes the core lock: off the main thread, results applied on Main.
        lifecycleScope.launch(Dispatchers.IO) {
            val failure = ("Snowflake" to snowflake).let { (name, lines) ->
                val check = P2PLib.validateBridgeLines(lines, name.lowercase(java.util.Locale.ROOT))
                if (check.startsWith("Error")) name to check else null
            } ?: ("obfs4" to obfs4).let { (name, lines) ->
                val check = P2PLib.validateBridgeLines(lines, name.lowercase(java.util.Locale.ROOT))
                if (check.startsWith("Error")) name to check else null
            }
            withContext(Dispatchers.Main) {
                if (failure != null) {
                    val (name, check) = failure
                    errorView.text = getString(R.string.msg_tor_bridges_invalid, "$name: " + check.removePrefix("Error: "))
                    errorView.visibility = View.VISIBLE
                    return@withContext
                }
                errorView.visibility = View.GONE
                if (snowflake == storedSnowflake && obfs4 == storedObfs4 && always == storedAlways) return@withContext
                P2PService.setTorBridges(ctx, snowflake, obfs4, always)
                AppRestarter.restart(ctx)
            }
        }
    }
}

/**
 * LAN only mode: Tor and the servers are off and only contacts on the same local network are reached. It is stored in the
 * core and takes effect on the next start, so the app restarts. Turning it on warns first (the IP address shows on the LAN).
 */
internal fun SettingsFragment.setupLanMode(view: View) {
    val switch = view.findViewById<SwitchMaterial>(R.id.lan_only_switch)
    lifecycleScope.launch {
        val stored = withContext(Dispatchers.IO) { try { P2PLib.isLanOnlyMode() } catch (e: Throwable) { false } }
        switch.isChecked = stored
        switch.setOnCheckedChangeListener { button, checked ->
            // Also the revert below: back to the stored value changes nothing.
            if (checked == stored) return@setOnCheckedChangeListener
            if (!checked) {
                applyLanMode(button, false)
                return@setOnCheckedChangeListener
            }
            MaterialAlertDialogBuilder(requireContext())
                .setTitle(R.string.lan_only_title)
                .setMessage(R.string.lan_only_warning)
                .setPositiveButton(R.string.lan_only_enable) { _, _ -> applyLanMode(button, true) }
                .setNegativeButton(android.R.string.cancel) { _, _ -> button.isChecked = stored }
                .setOnCancelListener { button.isChecked = stored }
                .show()
        }
    }
}

/** Shared prefs file for the rows added programmatically below (same file as everywhere else). */
private fun SettingsFragment.settingsPrefs() =
    requireContext().getSharedPreferences("p2p_settings", android.content.Context.MODE_PRIVATE)

private fun SettingsFragment.addTitleDescRow(
    container: LinearLayout, titleRes: Int, descRes: Int, valueView: TextView? = null
) {
    val ctx = requireContext()
    container.addView(TextView(ctx).apply {
        text = getString(titleRes); textSize = 14f
        setTypeface(typeface, android.graphics.Typeface.BOLD)
    })
    container.addView(TextView(ctx).apply { text = getString(descRes); textSize = 12f; alpha = 0.7f })
    if (valueView != null) container.addView(valueView)
}

/**
 * Update-over-Tor + Wi-Fi-only switches in Settings → Updates (added programmatically;
 * default update-over-Tor ON per TODO). Only the preferences are stored here
 * (`update_over_tor`, `update_wifi_only` in `p2p_settings`); honoring them in the
 * download path is core/SelfUpdate work for the parent (see report).
 */
internal fun SettingsFragment.setupUpdatePrefs(view: View) {
    val body = view.findViewById<LinearLayout>(R.id.section_updates_body) ?: return
    val ctx = requireContext()
    // The core gates its update check on its own meta copies; the Kotlin prefs
    // alone change nothing. Push every change (and the stored values once, so
    // prefs saved before this wiring existed take effect too).
    fun pushUpdatePrefs() {
        val overTor = settingsPrefs().getBoolean("update_over_tor", true)
        val wifiOnly = settingsPrefs().getBoolean("update_wifi_only", true)
        lifecycleScope.launch(Dispatchers.IO) {
            try { P2PLib.setUpdatePrefs(overTor, wifiOnly) } catch (e: Throwable) { }
        }
    }
    val overTor = SwitchMaterial(ctx).apply {
        text = getString(R.string.lbl_update_over_tor)
        isChecked = settingsPrefs().getBoolean("update_over_tor", true)
        setOnCheckedChangeListener { _, checked ->
            settingsPrefs().edit().putBoolean("update_over_tor", checked).apply()
            pushUpdatePrefs()
        }
    }
    body.addView(overTor)
    body.addView(TextView(ctx).apply { text = getString(R.string.lbl_update_over_tor_desc); textSize = 12f; alpha = 0.7f })
    val wifiOnly = SwitchMaterial(ctx).apply {
        text = getString(R.string.lbl_update_wifi_only)
        // Default ON preserves the existing SelfUpdate behaviour (waits for unmetered/Wi-Fi).
        isChecked = settingsPrefs().getBoolean("update_wifi_only", true)
        setOnCheckedChangeListener { _, checked ->
            settingsPrefs().edit().putBoolean("update_wifi_only", checked).apply()
            pushUpdatePrefs()
        }
    }
    body.addView(wifiOnly)
    body.addView(TextView(ctx).apply { text = getString(R.string.lbl_update_wifi_only_desc); textSize = 12f; alpha = 0.7f })
    pushUpdatePrefs()
}

/**
 * Voice-message transcription rows: the speech model in use, a picker that
 * downloads the built-in models over Tor, import of a custom ggml model, and
 * one delete row per installed model. Transcription itself runs from the voice bubble.
 */
internal fun SettingsFragment.setupTranscriptionRows(view: View) {
    val body = view.findViewById<LinearLayout>(R.id.section_accessibility_body) ?: return
    val ctx = requireContext()
    val value = TextView(ctx).apply { textSize = 13f; alpha = 0.7f }
    sttModelValue = value
    refreshSttModelRow()
    addTitleDescRow(body, R.string.stt_title, R.string.stt_desc, value)
    if (!Transcriber.cpuSupported()) {
        body.addView(TextView(ctx).apply { text = getString(R.string.stt_cpu_unsupported); textSize = 12f; alpha = 0.7f })
        return
    }
    body.addView(SwitchMaterial(ctx).apply {
        text = getString(R.string.stt_over_tor)
        isChecked = Transcriber.overTor(ctx)
        setOnCheckedChangeListener { _, checked -> Transcriber.setOverTor(ctx, checked) }
    })
    body.addView(TextView(ctx).apply { text = getString(R.string.stt_over_tor_desc); textSize = 12f; alpha = 0.7f })
    body.addView(SwitchMaterial(ctx).apply {
        text = getString(R.string.stt_auto_lang)
        isChecked = Transcriber.autoLanguage(ctx)
        setOnCheckedChangeListener { _, checked -> Transcriber.setAutoLanguage(ctx, checked) }
    })
    body.addView(TextView(ctx).apply { text = getString(R.string.stt_auto_lang_desc); textSize = 12f; alpha = 0.7f })
    body.addView(com.google.android.material.button.MaterialButton(ctx, null, com.google.android.material.R.attr.materialButtonOutlinedStyle).apply {
        text = getString(R.string.stt_choose_model)
        setOnClickListener {
            val act = activity as? androidx.appcompat.app.AppCompatActivity ?: return@setOnClickListener
            Transcriber.showModelPicker(act) { refreshSttModelRow() }
        }
    })
    body.addView(com.google.android.material.button.MaterialButton(ctx, null, com.google.android.material.R.attr.materialButtonOutlinedStyle).apply {
        text = getString(R.string.stt_import_model)
        setOnClickListener { pickSttModelLauncher.launch(arrayOf("application/octet-stream", "*/*")) }
    })
    body.addView(TextView(ctx).apply { text = getString(R.string.stt_import_desc); textSize = 12f; alpha = 0.7f })
    sttModelRows = LinearLayout(ctx).apply { orientation = LinearLayout.VERTICAL }
    body.addView(sttModelRows)
    refreshSttModelRow()
}

internal fun SettingsFragment.refreshSttModelRow() {
    val ctx = context ?: return
    val id = Transcriber.selected(ctx)
    sttModelValue?.text = getString(R.string.stt_model_value, if (id == null) getString(R.string.stt_model_none) else Transcriber.label(ctx, id))
    val rows = sttModelRows ?: return
    rows.removeAllViews()
    for (mid in Transcriber.models.map { it.id } + Transcriber.CUSTOM) {
        if (!Transcriber.installed(ctx, mid)) continue
        val size = android.text.format.Formatter.formatShortFileSize(ctx, Transcriber.fileFor(ctx, mid).length())
        val label = Transcriber.label(ctx, mid)
        rows.addView(LinearLayout(ctx).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = android.view.Gravity.CENTER_VERTICAL
            addView(TextView(ctx).apply { text = "$label\n$size"; textSize = 13f },
                LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
            addView(com.google.android.material.button.MaterialButton(ctx, null, com.google.android.material.R.attr.borderlessButtonStyle).apply {
                text = getString(R.string.stt_delete_model)
                setOnClickListener {
                    com.google.android.material.dialog.MaterialAlertDialogBuilder(requireContext())
                        .setMessage(getString(R.string.stt_delete_model_confirm, label, size))
                        .setPositiveButton(R.string.stt_delete_model) { _, _ ->
                            val freed = Transcriber.remove(ctx, mid)
                            Toast.makeText(ctx, getString(R.string.stt_removed, android.text.format.Formatter.formatShortFileSize(ctx, freed)), Toast.LENGTH_SHORT).show()
                            refreshSttModelRow()
                        }
                        .setNegativeButton(android.R.string.cancel, null)
                        .show()
                }
            })
        })
    }
}

internal fun SettingsFragment.onSttModelPicked(uri: Uri) {
    val ctx = requireContext().applicationContext
    Toast.makeText(ctx, R.string.stt_importing, Toast.LENGTH_SHORT).show()
    lifecycleScope.launch {
        val msg = withContext(Dispatchers.IO) { Transcriber.importModel(ctx, uri) }
        Toast.makeText(ctx, msg, Toast.LENGTH_LONG).show()
        refreshSttModelRow()
    }
}

/** Auto-download size-limit steps (MB); 0 = no limit. */
private val AUTODL_MAX_STEPS_MB = intArrayOf(0, 1, 5, 10, 25, 50, 100, 250, 500, 1024, 2048)

/**
 * Auto-download matrices (Wi-Fi / mobile data × media / voice / file) plus the
 * size-limit slider, written to ChatListPrefs (`autodl_*`). The core mirror
 * setter (`P2PLib.setAutodownloadPrefs`) does not exist yet — parent adds it
 * in the core batch and calls it from these listeners (see report).
 * Parent wiring: call `setupAutoDownloadRows(view)` from SettingsFragment.
 */
internal fun SettingsFragment.setupAutoDownloadRows(view: View) {
    val body = view.findViewById<LinearLayout>(R.id.section_network_body) ?: return
    val ctx = requireContext()
    addTitleDescRow(body, R.string.feature_autodl_title, R.string.feature_autodl_desc)
    val rows = listOf(
        Triple("autodl_wifi_media", R.string.feature_autodl_wifi_media, true),
        Triple("autodl_wifi_voice", R.string.feature_autodl_wifi_voice, true),
        Triple("autodl_wifi_file", R.string.feature_autodl_wifi_file, true),
        Triple("autodl_data_media", R.string.feature_autodl_data_media, true),
        Triple("autodl_data_voice", R.string.feature_autodl_data_voice, true),
        Triple("autodl_data_file", R.string.feature_autodl_data_file, true),
    )
    // The core gates automatic downloads on its meta copies; prefs alone are inert.
    fun pushAutodownloadPrefs() {
        val wifiMedia = ChatListPrefs.autoDlEnabled(ctx, "autodl_wifi_media")
        val wifiVoice = ChatListPrefs.autoDlEnabled(ctx, "autodl_wifi_voice")
        val wifiFile = ChatListPrefs.autoDlEnabled(ctx, "autodl_wifi_file")
        val dataMedia = ChatListPrefs.autoDlEnabled(ctx, "autodl_data_media")
        val dataVoice = ChatListPrefs.autoDlEnabled(ctx, "autodl_data_voice")
        val dataFile = ChatListPrefs.autoDlEnabled(ctx, "autodl_data_file")
        val maxMb = ChatListPrefs.autoDlMaxMb(ctx)
        lifecycleScope.launch(Dispatchers.IO) {
            try {
                P2PLib.setAutodownloadPrefs(wifiMedia, wifiVoice, wifiFile, dataMedia, dataVoice, dataFile, maxMb)
            } catch (e: Throwable) { }
        }
    }
    for ((key, labelRes, _) in rows) {
        body.addView(SwitchMaterial(ctx).apply {
            text = getString(labelRes)
            isChecked = ChatListPrefs.autoDlEnabled(ctx, key)
            setOnCheckedChangeListener { _, checked ->
                ChatListPrefs.setAutoDlEnabled(ctx, key, checked)
                pushAutodownloadPrefs()
            }
        })
    }
    pushAutodownloadPrefs()
    val sizeLabel = TextView(ctx).apply { textSize = 13f; alpha = 0.7f }
    fun refreshSize() {
        val mb = ChatListPrefs.autoDlMaxMb(ctx)
        sizeLabel.text = if (mb <= 0) getString(R.string.feature_autodl_size_unlimited)
            else getString(R.string.feature_autodl_size_value, mb)
    }
    refreshSize()
    addTitleDescRow(body, R.string.feature_autodl_size_title, R.string.feature_autodl_size_desc, sizeLabel)
    val slider = com.google.android.material.slider.Slider(ctx).apply {
        max = AUTODL_MAX_STEPS_MB.size - 1
        progress = AUTODL_MAX_STEPS_MB.indexOf(ChatListPrefs.autoDlMaxMb(ctx)).coerceAtLeast(0)
    }
    slider.onSteps(onStop = {
        ChatListPrefs.setAutoDlMaxMb(ctx, AUTODL_MAX_STEPS_MB[slider.progress])
        refreshSize()
        pushAutodownloadPrefs()
    }) { _, _ -> }
    body.addView(slider)
}

private fun SettingsFragment.applyLanMode(button: android.widget.CompoundButton, enabled: Boolean) {
    val ctx = requireContext().applicationContext
    lifecycleScope.launch {
        val ok = withContext(Dispatchers.IO) { try { P2PLib.setLanOnlyMode(enabled) } catch (e: Throwable) { false } }
        if (ok) {
            AppRestarter.restart(ctx)
        } else {
            Toast.makeText(ctx, R.string.lan_only_failed, Toast.LENGTH_LONG).show()
            button.isChecked = !enabled
        }
    }
}
