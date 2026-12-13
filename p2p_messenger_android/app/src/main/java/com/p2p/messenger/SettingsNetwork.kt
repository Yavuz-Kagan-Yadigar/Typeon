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
import com.p2p.messenger.util.SpeechText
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
 * Connection doctor in Settings → Network: rows built from `connectionDoctorJson()`
 * (tor stage/state, bridge status, per-server reachability, last successful send/receive).
 * All keys are read defensively (`opt*` + `catch Throwable`): until the parent core wires
 * the JNI, the section shows the unavailable line instead of crashing.
 * "Reconnect" calls the existing `notifyNetworkChanged()` JNI (the same reconnect turn the
 * connectivity callback triggers), off the main thread, then refreshes.
 */
internal var doctorContainerView: LinearLayout? = null

internal fun SettingsFragment.setupConnectionDoctor(view: View) {
    val body = view.findViewById<LinearLayout>(R.id.section_network_body) ?: return
    val ctx = requireContext()
    addTitleDescRow(body, R.string.lbl_connection_doctor, R.string.lbl_connection_doctor_desc)
    val container = LinearLayout(ctx).apply { orientation = LinearLayout.VERTICAL }
    doctorContainerView = container
    body.addView(container)
    val buttons = LinearLayout(ctx).apply { orientation = LinearLayout.HORIZONTAL }
    buttons.addView(Button(ctx, null, com.google.android.material.R.attr.materialButtonOutlinedStyle).apply {
        text = getString(R.string.action_reconnect)
        setOnClickListener {
            lifecycleScope.launch(Dispatchers.IO) {
                try { P2PLib.notifyNetworkChanged() } catch (e: Throwable) { }
                try { P2PLib.retryAllPendingNow() } catch (e: Throwable) { }
                withContext(Dispatchers.Main) { refreshConnectionDoctor() }
            }
        }
    })
    buttons.addView(Button(ctx, null, com.google.android.material.R.attr.materialButtonOutlinedStyle).apply {
        text = getString(R.string.action_refresh)
        setOnClickListener { refreshConnectionDoctor() }
    })
    body.addView(buttons)
    refreshConnectionDoctor()
}

private fun SettingsFragment.doctorRow(label: String, value: String) {
    val ctx = requireContext()
    val container = doctorContainerView ?: return
    container.addView(TextView(ctx).apply {
        text = "$label: $value"; textSize = 12f; alpha = 0.85f
    })
}

internal fun SettingsFragment.refreshConnectionDoctor() {
    lifecycleScope.launch(Dispatchers.IO) {
        val raw = try { P2PLib.connectionDoctorJson() } catch (e: Throwable) { "" }
        withContext(Dispatchers.Main) {
            val container = doctorContainerView ?: return@withContext
            container.removeAllViews()
            val obj = try { org.json.JSONObject(raw.ifEmpty { "{}" }) } catch (e: Exception) { null }
            if (obj == null || raw.isEmpty()) {
                doctorRow(getString(R.string.lbl_connection_doctor), getString(R.string.msg_doctor_unavailable))
                return@withContext
            }
            fun str(vararg keys: String): String {
                for (k in keys) { val v = obj.optString(k); if (v.isNotEmpty() && v != "null") return v }
                return ""
            }
            fun longMs(vararg keys: String): Long {
                for (k in keys) if (obj.has(k)) return obj.optLong(k, 0L)
                return 0L
            }
            fun fmtMs(ms: Long): String = if (ms <= 0L) getString(R.string.lbl_doctor_never)
                else SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US).format(Date(ms))
            val tor = str("tor_stage", "tor_state", "tor_status", "state")
            if (tor.isNotEmpty()) doctorRow(getString(R.string.lbl_doctor_tor), tor)
            val bridge = str("bridge_status", "bridge", "tor_bridge", "bridge_in_use")
            if (bridge.isNotEmpty()) doctorRow(getString(R.string.lbl_doctor_bridge), bridge)
            val servers = obj.optJSONArray("servers")
            if (servers != null) {
                for (i in 0 until servers.length()) {
                    val s = servers.optJSONObject(i) ?: continue
                    val name = s.optString("name").ifEmpty { s.optString("address").ifEmpty { s.optString("server_id") } }
                    val reach = when {
                        s.has("reachable") -> s.optBoolean("reachable").toString()
                        s.has("connected") -> s.optBoolean("connected").toString()
                        else -> s.optString("state").ifEmpty { s.optString("status") }
                    }
                    val err = s.optString("last_error")
                    doctorRow(
                        getString(R.string.lbl_doctor_server),
                        name + if (reach.isNotEmpty()) " — $reach" else "" + if (err.isNotEmpty() && err != "null") " ($err)" else ""
                    )
                }
            }
            val lastSend = longMs("last_successful_send_ms", "last_send_ms", "last_successful_send", "last_sent_ms")
            val lastRecv = longMs("last_successful_receive_ms", "last_receive_ms", "last_successful_receive", "last_received_ms")
            doctorRow(getString(R.string.lbl_doctor_last_send), fmtMs(lastSend))
            doctorRow(getString(R.string.lbl_doctor_last_receive), fmtMs(lastRecv))
        }
    }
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

/** Power-profile values stored under `power_profile`. `instant` is labelled "More Awake". */
private val POWER_PROFILE_VALUES = arrayOf("balanced", "instant", "power_save")
private val POWER_PROFILE_LABELS = intArrayOf(
    R.string.power_profile_balanced, R.string.power_profile_more_awake, R.string.power_profile_power_save
)

/**
 * Power-profile row in Settings → Network. Renames the old "instant" profile label to
 * "More Awake" (the stored value stays `instant`); the row only stores the preference —
 * actually changing the poll interval from the profile is core/batch-2 work (report).
 */
internal fun SettingsFragment.setupPowerProfileRow(view: View) {
    val body = view.findViewById<LinearLayout>(R.id.section_network_body) ?: return
    val ctx = requireContext()
    val valueView = TextView(ctx).apply { textSize = 13f; alpha = 0.7f }
    fun refreshValue() {
        val v = settingsPrefs().getString("power_profile", "balanced") ?: "balanced"
        val idx = POWER_PROFILE_VALUES.indexOf(v).coerceAtLeast(0)
        valueView.text = getString(POWER_PROFILE_LABELS[idx])
    }
    refreshValue()
    // Sync the stored pref into the core meta once (see the choose handler).
    val storedProfile = settingsPrefs().getString("power_profile", "balanced") ?: "balanced"
    lifecycleScope.launch(Dispatchers.IO) {
        try { P2PLib.setPowerProfile(storedProfile) } catch (e: Throwable) { }
    }
    addTitleDescRow(body, R.string.lbl_power_profile, R.string.lbl_power_profile_desc, valueView)
    body.addView(Button(ctx, null, com.google.android.material.R.attr.materialButtonOutlinedStyle).apply {
        text = getString(R.string.action_choose)
        setOnClickListener {
            val current = settingsPrefs().getString("power_profile", "balanced") ?: "balanced"
            val checked = POWER_PROFILE_VALUES.indexOf(current).coerceAtLeast(0)
            MaterialAlertDialogBuilder(ctx)
                .setTitle(R.string.lbl_power_profile)
                .setSingleChoiceItems(POWER_PROFILE_LABELS.map { getString(it) }.toTypedArray(), checked) { dialog, which ->
                    settingsPrefs().edit().putString("power_profile", POWER_PROFILE_VALUES[which]).apply()
                    refreshValue()
                    // The core reads its meta copy for the radio/poll intervals; the Kotlin pref alone is inert.
                    val profile = POWER_PROFILE_VALUES[which]
                    lifecycleScope.launch(Dispatchers.IO) {
                        try { P2PLib.setPowerProfile(profile) } catch (e: Throwable) { }
                    }
                    dialog.dismiss()
                }
                .setNegativeButton(android.R.string.cancel, null)
                .show()
        }
    })
}

/**
 * Transcription (on-device STT) rows: explicit opt-in (default OFF), language
 * picker from the known language codes plus the system default, and the engine
 * note. The system SpeechRecognizer is preferred offline (API 31+); nothing is
 * sent to a network recognizer by this app.
 * Parent wiring: call `setupTranscriptionRows(view)` from SettingsFragment
 * alongside setupConnectionDoctor/setupPowerProfileRow.
 */
internal fun SettingsFragment.setupTranscriptionRows(view: View) {
    val body = view.findViewById<LinearLayout>(R.id.section_network_body) ?: return
    val ctx = requireContext()
    addTitleDescRow(body, R.string.feature_transcription, R.string.feature_transcription_desc)
    val available = try { SpeechText.isAvailable(ctx) } catch (e: Throwable) { false }
    if (!available) {
        body.addView(TextView(ctx).apply {
            text = getString(R.string.feature_transcription_unavailable)
            textSize = 12f; alpha = 0.7f
        })
    }
    val master = SwitchMaterial(ctx).apply {
        text = getString(R.string.feature_transcription_enable)
        isChecked = SpeechText.isEnabled(ctx)
        isEnabled = available
        setOnCheckedChangeListener { _, checked -> SpeechText.setEnabled(ctx, checked) }
    }
    body.addView(master)
    val langValue = TextView(ctx).apply { textSize = 13f; alpha = 0.7f }
    fun refreshLang() {
        val tag = SpeechText.languageTag(ctx)
        val idx = LanguagePicker.codes.indexOf(tag)
        langValue.text = if (tag.isEmpty()) getString(R.string.feature_transcription_system_lang)
            else if (idx >= 0) LanguagePicker.labels[idx]
            else java.util.Locale.forLanguageTag(tag).getDisplayLanguage(java.util.Locale.forLanguageTag(tag))
    }
    refreshLang()
    addTitleDescRow(body, R.string.feature_transcription_language, R.string.feature_transcription_language_desc, langValue)
    body.addView(Button(ctx, null, com.google.android.material.R.attr.materialButtonOutlinedStyle).apply {
        text = getString(R.string.action_choose)
        isEnabled = available
        setOnClickListener {
            val tags = listOf("") + LanguagePicker.codes.toList()
            val labels = listOf(getString(R.string.feature_transcription_system_lang)) + LanguagePicker.labels.toList()
            val current = tags.indexOf(SpeechText.languageTag(ctx)).coerceAtLeast(0)
            MaterialAlertDialogBuilder(ctx)
                .setTitle(R.string.feature_transcription_language)
                .setSingleChoiceItems(labels.toTypedArray(), current) { dialog, which ->
                    SpeechText.setLanguageTag(ctx, tags[which])
                    refreshLang()
                    dialog.dismiss()
                }
                .setNegativeButton(android.R.string.cancel, null)
                .show()
        }
    })
    body.addView(TextView(ctx).apply {
        text = getString(R.string.feature_transcription_note)
        textSize = 12f; alpha = 0.7f
    })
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

/**
 * Quiet-hours preset row (prefs consumed by P2PService.maybeNotify). Parent wiring: call
 * `setupNotificationExtrasRows(view)` from SettingsFragment. (The former
 * hide-content-on-lock-screen switch is gone: notification contents are always hidden.)
 */
internal fun SettingsFragment.setupNotificationExtrasRows(view: View) {
    val body = view.findViewById<LinearLayout>(R.id.section_network_body) ?: return
    val ctx = requireContext()
    val presets = listOf(
        0 to 0, 2200 to 700, 2300 to 700, 2200 to 800, 0 to 700,
    )
    fun presetLabel(start: Int, end: Int): String =
        if (start == 0 && end == 0) ctx.getString(R.string.feature_quiet_off)
        else "%02d:%02d–%02d:%02d".format(start / 100, start % 100, end / 100, end % 100)
    val quietValue = TextView(ctx).apply { textSize = 13f; alpha = 0.7f }
    fun refreshQuiet() {
        quietValue.text = presetLabel(ChatListPrefs.quietStart(ctx), ChatListPrefs.quietEnd(ctx))
    }
    refreshQuiet()
    addTitleDescRow(body, R.string.feature_quiet_hours, R.string.feature_quiet_hours_desc, quietValue)
    body.addView(Button(ctx, null, com.google.android.material.R.attr.materialButtonOutlinedStyle).apply {
        text = getString(R.string.action_choose)
        setOnClickListener {
            val labels = presets.map { presetLabel(it.first, it.second) }.toTypedArray()
            val current = presets.indexOf(ChatListPrefs.quietStart(ctx) to ChatListPrefs.quietEnd(ctx)).coerceAtLeast(0)
            MaterialAlertDialogBuilder(ctx)
                .setTitle(R.string.feature_quiet_hours)
                .setSingleChoiceItems(labels, current) { dialog, which ->
                    ChatListPrefs.setQuietHours(ctx, presets[which].first, presets[which].second)
                    refreshQuiet()
                    dialog.dismiss()
                }
                .setNegativeButton(android.R.string.cancel, null)
                .show()
        }
    })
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
