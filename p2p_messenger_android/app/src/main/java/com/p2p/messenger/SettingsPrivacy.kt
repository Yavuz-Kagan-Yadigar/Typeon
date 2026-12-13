package com.p2p.messenger

import com.google.android.material.dialog.MaterialAlertDialogBuilder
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
import com.p2p.messenger.util.ThemePrefs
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

// SettingsFragment, notification and app lock cards.

/**
 * App-open password. From here it can only be CHANGED. There is no removal option (a password must never be empty), and an empty new password is refused too.
 *
 * The change first passes `withAppPassword` (current password or biometric). In a session that is not locked, this stops someone who briefly
 * gets the phone from changing the password silently. `setPassword` deliberately runs a slow KDF (Argon2id, see Vault), so it is called OFF the main thread.
 */
internal fun SettingsFragment.setupAppLockControls(view: View) {
    val biometricSwitch = view.findViewById<SwitchMaterial>(R.id.biometric_unlock_switch)
    if (AppLock.biometricAvailable(requireContext())) {
        biometricSwitch.visibility = View.VISIBLE
        view.findViewById<View>(R.id.biometric_unlock_desc).visibility = View.VISIBLE
        biometricSwitch.isChecked = AppLock.biometricEnabled(requireContext())
        biometricSwitch.setOnCheckedChangeListener { _, on -> AppLock.setBiometricEnabled(requireContext(), on) }
    }
    view.findViewById<Button>(R.id.btn_change_app_password).setOnClickListener { withAppPassword { showChangePasswordDialog() } }
}

/** Idle-lock timeout options, minutes; -1 sentinel unused. 0 = never. Default 1 (= old 60 s). */
private val IDLE_TIMEOUT_OPTIONS = intArrayOf(0, 1, 5, 15, 30, 60)
private val IDLE_TIMEOUT_LABELS = intArrayOf(
    R.string.idle_option_never, R.string.idle_option_1m, R.string.idle_option_5m,
    R.string.idle_option_15m, R.string.idle_option_30m, R.string.idle_option_60m
)

/**
 * "Lock after idle" row in Settings → Privacy, added programmatically after the app-lock row
 * (the section body is in `fragment_settings.xml`, not owned here). Options dialog mirrors the
 * single-choice dialogs elsewhere in Settings. Stored as `idle_timeout_minutes` (0 = never,
 * default 1) and read by `AppLock.guard` (`backgroundLockMs`).
 */
internal fun SettingsFragment.setupIdleTimeoutRow(view: View) {
    val body = view.findViewById<LinearLayout>(R.id.section_privacy_body) ?: return
    val ctx = requireContext()
    val valueView = TextView(ctx).apply { textSize = 13f; alpha = 0.7f }
    fun refreshValue() {
        val m = AppLock.idleTimeoutMinutes(ctx)
        valueView.text = getString(IDLE_TIMEOUT_LABELS[IDLE_TIMEOUT_OPTIONS.indexOf(m).coerceAtLeast(0)])
    }
    refreshValue()
    val row = LinearLayout(ctx).apply {
        orientation = LinearLayout.HORIZONTAL
        val pad = (8 * resources.displayMetrics.density).toInt()
        setPadding(0, pad, 0, pad)
    }
    val texts = LinearLayout(ctx).apply {
        orientation = LinearLayout.VERTICAL
        layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        addView(TextView(ctx).apply { text = getString(R.string.lbl_idle_timeout); textSize = 14f; setTypeface(typeface, android.graphics.Typeface.BOLD) })
        addView(TextView(ctx).apply { text = getString(R.string.lbl_idle_timeout_desc); textSize = 12f; alpha = 0.7f })
        addView(valueView)
    }
    row.addView(texts)
    row.addView(Button(ctx, null, com.google.android.material.R.attr.materialButtonOutlinedStyle).apply {
        text = getString(R.string.action_choose)
        setOnClickListener {
            val current = AppLock.idleTimeoutMinutes(ctx)
            val checked = IDLE_TIMEOUT_OPTIONS.indexOf(current).coerceAtLeast(0)
            MaterialAlertDialogBuilder(ctx)
                .setTitle(R.string.lbl_idle_timeout)
                .setSingleChoiceItems(IDLE_TIMEOUT_LABELS.map { getString(it) }.toTypedArray(), checked) { dialog, which ->
                    AppLock.setIdleTimeoutMinutes(ctx, IDLE_TIMEOUT_OPTIONS[which])
                    refreshValue()
                    dialog.dismiss()
                }
                .setNegativeButton(android.R.string.cancel, null)
                .show()
        }
    })
    // After the app-lock block (biometric switch/desc are its last children): append at the end.
    body.addView(row)
}

/**
 * Privacy dashboard entry row: opens a dialog (existing MaterialAlertDialog pattern) explaining
 * what leaves this device, what a server can see, and what Tor hides. Facts from HANDOFF §3.7.
 * Server list is dynamic when the existing `listServers()` JNI is available.
 */
internal fun SettingsFragment.setupPrivacyDashboard(view: View) {
    val body = view.findViewById<LinearLayout>(R.id.section_privacy_body) ?: return
    val ctx = requireContext()
    val row = LinearLayout(ctx).apply {
        orientation = LinearLayout.HORIZONTAL
        val pad = (8 * resources.displayMetrics.density).toInt()
        setPadding(0, pad, 0, pad)
    }
    val texts = LinearLayout(ctx).apply {
        orientation = LinearLayout.VERTICAL
        layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        addView(TextView(ctx).apply { text = getString(R.string.lbl_privacy_dashboard); textSize = 14f; setTypeface(typeface, android.graphics.Typeface.BOLD) })
        addView(TextView(ctx).apply { text = getString(R.string.lbl_privacy_dashboard_desc); textSize = 12f; alpha = 0.7f })
    }
    row.addView(texts)
    row.addView(Button(ctx, null, com.google.android.material.R.attr.materialButtonOutlinedStyle).apply {
        text = getString(R.string.action_open)
        setOnClickListener { showPrivacyDashboardDialog() }
    })
    body.addView(row)
}

private fun SettingsFragment.showPrivacyDashboardDialog() {
    val ctx = requireContext()
    lifecycleScope.launch(Dispatchers.IO) {
        val serverLine = try {
            val arr = org.json.JSONArray(P2PLib.listServers())
            val names = (0 until arr.length()).mapNotNull { arr.optJSONObject(it)?.optString("name")?.takeIf { n -> n.isNotEmpty() } }
            if (names.isEmpty()) null else getString(R.string.msg_privacy_dashboard_servers, names.joinToString(", "))
        } catch (e: Throwable) { null }
        withContext(Dispatchers.Main) {
            if (!isAdded) return@withContext
            val text = buildString {
                append(getString(R.string.privacy_dashboard_leaves))
                append("\n\n")
                append(getString(R.string.privacy_dashboard_server))
                append("\n\n")
                append(getString(R.string.privacy_dashboard_tor))
                if (serverLine != null) { append("\n\n"); append(serverLine) }
            }
            val textView = TextView(requireContext()).apply {
                this.text = text
                textSize = 13f
                val pad = (20 * resources.displayMetrics.density).toInt()
                setPadding(pad, pad / 2, pad, 0)
            }
            val scroll = android.widget.ScrollView(requireContext()).apply { addView(textView) }
            MaterialAlertDialogBuilder(requireContext())
                .setTitle(R.string.lbl_privacy_dashboard)
                .setView(scroll)
                .setPositiveButton(android.R.string.ok, null)
                .show()
        }
    }
}

/** The current password (or biometric) is already checked by `withAppPassword`. */
private fun SettingsFragment.showChangePasswordDialog() {
        val context = requireContext()
        val container = LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL
            val pad = (20 * resources.displayMetrics.density).toInt()
            setPadding(pad, pad / 2, pad, 0)
        }
        fun passwordField(hintRes: Int) = EditText(context).apply {
            hint = getString(hintRes)
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
            // The app password must never be offered to autofill/keyboard storage.
            isSaveEnabled = false
            importantForAutofill = android.view.View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS
        }
        val newField = passwordField(R.string.hint_app_lock_new)
        val confirmField = passwordField(R.string.hint_app_lock_password_confirm)
        container.addView(newField)
        container.addView(AppLock.strengthMeter(context, newField))
        container.addView(confirmField)

        val dialog = MaterialAlertDialogBuilder(context)
            .setTitle(R.string.action_change_app_password)
            .setView(container)
            .setPositiveButton(R.string.action_app_lock_save, null)
            .setNegativeButton(android.R.string.cancel, null)
            .show()
        // Our own click handler: a refused password keeps the dialog (and what was typed) open.
        dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener {
                val newPassword = newField.text.toString()
                if (newPassword.isBlank()) {
                    Toast.makeText(context, R.string.error_app_lock_empty, Toast.LENGTH_LONG).show()
                    return@setOnClickListener
                }
                AppLock.passwordProblem(context, newPassword)?.let {
                    Toast.makeText(context, it, Toast.LENGTH_LONG).show()
                    return@setOnClickListener
                }
                if (newPassword != confirmField.text.toString()) {
                    Toast.makeText(context, R.string.error_app_lock_mismatch, Toast.LENGTH_LONG).show()
                    return@setOnClickListener
                }
                lifecycleScope.launch(Dispatchers.IO) {
                    val changed = AppLock.setPassword(context, newPassword)
                    withContext(Dispatchers.Main) {
                        val messageRes = if (changed) R.string.msg_app_lock_changed else R.string.error_app_lock_change_failed
                        Toast.makeText(context, messageRes, Toast.LENGTH_LONG).show()
                        if (changed) dialog.dismiss()
                    }
                }
            }
}
