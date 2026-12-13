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
import com.p2p.messenger.util.NotificationPrefs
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

// SettingsFragment, linked devices card.

/**
 * Multi-device: lists the devices linked to the identity, and allows adding a new one (by scanning a QR) and revoking a sibling device.
 * Add flow: on the OTHER (new) device, 'Link as a secondary device' is chosen and a QR is shown. THIS (existing) device scans that QR.
 */
/** One row of the device manager: fields from `ownDevicesJson()` when the core provides
 *  them (`fp,name,platform,is_primary,last_seen_ms,version`), else from `listLinkedDevices()`. */
private data class DeviceRow(
    val fp: String, val name: String, val platform: String, val isPrimary: Boolean,
    val isThis: Boolean, val isActive: Boolean, val lastSeenMs: Long, val version: String
)

internal fun SettingsFragment.showLinkedDevicesDialog() {
    // The JNI calls (core lock) do NOT run on the main thread. The dialog is built on the main thread (the identityCode pattern).
    lifecycleScope.launch(Dispatchers.IO) {
        // Prefer the richer ownDevicesJson(); fall back to listLinkedDevices() until the
        // parent core wires the new JNI (UnsatisfiedLinkError is an Error, hence Throwable).
        val rows = ArrayList<DeviceRow>()
        var ownJson = ""
        try { ownJson = P2PLib.ownDevicesJson() } catch (e: Throwable) { }
        if (ownJson.isNotEmpty()) {
            try {
                val arr = org.json.JSONArray(ownJson)
                for (i in 0 until arr.length()) {
                    val o = arr.optJSONObject(i) ?: continue
                    val fp = o.optString("fp").ifEmpty { o.optString("device_fingerprint") }
                    if (fp.isEmpty()) continue
                    rows.add(DeviceRow(
                        fp = fp,
                        name = o.optString("name").ifEmpty { o.optString("device_name") },
                        platform = o.optString("platform"),
                        isPrimary = o.optBoolean("is_primary", false),
                        isThis = o.optBoolean("is_this_device", false),
                        isActive = o.optBoolean("is_active", true),
                        lastSeenMs = o.optLong("last_seen_ms", 0L),
                        version = o.optString("version")
                    ))
                }
            } catch (e: Exception) { rows.clear() }
        }
        if (rows.isEmpty()) {
            val json = try { P2PLib.listLinkedDevices() } catch (e: Throwable) { "[]" }
            try {
                val arr = org.json.JSONArray(json)
                for (i in 0 until arr.length()) {
                    val o = arr.optJSONObject(i) ?: continue
                    rows.add(DeviceRow(
                        fp = o.optString("device_fingerprint"),
                        name = o.optString("device_name"),
                        platform = "", isPrimary = false,
                        isThis = o.optBoolean("is_this_device", false),
                        isActive = o.optBoolean("is_active", true),
                        lastSeenMs = 0L, version = ""
                    ))
                }
            } catch (e: Exception) { }
        }
        withContext(Dispatchers.Main) {
            if (!isAdded) return@withContext
            val prefs = requireContext().getSharedPreferences("p2p_settings", android.content.Context.MODE_PRIVATE)
            val labels = ArrayList<String>()
            val fps = ArrayList<String?>()
            val revokedFps = ArrayList<String?>()
            val thisDevice = getString(R.string.linked_devices_this_device)
            for (row in rows) {
                val localLabel = prefs.getString("device_label_${row.fp}", "") ?: ""
                val display = localLabel.ifEmpty { row.name.ifEmpty { row.fp.take(8) } }
                val suffix = when {
                    row.isThis -> " ($thisDevice)"
                    !row.isActive -> " (${getString(R.string.linked_devices_revoked)})"
                    else -> ""
                }
                labels.add(display + suffix)
                fps.add(row.fp.takeIf { row.isActive })
                revokedFps.add(row.fp.takeIf { !row.isThis && !row.isActive })
            }

            MaterialAlertDialogBuilder(requireContext())
                .setTitle(R.string.linked_devices_section_title)
                .setItems(labels.toTypedArray()) { _, which ->
                    val revokedFp = revokedFps.getOrNull(which)
                    if (revokedFp != null) {
                        confirmForgetRevokedDevice(revokedFp)
                    } else {
                        val row = rows.getOrNull(which) ?: return@setItems
                        showDeviceDetailDialog(row)
                    }
                }
                .setPositiveButton(R.string.linked_devices_add) { _, _ ->
                    // Only the root device may add one (the core refuses the grant):
                    // say so before the camera opens, not after a scan.
                    // `isRootDevice()` JNI — off the main thread.
                    lifecycleScope.launch(Dispatchers.IO) {
                        val root = isRootDevice()
                        withContext(Dispatchers.Main) {
                            if (!isAdded) return@withContext
                            if (!root) {
                                Toast.makeText(requireContext(), R.string.msg_primary_device_only, Toast.LENGTH_LONG).show()
                                return@withContext
                            }
                            withAppPassword {
                                startActivity(
                                    Intent(requireContext(), com.p2p.messenger.ui.QrScanActivity::class.java).apply {
                                        putExtra(com.p2p.messenger.ui.QrScanActivity.EXTRA_MODE,
                                            com.p2p.messenger.ui.QrScanActivity.MODE_LINK_APPROVE)
                                    }
                                )
                            }
                        }
                    }
                }
                .setNegativeButton(android.R.string.cancel, null)
                .show()
        }
    }
}

/** Asks for the app password before [action]: whoever holds the unlocked
 *  phone is not always its owner. */
internal fun SettingsFragment.withAppPassword(action: () -> Unit) {
    val context = requireContext()
    if (!AppLock.hasPassword(context)) {
        action()
        return
    }
    // Fingerprint or face, when turned on for the app lock; "Use password" falls back to the dialog below.
    if (AppLock.biometricEnabled(context) && AppLock.biometricAvailable(context) && com.p2p.messenger.util.Vault.isOpen()) {
        val activity = requireActivity()
        val builder = android.hardware.biometrics.BiometricPrompt.Builder(activity)
            .setTitle(getString(R.string.title_app_lock_unlock))
            .setNegativeButton(getString(R.string.biometric_use_password), activity.mainExecutor) { _, _ ->
                if (isAdded) askAppPassword(action)
            }
        if (android.os.Build.VERSION.SDK_INT >= 30) {
            builder.setAllowedAuthenticators(android.hardware.biometrics.BiometricManager.Authenticators.BIOMETRIC_STRONG)
        }
        builder.build().authenticate(android.os.CancellationSignal(), activity.mainExecutor,
            object : android.hardware.biometrics.BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: android.hardware.biometrics.BiometricPrompt.AuthenticationResult?) {
                    if (isAdded) action()
                }
                // Lockout, no enrolled biometric, hardware error: the password still works. Back/cancel stays a cancel.
                override fun onAuthenticationError(errorCode: Int, errString: CharSequence?) {
                    if (errorCode == android.hardware.biometrics.BiometricPrompt.BIOMETRIC_ERROR_USER_CANCELED ||
                        errorCode == android.hardware.biometrics.BiometricPrompt.BIOMETRIC_ERROR_CANCELED) return
                    if (isAdded) askAppPassword(action)
                }
            })
        return
    }
    askAppPassword(action)
}

private fun SettingsFragment.askAppPassword(action: () -> Unit) {
    val context = requireContext()
    val wait = AppLock.retryWaitSeconds(context)
    if (wait > 0) {
        Toast.makeText(context, getString(R.string.error_app_lock_wait, wait), Toast.LENGTH_LONG).show()
        return
    }
    val field = EditText(context).apply {
        hint = getString(R.string.hint_app_lock_current)
        inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
        // The app password must never be offered to autofill/keyboard storage.
        isSaveEnabled = false
        importantForAutofill = android.view.View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS
    }
    val container = LinearLayout(context).apply {
        val pad = (20 * resources.displayMetrics.density).toInt()
        setPadding(pad, pad / 2, pad, 0)
        addView(field)
    }
    MaterialAlertDialogBuilder(context)
        .setTitle(R.string.title_app_lock_unlock)
        .setView(container)
        .setPositiveButton(android.R.string.ok) { _, _ ->
            // Re-check throttling at tap time, not only when the dialog opened: staying in the
            // dialog must not bypass the wait.
            val waitNow = AppLock.retryWaitSeconds(context)
            if (waitNow > 0) {
                Toast.makeText(context, getString(R.string.error_app_lock_wait, waitNow), Toast.LENGTH_LONG).show()
                return@setPositiveButton
            }
            val entered = field.text.toString()
            lifecycleScope.launch(Dispatchers.IO) {
                val ok = AppLock.verify(context, entered)
                if (ok) AppLock.clearFailedAttempts(context) else AppLock.noteFailedAttempt(context)
                withContext(Dispatchers.Main) {
                    if (!ok) {
                        val wait = AppLock.retryWaitSeconds(context)
                        if (wait > 0) {
                            Toast.makeText(context, getString(R.string.error_app_lock_wait, wait), Toast.LENGTH_LONG).show()
                        } else {
                            Toast.makeText(context, R.string.error_app_lock_wrong, Toast.LENGTH_LONG).show()
                        }
                    } else if (isAdded) {
                        action()
                    }
                }
            }
        }
        .setNegativeButton(android.R.string.cancel, null)
        .show()
}

/** A revoked device only clutters the list; the core keeps its record
 *  and the revoke (it is told again if it ever writes), so no password. */
internal fun SettingsFragment.confirmForgetRevokedDevice(fingerprint: String) {
    MaterialAlertDialogBuilder(requireContext())
        .setMessage(R.string.linked_devices_confirm_forget)
        .setPositiveButton(R.string.action_remove_from_list) { _, _ ->
            val ctx = requireContext().applicationContext
            lifecycleScope.launch(Dispatchers.IO) {
                val result = try { P2PLib.forgetRevokedLinkedDevice(fingerprint) } catch (e: Exception) { "Error: ${e.message}" }
                withContext(Dispatchers.Main) {
                    if (result.startsWith("Error:")) {
                        Toast.makeText(ctx, com.p2p.messenger.util.coreErrorText(ctx, result), Toast.LENGTH_SHORT).show()
                    } else if (isAdded) {
                        showLinkedDevicesDialog()
                    }
                }
            }
        }
        .setNegativeButton(android.R.string.cancel, null)
        .show()
}

internal fun SettingsFragment.confirmRevokeLinkedDevice(fingerprint: String) {
    MaterialAlertDialogBuilder(requireContext())
        .setMessage(R.string.linked_devices_confirm_revoke)
        .setPositiveButton(R.string.action_revoke_device) { _, _ ->
            // Signs and fans the revocation out to every contact and
            // sibling under the core lock: not on the main thread.
            val ctx = requireContext().applicationContext
            lifecycleScope.launch(Dispatchers.IO) {
                val result = try { P2PLib.revokeLinkedDevice(fingerprint) } catch (e: Exception) { "Error: ${e.message}" }
                withContext(Dispatchers.Main) {
                    Toast.makeText(ctx,
                        if (result.startsWith("Error:")) com.p2p.messenger.util.coreErrorText(ctx, result) else ctx.getString(R.string.msg_device_revoked),
                        Toast.LENGTH_SHORT).show()
                    // Refresh the list dialog so the revoked device no longer shows as active.
                    if (!result.startsWith("Error:") && isAdded) showLinkedDevicesDialog()
                }
            }
        }
        .setNegativeButton(android.R.string.cancel, null)
        .show()
}

/**
 * Per-device detail (device manager): local label (rename, `device_label_<fp>`), local
 * notification toggle (`notif_device_<fp>`, read by NotificationHelper — not owned here),
 * version/out-of-date warning, and remote sign-out via the existing revoke flow
 * (`revokeLinkedDevice`, primary device excepted — server-side primary-only).
 */
private fun SettingsFragment.showDeviceDetailDialog(row: DeviceRow) {
    val ctx = requireContext()
    val prefs = ctx.getSharedPreferences("p2p_settings", android.content.Context.MODE_PRIVATE)
    val density = resources.displayMetrics.density
    val pad = (16 * density).toInt()
    val layout = LinearLayout(ctx).apply { orientation = LinearLayout.VERTICAL; setPadding(pad, pad, pad, pad) }
    val localLabel = prefs.getString("device_label_${row.fp}", "") ?: ""
    layout.addView(TextView(ctx).apply {
        text = localLabel.ifEmpty { row.name.ifEmpty { row.fp.take(8) } }
        textSize = 16f
        setTypeface(typeface, android.graphics.Typeface.BOLD)
    })
    val info = StringBuilder()
    if (row.platform.isNotEmpty()) info.append(row.platform)
    if (row.version.isNotEmpty()) {
        if (info.isNotEmpty()) info.append(" · ")
        info.append(getString(R.string.lbl_device_version, row.version))
    }
    if (info.isNotEmpty()) layout.addView(TextView(ctx).apply { text = info.toString(); textSize = 13f; alpha = 0.7f })
    if (row.lastSeenMs > 0L) {
        val whenText = SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.US).format(Date(row.lastSeenMs))
        layout.addView(TextView(ctx).apply { text = getString(R.string.lbl_device_last_seen, whenText); textSize = 12f; alpha = 0.7f })
    }
    val currentVersion = try {
        ctx.packageManager.getPackageInfo(ctx.packageName, 0).versionName ?: ""
    } catch (e: Exception) { "" }
    if (row.version.isNotEmpty() && currentVersion.isNotEmpty() && row.version != currentVersion && !row.isThis) {
        layout.addView(TextView(ctx).apply {
            text = getString(R.string.lbl_device_out_of_date)
            textSize = 13f
            setTypeface(typeface, android.graphics.Typeface.BOLD)
            setTextColor(com.google.android.material.color.MaterialColors.getColor(this, com.google.android.material.R.attr.colorError))
        })
    }
    layout.addView(SwitchMaterial(ctx).apply {
        text = getString(R.string.lbl_device_notifications)
        isChecked = prefs.getBoolean("notif_device_${row.fp}", true)
        setOnCheckedChangeListener { _, checked ->
            prefs.edit().putBoolean("notif_device_${row.fp}", checked).apply()
        }
    })
    layout.addView(Button(ctx, null, com.google.android.material.R.attr.materialButtonOutlinedStyle).apply {
        text = getString(R.string.action_rename_device)
        setOnClickListener {
            val input = EditText(ctx).apply {
                setText(prefs.getString("device_label_${row.fp}", "") ?: "")
                setSingleLine(true)
            }
            MaterialAlertDialogBuilder(ctx)
                .setTitle(R.string.action_rename_device)
                .setView(input)
                .setPositiveButton(android.R.string.ok) { _, _ ->
                    prefs.edit().putString("device_label_${row.fp}", input.text.toString().trim()).apply()
                    showLinkedDevicesDialog()
                }
                .setNegativeButton(android.R.string.cancel, null)
                .show()
        }
    })
    if (!row.isPrimary && !row.isThis && row.isActive) {
        layout.addView(Button(ctx, null, com.google.android.material.R.attr.materialButtonOutlinedStyle).apply {
            text = getString(R.string.action_sign_out_device)
            setTextColor(com.google.android.material.color.MaterialColors.getColor(this, com.google.android.material.R.attr.colorError))
            setOnClickListener { withAppPassword { confirmRevokeLinkedDevice(row.fp) } }
        })
    }
    MaterialAlertDialogBuilder(ctx)
        .setTitle(R.string.linked_devices_section_title)
        .setView(layout)
        .setNegativeButton(android.R.string.cancel, null)
        .show()
}
