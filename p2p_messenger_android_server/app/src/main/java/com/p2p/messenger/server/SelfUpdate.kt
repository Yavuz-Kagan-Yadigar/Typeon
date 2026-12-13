package com.p2p.messenger.server

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.PackageInfo
import android.content.pm.PackageInstaller
import android.content.pm.PackageManager
import android.os.Build
import androidx.core.app.NotificationCompat
import java.io.File
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Self-update from GitHub releases (see update.rs in the core). The core does the daily check and the verified
 * download over Tor (the server's own Tor client); this side schedules it and hands the APK to PackageInstaller. The first update asks the user
 * once; after that this app is the installer of record and Android 12+ installs later ones silently.
 */
object SelfUpdate {
    private const val TAG = "SelfUpdate"
    private const val CHANNEL = "updates"

    fun dir(context: Context) = File(context.noBackupFilesDir, "update")

    fun beta(context: Context) = File(dir(context), "beta").exists()

    /** Same files the core reads (`update::set_beta`). A changed channel is checked right away. */
    fun setBeta(context: Context, on: Boolean) {
        val d = dir(context).apply { mkdirs() }
        File(d, "last-check").delete()
        if (on) File(d, "beta").createNewFile() else File(d, "beta").delete()
        checkNow(context, true)
    }

    /** Downloads take minutes over Tor: never on `ServerService.core`, which serialises start/stop. */
    private val worker = Executors.newSingleThreadExecutor()

    /** A check/download is queued or running in this process: coalesces taps/ticks and drives `Status.busy`. */
    private val checkRunning = AtomicBoolean(false)

    /** Writes "<github> error <msg>" into the status file the UI reads (release builds log nothing). */
    private fun writeErrorStatus(context: Context, msg: String) {
        try {
            val status = File(dir(context).apply { mkdirs() }, "status")
            val github = try { status.readText().trim().substringBefore(' ') } catch (e: Exception) { "" }
                .ifEmpty { "-" }
            status.writeText("$github error $msg")
        } catch (e: Exception) {}
    }

    /**
     * ServerService calls this hourly; the core skips a check younger than 20 h, so this is one check a day.
     * `force` (check button, channel change) skips the day wait.
     */
    fun checkNow(context: Context, force: Boolean = false) {
        val ctx = context.applicationContext
        // The APK is ~100 MB: the hourly tick waits for an unmetered network; the button does not.
        val cm = ctx.getSystemService(android.net.ConnectivityManager::class.java)
        if (!force && cm?.isActiveNetworkMetered != false) return
        // Coalesce: a second tap/tick while a check runs must not queue another
        // ~100 MB download behind it on the single worker.
        if (!checkRunning.compareAndSet(false, true)) return
        if (force) try {
            // Shown at once: the worker may still be busy with an earlier check.
            val status = File(dir(ctx).apply { mkdirs() }, "status")
            val github = try { status.readText().trim().substringBefore(' ') } catch (e: Exception) { "" }.ifEmpty { "-" }
            status.writeText("$github checking")
        } catch (e: Exception) {}
        worker.execute {
          try {
            val out = try {
                ServerLib.checkUpdate(dir(ctx).absolutePath, currentVersion(ctx), force)
            } catch (e: Throwable) { "Error: ${e.message}" }
            if (out.startsWith("Error:")) {
                Log.w(TAG, out)
                // Server stopped, cancelled or timed out: the core never ended the check, so the `checking` above would stay.
                try {
                    val status = File(dir(ctx), "status")
                    val raw = status.readText().trim()
                    if (raw.substringAfter(' ', "") == "checking") {
                        status.writeText("${raw.substringBefore(' ')} error ${out.removePrefix("Error:").trim()}")
                    }
                } catch (e: Exception) {}
            } else if (out.isNotEmpty()) try {
                // `path\tdigest` from the native check; no tab (old native) -> digest null -> install refuses.
                val path = out.substringBefore('\t')
                val digest = out.substringAfter('\t', "").ifEmpty { null }
                install(ctx, File(path), digest)
            } catch (e: Exception) {
                Log.w(TAG, "install: ${e.message}")
                writeErrorStatus(ctx, "install: ${e.message}")
            }
          } finally {
            checkRunning.set(false)
          }
        }
    }

    fun currentVersion(context: Context): String =
        context.packageManager.getPackageInfo(context.packageName, 0).versionName ?: "0"

    /** What the update block shows: status line, last finished check, and whether a check runs (spinner). */
    class Status(val text: String, val lastCheck: String, val busy: Boolean)

    /** A `checking` or `downloading` state older than this is dead: the process stopped mid-check. */
    private const val STALE_MS = 5 * 60 * 1000L

    /** Status line: installed version, newest on GitHub, and what the core is doing (update.rs `status`). */
    fun status(context: Context): Status {
        @Suppress("NAME_SHADOWING") val context = LanguagePicker.localized(context)
        val installed = currentVersion(context)
        val file = File(dir(context), "status")
        val raw = try { file.readText().trim() } catch (e: Exception) { "" }
        val github = raw.substringBefore(' ').ifEmpty { "-" }
        val state = raw.substringAfter(' ', "")
        val fresh = System.currentTimeMillis() - file.lastModified() < STALE_MS
        // In-process state wins: a Tor download can outlast STALE_MS, and the file
        // mtime alone would hide the spinner / re-enable the button mid-download.
        // The file check still covers a check orphaned by process death.
        val busy = checkRunning.get() || (fresh && (state == "checking" || state.startsWith("downloading")))
        val checked = File(dir(context), "checked").lastModified()
        val lastCheck = if (checked > 0) {
            context.getString(R.string.update_last_check, android.text.format.DateUtils.formatDateTime(context, checked,
                android.text.format.DateUtils.FORMAT_SHOW_DATE or android.text.format.DateUtils.FORMAT_SHOW_TIME or android.text.format.DateUtils.FORMAT_SHOW_YEAR))
        } else context.getString(R.string.update_last_check_never)
        val word = when {
            raw.isEmpty() -> context.getString(R.string.update_state_none)
            state == "checking" && busy -> context.getString(R.string.update_state_checking)
            state == "checking" -> context.getString(R.string.update_state_stalled)
            state.startsWith("error") -> context.getString(R.string.update_state_error, state.removePrefix("error").trim())
            state.startsWith("downloading") -> context.getString(R.string.update_state_downloading, state.substringAfter(' ', "0"))
            github == installed -> context.getString(R.string.update_state_latest)
            state == "waiting" -> context.getString(R.string.update_state_waiting)
            state == "ready" -> context.getString(R.string.update_state_ready)
            else -> context.getString(R.string.update_state_latest)
        }
        return Status(context.getString(R.string.update_status, installed, github, word), lastCheck, busy)
    }

    /**
     * Re-checks the candidate before PackageInstaller sees it: the core verified the download, but this is the
     * last gate before commit, so nothing else gets installed from an arbitrary path.
     *
     * Enforces canonical path under the update dir, package name, versionCode,
     * signer, and the native-verified SHA-256 from `checkUpdate` (`path\tdigest`):
     * the digest is required and must equal a streaming SHA-256 of the candidate
     * file bytes. Missing/malformed digest or a mismatch refuses the install.
     */
    private fun verifyCandidate(context: Context, apk: File, verifiedDigestHex: String?): String? {
        // Canonical path must stay under this app's own update dir (symlinks resolved).
        val updateDir = dir(context).canonicalFile
        val candidate = apk.canonicalFile
        if (!candidate.isFile || candidate.length() <= 0L) return "candidate APK missing or empty"
        if (candidate.path != updateDir.path && !candidate.path.startsWith(updateDir.path + File.separator)) {
            return "candidate APK outside the app update dir"
        }
        val pm = context.packageManager
        val candidateInfo = pm.getPackageArchiveInfo(candidate.path, PackageManager.GET_SIGNING_CERTIFICATES)
            ?: return "candidate APK could not be parsed"
        if (candidateInfo.packageName != context.packageName) return "candidate package does not match this app"
        val installedInfo = pm.getPackageInfo(context.packageName, PackageManager.GET_SIGNING_CERTIFICATES)
        if (candidateInfo.longVersionCode <= installedInfo.longVersionCode) {
            return "candidate versionCode ${candidateInfo.longVersionCode} is not newer than installed ${installedInfo.longVersionCode}"
        }
        val candidateSigners = signerCerts(candidateInfo)
        val installedSigners = signerCerts(installedInfo)
        if (candidateSigners.isEmpty() || candidateSigners != installedSigners) {
            return "candidate signer does not match the installed signer"
        }
        val expected = verifiedDigestHex?.trim()?.lowercase()
        if (expected == null || expected.length != 64 || expected.any { it !in '0'..'9' && it !in 'a'..'f' }) {
            return "native SHA-256 digest missing or malformed"
        }
        val actual = try { sha256Hex(candidate) } catch (e: Exception) { null }
            ?: return "candidate APK could not be hashed"
        if (!java.security.MessageDigest.isEqual(actual.toByteArray(Charsets.US_ASCII), expected.toByteArray(Charsets.US_ASCII))) {
            return "candidate SHA-256 does not match the native-verified digest"
        }
        return null
    }

    /** Streaming SHA-256 hex of [file] (never loads the APK into memory). */
    private fun sha256Hex(file: File): String {
        val digest = java.security.MessageDigest.getInstance("SHA-256")
        file.inputStream().use { input ->
            val buf = ByteArray(8192)
            while (true) { val n = input.read(buf); if (n < 0) break; digest.update(buf, 0, n) }
        }
        return digest.digest().joinToString("") { "%02x".format(it.toInt() and 0xff) }
    }

    private fun signerCerts(info: PackageInfo): Set<String> {
        val signatures = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            info.signingInfo?.apkContentsSigners?.toList() ?: emptyList()
        } else {
            @Suppress("DEPRECATION")
            info.signatures?.toList() ?: emptyList()
        }
        // Raw cert bytes as hex: deterministic equality without depending on Signature.equals.
        return signatures.mapTo(HashSet()) { sig: android.content.pm.Signature ->
            sig.toByteArray().joinToString(separator = "") { byte -> "%02x".format(byte.toInt() and 0xff) }
        }
    }

    fun install(context: Context, apk: File, verifiedDigestHex: String?) {
        // Refuse (no session, no commit, no silent install) unless every check passes.
        verifyCandidate(context, apk, verifiedDigestHex)?.let { reason ->
            Log.w(TAG, "refusing update ${apk.name}: $reason")
            writeErrorStatus(context, reason)
            try { File(dir(context), "last-check").delete() } catch (e: Exception) {}
            return
        }
        val installer = context.packageManager.packageInstaller
        // Abandons older sessions the user never confirmed; only the newest one matters.
        for (old in installer.mySessions) try { installer.abandonSession(old.sessionId) } catch (e: Exception) {}
        val params = PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL).apply {
            setAppPackageName(context.packageName)
            if (Build.VERSION.SDK_INT >= 31) setRequireUserAction(PackageInstaller.SessionParams.USER_ACTION_NOT_REQUIRED)
            if (Build.VERSION.SDK_INT >= 34) setRequestUpdateOwnership(true)
        }
        val id = installer.createSession(params)
        try {
            installer.openSession(id).use { session ->
                session.openWrite("base.apk", 0, apk.length()).use { out ->
                    apk.inputStream().use { it.copyTo(out) }
                    session.fsync(out)
                }
                val intent = Intent(context, UpdateReceiver::class.java).putExtra("version", apk.name.substringBefore("-typeon"))
                val flags = PendingIntent.FLAG_UPDATE_CURRENT or (if (Build.VERSION.SDK_INT >= 31) PendingIntent.FLAG_MUTABLE else 0)
                session.commit(PendingIntent.getBroadcast(context, id, intent, flags).intentSender)
            }
        } catch (e: Exception) {
            // Do not leave the half-written session in mySessions until next install.
            try { installer.abandonSession(id) } catch (_: Exception) {}
            throw e
        }
        Log.i(TAG, "install session $id committed for ${apk.name}")
    }

    /** Android wants the user to confirm (first update, or no silent-install right). Ask through a notification. */
    fun askUser(context: Context, confirm: Intent, version: String) {
        @Suppress("NAME_SHADOWING") val context = LanguagePicker.localized(context)
        val manager = context.getSystemService(NotificationManager::class.java)
        manager.createNotificationChannel(NotificationChannel(CHANNEL, context.getString(R.string.update_ready_title), NotificationManager.IMPORTANCE_DEFAULT))
        confirm.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        val tap = PendingIntent.getActivity(context, 7301, confirm, PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE)
        val notification = NotificationCompat.Builder(context, CHANNEL)
            .setSmallIcon(android.R.drawable.stat_sys_download_done)
            .setContentTitle(context.getString(R.string.update_ready_title))
            .setContentText(context.getString(R.string.update_ready_text, version))
            .setContentIntent(tap)
            .setAutoCancel(true)
            .build()
        try {
            manager.notify(7301, notification)
        } catch (e: SecurityException) {
            Log.w(TAG, "no notification permission: ${e.message}")
        }
    }

    /**
     * A failed install must not be silent (release builds drop logs): record it in
     * the status file the UI shows, and post a notification. When the missing
     * "install unknown apps" permission is the cause, the tap opens that setting.
     */
    fun reportInstallFailure(context: Context, status: Int, message: String?) {
        val app = context.applicationContext
        writeErrorStatus(app, "install failed ($status): ${message ?: ""}".trim())
        try { File(dir(app), "last-check").delete() } catch (e: Exception) {}
        @Suppress("NAME_SHADOWING") val ctx = LanguagePicker.localized(app)
        val manager = ctx.getSystemService(NotificationManager::class.java)
        manager.createNotificationChannel(NotificationChannel(CHANNEL, ctx.getString(R.string.update_ready_title), NotificationManager.IMPORTANCE_DEFAULT))
        val noPermission = Build.VERSION.SDK_INT >= 26 && !ctx.packageManager.canRequestPackageInstalls()
        val tapIntent = if (noPermission) {
            Intent(android.provider.Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES)
                .setData(android.net.Uri.parse("package:${ctx.packageName}"))
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        } else {
            Intent(ctx, ServerActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        val tap = PendingIntent.getActivity(ctx, 7302, tapIntent, PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE)
        val notification = NotificationCompat.Builder(ctx, CHANNEL)
            .setSmallIcon(android.R.drawable.stat_sys_warning)
            .setContentTitle(ctx.getString(R.string.update_failed_title))
            .setContentText(ctx.getString(if (noPermission) R.string.update_install_permission_text else R.string.update_failed_text))
            .setContentIntent(tap)
            .setAutoCancel(true)
            .build()
        try {
            manager.notify(7302, notification)
        } catch (e: Exception) {
            Log.w(TAG, "no notification permission: ${e.message}")
        }
    }
}

class UpdateReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val status = intent.getIntExtra(PackageInstaller.EXTRA_STATUS, PackageInstaller.STATUS_FAILURE)
        val version = intent.getStringExtra("version") ?: ""
        if (status == PackageInstaller.STATUS_PENDING_USER_ACTION) {
            @Suppress("DEPRECATION")
            val confirm = intent.getParcelableExtra<Intent>(Intent.EXTRA_INTENT) ?: return
            SelfUpdate.askUser(context, confirm, version)
        } else {
            Log.i("SelfUpdate", "install status $status: ${intent.getStringExtra(PackageInstaller.EXTRA_STATUS_MESSAGE)}")
            // Not installed (user backed out, storage, missing install permission...):
            // surface it (status file + notification) instead of only logging, which
            // release builds drop. The next tick tries again; the verified APK stays,
            // so that costs no download.
            if (status != PackageInstaller.STATUS_SUCCESS) {
                SelfUpdate.reportInstallFailure(context, status, intent.getStringExtra(PackageInstaller.EXTRA_STATUS_MESSAGE))
            }
        }
    }
}
