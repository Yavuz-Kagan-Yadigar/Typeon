package com.p2p.messenger.service

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.PackageInstaller
import android.os.Build
import com.p2p.messenger.util.Log
import androidx.core.app.NotificationCompat
import androidx.work.Constraints
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.ExistingWorkPolicy
import androidx.work.NetworkType
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.Worker
import androidx.work.WorkerParameters
import com.p2p.messenger.BuildConfig
import com.p2p.messenger.P2PLib
import com.p2p.messenger.R
import java.io.File
import java.util.concurrent.TimeUnit

/**
 * Self-update from GitHub releases (see update.rs in the core). The core does the 3-hourly check and the verified
 * download over Tor; this side schedules it and hands the APK to PackageInstaller. The first update asks the user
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
        checkNow(context)
    }

    /** F-Droid builds (`-Pfdroid`): queued work from a previous build must not run. */
    fun cancelQueued(context: Context) {
        val wm = WorkManager.getInstance(context)
        wm.cancelUniqueWork("self_update")
        wm.cancelUniqueWork("self_update_now")
    }

    /** Check button and channel change: skip the day wait, run the worker now. */
    fun checkNow(context: Context) {
        if (!BuildConfig.SELF_UPDATE) return
        File(dir(context), "last-check").delete()
        // Shown at once: the worker may wait for the network or the service before the core writes it.
        try {
            val status = File(dir(context).apply { mkdirs() }, "status")
            val github = try { status.readText().trim().substringBefore(' ') } catch (e: Exception) { "" }.ifEmpty { "-" }
            status.writeText("$github checking")
        } catch (e: Exception) {}
        WorkManager.getInstance(context).enqueueUniqueWork(
            "self_update_now", ExistingWorkPolicy.REPLACE,
            // Asked for by the user: any network, metered too.
            // `manual`: the core skips a metered network (Wi-Fi-only setting) unless forced.
            OneTimeWorkRequestBuilder<UpdateWorker>().setConstraints(constraints(NetworkType.CONNECTED))
                .setInputData(androidx.work.Data.Builder().putBoolean(UpdateWorker.MANUAL, true).build()).build()
        )
    }

    /** An error from a check the core never ran (Tor not running, timed out): the `checking` written above would stay. */
    fun noteError(context: Context, error: String) {
        try {
            val status = File(dir(context), "status")
            val raw = status.readText().trim()
            if (raw.substringAfter(' ', "") == "checking") {
                status.writeText("${raw.substringBefore(' ')} error ${error.removePrefix("Error:").trim()}")
            }
        } catch (e: Exception) {}
    }

    /** The APK is ~85 MB: the check waits for Wi-Fi (unmetered), so it never eats mobile data. */
    private fun constraints(type: NetworkType = NetworkType.UNMETERED) = Constraints.Builder().setRequiredNetworkType(type).build()

    /** Every 3 h; the core skips a check younger than 170 min. */
    fun schedule(context: Context) {
        if (!BuildConfig.SELF_UPDATE) return
        WorkManager.getInstance(context).enqueueUniquePeriodicWork(
            // UPDATE, not KEEP: phones that queued the old metered constraint pick up the new one.
            "self_update", ExistingPeriodicWorkPolicy.UPDATE,
            PeriodicWorkRequestBuilder<UpdateWorker>(3, TimeUnit.HOURS).setConstraints(constraints()).build()
        )
    }

    fun currentVersion(context: Context): String =
        context.packageManager.getPackageInfo(context.packageName, 0).versionName ?: "0"

    /** What the settings card shows: status line, last finished check, and whether a check runs (spinner). */
    class Status(val text: String, val lastCheck: String, val busy: Boolean, val installable: Boolean)

    /** The verified `path\tdigest` of the last downloaded update, kept so Settings can re-prompt its installation without another network check. */
    fun notePending(context: Context, out: String) {
        try { File(dir(context).apply { mkdirs() }, "pending").writeText(out.trim()) } catch (e: Exception) {}
    }

    /** The stored pending APK + digest, or null when no update was downloaded (or it was installed since). */
    fun pending(context: Context): Pair<File, String?>? {
        val raw = try { File(dir(context), "pending").readText().trim() } catch (e: Exception) { "" }
        if (raw.isEmpty()) return null
        val apk = File(raw.substringBefore('\t'))
        if (!apk.isFile) return null
        val digest = raw.substringAfter('\t', "").ifEmpty { null }
        // A pending APK that deterministically fails verification (outside the
        // update dir, unreadable/signer-mismatched/older, malformed digest) is
        // cleared here, so Settings does not offer (and re-hash) it forever.
        // A missing own-signer config is inconclusive and keeps the entry.
        if (pendingVerificationFailed(context, apk, digest)) {
            clearPending(context)
            return null
        }
        return apk to digest
    }

    /** Drops the stored pending entry (the downloaded file itself is left alone). */
    internal fun clearPending(context: Context) {
        try { File(dir(context), "pending").delete() } catch (e: Exception) {}
    }

    /** True only for deterministic verification failures of [apk] short of the
     *  streaming SHA-256 re-hash (done in [verifyUpdateApk] at install time).
     *  False when our own signing certs cannot be read: that is inconclusive,
     *  not a failure of the pending APK. */
    private fun pendingVerificationFailed(context: Context, apk: File, digest: String?): Boolean {
        val pm = context.packageManager
        val updateDir = dir(context).canonicalFile
        val apkFile = apk.canonicalFile
        if (apkFile.path != updateDir.path && !apkFile.path.startsWith(updateDir.path + File.separator)) return true
        val expected = digest?.trim()?.lowercase()
        if (expected == null || expected.length != 64 || expected.any { it !in '0'..'9' && it !in 'a'..'f' }) return true
        val flags = android.content.pm.PackageManager.GET_SIGNING_CERTIFICATES
        val candidate = try { pm.getPackageArchiveInfo(apkFile.absolutePath, flags) } catch (e: Exception) { null }
            ?: return true
        val own = try { pm.getPackageInfo(context.packageName, flags) } catch (e: Exception) { null }
            ?: return false
        fun signers(info: android.content.pm.PackageInfo): Set<String> {
            val signing = info.signingInfo ?: return emptySet()
            val sigs = if (signing.hasMultipleSigners()) signing.apkContentsSigners else signing.signingCertificateHistory
            return sigs.map { it.toByteArray().joinToString("") { b -> "%02x".format(b) } }.toSet()
        }
        val ownSigners = signers(own)
        if (ownSigners.isEmpty()) return false
        if (signers(candidate) != ownSigners) return true
        return candidate.longVersionCode <= own.longVersionCode
    }

    /** True when our own signing certs cannot be read (inconclusive, see [pendingVerificationFailed]). */
    private fun missingSignerConfig(context: Context): Boolean {
        val flags = android.content.pm.PackageManager.GET_SIGNING_CERTIFICATES
        val own = try { context.packageManager.getPackageInfo(context.packageName, flags) } catch (e: Exception) { null }
            ?: return true
        val signing = own.signingInfo ?: return true
        val sigs = if (signing.hasMultipleSigners()) signing.apkContentsSigners else signing.signingCertificateHistory
        return sigs.isEmpty()
    }

    /** Re-runs the verified install of the already-downloaded APK (see `pending`). False: nothing pending, or verification refused it. */
    fun installPending(context: Context): Boolean {
        if (!BuildConfig.SELF_UPDATE) return false
        val (apk, digest) = pending(context) ?: return false
        val installed = install(context, apk, digest)
        // Refused by the full verification (incl. the SHA-256 re-hash): clear
        // the pending entry so it is not re-verified on every tap, except when
        // our own signer config is unreadable (inconclusive; a retry may work).
        if (!installed && !missingSignerConfig(context)) clearPending(context)
        return installed
    }

    /** A `checking` or `downloading` state older than this is dead: the process stopped mid-check. */
    private const val STALE_MS = 5 * 60 * 1000L

    /** Status line: installed version, newest on GitHub, and what the core is doing (update.rs `status`). */
    fun status(context: Context): Status {
        @Suppress("NAME_SHADOWING") val context = com.p2p.messenger.util.LanguagePicker.localized(context)
        val installed = currentVersion(context)
        val file = File(dir(context), "status")
        val raw = try { file.readText().trim() } catch (e: Exception) { "" }
        val github = raw.substringBefore(' ').ifEmpty { "-" }
        val state = raw.substringAfter(' ', "")
        val fresh = System.currentTimeMillis() - file.lastModified() < STALE_MS
        val busy = fresh && (state == "checking" || state.startsWith("downloading"))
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
        return Status(context.getString(R.string.update_status, installed, github, word), lastCheck, busy, pending(context) != null)
    }

    /**
     * The path handed over by the native check is not trusted on its own.
     * Before any install session: the canonical path must be under the update
     * dir, the APK signer must be this app's own signing cert(s), its
     * versionCode must be newer than the installed one, and its SHA-256 must
     * equal the native-verified digest from `checkUpdate` (`path\tdigest`).
     * The digest is required: a missing/malformed one, or a mismatch with a
     * streaming re-hash of the candidate file, refuses the install (false).
     */
    private fun verifyUpdateApk(context: Context, apk: File, verifiedDigestHex: String?): Boolean {
        val pm = context.packageManager
        val updateDir = dir(context).canonicalFile
        val apkFile = apk.canonicalFile
        if (apkFile.path != updateDir.path && !apkFile.path.startsWith(updateDir.path + File.separator)) {
            Log.w(TAG, "refusing update outside update dir: ${apkFile.path}")
            return false
        }
        val flags = android.content.pm.PackageManager.GET_SIGNING_CERTIFICATES
        val candidate = try { pm.getPackageArchiveInfo(apkFile.absolutePath, flags) } catch (e: Exception) { null }
        val own = try { pm.getPackageInfo(context.packageName, flags) } catch (e: Exception) { null }
        if (candidate == null || own == null) {
            Log.w(TAG, "refusing update: cannot read signatures")
            return false
        }
        fun signers(info: android.content.pm.PackageInfo): Set<String> {
            val signing = info.signingInfo ?: return emptySet()
            val sigs = if (signing.hasMultipleSigners()) signing.apkContentsSigners else signing.signingCertificateHistory
            return sigs.map { it.toByteArray().joinToString("") { b -> "%02x".format(b) } }.toSet()
        }
        val ownSigners = signers(own)
        if (ownSigners.isEmpty() || signers(candidate) != ownSigners) {
            Log.w(TAG, "refusing update: signer mismatch")
            return false
        }
        if (candidate.longVersionCode <= own.longVersionCode) {
            Log.w(TAG, "refusing update: versionCode ${candidate.longVersionCode} <= installed ${own.longVersionCode}")
            return false
        }
        // Required: the digest the core verified against the signed SHA256SUMS,
        // plumbed through `checkUpdate` as `path\tdigest`. Fail closed when it
        // is absent/malformed (e.g. an old native returning only the path), or
        // when a streaming re-hash of the candidate bytes does not match it.
        val expected = verifiedDigestHex?.trim()?.lowercase()
        if (expected == null || expected.length != 64 || expected.any { it !in '0'..'9' && it !in 'a'..'f' }) {
            Log.w(TAG, "refusing update: missing or malformed native SHA-256 digest")
            return false
        }
        val digest = java.security.MessageDigest.getInstance("SHA-256")
        apkFile.inputStream().use { input ->
            val buf = ByteArray(8192)
            while (true) { val n = input.read(buf); if (n < 0) break; digest.update(buf, 0, n) }
        }
        val actual = digest.digest().joinToString("") { "%02x".format(it.toInt() and 0xff) }
        if (!java.security.MessageDigest.isEqual(actual.toByteArray(Charsets.US_ASCII), expected.toByteArray(Charsets.US_ASCII))) {
            Log.w(TAG, "refusing update: SHA-256 mismatch")
            return false
        }
        return true
    }

    /** True when the session was committed (the user prompt, if any, follows via UpdateReceiver). */
    fun install(context: Context, apk: File, verifiedDigestHex: String?): Boolean {
        if (!verifyUpdateApk(context, apk, verifiedDigestHex)) {
            Log.w(TAG, "install refused for ${apk.name}")
            return false
        }
        val installer = context.packageManager.packageInstaller
        // Abandons only sessions nobody is acting on. A sealed/active session may be the one the
        // user is confirming right now (its install prompt is on screen); abandoning it under
        // them is wrong. Open, inactive leftovers are the only safe ones to drop.
        for (old in installer.mySessions) {
            if (old.isSealed || old.isActive) continue
            try { installer.abandonSession(old.sessionId) } catch (e: Exception) {}
        }
        val params = PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL).apply {
            setAppPackageName(context.packageName)
            if (Build.VERSION.SDK_INT >= 31) setRequireUserAction(PackageInstaller.SessionParams.USER_ACTION_NOT_REQUIRED)
            if (Build.VERSION.SDK_INT >= 34) setRequestUpdateOwnership(true)
        }
        val id = installer.createSession(params)
        installer.openSession(id).use { session ->
            session.openWrite("base.apk", 0, apk.length()).use { out ->
                apk.inputStream().use { it.copyTo(out) }
                session.fsync(out)
            }
            val intent = Intent(context, UpdateReceiver::class.java).putExtra("version", apk.name.substringBefore("-typeon"))
            val flags = PendingIntent.FLAG_UPDATE_CURRENT or (if (Build.VERSION.SDK_INT >= 31) PendingIntent.FLAG_MUTABLE else 0)
            session.commit(PendingIntent.getBroadcast(context, id, intent, flags).intentSender)
        }
        Log.i(TAG, "install session $id committed for ${apk.name}")
        return true
    }

    /** Android wants the user to confirm (first update, or no silent-install right). Ask through a notification. */
    fun askUser(context: Context, confirm: Intent, version: String) {
        @Suppress("NAME_SHADOWING") val context = com.p2p.messenger.util.LanguagePicker.localized(context)
        val manager = context.getSystemService(NotificationManager::class.java)
        manager.createNotificationChannel(NotificationChannel(CHANNEL, context.getString(R.string.update_ready_title), NotificationManager.IMPORTANCE_DEFAULT))
        confirm.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        val tap = PendingIntent.getActivity(context, 7301, confirm, PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE)
        val notification = NotificationCompat.Builder(context, CHANNEL)
            .setSmallIcon(R.drawable.ic_notification)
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
}

class UpdateWorker(context: Context, params: WorkerParameters) : Worker(context, params) {
    companion object {
        const val MANUAL = "manual"
    }

    override fun doWork(): Result {
        if (!BuildConfig.SELF_UPDATE) return Result.success()
        // The check rides the core's Tor client, which only runs inside P2PService.
        // No account (logged out, wiped): nothing will start the service, so retrying only wakes the phone.
        if (!P2PService.alive) {
            // Same pitfall as P2PRetryWorker: this process may have been restarted only for the
            // worker with the DB never opened, where hasStoredIdentity() wrongly returns false.
            // Mirror that worker: only a vault that exists counts, and initDatabase (idempotent)
            // must run before the identity check.
            val ctx = applicationContext
            val account = try {
                com.p2p.messenger.util.Vault.exists(ctx) &&
                    P2PLib.initDatabase(ctx.filesDir.absolutePath) &&
                    P2PLib.hasStoredIdentity()
            } catch (e: Exception) { false }
            return if (account) Result.retry() else Result.success()
        }
        val ctx = applicationContext
        val force = inputData.getBoolean(MANUAL, false)
        val out = P2PLib.checkUpdate(SelfUpdate.dir(ctx).absolutePath, SelfUpdate.currentVersion(ctx), force)
        if (out.startsWith("Error:")) {
            Log.w("SelfUpdate", out)
            SelfUpdate.noteError(ctx, out)
            return Result.retry()
        }
        // Empty output with `checking` still in the status file: the core skipped without writing a state
        // (metered network, Wi-Fi only). Without this the settings card spins until the 5 min stale check.
        if (out.isEmpty()) SelfUpdate.noteError(ctx, "Error: skipped on a metered network (Wi-Fi only setting)")
        if (out.isNotEmpty()) try {
            // `path\tdigest` from the native check; no tab (old native) -> digest null -> install refuses.
            // Kept in `pending` so Settings can re-prompt this very install later (see installPending).
            SelfUpdate.notePending(ctx, out)
            val path = out.substringBefore('\t')
            val digest = out.substringAfter('\t', "").ifEmpty { null }
            SelfUpdate.install(ctx, File(path), digest)
        } catch (e: Exception) {
            Log.w("SelfUpdate", "install: ${e.message}")
            File(SelfUpdate.dir(ctx), "last-check").delete()
            return Result.retry()
        }
        return Result.success()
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
            // Not installed (user backed out, storage...): the next tick tries again. The verified APK stays,
            // so that costs no download.
            if (status != PackageInstaller.STATUS_SUCCESS) File(SelfUpdate.dir(context), "last-check").delete()
            else File(SelfUpdate.dir(context), "pending").delete()
        }
    }
}
