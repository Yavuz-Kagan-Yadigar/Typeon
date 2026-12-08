package com.p2p.messenger.server

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.PackageInstaller
import android.os.Build
import androidx.core.app.NotificationCompat
import java.io.File
import java.util.concurrent.Executors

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

    /**
     * ServerService calls this hourly; the core skips a check younger than 20 h, so this is one check a day.
     * `force` (check button, channel change) skips the day wait.
     */
    fun checkNow(context: Context, force: Boolean = false) {
        val ctx = context.applicationContext
        // The APK is ~100 MB: the hourly tick waits for an unmetered network; the button does not.
        val cm = ctx.getSystemService(android.net.ConnectivityManager::class.java)
        if (!force && cm?.isActiveNetworkMetered != false) return
        if (force) try {
            // Shown at once: the worker may still be busy with an earlier check.
            val status = File(dir(ctx).apply { mkdirs() }, "status")
            val github = try { status.readText().trim().substringBefore(' ') } catch (e: Exception) { "" }.ifEmpty { "-" }
            status.writeText("$github checking")
        } catch (e: Exception) {}
        worker.execute {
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
            } else if (out.isNotEmpty()) try { install(ctx, File(out)) } catch (e: Exception) { Log.w(TAG, "install: ${e.message}") }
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
        return Status(context.getString(R.string.update_status, installed, github, word), lastCheck, busy)
    }

    fun install(context: Context, apk: File) {
        val installer = context.packageManager.packageInstaller
        // Abandons older sessions the user never confirmed; only the newest one matters.
        for (old in installer.mySessions) try { installer.abandonSession(old.sessionId) } catch (e: Exception) {}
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
        }
    }
}
