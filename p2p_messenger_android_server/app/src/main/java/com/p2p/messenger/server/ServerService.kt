package com.p2p.messenger.server

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.wifi.WifiManager
import android.os.Build
import android.os.IBinder
import android.os.PowerManager
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

/**
 * The foreground service that keeps the server alive.
 *
 * The same pattern as the client's `P2PService` (the same `START_STICKY` and foreground type, `remoteMessaging` on API 34+), but much simpler. There is no event loop here. The Rust
 * `ServerCore` runs in its own tokio task. This service has one job: keep the process alive and show a permanent notification to the user.
 *
 * HONEST LIMIT: under memory pressure, Android can still kill a foreground service. This app is meant for a "spare phone left at home, plugged in" scenario.
 * For a server that must run without interruption, the `typeon-server` daemon on a small VPS is recommended.
 */
class ServerService : Service() {

    override fun getResources(): android.content.res.Resources = LanguagePicker.localized(baseContext).resources

    companion object {
        private const val TAG = "TypeonServerSvc"
        private const val CHANNEL_ID = "TypeonServerChannel"
        private const val NOTIFICATION_ID = 1

        const val PREFS_NAME = "typeon_server_settings"
        private const val KEY_NODE = "node_mode"
        private const val KEY_ENABLED = "server_enabled"
        // Holds the BLOB dir only. Identity, database and Tor state never move
        // (see `dataDir`).
        private const val KEY_BLOB_DIR = "data_dir"

        /**
         * Every native start and stop runs here, one at a time and in order,
         * so a stop always queues behind a start that is still initialising.
         * On separate threads a stop could be a no-op, leaving the server
         * running with no service and the switch off.
         */
        val core: ExecutorService = Executors.newSingleThreadExecutor()

        /** Why the last start failed; the activity shows it. */
        @Volatile
        var lastError: String? = null

        /** A storage move is copying or deleting blob files. */
        val moving = AtomicBoolean(false)

        /** Wake/Wi-Fi locks are taken with this timeout, never unbounded; the watchdog re-acquires only while the core reports running. */
        private const val LOCK_TIMEOUT_MS = 10 * 60_000L
        private const val WATCHDOG_MS = 60_000L
        private const val UPDATE_FIRST_MS = 5 * 60_000L
        private const val WATCHDOG_MAX_MS = 30 * 60_000L

        /** Network pokes run here, coalesced: a flapping network would otherwise spawn a thread per callback. */
        private val poker: ExecutorService = Executors.newSingleThreadExecutor()
        private val pokePending = AtomicBoolean(false)

        @Volatile
        private var instance: ServerService? = null

        /**
         * Starts the native core again inside the running service (after a
         * storage move stopped it, or with [stopFirst] to apply changed
         * settings). The service stays in the foreground the whole time, so
         * this works with the app in the background, where Android 12+
         * refuses to start a service. False: no service is running.
         */
        fun restartCore(stopFirst: Boolean = false): Boolean {
            val service = instance ?: return false
            if (stopFirst) core.execute {
                try {
                    val r = ServerLib.stopServer()
                    if (r.startsWith("Error:")) Log.w(TAG, "stopServer: $r")
                } catch (e: Throwable) {
                    Log.w(TAG, "Server could not be stopped: ${e.message}")
                }
            }
            service.startCore()
            return true
        }

        fun isNodeMode(context: Context): Boolean =
            context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE).getBoolean(KEY_NODE, false)

        fun setNodeMode(context: Context, enabled: Boolean) {
            context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                .edit().putBoolean(KEY_NODE, enabled).apply()
        }

        fun isEnabled(context: Context): Boolean =
            context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE).getBoolean(KEY_ENABLED, false)

        fun setEnabled(context: Context, enabled: Boolean) {
            context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                .edit().putBoolean(KEY_ENABLED, enabled).commit() // apply() could lose an "off" across process death
        }

        /**
         * Identity, database and Tor state: ALWAYS in internal storage.
         *
         * NOT portable. arti (Tor) needs a POSIX permission model for its persistent state. SD card mounts do not give that, and it fails to open with
         * `could not read/write persistent state`. That is exactly what happened in a real test: the server came up without Tor, on a random port, and every
         * registered client disconnected.
         */
        fun dataDir(context: Context): java.io.File = context.filesDir

        /**
         * The blob directory (file attachments). Blobs are most of the space used (504 MB in a real test). They hold nothing that is sensitive to the
         * permission model, so they can safely go to the SD card. Mail and the archive stay in the database.
         */
        fun blobDir(context: Context): java.io.File {
            val saved = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                .getString(KEY_BLOB_DIR, null)
            // A chosen dir is never replaced silently. With the SD card not
            // mounted, starting on an empty internal dir would fail every stored
            // attachment and orphan new uploads. The service checks
            // `blobDirUsable` and refuses to start instead.
            if (!saved.isNullOrEmpty()) return java.io.File(saved)
            // Created here: `StatFs` throws on a path that does not exist.
            return java.io.File(context.filesDir, "blobs").apply { mkdirs() }
        }

        fun blobDirUsable(dir: java.io.File): Boolean = (dir.isDirectory || dir.mkdirs()) && dir.canWrite()

        fun setBlobDir(context: Context, dir: java.io.File) {
            context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                .edit().putString(KEY_BLOB_DIR, dir.absolutePath).commit()
                .let { if (!it) throw java.io.IOException("blob dir setting not saved") }
        }

        /**
         * Writable storage units: internal, plus the SD card if present.
         *
         * `getExternalFilesDirs` is a DELIBERATE choice. SAF (the folder picker) cannot be used here: SQLite and blob files need a REAL file path, and SAF gives a
         * `content://` URI. `getExternalFilesDirs` returns, for each unit, an app-owned directory that needs no permission and has a real path.
         */
        fun storageVolumes(context: Context): List<java.io.File> {
            val out = mutableListOf(context.filesDir)
            // Before Android 11 any app with the storage permission can read
            // another app's external files dir (blob names, sizes, times).
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) return out
            context.getExternalFilesDirs(null)
                .filterNotNull()
                .filter { it.absolutePath != context.filesDir.absolutePath }
                .forEach { out.add(it) }
            return out
        }
    }

    @Volatile
    private var isRunning = false
    private var wakeLock: PowerManager.WakeLock? = null
    private var wifiLock: WifiManager.WifiLock? = null

    /** elapsedRealtime deadline of the current timed locks; 0 = none. WifiLock has no timed acquire, so the watchdog enforces this. */
    @Volatile
    private var lockDeadlineMs = 0L
    private var netCallback: ConnectivityManager.NetworkCallback? = null

    /**
     * Wake lock and Wi-Fi lock. A server that is up needs both. Screen-off Wi-Fi power save drops the Tor circuits, and
     * `WIFI_MODE_FULL_LOW_LATENCY` only works in the foreground. So they are held while it runs. They are released while the core is failing to start.
     */
    @Synchronized
    @Suppress("DEPRECATION")
    private fun setLocks(on: Boolean) {
        retryLock?.let { if (it.isHeld) it.release() }
        retryLock = null
        // `onDestroy` clears `isRunning` before it releases: a start finishing
        // on the core thread afterwards must not take the locks again.
        if (!on || !isRunning) {
            lockDeadlineMs = 0L
            wakeLock?.let { if (it.isHeld) it.release() }
            wakeLock = null
            wifiLock?.let { if (it.isHeld) it.release() }
            wifiLock = null
            return
        }
        // Timed acquire, never unbounded: held before the core starts, so a core that never comes up must
        // not keep the CPU/Wi-Fi awake for good. The watchdog re-acquires only while the core reports running.
        if (wakeLock == null) {
            val pm = getSystemService(Context.POWER_SERVICE) as PowerManager
            wakeLock = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "Typeon:server").apply {
                setReferenceCounted(false)
            }
        }
        wakeLock?.let { if (it.isHeld) it.release(); it.acquire(LOCK_TIMEOUT_MS) }
        if (wifiLock == null) {
            val wm = applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager
            // HIGH_PERF is deprecated/ignored since API 29; LOW_LATENCY is the
            // foreground-service replacement (this service is in the foreground).
            val mode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                WifiManager.WIFI_MODE_FULL_LOW_LATENCY
            } else {
                WifiManager.WIFI_MODE_FULL_HIGH_PERF
            }
            wifiLock = wm?.createWifiLock(mode, "Typeon:server-wifi")?.apply {
                setReferenceCounted(false)
            }
        }
        // WifiLock has no timed acquire timeout; `lockDeadlineMs` + the watchdog bound it the same way.
        wifiLock?.let { if (it.isHeld) it.release(); it.acquire() }
        lockDeadlineMs = android.os.SystemClock.elapsedRealtime() + LOCK_TIMEOUT_MS
    }

    private var retryLock: PowerManager.WakeLock? = null

    /** Failed starts in a row; only the core thread touches it. */
    private var startFailures = 0

    /** The watchdog runs on the uptime clock: without a lock the CPU suspends
     *  and a failed start stays down until something else wakes the phone.
     *  Timed, so a core that never starts does not hold the CPU for good. */
    @Synchronized
    private fun holdForRetry() {
        // One object: a second failed start must not leave the first lock held.
        retryLock?.let { if (it.isHeld) it.release() }
        retryLock = null
        if (!isRunning) return
        val pm = getSystemService(Context.POWER_SERVICE) as PowerManager
        retryLock = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "Typeon:server-retry").apply {
            setReferenceCounted(false)
            acquire(watchdogDelay + 15_000L)
        }
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (isRunning) return START_STICKY
        isRunning = true
        instance = this
        lastError = null

        createChannel()
        // API 34+: remoteMessaging, which has no daily cap (dataSync is
        // capped at 6 h a day on Android 15+ and then demoted).
        val notification = buildNotification(getString(R.string.notif_starting))
        try {
            if (Build.VERSION.SDK_INT >= 34) {
                startForeground(NOTIFICATION_ID, notification, android.content.pm.ServiceInfo.FOREGROUND_SERVICE_TYPE_REMOTE_MESSAGING)
            } else {
                startForeground(NOTIFICATION_ID, notification)
            }
        } catch (e: Exception) {
            // Android 12+: a sticky restart in the background, without the
            // battery exemption, may not go foreground. Uncaught, this
            // crashed the process on every restart attempt.
            Log.w(TAG, "Could not move to foreground: ${e.message}")
            isRunning = false
            if (instance === this) instance = null
            lastError = "Error: ${e.message}"
            // Do not silently give up: the server is down until the user reopens
            // the app (which restarts it, the enabled switch is still on).
            try {
                (getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager)
                    .notify(NOTIFICATION_ID, buildNotification(getString(R.string.notif_service_start_failed)))
            } catch (_: Exception) {}
            stopSelf()
            return START_NOT_STICKY
        }

        // To deliver with the screen off too. The server must be "always on" by definition. If the user refuses the battery optimisation exemption, this wake
        // lock alone may not be enough.
        setLocks(true)

        // A network change (Wi-Fi drops and comes back, or a switch to mobile data) is a strong signal. It prods the core so arti rebuilds its circuits and
        // republishes the onion descriptor (see ServerLib.notifyNetworkChanged / `ServerCore::notify_network_changed`).
        try {
            val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
            val cb = object : ConnectivityManager.NetworkCallback() {
                override fun onAvailable(network: Network) { pokeCore("network available") }
                override fun onCapabilitiesChanged(n: Network, c: NetworkCapabilities) {}
                override fun onLost(network: Network) { Log.i(TAG, "Network lost") }
            }
            cm.registerNetworkCallback(
                NetworkRequest.Builder()
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                    .build(),
                cb
            )
            netCallback = cb
        } catch (e: Exception) {
            Log.w(TAG, "Network callback could not be registered: ${e.message}")
        }

        startCore()
        watchdog.postDelayed(watchdogTick, WATCHDOG_MS)
        watchdog.postDelayed(updateTick, UPDATE_FIRST_MS)
        return START_STICKY
    }

    private val watchdog = android.os.Handler(android.os.Looper.getMainLooper())

    /** Self-update: first look once Tor had time to bootstrap, then hourly (the core keeps it to one check a day). */
    private val updateTick = object : Runnable {
        override fun run() {
            try {
                SelfUpdate.checkNow(this@ServerService)
            } catch (e: Throwable) {
                Log.w(TAG, "update check failed: ${e.message}")
            } finally {
                watchdog.postDelayed(this, 3_600_000L)
            }
        }
    }

    // Doubles while the core stays down (failed start included), capped.
    private var watchdogDelay = WATCHDOG_MS

    /**
     * The native loop can end on its own (a panic inside it). Nobody else
     * notices with the screen off, and the service would keep the wake lock
     * and the Wi-Fi lock for a server that is gone. Start it again.
     */
    private val watchdogTick = object : Runnable {
        override fun run() {
            core.execute {
                try {
                    val dead = !org.json.JSONObject(ServerLib.serverStatus()).optBoolean("running")
                    // Timed locks: refresh only while the core reports running; release once the
                    // deadline passes with the core down (the wake lock also expires on its own).
                    val now = android.os.SystemClock.elapsedRealtime()
                    if (isRunning && !dead) {
                        if (wakeLock?.isHeld != true || now >= lockDeadlineMs - WATCHDOG_MS) setLocks(true)
                    } else if (isRunning && lockDeadlineMs in 1..now) {
                        setLocks(false)
                    }
                    if (isRunning && dead && !moving.get()) {
                        Log.w(TAG, "Server loop died, restarting")
                        startCore()
                        watchdogDelay = (watchdogDelay * 2).coerceAtMost(WATCHDOG_MAX_MS)
                    } else {
                        watchdogDelay = WATCHDOG_MS
                    }
                } catch (e: Throwable) {
                    Log.w(TAG, "Status could not be read: ${e.message}")
                }
                if (isRunning) watchdog.postDelayed(this, watchdogDelay)
            }
        }
    }

    private fun startCore(blobWaitAttempt: Int = 0) {
        core.execute {
            // A stop is queued behind this one, or a move owns the blob files.
            if (!isRunning || moving.get()) return@execute
            // Blob dir not mounted yet (SD card after reboot): retry on the
            // watchdog instead of sleeping here — this runs on the single
            // `core` executor and would block every queued start/stop for up
            // to a minute. About 30 tries x 2 s, then the error path below.
            val blobsDir = blobDir(this)
            if (!blobDirUsable(blobsDir) && blobWaitAttempt < 30 && isRunning) {
                watchdog.postDelayed({ if (isRunning) startCore(blobWaitAttempt + 1) }, 2000L)
                return@execute
            }
            val result = try {
                val blobs = blobsDir.takeIf { blobDirUsable(it) }
                    ?: throw java.io.IOException(getString(R.string.err_storage_unavailable))
                // No Tor parameter: the onion service is always on (see the ServerLib.startServer note).
                // DB encryption at rest: fail closed, never fall back to a plain DB.
                val dbKey = DbKey.get(this)
                val keyRes = try { ServerLib.setDbKey(dbKey) } finally { dbKey.fill(0) }
                if (keyRes.startsWith("Error:")) throw java.io.IOException(keyRes)
                ServerLib.startServer(
                    dataDir(this).absolutePath,
                    isNodeMode(this),
                    "Typeon",
                    storageBudgetBytes(blobs),
                    blobs.absolutePath
                )
            } catch (e: Throwable) {
                Log.e(TAG, "Server could not be started", e)
                "Error: ${e.message}"
            }
            val failed = result.startsWith("Error:")
            // The success value is the server's peer id: not for logcat.
            Log.i(TAG, if (failed) "startServer: $result" else "startServer: ok")
            // Stopped meanwhile: `onDestroy` queued the stop behind this.
            if (!isRunning) return@execute
            val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
            if (failed) {
                // Storage or Tor can come back (SD card, "old loop still
                // closing"): stay in the foreground and let the watchdog retry
                // with backoff, but do not hold the locks meanwhile.
                lastError = result
                setLocks(false)
                // Each lock outlasts the gap to the next tick, so holding one
                // on every failure would keep the CPU awake for good. Transient
                // causes (SD card mount, old loop closing) clear within the
                // first retries; after that the watchdog retries whenever the
                // phone is awake anyway.
                // ponytail: uptime-clock retries after 3 failures; AlarmManager if a late recovery must be prompt.
                if (++startFailures <= 3) holdForRetry()
                nm.notify(NOTIFICATION_ID, buildNotification(serverErrorText(this, result)))
            } else {
                lastError = null
                startFailures = 0
                setLocks(true)
                nm.notify(NOTIFICATION_ID, buildNotification(getString(R.string.notif_running)))
            }
        }
    }

    override fun onDestroy() {
        isRunning = false
        // Really stop the Rust core too. Releasing only the wake lock would leave the server
        // accepting mail with the switch showing "off".
        core.execute {
            try {
                val r = ServerLib.stopServer()
                if (r.startsWith("Error:")) Log.w(TAG, "stopServer: $r")
            } catch (e: Throwable) {
                Log.w(TAG, "Server could not be stopped: ${e.message}")
            } finally {
                // Released here, not in onDestroy: the native loop is still
                // stopping, and suspending the CPU first would strand it
                // running without its lock until the process is killed.
                setLocks(false)
            }
        }
        netCallback?.let {
            try {
                (getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager)
                    .unregisterNetworkCallback(it)
            } catch (_: Exception) {}
        }
        netCallback = null
        watchdog.removeCallbacks(watchdogTick)
        watchdog.removeCallbacks(updateTick)
        if (instance === this) instance = null
        super.onDestroy()
    }

    /** Prods the core on a network change, so arti refreshes its circuits and onion publication. If `ServerLib.notifyNetworkChanged` is missing (an old .so), the UnsatisfiedLinkError is logged and the poke is skipped. */
    private fun pokeCore(reason: String) {
        if (!pokePending.compareAndSet(false, true)) return
        poker.execute {
            pokePending.set(false)
            try {
                ServerLib.notifyNetworkChanged()
                Log.i(TAG, "notifyNetworkChanged ($reason)")
            } catch (e: Throwable) {
                Log.w(TAG, "notifyNetworkChanged failed: ${e.message}")
            }
        }
    }

    private fun createChannel() {
        val channel = NotificationChannel(
            CHANNEL_ID,
            getString(R.string.notif_channel),
            NotificationManager.IMPORTANCE_LOW
        )
        (getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager)
            .createNotificationChannel(channel)
    }

    private fun buildNotification(text: String, ongoing: Boolean = true): Notification {
        val intent = PendingIntent.getActivity(
            this, 0, Intent(this, ServerActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        return Notification.Builder(this, CHANNEL_ID)
            .setContentTitle(getString(R.string.app_name))
            .setContentText(text)
            .setSmallIcon(android.R.drawable.stat_sys_upload)
            .setContentIntent(intent)
            .setOngoing(ongoing)
            .build()
    }


    /**
     * The server's disk budget: the blobs it ALREADY stores, plus HALF of the currently FREE space, capped at 8 GB.
     *
     * The half is left for the phone's own use (updates, photos, installs). What the server already stores is added back. Half of the free space alone shrank on
     * every start as the server filled up, and deposits would be refused while space was still left.
     * Free space is the smaller of the blob directory's and the internal data directory's volume. Mail and the archive live in the database on internal storage.
     */
    private fun storageBudgetBytes(blobs: java.io.File): Long {
        return try {
            val free = minOf(
                android.os.StatFs(blobs.absolutePath).availableBytes,
                android.os.StatFs(dataDir(this).absolutePath).availableBytes
            )
            // Mail and archive count against the budget too: the DB file (and its WAL) bounds them from above.
            val db = java.io.File(dataDir(this), "typeon_server.db")
            val used = blobs.walkTopDown().filter { it.isFile }.sumOf { it.length() } +
                db.length() + java.io.File(db.path + "-wal").length()
            // At least 1: 0 means "no budget" to the native side.
            (used + free / 2).coerceAtMost(8L * 1024 * 1024 * 1024).coerceAtLeast(1L)
        } catch (e: Throwable) {
            Log.w(TAG, "Free space could not be read, default budget: ${e.message}")
            512L * 1024 * 1024
        }
    }
}
