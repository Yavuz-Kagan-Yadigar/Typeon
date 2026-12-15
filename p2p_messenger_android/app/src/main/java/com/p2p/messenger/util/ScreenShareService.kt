package com.p2p.messenger.util

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.hardware.display.DisplayManager
import android.hardware.display.VirtualDisplay
import android.media.ImageReader
import android.media.projection.MediaProjection
import android.media.projection.MediaProjectionManager
import android.os.Handler
import android.os.HandlerThread
import android.os.IBinder
import androidx.core.app.NotificationCompat
import com.p2p.messenger.R

/**
 * Minimal `mediaProjection` foreground service for Android 14+ (targetSdk
 * 35): the platform refuses screen capture unless a foreground service of
 * this type is running, so the service — not the activity — owns the whole
 * capture session:
 *  1. `startForeground` (type mediaProjection) before touching the token,
 *  2. `getMediaProjection(resultCode, data)`,
 *  3. a [VirtualDisplay] at the size the intent carries into an
 *     [ImageReader] (RGBA_8888); frames go to [CallMedia.feedScreenFrame].
 * The activity passes the permission result through the start intent and
 * learns about a system-side stop (revoked permission, another app casting,
 * display gone) through [onStopped], which it must answer by clearing the
 * call flags and restarting the camera.
 */
class ScreenShareService : Service() {

    companion object {
        private const val TAG = "ScreenShareService"
        private const val CHANNEL_ID = "screen_share"
        private const val NOTIFICATION_ID = 0x5CA11E
        const val EXTRA_RESULT_CODE = "screen_share_result_code"
        const val EXTRA_DATA = "screen_share_data"
        const val EXTRA_WIDTH = "screen_share_width"
        const val EXTRA_HEIGHT = "screen_share_height"
        const val EXTRA_DENSITY_DPI = "screen_share_density_dpi"

        /** Set by CallActivity while a share is up; called (any thread) when the system ends it. */
        @Volatile var onStopped: (() -> Unit)? = null
        @Volatile var running = false
    }

    private var thread: HandlerThread? = null
    private var handler: Handler? = null
    private var projection: MediaProjection? = null
    private var display: VirtualDisplay? = null
    private var reader: ImageReader? = null
    @Volatile private var stopping = false

    private val projectionCallback = object : MediaProjection.Callback() {
        override fun onStop() {
            Log.w(TAG, "MediaProjection stopped by the system")
            // Posted listener cleanup wants the main thread's bookkeeping.
            android.os.Handler(android.os.Looper.getMainLooper()).post { stopCapture() }
        }
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        // Every start came through startForegroundService: go foreground first, on every path.
        // A service stopped before startForeground crashes the app ("did not then call
        // Service.startForeground()"), and Android 14+ needs it before the token is used.
        try {
            startForeground(
                NOTIFICATION_ID, buildNotification(),
                ServiceInfo.FOREGROUND_SERVICE_TYPE_MEDIA_PROJECTION,
            )
        } catch (e: Exception) {
            Log.w(TAG, "Screen share foreground start refused", e)
            stopCapture(force = true)
            return START_NOT_STICKY
        }
        if (intent == null || stopping) {
            // A start on an already-stopping instance never becomes a session, but the caller has
            // already entered its sharing UI/state: run the normal stop path (forced past the
            // `stopping` guard) so `onStopped` fires exactly once for this start. The following
            // `onDestroy` -> `stopCapture()` early-returns, so it cannot fire a second time.
            stopCapture(force = true)
            return START_NOT_STICKY
        }
        if (running) {
            // Second start on a live instance: tear the previous session down in place (without
            // `onStopped`/`stopSelf`, which would cancel the replacement) before the fields
            // below are overwritten.
            releaseCapture()
            running = false
        }
        running = true
        val resultCode = intent.getIntExtra(EXTRA_RESULT_CODE, 0)
        @Suppress("DEPRECATION")
        val data = intent.getParcelableExtra<Intent>(EXTRA_DATA)
        val width = intent.getIntExtra(EXTRA_WIDTH, 0)
        val height = intent.getIntExtra(EXTRA_HEIGHT, 0)
        val densityDpi = intent.getIntExtra(EXTRA_DENSITY_DPI, 0)
        if (data == null || width <= 0 || height <= 0 || densityDpi <= 0) {
            Log.w(TAG, "Screen share start without a usable token/size; stopping")
            stopCapture()
            return START_NOT_STICKY
        }
        val worker = HandlerThread("screen-share").also { it.start() }
        thread = worker
        val h = Handler(worker.looper)
        handler = h
        try {
            val mpm = getSystemService(Context.MEDIA_PROJECTION_SERVICE) as MediaProjectionManager
            val proj = mpm.getMediaProjection(resultCode, data)
            projection = proj
            proj.registerCallback(projectionCallback, h)
            val imageReader = ImageReader.newInstance(width, height, android.graphics.PixelFormat.RGBA_8888, 3)
            reader = imageReader
            imageReader.setOnImageAvailableListener({ r ->
                val image = try { r.acquireLatestImage() } catch (e: Exception) { null }
                if (image != null) {
                    try { CallMedia.feedScreenFrame(image) } catch (e: Exception) {
                        Log.w(TAG, "Screen frame conversion failed", e)
                    } finally { image.close() }
                }
            }, h)
            display = proj.createVirtualDisplay(
                "typeon-screen-share", width, height, densityDpi,
                DisplayManager.VIRTUAL_DISPLAY_FLAG_AUTO_MIRROR, imageReader.surface, null, h,
            )
        } catch (e: Exception) {
            Log.w(TAG, "Screen capture setup failed", e)
            stopCapture()
        }
        return START_NOT_STICKY
    }

    private fun buildNotification() =
        NotificationCompat.Builder(this, CHANNEL_ID).apply {
            val nm = getSystemService(NotificationManager::class.java)
            nm.createNotificationChannel(
                NotificationChannel(CHANNEL_ID, getString(R.string.app_name), NotificationManager.IMPORTANCE_LOW)
            )
            setSmallIcon(R.drawable.ic_notification)
            setContentTitle(getString(R.string.app_name))
            setContentText(getString(R.string.feature_screen_share_notification))
            setOngoing(true)
            setSilent(true)
        }.build()

    /** Releases the capture session's resources and clears its fields, without stopping the
     *  service or notifying [onStopped]. Shared by [stopCapture] and by a superseding start. */
    private fun releaseCapture() {
        try { display?.release() } catch (_: Exception) {}
        display = null
        try { reader?.close() } catch (_: Exception) {}
        reader = null
        try { projection?.unregisterCallback(projectionCallback) } catch (_: Exception) {}
        try { projection?.stop() } catch (_: Exception) {}
        projection = null
        thread?.quitSafely()
        thread = null
        handler = null
    }

    /** Idempotent: the button, the projection callback and onDestroy all land here. [force] runs
     *  the cleanup (and the single [onStopped]) even when already [stopping], for a start that
     *  arrived on a stopping instance and so never became a session. */
    private fun stopCapture(force: Boolean = false) {
        if (stopping && !force) return
        stopping = true
        running = false
        releaseCapture()
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
        onStopped?.invoke()
    }

    override fun onDestroy() {
        stopCapture()
        super.onDestroy()
    }
}
