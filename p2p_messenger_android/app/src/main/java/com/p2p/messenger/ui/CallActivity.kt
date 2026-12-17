package com.p2p.messenger.ui

import android.Manifest
import android.app.Activity
import android.media.projection.MediaProjectionManager
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.PictureInPictureParams
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.res.Configuration
import android.graphics.Color
import android.graphics.SurfaceTexture
import android.media.AudioAttributes
import android.media.AudioDeviceInfo
import android.media.AudioFocusRequest
import android.media.AudioManager
import android.media.RingtoneManager
import android.media.ToneGenerator
import android.os.Bundle
import android.os.Handler
import android.os.PowerManager
import android.os.VibrationEffect
import android.os.Vibrator
import android.os.VibratorManager
import android.os.Looper
import com.p2p.messenger.util.Log
import android.util.Rational
import android.util.Size
import android.view.Gravity
import android.view.Surface
import android.view.TextureView
import android.view.View
import android.view.ViewGroup
import android.view.WindowManager
import android.widget.Button
import android.widget.FrameLayout
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.SeekBar
import android.widget.TextView
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.camera.core.CameraSelector
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.Preview
import androidx.camera.core.resolutionselector.AspectRatioStrategy
import androidx.camera.core.resolutionselector.ResolutionSelector
import androidx.camera.core.resolutionselector.ResolutionStrategy
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import androidx.core.app.ActivityCompat
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat
import com.p2p.messenger.P2PLib
import com.p2p.messenger.R
import com.p2p.messenger.service.P2PService
import com.p2p.messenger.util.CallMedia
import com.p2p.messenger.util.ScreenShareService
import org.json.JSONObject
import java.util.concurrent.Executors

/**
 * The one call screen: outgoing ring, incoming ring, in call — 1:1 and group,
 * voice and video. All call state lives in Rust (`call.rs`); this screen polls
 * `P2PLib.callState()` (twice a second in a call, plus `call_state` events) and renders it, so there is no second
 * state machine here to drift out of sync.
 */
class CallActivity : AppCompatActivity() {

    companion object {
        /** Corner radius of a participant tile and of its speaking frame. */
        private const val TILE_RADIUS_DP = 16f
        /** Microphones worth offering (not FM tuner, telephony, remote submix...). */
        private val MIC_TYPES = setOf(
            AudioDeviceInfo.TYPE_BUILTIN_MIC, AudioDeviceInfo.TYPE_WIRED_HEADSET, AudioDeviceInfo.TYPE_BLUETOOTH_SCO,
            AudioDeviceInfo.TYPE_USB_DEVICE, AudioDeviceInfo.TYPE_USB_HEADSET, 26 /* TYPE_BLE_HEADSET, API 31 */
        )
        /** The call screen is in picture-in-picture: `P2PApplication` does
         *  not count it as a visible screen for the background lock. */
        @Volatile var inPip = false

        private const val TAG = "CallActivity"
        const val EXTRA_PEER = "call_peer"
        const val EXTRA_GROUP = "call_group"
        const val EXTRA_VIDEO = "call_video"
        private const val CHANNEL_ID = "calls"
        const val NOTIFICATION_ID = 0x0CA11
        private const val REQ_PERMS = 41
        private const val ACTION_PIP_MUTE = "com.p2p.messenger.CALL_PIP_MUTE"

        /** From a chat screen: ring [peer] (1:1) or every member of [groupId]. */
        fun startOutgoing(context: Context, peer: String?, groupId: String?, video: Boolean) {
            // The platform Opus encoder arrived with Android 10: below it the
            // call connected with no outgoing audio and no error.
            if (android.os.Build.VERSION.SDK_INT < 29) {
                Toast.makeText(context, R.string.call_needs_android10, Toast.LENGTH_LONG).show()
                return
            }
            context.startActivity(Intent(context, CallActivity::class.java).apply {
                putExtra(EXTRA_PEER, peer)
                putExtra(EXTRA_GROUP, groupId)
                putExtra(EXTRA_VIDEO, video)
            })
        }

        /** From P2PService on an incoming Invite: a full-screen call notification
         *  (the only way to surface an activity from the background), plus a
         *  direct start that works when the app is in the foreground. */
        fun ring(context: Context, name: String, video: Boolean) {
            // Same limit as `startOutgoing`: an accepted call sent no audio.
            if (android.os.Build.VERSION.SDK_INT < 29) {
                Thread { try { P2PLib.endCall() } catch (e: Throwable) { } }.start()
                return
            }
            val intent = Intent(context, CallActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            val pending = PendingIntent.getActivity(
                context, 0, intent, PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
            )
            val nm = context.getSystemService(NotificationManager::class.java)
            nm.createNotificationChannel(
                NotificationChannel(CHANNEL_ID, context.getString(R.string.call_channel_name), NotificationManager.IMPORTANCE_HIGH)
            )
            val text = context.getString(if (video) R.string.call_incoming_video else R.string.call_incoming_voice)
            // Lock screen: no caller name (same as message notifications).
            val publicVersion = NotificationCompat.Builder(context, CHANNEL_ID)
                .setSmallIcon(R.drawable.ic_notification)
                .setContentTitle(context.getString(R.string.app_name))
                .setContentText(text)
                .build()
            val n = NotificationCompat.Builder(context, CHANNEL_ID)
                .setSmallIcon(R.drawable.ic_notification)
                .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
                .setPublicVersion(publicVersion)
                .setContentTitle(context.getString(R.string.app_name))
                .setContentText(text)
                .setCategory(NotificationCompat.CATEGORY_CALL)
                .setPriority(NotificationCompat.PRIORITY_MAX)
                .setOngoing(true)
                .setTimeoutAfter(45_000)
                .setContentIntent(pending)
                .setFullScreenIntent(pending, true)
                .build()
            try { nm.notify(NOTIFICATION_ID, n) } catch (e: SecurityException) { Log.w(TAG, "No notification permission") }
            try { context.startActivity(intent) } catch (e: Exception) { Log.w(TAG, "Background start blocked, notification only") }
        }

        fun cancelRing(context: Context) {
            context.getSystemService(NotificationManager::class.java).cancel(NOTIFICATION_ID)
        }
    }

    private val ui = Handler(Looper.getMainLooper())
    /** Discards after shutdown: `poll()` can re-arm itself from a task that
     *  was still in flight when `onDestroy` shut the executor down — a plain
     *  `AbortPolicy` threw RejectedExecutionException on the UI thread
     *  (same deliberate pattern as WhiteboardPanel's `DiscardPolicy`). */
    private val io = java.util.concurrent.ThreadPoolExecutor(
        1, 1, 0L, java.util.concurrent.TimeUnit.MILLISECONDS,
        java.util.concurrent.LinkedBlockingQueue(), java.util.concurrent.ThreadPoolExecutor.DiscardPolicy()
    )
    /** Avatar scans (a whole listContacts() dump) must not queue ahead of call signalling/hang-up on `io`. */
    private val avatarIo = java.util.concurrent.ThreadPoolExecutor(
        1, 1, 0L, java.util.concurrent.TimeUnit.MILLISECONDS,
        java.util.concurrent.LinkedBlockingQueue(), java.util.concurrent.ThreadPoolExecutor.DiscardPolicy()
    )
    private lateinit var txtName: TextView
    private lateinit var txtStatus: TextView
    private lateinit var grid: LinearLayout
    private lateinit var header: View
    private lateinit var bar: View
    private lateinit var selfView: PreviewView
    private lateinit var btnAccept: Button
    private lateinit var btnHangup: Button
    /** Ringing in: answer/decline sliders and the invited participants. */
    private lateinit var incomingPanel: View
    private lateinit var incomingList: TextView
    /** Mute halves of the microphone / output pills (their parent is the pill). */
    private lateinit var micIcon: ImageView
    private lateinit var spkIcon: ImageView
    private lateinit var micName: TextView
    private lateinit var micState: TextView
    private lateinit var spkName: TextView
    private lateinit var spkState: TextView
    private lateinit var camIcon: ImageView
    private lateinit var camName: TextView
    private lateinit var camState: TextView
    /** Camera picked on the call screen; front camera until the user picks another. */
    private var cameraSelector: CameraSelector = CameraSelector.DEFAULT_FRONT_CAMERA
    private var cameraLabel = ""
    private lateinit var btnPip: Button
    private lateinit var btnScreenShare: Button
    private lateinit var btnMuteAll: Button
    /** True while this device's screen capture feeds the encoder (see ScreenShareService). */
    private var screenSharingUi = false
    /** Last call_state fields kept for the mute-all seam. */
    private var currentCallId = ""
    private var mutedAllActive = false

    /** Saw a non-idle state at least once — only then does "idle" mean "ended". */
    private var callSeen = false
    private val createdAt = android.os.SystemClock.elapsedRealtime()
    private var starting = false
    private var finishingAt = 0L
    private var mediaRunning = false
    private var video = false
    private var state = "idle"
    private var ringtone: android.media.Ringtone? = null
    private var vibrator: Vibrator? = null
    private var focusRequest: AudioFocusRequest? = null
    /** The mic was muted by a transient audio-focus loss (see startMedia): restore it on GAIN. */
    @Volatile private var mutedByFocusLoss = false
    /** Keeps the screen off (and untouchable) while a voice call is held to the ear. */
    private var proximityLock: PowerManager.WakeLock? = null
    /** Camera permission was refused on a video call: the call runs audio-only. */
    private var cameraDenied = false
    private var ringback: ToneGenerator? = null
    private var cameraProvider: ProcessCameraProvider? = null
    private var imageAnalysis: ImageAnalysis? = null
    private val analysisExecutor = Executors.newSingleThreadExecutor()
    /** slot -> tile */
    private val tiles = HashMap<Int, Tile>()
    /** phase/participant changes arrive as `call_state` events (same
     *  JSON as `callState()`); the poll below only keeps the timer and media
     *  stats moving. */
    private val keepPollFast: (String) -> Unit = { msg ->
        if (msg.contains("call_state")) {
            val json = try { JSONObject(msg) } catch (e: Exception) { null }
            if (json != null && json.optString("type") == "call_state") ui.post { if (!isDestroyed && !isFinishing) render(json) }
        }
    }

    private class Tile(val root: FrameLayout, val label: TextView, var texture: TextureView?) {
        var mutedShown = false
        var avatar: ImageView? = null
        var peer = ""
        var framed = false
        var lockedShown = false
        var videoW = 0
        var videoH = 0
    }

    /** The ring opened this screen while the app was in the background: when
     *  the call ends, go back to what the user was doing, not to the app's
     *  password prompt (the task's own screens are still locked). */
    private var cameFromBackground = false

    override fun finish() {
        if (cameFromBackground) moveTaskToBack(true)
        super.finish()
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        cameFromBackground = !com.p2p.messenger.service.P2PService.appVisible
        window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        supportActionBar?.hide()
        setContentView(buildLayout())
        video = intent.getBooleanExtra(EXTRA_VIDEO, false)
        if (savedInstanceState == null) beginFromIntent()
        // Keeps the service poll loop at its fast rate for signalling/link
        // upkeep. For the whole life of the screen, not onStart..onStop: a
        // call with the screen off or behind another app dropped into power
        // save.
        androidx.core.content.ContextCompat.registerReceiver(
            this, pipMuteReceiver, android.content.IntentFilter(ACTION_PIP_MUTE), androidx.core.content.ContextCompat.RECEIVER_NOT_EXPORTED
        )
        P2PService.addMessageListener(keepPollFast)
        poll()
    }

    /** Places the call the intent names (outgoing start); a ring intent has no extras. */
    private fun beginFromIntent() {
        val peer = intent.getStringExtra(EXTRA_PEER)
        val group = intent.getStringExtra(EXTRA_GROUP)
        if (peer == null && group == null) return
        starting = true
        cameraDenied = false
        txtStatus.setText(R.string.call_calling)
        if (hasPermissions(video)) placeCall(peer, group) else requestPermissions(video)
    }

    /** singleTask: a call placed while an old (ended) screen still exists lands here. */
    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        if (state != "idle" || starting) return
        if (intent.getStringExtra(EXTRA_PEER) == null && intent.getStringExtra(EXTRA_GROUP) == null) return
        video = intent.getBooleanExtra(EXTRA_VIDEO, false)
        callSeen = false
        finishingAt = 0L
        beginFromIntent()
    }

    override fun onDestroy() {
        Companion.inPip = false
        ScreenShareService.onStopped = null
        P2PService.removeMessageListener(keepPollFast)
        unregisterReceiver(pipMuteReceiver)
        ui.removeCallbacksAndMessages(null)
        stopTones()
        stopMedia()
        // Leaving the screen any other way than Hang up must not leave a
        // zombie call ringing or holding the mic on the other side.
        if (isFinishing && state != "idle") io.execute { P2PLib.endCall() }
        io.shutdown()
        avatarIo.shutdown()
        analysisExecutor.shutdown()
        super.onDestroy()
    }

    @Deprecated("Back would leave a call running with no screen; use Hang up.")
    override fun onBackPressed() {
        if (!enterPip()) moveTaskToBack(true)
    }

    override fun onUserLeaveHint() {
        super.onUserLeaveHint()
        enterPip()
    }

    /** Shrinks the call into the system's draggable picture-in-picture window.
     *  Not while ringing in: Accept has to stay reachable. */
    private fun enterPip(): Boolean {
        if (state != "active" && state != "outgoing") return false
        if (!packageManager.hasSystemFeature(PackageManager.FEATURE_PICTURE_IN_PICTURE)) return false
        val ratio = if (video) Rational(3, 4) else Rational(16, 9)
        return try {
            enterPictureInPictureMode(pipParams(ratio))
        } catch (e: IllegalStateException) {
            false
        }
    }

    private fun pipParams(ratio: Rational = if (video) Rational(3, 4) else Rational(16, 9)): PictureInPictureParams {
        val muted = CallMedia.muted
        val pi = PendingIntent.getBroadcast(
            this, 0, Intent(ACTION_PIP_MUTE).setPackage(packageName), PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val title = getString(if (muted) R.string.call_unmute else R.string.call_mute)
        val action = android.app.RemoteAction(
            android.graphics.drawable.Icon.createWithResource(this, if (muted) R.drawable.ic_mic_off else R.drawable.ic_mic), title, title, pi
        )
        return PictureInPictureParams.Builder().setAspectRatio(ratio).setActions(listOf(action)).build()
    }

    private fun toggleMute() {
        // Host mute-all (call_state muted_all) wins: the local mic stays muted while it
        // is on, even if the user taps unmute here or in PiP.
        if (mutedAllActive) {
            CallMedia.muted = true
            refreshAudioIcons()
            if (isInPictureInPictureMode) setPictureInPictureParams(pipParams())
            return
        }
        CallMedia.muted = !CallMedia.muted
        refreshAudioIcons()
        if (isInPictureInPictureMode) setPictureInPictureParams(pipParams())
    }

    private fun callMuteAllJni(callId: String) {
        if (callId.isEmpty()) return
        try { P2PLib.callMuteAll(callId) } catch (e: Throwable) { }
    }

    /** The system screen-capture permission dialog (`createScreenCaptureIntent`). */
    private val screenShareLauncher = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
        val data = result.data
        if (result.resultCode == Activity.RESULT_OK && data != null) {
            startScreenShare(result.resultCode, data)
        } else {
            Toast.makeText(this, R.string.feature_screen_share_denied, Toast.LENGTH_LONG).show()
        }
    }

    /** Capture size: the encoder's current input when it exists (switching
     *  source then needs no codec restart), else the display scaled to a
     *  640 px long edge. Always even (the encoder and the I420 conversion
     *  need it); a later rotation keeps this fixed size. */
    private fun screenCaptureSize(enc: CallMedia.VideoEncoder?): Pair<Int, Int> {
        val ew = enc?.frameWidth ?: 0
        val eh = enc?.frameHeight ?: 0
        if (ew >= 16 && eh >= 16) return (ew - ew % 2) to (eh - eh % 2)
        val dm = resources.displayMetrics
        var w = dm.widthPixels
        var h = dm.heightPixels
        val scale = 640f / maxOf(w, h)
        if (scale < 1f) { w = (w * scale).toInt(); h = (h * scale).toInt() }
        return maxOf(16, w - w % 2) to maxOf(16, h - h % 2)
    }

    private fun startScreenShare(resultCode: Int, data: Intent) {
        if (!mediaRunning || !video || screenSharingUi) return
        val enc = CallMedia.videoEncoder
        val (w, h) = screenCaptureSize(enc)
        // The camera stops while sharing; the encoder stays enabled and is
        // fed by ScreenShareService instead (same encode path as the camera).
        cameraProvider?.unbindAll()
        selfView.visibility = View.GONE
        if (enc != null && !enc.enabled) {
            enc.enabled = true
            if (::camIcon.isInitialized) refreshCamera()
        }
        screenSharingUi = true
        CallMedia.screenSharing = true
        ScreenShareService.onStopped = {
            ui.post { if (screenSharingUi && !isDestroyed && !isFinishing) stopScreenShare() }
        }
        val intent = Intent(this, ScreenShareService::class.java).apply {
            putExtra(ScreenShareService.EXTRA_RESULT_CODE, resultCode)
            putExtra(ScreenShareService.EXTRA_DATA, data)
            putExtra(ScreenShareService.EXTRA_WIDTH, w)
            putExtra(ScreenShareService.EXTRA_HEIGHT, h)
            putExtra(ScreenShareService.EXTRA_DENSITY_DPI, resources.displayMetrics.densityDpi)
        }
        try {
            ContextCompat.startForegroundService(this, intent)
        } catch (e: Exception) {
            Log.w(TAG, "Screen share service start failed", e)
            stopScreenShare(restoreCamera = true)
            Toast.makeText(this, R.string.feature_screen_share_denied, Toast.LENGTH_LONG).show()
            return
        }
        io.execute { try { P2PLib.callSetScreenShare(true) } catch (e: Throwable) { } }
        if (::btnScreenShare.isInitialized) btnScreenShare.setText(R.string.feature_stop_share)
    }

    /** Stops the capture (if any), clears the core flag with `callSetScreenShare(false)`
     *  and restores the camera unless [restoreCamera] is false (the camera-off
     *  toggle and call teardown pass false: they handle the camera themselves). */
    private fun stopScreenShare(restoreCamera: Boolean = true) {
        if (!screenSharingUi && !CallMedia.screenSharing) return
        screenSharingUi = false
        CallMedia.screenSharing = false
        try { stopService(Intent(this, ScreenShareService::class.java)) } catch (e: Exception) { }
        io.execute { try { P2PLib.callSetScreenShare(false) } catch (e: Throwable) { } }
        if (::btnScreenShare.isInitialized) btnScreenShare.setText(R.string.feature_share_screen)
        if (restoreCamera && mediaRunning && video && hasPermissions(true)) startCamera()
        if (::camIcon.isInitialized) refreshCamera()
    }

    private val pipMuteReceiver = object : android.content.BroadcastReceiver() {
        override fun onReceive(c: Context, i: Intent) { toggleMute() }
    }

    override fun onPictureInPictureModeChanged(inPip: Boolean, newConfig: Configuration) {
        super.onPictureInPictureModeChanged(inPip, newConfig)
        // The call screen stays started in PiP, so the app never counts as
        // backgrounded and never locked. A screen of this app that starts
        // right after (PiP by Back) clears the mark again in `guard`.
        if (inPip) com.p2p.messenger.util.AppLock.lock()
        Companion.inPip = inPip
        val dp = resources.displayMetrics.density
        header.visibility = if (inPip) View.GONE else View.VISIBLE
        bar.visibility = if (inPip) View.GONE else View.VISIBLE
        selfView.visibility = if (!inPip && cameraProvider != null && CallMedia.videoEncoder?.enabled == true) View.VISIBLE else View.GONE
        (grid.layoutParams as FrameLayout.LayoutParams).apply {
            topMargin = if (inPip) 0 else (96 * dp).toInt()
            bottomMargin = if (inPip) 0 else (88 * dp).toInt()
        }
        grid.requestLayout()
    }

    /** The manifest keeps this screen alive across a rotation, so the use
     *  case kept the rotation it was bound with and the other side saw the
     *  picture sideways after the sender turned the phone. */
    override fun onConfigurationChanged(newConfig: Configuration) {
        super.onConfigurationChanged(newConfig)
        @Suppress("DEPRECATION")
        imageAnalysis?.targetRotation = windowManager.defaultDisplay.rotation
    }

    // ---------------------------------------------------------------- actions

    private fun placeCall(peer: String?, group: String?) {
        io.execute {
            val r = if (group != null) P2PLib.startGroupCall(group, video) else P2PLib.startCall(peer ?: "", video)
            ui.post {
                starting = false
                if (r.startsWith("Error")) {
                    Toast.makeText(this, com.p2p.messenger.util.coreErrorText(this, r), Toast.LENGTH_LONG).show()
                    finish()
                }
            }
        }
    }

    private fun accept() {
        if (!hasPermissions(video)) { requestPermissions(video); return }
        btnAccept.isEnabled = false
        // A refused accept must leave the button usable: the call still rings.
        io.execute { if (!P2PLib.acceptCall()) ui.post { btnAccept.isEnabled = true } }
    }

    private fun hangup() {
        io.execute { P2PLib.endCall() }
        state = "idle"
        stopMedia()
        finish()
    }

    private fun hasPermissions(video: Boolean): Boolean =
        perms(video).all { ContextCompat.checkSelfPermission(this, it) == PackageManager.PERMISSION_GRANTED }

    private fun perms(video: Boolean) =
        if (video) arrayOf(Manifest.permission.RECORD_AUDIO, Manifest.permission.CAMERA) else arrayOf(Manifest.permission.RECORD_AUDIO)

    private fun requestPermissions(video: Boolean) =
        ActivityCompat.requestPermissions(this, perms(video), REQ_PERMS)

    override fun onRequestPermissionsResult(requestCode: Int, permissions: Array<out String>, grantResults: IntArray) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        if (requestCode != REQ_PERMS) return
        if (grantResults.isEmpty() || grantResults[0] != PackageManager.PERMISSION_GRANTED) {
            Toast.makeText(this, R.string.call_permission_needed, Toast.LENGTH_LONG).show()
            if (starting) finish()
            return
        }
        // Camera may be denied on a video call: continue audio-only.
        if (grantResults.size > 1 && grantResults[1] != PackageManager.PERMISSION_GRANTED) { video = false; cameraDenied = true }
        if (starting) placeCall(intent.getStringExtra(EXTRA_PEER), intent.getStringExtra(EXTRA_GROUP))
        else if (state == "incoming") accept()
        // Granted while the call was already active: media never started.
        else if (state == "active") startMedia()
    }

    // ---------------------------------------------------------------- state

    private fun poll() {
        io.execute {
            val json = try { JSONObject(P2PLib.callState()) } catch (e: Exception) { null }
            ui.post {
                if (isDestroyed) return@post
                if (json != null && !isFinishing) render(json)
                // After the answer, not on a fixed clock: with the core lock
                // busy the queries piled up behind each other.
                // Timer/media stats need 2 Hz in a call; otherwise the
                // `call_state` event drives the screen, this is a fallback.
                ui.postDelayed(::poll, if (state == "active") 500 else 5000)
            }
        }
    }

    private fun render(s: JSONObject) {
        val newState = s.optString("state", "idle")
        if (newState != "idle") {
            callSeen = true
            if (!mediaRunning && !starting) video = s.optBoolean("video", video) && !cameraDenied
        }
        if (newState != state) onStateChanged(state, newState, s)
        state = newState
        if (newState == "idle") {
            // Opened from a ring that already ended (timeout, caller hung up).
            if (!callSeen && !starting && android.os.SystemClock.elapsedRealtime() - createdAt > 2000) finish()
            return
        }

        // Mute-all seam from call_state (all keys optional).
        s.optString("call_id").takeIf { it.isNotEmpty() }?.let { currentCallId = it }
        mutedAllActive = s.has("muted_all") && s.optBoolean("muted_all", false)
        if (mutedAllActive && newState == "active" && !CallMedia.muted) {
            CallMedia.muted = true
            refreshAudioIcons()
        }
        // Over the lock screen the caller stays hidden, same as the ring notification.
        txtName.text = if (keyguardLocked()) getString(R.string.app_name) else s.optString("name")
        val participants = s.optJSONArray("participants")
        when (newState) {
            "outgoing" -> txtStatus.setText(R.string.call_calling)
            "incoming" -> txtStatus.setText(if (video) R.string.call_incoming_video else R.string.call_incoming_voice)
            "active" -> {
                val secs = (s.optLong("now") - s.optLong("connected_at")).coerceAtLeast(0) / 1000
                val media = s.optJSONObject("media")
                val path = when {
                    media == null -> ""
                    media.optInt("direct_links") > 0 && media.optLong("via_direct") > 0 -> getString(R.string.call_via_p2p)
                    media.optInt("relay_links") > 0 -> getString(R.string.call_via_server)
                    else -> getString(R.string.call_connecting)
                }
                val audio = (if (CallMedia.audioPlaybackFailing()) " · " + getString(R.string.call_audio_failing) else "") +
                    (if (CallMedia.captureFailing) " · " + getString(R.string.call_mic_failing) else "")
                txtStatus.text = String.format("%02d:%02d · %s", secs / 60, secs % 60, path) + audio
            }
        }
        val ringing = newState == "incoming"
        incomingPanel.visibility = if (ringing) View.VISIBLE else View.GONE
        btnHangup.visibility = if (ringing) View.GONE else View.VISIBLE
        if (ringing && participants != null) {
            val locked = keyguardLocked()
            incomingList.text = (0 until participants.length()).joinToString("\n") { i ->
                val p = participants.getJSONObject(i)
                val n = if (locked) getString(R.string.app_name) else p.optString("name")
                if (p.optBoolean("joined")) getString(R.string.call_participant_in_call, n) else n
            }
            incomingList.visibility = if (locked || participants.length() == 0) View.GONE else View.VISIBLE
        }
        val inCall = newState == "active"
        (micIcon.parent as View).visibility = if (inCall) View.VISIBLE else View.GONE
        (spkIcon.parent as View).visibility = if (inCall) View.VISIBLE else View.GONE
        (camIcon.parent as View).visibility = if (inCall && video) View.VISIBLE else View.GONE
        // The encoder is created by the call start, after the pill was built.
        if (inCall && video) refreshCamera()
        btnPip.visibility = if (inCall || newState == "outgoing") View.VISIBLE else View.GONE
        btnScreenShare.visibility = if (inCall && video) View.VISIBLE else View.GONE
        // Mute-all is a host control (call_state host_is_me); the label follows muted_all.
        if (::btnMuteAll.isInitialized) {
            btnMuteAll.visibility = if (inCall && !s.optString("group_id").isNullOrEmpty() && s.optBoolean("host_is_me", false)) View.VISIBLE else View.GONE
            btnMuteAll.setText(if (mutedAllActive) R.string.feature_unmute_all else R.string.feature_mute_all)
        }
        if (inCall && participants != null) { syncTiles(participants); applyFocus(); frameTiles() }
    }

    private fun keyguardLocked(): Boolean =
        (getSystemService(Context.KEYGUARD_SERVICE) as? android.app.KeyguardManager)?.isKeyguardLocked == true

    private fun onStateChanged(old: String, new: String, s: JSONObject) {
        stopTones()
        if (new != "idle") finishingAt = 0L
        when (new) {
            "incoming" -> {
                try {
                    val ringUri = com.p2p.messenger.util.ChatListPrefs.ringtoneUri(this, s.optString("peer_identity"))
                        ?: RingtoneManager.getDefaultUri(RingtoneManager.TYPE_RINGTONE)
                    ringtone = RingtoneManager.getRingtone(this, ringUri)?.also {
                        it.isLooping = true
                        it.play()
                    }
                } catch (e: Exception) { }
                // Vibrate too (the ringtone is silent in vibrate mode), unless the phone is on silent.
                try {
                    if (getSystemService(AudioManager::class.java).ringerMode != AudioManager.RINGER_MODE_SILENT) {
                        val v = if (android.os.Build.VERSION.SDK_INT >= 31) getSystemService(VibratorManager::class.java).defaultVibrator
                        else getSystemService(Vibrator::class.java)
                        // A ringtone usage: without one the system drops it as UNKNOWN ("ignored_for_settings").
                        val pattern = VibrationEffect.createWaveform(longArrayOf(0, 800, 800), 0)
                        if (android.os.Build.VERSION.SDK_INT >= 33) {
                            v.vibrate(pattern, android.os.VibrationAttributes.createForUsage(android.os.VibrationAttributes.USAGE_RINGTONE))
                        } else {
                            @Suppress("DEPRECATION")
                            v.vibrate(pattern, AudioAttributes.Builder().setUsage(AudioAttributes.USAGE_NOTIFICATION_RINGTONE).build())
                        }
                        vibrator = v
                    }
                } catch (e: Exception) { }
            }
            "outgoing" -> {
                try { ringback = ToneGenerator(AudioManager.STREAM_VOICE_CALL, 70).also { it.startTone(ToneGenerator.TONE_SUP_RINGTONE) } } catch (e: Exception) { }
            }
            "active" -> {
                cancelRing(this)
                startMedia()
            }
            "idle" -> {
                cancelRing(this)
                stopMedia()
                if (!callSeen && starting) return // our own call not created yet
                if (finishingAt == 0L) {
                    finishingAt = System.currentTimeMillis()
                    txtStatus.setText(
                        when (s.optString("reason")) {
                            "rejected" -> R.string.call_rejected
                            "busy" -> R.string.call_busy
                            "no_answer" -> R.string.call_no_answer
                            "missed" -> R.string.call_missed
                            else -> R.string.call_ended
                        }
                    )
                    incomingPanel.visibility = View.GONE
                    // Not if another call arrived on this screen meanwhile.
                    ui.postDelayed({ if (state == "idle" && !starting) finish() }, 1500)
                }
            }
        }
        if (old == "incoming" && new != "incoming") cancelRing(this)
    }

    private fun stopTones() {
        try { ringtone?.stop() } catch (e: Exception) { }
        ringtone = null
        try { vibrator?.cancel() } catch (e: Exception) { }
        vibrator = null
        try { ringback?.stopTone(); ringback?.release() } catch (e: Exception) { }
        ringback = null
    }

    // ---------------------------------------------------------------- media

    private fun startMedia() {
        if (mediaRunning) return
        if (!hasPermissions(false)) { requestPermissions(video); return }
        mediaRunning = true
        P2PService.setCallActive(this, true)
        val am = getSystemService(AudioManager::class.java)
        // Other apps' music must pause for the call.
        try {
            val req = AudioFocusRequest.Builder(AudioManager.AUDIOFOCUS_GAIN_TRANSIENT)
                .setAudioAttributes(
                    AudioAttributes.Builder()
                        .setUsage(AudioAttributes.USAGE_VOICE_COMMUNICATION)
                        .setContentType(AudioAttributes.CONTENT_TYPE_SPEECH)
                        .build()
                )
                .setOnAudioFocusChangeListener { change ->
                    when (change) {
                        AudioManager.AUDIOFOCUS_LOSS -> {
                            // Another call app took focus for good: do not keep capturing the
                            // microphone in the background. End the call (the poll finishes the UI).
                            io.execute { try { P2PLib.endCall() } catch (e: Exception) { } }
                        }
                        AudioManager.AUDIOFOCUS_LOSS_TRANSIENT, AudioManager.AUDIOFOCUS_LOSS_TRANSIENT_CAN_DUCK -> {
                            // Transient loss: mute our mic until focus returns (restored below).
                            if (!CallMedia.muted) {
                                mutedByFocusLoss = true
                                CallMedia.muted = true
                                refreshAudioIcons()
                            }
                        }
                        AudioManager.AUDIOFOCUS_GAIN -> {
                            if (mutedByFocusLoss) {
                                mutedByFocusLoss = false
                                CallMedia.muted = false
                                refreshAudioIcons()
                            }
                        }
                    }
                }
                .build()
            am.requestAudioFocus(req)
            focusRequest = req
        } catch (e: Exception) { Log.w(TAG, "Audio focus request failed", e) }
        // Voice call at the ear: the screen goes off while the phone is near the face.
        if (!video) {
            try {
                val pm = getSystemService(PowerManager::class.java)
                if (pm.isWakeLockLevelSupported(PowerManager.PROXIMITY_SCREEN_OFF_WAKE_LOCK)) {
                    proximityLock = pm.newWakeLock(PowerManager.PROXIMITY_SCREEN_OFF_WAKE_LOCK, "Typeon:callProximity").apply {
                        setReferenceCounted(false)
                        // No timeout: a 4 h timeout silently expired mid-call and the screen
                        // stopped turning off at the ear. Released in stopMedia (onDestroy too).
                        acquire()
                    }
                }
            } catch (e: Exception) { Log.w(TAG, "Proximity lock failed", e) }
        }
        am.mode = AudioManager.MODE_IN_COMMUNICATION
        @Suppress("DEPRECATION")
        am.isSpeakerphoneOn = video
        CallMedia.start(video && hasPermissions(true))
        refreshAudioIcons()
        if (video && hasPermissions(true)) startCamera()
    }

    private fun stopMedia() {
        if (!mediaRunning) return
        stopScreenShare(restoreCamera = false)
        mediaRunning = false
        P2PService.setCallActive(this, false)
        cameraProvider?.unbindAll()
        cameraProvider = null
        selfView.visibility = View.GONE
        CallMedia.stop()
        tiles.clear()
        grid.removeAllViews()
        val am = getSystemService(AudioManager::class.java)
        try { if (proximityLock?.isHeld == true) proximityLock?.release() } catch (e: Exception) { }
        proximityLock = null
        if (mutedByFocusLoss) { mutedByFocusLoss = false; CallMedia.muted = false }
        focusRequest?.let { try { am.abandonAudioFocusRequest(it) } catch (e: Exception) { } }
        focusRequest = null
        @Suppress("DEPRECATION")
        am.isSpeakerphoneOn = false
        if (android.os.Build.VERSION.SDK_INT >= 31) am.clearCommunicationDevice()
        am.mode = AudioManager.MODE_NORMAL
    }

    private fun startCamera() {
        selfView.visibility = if (isInPictureInPictureMode) View.GONE else View.VISIBLE
        val future = ProcessCameraProvider.getInstance(this)
        future.addListener({
            if (!mediaRunning) return@addListener
            val provider = try { future.get() } catch (e: Exception) { return@addListener }
            val selector = ResolutionSelector.Builder()
                .setAspectRatioStrategy(AspectRatioStrategy.RATIO_4_3_FALLBACK_AUTO_STRATEGY)
                .setResolutionStrategy(ResolutionStrategy(Size(640, 480), ResolutionStrategy.FALLBACK_RULE_CLOSEST_LOWER_THEN_HIGHER))
                .build()
            val preview = Preview.Builder().setResolutionSelector(selector).build().also {
                it.setSurfaceProvider(selfView.surfaceProvider)
            }
            val analysis = ImageAnalysis.Builder()
                .setResolutionSelector(selector)
                .setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST)
                .setOutputImageFormat(ImageAnalysis.OUTPUT_IMAGE_FORMAT_YUV_420_888)
                .build()
            imageAnalysis = analysis
            analysis.setAnalyzer(analysisExecutor) { image ->
                try { CallMedia.videoEncoder?.encode(image) } catch (e: Exception) {
                    Log.w(TAG, "Video encode failed", e)
                } finally { image.close() }
            }
            try {
                provider.unbindAll()
                provider.bindToLifecycle(this, cameraSelector, preview, analysis)
                cameraProvider = provider
            } catch (e: Exception) {
                Log.w(TAG, "Camera bind failed", e)
                selfView.visibility = View.GONE
            }
        }, ContextCompat.getMainExecutor(this))
    }

    /** One tile per joined participant; a TextureView in it on video calls. */
    private fun syncTiles(participants: org.json.JSONArray) {
        val live = HashMap<Int, JSONObject>()
        for (i in 0 until participants.length()) {
            val p = participants.getJSONObject(i)
            if (!p.optBoolean("joined") || p.isNull("slot")) continue
            live[p.getInt("slot")] = p
        }
        for (slot in tiles.keys.toList()) {
            if (slot !in live) {
                grid.removeView(tiles.remove(slot)!!.root)
                CallMedia.dropSlot(slot)
            }
        }
        for ((slot, p) in live) {
            val tile = tiles[slot] ?: newTile(slot).also { tiles[slot] = it; grid.addView(it.root) }
            // Over the lock screen the contact stays hidden, as in the header.
            val locked = keyguardLocked()
            val shownName = if (locked) getString(R.string.app_name) else p.optString("name")
            // Screen share (`screen_share`) is marked on the tile label and
            // also takes the front tile, like a spotlight tap.
            val sharing = p.optBoolean("screen_share")
            tile.label.text = buildString {
                if (sharing) append("🖥 ")
                append(shownName)
            }
            if (sharing && grid.indexOfChild(tile.root) > 0) {
                grid.removeView(tile.root)
                grid.addView(tile.root, 0)
            }
            // Camera off on their side: hide the last frame instead of freezing on it.
            val camOff = p.optBoolean("video_off")
            tile.texture?.visibility = if (camOff) View.INVISIBLE else View.VISIBLE
            // Camera off (or voice call): their profile picture instead of a black tile.
            tile.avatar?.visibility = if (camOff || tile.texture == null) View.VISIBLE else View.GONE
            val peerKey = p.optString("peer")
            if (tile.peer != peerKey || tile.lockedShown != locked) {
                tile.peer = peerKey
                tile.lockedShown = locked
                loadAvatar(tile, peerKey, shownName)
            }
            // Muted participants get a mic-off icon before their name.
            val muted = p.optBoolean("muted")
            if (muted != tile.mutedShown) {
                tile.mutedShown = muted
                tile.label.setCompoundDrawablesRelativeWithIntrinsicBounds(if (muted) R.drawable.ic_mic_off else 0, 0, 0, 0)
                tile.label.compoundDrawablePadding = (6 * resources.displayMetrics.density).toInt()
            }
        }
    }

    private fun newTile(slot: Int): Tile {
        val root = FrameLayout(this).apply {
            layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f).apply {
                val m = (3 * resources.displayMetrics.density).toInt()
                setMargins(m, m, m, m)
            }
            background = android.graphics.drawable.GradientDrawable().apply {
                cornerRadius = TILE_RADIUS_DP * resources.displayMetrics.density
                setColor(Color.rgb(24, 24, 28))
            }
            clipToOutline = true
        }
        val label = TextView(this).apply {
            setTextColor(Color.WHITE)
            gravity = Gravity.CENTER_VERTICAL
            textSize = if (video) 14f else 22f
            setPadding(24, 12, 24, 12)
        }
        var texture: TextureView? = null
        if (video) {
            texture = TextureView(this).apply {
                layoutParams = FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT, Gravity.CENTER)
                surfaceTextureListener = object : TextureView.SurfaceTextureListener {
                    override fun onSurfaceTextureAvailable(st: SurfaceTexture, w: Int, h: Int) {
                        val tv = this@apply
                        CallMedia.attachVideo(slot, Surface(st)) { vw, vh ->
                            ui.post { tiles[slot]?.let { it.videoW = vw; it.videoH = vh }; fitVideo(tv, root, vw, vh) }
                        }
                    }
                    override fun onSurfaceTextureSizeChanged(st: SurfaceTexture, w: Int, h: Int) {}
                    override fun onSurfaceTextureDestroyed(st: SurfaceTexture): Boolean { CallMedia.dropSlot(slot); return true }
                    override fun onSurfaceTextureUpdated(st: SurfaceTexture) {}
                }
            }
            roundCorners(texture!!)
            root.addView(texture)
        }
        val size = (112 * resources.displayMetrics.density).toInt()
        root.addView(label, FrameLayout.LayoutParams(
            ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT,
            if (video) Gravity.BOTTOM or Gravity.START else Gravity.CENTER
        ).apply {
            // Centred with the avatar: a top margin of one avatar plus a gap
            // moves the name just below the circle instead of across it.
            if (!video) topMargin = size + (16 * resources.displayMetrics.density).toInt()
        })
        val avatar = ImageView(this).apply { visibility = View.GONE }
        root.addView(avatar, 0, FrameLayout.LayoutParams(size, size, Gravity.CENTER))
        val tile = Tile(root, label, texture).also { it.avatar = avatar }
        // Spotlight: tapping a participant tile brings it to the top of the grid.
        root.contentDescription = getString(R.string.feature_spotlight_hint)
        root.isClickable = true
        // Spotlight: tapping a participant shows only them; tapping again shows everyone.
        root.setOnClickListener {
            focusedSlot = if (focusedSlot == slot || tiles.size < 2) null else slot
            applyFocus()
        }
        // The tile is resized when the call enters or leaves picture-in-picture.
        root.addOnLayoutChangeListener { _, l, t, r, b, oldL, oldT, oldR, oldB ->
            if (r - l != oldR - oldL || b - t != oldB - oldT) texture?.let { tv -> root.post { fitVideo(tv, root, tile.videoW, tile.videoH) } }
        }
        return tile
    }

    /** Fingerprint -> avatar jpeg; an EMPTY array means "no avatar" (the full
     *  `listContacts()` dump was scanned by a fresh Thread per tile, per
     *  participant, while a call screen re-renders twice a second). */
    private val peerAvatars = HashMap<String, ByteArray>()

    /** Placeholder now; the real picture once the contact list is read (off the UI thread). */
    private fun loadAvatar(tile: Tile, peer: String, name: String) {
        com.p2p.messenger.util.AvatarUtil.renderInto(tile.avatar!!, null, name)
        if (tile.lockedShown) return
        val cached = synchronized(peerAvatars) { peerAvatars[peer] }
        if (cached != null) {
            // One scan per distinct peer, not one Thread + listContacts() per
            // tile: re-renders, PiP round-trips and rejoining participants
            // all hit this path.
            if (cached.isNotEmpty()) com.p2p.messenger.util.AvatarUtil.renderInto(tile.avatar!!, cached, name)
            return
        }
        avatarIo.execute {
            val jpeg = try {
                val a = org.json.JSONArray(P2PLib.listContacts())
                (0 until a.length()).map { a.getJSONObject(it) }
                    .firstOrNull { it.optString("active_device_fingerprint") == peer }
                    ?.optString("avatar_hex")?.ifEmpty { null }?.let { com.p2p.messenger.util.hexToBytes(it) }
            } catch (e: Exception) { null }
            synchronized(peerAvatars) { peerAvatars[peer] = jpeg ?: ByteArray(0) }
            if (jpeg != null) ui.post {
                if (!isDestroyed && tile.peer == peer && !tile.lockedShown) com.p2p.messenger.util.AvatarUtil.renderInto(tile.avatar!!, jpeg, name)
            }
        }
    }

    /** Slot shown alone (spotlight), or null for the whole grid. */
    private var focusedSlot: Int? = null

    /** Other tiles collapse to zero height, not GONE: a hidden TextureView
     *  would destroy its surface and drop that participant's slot. */
    private fun applyFocus() {
        if (focusedSlot != null && focusedSlot !in tiles) focusedSlot = null
        for ((slot, t) in tiles) {
            val lp = t.root.layoutParams as LinearLayout.LayoutParams
            val shown = focusedSlot == null || focusedSlot == slot
            val w = if (shown) 1f else 0f
            if (lp.weight != w) { lp.weight = w; t.root.layoutParams = lp }
        }
    }

    /** Accent frame around a tile while its participant speaks. */
    private fun frameTiles() {
        for ((slot, t) in tiles) {
            val on = CallMedia.isSpeaking(slot)
            if (on == t.framed) continue
            t.framed = on
            t.root.foreground = if (!on) null else android.graphics.drawable.GradientDrawable().apply {
                cornerRadius = TILE_RADIUS_DP * resources.displayMetrics.density
                setStroke((3 * resources.displayMetrics.density).toInt(),
                    com.p2p.messenger.util.ThemePrefs.getAccentColor(this@CallActivity)
                        ?: com.google.android.material.color.MaterialColors.getColor(t.root, androidx.appcompat.R.attr.colorPrimary))
            }
        }
    }

    /** Letterbox the remote video into its tile, keeping the aspect ratio. */
    private fun fitVideo(tv: TextureView, box: View, vw: Int, vh: Int) {
        if (vw <= 0 || vh <= 0 || box.width == 0 || box.height == 0) return
        val scale = minOf(box.width.toFloat() / vw, box.height.toFloat() / vh)
        tv.layoutParams = FrameLayout.LayoutParams((vw * scale).toInt(), (vh * scale).toInt(), Gravity.CENTER)
    }

    private fun refreshAudioIcons() {
        val am = getSystemService(AudioManager::class.java)
        micIcon.setImageResource(if (CallMedia.muted) R.drawable.ic_mic_off else R.drawable.ic_mic)
        micIcon.contentDescription = getString(if (CallMedia.muted) R.string.call_unmute else R.string.call_mute)
        spkIcon.setImageResource(if (CallMedia.speakerMuted) R.drawable.ic_volume_off else R.drawable.ic_volume_up)
        styleCircle(micIcon, CallMedia.muted)
        styleCircle(spkIcon, CallMedia.speakerMuted)
        micName.text = CallMedia.micDevice?.let { deviceLabel(it) } ?: getString(R.string.call_device_default)
        micState.setText(if (CallMedia.muted) R.string.call_state_off else R.string.call_state_on)
        val out = if (android.os.Build.VERSION.SDK_INT >= 31) am.communicationDevice?.let { deviceLabel(it) } else null
        // isSpeakerphoneOn is deprecated on API 31+: there a null communicationDevice means the
        // default earpiece route, so only read the legacy getter below API 31.
        @Suppress("DEPRECATION")
        val legacySpeaker = android.os.Build.VERSION.SDK_INT < 31 && am.isSpeakerphoneOn
        spkName.text = out ?: getString(if (legacySpeaker) R.string.call_speaker else R.string.call_earpiece)
        spkState.setText(if (CallMedia.speakerMuted) R.string.call_state_off else R.string.call_state_on)
    }

    /** Accent circle = live, grey = muted. */
    private fun styleCircle(v: ImageView, off: Boolean) {
        val accent = com.google.android.material.color.MaterialColors.getColor(v, com.google.android.material.R.attr.colorPrimaryContainer)
        val onAccent = com.google.android.material.color.MaterialColors.getColor(v, com.google.android.material.R.attr.colorOnPrimaryContainer)
        v.imageTintList = android.content.res.ColorStateList.valueOf(if (off) Color.WHITE else onAccent)
        v.background = android.graphics.drawable.GradientDrawable().apply {
            shape = android.graphics.drawable.GradientDrawable.OVAL
            setColor(if (off) Color.rgb(90, 90, 98) else accent)
        }
    }

    private fun refreshCamera() {
        val on = CallMedia.videoEncoder?.enabled == true && !screenSharingUi
        styleCircle(camIcon, !on)
        camIcon.contentDescription = getString(if (on) R.string.call_camera_off else R.string.call_camera_on)
        camName.text = cameraLabel.ifEmpty { getString(R.string.call_camera_front) }
        camState.setText(if (on) R.string.call_state_on else R.string.call_state_off)
    }

    /** Every camera CameraX can open; picking one rebinds the call camera. */
    private fun pickCamera(anchor: View, ready: ProcessCameraProvider? = null) {
        val provider = ready ?: cameraProvider ?: run {
            // Never block the main thread on camera init: open the menu once the provider is ready.
            val future = ProcessCameraProvider.getInstance(this)
            future.addListener({
                val p = try { future.get() } catch (e: Exception) { return@addListener }
                if (!isFinishing && !isDestroyed) pickCamera(anchor, p)
            }, androidx.core.content.ContextCompat.getMainExecutor(this))
            return
        }
        val infos = provider.availableCameraInfos
        val popup = android.widget.PopupMenu(this, anchor)
        var front = 0; var back = 0; var ext = 0
        val labels = infos.map { info ->
            when (info.lensFacing) {
                CameraSelector.LENS_FACING_FRONT -> getString(R.string.call_camera_front) + if (++front > 1) " $front" else ""
                CameraSelector.LENS_FACING_BACK -> getString(R.string.call_camera_back) + if (++back > 1) " $back" else ""
                else -> getString(R.string.call_camera_external) + if (++ext > 1) " $ext" else ""
            }
        }
        labels.forEachIndexed { i, l -> popup.menu.add(0, i, i, l).isChecked = l == camName.text.toString() }
        popup.menu.setGroupCheckable(0, true, true)
        popup.setOnMenuItemClickListener { item ->
            cameraSelector = infos[item.itemId].cameraSelector
            cameraLabel = labels[item.itemId]
            if (screenSharingUi) stopScreenShare(restoreCamera = false)
            CallMedia.videoEncoder?.let { it.enabled = true; startCamera() }
            refreshCamera()
            true
        }
        popup.show()
    }

    /** Rounded corners for camera views (own preview and remote video). */
    private fun roundCorners(v: View) {
        val r = TILE_RADIUS_DP * resources.displayMetrics.density
        v.outlineProvider = object : android.view.ViewOutlineProvider() {
            override fun getOutline(view: View, outline: android.graphics.Outline) {
                outline.setRoundRect(0, 0, view.width, view.height, r)
            }
        }
        v.clipToOutline = true
    }

    private fun pickMic(anchor: View) {
        val am = getSystemService(AudioManager::class.java)
        val mics = am.getDevices(AudioManager.GET_DEVICES_INPUTS).filter { it.type in MIC_TYPES }
        showDevices(anchor, mics, CallMedia.micDevice?.id, true) { CallMedia.micDevice = it; refreshAudioIcons() }
    }

    /** API 31+: any communication device; before that only earpiece / speaker. */
    private fun pickOutput(anchor: View) {
        val am = getSystemService(AudioManager::class.java)
        if (android.os.Build.VERSION.SDK_INT >= 31) {
            showDevices(anchor, am.availableCommunicationDevices, am.communicationDevice?.id, true) {
                if (it != null) am.setCommunicationDevice(it) else am.clearCommunicationDevice()
                refreshAudioIcons()
            }
            return
        }
        val outs = am.getDevices(AudioManager.GET_DEVICES_OUTPUTS)
            .filter { it.type == AudioDeviceInfo.TYPE_BUILTIN_EARPIECE || it.type == AudioDeviceInfo.TYPE_BUILTIN_SPEAKER }
        @Suppress("DEPRECATION")
        val speakerOn = am.isSpeakerphoneOn
        val current = outs.firstOrNull { (it.type == AudioDeviceInfo.TYPE_BUILTIN_SPEAKER) == speakerOn }?.id
        showDevices(anchor, outs, current, false) {
            @Suppress("DEPRECATION")
            am.isSpeakerphoneOn = it?.type == AudioDeviceInfo.TYPE_BUILTIN_SPEAKER
            refreshAudioIcons()
        }
    }

    private fun showDevices(anchor: View, devices: List<AudioDeviceInfo>, currentId: Int?, withDefault: Boolean, onPick: (AudioDeviceInfo?) -> Unit) {
        val popup = android.widget.PopupMenu(this, anchor)
        if (withDefault) popup.menu.add(0, -1, 0, R.string.call_device_default).isChecked = currentId == null
        // Item ids are the device indexes (the Default row is -1, present only
        // when withDefault): getOrNull(-1) = null = Default, in both paths.
        devices.forEachIndexed { i, d -> popup.menu.add(0, i, i, deviceLabel(d)).isChecked = d.id == currentId }
        popup.menu.setGroupCheckable(0, true, true)
        popup.setOnMenuItemClickListener { onPick(devices.getOrNull(it.itemId)); true }
        popup.show()
    }

    private fun deviceLabel(d: AudioDeviceInfo): String = when (d.type) {
        AudioDeviceInfo.TYPE_BUILTIN_EARPIECE -> getString(R.string.call_earpiece)
        AudioDeviceInfo.TYPE_BUILTIN_SPEAKER -> getString(R.string.call_speaker)
        AudioDeviceInfo.TYPE_BUILTIN_MIC -> getString(R.string.call_device_phone_mic) + (d.address.takeIf { it.isNotEmpty() }?.let { " ($it)" } ?: "")
        AudioDeviceInfo.TYPE_WIRED_HEADSET, AudioDeviceInfo.TYPE_WIRED_HEADPHONES -> getString(R.string.call_device_wired)
        else -> d.productName?.toString()?.takeIf { it.isNotBlank() } ?: "#${d.id}"
    }

    // ---------------------------------------------------------------- layout

    /** One wide track: red (decline) at the left, green (answer) at the right,
     *  a white thumb in the middle. Dragging the thumb to an end runs that action.
     *  A SeekBar, so TalkBack can drive it. */
    private fun answerSlider(): View {
        val dp = resources.displayMetrics.density
        val h = (96 * dp).toInt()
        val thumbSize = (76 * dp).toInt()
        val box = FrameLayout(this).apply {
            // Red stays left and green right in RTL languages too.
            layoutDirection = View.LAYOUT_DIRECTION_LTR
            background = android.graphics.drawable.GradientDrawable(
                android.graphics.drawable.GradientDrawable.Orientation.LEFT_RIGHT,
                intArrayOf(Color.rgb(220, 0, 0), Color.rgb(90, 90, 90), Color.rgb(90, 90, 90), Color.rgb(0, 245, 100))
            ).apply { cornerRadius = h / 2f }
            layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, h)
        }
        fun chevron(g: Int, flip: Boolean) = box.addView(ImageView(this).apply {
            setImageResource(R.drawable.ic_chevron_right)
            alpha = 0.45f
            if (flip) rotationY = 180f
        }, FrameLayout.LayoutParams((40 * dp).toInt(), (40 * dp).toInt(), g or Gravity.CENTER_VERTICAL).apply {
            if (g == Gravity.START) marginStart = (90 * dp).toInt() else marginEnd = (90 * dp).toInt()
        })
        chevron(Gravity.START, true)
        chevron(Gravity.END, false)
        val bar = SeekBar(this).apply {
            max = 100
            progress = 50
            contentDescription = getString(R.string.call_slide_accept) + " / " + getString(R.string.call_slide_decline)
            progressDrawable = android.graphics.drawable.ColorDrawable(Color.TRANSPARENT)
            thumb = android.graphics.drawable.GradientDrawable().apply {
                shape = android.graphics.drawable.GradientDrawable.OVAL
                setColor(Color.rgb(225, 225, 225))
                setSize(thumbSize, thumbSize)
            }
            thumbOffset = 0
            val pad = thumbSize / 2 + (h - thumbSize) / 2
            setPadding(pad, 0, pad, 0)
            splitTrack = false
            // Only the knob drags: a touch elsewhere on the track must not jump it there.
            var offKnob = false
            setOnTouchListener { v, e ->
                val sb = v as SeekBar
                if (e.actionMasked == android.view.MotionEvent.ACTION_DOWN) {
                    val cx = sb.paddingLeft - sb.thumbOffset + sb.thumb.bounds.centerX()
                    offKnob = kotlin.math.abs(e.x - cx) > thumbSize / 2
                }
                offKnob
            }
            var done = false
            setOnSeekBarChangeListener(object : SeekBar.OnSeekBarChangeListener {
                override fun onProgressChanged(sb: SeekBar, p: Int, fromUser: Boolean) {
                    if (!fromUser || done) return
                    if (p >= 95) { done = true; accept() }
                    else if (p <= 5) { done = true; hangup() }
                }
                override fun onStartTrackingTouch(sb: SeekBar) {}
                override fun onStopTrackingTouch(sb: SeekBar) {
                    if (!done) sb.progress = 50
                    // A refused accept leaves the call ringing: offer the slider again.
                    else sb.postDelayed({ done = false; sb.progress = 50 }, 1500)
                }
            })
        }
        box.addView(bar, FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT))
        return box
    }

    private fun buildLayout(): View {
        val dp = resources.displayMetrics.density
        val root = FrameLayout(this).apply { setBackgroundColor(Color.BLACK) }
        // Edge-to-edge (targetSdk 35): keep the bars and sliders clear of the system bars.
        androidx.core.view.ViewCompat.setOnApplyWindowInsetsListener(root) { v, insets ->
            val b = insets.getInsets(androidx.core.view.WindowInsetsCompat.Type.systemBars())
            v.setPadding(b.left, b.top, b.right, b.bottom)
            insets
        }
        grid = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        root.addView(grid, FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT).apply {
            topMargin = (96 * dp).toInt(); bottomMargin = (88 * dp).toInt()
        })
        // Header row: the PiP button sits at the top-left corner (added later, at index 0);
        // the name/status column is beside it.
        val header = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.TOP
            setPadding((20 * dp).toInt(), (28 * dp).toInt(), (20 * dp).toInt(), 0)
        }
        val headerCol = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        txtName = TextView(this).apply { setTextColor(Color.WHITE); textSize = 24f }
        txtStatus = TextView(this).apply { setTextColor(Color.LTGRAY); textSize = 15f }
        headerCol.addView(txtName)
        headerCol.addView(txtStatus)
        header.addView(headerCol)
        root.addView(header)
        this.header = header
        selfView = PreviewView(this).apply {
            visibility = View.GONE
            implementationMode = PreviewView.ImplementationMode.COMPATIBLE
        }
        roundCorners(selfView)
        // Drag the own preview anywhere inside the call screen.
        var downX = 0f; var downY = 0f
        selfView.setOnTouchListener { v, e ->
            when (e.actionMasked) {
                android.view.MotionEvent.ACTION_DOWN -> { downX = e.rawX - v.translationX; downY = e.rawY - v.translationY }
                android.view.MotionEvent.ACTION_MOVE -> {
                    val parent = v.parent as View
                    v.translationX = (e.rawX - downX).coerceIn(-v.left.toFloat(), (parent.width - v.right).toFloat())
                    v.translationY = (e.rawY - downY).coerceIn(-v.top.toFloat(), (parent.height - v.bottom).toFloat())
                }
            }
            true
        }
        root.addView(selfView, FrameLayout.LayoutParams((110 * dp).toInt(), (147 * dp).toInt(), Gravity.TOP or Gravity.END).apply {
            topMargin = (100 * dp).toInt(); rightMargin = (12 * dp).toInt()
        })
        val bar = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER
            setPadding(0, 0, 0, (20 * dp).toInt())
        }
        fun button(text: Int, color: Int, onClick: () -> Unit) = Button(this).apply {
            setText(text)
            setTextColor(Color.WHITE)
            isAllCaps = false
            maxLines = 1
            textSize = 13f
            setPadding((8 * dp).toInt(), 0, (8 * dp).toInt(), 0)
            minHeight = (48 * dp).toInt()
            background = android.graphics.drawable.GradientDrawable().apply {
                shape = android.graphics.drawable.GradientDrawable.RECTANGLE
                cornerRadius = 100 * dp
                setColor(color)
            }
            setOnClickListener { onClick() }
            bar.addView(this, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply {
                marginStart = (4 * dp).toInt(); marginEnd = (4 * dp).toInt()
            })
        }
        val grey = Color.rgb(60, 60, 66)
        val ripple = android.util.TypedValue().also { theme.resolveAttribute(android.R.attr.selectableItemBackground, it, true) }.resourceId
        val white = android.content.res.ColorStateList.valueOf(Color.WHITE)
        /** Tap the circle = mute, tap the rest of the surface = device list. */
        fun pill(icon: Int, desc: Int, pickDesc: Int, onTap: () -> Unit, onPick: (View) -> Unit): Triple<ImageView, TextView, TextView> {
            val box = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
                background = android.graphics.drawable.GradientDrawable().apply {
                    cornerRadius = 100 * dp
                    setColor(grey)
                }
                clipToOutline = true
            }
            val main = ImageView(this).apply {
                setImageResource(icon)
                scaleType = ImageView.ScaleType.CENTER
                contentDescription = getString(desc)
                setOnClickListener { onTap() }
            }
            box.addView(main, LinearLayout.LayoutParams((44 * dp).toInt(), (44 * dp).toInt()).apply {
                setMargins((4 * dp).toInt(), (4 * dp).toInt(), 0, (4 * dp).toInt())
            })
            val name = TextView(this).apply {
                setTextColor(Color.WHITE); textSize = 13f; maxLines = 1
                ellipsize = android.text.TextUtils.TruncateAt.END
            }
            val state = TextView(this).apply { setTextColor(Color.rgb(190, 190, 196)); textSize = 11f; maxLines = 1 }
            val col = LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                gravity = Gravity.CENTER_VERTICAL
                setPadding((8 * dp).toInt(), 0, (10 * dp).toInt(), 0)
                contentDescription = getString(pickDesc)
                setBackgroundResource(ripple)
                setOnClickListener { onPick(it) }
                addView(name); addView(state)
            }
            box.addView(col, LinearLayout.LayoutParams(0, (52 * dp).toInt(), 1f))
            bar.addView(box, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply {
                marginStart = (4 * dp).toInt(); marginEnd = (4 * dp).toInt()
            })
            return Triple(main, name, state)
        }
        pill(R.drawable.ic_mic, R.string.call_mute, R.string.call_pick_mic, { toggleMute() }, { pickMic(it) }).let { (i, n, t) -> micIcon = i; micName = n; micState = t }
        pill(R.drawable.ic_volume_up, R.string.call_speaker, R.string.call_pick_output, {
            CallMedia.speakerMuted = !CallMedia.speakerMuted
            refreshAudioIcons()
        }, { pickOutput(it) }).let { (i, n, t) -> spkIcon = i; spkName = n; spkState = t }
        refreshAudioIcons()
        // Off unbinds the camera; on binds it again — which is also how the
        // user recovers after unblocking the system camera privacy switch
        // (CameraX gives up on a disabled camera and never retries).
        pill(R.drawable.ic_camera, R.string.call_camera_off, R.string.call_pick_camera, {
            // While sharing, the camera button first ends the share (without
            // restarting the camera); the toggle below then applies as usual.
            if (screenSharingUi) stopScreenShare(restoreCamera = false)
            CallMedia.videoEncoder?.let { enc ->
                enc.enabled = !enc.enabled
                if (enc.enabled) startCamera() else {
                    cameraProvider?.unbindAll()
                    selfView.visibility = View.GONE
                }
                refreshCamera()
            }
        }, { pickCamera(it) }).let { (i, n, t) -> camIcon = i; camName = n; camState = t }
        refreshCamera()
        // PiP lives in the header's top-left corner, not in the bottom bar (same styling as the
        // bar buttons, wrap-content width; inserted at index 0 so it precedes the name column).
        btnPip = Button(this).apply {
            setText(R.string.call_pip)
            setTextColor(Color.WHITE)
            isAllCaps = false
            maxLines = 1
            textSize = 13f
            setPadding((8 * dp).toInt(), 0, (8 * dp).toInt(), 0)
            minHeight = (48 * dp).toInt()
            background = android.graphics.drawable.GradientDrawable().apply {
                shape = android.graphics.drawable.GradientDrawable.RECTANGLE
                cornerRadius = 100 * dp
                setColor(grey)
            }
            setOnClickListener { enterPip() }
        }
        header.addView(btnPip, 0, LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply {
            marginEnd = (12 * dp).toInt()
        })
        // Screen share: permission dialog first; the capture itself runs in
        // ScreenShareService (mediaProjection foreground service).
        btnScreenShare = button(R.string.feature_share_screen, grey) {
            if (screenSharingUi) {
                stopScreenShare()
            } else {
                val mpm = getSystemService(MediaProjectionManager::class.java)
                screenShareLauncher.launch(mpm.createScreenCaptureIntent())
            }
        }
        btnMuteAll = button(R.string.feature_mute_all, grey) {
            val callId = currentCallId
            io.execute { callMuteAllJni(callId) }
        }
        btnAccept = button(R.string.call_accept, Color.rgb(46, 160, 67)) { accept() }
        btnHangup = button(R.string.call_hangup, Color.rgb(211, 47, 47)) {
            com.google.android.material.dialog.MaterialAlertDialogBuilder(this)
                .setMessage(R.string.call_hangup_confirm)
                .setPositiveButton(R.string.call_hangup) { _, _ -> hangup() }
                .setNegativeButton(android.R.string.cancel, null)
                .show()
        }
        (micIcon.parent as View).visibility = View.GONE
        (spkIcon.parent as View).visibility = View.GONE
        (camIcon.parent as View).visibility = View.GONE
        btnPip.visibility = View.GONE
        btnScreenShare.visibility = View.GONE
        btnMuteAll.visibility = View.GONE
        btnAccept.visibility = View.GONE
        // Ringing in: slide right to answer, slide left to decline.
        val panel = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding((24 * dp).toInt(), 0, (24 * dp).toInt(), (64 * dp).toInt())
            visibility = View.GONE
        }
        incomingList = TextView(this).apply {
            setTextColor(Color.WHITE); textSize = 15f
            setPadding(0, 0, 0, (16 * dp).toInt())
        }
        val listScroll = android.widget.ScrollView(this).apply { addView(incomingList) }
        panel.addView(listScroll, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f))
        panel.addView(answerSlider())
        root.addView(panel, FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT).apply {
            topMargin = (110 * dp).toInt()
        })
        incomingPanel = panel
        root.addView(bar, FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT, Gravity.BOTTOM))
        this.bar = bar
        return root
    }
}
