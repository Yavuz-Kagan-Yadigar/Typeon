package com.p2p.messenger.util

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.media.AudioFocusRequest
import android.media.AudioManager

/** Audio focus and "headphones unplugged" handling for voice-message playback (one player at a time). */
object VoiceAudio {
    private var receiver: BroadcastReceiver? = null
    private var focus: AudioFocusRequest? = null

    /** Takes transient focus; [onStop] runs when the output route is about to change (headphones unplugged) or focus is lost (a call, another player). */
    fun begin(context: Context, onStop: () -> Unit) {
        end(context)
        val app = context.applicationContext
        try {
            val req = AudioFocusRequest.Builder(AudioManager.AUDIOFOCUS_GAIN_TRANSIENT)
                .setOnAudioFocusChangeListener({ change ->
                    if (change == AudioManager.AUDIOFOCUS_LOSS || change == AudioManager.AUDIOFOCUS_LOSS_TRANSIENT) onStop()
                }, android.os.Handler(android.os.Looper.getMainLooper()))
                .build()
            val result = (app.getSystemService(Context.AUDIO_SERVICE) as AudioManager).requestAudioFocus(req)
            // Focus denied (e.g. a call is starting): do not register the noisy
            // receiver or keep the request — playback must not run without focus.
            if (result != AudioManager.AUDIOFOCUS_REQUEST_GRANTED) return
            focus = req
            val r = object : BroadcastReceiver() {
                override fun onReceive(c: Context?, i: Intent?) = onStop()
            }
            app.registerReceiver(r, IntentFilter(AudioManager.ACTION_AUDIO_BECOMING_NOISY))
            receiver = r
        } catch (e: Exception) {
        }
    }

    fun end(context: Context) {
        val app = context.applicationContext
        receiver?.let { try { app.unregisterReceiver(it) } catch (e: Exception) { } }
        receiver = null
        focus?.let { try { (app.getSystemService(Context.AUDIO_SERVICE) as AudioManager).abandonAudioFocusRequest(it) } catch (e: Exception) { } }
        focus = null
    }
}
