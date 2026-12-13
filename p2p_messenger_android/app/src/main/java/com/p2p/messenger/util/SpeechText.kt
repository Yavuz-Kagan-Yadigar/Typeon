package com.p2p.messenger.util

import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.speech.RecognitionListener
import android.speech.RecognizerIntent
import android.speech.SpeechRecognizer
import androidx.annotation.StringRes
import com.p2p.messenger.R
import java.util.Locale

/**
 * On-device speech-to-text preferences and engine (explicit opt-in, default OFF).
 *
 * Engine: the system `SpeechRecognizer` with a free-form language model and the
 * user's language preference. The intent asks for offline recognition
 * (`EXTRA_PREFER_OFFLINE`, API 31+): the system engine is used, never a
 * network recognizer of our own. Whether the system engine actually has an
 * offline pack for the chosen language is the system's business; on devices
 * without one it may fall back or fail, which surfaces as an error callback.
 *
 * NOTE: `SpeechRecognizer` only transcribes LIVE microphone input. Android
 * exposes no public API to feed it an audio file, so voice-message files
 * cannot be transcribed through this class (see Transcripts.kt). File
 * transcription needs a native on-device engine wired by the parent/core
 * batch; this class covers live dictation-style capture and call captions.
 */
object SpeechText {
    private const val PREFS_NAME = "speech_text_prefs"
    private const val KEY_ENABLED = "stt_enabled"
    private const val KEY_LANGUAGE = "stt_language"
    /** `RecognizerIntent.EXTRA_PREFER_OFFLINE` (API 31+), as a literal to stay safe on older compile SDKs. */
    private const val EXTRA_PREFER_OFFLINE = "android.speech.extra.PREFER_OFFLINE"

    private fun prefs(context: Context) = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    /** Master opt-in. Default OFF: nothing listens until the user turns it on in Settings. */
    fun isEnabled(context: Context): Boolean = prefs(context).getBoolean(KEY_ENABLED, false)

    fun setEnabled(context: Context, enabled: Boolean) {
        prefs(context).edit().putBoolean(KEY_ENABLED, enabled).apply()
    }

    /** BCP-47 language tag; empty = system default. */
    fun languageTag(context: Context): String = prefs(context).getString(KEY_LANGUAGE, "") ?: ""

    fun setLanguageTag(context: Context, tag: String) {
        prefs(context).edit().putString(KEY_LANGUAGE, tag).apply()
    }

    fun isAvailable(context: Context): Boolean = try {
        // EXTRA_PREFER_OFFLINE is only a preference: a system engine without an
        // offline pack may still stream the microphone to a network recognizer.
        // This app never sends call/message audio off-device, so a session may
        // start only when on-device recognition is actually available (API 31+;
        // below that it cannot be verified, so transcription stays unavailable).
        Build.VERSION.SDK_INT >= Build.VERSION_CODES.S &&
            SpeechRecognizer.isRecognitionAvailable(context) &&
            SpeechRecognizer.isOnDeviceRecognitionAvailable(context)
    } catch (e: Exception) {
        false
    }

    /** `isOnDeviceRecognitionAvailable` attests an on-device pack for the system-default locale only, so a
     *  non-default [tag] cannot be promised offline and must not start a session. Empty tag = system default. */
    fun isAvailableForTag(tag: String): Boolean =
        tag.isEmpty() || tag.equals(Locale.getDefault().toLanguageTag(), ignoreCase = true)

    /**
     * Why transcription is unavailable, as a string resource, or null when
     * [isAvailable]. The gate is the same as [isAvailable]: API 31+ with a
     * recognition service whose on-device engine is reported available
     * (`isOnDeviceRecognitionAvailable`). Below API 31 on-device availability
     * cannot be verified that way, and a network recognizer is never used,
     * so the same explanation applies.
     */
    @StringRes
    fun unavailableReason(context: Context): Int? =
        if (isAvailable(context) && isAvailableForTag(languageTag(context))) null else R.string.ui2_stt_no_ondevice

    internal fun buildIntent(context: Context): Intent {
        val intent = Intent(RecognizerIntent.ACTION_RECOGNIZE_SPEECH).apply {
            putExtra(RecognizerIntent.EXTRA_LANGUAGE_MODEL, RecognizerIntent.LANGUAGE_MODEL_FREE_FORM)
            val tag = languageTag(context)
            if (tag.isNotEmpty()) putExtra(RecognizerIntent.EXTRA_LANGUAGE, tag)
            putExtra(RecognizerIntent.EXTRA_MAX_RESULTS, 1)
            // Prefer offline where available (API 31+); guarded, never throws.
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                try { putExtra(EXTRA_PREFER_OFFLINE, true) } catch (e: Exception) { }
            }
        }
        return intent
    }

    /**
     * One live listening session. [onResult] gets the best text (may be empty),
     * [onError] a SpeechRecognizer error code. The recognizer is created and
     * destroyed on the main thread's handler; callbacks arrive via [callback]
     * (invoked on the main thread).
     */
    class Session internal constructor() {
        @Volatile var cancelled: Boolean = false
        @Volatile private var recognizerRef: SpeechRecognizer? = null

        internal fun attach(recognizer: SpeechRecognizer) {
            recognizerRef = recognizer
            if (cancelled) cancel()
        }

        fun cancel() {
            cancelled = true
            val r = recognizerRef ?: return
            try { r.cancel() } catch (e: Exception) { }
            try { r.destroy() } catch (e: Exception) { }
        }
    }

    fun listenOnce(
        context: Context,
        onResult: (String) -> Unit,
        onError: (Int) -> Unit = {},
    ): Session? {
        if (!isAvailable(context) || !isAvailableForTag(languageTag(context))) { onError(SpeechRecognizer.ERROR_CLIENT); return null }
        val appContext = context.applicationContext
        val main = Handler(Looper.getMainLooper())
        val s = Session()
        if (Looper.myLooper() == Looper.getMainLooper()) {
            startOnMain(appContext, s, onResult, onError)
        } else {
            main.post { startOnMain(appContext, s, onResult, onError) }
        }
        return s
    }

    private fun startOnMain(
        appContext: Context,
        s: Session,
        onResult: (String) -> Unit,
        onError: (Int) -> Unit,
    ) {
            val recognizer = try {
                SpeechRecognizer.createSpeechRecognizer(appContext)
            } catch (e: Exception) {
                onError(SpeechRecognizer.ERROR_CLIENT); return
            }
            s.attach(recognizer)
            if (s.cancelled) return
            recognizer.setRecognitionListener(object : RecognitionListener {
                override fun onReadyForSpeech(params: Bundle?) {}
                override fun onBeginningOfSpeech() {}
                override fun onRmsChanged(rmsdB: Float) {}
                override fun onBufferReceived(buffer: ByteArray?) {}
                override fun onEndOfSpeech() {}
                override fun onError(error: Int) {
                    if (!s.cancelled) onError(error)
                    try { recognizer.destroy() } catch (e: Exception) { }
                }
                override fun onResults(results: Bundle?) {
                    val texts = results?.getStringArrayList(SpeechRecognizer.RESULTS_RECOGNITION)
                    if (!s.cancelled) onResult(texts?.firstOrNull().orEmpty())
                    try { recognizer.destroy() } catch (e: Exception) { }
                }
                override fun onPartialResults(partialResults: Bundle?) {}
                override fun onEvent(eventType: Int, params: Bundle?) {}
            })
            try {
                recognizer.startListening(buildIntent(appContext))
            } catch (e: Exception) {
                if (!s.cancelled) onError(SpeechRecognizer.ERROR_CLIENT)
                try { recognizer.destroy() } catch (e: Exception) { }
            }
    }
}

/**
 * Call captions helper (delivered standalone; CallActivity wiring is the
 * parent's — see report). Listens in chunks through [SpeechText]: each
 * finished phrase becomes a [Caption] labelled with [speakerLabel], kept in
 * memory only, and handed to [onCaption]. Restarting after every phrase is
 * how the system recognizer streams; errors (other than fatal client errors)
 * restart too, a bounded number of times in a row.
 *
 * Hook points for the parent (CallActivity, not owned here):
 *  - start: after `CallMedia.start(...)` succeeds and RECORD_AUDIO is granted,
 *    with `speakerLabel = { peer name }` (remote speech is picked up via the
 *    loudspeaker; per-participant labelling needs a decoded-PCM feed from
 *    CallMedia lanes — the recognizer only hears the room).
 *  - stop: alongside `CallMedia.stop()`.
 *  - UI: render captions from [onCaption] into the call screen caption area.
 *  - optional save-to-chat: `P2PLib.sendMessage(peerFp, text, null, null, 0)`
 *    (1:1) or `P2PLib.sendGroupMessage(groupId, text, null, null, null, null, 0)`.
 */
class CallCaptions(
    private val speakerLabel: () -> String,
) {
    data class Caption(val speaker: String, val text: String, val atMs: Long)

    private val lock = Any()
    private val items = ArrayList<Caption>()

    /** In-memory only; a snapshot copy for the UI. */
    fun captions(): List<Caption> = synchronized(lock) { ArrayList(items) }

    @Volatile private var running = false
    @Volatile private var session: SpeechText.Session? = null
    private var consecutiveErrors = 0

    fun start(context: Context, onCaption: (Caption) -> Unit) {
        if (running) return
        if (!SpeechText.isEnabled(context) || !SpeechText.isAvailable(context)) return
        running = true
        consecutiveErrors = 0
        listen(context.applicationContext, onCaption)
    }

    fun stop() {
        running = false
        session?.cancel()
        session = null
    }

    private fun listen(context: Context, onCaption: (Caption) -> Unit) {
        if (!running) return
        session = SpeechText.listenOnce(context,
            onResult = { text ->
                if (!running) return@listenOnce
                consecutiveErrors = 0
                val trimmed = text.trim()
                if (trimmed.isNotEmpty()) {
                    val caption = Caption(speakerLabel(), trimmed, System.currentTimeMillis())
                    synchronized(lock) { items.add(caption) }
                    onCaption(caption)
                }
                listen(context, onCaption)
            },
            onError = { error ->
                if (!running) return@listenOnce
                // Client errors are fatal for this recognizer instance; others retry a few times.
                if (error == SpeechRecognizer.ERROR_CLIENT || ++consecutiveErrors > 5) {
                    running = false
                } else {
                    listen(context, onCaption)
                }
            })
        if (session == null && running) running = false
    }
}
