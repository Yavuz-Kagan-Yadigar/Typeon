package com.p2p.messenger.util

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.media.MediaCodec
import android.media.MediaExtractor
import android.media.MediaFormat
import android.net.Uri
import android.os.Handler
import android.os.Looper
import android.text.format.Formatter
import android.view.Gravity
import android.widget.LinearLayout
import android.widget.TextView
import android.widget.Toast
import androidx.annotation.StringRes
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.google.android.material.progressindicator.LinearProgressIndicator
import com.p2p.messenger.P2PLib
import com.p2p.messenger.R
import java.io.File
import java.util.Locale

/** JNI to `libtypeon_stt.so` (whisper.cpp, `cpp/stt`). Loaded only on first use. */
object SttNative {
    @Volatile private var loaded = false

    @Synchronized
    fun load(): Boolean {
        if (!loaded) loaded = try { System.loadLibrary("typeon_stt"); true } catch (e: Throwable) { false }
        return loaded
    }

    /** 16 kHz mono [pcm]; [lang] = Whisper code or "" to detect. Text, or "Error: ...". Blocking. */
    @JvmStatic external fun transcribe(model: String, pcm: FloatArray, lang: String, threads: Int): String
    /** Percent done of the running [transcribe]. */
    @JvmStatic external fun progress(): Int
    @JvmStatic external fun cancel()
}

/**
 * Offline voice-message transcription: whisper.cpp on this phone. Models are
 * downloaded from Hugging Face over Tor (pinned SHA-256) or imported by the user.
 * Audio never leaves the device.
 */
object Transcriber {

    class Model(val id: String, val file: String, val sha256: String, val size: Long, @StringRes val label: Int) {
        val url get() = "https://huggingface.co/ggerganov/whisper.cpp/resolve/main/$file"
    }

    /** Multilingual Whisper models, quantized for phones. */
    val models = listOf(
        Model("fast", "ggml-base-q5_1.bin",
            "422f1ae452ade6f30a004d7e5c6a43195e4433bc370bf23fac9cc591f01a8898", 59_707_625L, R.string.stt_model_fast),
        Model("balanced", "ggml-small-q5_1.bin",
            "ae85e4a935d7a567bd102fe55afc16bb595bdb618e11b2fc7591bc08120411bb", 190_085_487L, R.string.stt_model_balanced),
        Model("accurate", "ggml-large-v3-turbo-q5_0.bin",
            "394221709cd5ad1f40c46e6031ca61bce88931e6e088c188294c6d5a55ffa7e2", 574_041_195L, R.string.stt_model_accurate),
    )
    const val CUSTOM = "custom"

    /** Whisper codes offered besides the app languages; shown with their own names. */
    private val extraLanguages = listOf(
        "de", "fr", "it", "pt", "nl", "pl", "cs", "ro", "hu", "el", "bg", "sr", "hr", "sv", "da", "no", "fi",
        "fa", "he", "ur", "bn", "ta", "az", "kk", "uz", "ka", "hy", "ja", "ko", "vi", "th", "id", "ms", "sw",
    )

    private fun prefs(c: Context) = c.getSharedPreferences("stt", Context.MODE_PRIVATE)

    fun dir(c: Context): File = File(c.filesDir, "stt-models").apply { mkdirs() }

    fun fileFor(c: Context, id: String): File =
        File(dir(c), if (id == CUSTOM) "custom.bin" else models.first { it.id == id }.file)

    fun installed(c: Context, id: String): Boolean = fileFor(c, id).isFile

    /** Models download over Tor (default) or straight from Hugging Face over HTTPS. */
    fun overTor(c: Context): Boolean = prefs(c).getBoolean("over_tor", true)

    /** On: Transcribe skips the language question and Whisper detects the language. */
    fun autoLanguage(c: Context): Boolean = prefs(c).getBoolean("auto_lang", false)

    fun setAutoLanguage(c: Context, on: Boolean) = prefs(c).edit().putBoolean("auto_lang", on).apply()

    fun setOverTor(c: Context, on: Boolean) = prefs(c).edit().putBoolean("over_tor", on).apply()

    fun customName(c: Context): String = prefs(c).getString("custom_name", "") ?: ""

    /** The chosen model if installed, else any installed one, else null. */
    fun selected(c: Context): String? {
        val ids = listOf(prefs(c).getString("model", null)) + models.map { it.id } + CUSTOM
        return ids.filterNotNull().firstOrNull { installed(c, it) }
    }

    fun select(c: Context, id: String) = prefs(c).edit().putString("model", id).apply()

    fun label(c: Context, id: String): String =
        if (id == CUSTOM) c.getString(R.string.stt_model_custom, customName(c))
        else c.getString(models.first { it.id == id }.label)

    /** ggml was built for ARMv8.2 dot product + FP16 on 64-bit (see build.gradle `sttBuild`). */
    fun cpuSupported(): Boolean {
        if (!android.os.Process.is64Bit()) return true
        val features = try {
            File("/proc/cpuinfo").readLines().firstOrNull { it.startsWith("Features") }
                ?.substringAfter(':')?.trim()?.split(Regex("\\s+"))?.toSet()
        } catch (e: Exception) { null } ?: return false
        return features.containsAll(listOf("asimddp", "fphp", "asimdhp"))
    }

    /** Deletes one model and any partial download of it; clears the selection if it was selected. Returns bytes freed. */
    fun remove(c: Context, id: String): Long {
        val file = fileFor(c, id)
        var freed = 0L
        dir(c).listFiles()?.forEach { f ->
            if (f == file || f.name.startsWith(file.name + ".part")) { freed += f.length(); f.delete() }
        }
        val edit = prefs(c).edit()
        if (prefs(c).getString("model", null) == id) edit.remove("model")
        if (id == CUSTOM) edit.remove("custom_name")
        edit.apply()
        return freed
    }

    // --- model setup dialogs ---

    /** Model list; picking an installed one selects it, another one downloads it over Tor. */
    fun showModelPicker(act: AppCompatActivity, onReady: () -> Unit = {}) {
        val ids = models.map { it.id } + (if (installed(act, CUSTOM)) listOf(CUSTOM) else emptyList())
        val current = selected(act)
        val labels = ids.map { id ->
            val size = Formatter.formatShortFileSize(act, if (id == CUSTOM) fileFor(act, id).length() else models.first { it.id == id }.size)
            val state = if (installed(act, id)) act.getString(R.string.stt_installed) else act.getString(R.string.stt_download_size, size)
            "${label(act, id)}\n$state"
        }
        MaterialAlertDialogBuilder(act)
            .setTitle(R.string.stt_choose_model)
            .setSingleChoiceItems(labels.toTypedArray(), ids.indexOf(current)) { d, which ->
                d.dismiss()
                val id = ids[which]
                if (installed(act, id)) { select(act, id); onReady() }
                else download(act, models.first { it.id == id }, onReady)
            }
            .setNegativeButton(android.R.string.cancel, null)
            .show()
    }

    private fun download(act: AppCompatActivity, model: Model, onReady: () -> Unit) {
        val dest = fileFor(act, model.id)
        val part = File(dest.path + ".part")
        val tor = overTor(act)
        val cancelled = java.util.concurrent.atomic.AtomicBoolean(false)
        val (view, bar, status) = progressView(act)
        bar.max = 100
        val dialog = MaterialAlertDialogBuilder(act)
            .setTitle(R.string.stt_download_title)
            .setView(view)
            .setCancelable(false)
            .setNegativeButton(android.R.string.cancel) { _, _ -> cancelled.set(true); if (tor) P2PLib.cancelSpeechModelDownload() }
            .show()
        val main = Handler(Looper.getMainLooper())
        val totalMb = (model.size shr 20).toInt()
        val tick = object : Runnable {
            override fun run() {
                val done = if (tor) P2PLib.speechModelDownloaded() else part.length()
                bar.setProgressCompat((done * 100 / model.size).toInt(), true)
                status.text = act.getString(if (tor) R.string.stt_download_progress else R.string.stt_download_progress_direct, (done shr 20).toInt(), totalMb)
                main.postDelayed(this, 500)
            }
        }
        tick.run()
        Thread {
            val out = try {
                if (tor) P2PLib.downloadSpeechModel(model.url, model.sha256, model.size, dest.path)
                else downloadDirect(model, dest, part, cancelled)
            } catch (e: Throwable) { "Error: ${e.message}" }
            main.post {
                main.removeCallbacks(tick)
                if (!act.isFinishing) dialog.dismiss()
                when {
                    out.isEmpty() -> { select(act, model.id); onReady() }
                    out == "Error: cancelled" -> {}
                    !act.isFinishing -> MaterialAlertDialogBuilder(act)
                        .setMessage(act.getString(R.string.stt_download_failed, out.removePrefix("Error: ")))
                        .setPositiveButton(android.R.string.ok, null).show()
                }
            }
        }.start()
    }

    /** Tor switch off: plain HTTPS from Hugging Face, resumed from [part], checked against the pinned hash. "" or "Error: ...". */
    private fun downloadDirect(model: Model, dest: File, part: File, cancelled: java.util.concurrent.atomic.AtomicBoolean): String {
        if (part.length() > model.size) part.delete()
        val conn = java.net.URL(model.url).openConnection() as javax.net.ssl.HttpsURLConnection
        conn.connectTimeout = 30_000
        conn.readTimeout = 60_000
        val from = part.length()
        if (from > 0) conn.setRequestProperty("Range", "bytes=$from-")
        try {
            val code = conn.responseCode
            val append = from > 0 && code == 206
            if (code != 200 && !append) return "Error: HTTP $code"
            java.io.FileOutputStream(part, append).use { out ->
                conn.inputStream.use { input ->
                    val buf = ByteArray(1 shl 16)
                    while (true) {
                        if (cancelled.get()) return "Error: cancelled"
                        val n = input.read(buf)
                        if (n < 0) break
                        out.write(buf, 0, n)
                    }
                }
            }
        } finally {
            conn.disconnect()
        }
        val md = java.security.MessageDigest.getInstance("SHA-256")
        part.inputStream().use { input ->
            val buf = ByteArray(1 shl 16)
            while (true) { val n = input.read(buf); if (n < 0) break; md.update(buf, 0, n) }
        }
        val got = md.digest().joinToString("") { "%02x".format(it) }
        if (got != model.sha256) { part.delete(); return "Error: SHA-256 mismatch" }
        return if (part.renameTo(dest)) "" else "Error: rename"
    }

    /** Copies a user-picked ggml model in as the custom model and selects it. Blocking; returns the message to show. */
    @StringRes
    fun importModel(c: Context, uri: Uri): Int {
        val tmp = File(dir(c), "custom.bin.tmp")
        try {
            val name = c.contentResolver.query(uri, arrayOf(android.provider.OpenableColumns.DISPLAY_NAME), null, null, null)
                ?.use { if (it.moveToFirst()) it.getString(0) else null } ?: "model.bin"
            c.contentResolver.openInputStream(uri)?.use { input ->
                val magic = ByteArray(4)
                if (input.read(magic) != 4) return R.string.stt_import_bad
                // whisper.cpp loads only legacy ggml files ("lmgg"); GGUF ("GGUF") is not loadable.
                if (magic.contentEquals("GGUF".toByteArray())) return R.string.stt_import_gguf
                if (!magic.contentEquals(byteArrayOf(0x6c, 0x6d, 0x67, 0x67))) return R.string.stt_import_bad
                tmp.outputStream().use { out -> out.write(magic); input.copyTo(out, 1 shl 20) }
            } ?: return R.string.stt_import_bad
            if (!tmp.renameTo(fileFor(c, CUSTOM))) return R.string.stt_import_bad
            prefs(c).edit().putString("custom_name", name).putString("model", CUSTOM).apply()
            return R.string.stt_import_done
        } catch (e: Exception) {
            return R.string.stt_import_bad
        } finally {
            tmp.delete()
        }
    }

    // --- transcription ---

    @Volatile private var running = false

    /** Voice-message transcribe flow: model setup if needed, language, progress, result. */
    fun start(act: AppCompatActivity, key: String, fileId: String, onDone: () -> Unit) {
        if (!cpuSupported()) {
            Toast.makeText(act, R.string.stt_cpu_unsupported, Toast.LENGTH_LONG).show(); return
        }
        if (running) {
            Toast.makeText(act, R.string.stt_busy, Toast.LENGTH_SHORT).show(); return
        }
        if (selected(act) == null) {
            MaterialAlertDialogBuilder(act)
                .setTitle(R.string.stt_setup_title)
                .setMessage(act.getString(R.string.stt_setup_msg, Formatter.formatShortFileSize(act, models.first { it.id == "balanced" }.size)))
                .setPositiveButton(R.string.stt_setup_download) { _, _ ->
                    download(act, models.first { it.id == "balanced" }) { start(act, key, fileId, onDone) }
                }
                .setNeutralButton(R.string.stt_choose_model) { _, _ -> showModelPicker(act) { start(act, key, fileId, onDone) } }
                .setNegativeButton(android.R.string.cancel, null)
                .show()
            return
        }
        if (autoLanguage(act)) run(act, key, fileId, "auto", onDone)
        else pickLanguage(act) { lang -> run(act, key, fileId, lang, onDone) }
    }

    private fun pickLanguage(act: AppCompatActivity, then: (String) -> Unit) {
        val whisperOf = mapOf("zh-CN" to "zh")
        val codes = listOf("") + LanguagePicker.codes.map { whisperOf[it] ?: it } + extraLanguages
        val labels = listOf(act.getString(R.string.stt_lang_auto)) + LanguagePicker.labels + extraLanguages.map {
            val l = Locale(it); l.getDisplayLanguage(l).replaceFirstChar { c -> c.titlecase(l) }
        }
        var chosen = codes.indexOf(prefs(act).getString("lang", "") ?: "").coerceAtLeast(0)
        MaterialAlertDialogBuilder(act)
            .setTitle(R.string.stt_language)
            .setSingleChoiceItems(labels.toTypedArray(), chosen) { _, which -> chosen = which }
            .setPositiveButton(R.string.feature_transcribe) { _, _ ->
                prefs(act).edit().putString("lang", codes[chosen]).apply()
                then(codes[chosen])
            }
            .setNegativeButton(android.R.string.cancel, null)
            .show()
    }

    private fun run(act: AppCompatActivity, key: String, fileId: String, lang: String, onDone: () -> Unit) {
        val model = selected(act)?.let { fileFor(act, it) } ?: return
        if (!SttNative.load()) {
            Toast.makeText(act, act.getString(R.string.stt_failed, "library"), Toast.LENGTH_LONG).show(); return
        }
        running = true
        val (view, bar, status) = progressView(act)
        bar.isIndeterminate = true
        status.setText(R.string.stt_preparing)
        val dialog = MaterialAlertDialogBuilder(act)
            .setTitle(R.string.feature_transcript_title)
            .setView(view)
            .setCancelable(false)
            .setNegativeButton(android.R.string.cancel) { _, _ -> SttNative.cancel() }
            .show()
        val main = Handler(Looper.getMainLooper())
        val decoding = java.util.concurrent.atomic.AtomicBoolean(true)
        val tick = object : Runnable {
            override fun run() {
                // Whisper reports progress per 30 s window: a short message stays at 0 until done, so no % until one arrives.
                val p = if (decoding.get()) 0 else SttNative.progress()
                if (p > 0) {
                    if (bar.isIndeterminate) { bar.isIndeterminate = false; bar.max = 100 }
                    bar.setProgressCompat(p, true)
                    status.text = act.getString(R.string.stt_running, p)
                } else if (!decoding.get()) {
                    status.setText(R.string.stt_running_wait)
                }
                main.postDelayed(this, 300)
            }
        }
        tick.run()
        val app = act.applicationContext
        Thread {
            val text = try {
                val path = P2PLib.getAttachmentPlaintextPath(fileId)
                if (path.startsWith("Error:")) path
                else {
                    val pcm = decodePcm16k(path)
                    decoding.set(false)
                    val threads = Runtime.getRuntime().availableProcessors().coerceIn(1, 4)
                    SttNative.transcribe(model.path, pcm, lang, threads)
                }
            } catch (e: Throwable) { "Error: ${e.message ?: e.javaClass.simpleName}" }
            // Whisper writes non-speech as tags ("[Music]", "(wind)", "[BLANK_AUDIO]"): only those means no speech.
            val ok = !text.startsWith("Error:") && text.replace(Regex("\\[[^]]*]|\\([^)]*\\)|\\*[^*]*\\*"), "").isNotBlank()
            if (ok) Transcripts.save(app, key, text)
            main.post {
                running = false
                main.removeCallbacks(tick)
                if (act.isFinishing || act.isDestroyed) return@post
                dialog.dismiss()
                onDone()
                when {
                    ok -> showResult(act, text)
                    text == "Error: cancelled" -> {}
                    !text.startsWith("Error:") -> Toast.makeText(act, R.string.stt_no_speech, Toast.LENGTH_LONG).show()
                    else -> MaterialAlertDialogBuilder(act)
                        .setMessage(act.getString(R.string.stt_failed, text.removePrefix("Error: ")))
                        .setPositiveButton(android.R.string.ok, null).show()
                }
            }
        }.start()
    }

    private fun showResult(act: AppCompatActivity, text: String) {
        val pad = (20 * act.resources.displayMetrics.density).toInt()
        val body = TextView(act).apply {
            setPadding(pad, pad / 2, pad, 0)
            this.text = text
            textSize = 16f
            setTextIsSelectable(true)
        }
        MaterialAlertDialogBuilder(act)
            .setTitle(R.string.feature_transcript_title)
            .setView(body)
            .setPositiveButton(android.R.string.ok, null)
            .setNeutralButton(R.string.lbl_copy) { _, _ ->
                copySensitive(act, "transcript", text)
            }
            .show()
    }

    private fun progressView(act: AppCompatActivity): Triple<LinearLayout, LinearProgressIndicator, TextView> {
        val pad = (24 * act.resources.displayMetrics.density).toInt()
        val bar = LinearProgressIndicator(act).apply {
            trackColor = com.google.android.material.color.MaterialColors.getColor(act, com.google.android.material.R.attr.colorSurfaceVariant, 0x33888888)
        }
        val status = TextView(act).apply { gravity = Gravity.START; setPadding(0, pad / 3, 0, 0) }
        val box = LinearLayout(act).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(pad, pad / 2, pad, 0)
            addView(bar, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT))
            addView(status)
        }
        return Triple(box, bar, status)
    }

    // --- audio ---

    private const val MAX_SECONDS = 30 * 60

    /** Decodes the first audio track to 16 kHz mono float, the input Whisper takes. */
    fun decodePcm16k(path: String): FloatArray {
        val ex = MediaExtractor()
        try {
            ex.setDataSource(path)
            val track = (0 until ex.trackCount).firstOrNull {
                ex.getTrackFormat(it).getString(MediaFormat.KEY_MIME)?.startsWith("audio/") == true
            } ?: throw IllegalStateException("no audio track")
            ex.selectTrack(track)
            val format = ex.getTrackFormat(track)
            val codec = MediaCodec.createDecoderByType(format.getString(MediaFormat.KEY_MIME)!!)
            try {
                codec.configure(format, null, null, 0)
                codec.start()
                return drain(ex, codec, format)
            } finally {
                try { codec.stop() } catch (e: Exception) { }
                codec.release()
            }
        } finally {
            ex.release()
        }
    }

    private fun drain(ex: MediaExtractor, codec: MediaCodec, input: MediaFormat): FloatArray {
        var rate = input.getInteger(MediaFormat.KEY_SAMPLE_RATE)
        var channels = input.getInteger(MediaFormat.KEY_CHANNEL_COUNT)
        var floatPcm = false
        // Size the buffer from the track duration so a long file is not grown by doubling (2x peak memory).
        val cap = MAX_SECONDS * 16_000
        val durS = if (input.containsKey(MediaFormat.KEY_DURATION)) input.getLong(MediaFormat.KEY_DURATION) / 1_000_000 else 60L
        var out = FloatArray(minOf(cap.toLong(), (durS + 2) * 16_000).toInt())
        var n = 0
        // Streaming linear resampler. ponytail: no low-pass before downsampling; Whisper copes, add a FIR if accuracy suffers.
        var step = rate / 16_000.0
        var t = 0.0
        var idx = 0L
        var prev = 0f
        val info = MediaCodec.BufferInfo()
        var inputDone = false
        while (true) {
            if (!inputDone) {
                val i = codec.dequeueInputBuffer(10_000)
                if (i >= 0) {
                    val buf = codec.getInputBuffer(i)!!
                    val size = ex.readSampleData(buf, 0)
                    if (size < 0) {
                        codec.queueInputBuffer(i, 0, 0, 0, MediaCodec.BUFFER_FLAG_END_OF_STREAM)
                        inputDone = true
                    } else {
                        codec.queueInputBuffer(i, 0, size, ex.sampleTime, 0)
                        ex.advance()
                    }
                }
            }
            val o = codec.dequeueOutputBuffer(info, 10_000)
            if (o == MediaCodec.INFO_OUTPUT_FORMAT_CHANGED) {
                val f = codec.outputFormat
                rate = f.getInteger(MediaFormat.KEY_SAMPLE_RATE)
                channels = f.getInteger(MediaFormat.KEY_CHANNEL_COUNT)
                floatPcm = f.containsKey(MediaFormat.KEY_PCM_ENCODING) &&
                    f.getInteger(MediaFormat.KEY_PCM_ENCODING) == android.media.AudioFormat.ENCODING_PCM_FLOAT
                step = rate / 16_000.0
            } else if (o >= 0) {
                val buf = codec.getOutputBuffer(o)!!.order(java.nio.ByteOrder.nativeOrder())
                buf.position(info.offset); buf.limit(info.offset + info.size)
                val frames = info.size / ((if (floatPcm) 4 else 2) * channels)
                for (fr in 0 until frames) {
                    var sum = 0f
                    for (c in 0 until channels) sum += if (floatPcm) buf.float else buf.short / 32768f
                    val s = sum / channels
                    while (t <= idx) {
                        val v = prev + (s - prev) * (t - (idx - 1)).toFloat()
                        if (n == cap) break
                        if (n == out.size) out = out.copyOf(minOf(out.size * 2, cap))
                        out[n++] = v
                        t += step
                    }
                    prev = s
                    idx++
                }
                codec.releaseOutputBuffer(o, false)
                if (info.flags and MediaCodec.BUFFER_FLAG_END_OF_STREAM != 0 || n >= MAX_SECONDS * 16_000) break
            }
        }
        return if (n == out.size) out else out.copyOf(n)
    }
}
