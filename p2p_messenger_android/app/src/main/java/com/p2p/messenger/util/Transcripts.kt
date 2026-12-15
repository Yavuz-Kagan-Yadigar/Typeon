package com.p2p.messenger.util

import android.content.Context
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.p2p.messenger.R
import java.io.File

/**
 * Voice-message transcripts: plain sidecar files in `filesDir/transcripts/`,
 * one `<messageId>.txt` per message, plus an optional `<messageId>.meta`
 * (three lines: chat kind, chat id, chat name) so search results can open
 * the right chat. Internal storage only — never external, never synced.
 *
 * `SpeechRecognizer` cannot transcribe an audio file (see SpeechText.kt),
 * so this store is filled by whoever produces the text: a future native
 * on-device engine in the core batch calling [save], or a live re-listen
 * through [listenAndStore]. The bubble UI (SimpleChatAdapter, not owned
 * here) shows the text under the voice bubble and offers Transcribe /
 * Delete from its long-press menu — exact hook is in the agent report.
 */
object Transcripts {

    data class Hit(
        val messageId: String,
        val text: String,
        val snippet: String,
        val chatKind: String = "",
        val chatId: String = "",
        val chatName: String = "",
    )

    private fun dir(context: Context): File = File(context.filesDir, "transcripts").apply { mkdirs() }

    private fun safeId(messageId: String): String =
        messageId.replace(Regex("[^A-Za-z0-9_-]"), "_").take(128).ifEmpty { "_" }

    private fun textFile(context: Context, messageId: String) = File(dir(context), safeId(messageId) + ".txt")

    // Transcripts are message plaintext: sealed at rest like the history (vault-bound
    // KeystoreCrypto, history alias). Unreadable while the vault is closed.
    private fun writeSealed(file: File, text: String) =
        file.writeBytesAtomic(KeystoreCrypto.encrypt(text.toByteArray(Charsets.UTF_8), KeystoreCrypto.ALIAS_HISTORY))

    private fun readSealed(file: File): String? {
        if (!file.isFile) return null
        return String(KeystoreCrypto.decrypt(file.readBytes(), KeystoreCrypto.ALIAS_HISTORY), Charsets.UTF_8)
    }
    private fun metaFile(context: Context, messageId: String) = File(dir(context), safeId(messageId) + ".meta")

    fun save(context: Context, messageId: String, text: String, chatKind: String = "", chatId: String = "", chatName: String = "") {
        if (messageId.isEmpty()) return
        try {
            writeSealed(textFile(context, messageId), text)
            if (chatId.isNotEmpty()) {
                writeSealed(metaFile(context, messageId), "$chatKind\n$chatId\n$chatName")
            }
        } catch (e: Exception) { }
    }

    fun read(context: Context, messageId: String): String? {
        if (messageId.isEmpty()) return null
        return try {
            readSealed(textFile(context, messageId))?.takeIf { it.isNotBlank() }
        } catch (e: Exception) { null }
    }

    fun has(context: Context, messageId: String): Boolean = read(context, messageId) != null

    fun delete(context: Context, messageId: String) {
        try {
            textFile(context, messageId).delete()
            metaFile(context, messageId).delete()
        } catch (e: Exception) { }
    }

    private fun meta(context: Context, messageId: String): Triple<String, String, String> {
        return try {
            val lines = readSealed(metaFile(context, messageId))?.lines() ?: return Triple("", "", "")
            Triple(lines.getOrElse(0) { "" }, lines.getOrElse(1) { "" }, lines.getOrElse(2) { "" })
        } catch (e: Exception) { Triple("", "", "") }
    }

    /** Case-insensitive substring search over every stored transcript. */
    fun search(context: Context, query: String, limit: Int = 200): List<Hit> {
        val q = query.trim()
        if (q.isEmpty()) return emptyList()
        val files = dir(context).listFiles { f -> f.name.endsWith(".txt") } ?: return emptyList()
        val out = ArrayList<Hit>()
        for (file in files) {
            val text = try { readSealed(file) ?: continue } catch (e: Exception) { continue }
            val idx = text.indexOf(q, ignoreCase = true)
            if (idx < 0) continue
            val messageId = file.name.removeSuffix(".txt")
            val (kind, chatId, chatName) = meta(context, messageId)
            val from = (idx - 40).coerceAtLeast(0)
            val to = (idx + q.length + 80).coerceAtMost(text.length)
            val snippet = text.substring(from, to).replace('\n', ' ').trim()
            out.add(Hit(messageId, text, snippet, kind, chatId, chatName))
            if (out.size >= limit) break
        }
        return out
    }

    /**
     * Live re-listen: plays nothing — the user plays the voice message aloud
     * near the microphone while this listens once (SpeechText), and the
     * result is stored for [messageId]. This is the only transcription path
     * the platform SpeechRecognizer offers; a file engine must replace it.
     */
    fun listenAndStore(
        context: Context,
        messageId: String,
        chatKind: String = "",
        chatId: String = "",
        chatName: String = "",
        onDone: (String) -> Unit = {},
        onError: (Int) -> Unit = {},
    ): SpeechText.Session? {
        if (!SpeechText.isEnabled(context)) { onError(-1); return null }
        return SpeechText.listenOnce(context.applicationContext,
            onResult = { text ->
                if (text.isNotBlank()) save(context, messageId, text, chatKind, chatId, chatName)
                onDone(text)
            },
            onError = onError)
    }

    /** Transcript view dialog with a Delete button. Entry point for bubble/MediaViewer hooks. */
    fun showDialog(activity: AppCompatActivity, messageId: String) {
        val text = read(activity, messageId)
        if (text == null) {
            Toast.makeText(activity, R.string.feature_transcript_none, Toast.LENGTH_SHORT).show()
            return
        }
        val pad = (16 * activity.resources.displayMetrics.density).toInt()
        val body = TextView(activity).apply {
            setPadding(pad, pad / 2, pad, pad / 2)
            this.text = text
            setTextIsSelectable(true)
        }
        MaterialAlertDialogBuilder(activity)
            .setTitle(R.string.feature_transcript_title)
            .setView(body)
            .setNeutralButton(R.string.feature_transcript_delete) { _, _ ->
                delete(activity, messageId)
                Toast.makeText(activity, R.string.feature_transcript_deleted, Toast.LENGTH_SHORT).show()
            }
            .setNegativeButton(android.R.string.ok, null)
            .show()
    }
}
