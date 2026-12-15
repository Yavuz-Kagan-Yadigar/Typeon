package com.p2p.messenger.util

import android.content.Intent
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.lifecycle.lifecycleScope
import com.p2p.messenger.MainActivity
import com.p2p.messenger.P2PLib
import com.p2p.messenger.R
import com.p2p.messenger.ui.SimpleChatAdapter
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File

/**
 * Forwarding a message to another chat (WhatsApp pattern). The chat is
 * picked in the chat list like a share (see [ShareIntake.forward]).
 *
 * The "Forwarded" label travels as [MARK] at the start of the text (or of
 * the caption of a file): no protocol field, and clients that do not know
 * it show nothing, the characters are invisible.
 */
object Forward {
    private const val MARK = "⁤⁣"

    fun isForwarded(text: String) = text.startsWith(MARK)
    fun strip(text: String) = text.removePrefix(MARK)
    fun mark(text: String) = MARK + strip(text)

    /** Either [text] or [file] (with its name, type and caption). */
    class Pending(val text: String?, val file: File?, val fileName: String = "", val mimeType: String = "", val caption: String = "",
                  val durationMs: Int = 0) {
        /** A voice message: sent again as one (with its duration), not as a plain audio file. */
        val isVoice get() = file != null && mimeType.startsWith("audio/") && durationMs > 0

        /** A copy of [file]: the voice send deletes the file it is given. */
        fun voiceCopy(dir: File): File? = try {
            File(File(dir, "outgoing").apply { mkdirs() }, java.util.UUID.randomUUID().toString() + ".m4a").also { file!!.copyTo(it) }
        } catch (e: Exception) { null }
    }

    /** Stickers are not offered: sent as a file they would lose the sticker look. */
    fun canForward(item: SimpleChatAdapter.Item) =
        !item.isDeleted && item.attachment?.isSticker != true && !com.p2p.messenger.ui.Disappear.locked(item)

    fun start(activity: ComponentActivity, item: SimpleChatAdapter.Item) = start(activity, listOf(item))

    /** Several messages, sent in this order to the chat picked. */
    fun start(activity: ComponentActivity, all: List<SimpleChatAdapter.Item>) {
        // A disappearing message is never forwarded.
        val items = all.filterNot { com.p2p.messenger.ui.Disappear.locked(it) }
        if (items.isEmpty()) return
        activity.lifecycleScope.launch {
            // One unreadable attachment skips only that message; the rest still forward.
            val pending = ArrayList<Pending>()
            var firstFailure: String? = null
            for (item in items) {
                val attachment = item.attachment
                if (attachment == null) {
                    pending.add(Pending(mark(item.text), null))
                    continue
                }
                val path = withContext(Dispatchers.IO) {
                    try { P2PLib.getAttachmentPlaintextPath(attachment.fileId) } catch (e: Exception) { "Error: ${e.message}" }
                }
                if (path.startsWith("Error:")) {
                    if (firstFailure == null) firstFailure = path
                    continue
                }
                pending.add(Pending(null, File(path), attachment.fileName, attachment.mimeType, mark(item.caption), attachment.durationMs ?: 0))
            }
            if (firstFailure != null) {
                Toast.makeText(activity, coreErrorText(activity, firstFailure), Toast.LENGTH_SHORT).show()
            }
            if (pending.isNotEmpty()) open(activity, pending)
        }
    }

    /**
     * "Save": a copy goes straight to Saved messages (core chat "saved"), with the "Forwarded" label, no chat picker.
     * The plaintext file is copied first: the send takes over the file it is given.
     */
    fun save(activity: ComponentActivity, item: SimpleChatAdapter.Item) {
        if (!canForward(item)) return
        val app = activity.applicationContext
        val saved = com.p2p.messenger.ui.ChatActivity.SAVED_CHAT
        activity.lifecycleScope.launch {
            val result = withContext(Dispatchers.IO) {
                val attachment = item.attachment
                    ?: return@withContext try { P2PLib.sendMessage(saved, mark(item.text), null, null, 0L) } catch (e: Throwable) { "Error: ${e.message}" }
                val path = try { P2PLib.getAttachmentPlaintextPath(attachment.fileId) } catch (e: Throwable) { "Error: ${e.message}" }
                if (path.startsWith("Error:")) return@withContext path
                val copy = File(File(app.cacheDir, "outgoing").apply { mkdirs() }, java.util.UUID.randomUUID().toString())
                try {
                    File(path).copyTo(copy)
                    val preview = if (attachment.mimeType.startsWith("image/")) ImagePreview.compressFile(copy, 480, 85) else attachment.previewJpeg
                    P2PLib.prepareAndSendFile(saved, copy.absolutePath, attachment.fileName, attachment.mimeType, preview,
                        attachment.durationMs ?: -1, mark(item.caption), "", "", false)
                } catch (e: Throwable) {
                    "Error: ${e.message}"
                } finally {
                    copy.delete()
                }
            }
            Toast.makeText(app, if (result.startsWith("Error:")) coreErrorText(app, result) else app.getString(R.string.msg_saved_to_saved), Toast.LENGTH_SHORT).show()
        }
    }

    private fun open(activity: ComponentActivity, pending: List<Pending>) {
        ShareIntake.forward = pending
        activity.startActivity(
            Intent(activity, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP)
        )
        Toast.makeText(activity, R.string.msg_forward_pick_chat, Toast.LENGTH_LONG).show()
    }
}
