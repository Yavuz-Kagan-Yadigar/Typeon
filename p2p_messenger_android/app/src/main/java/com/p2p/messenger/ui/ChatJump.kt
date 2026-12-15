package com.p2p.messenger.ui

import android.net.Uri
import android.widget.EditText
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import androidx.core.view.ViewCompat
import androidx.lifecycle.lifecycleScope
import com.p2p.messenger.P2PLib
import com.p2p.messenger.R
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject

// Both chat screens: jumping to a search result, drafts and pasted media.

/** Intent extra of ChatActivity / GroupChatActivity: open the chat at this message (text or file id). */
const val EXTRA_JUMP_TO = "jump_to_message"

/**
 * The page around [messageId] (`historyAround`), in send order, and whether newer rows exist beyond it
 * (`newest_timestamp` set: the page does not reach the newest row). null when the message is not in the chat.
 */
private fun readAround(
    chat: String, messageId: String,
    text: (JSONObject) -> SimpleChatAdapter.Item, file: (JSONObject) -> SimpleChatAdapter.Item
): Pair<List<SimpleChatAdapter.Item>, Boolean>? = try {
    val obj = JSONObject(P2PLib.historyAround(chat, messageId, CHAT_PAGE_SIZE / 2))
    val msgs = obj.optJSONArray("messages")
    if (msgs == null) null else {
        val atts = obj.optJSONArray("attachments") ?: JSONArray()
        val items = (0 until msgs.length()).map { text(msgs.getJSONObject(it)) } +
            (0 until atts.length()).map { file(atts.getJSONObject(it)) }
        items.distinctBy { it.messageId }.sortedBy { it.orderKey } to !obj.isNull("newest_timestamp")
    }
} catch (e: Exception) {
    null
}

/**
 * The next page below a jump: texts archived after [afterText] (oldest first) and the attachments up to the
 * newest of them. The second value: more rows follow.
 */
private fun readNewer(
    afterFile: Long, texts: () -> String, files: (Long) -> String,
    text: (JSONObject) -> SimpleChatAdapter.Item, file: (JSONObject) -> SimpleChatAdapter.Item
): Pair<List<SimpleChatAdapter.Item>, Boolean>? = try {
    val t = JSONArray(texts()).let { a -> (0 until a.length()).map { text(a.getJSONObject(it)) } }
    val more = t.size >= CHAT_PAGE_SIZE
    // ponytail: more than one page of attachments inside one text page loses the oldest of them; "scroll to bottom" reloads the newest page.
    val upper = if (more) t.maxOf { it.timestamp } + 1 else Long.MAX_VALUE
    val f = JSONArray(files(upper)).let { a -> (0 until a.length()).map { file(a.getJSONObject(it)) } }.filter { it.timestamp > afterFile }
    (t + f) to more
} catch (e: Exception) {
    null
}

/**
 * Reads quoted messages that are not in the loaded page from the local archive (one `historyAround`
 * per id), so their quote box shows the real text and author instead of the placeholder. The rows go
 * to `adapter.quoteTargets` only: `localMessages` and the paging cursors stay as they are.
 * [onLoaded] runs on the main thread when at least one row was found.
 */
internal fun AppCompatActivity.loadQuoteTargets(
    chat: String, localMessages: List<SimpleChatAdapter.Item>, adapter: SimpleChatAdapter,
    text: (JSONObject) -> SimpleChatAdapter.Item, file: (JSONObject) -> SimpleChatAdapter.Item,
    stillSameChat: () -> Boolean, onLoaded: () -> Unit
) {
    val loaded = localMessages.mapTo(HashSet()) { it.messageId }
    val missing = localMessages.mapNotNull { it.replyToMessageId?.takeIf { id -> id != "null" } }
        .filter { it !in loaded && it !in adapter.quoteLookups }.distinct()
    if (missing.isEmpty()) return
    adapter.quoteLookups.addAll(missing)
    lifecycleScope.launch {
        val found = withContext(Dispatchers.IO) {
            missing.mapNotNull { id -> readAround(chat, id, text, file)?.first?.firstOrNull { it.messageId == id } }
        }
        if (found.isEmpty() || !stillSameChat()) return@launch
        found.forEach { adapter.quoteTargets[it.messageId] = it }
        onLoaded()
        // Only the rows that quote a found message: a full rebind redraws every bubble on screen.
        localMessages.forEachIndexed { i, item -> if (item.replyToMessageId in adapter.quoteTargets) adapter.notifyItemChanged(i) }
    }
}

/** Replaces the list with [page], keeps the downward paging state and highlights the target. */
private fun applyJumpPage(
    localMessages: MutableList<SimpleChatAdapter.Item>, adapter: SimpleChatAdapter, page: List<SimpleChatAdapter.Item>
) {
    localMessages.clear()
    localMessages.addAll(page)
    adapter.notifyDataSetChanged()
    adapter.dedupeByMessageId()
}

private fun appendNewer(
    localMessages: MutableList<SimpleChatAdapter.Item>, adapter: SimpleChatAdapter, page: List<SimpleChatAdapter.Item>
): Boolean {
    val existing = localMessages.mapTo(HashSet()) { it.messageId }
    val fresh = page.filter { it.messageId !in existing }
    if (fresh.isEmpty()) return false
    localMessages.addAll(fresh)
    localMessages.sortWith(compareBy { it.orderKey })
    adapter.notifyDataSetChanged()
    return true
}

/** [keepHighlighted]: a search jump keeps the highlight until the next match (scrollToMessage would fade it after 1.5 s). */
internal fun ChatActivity.jumpToMessage(messageId: String, keepHighlighted: Boolean = false) {
    if (!newerGap && localMessages.any { it.messageId == messageId }) {
        scrollToMessage(messageId)
        if (keepHighlighted) {
            replyHighlightHandler.removeCallbacksAndMessages(null)
            adapter.setHighlighted(messageId)
        }
        return
    }
    val peer = peerDeviceFingerprint
    jumpPending = true
    lifecycleScope.launch {
        val around = withContext(Dispatchers.IO) { readAround(peer, messageId, { itemFromHistoryJson(it) }, { attachmentItemFromJson(it) }) }
        if (peer != peerDeviceFingerprint) return@launch
        jumpPending = false
        if (around == null) {
            Toast.makeText(this@jumpToMessage, R.string.msg_search_target_missing, Toast.LENGTH_SHORT).show()
            if (localMessages.isEmpty()) loadHistoryIfAvailable(peer)
            return@launch
        }
        newerGap = around.second
        noMoreOlderHistory = false
        applyJumpPage(localMessages, adapter, around.first)
        resolveReplyLabels()
        scrollToMessage(messageId, jumpIfMissing = false)
        if (keepHighlighted) {
            replyHighlightHandler.removeCallbacksAndMessages(null)
            adapter.setHighlighted(messageId)
        }
    }
}

internal fun ChatActivity.loadNewerHistory() {
    if (!newerGap || loadingNewer || localMessages.isEmpty()) return
    loadingNewer = true
    val peer = peerDeviceFingerprint
    val afterText = localMessages.filter { it.attachment == null }.maxOfOrNull { it.timestamp } ?: 0L
    val afterFile = localMessages.filter { it.attachment != null }.maxOfOrNull { it.timestamp } ?: afterText
    lifecycleScope.launch {
        val page = withContext(Dispatchers.IO) {
            readNewer(afterFile, { P2PLib.getMessageHistorySince(peer, afterText, CHAT_PAGE_SIZE) },
                { P2PLib.listAttachmentsBefore(peer, it, CHAT_PAGE_SIZE) }, { itemFromHistoryJson(it) }, { attachmentItemFromJson(it) })
        }
        if (peer != peerDeviceFingerprint) return@launch
        loadingNewer = false
        if (page == null) return@launch
        newerGap = page.second
        if (appendNewer(localMessages, adapter, page.first)) resolveReplyLabels()
    }
}

/** [keepHighlighted]: see ChatActivity.jumpToMessage. */
internal fun GroupChatActivity.jumpToGroupMessage(messageId: String, keepHighlighted: Boolean = false) {
    if (!newerGap && localMessages.any { it.messageId == messageId }) {
        scrollToMessage(messageId)
        if (keepHighlighted) {
            replyHighlightHandler.removeCallbacksAndMessages(null)
            adapter.setHighlighted(messageId)
        }
        return
    }
    val gid = groupId
    jumpPending = true
    lifecycleScope.launch {
        val around = withContext(Dispatchers.IO) { readAround(gid, messageId, { itemFromGroupHistoryJson(it) }, { itemFromGroupAttachmentJson(it) }) }
        if (gid != groupId) return@launch
        jumpPending = false
        if (around == null) {
            Toast.makeText(this@jumpToGroupMessage, R.string.msg_search_target_missing, Toast.LENGTH_SHORT).show()
            if (localMessages.isEmpty()) loadGroupHistoryIfAvailable()
            return@launch
        }
        newerGap = around.second
        noMoreOlderHistory = false
        applyJumpPage(localMessages, adapter, around.first)
        resolveReplyLabels()
        scrollToMessage(messageId, jumpIfMissing = false)
        if (keepHighlighted) {
            replyHighlightHandler.removeCallbacksAndMessages(null)
            adapter.setHighlighted(messageId)
        }
    }
}

internal fun GroupChatActivity.loadNewerGroupHistory() {
    if (!newerGap || loadingNewer || localMessages.isEmpty()) return
    loadingNewer = true
    val gid = groupId
    val afterText = localMessages.filter { it.attachment == null }.maxOfOrNull { it.timestamp } ?: 0L
    val afterFile = localMessages.filter { it.attachment != null }.maxOfOrNull { it.timestamp } ?: afterText
    lifecycleScope.launch {
        val page = withContext(Dispatchers.IO) {
            readNewer(afterFile, { P2PLib.getGroupMessageHistorySince(gid, afterText, CHAT_PAGE_SIZE) },
                { P2PLib.listGroupAttachmentsBefore(gid, it, CHAT_PAGE_SIZE) }, { itemFromGroupHistoryJson(it) }, { itemFromGroupAttachmentJson(it) })
        }
        if (gid != groupId) return@launch
        loadingNewer = false
        if (page == null) return@launch
        newerGap = page.second
        if (appendNewer(localMessages, adapter, page.first)) resolveReplyLabels()
    }
}

/** Draft reads and writes, one at a time in call order: a send's clear is never overtaken by an older save. */
private val draftDispatcher = java.util.concurrent.Executors.newSingleThreadExecutor().asCoroutineDispatcher()

/** Stores the composer text of [chatId] (empty clears it). Off the main thread: the core lock.
 *  [loaded] false (the stored draft is not read yet): an empty composer must not clear it. */
internal fun saveDraft(chatId: String, text: String, loaded: Boolean = true) {
    if (!loaded && text.isEmpty()) return
    draftDispatcher.executor.execute { try { P2PLib.setDraft(chatId, text) } catch (e: Throwable) { } }
}

/** Puts the stored draft of [chatId] into [input], unless something (a share) was typed there meanwhile.
 *  [restoring] is true while the text is set, so the typing notice stays off; [loaded] runs once the draft was read. */
internal fun AppCompatActivity.restoreDraft(input: EditText, chatId: String, stillSame: () -> Boolean, loaded: () -> Unit, restoring: (Boolean) -> Unit) {
    lifecycleScope.launch {
        val text = withContext(draftDispatcher) { try { P2PLib.getDraft(chatId) } catch (e: Throwable) { "" } }
        if (!stillSame()) return@launch
        loaded()
        if (text.isEmpty() || !input.text.isNullOrEmpty()) return@launch
        restoring(true)
        input.setText(text)
        input.setSelection(input.text.length)
        restoring(false)
    }
}

/**
 * Images, videos and files pasted into the input (or inserted by the keyboard) go to [onUris]; plain text pastes as usual.
 * Only `content:` URIs: a `file:` URI would be opened with this app's own rights.
 */
internal fun AppCompatActivity.acceptPastedMedia(input: EditText, onUris: (List<Uri>) -> Unit) {
    ViewCompat.setOnReceiveContentListener(input, arrayOf("image/*", "video/*", "audio/*", "application/*")) { _, payload ->
        val split = payload.partition { it.uri != null }
        val media = split.first
        val uris = if (media == null) emptyList() else
            (0 until media.clip.itemCount).mapNotNull { media.clip.getItemAt(it).uri }
                // Not this app's own providers: a planted clip must not send its private files (same rule as ShareIntake).
                .filter { it.scheme == "content" && it.authority?.substringAfter('@')?.startsWith(packageName) != true }
        if (uris.isNotEmpty()) onUris(uris)
        split.second
    }
}
