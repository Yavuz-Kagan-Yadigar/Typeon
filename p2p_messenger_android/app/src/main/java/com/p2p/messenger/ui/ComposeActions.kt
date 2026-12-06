package com.p2p.messenger.ui

import android.view.View
import android.widget.EditText
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.lifecycleScope
import com.p2p.messenger.P2PLib
import com.p2p.messenger.R
import com.p2p.messenger.util.ComposeMenu
import com.p2p.messenger.util.MessageMenu
import com.p2p.messenger.util.ScheduleMessage
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject

// The input bar's "+" menu and scheduled messages, for the 1:1 and group chat screens.

/** Opens the "+" menu. File and camera click the hidden input bar buttons, whose handlers already exist. */
internal fun AppCompatActivity.showComposeMenu(disappearSecs: Int, onDisappear: () -> Unit, onSchedule: () -> Unit) {
    val items = listOf(
        ComposeMenu.Item(R.drawable.ic_attach, getString(R.string.compose_file), ComposeMenu.COLOR_FILE) { findViewById<View>(R.id.btnAttach).performClick() },
        ComposeMenu.Item(R.drawable.ic_camera, getString(R.string.compose_camera), ComposeMenu.COLOR_CAMERA) { findViewById<View>(R.id.btnCamera).performClick() },
        ComposeMenu.Item(
            R.drawable.ic_chat_timer,
            getString(if (disappearSecs > 0) R.string.compose_disappear_off else R.string.disappear_title),
            ComposeMenu.COLOR_DISAPPEAR,
            onDisappear,
        ),
        ComposeMenu.Item(R.drawable.ic_schedule, getString(R.string.schedule_title), ComposeMenu.COLOR_SCHEDULE, onSchedule),
    )
    ComposeMenu.show(findViewById(R.id.layoutMessageInput), items)
}

/**
 * Schedules the typed text (1:1 when `groupId` is empty): picks the time, hands it to the core, then shows the bubble
 * with its due time. [addBubble] adds the bubble to the chat's adapter.
 */
internal fun AppCompatActivity.scheduleTypedMessage(peerFp: String, groupId: String, addBubble: (SimpleChatAdapter.Item) -> Unit) {
    val input = findViewById<EditText>(R.id.edtMessage)
    val text = input.text.toString().trim()
    if (text.isEmpty()) {
        Toast.makeText(this, R.string.schedule_type_first, Toast.LENGTH_SHORT).show()
        return
    }
    ScheduleMessage.pick(this) { at ->
        lifecycleScope.launch {
            val result = withContext(Dispatchers.IO) {
                try { P2PLib.scheduleMessage(peerFp, groupId, text, at) } catch (e: Throwable) { "Error: ${e.message}" }
            }
            val id = if (result.startsWith("Error:")) null else try { JSONObject(result).optString("message_id").ifEmpty { null } } catch (e: Exception) { null }
            if (id == null) {
                Toast.makeText(this@scheduleTypedMessage, ScheduleMessage.errorText(this@scheduleTypedMessage, result), Toast.LENGTH_LONG).show()
                return@launch
            }
            if (input.text.toString().trim() == text) input.setText("")
            addBubble(SimpleChatAdapter.Item(messageId = id, text = text, isMine = true, status = SimpleChatAdapter.Status.SCHEDULED, timestamp = at, sentAtMs = at))
            Toast.makeText(this@scheduleTypedMessage, R.string.schedule_done, Toast.LENGTH_SHORT).show()
        }
    }
}

/** Long press on my scheduled message not due yet: cancel it, or copy its text. `true` when it was one. */
internal fun AppCompatActivity.showScheduledMenu(adapter: SimpleChatAdapter, item: SimpleChatAdapter.Item, bubble: View, copy: () -> Unit): Boolean {
    if (adapter.scheduledAt(item) == null) return false
    MessageMenu.show(bubble, true, listOf(
        MessageMenu.Entry(R.drawable.ic_menu_delete, getString(R.string.schedule_cancel)) {
            lifecycleScope.launch {
                val ok = withContext(Dispatchers.IO) { try { P2PLib.cancelScheduled(item.messageId) } catch (e: Throwable) { false } }
                if (ok) adapter.removeMessage(item.messageId)
                else Toast.makeText(this@showScheduledMenu, R.string.schedule_cancel_failed, Toast.LENGTH_SHORT).show()
            }
        },
        MessageMenu.Entry(R.drawable.ic_menu_copy, getString(R.string.lbl_copy), copy),
    ))
    return true
}
