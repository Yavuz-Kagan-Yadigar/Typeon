package com.p2p.messenger.ui

import android.content.res.ColorStateList
import android.view.View
import android.widget.EditText
import android.widget.ImageButton
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.lifecycleScope
import com.google.android.material.color.MaterialColors
import com.p2p.messenger.P2PLib
import com.p2p.messenger.R
import com.p2p.messenger.util.ComposeMenu
import com.p2p.messenger.util.MessageMenu
import com.p2p.messenger.util.ScheduleMessage
import com.p2p.messenger.util.formatAbsoluteTime
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

// The input bar's "+" menu and scheduled messages, for the 1:1 and group chat screens.

/** Opens the "+" menu. File and camera click the hidden input bar buttons, whose handlers already exist. */
internal fun AppCompatActivity.showComposeMenu(disappearSecs: Int, scheduled: Boolean, onDisappear: () -> Unit, onSchedule: () -> Unit) {
    val items = listOf(
        ComposeMenu.Item(R.drawable.ic_attach, getString(R.string.compose_file)) { findViewById<View>(R.id.btnAttach).performClick() },
        ComposeMenu.Item(R.drawable.ic_camera, getString(R.string.compose_camera)) { findViewById<View>(R.id.btnCamera).performClick() },
        ComposeMenu.Item(R.drawable.ic_chat_timer, getString(if (disappearSecs > 0) R.string.compose_disappear_off else R.string.disappear_title), onDisappear),
        ComposeMenu.Item(R.drawable.ic_schedule, getString(if (scheduled) R.string.schedule_off else R.string.schedule_title), onSchedule),
    )
    ComposeMenu.show(findViewById(R.id.layoutMessageInput), items)
}

/**
 * "+" > Schedule: picks a time and from then on everything sent in this chat (text, files, stickers, voice) waits for
 * it at the recipient's server, until it is turned off again from the same menu. With a time already set, turns it
 * off. 1:1 when `groupId` is empty.
 */
internal fun AppCompatActivity.toggleSchedule(peerFp: String, groupId: String, adapter: SimpleChatAdapter) {
    if (adapter.armedAt != null) {
        setArmedSchedule(peerFp, groupId, adapter, null)
        return
    }
    ScheduleMessage.pick(this) { at ->
        lifecycleScope.launch {
            val result = withContext(Dispatchers.IO) {
                try { P2PLib.armSchedule(peerFp, groupId, at) } catch (e: Throwable) { "Error: ${e.message}" }
            }
            if (result.startsWith("Error:")) {
                Toast.makeText(this@toggleSchedule, ScheduleMessage.errorText(this@toggleSchedule, result), Toast.LENGTH_LONG).show()
                return@launch
            }
            showArmedSchedule(adapter, at)
            Toast.makeText(this@toggleSchedule, getString(R.string.schedule_done, formatAbsoluteTime(at)), Toast.LENGTH_LONG).show()
        }
    }
}

/** Sets or (`at` null) clears the chat's schedule, in the core and on screen. */
internal fun AppCompatActivity.setArmedSchedule(peerFp: String, groupId: String, adapter: SimpleChatAdapter, at: Long?) {
    showArmedSchedule(adapter, at)
    // Not `lifecycleScope`: this also runs from onDestroy, when that scope is already cancelled.
    Thread { try { P2PLib.armSchedule(peerFp, groupId, at ?: 0L) } catch (e: Throwable) { } }.start()
}

/** While a time is set, the "+" button is a clock and the empty input says when things go out. */
private fun AppCompatActivity.showArmedSchedule(adapter: SimpleChatAdapter, at: Long?) {
    adapter.armedAt = at
    val plus = findViewById<ImageButton>(R.id.btnPlus)
    plus.setImageResource(if (at != null) R.drawable.ic_schedule else R.drawable.ic_add)
    plus.imageTintList = if (at != null) ColorStateList.valueOf(MaterialColors.getColor(plus, androidx.appcompat.R.attr.colorPrimary)) else null
    findViewById<EditText>(R.id.edtMessage).hint =
        if (at != null) getString(R.string.schedule_label, formatAbsoluteTime(at)) else getString(R.string.hint_message)
}

/** Long press on my scheduled text not due yet: edit, delete (it never goes out) or copy it. `true` when it was one. */
internal fun AppCompatActivity.showScheduledMenu(adapter: SimpleChatAdapter, item: SimpleChatAdapter.Item, bubble: View, edit: () -> Unit, copy: () -> Unit): Boolean {
    if (adapter.scheduledAt(item) == null) return false
    MessageMenu.show(bubble, true, listOf(
        MessageMenu.Entry(R.drawable.ic_menu_edit, getString(R.string.action_edit_message), edit),
        MessageMenu.Entry(R.drawable.ic_menu_delete, getString(R.string.action_delete_message)) {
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
