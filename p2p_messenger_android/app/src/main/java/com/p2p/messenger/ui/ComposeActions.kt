package com.p2p.messenger.ui

import android.app.AlertDialog
import android.content.res.ColorStateList
import android.graphics.Canvas
import android.graphics.ColorFilter
import android.graphics.Paint
import android.graphics.Path
import android.graphics.PixelFormat
import android.graphics.drawable.Drawable
import android.os.Handler
import android.os.Looper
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
import org.json.JSONArray
import org.json.JSONObject

// The input bar's "+" menu and scheduled messages, for the 1:1 and group chat screens.

/** Opens the "+" menu. File and camera click the hidden input bar buttons, whose handlers already exist. */
/** `chatTools` false (Saved messages): only file and camera, no disappearing or scheduled sends. */
internal fun AppCompatActivity.showComposeMenu(disappearSecs: Int, scheduled: Boolean, chatTools: Boolean = true, onDisappear: () -> Unit, onSchedule: () -> Unit) {
    val items = listOfNotNull(
        ComposeMenu.Item(R.drawable.ic_attach, getString(R.string.compose_file)) { findViewById<View>(R.id.btnAttach).performClick() },
        ComposeMenu.Item(R.drawable.ic_camera, getString(R.string.compose_camera)) { findViewById<View>(R.id.btnCamera).performClick() },
        if (chatTools) ComposeMenu.Item(R.drawable.ic_chat_timer, getString(if (disappearSecs > 0) R.string.compose_disappear_off else R.string.disappear_title), onDisappear) else null,
        if (chatTools) ComposeMenu.Item(R.drawable.ic_schedule, getString(if (scheduled) R.string.schedule_off else R.string.schedule_title), onSchedule) else null,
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

/**
 * The outbox tab: a small bulge standing on the input bar (the whiteboard tab's outline, upside down) with a clock,
 * shown while this chat has scheduled or not yet delivered messages (`listOutbox`). A tap lists them: a scheduled one
 * can be edited or cancelled, an undelivered one cancelled. 1:1 when `groupId()` is empty.
 */
internal class OutboxTab(
    private val activity: AppCompatActivity,
    private val adapter: SimpleChatAdapter,
    private val peer: () -> String,
    private val groupId: () -> String,
) {
    private val tab: View = activity.findViewById(R.id.outboxHandle)
    private var entries: List<JSONObject> = emptyList()
    private val handler = Handler(Looper.getMainLooper())
    private val refreshRunnable = Runnable { refresh() }

    init {
        tab.background = Bulge(
            MaterialColors.getColor(activity, com.google.android.material.R.attr.colorSurfaceVariant, 0),
            androidx.core.content.ContextCompat.getDrawable(activity, R.drawable.ic_schedule)
        )
        // Over the bar's 1 dp outline, so the bulge and the bar read as one shape.
        tab.translationY = activity.resources.displayMetrics.density
        tab.setOnClickListener { showList() }
    }

    /** Debounced: a burst of status events reads the outbox once. */
    fun refreshSoon() {
        handler.removeCallbacks(refreshRunnable)
        handler.postDelayed(refreshRunnable, 500)
    }

    private fun refresh() {
        val p = peer()
        val g = groupId()
        activity.lifecycleScope.launch {
            val list = withContext(Dispatchers.IO) {
                try {
                    val a = JSONArray(P2PLib.listOutbox(p, g))
                    (0 until a.length()).map { a.getJSONObject(it) }
                } catch (e: Throwable) { emptyList() }
            }
            if (p != peer() || g != groupId()) return@launch
            entries = list
            tab.visibility = if (list.isEmpty()) View.GONE else View.VISIBLE
        }
    }

    private fun label(e: JSONObject): String {
        val text = com.p2p.messenger.util.Quote.plain(com.p2p.messenger.util.Forward.strip(e.optString("text"))).trim()
            .ifEmpty { activity.getString(R.string.lbl_last_file) }
        return if (e.optString("kind") == "scheduled") activity.getString(R.string.outbox_row_scheduled, formatAbsoluteTime(e.optLong("deliver_at")), text)
        else activity.getString(R.string.outbox_row_pending, text)
    }

    private fun showList() {
        val list = entries
        if (list.isEmpty()) return
        AlertDialog.Builder(activity)
            .setTitle(R.string.outbox_title)
            .setItems(list.map { label(it) }.toTypedArray()) { _, i -> showActions(list[i]) }
            .setNegativeButton(android.R.string.cancel, null)
            .show()
    }

    private fun showActions(e: JSONObject) {
        val scheduled = e.optString("kind") == "scheduled"
        val actions = mutableListOf<Pair<String, () -> Unit>>()
        if (scheduled && e.optBoolean("editable")) actions += activity.getString(R.string.action_edit_message) to { edit(e) }
        actions += activity.getString(if (scheduled) R.string.outbox_cancel_scheduled else R.string.outbox_cancel_pending) to { cancel(e, scheduled) }
        AlertDialog.Builder(activity)
            .setTitle(label(e))
            .setItems(actions.map { it.first }.toTypedArray()) { _, i -> actions[i].second() }
            .setNegativeButton(android.R.string.cancel, null)
            .show()
    }

    private fun edit(e: JSONObject) {
        val id = e.optString("id")
        val old = e.optString("text")
        val input = EditText(activity)
        com.p2p.messenger.util.Quote.attach(input)
        input.setText(com.p2p.messenger.util.Forward.strip(old))
        AlertDialog.Builder(activity)
            .setTitle(R.string.action_edit_message)
            .setView(input)
            .setPositiveButton(R.string.action_edit_message) { _, _ ->
                if (input.text.isBlank()) return@setPositiveButton
                // An edit keeps the "Forwarded" label (same as the bubble's edit).
                val newText = input.text.toString().let { if (com.p2p.messenger.util.Forward.isForwarded(old)) com.p2p.messenger.util.Forward.mark(it) else it }
                val p = peer()
                val g = groupId()
                activity.lifecycleScope.launch {
                    val result = withContext(Dispatchers.IO) {
                        try { if (g.isEmpty()) P2PLib.editMessage(p, id, newText) else P2PLib.editGroupMessage(g, id, newText) } catch (t: Throwable) { "Error: ${t.message}" }
                    }
                    if (result.startsWith("Error:")) Toast.makeText(activity, R.string.error_edit_failed, Toast.LENGTH_SHORT).show()
                    else adapter.applyEdit(id, newText)
                    refreshSoon()
                }
            }
            .setNegativeButton(android.R.string.cancel, null)
            .show()
    }

    private fun cancel(e: JSONObject, scheduled: Boolean) {
        val ids = if (scheduled) listOf(e.optString("id")) else e.optJSONArray("ids")?.let { a -> (0 until a.length()).map { a.optString(it) } }.orEmpty()
        activity.lifecycleScope.launch {
            val done = withContext(Dispatchers.IO) {
                ids.filter { id -> try { if (scheduled) P2PLib.cancelScheduled(id) else P2PLib.cancelPendingMessage(id) } catch (t: Throwable) { false } }
            }
            if (scheduled) {
                if (done.isEmpty()) Toast.makeText(activity, R.string.schedule_cancel_failed, Toast.LENGTH_SHORT).show()
                done.forEach { adapter.removeMessage(it) }
            } else {
                // A cancelled send stays in the chat as failed (Retry is in its menu).
                done.forEach { adapter.applyStatus(it, SimpleChatAdapter.Status.ERROR) }
            }
            refreshSoon()
        }
    }

    /** The whiteboard pull tab's outline (WhiteboardPanel.TabDrawable) turned upside down, with a clock in it. */
    private class Bulge(fill: Int, private val icon: Drawable?) : Drawable() {
        private val paint = Paint(Paint.ANTI_ALIAS_FLAG).apply { color = fill; style = Paint.Style.FILL }
        private val path = Path()

        override fun draw(canvas: Canvas) {
            val w = bounds.width().toFloat()
            val h = bounds.height().toFloat()
            val shoulder = h * 0.7f
            val corner = h * 0.35f
            canvas.save()
            canvas.translate(bounds.left.toFloat(), bounds.top.toFloat())
            canvas.scale(1f, -1f, 0f, h / 2)
            path.rewind()
            path.moveTo(0f, 0f)
            path.quadTo(shoulder, 0f, shoulder, h * 0.5f)
            path.lineTo(shoulder, h - corner)
            path.quadTo(shoulder, h, shoulder + corner, h)
            path.lineTo(w - shoulder - corner, h)
            path.quadTo(w - shoulder, h, w - shoulder, h - corner)
            path.lineTo(w - shoulder, h * 0.5f)
            path.quadTo(w - shoulder, 0f, w, 0f)
            path.close()
            canvas.drawPath(path, paint)
            canvas.restore()
            icon?.let {
                val size = (h * 0.62f).toInt()
                val left = bounds.left + ((w - size) / 2).toInt()
                val top = bounds.top + (h * 0.12f).toInt()
                it.setBounds(left, top, left + size, top + size)
                it.draw(canvas)
            }
        }

        override fun setAlpha(alpha: Int) {}
        override fun setColorFilter(colorFilter: ColorFilter?) {}
        @Deprecated("Deprecated in Java")
        override fun getOpacity() = PixelFormat.TRANSLUCENT
    }
}
