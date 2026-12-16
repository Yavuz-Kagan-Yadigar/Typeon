package com.p2p.messenger.ui

import androidx.appcompat.app.AlertDialog
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import android.content.res.ColorStateList
import android.graphics.Canvas
import android.graphics.ColorFilter
import android.graphics.Paint
import android.graphics.Path
import android.graphics.PixelFormat
import android.graphics.drawable.Drawable
import android.graphics.drawable.GradientDrawable
import android.util.TypedValue
import android.view.Gravity
import android.view.ViewGroup
import android.widget.LinearLayout
import android.widget.TextView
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
internal fun AppCompatActivity.showComposeMenu(disappearSecs: Int, scheduled: Boolean, chatTools: Boolean = true, onShareContact: (() -> Unit)? = null, onDisappear: () -> Unit, onSchedule: () -> Unit) {
    val items = listOfNotNull(
        ComposeMenu.Item(R.drawable.ic_attach, getString(R.string.compose_file)) { findViewById<View>(R.id.btnAttach).performClick() },
        ComposeMenu.Item(R.drawable.ic_camera, getString(R.string.compose_camera)) { findViewById<View>(R.id.btnCamera).performClick() },
        if (onShareContact != null) ComposeMenu.Item(R.drawable.ic_contacts, getString(R.string.feature_share_contact), onShareContact) else null,
        if (chatTools) ComposeMenu.Item(R.drawable.ic_send_timer, getString(if (disappearSecs > 0) R.string.compose_disappear_off else R.string.disappear_title), onDisappear) else null,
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
                Toast.makeText(this@toggleSchedule, getString(R.string.schedule_failed), Toast.LENGTH_LONG).show()
                return@launch
            }
            showArmedSchedule(adapter, at)
            Toast.makeText(this@toggleSchedule, getString(R.string.schedule_done, formatAbsoluteTime(at)), Toast.LENGTH_LONG).show()
        }
    }
}

/** One shared worker for armSchedule calls: serialized (call order = apply order) instead of a
 *  raw thread per call, and it outlives a screen because onDestroy also goes through here. */
private val armedScheduleWorker = java.util.concurrent.Executors.newSingleThreadExecutor { r ->
    Thread(r, "arm-schedule").apply { isDaemon = true }
}

/** Sets or (`at` null) clears the chat's schedule, in the core and on screen. */
internal fun AppCompatActivity.setArmedSchedule(peerFp: String, groupId: String, adapter: SimpleChatAdapter, at: Long?) {
    showArmedSchedule(adapter, at)
    // Not `lifecycleScope`: this also runs from onDestroy, when that scope is already cancelled.
    armedScheduleWorker.execute { try { P2PLib.armSchedule(peerFp, groupId, at ?: 0L) } catch (e: Throwable) { } }
}

/** While a time is set, the "+" button is a clock and the empty input says when things go out. */
private fun AppCompatActivity.showArmedSchedule(adapter: SimpleChatAdapter, at: Long?) {
    adapter.armedAt = at
    Disappear.showMode(findViewById(R.id.btnSend), scheduled = at != null)
    val plus = findViewById<ImageButton>(R.id.btnPlus)
    plus.setImageResource(if (at != null) R.drawable.ic_schedule else R.drawable.ic_add)
    plus.imageTintList = if (at != null) ColorStateList.valueOf(MaterialColors.getColor(plus, androidx.appcompat.R.attr.colorPrimary)) else ColorStateList.valueOf(MaterialColors.getColor(plus, com.google.android.material.R.attr.colorOnPrimaryContainer))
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
 * shown while this chat has scheduled messages (`listOutbox`). A tap slides up a panel listing them; tap or
 * long-press on one opens the message card menu: edit (text) or cancel. 1:1 when `groupId()` is empty.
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
    private var sheet: com.google.android.material.bottomsheet.BottomSheetDialog? = null
    private val rows = LinearLayout(activity).apply { orientation = LinearLayout.VERTICAL }

    init {
        tab.background = Bulge(
            MaterialColors.getColor(activity, com.google.android.material.R.attr.colorSecondaryContainer, 0),
            androidx.core.content.ContextCompat.getDrawable(activity, R.drawable.ic_schedule),
            // The input bar's own outline (message_bar_pill.xml), continued around the bulge.
            MaterialColors.getColor(activity, com.google.android.material.R.attr.colorOutline, 0),
            activity.resources.displayMetrics.density
        )
        // The base sits on the middle of the bar's 1 dp outline; the strip under it (Bulge `foot`) hides that outline.
        tab.translationY = 1.5f * activity.resources.displayMetrics.density
        tab.setOnClickListener { showList() }
        activity.lifecycle.addObserver(object : androidx.lifecycle.DefaultLifecycleObserver {
            override fun onDestroy(owner: androidx.lifecycle.LifecycleOwner) { sheet?.dismiss() }
        })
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
            val open = sheet?.isShowing == true
            if (open && list.isEmpty()) sheet?.dismiss() else if (open) fillRows()
            tab.visibility = if (list.isEmpty()) View.GONE else if (open) View.INVISIBLE else View.VISIBLE
        }
    }

    private fun label(e: JSONObject): String {
        val text = com.p2p.messenger.util.Quote.plain(com.p2p.messenger.util.Forward.strip(e.optString("text"))).trim()
            .ifEmpty { activity.getString(R.string.lbl_last_file) }
        return activity.getString(R.string.outbox_row_scheduled, formatAbsoluteTime(e.optLong("deliver_at")), text)
    }

    /** The list slides up as a bottom sheet (drag down, tap outside or back closes it), topped by the same bulge. */
    private fun showList() {
        if (entries.isEmpty() || sheet?.isShowing == true) return
        // If a previous sheet was destroyed without its dismiss listener running, rows still has
        // a parent: detach first or addView below throws "already has a parent".
        (rows.parent as? android.view.ViewGroup)?.removeView(rows)
        sheet = null
        val dp = activity.resources.displayMetrics.density
        val fill = MaterialColors.getColor(activity, com.google.android.material.R.attr.colorSecondaryContainer, 0)
        val root = LinearLayout(activity).apply { orientation = LinearLayout.VERTICAL }
        root.addView(View(activity).apply {
            background = Bulge(fill, androidx.core.content.ContextCompat.getDrawable(activity, R.drawable.ic_schedule))
            contentDescription = activity.getString(R.string.outbox_title)
            setOnClickListener { sheet?.dismiss() }
        }, LinearLayout.LayoutParams((96 * dp).toInt(), (26 * dp).toInt()).apply {
            gravity = Gravity.CENTER_HORIZONTAL
            bottomMargin = -1 // under the panel's top edge: no seam between the two
        })
        val panel = LinearLayout(activity).apply {
            orientation = LinearLayout.VERTICAL
            background = GradientDrawable().apply {
                setColor(fill)
                val hc = com.p2p.messenger.util.ThemePrefs.hcStrokePx(activity)
                if (hc > 0f) setStroke(hc.toInt(), MaterialColors.getColor(activity, com.google.android.material.R.attr.colorOutline, 0))
                val r = 20 * dp
                cornerRadii = floatArrayOf(r, r, r, r, 0f, 0f, 0f, 0f)
            }
            setPadding(0, (4 * dp).toInt(), 0, (32 * dp).toInt())
        }
        panel.addView(TextView(activity).apply {
            setText(R.string.outbox_title)
            textSize = 16f
            setTypeface(typeface, android.graphics.Typeface.BOLD)
            setPadding((20 * dp).toInt(), (8 * dp).toInt(), (20 * dp).toInt(), (8 * dp).toInt())
        })
        panel.addView(androidx.core.widget.NestedScrollView(activity).apply { addView(rows) })
        root.addView(panel)
        fillRows()
        sheet = com.google.android.material.bottomsheet.BottomSheetDialog(activity).apply {
            setContentView(root)
            behavior.skipCollapsed = true
            behavior.state = com.google.android.material.bottomsheet.BottomSheetBehavior.STATE_EXPANDED
            // The bulge needs the sheet's own (opaque, rounded) background gone. Set here: the behaviour paints it on first layout.
            setOnShowListener { (root.parent as? View)?.background = null }
            setOnDismissListener {
                (rows.parent as? ViewGroup)?.removeView(rows)
                if (sheet === this) sheet = null
                if (entries.isNotEmpty()) tab.visibility = View.VISIBLE
            }
            show()
        }
        tab.visibility = View.INVISIBLE // it "rose" into the sheet
    }

    private fun fillRows() {
        val dp = activity.resources.displayMetrics.density
        val ripple = TypedValue().also { activity.theme.resolveAttribute(android.R.attr.selectableItemBackground, it, true) }.resourceId
        rows.removeAllViews()
        for (e in entries) rows.addView(TextView(activity).apply {
            text = label(e)
            textSize = 15f
            maxLines = 3
            ellipsize = android.text.TextUtils.TruncateAt.END
            minHeight = (48 * dp).toInt()
            gravity = Gravity.CENTER_VERTICAL
            setPadding((20 * dp).toInt(), (8 * dp).toInt(), (20 * dp).toInt(), (8 * dp).toInt())
            if (ripple != 0) setBackgroundResource(ripple)
            setOnClickListener { showActions(e, it) }
            setOnLongClickListener { showActions(e, it); true }
        })
    }

    private fun showActions(e: JSONObject, row: View) {
        val actions = mutableListOf<MessageMenu.Entry>()
        if (e.optBoolean("editable")) actions += MessageMenu.Entry(R.drawable.ic_menu_edit, activity.getString(R.string.action_edit_message)) { edit(e) }
        actions += MessageMenu.Entry(R.drawable.ic_menu_delete, activity.getString(R.string.outbox_cancel_scheduled)) { cancel(e) }
        MessageMenu.show(row, true, actions)
    }

    private fun edit(e: JSONObject) {
        val id = e.optString("id")
        val old = e.optString("text")
        val input = EditText(activity)
        com.p2p.messenger.util.Quote.attach(input)
        input.setText(com.p2p.messenger.util.Forward.strip(old))
        MaterialAlertDialogBuilder(activity)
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

    private fun cancel(e: JSONObject) {
        val id = e.optString("id")
        activity.lifecycleScope.launch {
            val done = withContext(Dispatchers.IO) { try { P2PLib.cancelScheduled(id) } catch (t: Throwable) { false } }
            if (done) adapter.removeMessage(id) else Toast.makeText(activity, R.string.schedule_cancel_failed, Toast.LENGTH_SHORT).show()
            refreshSoon()
        }
    }

    /** The whiteboard pull tab's outline (WhiteboardPanel.TabDrawable) turned upside down, with a clock in it.
     *  [outline] 0: no outline (the sheet's bulge). */
    private class Bulge(fill: Int, private val icon: Drawable?, outline: Int = 0, dp: Float = 1f) : Drawable() {
        private val paint = Paint(Paint.ANTI_ALIAS_FLAG).apply { color = fill; style = Paint.Style.FILL }
        private val stroke = if (outline == 0) null else Paint(Paint.ANTI_ALIAS_FLAG).apply {
            color = outline; style = Paint.Style.STROKE; strokeWidth = dp
        }
        private val path = Path()
        /** Outlined bulge: a strip of fill under the base that covers the bar's own outline there. */
        private val foot = if (outline == 0) 0f else dp

        override fun draw(canvas: Canvas) {
            val w = bounds.width().toFloat()
            // Room for half the stroke at the top, so it is not clipped.
            val h = bounds.height().toFloat() - (stroke?.strokeWidth ?: 0f) / 2 - foot
            val shoulder = h * 0.7f
            val corner = h * 0.35f
            canvas.save()
            canvas.translate(bounds.left.toFloat(), bounds.top.toFloat())
            canvas.scale(1f, -1f, 0f, bounds.height() / 2f)
            // Up to the bar's top edge, past the base: two anti-aliased edges meeting at the base let the bar's outline show through.
            if (foot > 0f) canvas.drawRect(0f, 0f, w, foot * 1.5f, paint)
            canvas.translate(0f, foot)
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
            // The outline on an open path: the base edge joins the bar and gets none.
            stroke?.let {
                path.rewind()
                path.moveTo(0f, 0f)
                path.quadTo(shoulder, 0f, shoulder, h * 0.5f)
                path.lineTo(shoulder, h - corner)
                path.quadTo(shoulder, h, shoulder + corner, h)
                path.lineTo(w - shoulder - corner, h)
                path.quadTo(w - shoulder, h, w - shoulder, h - corner)
                path.lineTo(w - shoulder, h * 0.5f)
                path.quadTo(w - shoulder, 0f, w, 0f)
                canvas.drawPath(path, it)
            }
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
