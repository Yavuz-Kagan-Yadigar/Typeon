package com.p2p.messenger.ui

import androidx.appcompat.app.AlertDialog
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import android.content.Context
import android.widget.LinearLayout
import android.widget.TextView
import com.google.android.material.slider.Slider
import com.p2p.messenger.R

/**
 * Disappearing messages: the compose menu's timer (ui/ComposeActions.kt) turns the chat's disappearing mode on, change or off. While it is on, everything
 * sent in the chat (text, files, voice, stickers) carries the timer; the core stamps it (`disappear_mode`). Each message keeps
 * its own timer (Rust `MessageContent::Text.expire_secs`). A received one counts down from when it is on screen on this device, never from when
 * it was sent, so a late delivery does not shorten it. The bubble side (pulsing edge, time left, slide-out) is in
 * SimpleChatAdapter; the core clears the archive on its own clock (`expire_due`).
 */
object Disappear {
    /** Timer choices in seconds; the labels are `R.array.disappear_stop_labels`. The desktop has the same stops. */
    private val STOPS = intArrayOf(10, 30, 60, 5 * 60, 15 * 60, 30 * 60, 3600, 3 * 3600, 6 * 3600, 24 * 3600, 3 * 24 * 3600, 7 * 24 * 3600)

    /** The stop picked last, offered first next time (this process only). */
    private var lastStop = 6

    /** Time left, never more than the timer: a received message not on screen yet holds a later cap. */
    private fun leftMs(item: SimpleChatAdapter.Item, now: Long): Long =
        (item.expireAtMs - now).coerceIn(0L, item.expireSecs * 1000L)

    /** "42 s", "12 min", "5 h", "3 days", rounded up. */
    fun formatLeft(ctx: Context, item: SimpleChatAdapter.Item, now: Long): String {
        val s = (leftMs(item, now) + 999) / 1000
        return when {
            s < 60 -> ctx.getString(R.string.disappear_left_s, s.toInt())
            s < 3600 -> ctx.getString(R.string.disappear_left_min, ((s + 59) / 60).toInt())
            s < 86_400 -> ctx.getString(R.string.disappear_left_h, ((s + 3599) / 3600).toInt())
            else -> ctx.getString(R.string.disappear_left_d, ((s + 86_399) / 86_400).toInt())
        }
    }

    /** A received message from a live event: (timer, expiry) from the event JSON; (0, 0) for an ordinary message. */
    fun fromEvent(obj: org.json.JSONObject): Pair<Int, Long> {
        val secs = obj.optLong("expire_secs", 0L).toInt()
        if (secs <= 0) return 0 to 0L
        return secs to (obj.optLong("expire_at_ms", 0L).takeIf { it > 0 } ?: (System.currentTimeMillis() + secs * 1000L))
    }

    /**
     * The Send button shows the chat's disappearing mode (burning letter) and armed schedule (clock); with both it widens
     * into a pill with the two icons. Each call changes one of the two; the other is kept on the button (view tags,
     * keyed by the ids of the button and of the "+" button).
     */
    fun showMode(button: android.widget.ImageView, secs: Int = button.getTag(R.id.btnSend) as? Int ?: 0, scheduled: Boolean = button.getTag(R.id.btnPlus) == true) {
        button.setTag(R.id.btnSend, secs)
        button.setTag(R.id.btnPlus, scheduled)
        val ctx = button.context
        val dp = ctx.resources.displayMetrics.density
        val both = secs > 0 && scheduled
        if (both) {
            val half = (28 * dp).toInt()
            button.setImageDrawable(android.graphics.drawable.LayerDrawable(arrayOf(
                ctx.getDrawable(R.drawable.ic_schedule)!!.mutate(), ctx.getDrawable(R.drawable.ic_send_timer)!!.mutate(),
            )).apply { setLayerInset(0, 0, 0, half, 0); setLayerInset(1, half, 0, 0, 0) })
        } else {
            button.setImageResource(if (secs > 0) R.drawable.ic_send_timer else if (scheduled) R.drawable.ic_schedule else R.drawable.ic_send_cloud)
        }
        val w = ((if (both) 76 else 48) * dp).toInt()
        if (button.layoutParams.width != w) button.layoutParams = button.layoutParams.apply { width = w }
    }

    /** The chat top bar's clock: turns the mode off at once when it is on, else opens the picker. [onPick] gets the new mode (0 = off). */
    fun tapClock(ctx: Context, current: Int, onPick: (Int) -> Unit) {
        if (current > 0) {
            onPick(0)
            android.widget.Toast.makeText(ctx, R.string.disappear_turned_off, android.widget.Toast.LENGTH_SHORT).show()
        } else {
            pick(ctx, onPick)
        }
    }

    /** The timer picker (mode off only, see [tapClock]). [onPick] gets the new mode. */
    private fun pick(ctx: Context, onPick: (Int) -> Unit) {
        val resources = ctx.resources.getStringArray(R.array.disappear_stop_labels)
        // A resource mismatch must not crash the picker: clamp every index to what exists.
        val labels = if (resources.size >= STOPS.size) resources else resources + Array(STOPS.size - resources.size) { "" }
        val pad = (16 * ctx.resources.displayMetrics.density).toInt()
        val value = TextView(ctx).apply {
            text = labels[lastStop]
            setTypeface(typeface, android.graphics.Typeface.BOLD)
            setTextColor(com.google.android.material.color.MaterialColors.getColor(ctx, androidx.appcompat.R.attr.colorPrimary, 0))
        }
        val slider = Slider(ctx).apply {
            valueFrom = 0f
            valueTo = (STOPS.size - 1).toFloat()
            stepSize = 1f
            this.value = lastStop.toFloat()
            setLabelFormatter { labels[it.toInt().coerceIn(0, STOPS.size - 1)] }
            addOnChangeListener { _, v, _ -> value.text = labels[v.toInt().coerceIn(0, STOPS.size - 1)] }
        }
        val hint = TextView(ctx).apply {
            setText(R.string.disappear_hint)
            alpha = 0.7f
            textSize = 13f
        }
        val content = LinearLayout(ctx).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(pad + pad / 2, pad / 2, pad + pad / 2, 0)
            addView(value)
            addView(slider)
            addView(hint)
        }
        val dialog = MaterialAlertDialogBuilder(ctx)
            .setTitle(R.string.disappear_title)
            .setView(content)
            .setPositiveButton(R.string.disappear_turn_on) { _, _ ->
                lastStop = slider.value.toInt().coerceIn(0, STOPS.size - 1)
                onPick(STOPS[lastStop])
            }
            .setNegativeButton(android.R.string.cancel, null)
        dialog.show()
    }

    /** The timer of a view-once file: the core's unread cap (Rust `DISAPPEAR_UNREAD_SECS`, see `view_once_terms`). */
    private const val VIEW_ONCE_SECS = 24 * 3600

    /** View once applies to photos and videos only (Rust `view_once_kind`). */
    fun viewOnceKind(mimeType: String) = mimeType.startsWith("image/") || mimeType.startsWith("video/")

    /** The timer my own new file gets: the view-once one, else the chat's mode. */
    fun secsFor(mode: Int, viewOnce: Boolean) = if (viewOnce) VIEW_ONCE_SECS else mode

    /** A disappearing message on screen: copy, forward, reply quote, save and share are not offered for it. */
    fun locked(item: SimpleChatAdapter.Item) = item.expireSecs > 0 || item.viewOnce

    /** `expireAtMs` of my own message sent now with [secs] (0 = an ordinary one). */
    fun atFor(secs: Int): Long = if (secs > 0) System.currentTimeMillis() + secs * 1000L else 0L

    /** Stamps my own new bubble with the chat's mode, the same timer the core gave the message. */
    fun stamp(item: SimpleChatAdapter.Item, secs: Int): SimpleChatAdapter.Item {
        if (secs > 0) {
            item.expireSecs = secs
            item.expireAtMs = System.currentTimeMillis() + secs * 1000L
        }
        return item
    }
}
