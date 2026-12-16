package com.p2p.messenger.ui

import android.graphics.Canvas
import android.graphics.Paint
import android.graphics.Rect
import android.view.View
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.RecyclerView
import com.google.android.material.color.MaterialColors
import com.google.android.material.floatingactionbutton.FloatingActionButton
import com.p2p.messenger.R

/**
 * The "New messages" divider above the first message that arrived since the chat was last read
 * (ReadStatePrefs), and the button above the scroll-to-bottom one that jumps to it.
 *
 * The chat opens at its newest message. With more unread messages than fit on the screen the
 * first one is above it: the button shows until the divider has been on screen once. The divider
 * stays until the chat is opened again. Only the loaded page is searched: with more unread
 * messages than one page, the divider sits above the oldest loaded one that is unread.
 */
class UnreadMarker(
    private val recycler: RecyclerView,
    private val adapter: SimpleChatAdapter,
    private val items: List<SimpleChatAdapter.Item>,
    private val button: FloatingActionButton,
) : RecyclerView.ItemDecoration() {
    private var since = 0L
    private var armed = false
    /** The divider was on screen, or the button was used: the button stays hidden. */
    private var reached = false

    private val density = recycler.resources.displayMetrics.density
    private val gap = (32 * density).toInt()
    private val textPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        textSize = android.util.TypedValue.applyDimension(android.util.TypedValue.COMPLEX_UNIT_SP, 13f, recycler.resources.displayMetrics)
        textAlign = Paint.Align.CENTER
        isFakeBoldText = true
    }
    private val linePaint = Paint(Paint.ANTI_ALIAS_FLAG).apply { strokeWidth = density }
    private val label = recycler.context.getString(R.string.lbl_new_messages)

    init {
        button.setOnClickListener { jump() }
    }

    /** The chat was opened: messages received after `lastReadAt` are new. Call before its first page loads. */
    fun arm(lastReadAt: Long) {
        since = lastReadAt
        armed = true
        reached = false
        adapter.unreadDividerId = null
        button.visibility = View.GONE
        recycler.invalidateItemDecorations()
    }

    /** The first page is in `items`: places the divider. Later pages and live messages do not move it. */
    fun place() {
        if (!armed) return
        armed = false
        adapter.unreadDividerId = items.firstOrNull { !it.isMine && !it.isDeleted && it.timestamp > since }?.messageId
        recycler.invalidateItemDecorations()
        recycler.post { update() }
    }

    private fun position(): Int = adapter.unreadDividerId?.let { adapter.indexOfMessageId(it) } ?: -1

    /** From the list's scroll listener: the button shows while the divider is above the screen. */
    fun update() {
        val position = position()
        val lm = recycler.layoutManager as? LinearLayoutManager
        if (position < 0 || lm == null || reached) {
            button.visibility = View.GONE
            return
        }
        val first = lm.findFirstVisibleItemPosition()
        if (first == RecyclerView.NO_POSITION) return
        if (first <= position) {
            reached = true
            button.visibility = View.GONE
        } else {
            button.visibility = View.VISIBLE
        }
    }

    private fun jump() {
        val position = position()
        reached = true
        button.visibility = View.GONE
        if (position < 0) return
        // A quarter down the screen, with the divider above it in view.
        (recycler.layoutManager as? LinearLayoutManager)?.scrollToPositionWithOffset(position, recycler.height / 4)
    }

    override fun getItemOffsets(outRect: Rect, view: View, parent: RecyclerView, state: RecyclerView.State) {
        val id = adapter.unreadDividerId ?: return
        val position = parent.getChildAdapterPosition(view)
        if (position != RecyclerView.NO_POSITION && adapter.messageIdAt(position) == id) outRect.top = gap
    }

    override fun onDraw(canvas: Canvas, parent: RecyclerView, state: RecyclerView.State) {
        val id = adapter.unreadDividerId ?: return
        for (i in 0 until parent.childCount) {
            val child = parent.getChildAt(i)
            val position = parent.getChildAdapterPosition(child)
            if (position == RecyclerView.NO_POSITION || adapter.messageIdAt(position) != id) continue
            val color = MaterialColors.getColor(parent, com.google.android.material.R.attr.colorPrimary)
            textPaint.color = color
            linePaint.color = color
            val mid = child.top + child.translationY - gap / 2f
            val baseline = mid - (textPaint.descent() + textPaint.ascent()) / 2
            val half = textPaint.measureText(label) / 2 + 12 * density
            val cx = parent.width / 2f
            val margin = 16 * density
            canvas.drawLine(margin, mid, cx - half, mid, linePaint)
            canvas.drawLine(cx + half, mid, parent.width - margin, mid, linePaint)
            canvas.drawText(label, cx, baseline, textPaint)
            return
        }
    }
}
