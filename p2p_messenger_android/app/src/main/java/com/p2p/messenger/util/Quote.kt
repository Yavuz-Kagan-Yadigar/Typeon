package com.p2p.messenger.util

import android.graphics.Canvas
import android.graphics.Paint
import android.graphics.RectF
import android.graphics.Typeface
import android.text.Editable
import android.text.Spannable
import android.text.TextPaint
import android.text.TextUtils
import android.text.TextWatcher
import android.text.style.ClickableSpan
import android.text.style.ReplacementSpan
import android.view.MotionEvent
import android.view.View
import android.widget.EditText

/**
 * Inline quotes: a message can quote several messages, each at its own place
 * in the text. Like [Forward], no protocol field: each quote travels inside
 * the text as an invisible-delimited marker `START id SEP preview END`, and
 * is drawn as a box ([Box]) both in the input field and in the bubble.
 */
object Quote {
    private const val START = "⁢⁤"
    private const val SEP = "⁣"
    private const val END = "⁤⁢"
    private val MARKER = Regex("⁢⁤([^⁢-⁤\\s]{1,128})⁣([^⁢-⁤]*)⁤⁢")

    /** Shown instead of a sender-supplied preview that could not be resolved
     *  to a message held locally: the preview travels inside the sender's
     *  text, so rendering it verbatim would let a peer put any words under
     *  the quoted message's name. Parsing of old markers is unchanged. */
    private const val UNAVAILABLE_PREVIEW = "…"

    private fun clean(s: String) = s.replace(Regex("[⁢-⁤]"), "")

    /** The preview holds no line break and no breakable space: the box is one
     *  replacement span, and every line the marker text spans draws the whole box. */
    fun marker(messageId: String, preview: String) =
        START + clean(messageId) + SEP + clean(preview).replace(Regex("\\s+"), " ") + END

    /** The text with every quote removed: the sender's own words only. */
    fun withoutQuotes(text: String) = MARKER.replace(text, "")

    /** A message's text for a quote of it: its own words, not the quotes it
     *  holds (no quote in a quote); all quotes when it has nothing else. */
    fun ownText(text: String) = withoutQuotes(text).trim().ifEmpty { plain(text).trim() }

    /** A quoted message: its id, the preview the sender shows and, in a
     *  group, the quoted sender's identity id. */
    data class Ref(val id: String, val preview: String, val sender: String? = null)

    /** The first quote in the input, removed from it: an attachment or a
     *  sticker answers it through the reply field, which holds one quote. */
    fun takeFirst(edit: EditText): Ref? {
        val s = edit.text ?: return null
        val m = MARKER.find(s) ?: return null
        var end = m.range.last + 1
        if (end < s.length && s[end] == '\n') end++
        s.delete(m.range.first, end)
        return Ref(m.groupValues[1], m.groupValues[2])
    }

    /** Text for places that cannot draw boxes: notifications, chat list, copy.
     *  No local resolver exists here, so the sender preview is never shown
     *  verbatim (see [UNAVAILABLE_PREVIEW]). */
    fun plain(text: String) = MARKER.replace(text) { "> " + UNAVAILABLE_PREVIEW }

    /** Text with its quotes left out, for one-line rows (chat list): a reply shows its own words. */
    fun strip(text: String) = MARKER.replace(text, "").trim()

    /** Inserts a quote at the cursor, on its own line. */
    fun insert(edit: EditText, messageId: String, preview: String) {
        val text = edit.text
        // The same message is never quoted twice: a scroll that clips the swipe-to-reply gesture can fire it more than once.
        if (MARKER.findAll(text).any { it.groupValues[1] == clean(messageId) }) {
            edit.requestFocus()
            return
        }
        val at = edit.selectionStart.coerceIn(0, text.length)
        val before = if (at > 0 && text[at - 1] != '\n') "\n" else ""
        val after = if (at < text.length && text[at] == '\n') "" else "\n"
        val chunk = before + marker(messageId, preview) + after
        text.insert(at, chunk)
        // The cursor goes to the line under the box, never next to it.
        edit.setSelection((at + chunk.length + if (after.isEmpty()) 1 else 0).coerceAtMost(text.length))
        edit.requestFocus()
    }

    /** The box under a touch on its X, or null. */
    private fun closeHit(edit: EditText, e: MotionEvent): Box? {
        val s = edit.text ?: return null
        val x = e.x - edit.totalPaddingLeft + edit.scrollX
        val y = e.y - edit.totalPaddingTop + edit.scrollY
        return s.getSpans(0, s.length, Box::class.java).firstOrNull { it.closeRect.contains(x, y) }
    }

    /** Input field: draws markers as boxes with an X, and deletes a box whole. */
    @android.annotation.SuppressLint("ClickableViewAccessibility")
    fun attach(edit: EditText) {
        var pressed: Box? = null
        edit.setOnTouchListener { _, e ->
            when (e.actionMasked) {
                MotionEvent.ACTION_DOWN -> { pressed = closeHit(edit, e); pressed != null }
                MotionEvent.ACTION_MOVE -> pressed != null
                MotionEvent.ACTION_UP -> {
                    val box = pressed
                    pressed = null
                    if (box == null) false else {
                        val s = edit.text
                        val a = s.getSpanStart(box)
                        var b = s.getSpanEnd(box)
                        if (closeHit(edit, e) === box && a in 0 until b) {
                            if (b < s.length && s[b] == '\n') b++
                            s.delete(a, b)
                        }
                        true
                    }
                }
                MotionEvent.ACTION_CANCEL -> { val had = pressed != null; pressed = null; had }
                else -> false
            }
        }
        edit.addTextChangedListener(object : TextWatcher {
            private var cut = emptyList<Box>()
            /** Typing with the cursor inside a box: moved to after the box. */
            private var into: Box? = null
            private var typedAt = 0
            private var typedLen = 0
            private var busy = false
            override fun beforeTextChanged(s: CharSequence, start: Int, count: Int, after: Int) {
                if (busy || s !is Spannable) return
                if (count == 0) {
                    into = if (after == 0) null else s.getSpans(start, start, Box::class.java)
                        .firstOrNull { s.getSpanStart(it) < start && s.getSpanEnd(it) > start }
                    typedAt = start
                    typedLen = after
                    return
                }
                cut = s.getSpans(start, start + count, Box::class.java).filter {
                    s.getSpanStart(it) < start + count && s.getSpanEnd(it) > start
                }
                // Backspace on the line break under a box removes the box: that break keeps text off the box's line.
                if (count == 1 && after == 0 && s[start] == '\n') {
                    cut = cut + s.getSpans(start, start, Box::class.java).filter { s.getSpanEnd(it) == start }
                }
            }
            override fun onTextChanged(s: CharSequence, start: Int, before: Int, count: Int) {}
            override fun afterTextChanged(s: Editable) {
                if (busy) return
                busy = true
                into?.let { box ->
                    val typed = s.subSequence(typedAt, typedAt + typedLen).toString()
                    s.delete(typedAt, typedAt + typedLen)
                    val end = s.getSpanEnd(box)
                    if (end >= 0) {
                        s.insert(end, typed)
                        edit.setSelection(end + typed.length)
                    }
                }
                into = null
                for (box in cut) {
                    val a = s.getSpanStart(box)
                    val b = s.getSpanEnd(box)
                    if (a in 0 until b) s.delete(a, b)
                }
                cut = emptyList()
                // A box owns its line: text typed or pasted next to it moves to a line of its own.
                for (m in MARKER.findAll(s).toList().asReversed()) {
                    val end = m.range.last + 1
                    if (end < s.length && s[end] != '\n') s.insert(end, "\n")
                    val begin = m.range.first
                    if (begin > 0 && s[begin - 1] != '\n') {
                        val cursorHere = edit.selectionStart == begin
                        s.insert(begin, "\n")
                        if (cursorHere) edit.setSelection(begin)
                    }
                }
                s.getSpans(0, s.length, Box::class.java).forEach { s.removeSpan(it) }
                val width = edit.width - edit.totalPaddingLeft - edit.totalPaddingRight
                val max = if (width > 0) width else edit.resources.displayMetrics.widthPixels / 2
                for (m in MARKER.findAll(s)) {
                    s.setSpan(Box(null, m.groupValues[2], max, closable = true), m.range.first, m.range.last + 1, Spannable.SPAN_EXCLUSIVE_EXCLUSIVE)
                }
                busy = false
            }
        })
    }

    /**
     * Bubble: draws each marker as a box. [resolve] maps (id, sender preview)
     * to (label, shown text); a tap calls [onTap] with the id.
     * Returns true when the text had a quote.
     */
    fun decorate(
        text: Spannable, maxWidth: Int,
        resolve: (String, String) -> Pair<String?, String>,
        onTap: (String) -> Unit
    ): Boolean {
        var any = false
        for (m in MARKER.findAll(text)) {
            val id = m.groupValues[1]
            val (label, resolved) = resolve(id, m.groupValues[2])
            // A resolver with no local message returns the sender preview
            // unchanged and no label (see SimpleChatAdapter.quoteOf); that
            // text is peer-controlled, so show the generic placeholder
            // instead. A locally resolved text (label present) passes
            // through, even when it equals the preview.
            val shown = if (label == null && resolved == m.groupValues[2]) UNAVAILABLE_PREVIEW else resolved
            val a = m.range.first
            val b = m.range.last + 1
            text.setSpan(Box(label, shown, maxWidth), a, b, Spannable.SPAN_EXCLUSIVE_EXCLUSIVE)
            text.setSpan(object : ClickableSpan() {
                override fun onClick(widget: View) = onTap(id)
                override fun updateDrawState(ds: TextPaint) {}
            }, a, b, Spannable.SPAN_EXCLUSIVE_EXCLUSIVE)
            any = true
        }
        return any
    }

    /** The quote box: optional bold label over one ellipsized line; in the input an X removes it. */
    class Box(
        private val label: String?, text: String, private val maxWidth: Int,
        private val closable: Boolean = false
    ) : ReplacementSpan() {
        private val text = text.replace('\n', ' ')
        /** Where the X was last drawn, in layout coordinates. */
        val closeRect = RectF()

        private fun closeWidth(paint: Paint) = if (closable) paint.textSize * 1.6f else 0f

        private fun dp(paint: Paint, v: Float) = v * paint.textSize / 15f

        // Derived paints and ellipsized strings are cached per paint state: bubbles
        // redraw while scrolling, and allocating Paint/TextPaint per draw churned the GC.
        private var boldCache: TextPaint? = null
        private var boldKeySize = 0f
        private var boldKeyColor = 0
        private var boldKeyTypeface: Typeface? = null
        private var textPaintCache: TextPaint? = null
        private var textKeySize = 0f
        private var textKeyColor = 0
        private var textKeyTypeface: Typeface? = null
        private val fillPaint = Paint(Paint.ANTI_ALIAS_FLAG)
        private val roundRect = RectF()
        private val closePaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            style = Paint.Style.STROKE
            strokeCap = Paint.Cap.ROUND
        }
        private var cachedWidth = -1
        private var widthKeySize = 0f
        private var widthKeyColor = 0
        private var widthKeyTypeface: Typeface? = null
        private var ellLabel: String? = null
        private var ellLabelAvail = -1f
        private var ellLabelSize = 0f
        private var ellLabelTypeface: Typeface? = null
        private var ellText: String? = null
        private var ellTextAvail = -1f
        private var ellTextSize = 0f
        private var ellTextTypeface: Typeface? = null

        /** The owner name: bold, smaller and faded. */
        private fun bold(paint: Paint): TextPaint {
            val cached = boldCache
            if (cached != null && paint.textSize == boldKeySize && paint.color == boldKeyColor && paint.typeface == boldKeyTypeface) return cached
            val created = TextPaint(paint).apply {
                typeface = Typeface.create(typeface, Typeface.BOLD)
                textSize = paint.textSize * 0.8f
                color = (paint.color and 0xFFFFFF) or 0x99000000.toInt()
            }
            boldCache = created
            boldKeySize = paint.textSize
            boldKeyColor = paint.color
            boldKeyTypeface = paint.typeface
            return created
        }

        private fun bodyPaint(paint: Paint): TextPaint {
            val cached = textPaintCache
            if (cached != null && paint.textSize == textKeySize && paint.color == textKeyColor && paint.typeface == textKeyTypeface) return cached
            val created = TextPaint(paint)
            textPaintCache = created
            textKeySize = paint.textSize
            textKeyColor = paint.color
            textKeyTypeface = paint.typeface
            return created
        }

        private fun labelHeight(paint: Paint) = if (label == null) 0 else bold(paint).fontMetricsInt.let { it.descent - it.ascent }

        private fun width(paint: Paint): Int {
            if (cachedWidth >= 0 && paint.textSize == widthKeySize && paint.color == widthKeyColor && paint.typeface == widthKeyTypeface) return cachedWidth
            val pad = dp(paint, 10f)
            val content = maxOf(label?.let { bold(paint).measureText(it) } ?: 0f, paint.measureText(text))
            val result = minOf(maxWidth, kotlin.math.ceil(content + pad * 2 + closeWidth(paint)).toInt() + 1)
            cachedWidth = result
            widthKeySize = paint.textSize
            widthKeyColor = paint.color
            widthKeyTypeface = paint.typeface
            return result
        }

        private fun boxHeight(paint: Paint): Int {
            val fmi = paint.fontMetricsInt
            return fmi.descent - fmi.ascent + labelHeight(paint) + dp(paint, 12f).toInt()
        }

        override fun getSize(paint: Paint, text: CharSequence?, start: Int, end: Int, fm: Paint.FontMetricsInt?): Int {
            if (fm != null) {
                val fmi = paint.fontMetricsInt
                val gap = dp(paint, 3f).toInt()
                fm.ascent = fmi.descent - boxHeight(paint) - gap
                fm.top = fm.ascent
                fm.descent = fmi.descent + gap
                fm.bottom = fm.descent
            }
            return width(paint)
        }

        override fun draw(canvas: Canvas, text: CharSequence?, start: Int, end: Int, x: Float, top: Int, y: Int, bottom: Int, paint: Paint) {
            val fmi = paint.fontMetricsInt
            val w = width(paint).toFloat()
            val bottomY = (y + fmi.descent).toFloat()
            val topY = bottomY - boxHeight(paint)
            val pad = dp(paint, 10f)
            val color = paint.color
            fillPaint.color = (color and 0xFFFFFF) or 0x26000000
            val radius = dp(paint, 8f)
            roundRect.set(x, topY, x + w, bottomY)
            canvas.drawRoundRect(roundRect, radius, radius, fillPaint)
            val cw = closeWidth(paint)
            val avail = w - pad * 2 - cw
            if (closable) {
                closeRect.set(x + w - cw - pad / 2, topY, x + w, bottomY)
                closePaint.color = (color and 0xFFFFFF) or 0x99000000.toInt()
                closePaint.strokeWidth = dp(paint, 1.6f)
                val cx = x + w - pad / 2 - cw / 2
                val cy = (topY + bottomY) / 2
                val h = paint.textSize * 0.3f
                canvas.drawLine(cx - h, cy - h, cx + h, cy + h, closePaint)
                canvas.drawLine(cx - h, cy + h, cx + h, cy - h, closePaint)
            }
            val textX = x + pad
            if (label != null) {
                val bp = bold(paint)
                if (ellLabel == null || avail != ellLabelAvail || paint.textSize != ellLabelSize || paint.typeface != ellLabelTypeface) {
                    ellLabel = TextUtils.ellipsize(label, bp, avail, TextUtils.TruncateAt.END).toString()
                    ellLabelAvail = avail
                    ellLabelSize = paint.textSize
                    ellLabelTypeface = paint.typeface
                }
                canvas.drawText(ellLabel!!, textX, topY + dp(paint, 6f) - bp.fontMetricsInt.ascent, bp)
            }
            val baseline = topY + dp(paint, 6f) + labelHeight(paint) - fmi.ascent
            val tp = bodyPaint(paint)
            if (ellText == null || avail != ellTextAvail || paint.textSize != ellTextSize || paint.typeface != ellTextTypeface) {
                ellText = TextUtils.ellipsize(this.text, tp, avail, TextUtils.TruncateAt.END).toString()
                ellTextAvail = avail
                ellTextSize = paint.textSize
                ellTextTypeface = paint.typeface
            }
            canvas.drawText(ellText!!, textX, baseline, tp)
        }
    }
}
