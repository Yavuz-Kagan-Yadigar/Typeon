package com.p2p.messenger.ui

import android.annotation.SuppressLint
import android.content.Context
import android.graphics.Color
import android.graphics.Matrix
import android.graphics.Path
import android.graphics.PathMeasure
import android.graphics.drawable.GradientDrawable
import android.text.InputType
import android.util.TypedValue
import android.view.Gravity
import android.view.MotionEvent
import android.view.View
import android.view.ViewGroup
import android.widget.EditText
import android.widget.FrameLayout
import android.widget.TextView
import kotlin.math.hypot

/**
 * A text box floating over the whiteboard while it is typed: multiline, in the
 * pen colour, moved by the pin on top and resized by the corner arrows. Once
 * fixed ([toStrokes]) its glyph outlines become ordinary pen strokes, so it
 * syncs like a drawing and the eraser removes it.
 */
@SuppressLint("ViewConstructor", "ClickableViewAccessibility")
class WhiteboardTextBox(context: Context, color: Int, private val surface: Int, private val onSurface: Int) : FrameLayout(context) {
    private val dp = resources.displayMetrics.density
    private val margin = (32 * dp).toInt()
    val edit = EditText(context).apply {
        setTextColor(color)
        setHintTextColor(Color.GRAY)
        setTextSize(TypedValue.COMPLEX_UNIT_PX, 22 * dp)
        inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE or InputType.TYPE_TEXT_FLAG_CAP_SENTENCES
        isSingleLine = false
        minWidth = (60 * dp).toInt()
        setPadding((6 * dp).toInt(), (4 * dp).toInt(), (6 * dp).toInt(), (4 * dp).toInt())
        background = GradientDrawable().apply {
            setColor(Color.TRANSPARENT)
            setStroke(dp.toInt().coerceAtLeast(1), color, 6 * dp, 4 * dp)
            cornerRadius = 4 * dp
        }
    }

    init {
        clipChildren = false
        addView(edit, LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply {
            setMargins(margin, margin, margin, margin)
        })
        // The pin (circle with a four-way arrow) moves the box.
        handle("", Gravity.TOP or Gravity.CENTER_HORIZONTAL) { dx, dy, _ ->
            translationX += dx
            translationY += dy
        }
        // The corner arrows scale the text around the opposite corner, which stays put.
        listOf("↖" to (Gravity.TOP or Gravity.START), "↗" to (Gravity.TOP or Gravity.END),
                "↙" to (Gravity.BOTTOM or Gravity.START), "↘" to (Gravity.BOTTOM or Gravity.END)).forEachIndexed { i, (label, g) ->
            handle(label, g) { _, _, e -> resize(e, 3 - i) }
        }
        // After a resize relayouts the box, move it so the anchor corner is back in place.
        viewTreeObserver.addOnPreDrawListener {
            val a = anchor ?: return@addOnPreDrawListener true
            val c = corner(anchorIndex)
            val dx = a[0] - c[0]
            val dy = a[1] - c[1]
            if (dx == 0f && dy == 0f) return@addOnPreDrawListener true
            translationX += dx
            translationY += dy
            // Draw this frame: cancelling it starves drawing while the finger keeps moving.
            true
        }
    }

    private var startSize = 0f
    private var startDist = 0f
    /** While a corner is dragged: the opposite corner's screen point and its index (0 TL, 1 TR, 2 BL, 3 BR). */
    private var anchor: FloatArray? = null
    private var anchorIndex = 0

    private fun corner(i: Int): FloatArray {
        val loc = IntArray(2).also { edit.getLocationOnScreen(it) }
        return floatArrayOf(loc[0] + if (i % 2 == 1) edit.width.toFloat() else 0f, loc[1] + if (i >= 2) edit.height.toFloat() else 0f)
    }

    private fun resize(e: MotionEvent, opposite: Int) {
        when (e.actionMasked) {
            MotionEvent.ACTION_DOWN -> {
                anchorIndex = opposite
                val a = corner(opposite)
                anchor = a
                startSize = edit.textSize
                startDist = hypot(e.rawX - a[0], e.rawY - a[1])
            }
            MotionEvent.ACTION_MOVE -> {
                val a = anchor ?: return
                if (startDist < 1f) return
                val d = hypot(e.rawX - a[0], e.rawY - a[1])
                edit.setTextSize(TypedValue.COMPLEX_UNIT_PX, (startSize * d / startDist).coerceIn(8 * dp, 120 * dp))
            }
            else -> anchor = null
        }
    }

    private fun handle(label: String, gravity: Int, onDrag: (Float, Float, MotionEvent) -> Unit) {
        val size = (margin * 1.1f).toInt()
        val v = TextView(context).apply {
            text = label
            textSize = 20f
            setTextColor(onSurface)
            this.gravity = Gravity.CENTER
            background = GradientDrawable().apply { shape = GradientDrawable.OVAL; setColor(surface) }
            if (label.isEmpty()) {
                val icon = androidx.core.content.ContextCompat.getDrawable(context, com.p2p.messenger.R.drawable.ic_move)
                val pad = (size * 0.2f).toInt()
                icon?.setBounds(0, 0, size - 2 * pad, size - 2 * pad)
                icon?.setTint(onSurface)
                setCompoundDrawables(icon, null, null, null)
                setPadding(pad, 0, 0, 0)
                this.gravity = Gravity.CENTER_VERTICAL
            }
        }
        var lx = 0f
        var ly = 0f
        v.setOnTouchListener { view, e ->
            view.parent?.requestDisallowInterceptTouchEvent(true)
            when (e.actionMasked) {
                MotionEvent.ACTION_DOWN -> { lx = e.rawX; ly = e.rawY; onDrag(0f, 0f, e) }
                MotionEvent.ACTION_MOVE -> { onDrag(e.rawX - lx, e.rawY - ly, e); lx = e.rawX; ly = e.rawY }
                else -> onDrag(0f, 0f, e)
            }
            true
        }
        addView(v, LayoutParams(size, size, gravity))
    }

    /** The glyph outlines as board strokes. [toBoard] maps this box's parent
     *  coordinates to board units; [scale] is board units per pixel. */
    fun toStrokes(toBoard: Matrix, scale: Float, shade: Int, me: Int): List<WhiteboardView.Stroke> {
        val layout = edit.layout ?: return emptyList()
        val text = edit.text ?: return emptyList()
        val path = Path()
        val line = Path()
        for (i in 0 until layout.lineCount) {
            var end = layout.getLineEnd(i)
            val start = layout.getLineStart(i)
            while (end > start && text[end - 1] == '\n') end--
            if (end <= start) continue
            edit.paint.getTextPath(text.toString(), start, end, layout.getLineLeft(i), layout.getLineBaseline(i).toFloat(), line)
            path.addPath(line)
        }
        // Overlapping glyph contours (e.g. the bars of a "t") merge into one outline.
        path.op(Path(), Path.Op.UNION)
        // EditText origin inside the box, then the box inside its parent.
        val m = Matrix()
        m.setTranslate(x + edit.left + edit.totalPaddingLeft - edit.scrollX, y + edit.top + edit.totalPaddingTop - edit.scrollY)
        m.postConcat(toBoard)
        path.transform(m)
        val sizeBoard = edit.textSize * scale
        val width = (sizeBoard / 14f).coerceIn(1f, WhiteboardView.MAX_PEN_WIDTH.toFloat())
        val step = (sizeBoard / 24f).coerceAtLeast(2f)
        val out = ArrayList<WhiteboardView.Stroke>()
        val pm = PathMeasure(path, false)
        val pos = FloatArray(2)
        do {
            val len = pm.length
            if (len <= 0f) continue
            val n = (len / step).toInt().coerceAtLeast(1)
            val pts = FloatArray((n + 1) * 2)
            for (k in 0..n) {
                pm.getPosTan(len * k / n, pos, null)
                pts[2 * k] = pos[0].coerceIn(0f, WhiteboardView.WIDTH)
                pts[2 * k + 1] = pos[1].coerceIn(0f, WhiteboardView.HEIGHT)
            }
            out.add(WhiteboardView.Stroke(ByteArray(0), shade, me, width.toInt().coerceAtLeast(1), pts))
        } while (pm.nextContour())
        return out
    }
}
