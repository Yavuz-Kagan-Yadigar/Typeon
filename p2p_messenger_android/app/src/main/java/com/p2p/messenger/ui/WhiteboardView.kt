package com.p2p.messenger.ui

import android.annotation.SuppressLint
import android.content.Context
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.graphics.Path
import android.view.MotionEvent
import android.view.View
import androidx.core.graphics.ColorUtils
import com.p2p.messenger.R
import java.nio.ByteBuffer
import java.nio.ByteOrder
import kotlin.math.hypot

/**
 * The drawing surface of the shared whiteboard: a black 16:10 board that is
 * always shown whole. Strokes live in the core's 1600x1000 virtual canvas
 * (see `whiteboard.rs`); this view only scales them to its own size, so every
 * device shows the same picture.
 */
@SuppressLint("ViewConstructor")
class WhiteboardView(context: Context) : View(context) {

    init {
        // Accessibility: the board handles touches itself; being clickable lets
        // performClick() run (see onTouchEvent) instead of lint/TalkBack skipping it.
        isClickable = true
        try { contentDescription = context.getString(R.string.feature_whiteboard_desc) } catch (e: Exception) { }
    }

    /** Called on touch-down (see onTouchEvent): the drawing path itself is the click handling. */
    override fun performClick(): Boolean {
        super.performClick()
        return true
    }

    class Stroke(val id: ByteArray, val shade: Int, val author: Int, val width: Int, val points: FloatArray) {
        val path: Path by lazy {
            Path().apply {
                moveTo(points[0], points[1])
                for (i in 2 until points.size step 2) lineTo(points[i], points[i + 1])
                // A dot: a zero-length line still draws with a round cap.
                if (points.size == 2) lineTo(points[0], points[1])
            }
        }
        /** minX, minY, maxX, maxY: the eraser skips strokes far from the finger. */
        val box: FloatArray by lazy {
            val b = floatArrayOf(points[0], points[1], points[0], points[1])
            for (i in 2 until points.size step 2) {
                if (points[i] < b[0]) b[0] = points[i]
                if (points[i] > b[2]) b[2] = points[i]
                if (points[i + 1] < b[1]) b[1] = points[i + 1]
                if (points[i + 1] > b[3]) b[3] = points[i + 1]
            }
            b
        }
    }

    companion object {
        const val WIDTH = 1600f
        const val HEIGHT = 1000f
        /** Share of the screen height the board may take, so the chat stays usable below it. */
        private const val MAX_SCREEN_SHARE = 0.55f
        const val DEFAULT_PEN_WIDTH = 5
        const val MAX_PEN_WIDTH = 40
        /** Minimum distance between two stored points, in board units. */
        private const val MIN_STEP = 3f
        private const val ERASER_RADIUS = 18f
        private const val MAX_ZOOM = 6f

        /** Everyone gets one hue, at equal angles around the colour wheel; the
         *  three shades of a person share it. [author] 255 = no longer a participant. */
        fun colorOf(author: Int, participants: Int, shade: Int): Int {
            val lightness = when (shade) { 0 -> 0.75f; 2 -> 0.35f; else -> 0.55f }
            if (author !in 0 until participants) return ColorUtils.HSLToColor(floatArrayOf(0f, 0f, lightness))
            return ColorUtils.HSLToColor(floatArrayOf(360f * author / participants, 0.9f, lightness))
        }

        /** Parses `P2PLib.whiteboardPage`: id(8) shade(1) author(1) width(1) count(u16 LE) points(u16 LE x,y). */
        fun parsePage(blob: ByteArray): ArrayList<Stroke> {
            val out = ArrayList<Stroke>()
            val buf = ByteBuffer.wrap(blob).order(ByteOrder.LITTLE_ENDIAN)
            while (buf.remaining() >= 13) {
                val id = ByteArray(8).also { buf.get(it) }
                val shade = buf.get().toInt() and 0xFF
                val author = buf.get().toInt() and 0xFF
                val width = buf.get().toInt() and 0xFF
                val count = buf.short.toInt() and 0xFFFF
                if (count == 0 || buf.remaining() < count * 4) break
                val points = FloatArray(count * 2) { (buf.short.toInt() and 0xFFFF).toFloat() }
                out.add(Stroke(id, shade, author, width, points))
            }
            return out
        }

        /** Draws a page in board units; the caller scales the canvas. Shared by the view and the PDF export. */
        fun drawPage(canvas: Canvas, strokes: List<Stroke>, participants: Int, paint: Paint) {
            canvas.drawColor(Color.BLACK)
            for (s in strokes) drawStroke(canvas, s, participants, paint)
        }

        private fun drawStroke(canvas: Canvas, s: Stroke, participants: Int, paint: Paint) {
            paint.color = colorOf(s.author, participants, s.shade)
            // 0 = drawn by a build without pen sizes.
            paint.strokeWidth = (if (s.width == 0) DEFAULT_PEN_WIDTH else s.width).toFloat()
            canvas.drawPath(s.path, paint)
        }

        fun strokePaint() = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            style = Paint.Style.STROKE
            strokeCap = Paint.Cap.ROUND
            strokeJoin = Paint.Join.ROUND
        }
    }

    var strokes: ArrayList<Stroke> = ArrayList()
        set(value) { field = value; strokesChanged() }

    /** The finished strokes, drawn once. Drawing them again on every finger move
     *  would redraw the whole page: hundreds of paths per frame on a busy page. */
    private var cache: android.graphics.Bitmap? = null
    private var cacheDirty = true
    /** Under memory pressure the cache bitmap cannot be allocated; the board
     *  then draws uncached (slower, a full page redraw per frame) instead of
     *  an uncaught OutOfMemoryError inside `onDraw` killing the process. */
    private var cacheDisabled = false

    /** After a change inside [strokes] (add, erase). */
    fun strokesChanged() {
        cacheDirty = true
        invalidate()
    }
    override fun onDetachedFromWindow() {
        super.onDetachedFromWindow()
        cache?.recycle()
        cache = null
    }

    /** Strokes drawn here that the core has not echoed back in [strokes] yet. */
    val pending = ArrayList<Stroke>()
    var participants = 2
        set(value) { if (field != value) { field = value; strokesChanged() } }
    var me = 0
    var shade = 1
    var penWidth = DEFAULT_PEN_WIDTH
    var erasing = false
    /** Text tool: a tap reports its view position instead of drawing. */
    var texting = false
    var onTextTap: ((Float, Float) -> Unit)? = null
    /** Pen lifted: the new stroke, already added to [pending]. */
    var onStroke: ((Stroke) -> Unit)? = null
    var onErase: ((List<Stroke>) -> Unit)? = null

    private val paint = strokePaint()
    /** The live stroke: x,y pairs in a primitive buffer plus one Path that only grows. */
    private var cur = FloatArray(256)
    private var curN = 0
    private val curPath = Path()
    /** Strokes the eraser removed in this drag, reported once when the finger lifts. */
    private val erased = ArrayList<Stroke>()
    /** The first finger is down and owns the stroke. */
    private var drawing = false

    override fun onMeasure(widthSpec: Int, heightSpec: Int) {
        var w = MeasureSpec.getSize(widthSpec)
        var h = (w * HEIGHT / WIDTH).toInt()
        val maxH = (resources.displayMetrics.heightPixels * MAX_SCREEN_SHARE).toInt()
        if (h > maxH) {
            h = maxH
            w = (h * WIDTH / HEIGHT).toInt()
        }
        setMeasuredDimension(w, h)
    }

    /** Zoom (1 = whole board) and the board point at the view's top-left. */
    private var zoom = 1f
    private var panX = 0f
    private var panY = 0f
    private var pinching = false
    private var lastFocusX = 0f
    private var lastFocusY = 0f
    private var lastSpan = 0f
    private val barPaint = Paint().apply { color = 0x99FFFFFF.toInt() }

    /** Board units per view pixel along x / y at zoom 1. */
    private fun viewScaleX() = width / WIDTH * zoom
    private fun viewScaleY() = height / HEIGHT * zoom

    private fun applyView(canvas: Canvas) {
        canvas.scale(viewScaleX(), viewScaleY())
        canvas.translate(-panX, -panY)
    }

    /** View pixels to board units, for overlays such as the text box. */
    fun viewToBoard() = android.graphics.Matrix().apply {
        setScale(1f / viewScaleX(), 1f / viewScaleY())
        postTranslate(panX, panY)
    }

    private fun clampPan() {
        panX = panX.coerceIn(0f, WIDTH - WIDTH / zoom)
        panY = panY.coerceIn(0f, HEIGHT - HEIGHT / zoom)
    }

    /** Two fingers: pinch zooms around their centre, moving them pans. */
    private fun pinch(event: MotionEvent) {
        if (event.pointerCount < 2) return
        val fx = (event.getX(0) + event.getX(1)) / 2
        val fy = (event.getY(0) + event.getY(1)) / 2
        val span = hypot(event.getX(0) - event.getX(1), event.getY(0) - event.getY(1))
        if (!pinching) {
            pinching = true
        } else if (lastSpan > 0f) {
            val bx = panX + lastFocusX / viewScaleX()
            val by = panY + lastFocusY / viewScaleY()
            zoom = (zoom * span / lastSpan).coerceIn(1f, MAX_ZOOM)
            panX = bx - fx / viewScaleX()
            panY = by - fy / viewScaleY()
            clampPan()
            cacheDirty = true
        }
        lastFocusX = fx
        lastFocusY = fy
        lastSpan = span
    }

    private fun drawBoardDirect(canvas: Canvas) {
        canvas.save()
        applyView(canvas)
        drawPage(canvas, strokes, participants, paint)
        canvas.restore()
    }

    override fun onDraw(canvas: Canvas) {
        if (width == 0 || height == 0) return
        // The board surface never needs per-pixel alpha: the background is
        // opaque black and the strokes are opaque paint, so RGB_565 halves
        // the allocation (an ARGB_8888 screen-sized bitmap would be ~5 MB).
        if (!cacheDisabled) {
            var page = cache
            if (page == null || page.width != width || page.height != height) {
                val replaced = page
                page = try {
                    android.graphics.Bitmap.createBitmap(width, height, android.graphics.Bitmap.Config.RGB_565)
                } catch (e: OutOfMemoryError) {
                    null
                }
                if (page != null) {
                    cacheDirty = true
                    cache = page
                } else {
                    cacheDisabled = true
                    cache = null
                }
                // The replaced (old-size) bitmap is recycled now, not left to the GC.
                if (replaced != null && replaced !== page) replaced.recycle()
            }
            if (cacheDirty) {
                cacheDirty = false
                val pageCanvas = Canvas(cache!!)
                pageCanvas.drawColor(Color.BLACK)
                applyView(pageCanvas)
                drawPage(pageCanvas, strokes, participants, paint)
            }
        }
        val page = cache
        if (page == null) drawBoardDirect(canvas) else canvas.drawBitmap(page, 0f, 0f, null)
        canvas.save()
        applyView(canvas)
        for (s in pending) drawStroke(canvas, s, participants, paint)
        if (curN >= 2) {
            paint.color = colorOf(me, participants, shade)
            paint.strokeWidth = penWidth.toFloat()
            // A dot: the round cap draws a single point.
            if (curN == 2) canvas.drawPoint(cur[0], cur[1], paint) else canvas.drawPath(curPath, paint)
        }
        canvas.restore()
        // Scroll bars while zoomed in: where the view sits on the board.
        if (zoom > 1.01f) {
            val t = 3 * resources.displayMetrics.density
            val hx = panX / WIDTH * width
            canvas.drawRoundRect(hx, height - t * 2, hx + width / zoom, height - t, t, t, barPaint)
            val vy = panY / HEIGHT * height
            canvas.drawRoundRect(width - t * 2, vy, width - t, vy + height / zoom, t, t, barPaint)
        }
    }

    @SuppressLint("ClickableViewAccessibility")
    override fun onTouchEvent(event: MotionEvent): Boolean {
        // A second finger: drop the stroke or tap in progress and zoom/pan instead.
        if (event.actionMasked == MotionEvent.ACTION_POINTER_DOWN || (pinching && event.pointerCount >= 2)) {
            if (drawing) { drawing = false; clearCurrent(); flushErase() }
            parent?.requestDisallowInterceptTouchEvent(true)
            pinch(event)
            invalidate()
            return true
        }
        if (pinching) {
            // Until every finger lifts, a leftover finger neither draws nor taps.
            if (event.actionMasked == MotionEvent.ACTION_UP || event.actionMasked == MotionEvent.ACTION_CANCEL) { pinching = false; lastSpan = 0f }
            return true
        }
        if (texting) {
            if (event.actionMasked == MotionEvent.ACTION_DOWN) { performClick(); parent?.requestDisallowInterceptTouchEvent(true) }
            if (event.actionMasked == MotionEvent.ACTION_UP) onTextTap?.invoke(event.x, event.y)
            return true
        }
        when (event.actionMasked) {
            MotionEvent.ACTION_DOWN -> {
                performClick()
                // The chat-list drawer and the message list must not steal the gesture.
                parent?.requestDisallowInterceptTouchEvent(true)
                clearCurrent()
                drawing = true
                touch(event.x, event.y)
            }
            MotionEvent.ACTION_MOVE -> if (drawing) {
                for (i in 0 until event.historySize) touch(event.getHistoricalX(i), event.getHistoricalY(i))
                touch(event.x, event.y)
            }
            MotionEvent.ACTION_UP -> if (drawing) { drawing = false; finishStroke() }
            MotionEvent.ACTION_CANCEL -> { drawing = false; clearCurrent(); flushErase() }
            // A second finger or the palm: `event.x` follows pointer 0, and
            // when the first finger lifted the line jumped to the other one.
            MotionEvent.ACTION_POINTER_UP -> if (drawing && event.actionIndex == 0) { drawing = false; finishStroke() }
            else -> return true
        }
        invalidate()
        return true
    }

    private fun touch(viewX: Float, viewY: Float) {
        val x = (panX + viewX / viewScaleX()).coerceIn(0f, WIDTH)
        val y = (panY + viewY / viewScaleY()).coerceIn(0f, HEIGHT)
        if (erasing) { eraseAt(x, y); return }
        if (curN >= 2 && hypot(x - cur[curN - 2], y - cur[curN - 1]) < MIN_STEP) return
        if (curN + 2 > cur.size) cur = cur.copyOf(cur.size * 2)
        if (curN == 0) curPath.moveTo(x, y) else curPath.lineTo(x, y)
        cur[curN++] = x
        cur[curN++] = y
    }

    private fun clearCurrent() {
        curN = 0
        curPath.rewind()
    }

    private fun flushErase() {
        if (erased.isEmpty()) return
        val hit = ArrayList(erased)
        erased.clear()
        onErase?.invoke(hit)
    }

    private fun finishStroke() {
        flushErase()
        if (erasing || curN == 0) return
        val stroke = Stroke(ByteArray(0), shade, me, penWidth, cur.copyOf(curN))
        clearCurrent()
        pending.add(stroke)
        onStroke?.invoke(stroke)
    }

    /** Stroke eraser: every stroke the finger touches goes away whole. */
    private fun eraseAt(x: Float, y: Float) {
        val hit = strokes.filter { near(it, x, y) }
        if (hit.isEmpty()) return
        strokes.removeAll(hit.toSet())
        cacheDirty = true
        erased.addAll(hit)
    }

    private fun near(s: Stroke, x: Float, y: Float): Boolean {
        val b = s.box
        if (x < b[0] - ERASER_RADIUS || x > b[2] + ERASER_RADIUS || y < b[1] - ERASER_RADIUS || y > b[3] + ERASER_RADIUS) return false
        val p = s.points
        for (i in 0 until p.size step 2) {
            val j = if (i + 2 < p.size) i + 2 else i
            if (segmentDistance(x, y, p[i], p[i + 1], p[j], p[j + 1]) < ERASER_RADIUS) return true
        }
        return false
    }

    private fun segmentDistance(px: Float, py: Float, ax: Float, ay: Float, bx: Float, by: Float): Float {
        val dx = bx - ax
        val dy = by - ay
        val len2 = dx * dx + dy * dy
        val t = if (len2 == 0f) 0f else (((px - ax) * dx + (py - ay) * dy) / len2).coerceIn(0f, 1f)
        return hypot(px - (ax + t * dx), py - (ay + t * dy))
    }
}
