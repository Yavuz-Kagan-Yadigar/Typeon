package com.p2p.messenger.util

import android.annotation.SuppressLint
import android.app.Dialog
import android.content.Context
import android.content.res.ColorStateList
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.graphics.RectF
import android.media.MediaPlayer
import android.net.Uri
import android.os.Handler
import android.os.Looper
import android.view.Gravity
import android.view.MotionEvent
import android.view.View
import android.view.ViewGroup
import android.view.Window
import android.widget.ImageButton
import android.widget.LinearLayout
import android.widget.PopupMenu
import android.widget.Toast
import android.widget.VideoView
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.lifecycleScope
import com.google.android.material.button.MaterialButton
import com.google.android.material.color.MaterialColors
import com.p2p.messenger.R
import kotlinx.coroutines.launch
import java.io.File
import java.util.UUID

/** One fragment of the source video: source range [from, to) in ms, played at
 *  [speed], placed at timeline ms [at]. Its timeline length is (to - from) / speed. */
data class VideoClip(
    val src: Uri, val from: Long, val to: Long, val speed: Float = 1f, val at: Long = 0,
    val id: Long = nextClipId++,
) {
    val length: Long get() = ((to - from) / speed).toLong()
    val end: Long get() = at + length
}

private var nextClipId = 0L

object VideoEdit {
    val SPEEDS = floatArrayOf(0.25f, 0.5f, 0.75f, 1f, 1.5f, 2f, 3f, 4f)
    /** Shorter fragments are not cut off: the encoder needs a few frames. */
    const val MIN_CLIP_MS = 100L

    fun sorted(clips: List<VideoClip>) = clips.sortedBy { it.at }

    /** Splits the fragment under timeline ms [t]; unchanged when [t] is too near an edge or in a gap. */
    fun cut(clips: List<VideoClip>, t: Long): List<VideoClip> {
        val c = clips.firstOrNull { t > it.at && t < it.end } ?: return clips
        val src = c.from + ((t - c.at) * c.speed).toLong()
        if (src - c.from < MIN_CLIP_MS || c.to - src < MIN_CLIP_MS) return clips
        return sorted(clips - c + c.copy(to = src, id = nextClipId++) + c.copy(from = src, at = t, id = nextClipId++))
    }

    /** Removes [c]; the fragments after it slide left into its place. */
    fun delete(clips: List<VideoClip>, c: VideoClip) = closeGaps(clips - c)

    /** New speed for [c]; later fragments move by the length change, so gaps keep their size. */
    fun speed(clips: List<VideoClip>, c: VideoClip, speed: Float): List<VideoClip> {
        val n = c.copy(speed = speed)
        val delta = n.length - c.length
        return sorted(clips.map { if (it == c) n else if (it.at > c.at) it.copy(at = it.at + delta) else it })
    }

    /** Every fragment slides left against the one before it, the first to 0. */
    fun closeGaps(clips: List<VideoClip>): List<VideoClip> {
        var t = 0L
        return sorted(clips).map { it.copy(at = t).also { n -> t = n.end } }
    }

    /** Moves [c] to the place along the others that timeline ms [t] falls in, then packs left. */
    fun reorder(clips: List<VideoClip>, c: VideoClip, t: Long): List<VideoClip> {
        val others = sorted(clips - c).toMutableList()
        others.add(others.count { it.at + it.length / 2 < t }, c)
        var x = 0L
        return others.map { it.copy(at = x).also { n -> x = n.end } }
    }

    fun isOriginal(clips: List<VideoClip>, src: Uri, durationMs: Long) =
        clips.size == 1 && clips[0].src == src && clips[0].from == 0L && clips[0].to >= durationMs && clips[0].speed == 1f
}

/** The timeline: fragments as blocks, end to end, and a playhead line.
 *  One finger: a tap or drag moves the playhead (a tap on a fragment also
 *  selects it); a long press on a fragment and a drag moves it to another
 *  place. Two fingers: pinch zooms, moving pans. */
@SuppressLint("ViewConstructor")
private class TimelineView(context: Context, private val accent: Int, private val onTrack: Int) : View(context) {
    var clips: List<VideoClip> = emptyList()
        set(v) { field = v; if (selected != null && v.none { it.id == selected?.id }) selected = null; clampView(); invalidate() }
    var selected: VideoClip? = null
        set(v) { field = v; invalidate(); onSelect(v) }
    var head = 0L
        set(v) { field = v.coerceIn(0, span()); invalidate() }
    var onSelect: (VideoClip?) -> Unit = {}
    var onSeek: (Long) -> Unit = {}
    var onMove: (VideoClip, Long) -> Unit = { _, _ -> }
    private var lastX = 0f
    private var edgeRunning = false
    /** A finger held near a side while scrubbing or moving a fragment pans the zoomed view that way. */
    private val edgePan = object : Runnable {
        override fun run() {
            val edge = 32 * dp
            val dir = when {
                lastX < paddingLeft + edge -> -1
                lastX > width - paddingRight - edge -> 1
                else -> 0
            }
            if (dir == 0 || zoom <= 1f || multi || barDrag) { edgeRunning = false; return }
            offset += dir * span() / zoom * 0.02f
            clampView()
            if (dragging == null) { head = t(lastX); onSeek(head) }
            invalidate()
            postOnAnimation(this)
        }
    }
    private fun startEdgePan(x: Float) {
        lastX = x
        if (!edgeRunning) { edgeRunning = true; postOnAnimation(edgePan) }
    }
    private fun stopEdgePan() { removeCallbacks(edgePan); edgeRunning = false }

    private val dp = resources.displayMetrics.density
    private val fill = Paint(Paint.ANTI_ALIAS_FLAG)
    private val text = Paint(Paint.ANTI_ALIAS_FLAG).apply { textSize = 12 * dp; color = Color.WHITE; textAlign = Paint.Align.CENTER; setShadowLayer(3 * dp, 0f, 0f, Color.BLACK) }
    private val r = RectF()
    private var zoom = 1f // 1 = the whole span fits
    private var offset = 0f // timeline ms at the left edge
    private var dragging: VideoClip? = null
    /** Preview frames per source, by source ms, filled in the background. */
    val frames = HashMap<Uri, List<Pair<Long, android.graphics.Bitmap>>>()
    private var barDrag = false
    private var dragX = 0f
    private var grabX = 0f // finger to the fragment's left edge
    private var multi = false
    private var lastMid = 0f

    fun span() = maxOf(1L, clips.maxOfOrNull { it.end } ?: 0L)
    private fun track() = (width - paddingLeft - paddingRight).coerceAtLeast(1).toFloat()
    private fun perMs() = track() * zoom / span()
    private fun x(t: Long) = paddingLeft + (t - offset) * perMs()
    private fun t(x: Float) = (offset + (x - paddingLeft) / perMs()).toLong().coerceIn(0, span())
    var onZoom: (Float) -> Unit = {}
    private fun maxZoom() = maxOf(1f, span() / 200f)
    /** Zoom as 0..1 on a log scale (0 = whole timeline, 1 = about 200 ms across). */
    fun zoomLevel() = if (maxZoom() <= 1f) 0f else (kotlin.math.ln(zoom) / kotlin.math.ln(maxZoom())).coerceIn(0f, 1f)
    /** Sets the zoom from the slider, keeping the playhead where it is on screen (centred if it was off screen). */
    fun setZoomLevel(v: Float) {
        val hx = x(head)
        val anchor = if (hx in paddingLeft.toFloat()..(width - paddingRight).toFloat()) hx else paddingLeft + track() / 2
        zoom = Math.pow(maxZoom().toDouble(), v.toDouble()).toFloat()
        clampView()
        offset = head - (anchor - paddingLeft) / perMs()
        clampView()
        invalidate()
    }
    /** While playing: when the playhead leaves the view, the view jumps so it is near the left edge again. */
    fun follow() {
        val hx = x(head)
        if (hx < paddingLeft || hx > width - paddingRight) {
            offset = head - track() / perMs() * 0.1f
            clampView()
            invalidate()
        }
    }
    /** Centres the view on the scroll bar position [x]. */
    private fun scrollTo(x: Float) {
        offset = (x - paddingLeft) / track() * span() - span() / zoom / 2
        clampView()
        invalidate()
    }
    private fun clampView() {
        zoom = zoom.coerceIn(1f, maxOf(1f, span() / 200f))
        // Float rounding can make the room a hair below zero at zoom 1.
        offset = offset.coerceIn(0f, (span() - track() / perMs()).coerceAtLeast(0f))
    }

    private val scaler = android.view.ScaleGestureDetector(context, object : android.view.ScaleGestureDetector.SimpleOnScaleGestureListener() {
        override fun onScale(d: android.view.ScaleGestureDetector): Boolean {
            val focus = offset + (d.focusX - paddingLeft) / perMs()
            zoom *= d.scaleFactor
            clampView()
            offset = focus - (d.focusX - paddingLeft) / perMs()
            clampView()
            invalidate()
            onZoom(zoomLevel())
            return true
        }
    })
    private val press = android.view.GestureDetector(context, object : android.view.GestureDetector.SimpleOnGestureListener() {
        override fun onLongPress(e: MotionEvent) {
            if (multi || barDrag) return
            val c = clips.firstOrNull { t(e.x) >= it.at && t(e.x) < it.end } ?: return
            dragging = c
            selected = c
            grabX = e.x - x(c.at)
            dragX = e.x
            performHapticFeedback(android.view.HapticFeedbackConstants.LONG_PRESS)
            invalidate()
        }
    })

    override fun onDraw(canvas: Canvas) {
        val top = 12 * dp
        val bottom = height - 12 * dp
        canvas.save()
        canvas.clipRect(paddingLeft.toFloat(), 0f, (width - paddingRight).toFloat(), height.toFloat())
        fill.color = onTrack
        r.set(x(0), top, x(span()), bottom)
        canvas.drawRoundRect(r, 6 * dp, 6 * dp, fill)
        for (c in clips) {
            if (c.id == dragging?.id) continue
            block(canvas, c, x(c.at), top, bottom, 255)
        }
        dragging?.let { block(canvas, it, dragX - grabX, top - 6 * dp, bottom - 6 * dp, 200) }
        fill.color = Color.WHITE
        fill.alpha = 255
        val hx = x(head)
        canvas.drawRect(hx - dp, 0f, hx + dp, height.toFloat(), fill)
        canvas.restore()
        // Horizontal scroll bar: the visible part of the timeline, when zoomed in.
        if (zoom > 1f) {
            val y = height - 6 * dp
            fill.color = 0x40FFFFFF
            r.set(paddingLeft.toFloat(), y - 2 * dp, (width - paddingRight).toFloat(), y + 2 * dp)
            canvas.drawRoundRect(r, 2 * dp, 2 * dp, fill)
            fill.color = 0xC0FFFFFF.toInt()
            val l = paddingLeft + track() * offset / span()
            r.set(l, y - 2 * dp, l + track() / zoom, y + 2 * dp)
            canvas.drawRoundRect(r, 2 * dp, 2 * dp, fill)
        }
    }

    private val clipPath = android.graphics.Path()
    private val src = android.graphics.Rect()
    private val dst = RectF()
    private fun block(canvas: Canvas, c: VideoClip, left: Float, top: Float, bottom: Float, alpha: Int) {
        r.set(left + dp, top, left + c.length * perMs() - dp, bottom)
        fill.color = 0xFF5A5A5A.toInt()
        fill.alpha = alpha
        canvas.drawRoundRect(r, 6 * dp, 6 * dp, fill)
        // Preview frames tiled along the fragment, each the frame nearest its source time.
        val list = frames[c.src]
        if (!list.isNullOrEmpty()) {
            canvas.save()
            clipPath.reset()
            clipPath.addRoundRect(r, 6 * dp, 6 * dp, android.graphics.Path.Direction.CW)
            canvas.clipPath(clipPath)
            val first = list[0].second
            val w = r.height() * first.width / first.height
            var x = r.left
            while (x < r.right) {
                if (x + w >= paddingLeft && x <= width - paddingRight) {
                    val t = c.from + ((x + w / 2 - left) / perMs() * c.speed).toLong()
                    val bmp = list.minByOrNull { kotlin.math.abs(it.first - t) }!!.second
                    src.set(0, 0, bmp.width, bmp.height)
                    dst.set(x, r.top, x + w, r.bottom)
                    fill.alpha = alpha
                    canvas.drawBitmap(bmp, src, dst, fill)
                }
                x += w
            }
            canvas.restore()
        }
        if (c.id == selected?.id) {
            fill.style = Paint.Style.STROKE
            fill.strokeWidth = 3 * dp
            fill.color = accent
            fill.alpha = 255
            canvas.drawRoundRect(r, 6 * dp, 6 * dp, fill)
            fill.style = Paint.Style.FILL
        }
        fill.alpha = 255
        if (c.speed != 1f && r.width() > 28 * dp) canvas.drawText(speedLabel(c.speed), r.centerX(), r.centerY() + 4 * dp, text)
    }

    @SuppressLint("ClickableViewAccessibility")
    override fun onTouchEvent(e: MotionEvent): Boolean {
        scaler.onTouchEvent(e)
        press.onTouchEvent(e)
        when (e.actionMasked) {
            MotionEvent.ACTION_DOWN -> {
                parent.requestDisallowInterceptTouchEvent(true)
                multi = false
                // The scroll bar strip under the fragments: drag it to move the zoomed view.
                barDrag = zoom > 1f && e.y > height - 12 * dp
                if (barDrag) { scrollTo(e.x); return true }
                val t = t(e.x)
                selected = clips.firstOrNull { t >= it.at && t < it.end }
                head = t
                onSeek(head)
            }
            MotionEvent.ACTION_POINTER_DOWN -> {
                // Two fingers: zoom and pan only; a drag in progress is dropped where it began.
                multi = true
                barDrag = false
                dragging = null
                lastMid = (e.getX(0) + e.getX(1)) / 2
                invalidate()
            }
            MotionEvent.ACTION_MOVE -> when {
                multi && e.pointerCount >= 2 -> {
                    val mid = (e.getX(0) + e.getX(1)) / 2
                    offset -= (mid - lastMid) / perMs()
                    lastMid = mid
                    clampView()
                    invalidate()
                }
                multi -> {}
                dragging != null -> { dragX = e.x; invalidate(); startEdgePan(e.x) }
                barDrag -> scrollTo(e.x)
                else -> { head = t(e.x); onSeek(head); startEdgePan(e.x) }
            }
            MotionEvent.ACTION_UP -> {
                stopEdgePan()
                dragging?.let { c ->
                    dragging = null
                    // Where the fragment's middle lands decides its place.
                    onMove(c, t(dragX - grabX + c.length * perMs() / 2))
                }
                barDrag = false
                invalidate()
            }
            MotionEvent.ACTION_CANCEL -> { stopEdgePan(); dragging = null; invalidate() }
        }
        return true
    }
}

fun speedLabel(s: Float) = (if (s == s.toInt().toFloat()) s.toInt().toString() else s.toString()) + "×"

/**
 * Full-screen video editor: Cut (split at the playhead), Delete and Speed for
 * the tapped fragment; fragments always sit end to end from the start. OK exports the
 * fragments in timeline order to an MP4 in a new folder under [editDir] and
 * hands it with the fragments to [onDone]; an edit back to the whole video at
 * 1× hands (null, null). [start] reopens an earlier edit.
 */
fun AppCompatActivity.openVideoEditor(
    uri: Uri, info: OutgoingMedia.VideoInfo, name: String?, editDir: File, start: List<VideoClip>?, level: Int,
    lossless: Boolean,
    onDone: (File?, List<VideoClip>?, Int, Boolean) -> Unit,
) {
    val dp = resources.displayMetrics.density
    fun px(v: Int) = (v * dp).toInt()
    val chrome = MaterialColors.getColor(this, com.google.android.material.R.attr.colorSurfaceContainer, Color.DKGRAY)
    val onChrome = MaterialColors.getColor(this, com.google.android.material.R.attr.colorOnSurface, Color.WHITE)
    val accent = MaterialColors.getColor(this, com.google.android.material.R.attr.colorPrimary, onChrome)
    val duration = info.durationMs.coerceAtLeast(1)

    val dialog = Dialog(this, R.style.Theme_P2PMessenger).apply { requestWindowFeature(Window.FEATURE_NO_TITLE) }
    val video = VideoView(this)
    val timeline = TimelineView(this, accent, 0xFF2A2A2A.toInt()).apply {
        setPadding(px(16), 0, px(16), 0)
        clips = start ?: listOf(VideoClip(uri, 0, duration))
    }
    var loadFramesNow: (Uri) -> Unit = {}
    var player: MediaPlayer? = null
    // Undo / redo: whole fragment lists, newest last.
    val undoStack = ArrayList<List<VideoClip>>()
    val redoStack = ArrayList<List<VideoClip>>()
    var historyChanged: () -> Unit = {}
    fun change(next: List<VideoClip>) {
        if (next == timeline.clips) return
        undoStack.add(timeline.clips)
        redoStack.clear()
        timeline.clips = next
        historyChanged()
    }
    fun stepHistory(from: ArrayList<List<VideoClip>>, to: ArrayList<List<VideoClip>>) {
        val prev = from.removeLastOrNull() ?: return
        to.add(timeline.clips)
        timeline.clips = prev
        historyChanged()
    }
    var loaded: Uri? = null
    var whenLoaded: (() -> Unit)? = null
    var playing: VideoClip? = null
    var busy = false
    val ticker = Handler(Looper.getMainLooper())

    // Source position of timeline ms [t]; null in a gap or past the end.
    fun at(t: Long) = timeline.clips.firstOrNull { t >= it.at && t < it.end }
    // Runs [action] once the preview holds [src]: another fragment's video loads first.
    fun withSource(src: Uri, action: () -> Unit) {
        if (loaded == src && player != null) return action()
        whenLoaded = action
        if (loaded == src) return
        loaded = src
        player = null
        video.setVideoURI(src)
    }
    fun seekTo(t: Long) {
        val c = at(t) ?: return
        withSource(c.src) { runCatching { player?.seekTo(c.from + ((t - c.at) * c.speed).toLong(), MediaPlayer.SEEK_CLOSEST) } }
    }
    lateinit var play: ImageButton
    fun pause() {
        ticker.removeCallbacksAndMessages(null)
        playing = null
        runCatching { player?.takeIf { it.isPlaying }?.pause() }
        play.setImageResource(R.drawable.ic_play)
    }
    fun startClip(c: VideoClip, t: Long) {
        playing = c
        withSource(c.src) {
        val p = player ?: return@withSource
        if (playing !== c) return@withSource
        // A player VideoView released with its surface throws: the next prepare replaces it.
        runCatching {
            p.seekTo(c.from + ((t - c.at) * c.speed).toLong(), MediaPlayer.SEEK_CLOSEST)
            // Setting a non-zero speed also starts playback.
            p.playbackParams = p.playbackParams.setSpeed(c.speed)
            p.start()
        }
        }
    }
    val tick = object : Runnable {
        override fun run() {
            val c = playing ?: return
            val p = player ?: return run { ticker.postDelayed(this, 30) }
            val pos = runCatching { p.currentPosition.toLong() }.getOrNull() ?: return pause()
            if (pos >= c.to || !p.isPlaying && pos >= c.to - 50) {
                // Next fragment along the timeline; a gap plays as nothing.
                val next = VideoEdit.sorted(timeline.clips).firstOrNull { it.at >= c.end }
                if (next == null) { timeline.head = c.end; return pause() }
                timeline.head = next.at
                startClip(next, next.at)
            } else {
                timeline.head = c.at + ((pos - c.from).coerceAtLeast(0) / c.speed).toLong()
                timeline.follow()
            }
            ticker.postDelayed(this, 30)
        }
    }
    fun togglePlay() {
        if (playing != null) return pause()
        val clips = VideoEdit.sorted(timeline.clips)
        val c = at(timeline.head) ?: clips.firstOrNull { it.at >= timeline.head } ?: clips.firstOrNull() ?: return
        val t = if (timeline.head in c.at until c.end) timeline.head else c.at
        timeline.head = t
        startClip(c, t)
        play.setImageResource(R.drawable.ic_pause)
        ticker.post(tick)
    }

    fun button(text: Int, onClick: () -> Unit) = MaterialButton(this, null, com.google.android.material.R.attr.materialButtonOutlinedStyle).apply {
        setText(text)
        setOnClickListener { if (!busy) onClick() }
    }
    val cut = button(R.string.video_edit_cut) {
        pause()
        change(VideoEdit.cut(timeline.clips, timeline.head))
    }
    val delete = button(R.string.video_edit_delete) {
        val c = timeline.selected ?: return@button
        pause()
        change(VideoEdit.delete(timeline.clips, c))
    }
    val speed = button(R.string.video_edit_speed) {}
    speed.setOnClickListener { anchor ->
        val c = timeline.selected ?: return@setOnClickListener
        if (busy) return@setOnClickListener
        PopupMenu(this, anchor).apply {
            VideoEdit.SPEEDS.forEachIndexed { i, s -> menu.add(0, i, i, speedLabel(s)) }
            setOnMenuItemClickListener { m ->
                pause()
                val n = c.copy(speed = VideoEdit.SPEEDS[m.itemId])
                change(VideoEdit.speed(timeline.clips, c, n.speed))
                timeline.selected = timeline.clips.firstOrNull { it.id == c.id }
                true
            }
            show()
        }
    }
    val undo = button(R.string.whiteboard_undo) { pause(); stepHistory(undoStack, redoStack) }
    val redo = button(R.string.whiteboard_redo) { pause(); stepHistory(redoStack, undoStack) }
    historyChanged = { undo.isEnabled = undoStack.isNotEmpty(); redo.isEnabled = redoStack.isNotEmpty() }
    historyChanged()
    timeline.onSelect = { c ->
        delete.isEnabled = c != null
        speed.isEnabled = c != null
        speed.text = if (c != null) getString(R.string.video_edit_speed) + " " + speedLabel(c.speed) else getString(R.string.video_edit_speed)
    }
    timeline.onSelect(null)
    timeline.onSeek = { t -> if (playing != null) pause(); seekTo(t) }
    timeline.onMove = { c, t ->
        pause()
        change(VideoEdit.reorder(timeline.clips, c, t))
        timeline.selected = timeline.clips.firstOrNull { it.id == c.id }
    }
    // Import: another video, appended as a fragment after the last one.
    val importer = activityResultRegistry.register("video-import-${UUID.randomUUID()}", androidx.activity.result.contract.ActivityResultContracts.OpenDocument()) { picked ->
        if (picked == null || !dialog.isShowing) return@register
        lifecycleScope.launch {
            val ms = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
                OutgoingMedia.probeVideo { it.setDataSource(this@openVideoEditor, picked) }?.durationMs ?: 0L
            }
            if (ms < VideoEdit.MIN_CLIP_MS) {
                Toast.makeText(this@openVideoEditor, R.string.video_edit_import_failed, Toast.LENGTH_SHORT).show()
                return@launch
            }
            pause()
            val end = timeline.clips.maxOfOrNull { it.end } ?: 0L
            change(VideoEdit.sorted(timeline.clips + VideoClip(picked, 0, ms, at = end)))
            loadFramesNow(picked)
        }
    }
    val importButton = button(R.string.video_edit_import) { importer.launch(arrayOf("video/*")) }

    var exportNow: (List<VideoClip>, Int, Boolean) -> Unit = { _, _, _ -> }
    fun finish() {
        if (busy) return
        pause()
        val clips = VideoEdit.closeGaps(timeline.clips)
        if (clips.isEmpty()) return
        if (start == null && VideoEdit.isOriginal(clips, uri, duration)) { dialog.dismiss(); return }
        if (VideoEdit.isOriginal(clips, uri, duration)) { dialog.dismiss(); onDone(null, null, level, lossless); return }
        askQuality(info, clips.sumOf { it.length }, level, lossless) { chosen, keep -> exportNow(clips, chosen, keep) }
    }
    fun export(clips: List<VideoClip>, chosen: Int, keep: Boolean) {
        busy = true
        val base = name?.substringBeforeLast('.')?.replace('/', '_')?.replace('\u0000', '_')?.take(80)?.takeIf { it.isNotBlank() } ?: "VID"
        val out = File(editDir, "${UUID.randomUUID()}/$base.mp4").also { it.parentFile!!.mkdirs() }
        // The only encode: the send passes this file on as it is.
        val target = if (keep) sourceTarget(info) else OutgoingMedia.encodeTarget(info, chosen)
        lifecycleScope.launch {
            val ok = try {
                OutgoingMedia.exportVideo(this@openVideoEditor, composition(clips, target), out, target.bitrate, R.string.video_edit_saving)
            } catch (e: java.util.concurrent.CancellationException) {
                false
            }
            busy = false
            if (!ok || !out.isFile) {
                out.parentFile?.deleteRecursively()
                Toast.makeText(this@openVideoEditor, R.string.image_edit_save_failed, Toast.LENGTH_SHORT).show()
                return@launch
            }
            dialog.dismiss()
            onDone(out, clips, chosen, keep)
        }
    }

    exportNow = ::export
    play = ImageButton(this).apply {
        setImageResource(R.drawable.ic_play)
        imageTintList = ColorStateList.valueOf(onChrome)
        background = null
        contentDescription = getString(R.string.video_edit_play)
        setOnClickListener { if (!busy) togglePlay() }
    }
    val top = LinearLayout(this).apply {
        setBackgroundColor(chrome)
        gravity = Gravity.CENTER_VERTICAL
        setPadding(px(8), px(4), px(8), px(4))
        addView(button(android.R.string.cancel) { dialog.dismiss() })
        addView(View(context), LinearLayout.LayoutParams(0, 1, 1f))
        addView(MaterialButton(context).apply { setText(android.R.string.ok); setOnClickListener { finish() } })
    }
    val zoomSlider = com.google.android.material.slider.Slider(this).apply {
        valueFrom = 0f
        valueTo = 1f
        labelBehavior = com.google.android.material.slider.LabelFormatter.LABEL_GONE
        contentDescription = getString(R.string.video_edit_zoom)
        addOnChangeListener { _, v, fromUser -> if (fromUser) timeline.setZoomLevel(v) }
    }
    timeline.onZoom = { v -> zoomSlider.value = v }
    val tools = LinearLayout(this).apply {
        gravity = Gravity.CENTER
        setPadding(px(8), px(4), px(8), px(8))
        for (b in listOf(undo, redo, cut, delete, speed, importButton)) addView(b, LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply { marginStart = px(4); marginEnd = px(4) })
    }
    val root = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        setBackgroundColor(Color.BLACK)
        addView(top, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))
        addView(android.widget.FrameLayout(context).apply {
            addView(video, android.widget.FrameLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT, Gravity.CENTER))
        }, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f))
        addView(LinearLayout(context).apply {
            setBackgroundColor(chrome)
            gravity = Gravity.CENTER_VERTICAL
            addView(play, LinearLayout.LayoutParams(px(48), px(48)).apply { marginStart = px(8) })
            addView(timeline, LinearLayout.LayoutParams(0, px(128), 1f))
        }, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))
        addView(LinearLayout(context).apply {
            setBackgroundColor(chrome)
            gravity = Gravity.CENTER_VERTICAL
            setPadding(px(16), 0, px(16), 0)
            addView(android.widget.ImageView(context).apply {
                setImageResource(R.drawable.search)
                imageTintList = ColorStateList.valueOf(onChrome)
                contentDescription = getString(R.string.video_edit_zoom)
            }, LinearLayout.LayoutParams(px(24), px(24)))
            addView(zoomSlider, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
        }, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))
        addView(android.widget.HorizontalScrollView(context).apply {
            setBackgroundColor(chrome)
            isFillViewport = true
            addView(tools, ViewGroup.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))
        }, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))
    }
    // Errors stay silent: the editor shows the timeline either way, OK still exports.
    video.setOnErrorListener { _, what, extra -> android.util.Log.w("VideoEditor", "preview error $what/$extra"); true }
    video.setOnPreparedListener { mp ->
        player = mp
        mp.isLooping = false
        // A reopen after the surface came back (the Import picker) has nothing queued: show the playhead's frame.
        val queued = whenLoaded
        whenLoaded = null
        if (queued != null) queued() else seekTo(timeline.head)
    }
    seekTo(timeline.head)
    // Timeline previews: about 30 frames per source, ~100 px high.
    fun loadFrames(src: Uri) {
        if (timeline.frames.containsKey(src)) return
        timeline.frames[src] = emptyList()
        lifecycleScope.launch(kotlinx.coroutines.Dispatchers.IO) {
            val r = android.media.MediaMetadataRetriever()
            try {
                r.setDataSource(this@openVideoEditor, src)
                val ms = r.extractMetadata(android.media.MediaMetadataRetriever.METADATA_KEY_DURATION)?.toLongOrNull() ?: 0L
                val step = maxOf(250L, ms / 30)
                val times = (0 until ms step step).toList()
                // Coarse to fine (every 8th, then every 4th, ...): the strip fills in at once and sharpens.
                val order = listOf(8, 4, 2, 1).flatMap { k -> times.indices.filter { it % k == 0 } }.distinct()
                val got = ArrayList<Pair<Long, android.graphics.Bitmap>>()
                for (i in order) {
                    val t = times[i]
                    val bmp = r.getScaledFrameAtTime(t * 1000, android.media.MediaMetadataRetriever.OPTION_CLOSEST, px(100), px(100)) ?: continue
                    got.add(t to bmp)
                    val snapshot = got.sortedBy { it.first }
                    kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.Main) {
                        timeline.frames[src] = snapshot
                        timeline.invalidate()
                    }
                }
            } catch (e: Throwable) {
                // No previews: the fragments stay plain blocks.
            } finally { runCatching { r.release() } }
        }
    }
    loadFramesNow = ::loadFrames
    timeline.clips.forEach { loadFrames(it.src) }
    dialog.setContentView(root)
    dialog.window?.setLayout(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT)
    dialog.setOnKeyListener { _, code, _ -> code == android.view.KeyEvent.KEYCODE_BACK && busy }
    dialog.setOnDismissListener {
        ticker.removeCallbacksAndMessages(null)
        importer.unregister()
        video.stopPlayback()
    }
    dialog.show()
}

/** The fragments, in order, as one sequence: each clipped, with its speed on picture and sound. */
@androidx.annotation.OptIn(markerClass = [androidx.media3.common.util.UnstableApi::class])
private fun composition(clips: List<VideoClip>, target: OutgoingMedia.VideoTarget): androidx.media3.transformer.Composition {
    val mixed = clips.any { it.src != clips[0].src }
    // Every fragment, imported ones of other sizes too, fits the target frame.
    val frame = androidx.media3.effect.Presentation.createForWidthAndHeight(
        target.width, target.height, androidx.media3.effect.Presentation.LAYOUT_SCALE_TO_FIT,
    )
    val items = clips.map { c ->
        val media = androidx.media3.common.MediaItem.Builder().setUri(c.src).setClippingConfiguration(
            androidx.media3.common.MediaItem.ClippingConfiguration.Builder().setStartPositionMs(c.from).setEndPositionMs(c.to).build(),
        ).build()
        val video = listOf<androidx.media3.common.Effect>(frame)
        val effects = if (c.speed == 1f) androidx.media3.transformer.Effects(emptyList(), video) else {
            val provider = object : androidx.media3.common.audio.SpeedProvider {
                override fun getSpeed(timeUs: Long) = c.speed
                override fun getNextSpeedChangeTimeUs(timeUs: Long) = androidx.media3.common.C.TIME_UNSET
            }
            androidx.media3.transformer.Effects(
                listOf(androidx.media3.common.audio.SpeedChangingAudioProcessor(provider)),
                listOf(androidx.media3.effect.SpeedChangeEffect(c.speed)) + video,
            )
        }
        androidx.media3.transformer.EditedMediaItem.Builder(media).setEffects(effects).build()
    }
    // A sequence must keep one set of tracks: a silent import gets silence.
    return androidx.media3.transformer.Composition.Builder(androidx.media3.transformer.EditedMediaItemSequence(items))
        .experimentalSetForceAudioTrack(mixed)
        .build()
}

/** The quality slider (and the size it comes to) before the edit is encoded. */
/** Lossless: the source's size and bitrate (the first video's, for a mix). */
private fun sourceTarget(info: OutgoingMedia.VideoInfo) = OutgoingMedia.VideoTarget(
    (info.width.toInt() / 2) * 2, (info.height.toInt() / 2) * 2,
    info.bitrate.takeIf { it > 0 }?.coerceAtMost(100_000_000)?.toInt() ?: OutgoingMedia.encodeTarget(info, OutgoingMedia.VIDEO_LEVELS.size - 1).bitrate,
)

private fun AppCompatActivity.askQuality(info: OutgoingMedia.VideoInfo, durationMs: Long, level: Int, lossless: Boolean, onOk: (Int, Boolean) -> Unit) {
    val out = OutgoingMedia.VideoInfo(info.width, info.height, info.bitrate, durationMs)
    val pad = (24 * resources.displayMetrics.density).toInt()
    val estimate = android.widget.TextView(this).apply { gravity = Gravity.CENTER }
    lateinit var keep: com.google.android.material.checkbox.MaterialCheckBox
    fun show(l: Int) {
        val t = if (keep.isChecked) sourceTarget(out) else OutgoingMedia.encodeTarget(out, l)
        val bytes = (t.bitrate + 128_000L) * durationMs / 8000
        val mbps = String.format(java.util.Locale.getDefault(), "%.1f", t.bitrate / 1_000_000.0)
        estimate.text = getString(R.string.video_estimate, mbps, android.text.format.Formatter.formatShortFileSize(this, bytes))
    }
    val slider = com.google.android.material.slider.Slider(this).apply {
        valueFrom = 0f
        valueTo = (OutgoingMedia.VIDEO_LEVELS.size - 1).toFloat()
        stepSize = 1f
        value = level.coerceIn(OutgoingMedia.VIDEO_LEVELS.indices).toFloat()
        labelBehavior = com.google.android.material.slider.LabelFormatter.LABEL_GONE
        contentDescription = getString(R.string.video_quality)
        addOnChangeListener { _, v, _ -> show(v.toInt()) }
    }
    // Lossless: source size and quality; the slider has no say then.
    keep = com.google.android.material.checkbox.MaterialCheckBox(this).apply {
        setText(R.string.attachment_hi_res)
        isChecked = lossless
        setOnCheckedChangeListener { _, on -> slider.isEnabled = !on; show(slider.value.toInt()) }
    }
    slider.isEnabled = !lossless
    show(slider.value.toInt())
    com.google.android.material.dialog.MaterialAlertDialogBuilder(this)
        .setTitle(R.string.video_quality)
        .setView(LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(pad, pad / 2, pad, 0)
            addView(slider)
            addView(estimate)
            addView(keep)
        })
        .setNegativeButton(android.R.string.cancel, null)
        .setPositiveButton(android.R.string.ok) { _, _ -> onOk(slider.value.toInt(), keep.isChecked) }
        .show()
}
