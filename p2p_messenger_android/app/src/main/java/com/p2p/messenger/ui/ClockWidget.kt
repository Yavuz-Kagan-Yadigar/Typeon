package com.p2p.messenger.ui

import android.animation.ValueAnimator
import android.app.Activity
import android.app.PendingIntent
import android.appwidget.AppWidgetManager
import android.appwidget.AppWidgetProvider
import android.content.Context
import android.content.Intent
import android.content.res.ColorStateList
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.graphics.Path
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.view.Gravity
import android.view.MotionEvent
import android.view.View
import android.view.ViewGroup
import android.widget.Button
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.RadioButton
import android.widget.RadioGroup
import android.widget.RemoteViews
import android.widget.ScrollView
import android.widget.SeekBar
import android.widget.TextView
import com.p2p.messenger.P2PLib
import com.p2p.messenger.R
import kotlin.math.hypot

/**
 * Panic clock: a home screen widget that looks like a plain clock (named "Clock" in the widget picker, no app branding).
 * A single tap opens the phone's clock app (via [PanicActivity]); three quick taps show a Z-shaped slider.
 * Dragging it to the end wipes this device at once (no password, no confirmation): see [PanicActivity.panic].
 */

/** Screens of the clock that are not the app: no app lock, no vault redirect, no service start (P2PApplication). */
interface OutsideApp

private const val PREFS = "clock_widget"
private const val STYLE_ANALOG = 0
private const val STYLE_DIGITAL = 1
private const val STYLE_STOCK = 2
private const val STYLE_STACKED = 3
private const val DEFAULT_ALPHA = 96

class ClockWidget : AppWidgetProvider() {

    override fun onUpdate(context: Context, manager: AppWidgetManager, ids: IntArray) {
        for (id in ids) manager.updateAppWidget(id, views(context, id))
    }

    override fun onDeleted(context: Context, ids: IntArray) {
        val edit = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
        for (id in ids) edit.remove("style_$id").remove("alpha_$id").remove("dark_$id")
        edit.apply()
    }

    companion object {
        fun views(context: Context, id: Int): RemoteViews {
            val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            val style = prefs.getInt("style_$id", STYLE_DIGITAL)
            val alpha = prefs.getInt("alpha_$id", DEFAULT_ALPHA)
            val dark = prefs.getBoolean("dark_$id", false)
            val rv = RemoteViews(context.packageName, when (style) {
                STYLE_ANALOG -> R.layout.widget_clock_analog
                STYLE_STOCK -> R.layout.widget_clock_stock
                STYLE_STACKED -> R.layout.widget_clock_stacked
                else -> R.layout.widget_clock_digital
            })
            // Light: white plate, dark text. Dark: black plate, white text. The opaque filter colour paints the plate;
            // setImageAlpha alone sets its opacity.
            val fg = if (dark) Color.WHITE else 0xFF202124.toInt()
            rv.setInt(R.id.clock_bg, "setColorFilter", if (dark) Color.BLACK else 0xFFF5F5F5.toInt())
            rv.setInt(R.id.clock_bg, "setImageAlpha", alpha)
            if (style == STYLE_ANALOG) {
                // Android 12+: no system dial (it hid the plate) and tinted hands; older ones keep the system dial.
                if (android.os.Build.VERSION.SDK_INT >= 31) {
                    rv.setIcon(R.id.clock_analog, "setDial", android.graphics.drawable.Icon.createWithResource(context, R.drawable.widget_clock_nodial))
                    val tint = ColorStateList.valueOf(fg)
                    rv.setColorStateList(R.id.clock_analog, "setHourHandTintList", tint)
                    rv.setColorStateList(R.id.clock_analog, "setMinuteHandTintList", tint)
                    rv.setColorStateList(R.id.clock_analog, "setSecondHandTintList", tint)
                }
            } else {
                rv.setTextColor(R.id.clock_time, fg)
                if (style == STYLE_STOCK || style == STYLE_STACKED) rv.setTextColor(R.id.clock_date, fg)
            }
            val tap = Intent(context, PanicActivity::class.java).addFlags(
                Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_NO_ANIMATION or Intent.FLAG_ACTIVITY_EXCLUDE_FROM_RECENTS
            )
            rv.setOnClickPendingIntent(R.id.clock_root, PendingIntent.getActivity(
                context, id, tap, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
            ))
            return rv
        }
    }
}

/** Shown when the clock is placed: style, background opacity and colour. */
class ClockConfigActivity : Activity(), OutsideApp {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val id = intent.getIntExtra(AppWidgetManager.EXTRA_APPWIDGET_ID, AppWidgetManager.INVALID_APPWIDGET_ID)
        setResult(RESULT_CANCELED, Intent().putExtra(AppWidgetManager.EXTRA_APPWIDGET_ID, id))
        if (id == AppWidgetManager.INVALID_APPWIDGET_ID) { finish(); return }
        val prefs = getSharedPreferences(PREFS, MODE_PRIVATE)
        val pad = (20 * resources.displayMetrics.density).toInt()

        fun heading(res: Int) = TextView(this).apply { setText(res); setPadding(0, pad / 2, 0, pad / 4); textSize = 15f }
        fun radios(vararg labels: Int) = RadioGroup(this).apply {
            labels.forEachIndexed { i, l -> addView(RadioButton(context).apply { this.id = 1000 + i; setText(l) }) }
        }
        val style = radios(R.string.clock_style_analog, R.string.clock_style_digital, R.string.clock_style_stock, R.string.clock_style_stacked)
        style.check(1000 + prefs.getInt("style_$id", STYLE_DIGITAL))
        val opacity = SeekBar(this).apply { max = 255; progress = prefs.getInt("alpha_$id", DEFAULT_ALPHA) }
        val color = radios(R.string.clock_color_light, R.string.clock_color_dark)
        color.check(if (prefs.getBoolean("dark_$id", false)) 1001 else 1000)
        val done = Button(this).apply {
            setText(R.string.clock_done)
            setOnClickListener {
                prefs.edit()
                    .putInt("style_$id", style.checkedRadioButtonId - 1000)
                    .putInt("alpha_$id", opacity.progress)
                    .putBoolean("dark_$id", color.checkedRadioButtonId == 1001)
                    .commit()
                AppWidgetManager.getInstance(this@ClockConfigActivity).updateAppWidget(id, ClockWidget.views(this@ClockConfigActivity, id))
                setResult(RESULT_OK, Intent().putExtra(AppWidgetManager.EXTRA_APPWIDGET_ID, id))
                finish()
            }
        }
        setContentView(ScrollView(this).apply {
            addView(LinearLayout(context).apply {
                orientation = LinearLayout.VERTICAL
                setPadding(pad, pad, pad, pad)
                addView(heading(R.string.clock_style))
                addView(style)
                addView(heading(R.string.clock_opacity))
                addView(opacity)
                addView(heading(R.string.clock_color))
                addView(color)
                addView(done)
            })
        })
    }
}

/**
 * Opened by a tap on the clock; its invisible full-screen window then catches the next taps. No further tap within
 * [GAP_MS]: opens the phone's clock app. Three taps in a row: shows the Z slider; back or a tap outside it dismisses it.
 */
class PanicActivity : Activity(), OutsideApp {

    companion object {
        private const val GAP_MS = 450L
        private const val TAPS = 3
        /** Three taps within this count, whichever surface caught them: the widget (onCreate / onNewIntent) or this
         *  window. Process-wide, so taps that reached the launcher while this window was still coming up, or that
         *  started a new instance after the clock already opened, are not lost. */
        private const val WINDOW_MS = 1200L
        private val tapTimes = ArrayDeque<Long>()
    }

    private var wiping = false
    private var slider = false
    private val handler = Handler(Looper.getMainLooper())
    private val single = Runnable { openClock(); close() }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(View(this).apply {
            setOnTouchListener { _, e -> if (e.actionMasked == MotionEvent.ACTION_DOWN && !slider) tap(e.eventTime); true }
        }, ViewGroup.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT))
        tap(android.os.SystemClock.uptimeMillis())
    }

    override fun onNewIntent(intent: Intent?) {
        super.onNewIntent(intent)
        if (!slider) tap(android.os.SystemClock.uptimeMillis())
    }

    override fun onDestroy() {
        handler.removeCallbacks(single)
        super.onDestroy()
    }

    /** `at`: uptime of the tap (a touch's event time, else when the widget's intent arrived). */
    private fun tap(at: Long) {
        handler.removeCallbacks(single)
        tapTimes.addLast(at)
        while (tapTimes.isNotEmpty() && at - tapTimes.first() > WINDOW_MS) tapTimes.removeFirst()
        if (tapTimes.size < TAPS) { handler.postDelayed(single, GAP_MS); return }
        tapTimes.clear()
        slider = true
        val size = (minOf(resources.displayMetrics.widthPixels, resources.displayMetrics.heightPixels) * 0.8f).toInt()
        val root = FrameLayout(this).apply {
            setBackgroundColor(0x99000000.toInt())
            setOnClickListener { if (!wiping) finish() }
            addView(ZSliderView(context) { panic() }, FrameLayout.LayoutParams(size, size, Gravity.CENTER))
        }
        setContentView(root, ViewGroup.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT))
    }

    private fun close() {
        finish()
        @Suppress("DEPRECATION") overridePendingTransition(0, 0)
    }

    /** The default clock app: ACTION_SHOW_ALARMS, else a known clock package's launcher. Nothing found: nothing happens. */
    private fun openClock() {
        try {
            startActivity(Intent(android.provider.AlarmClock.ACTION_SHOW_ALARMS).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
            return
        } catch (e: Exception) { }
        val intent = listOf(
            "com.google.android.deskclock", "com.android.deskclock", "com.sec.android.app.clockpackage",
            "com.android.BBKClock", "com.oneplus.deskclock", "com.coloros.alarmclock",
        ).firstNotNullOfOrNull { packageManager.getLaunchIntentForPackage(it) } ?: return
        try { startActivity(intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) } catch (e: Exception) { }
    }

    @Deprecated("Deprecated in Java")
    override fun onBackPressed() {
        if (!wiping) finish()
    }

    /**
     * Wipes now. With the vault open (core running), the core first tells linked devices and servers (`panicPrepare`, at most
     * about 3 s); then the recovery files this app wrote, then everything local; then the process just ends (nothing reopens).
     */
    private fun panic() {
        if (wiping) return
        wiping = true
        window.decorView.alpha = 0f
        val app = applicationContext
        Thread {
            if (com.p2p.messenger.util.Vault.isOpen()) {
                val prepare = Thread { try { P2PLib.panicPrepare() } catch (e: Throwable) { } }
                prepare.isDaemon = true
                prepare.start()
                prepare.join(3_500)
            }
            try { com.p2p.messenger.util.LocalWipe.deleteRecoveryExports(app) } catch (e: Throwable) { }
            com.p2p.messenger.util.LocalWipe.wipe(app)
            Handler(Looper.getMainLooper()).post { try { app.stopService(Intent(app, com.p2p.messenger.service.P2PService::class.java)) } catch (e: Throwable) { }; finishAndRemoveTask(); android.os.Process.killProcess(android.os.Process.myPid()) }
        }.start()
    }
}

/**
 * The thumb must be dragged along a Z: top left, top right, bottom left, bottom right. The finger is projected onto the
 * thumb's segment and its two neighbours only (so corners can be rounded but the diagonal cannot be skipped); straying
 * from the line just pauses the thumb. Letting go before the end springs it back to the start; reaching the end calls
 * [onDone].
 */
class ZSliderView(context: Context, private val onDone: () -> Unit) : View(context) {
    private val dp = resources.displayMetrics.density
    private val xs = FloatArray(4)
    private val ys = FloatArray(4)
    private val lengths = FloatArray(3)
    private var total = 1f
    private var progress = 0f
    private var dragging = false
    private var spring: ValueAnimator? = null
    private val path = Path()
    private val track = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.STROKE; strokeWidth = 10 * dp; strokeCap = Paint.Cap.ROUND; strokeJoin = Paint.Join.ROUND
        color = 0x55FFFFFF
    }
    private val passed = Paint(track).apply { color = 0xDDFFFFFF.toInt() }
    private val thumb = Paint(Paint.ANTI_ALIAS_FLAG).apply { color = Color.WHITE }

    override fun onSizeChanged(w: Int, h: Int, oldw: Int, oldh: Int) {
        val m = 28 * dp
        xs[0] = m; ys[0] = m
        xs[1] = w - m; ys[1] = m
        xs[2] = m; ys[2] = h - m
        xs[3] = w - m; ys[3] = h - m
        for (i in 0..2) lengths[i] = hypot(xs[i + 1] - xs[i], ys[i + 1] - ys[i])
        total = lengths.sum().coerceAtLeast(1f)
    }

    /** The point at fraction [t] of the whole line. */
    private fun at(t: Float): Pair<Float, Float> {
        var d = t.coerceIn(0f, 1f) * total
        for (i in 0..2) {
            if (d <= lengths[i] || i == 2) {
                val f = if (lengths[i] == 0f) 0f else (d / lengths[i]).coerceIn(0f, 1f)
                return xs[i] + (xs[i + 1] - xs[i]) * f to ys[i] + (ys[i + 1] - ys[i]) * f
            }
            d -= lengths[i]
        }
        return xs[3] to ys[3]
    }

    /** The segment the fraction [t] lies on. */
    private fun segment(t: Float): Int {
        var d = t * total
        for (i in 0..1) { if (d < lengths[i]) return i; d -= lengths[i] }
        return 2
    }

    /** The fraction closest to (x, y) on segments [from]..[to], and the distance to it. */
    private fun closest(x: Float, y: Float, from: Int, to: Int): Pair<Float, Float> {
        var bestT = 0f
        var bestD = Float.MAX_VALUE
        var before = 0f
        for (i in 0..2) {
            if (i < from || i > to) { before += lengths[i]; continue }
            val dx = xs[i + 1] - xs[i]
            val dy = ys[i + 1] - ys[i]
            val len2 = dx * dx + dy * dy
            val f = if (len2 == 0f) 0f else (((x - xs[i]) * dx + (y - ys[i]) * dy) / len2).coerceIn(0f, 1f)
            val d = hypot(xs[i] + dx * f - x, ys[i] + dy * f - y)
            if (d < bestD) { bestD = d; bestT = (before + f * lengths[i]) / total }
            before += lengths[i]
        }
        return bestT to bestD
    }

    override fun onDraw(canvas: Canvas) {
        path.rewind()
        path.moveTo(xs[0], ys[0])
        for (i in 1..3) path.lineTo(xs[i], ys[i])
        canvas.drawPath(path, track)
        path.rewind()
        path.moveTo(xs[0], ys[0])
        var d = progress * total
        for (i in 0..2) {
            if (d >= lengths[i]) { path.lineTo(xs[i + 1], ys[i + 1]); d -= lengths[i] } else {
                val (x, y) = at(progress)
                path.lineTo(x, y)
                break
            }
        }
        canvas.drawPath(path, passed)
        val (tx, ty) = at(progress)
        canvas.drawCircle(tx, ty, 20 * dp, thumb)
    }

    override fun onTouchEvent(e: MotionEvent): Boolean {
        when (e.actionMasked) {
            MotionEvent.ACTION_DOWN -> {
                val (tx, ty) = at(progress)
                if (hypot(e.x - tx, e.y - ty) > 60 * dp) return false
                spring?.cancel()
                dragging = true
                parent?.requestDisallowInterceptTouchEvent(true)
                return true
            }
            MotionEvent.ACTION_MOVE -> {
                if (!dragging) return false
                val s = segment(progress)
                val (t, d) = closest(e.x, e.y, maxOf(0, s - 1), minOf(2, s + 1))
                // Far off the line: the thumb waits where it is until the finger comes back.
                if (d > 72 * dp) return true
                progress = t
                invalidate()
                if (progress >= 0.985f) {
                    dragging = false
                    progress = 1f
                    invalidate()
                    onDone()
                }
                return true
            }
            MotionEvent.ACTION_UP, MotionEvent.ACTION_CANCEL -> {
                if (dragging) release()
                return true
            }
        }
        return super.onTouchEvent(e)
    }

    private fun release() {
        dragging = false
        if (progress >= 1f) return
        spring = ValueAnimator.ofFloat(progress, 0f).apply {
            duration = 250
            addUpdateListener { progress = it.animatedValue as Float; invalidate() }
            start()
        }
    }
}
