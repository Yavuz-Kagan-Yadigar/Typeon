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
import android.graphics.drawable.Icon
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.util.TypedValue
import android.view.Gravity
import android.view.MotionEvent
import android.view.View
import android.view.ViewGroup
import android.widget.Button
import android.widget.CheckBox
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
 * A single tap opens the phone's clock app (via [PanicActivity]); three or more quick taps show a Z-shaped slider.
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

/** Text styles: time width and total height (time + date), both in units of the time's text size, and date size / time size. */
private val FIT = mapOf(
    STYLE_DIGITAL to floatArrayOf(2.9f, 1.6f, 0.28f),
    STYLE_STOCK to floatArrayOf(2.9f, 1.6f, 0.26f),
    STYLE_STACKED to floatArrayOf(1.75f, 2.75f, 0.24f),
)

class ClockWidget : AppWidgetProvider() {

    override fun onUpdate(context: Context, manager: AppWidgetManager, ids: IntArray) {
        for (id in ids) manager.updateAppWidget(id, views(context, id))
    }

    /** Resized: text sizes follow the new size. */
    override fun onAppWidgetOptionsChanged(context: Context, manager: AppWidgetManager, id: Int, options: Bundle) {
        manager.updateAppWidget(id, views(context, id))
    }

    override fun onDeleted(context: Context, ids: IntArray) {
        val edit = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
        for (id in ids) edit.remove("style_$id").remove("alpha_$id").remove("dark_$id").remove("seconds_$id")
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
            var plate = if (dark) Color.BLACK else 0xFFF5F5F5.toInt()
            if (style == STYLE_ANALOG && Build.VERSION.SDK_INT >= 31) {
                // Android 12+: Material You colours of the wallpaper (read now, so they follow a new wallpaper at the
                // next update): tinted plate, round hands in two shades, an optional dot for seconds. No system dial
                // (it hid the plate). Dial and hands share one large size, so AnalogClock scales them together to the
                // view's shorter side, as the plate is (fitCenter): the hands never reach past it.
                fun c(light: Int, night: Int) = context.getColor(if (dark) night else light)
                plate = c(android.R.color.system_accent1_100, android.R.color.system_neutral2_800)
                val hour = c(android.R.color.system_accent1_700, android.R.color.system_accent1_100)
                fun icon(res: Int) = Icon.createWithResource(context, res)
                rv.setIcon(R.id.clock_analog, "setDial", icon(R.drawable.widget_clock_nodial))
                rv.setIcon(R.id.clock_analog, "setHourHand", icon(R.drawable.widget_clock_hand_hour))
                rv.setIcon(R.id.clock_analog, "setMinuteHand", icon(R.drawable.widget_clock_hand_minute))
                // Seconds redraw the widget every second: off unless chosen.
                rv.setIcon(R.id.clock_analog, "setSecondHand", if (prefs.getBoolean("seconds_$id", false)) icon(R.drawable.widget_clock_hand_second) else null)
                rv.setColorStateList(R.id.clock_analog, "setHourHandTintList", ColorStateList.valueOf(hour))
                rv.setColorStateList(R.id.clock_analog, "setMinuteHandTintList", ColorStateList.valueOf(c(android.R.color.system_accent1_500, android.R.color.system_accent1_300)))
                rv.setColorStateList(R.id.clock_analog, "setSecondHandTintList", ColorStateList.valueOf(hour))
            }
            rv.setInt(R.id.clock_bg, "setColorFilter", plate)
            rv.setInt(R.id.clock_bg, "setImageAlpha", alpha)
            if (style != STYLE_ANALOG) {
                rv.setTextColor(R.id.clock_time, fg)
                rv.setTextColor(R.id.clock_date, fg)
                if (style == STYLE_STACKED) rv.setTextColor(R.id.clock_minutes, fg)
                fitText(context, rv, style, id)
            }
            val tap = Intent(context, PanicActivity::class.java).addFlags(
                Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_NO_ANIMATION or Intent.FLAG_ACTIVITY_EXCLUDE_FROM_RECENTS
            )
            rv.setOnClickPendingIntent(R.id.clock_root, PendingIntent.getActivity(
                context, id, tap, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
            ))
            return rv
        }

        /**
         * Text sizes from the widget size (portrait cell: min width x max height, in dp), so the text grows and shrinks
         * with the widget and the date keeps its ratio to the time. No size known yet: the layout's sizes stay.
         */
        private fun fitText(context: Context, rv: RemoteViews, style: Int, id: Int) {
            val o = AppWidgetManager.getInstance(context).getAppWidgetOptions(id)
            val w = o.getInt(AppWidgetManager.OPTION_APPWIDGET_MIN_WIDTH).toFloat()
            val h = o.getInt(AppWidgetManager.OPTION_APPWIDGET_MAX_HEIGHT).toFloat()
            if (w <= 0f || h <= 0f) return
            val dip = TypedValue.COMPLEX_UNIT_DIP
            val fit = FIT[style] ?: return
            val time = minOf((w - 16f) / fit[0], (h - 16f) / fit[1]).coerceAtLeast(8f)
            rv.setTextViewTextSize(R.id.clock_time, dip, time)
            if (style == STYLE_STACKED) rv.setTextViewTextSize(R.id.clock_minutes, dip, time)
            rv.setTextViewTextSize(R.id.clock_date, dip, time * fit[2])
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
        val seconds = CheckBox(this).apply { setText(R.string.clock_seconds); isChecked = prefs.getBoolean("seconds_$id", false) }
        val done = Button(this).apply {
            setText(R.string.clock_done)
            setOnClickListener {
                prefs.edit()
                    .putInt("style_$id", style.checkedRadioButtonId - 1000)
                    .putInt("alpha_$id", opacity.progress)
                    .putBoolean("dark_$id", color.checkedRadioButtonId == 1001)
                    .putBoolean("seconds_$id", seconds.isChecked)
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
                addView(seconds)
                addView(done)
            })
        })
    }
}

/**
 * Opened by a tap on the clock; its invisible full-screen window then catches the next taps. No further tap within
 * [GAP_MS]: opens the phone's clock app. Three or more taps in a row: show the Z slider; back or a tap outside it dismisses it.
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
    /** Uptime of the last tap in the burst that opened the slider; taps that keep that burst going do not dismiss it. */
    private var lastTap = 0L
    private val handler = Handler(Looper.getMainLooper())
    private val single = Runnable { openClock(); close() }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(View(this).apply {
            setOnTouchListener { _, e -> if (e.actionMasked == MotionEvent.ACTION_DOWN) tap(e.eventTime); true }
        }, ViewGroup.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT))
        tap(android.os.SystemClock.uptimeMillis())
    }

    override fun onNewIntent(intent: Intent?) {
        super.onNewIntent(intent)
        tap(android.os.SystemClock.uptimeMillis())
    }

    override fun onDestroy() {
        handler.removeCallbacks(single)
        super.onDestroy()
    }

    /** `at`: uptime of the tap (a touch's event time, else when the widget's intent arrived). */
    private fun tap(at: Long) {
        if (slider) { lastTap = at; return }
        handler.removeCallbacks(single)
        tapTimes.addLast(at)
        while (tapTimes.isNotEmpty() && at - tapTimes.first() > WINDOW_MS) tapTimes.removeFirst()
        if (tapTimes.size < TAPS) { handler.postDelayed(single, GAP_MS); return }
        tapTimes.clear()
        slider = true
        lastTap = at
        val size = (minOf(resources.displayMetrics.widthPixels, resources.displayMetrics.heightPixels) * 0.8f).toInt()
        val root = FrameLayout(this).apply {
            setBackgroundColor(0x99000000.toInt())
            setOnTouchListener { _, e ->
                if (e.actionMasked == MotionEvent.ACTION_DOWN) {
                    // A 4th, 5th... tap of the opening burst keeps the slider; a later tap outside it dismisses it.
                    if (e.eventTime - lastTap <= GAP_MS) lastTap = e.eventTime else if (!wiping) finish()
                }
                true
            }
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
            try {
                if (com.p2p.messenger.util.Vault.isOpen()) {
                    val prepare = Thread { try { P2PLib.panicPrepare() } catch (e: Throwable) { } }
                    prepare.isDaemon = true
                    prepare.start()
                    prepare.join(3_500)
                }
                try { com.p2p.messenger.util.LocalWipe.deleteRecoveryExports(app) } catch (e: Throwable) { }
                com.p2p.messenger.util.LocalWipe.wipe(app)
            } catch (e: Throwable) {
                // Never leave the thread dead with wiping=true and an invisible window:
                // the finally below always removes the task and ends the process.
                com.p2p.messenger.util.Log.w("PanicActivity", "panic wipe failed", e)
            } finally {
                Handler(Looper.getMainLooper()).post { try { app.stopService(Intent(app, com.p2p.messenger.service.P2PService::class.java)) } catch (e: Throwable) { }; finishAndRemoveTask(); android.os.Process.killProcess(android.os.Process.myPid()) }
            }
        }.start()
    }
}

/**
 * The thumb must be dragged along a Z: top left, top right, bottom left, bottom right. The finger is projected onto the
 * thumb's segment only; the next (or previous) segment opens only while the finger is near the corner they share, so a
 * corner cannot be cut from afar. Straying from the line just pauses the thumb. The line turns redder as it goes. Letting go before the end springs it back to the start; reaching the end calls
 * [onDone].
 */
class ZSliderView(context: Context, private val onDone: () -> Unit) : View(context) {
    private companion object { const val CORNER = 32f }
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
        style = Paint.Style.STROKE; strokeWidth = 40 * dp; strokeCap = Paint.Cap.ROUND; strokeJoin = Paint.Join.ROUND
        color = 0x55FFFFFF
    }
    private val passed = Paint(track).apply { color = 0xDDFFFFFF.toInt() }
    private val thumb = Paint(Paint.ANTI_ALIAS_FLAG).apply { color = Color.WHITE }

    override fun onSizeChanged(w: Int, h: Int, oldw: Int, oldh: Int) {
        val m = 40 * dp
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
        // From white at the start to red at the end.
        val red = androidx.core.graphics.ColorUtils.blendARGB(Color.WHITE, 0xFFE53935.toInt(), progress.coerceIn(0f, 1f))
        passed.color = red
        thumb.color = red
        canvas.drawPath(path, passed)
        val (tx, ty) = at(progress)
        canvas.drawCircle(tx, ty, 34 * dp, thumb)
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
                // Corner k joins segments k - 1 and k: the finger must reach it to change segment.
                fun near(k: Int) = hypot(e.x - xs[k], e.y - ys[k]) <= CORNER * dp
                val (t, d) = closest(e.x, e.y, if (s > 0 && near(s)) s - 1 else s, if (s < 2 && near(s + 1)) s + 1 else s)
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
