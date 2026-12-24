package com.p2p.messenger.ui

import android.animation.ValueAnimator
import android.app.Activity
import android.app.PendingIntent
import android.appwidget.AppWidgetManager
import android.appwidget.AppWidgetProvider
import android.content.Context
import android.content.Intent
import android.content.res.ColorStateList
import android.content.res.Configuration
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.graphics.Path
import android.graphics.drawable.Icon
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.text.format.DateFormat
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
import androidx.core.graphics.ColorUtils
import com.p2p.messenger.P2PLib
import com.p2p.messenger.R
import com.p2p.messenger.util.ThemePrefs
import java.text.SimpleDateFormat
import java.util.Calendar
import java.util.Locale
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
/** The old "Classic" style: no longer offered. A widget that still stores it shows Digital. */
private const val STYLE_STOCK = 2
private const val STYLE_STACKED = 3
private const val DEFAULT_ALPHA = 96
/** Space kept free around the text, in dp: inside the rounded corners the text never touches a wall. */
private const val MARGIN = 10f
/** The date's own format on every style. */
private const val DATE_FORMAT = "d MMM, EEE"

/** Text styles: time width and total height (time + date), both in units of the time's text size, and date size / time size. */
private val FIT = mapOf(
    STYLE_DIGITAL to floatArrayOf(2.9f, 1.6f, 0.28f),
    STYLE_STACKED to floatArrayOf(1.75f, 2.75f, 0.24f),
)

/** Width of one character, in units of the text size, with headroom: the UI fonts are near-mono
 *  but a decorative one (the dotted MIUI font on the Note 9S) draws wider than Roboto, and a
 *  hand-tuned factor clipped the last digit there. */
private const val CHAR_WIDTH = 0.85f

/** The widest text line, as a multiple of its text size, for the format that will actually be
 *  shown: its length in characters times [CHAR_WIDTH]. */
private fun widthFactor(style: Int, hour24: Boolean): Float {
    val chars = if (style == STYLE_STACKED) {
        // Hour and minutes are two digits each, on their own lines.
        2
    } else {
        // The real pattern, every hour and both a wide minute pair: the
        // AM/PM text and the digits come from the locale.
        val format = SimpleDateFormat(if (hour24) "HH:mm" else "h:mm a", Locale.getDefault())
        val calendar = Calendar.getInstance()
        (0..23).flatMap { hour ->
            listOf(58, 59).map { minute ->
                calendar.set(Calendar.HOUR_OF_DAY, hour)
                calendar.set(Calendar.MINUTE, minute)
                format.format(calendar.time)
            }
        }.maxOf { it.length }
    }
    return chars * CHAR_WIDTH
}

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
        for (id in ids) edit.remove("style_$id").remove("alpha_$id").remove("dark_$id").remove("seconds_$id").remove("hour24_$id")
        edit.apply()
    }

    companion object {
        fun views(context: Context, id: Int): RemoteViews {
            val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            // Classic is gone from the picker; a widget placed with it keeps working as Digital.
            val style = prefs.getInt("style_$id", STYLE_DIGITAL).let { if (it == STYLE_STOCK) STYLE_DIGITAL else it }
            val alpha = prefs.getInt("alpha_$id", DEFAULT_ALPHA)
            val dark = prefs.getBoolean("dark_$id", false)
            val hour24 = prefs.getBoolean("hour24_$id", DateFormat.is24HourFormat(context))
            val rv = RemoteViews(context.packageName, when (style) {
                STYLE_ANALOG -> R.layout.widget_clock_analog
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
                // The date sits in the accent colour, as a light tint on the dark plate and a readable tone on the
                // light one. The accent is the one picked in Settings, else the app's purple.
                val accent = ThemePrefs.getAccentColor(context) ?: 0xFF6750A4.toInt()
                rv.setTextColor(R.id.clock_date, if (dark) ColorUtils.blendARGB(accent, Color.WHITE, 0.55f)
                    else ColorUtils.blendARGB(accent, Color.BLACK, 0.15f))
                if (style == STYLE_STACKED) rv.setTextColor(R.id.clock_minutes, fg)
                applyFormats(rv, style, hour24)
                fitText(context, rv, style, id, hour24)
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
         * The 12/24-hour choice of the settings, applied to every TextClock: both format fields get the chosen
         * pattern, so it wins over the system setting. [DATE_FORMAT] stays ours whatever the image or locale shows.
         */
        private fun applyFormats(rv: RemoteViews, style: Int, hour24: Boolean) {
            fun set(id: Int, f12: String, f24: String) {
                rv.setCharSequence(id, "setFormat12Hour", if (hour24) f24 else f12)
                rv.setCharSequence(id, "setFormat24Hour", if (hour24) f24 else f12)
            }
            when (style) {
                STYLE_STACKED -> { set(R.id.clock_time, "hh", "HH"); set(R.id.clock_minutes, "mm", "mm") }
                else -> set(R.id.clock_time, "h:mm a", "HH:mm")
            }
            set(R.id.clock_date, DATE_FORMAT, DATE_FORMAT)
        }

        /**
         * Text sizes from the widget size, so the text grows and shrinks with the widget and the date keeps its
         * ratio to the time. The size the host gives for the other orientation is ignored (portrait: min width and
         * max height, landscape: max width and min height), and [MARGIN] is kept free on every side, so no line
         * reaches a wall. No size known yet: the layout's sizes stay.
         */
        private fun fitText(context: Context, rv: RemoteViews, style: Int, id: Int, hour24: Boolean) {
            val o = AppWidgetManager.getInstance(context).getAppWidgetOptions(id)
            val landscape = context.resources.configuration.orientation == Configuration.ORIENTATION_LANDSCAPE
            val w = o.getInt(if (landscape) AppWidgetManager.OPTION_APPWIDGET_MAX_WIDTH else AppWidgetManager.OPTION_APPWIDGET_MIN_WIDTH).toFloat()
            val h = o.getInt(if (landscape) AppWidgetManager.OPTION_APPWIDGET_MIN_HEIGHT else AppWidgetManager.OPTION_APPWIDGET_MAX_HEIGHT).toFloat()
            if (w <= 0f || h <= 0f) return
            val dip = TypedValue.COMPLEX_UNIT_DIP
            val fit = FIT[style] ?: return
            val innerW = (w - 2 * MARGIN).coerceAtLeast(1f)
            val innerH = (h - 2 * MARGIN).coerceAtLeast(1f)
            val time = minOf(innerW / widthFactor(style, hour24), innerH / fit[1]).coerceAtLeast(6f)
            rv.setTextViewTextSize(R.id.clock_time, dip, time)
            if (style == STYLE_STACKED) rv.setTextViewTextSize(R.id.clock_minutes, dip, time)
            // The date must fit the width too, however long the month name is in this locale.
            // Widest date of the year, not today's: a longer month, a 2-digit
            // day or a longer weekday name must not overflow tomorrow.
            val dateFormat = SimpleDateFormat(DATE_FORMAT, Locale.getDefault())
            val yearStart = Calendar.getInstance().apply { set(Calendar.DAY_OF_YEAR, 1) }
            var chars = 0
            repeat(366) {
                val date = dateFormat.format(yearStart.time).length
                if (date > chars) chars = date
                yearStart.add(Calendar.DAY_OF_YEAR, 1)
            }
            val date = minOf(time * fit[2], innerW / (chars * CHAR_WIDTH))
            rv.setTextViewTextSize(R.id.clock_date, dip, date)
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
        fun radios(choices: List<Pair<Int, Int>>) = RadioGroup(this).apply {
            choices.forEach { (value, label) -> addView(RadioButton(context).apply { this.id = 1000 + value; setText(label) }) }
        }
        // Classic is no longer offered; a widget that stored it opens as Digital.
        val style = radios(listOf(
            STYLE_ANALOG to R.string.clock_style_analog,
            STYLE_DIGITAL to R.string.clock_style_digital,
            STYLE_STACKED to R.string.clock_style_stacked,
        ))
        style.check(1000 + prefs.getInt("style_$id", STYLE_DIGITAL).let { if (it == STYLE_STOCK) STYLE_DIGITAL else it })
        val opacity = SeekBar(this).apply { max = 255; progress = prefs.getInt("alpha_$id", DEFAULT_ALPHA) }
        val color = radios(listOf(0 to R.string.clock_color_light, 1 to R.string.clock_color_dark))
        color.check(if (prefs.getBoolean("dark_$id", false)) 1001 else 1000)
        val hour24 = CheckBox(this).apply {
            setText(R.string.clock_hour24)
            isChecked = prefs.getBoolean("hour24_$id", DateFormat.is24HourFormat(this@ClockConfigActivity))
        }
        val seconds = CheckBox(this).apply { setText(R.string.clock_seconds); isChecked = prefs.getBoolean("seconds_$id", false) }
        val done = Button(this).apply {
            setText(R.string.clock_done)
            setOnClickListener {
                prefs.edit()
                    .putInt("style_$id", style.checkedRadioButtonId - 1000)
                    .putInt("alpha_$id", opacity.progress)
                    .putBoolean("dark_$id", color.checkedRadioButtonId == 1001)
                    .putBoolean("hour24_$id", hour24.isChecked)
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
                addView(hour24)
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
