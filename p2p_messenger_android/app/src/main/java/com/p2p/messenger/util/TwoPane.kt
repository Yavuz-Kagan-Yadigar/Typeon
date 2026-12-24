package com.p2p.messenger.util

import android.app.Activity
import android.content.ComponentName
import android.content.Context
import android.graphics.Color
import android.graphics.drawable.GradientDrawable
import android.view.Gravity
import android.view.MotionEvent
import android.view.View
import android.view.ViewGroup
import android.widget.FrameLayout
import androidx.activity.ComponentActivity
import androidx.lifecycle.lifecycleScope
import androidx.window.embedding.ActivityEmbeddingController
import androidx.window.embedding.EmbeddingBackend
import androidx.window.embedding.SplitAttributes
import androidx.window.embedding.SplitController
import androidx.window.embedding.SplitPairFilter
import androidx.window.embedding.SplitPairRule
import androidx.window.embedding.SplitRule
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.flow.collect
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.util.Collections
import java.util.WeakHashMap

/**
 * Two-pane chats on wide windows (activity embedding): the chat list stays
 * on the left and the open chat sits on the right, like the desktop split
 * view. Active exactly when the window is landscape-shaped:
 * height/width < 2/3 (landscape phones, tablets in landscape, unfolded
 * foldables). The permanent one-pane behaviour everywhere else is the
 * platform default (the chat expands over the whole window), so rotation
 * and folding switch modes by themselves via
 * [SplitController.setSplitAttributesCalculator] — no activity is
 * recreated for the switch.
 *
 * Rules are set programmatically from `MainActivity.onCreate`; a chat
 * opened straight from a notification in a fresh process simply opens
 * full-screen, as before.
 */
object TwoPane {
    /** Rule tags must be unique (setRules rejects duplicates); the
     *  calculator recognises ours by this prefix. */
    private const val TAG_PREFIX = "chats-split-"
    /** Default chat list share of the window width in two-pane mode;
     *  the divider is draggable and the chosen share is remembered. */
    private const val DEFAULT_RATIO = 0.35f
    private const val MIN_RATIO = 0.20f
    private const val MAX_RATIO = 0.60f
    /** Below this width staying side by side is not useful. */
    private const val MIN_WIDTH_DP = 600
    private const val PREFS = "two_pane"
    private const val KEY_RATIO = "primary_ratio"

    @Volatile private var installed = false

    // --- cross-pane drag preview (both panes are activities of one process) ---
    // While the handle is dragged, the separator must follow the finger even
    // when it crosses into the chat pane's window: each embedded pane can
    // only draw inside its own window, so both panes keep a strip and the
    // one whose window contains the target x draws it. `previewTargetX` is
    // absolute (full window) x; null = no drag in progress. `previewMirrored`
    // says the list pane sits on the right (RTL system layout): the panes
    // mirror with the *system* locale, not with the app's own language, so
    // this is measured from the window geometry, never from layoutDirection.
    private var previewBorderX = 0f
    private var previewTargetX: Float? = null
    private var previewMirrored = false
    private val previewHooks = mutableListOf<() -> Unit>()

    private fun publishPreview(borderX: Float, targetX: Float?, mirrored: Boolean = false) {
        previewBorderX = borderX
        previewTargetX = targetX
        previewMirrored = mirrored
        previewHooks.toList().forEach { it() }
    }

    fun install(context: Context) {
        if (installed) return
        installed = true
        val app = context.applicationContext
        val primary = ComponentName(app, com.p2p.messenger.MainActivity::class.java)
        val rules = listOf(
            com.p2p.messenger.ui.ChatActivity::class.java,
            com.p2p.messenger.ui.GroupChatActivity::class.java,
        ).map { secondary ->
            SplitPairRule.Builder(
                setOf(
                    SplitPairFilter(
                        primary,
                        ComponentName(app, secondary),
                        null,
                    )
                )
            )
                .setMinWidthDp(MIN_WIDTH_DP)
                // Back from a chat returns to the list (the list is not
                // finished); leaving the app finishes the chat with it.
                .setFinishPrimaryWithSecondary(SplitRule.FinishBehavior.NEVER)
                .setFinishSecondaryWithPrimary(SplitRule.FinishBehavior.ALWAYS)
                // Keep the list's own stack/state untouched beside the chat.
                .setClearTop(false)
                .setDefaultSplitAttributes(twoPaneAttributes(app))
                .setTag(TAG_PREFIX + secondary.simpleName)
                .build()
        }
        // Embedding needs a backend: platform embedding (API 31+) or an OEM
        // vendor extension (e.g. Samsung on Android 10+). Plain AOSP API 29/30
        // has neither and SplitController reports UNAVAILABLE there (verified
        // on an API 29 emulator), so those builds simply stay one-pane.
        try {
            EmbeddingBackend.getInstance(app).setRules(rules.toSet())
        } catch (e: Exception) {
            // Embedding is an enhancement only: never take the app down
            // over it (unsupported OEM embedding backends throw here).
            android.util.Log.w("TwoPane", "setRules failed; staying one-pane", e)
            return
        }
        SplitController.getInstance(app).setSplitAttributesCalculator { params ->
            if (params.splitRuleTag?.startsWith(TAG_PREFIX) != true) {
                params.defaultSplitAttributes
            } else {
                val bounds = params.parentWindowMetrics.bounds
                // height/width < 2/3, in integers to avoid float noise.
                val wide = bounds.height().toLong() * 3 < bounds.width().toLong() * 2
                // The copy constructor is internal in 1.5.0; the rule's
                // defaults are just split type + layout direction, both
                // set explicitly below.
                SplitAttributes.Builder()
                    .setSplitType(
                        if (wide) {
                            SplitAttributes.SplitType.ratio(storedRatio(app))
                        } else {
                            SplitAttributes.SplitType.SPLIT_TYPE_EXPAND
                        }
                    )
                    .setLayoutDirection(SplitAttributes.LayoutDirection.LOCALE)
                    .build()
            }
        }
    }

    // No DividerAttributes on purpose: that makes the framework draw its
    // own draggable handle (a second handle next to ours on backends that
    // honour it), and updates racing an activity launch crash Samsung's
    // embedding transaction manager. Our strip in attachDividerHandle is
    // the one handle, and updateSplitAttributes is proven to resize on
    // both backends.
    private fun twoPaneAttributes(app: Context): SplitAttributes =
        SplitAttributes.Builder()
            .setSplitType(SplitAttributes.SplitType.ratio(storedRatio(app)))
            .setLayoutDirection(SplitAttributes.LayoutDirection.LOCALE)
            .build()

    /** The remembered chat list share (the divider position last dragged to). */
    fun storedRatio(context: Context): Float =
        context.applicationContext
            .getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .getFloat(KEY_RATIO, DEFAULT_RATIO)
            .coerceIn(MIN_RATIO, MAX_RATIO)

    private fun saveRatio(context: Context, ratio: Float) {
        context.applicationContext
            .getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .edit()
            .putFloat(KEY_RATIO, ratio.coerceIn(MIN_RATIO, MAX_RATIO))
            .apply()
    }

    /** True while this activity sits in an embedding container (two-pane). */
    fun isEmbedded(activity: Activity): Boolean = try {
        ActivityEmbeddingController.getInstance(activity).isActivityEmbedded(activity)
    } catch (e: Exception) {
        false
    }

    /**
     * Our own resize handle on the primary pane's border edge. Several OEM
     * embedding backends ignore the framework's draggable divider entirely
     * (no bar, no drag), so the handle is a strip inside MainActivity that
     * drives `updateSplitAttributes` directly; the ratio it leaves behind
     * is persisted by [observeRatios] and restored by the calculator.
     * Visible only while a split is actually shown.
     */
    // MainActivity + the chat activities, so an appearance change can
    // recreate the whole task (see recreateTask). Weak keys: destroyed
    // activities drop out on GC; isDestroyed filters the rest.
    private val trackedActivities: MutableSet<Activity> =
        Collections.newSetFromMap(WeakHashMap<Activity, Boolean>())

    fun track(activity: Activity) {
        synchronized(trackedActivities) { trackedActivities.add(activity) }
    }

    /**
     * Recreate every live activity in this task, not just [activity].
     * Appearance/accessibility settings recreate the settings host
     * (MainActivity); with a chat embedded beside it in landscape that
     * left the already-open chat on its creation-time theme until the
     * next chat was opened. Recreating the task re-applies the theme
     * (P2PApplication.onActivityPreCreated) to both panes at once.
     */
    fun recreateTask(activity: Activity) {
        val taskId = activity.taskId
        val targets = synchronized(trackedActivities) {
            trackedActivities.filter {
                it.taskId == taskId && !it.isFinishing && !it.isDestroyed
            }
        }
        if (targets.isEmpty()) {
            activity.recreate()
        } else {
            targets.forEach { it.recreate() }
        }
    }

    /** The separator line plus its grip pill, shared by both panes. */
    private fun newStrip(activity: Activity): FrameLayout {
        val density = activity.resources.displayMetrics.density
        val strip = FrameLayout(activity).apply { visibility = View.GONE }
        // Handle colour: onSurfaceVariant (the M3 tone meant for such
        // affordances) so it stays visible on both light and dark surfaces.
        // Resolved from the activity theme, so dynamic colour and high
        // contrast apply too.
        val attrs = activity.theme
            .obtainStyledAttributes(intArrayOf(com.google.android.material.R.attr.colorOnSurfaceVariant))
        // recycle() in a finally, not `use`: TypedArray.close() only exists
        // from API 31 and minSdk is 29 (the AutoCloseable `use` would call it).
        val handleColor = try {
            attrs.getColor(0, Color.LTGRAY)
        } finally {
            attrs.recycle()
        }
        // The border line itself, a touch softer than the grip.
        val lineColor = Color.argb(
            140,
            Color.red(handleColor),
            Color.green(handleColor),
            Color.blue(handleColor),
        )
        strip.addView(
            View(activity).apply { setBackgroundColor(lineColor) },
            FrameLayout.LayoutParams((3 * density).toInt().coerceAtLeast(1), ViewGroup.LayoutParams.MATCH_PARENT, Gravity.CENTER_HORIZONTAL),
        )
        strip.addView(
            View(activity).apply {
                background = GradientDrawable().apply {
                    shape = GradientDrawable.RECTANGLE
                    cornerRadius = 12 * density
                    setColor(handleColor)
                }
            },
            FrameLayout.LayoutParams((14 * density).toInt().coerceAtLeast(1), (56 * density).toInt().coerceAtLeast(1), Gravity.CENTER),
        )
        return strip
    }

    /**
     * The chat pane's half of the drag preview: a strip on its left edge that
     * is shown while the dragged separator is inside this window (a rightward
     * drag), so the handle never gets clipped at the list pane's edge.
     */
    fun attachChatPreview(activity: ComponentActivity) {
        val decor = activity.window.decorView as? ViewGroup ?: return
        val stripWidthPx = (28 * activity.resources.displayMetrics.density).toInt().coerceAtLeast(1)
        val strip = newStrip(activity)
        decor.addView(
            strip,
            FrameLayout.LayoutParams(stripWidthPx, ViewGroup.LayoutParams.MATCH_PARENT, Gravity.START),
        )
        val hook: () -> Unit = {
            val target = previewTargetX
            // Mirrored: the chat sits left of the border, so the strip lives on
            // its right edge and the preview grows leftwards.
            val mirrored = previewMirrored
            val delta = if (target != null) target - previewBorderX else 0f
            val intoChat = if (mirrored) delta < 0f else delta > 0f
            if (target != null && intoChat && !activity.isDestroyed) {
                val gravity = if (mirrored) Gravity.RIGHT else Gravity.LEFT
                (strip.layoutParams as? FrameLayout.LayoutParams)?.let {
                    if (it.gravity != gravity) {
                        it.gravity = gravity
                        strip.layoutParams = it
                    }
                }
                strip.visibility = View.VISIBLE
                strip.bringToFront()
                val room = (decor.width - strip.width).toFloat().coerceAtLeast(0f)
                strip.translationX = if (mirrored) delta.coerceIn(-room, 0f) else delta.coerceIn(0f, room)
            } else {
                strip.visibility = View.GONE
            }
        }
        previewHooks.add(hook)
        activity.lifecycle.addObserver(androidx.lifecycle.LifecycleEventObserver { _, event ->
            if (event == androidx.lifecycle.Lifecycle.Event.ON_DESTROY) previewHooks.remove(hook)
        })
    }

    fun attachDividerHandle(activity: ComponentActivity) {
        track(activity)
        val decor = activity.window.decorView as? ViewGroup ?: return
        val stripWidthPx = (28 * activity.resources.displayMetrics.density).toInt().coerceAtLeast(1)
        val strip = newStrip(activity).apply { isClickable = true }
        decor.addView(
            strip,
            FrameLayout.LayoutParams(stripWidthPx, ViewGroup.LayoutParams.MATCH_PARENT, Gravity.END),
        )

        var latestInfo: androidx.window.embedding.SplitInfo? = null
        var dragging = false
        var startRawX = 0f
        // Screen x of the pane's border edge (the strip sits on it) and whether
        // the list pane is the right-hand one (mirrored RTL arrangement); both
        // are taken from the window geometry at ACTION_DOWN.
        var startBorderX = 0f
        var targetX = 0f
        var mirrored = false

        // Full window width. Inside an embedded pane the activity's
        // displayMetrics are already narrowed to the container (1152 of
        // 1920 on the Tab), which collapsed the drag clamp; the maximum
        // window metrics keep the real display bounds.
        fun fullWindowWidth(): Int {
            // maximumWindowMetrics is API 30+; on API 29 (minSdk) the call throws
            // NoSuchMethodError, an Error the catch(Exception) below would miss.
            val max = if (android.os.Build.VERSION.SDK_INT >= 30) {
                try {
                    activity.windowManager.maximumWindowMetrics.bounds.width()
                } catch (e: Exception) {
                    0
                }
            } else {
                0
            }
            return max.takeIf { it > decor.width } ?: activity.resources.displayMetrics.widthPixels
        }

        /** The list pane sits on the right (mirrored RTL layout), so the border is its left edge. Measured
         *  from the pane's screen position: the embedding mirrors with the *system* locale, while the app's
         *  own language (per-app locale) must not influence this. */
        fun listIsMirrored(): Boolean {
            if (decor.width <= 0) return false
            val location = IntArray(2)
            decor.getLocationOnScreen(location)
            return location[0] > fullWindowWidth() / 4
        }

        /** Keeps the handle on the border edge: absolute gravity, because START/END follow the app
         *  language while the panes follow the system's. */
        fun placeStrip() {
            val gravity = if (listIsMirrored()) Gravity.LEFT else Gravity.RIGHT
            val params = strip.layoutParams as? FrameLayout.LayoutParams ?: return
            if (params.gravity != gravity) {
                params.gravity = gravity
                strip.layoutParams = params
            }
        }
        decor.addOnLayoutChangeListener { _, _, _, _, _, _, _, _, _ -> placeStrip() }
        placeStrip()

        /** The list pane's share for a border at screen x [x]: the split ratio is the primary pane's share,
         *  measured from the parent's start edge (right when mirrored). */
        fun ratioAt(x: Float, parentWidth: Int): Float {
            val share = x / parentWidth
            return (if (mirrored) 1f - share else share).coerceIn(MIN_RATIO, MAX_RATIO)
        }

        strip.setOnTouchListener { _, event ->
            val parentWidth = fullWindowWidth()
            if (parentWidth <= 0) return@setOnTouchListener false
            when (event.actionMasked) {
                MotionEvent.ACTION_DOWN -> {
                    startRawX = event.rawX
                    // The strip sits on the primary pane's border edge and
                    // decor width is the real container width (window
                    // metrics of an embedded activity report the parent
                    // bounds on some backends).
                    if (decor.width <= 0) return@setOnTouchListener false
                    mirrored = listIsMirrored()
                    val location = IntArray(2)
                    decor.getLocationOnScreen(location)
                    // Where the border edge actually is on screen: decor.width
                    // is the content width, which misses the window's own left
                    // inset (76 px in landscape on the Note 8 Pro), so the
                    // applied ratio was off by that inset.
                    startBorderX = if (mirrored) location[0].toFloat() else (location[0] + decor.width).toFloat()
                    targetX = startBorderX
                    dragging = true
                    publishPreview(startBorderX, startBorderX, mirrored)
                    strip.parent?.requestDisallowInterceptTouchEvent(true)
                    true
                }
                MotionEvent.ACTION_MOVE -> {
                    if (!dragging) return@setOnTouchListener false
                    // The separator follows the finger physically; only the
                    // ratio derived from it is mirrored in RTL.
                    val raw = startBorderX + (event.rawX - startRawX)
                    // Clamp the preview to the ratio range.
                    targetX = if (mirrored) {
                        raw.coerceIn((1f - MAX_RATIO) * parentWidth, (1f - MIN_RATIO) * parentWidth)
                    } else {
                        raw.coerceIn(MIN_RATIO * parentWidth, MAX_RATIO * parentWidth)
                    }
                    // Preview only: the separator follows the finger, the
                    // split is applied once on release (live resizes made the
                    // chat redraw under the finger and flash).
                    val room = (decor.width - strip.width).toFloat().coerceAtLeast(0f)
                    strip.translationX = (targetX - startBorderX).let {
                        if (mirrored) it.coerceIn(0f, room) else it.coerceIn(-room, 0f)
                    }
                    // The chat pane draws the handle once the target crosses
                    // the border; fade this one instead of showing two (alpha
                    // keeps it touchable, so the gesture is not lost).
                    val intoChat = if (mirrored) targetX < startBorderX else targetX > startBorderX
                    strip.alpha = if (intoChat) 0f else 1f
                    publishPreview(startBorderX, targetX, mirrored)
                    true
                }
                MotionEvent.ACTION_UP, MotionEvent.ACTION_CANCEL -> {
                    if (!dragging) return@setOnTouchListener false
                    dragging = false
                    strip.translationX = 0f
                    strip.alpha = 1f
                    val moved = targetX != startBorderX
                    publishPreview(0f, null)
                    val info = latestInfo
                    if (info != null && moved) {
                        val ratio = ratioAt(targetX, parentWidth)
                        saveRatio(activity, ratio)
                        try {
                            SplitController.getInstance(activity)
                                .updateSplitAttributes(info, attributesForRatio(ratio))
                        } catch (e: Exception) {
                            android.util.Log.w("TwoPane", "updateSplitAttributes failed", e)
                        }
                    }
                    true
                }
                else -> false
            }
        }

        activity.lifecycleScope.launch {
            // The split-info flow can terminate on some backends (it did on
            // Samsung right after launch); restart it while the activity is
            // alive, or the handle would silently stop working.
            while (currentCoroutineContext().isActive) {
            try {
                SplitController.getInstance(activity).splitInfoList(activity).collect { infos ->
                    val ours = infos.filter {
                        it.splitAttributes.splitType != SplitAttributes.SplitType.SPLIT_TYPE_EXPAND
                    }
                    // Retained across transient emissions: a momentary EXPAND while
                    // the split resizes used to null it, and the next drag then did
                    // nothing without a word.
                    ours.firstOrNull()?.let { latestInfo = it }
                    if (ours.isEmpty()) {
                        strip.visibility = View.GONE
                        return@collect
                    }
                    strip.visibility = View.VISIBLE
                    strip.bringToFront()
                    // No ratio auto-save here: this emission races the
                    // layout after a drag (it would overwrite the dragged
                    // value with the stale one) and the drag is the only
                    // thing that changes the ratio now that the framework
                    // divider is gone. `val parentWidth` above is kept for
                    // the width clamp of the strip's own gesture.
                }
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (e: Exception) {
                android.util.Log.w("TwoPane", "divider handle unavailable", e)
            }
            kotlinx.coroutines.delay(1000)
            }
        }
    }

    private fun attributesForRatio(ratio: Float): SplitAttributes =
        SplitAttributes.Builder()
            .setSplitType(SplitAttributes.SplitType.ratio(ratio))
            .setLayoutDirection(SplitAttributes.LayoutDirection.LOCALE)
            .build()

}
