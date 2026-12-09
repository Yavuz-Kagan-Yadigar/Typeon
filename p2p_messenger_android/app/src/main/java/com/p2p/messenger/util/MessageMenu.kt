package com.p2p.messenger.util

import android.graphics.drawable.GradientDrawable
import android.util.TypedValue
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.PopupWindow
import android.widget.ScrollView
import android.widget.TextView
import com.google.android.material.color.MaterialColors
import com.p2p.messenger.R

/**
 * The long-press menu of a message: a card next to the bubble (below it when there is room, else above), not a dialog in the middle of the
 * screen. Each row is an icon and a label. It lines up with the message's edge (right for own messages).
 */
object MessageMenu {

    /** Every app popup menu's card: the Material 3 menu container colour, rounded, no border (the shadow sets it apart). */
    fun cardBackground(view: View): GradientDrawable {
        val density = view.resources.displayMetrics.density
        return GradientDrawable().apply {
            cornerRadius = 12 * density
            setColor(MaterialColors.getColor(view, com.google.android.material.R.attr.colorSurfaceContainer,
                MaterialColors.getColor(view, com.google.android.material.R.attr.colorSurface)))
        }
    }

    /** Room around the card inside the popup window, so its shadow is not cut off. Callers shift their position by it. */
    fun shadowRoom(view: View) = (12 * view.resources.displayMetrics.density).toInt()

    /** Fill of a selected bubble or chat pill: its normal colour [base] toned toward the accent. */
    fun selectedColor(v: View, base: Int): Int =
        androidx.core.graphics.ColorUtils.blendARGB(base, MaterialColors.getColor(v, androidx.appcompat.R.attr.colorPrimary), 0.3f)

    class Entry(val icon: Int, val label: String, val action: () -> Unit)

    /** [onClose] runs when the menu goes away (callers clear the selected look there). */
    fun show(anchor: View, alignEnd: Boolean, entries: List<Entry>, onClose: (() -> Unit)? = null) {
        val context = anchor.context
        val density = context.resources.displayMetrics.density
        fun dp(v: Int) = (v * density).toInt()
        val onSurface = MaterialColors.getColor(anchor, com.google.android.material.R.attr.colorOnSurface)
        val ripple = TypedValue().also {
            context.theme.resolveAttribute(android.R.attr.selectableItemBackground, it, true)
        }.resourceId

        val list = LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(0, dp(6), 0, dp(6))
        }
        val scroll = ScrollView(context).apply { addView(list) }
        val popup = animatedPopup(scroll, dp(220), ViewGroup.LayoutParams.WRAP_CONTENT)
        for (entry in entries) {
            list.addView(LinearLayout(context).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
                minimumHeight = dp(48)
                setPadding(dp(18), 0, dp(18), 0)
                if (ripple != 0) setBackgroundResource(ripple)
                addView(ImageView(context).apply {
                    setImageResource(entry.icon)
                    imageTintList = android.content.res.ColorStateList.valueOf(onSurface)
                }, LinearLayout.LayoutParams(dp(22), dp(22)))
                addView(TextView(context).apply {
                    text = entry.label
                    textSize = 16f
                    setTextColor(onSurface)
                    setPaddingRelative(dp(16), 0, 0, 0)
                })
                setOnClickListener {
                    popup.dismiss()
                    entry.action()
                }
            })
        }

        val root = anchor.rootView
        // ponytail: fixed allowance for status bar + toolbar, as in ReactionPicker.showQuickBar.
        val minTop = dp(96)
        val gap = dp(8)
        val maxH = root.height - minTop - gap
        list.measure(View.MeasureSpec.makeMeasureSpec(dp(220), View.MeasureSpec.EXACTLY), View.MeasureSpec.UNSPECIFIED)
        val h = minOf(list.measuredHeight, maxH)
        val room = shadowRoom(anchor)
        popup.height = h + 2 * room
        val w = dp(220)
        val at = IntArray(2).also { anchor.getLocationInWindow(it) }
        // Lined up with the message: same edge as the bubble (right for own messages), below it when there is room, else above.
        val x = (if (alignEnd) at[0] + anchor.width - w else at[0]).coerceIn(gap, maxOf(gap, root.width - w - gap))
        val below = at[1] + anchor.height + gap + h <= root.height - gap
        val y = (if (below) at[1] + anchor.height + gap else at[1] - gap - h).coerceIn(minTop, maxOf(minTop, root.height - h - gap))
        val pivotX = if (alignEnd) w.toFloat() else 0f
        val pivotY = if (below) 0f else h.toFloat()
        if (onClose != null) popup.setOnDismissListener { onClose() }
        popup.showAtLocation(anchor, Gravity.NO_GRAVITY, x - room, y - room)
        reveal(scroll, pivotX, pivotY)
    }

    /** A menu popup: the card is drawn by [content] itself (so it and its shadow scale with it), and closing fades it out first.
     *  The window is [shadowRoom] larger on every side than [w] x [h] so the shadow fits. */
    fun animatedPopup(content: View, w: Int, h: Int): PopupWindow = animatedPopup(content, w, h, shadowRoom(content))

    private fun animatedPopup(content: View, w: Int, h: Int, room: Int): PopupWindow = object : PopupWindow(
        android.widget.FrameLayout(content.context).apply {
            setPadding(room, room, room, room)
            clipToPadding = false
            addView(content)
        },
        if (w > 0) w + 2 * room else w, if (h > 0) h + 2 * room else h, true,
    ) {
        private var closing = false
        override fun dismiss() {
            if (closing) return
            if (!content.isAttachedToWindow) { super.dismiss(); return }
            closing = true
            content.animate().alpha(0f).scaleX(0.92f).scaleY(0.92f).setDuration(120)
                .setInterpolator(android.view.animation.AccelerateInterpolator()).withEndAction { super.dismiss() }.start()
        }
    }.apply {
        content.background = cardBackground(content)
        content.clipToOutline = true
        content.elevation = 6 * content.resources.displayMetrics.density
        setBackgroundDrawable(android.graphics.drawable.ColorDrawable(android.graphics.Color.TRANSPARENT))
        animationStyle = 0
        isClippingEnabled = false // the shadow room may sit past the screen edge
    }

    /** Open animation of a menu shown by [animatedPopup]: scale and fade in from ([pivotX], [pivotY]), a slight overshoot. */
    fun reveal(content: View, pivotX: Float, pivotY: Float) {
        content.pivotX = pivotX
        content.pivotY = pivotY
        content.alpha = 0f
        content.scaleX = 0.6f
        content.scaleY = 0.6f
        content.animate().alpha(1f).scaleX(1f).scaleY(1f).setDuration(220)
            .setInterpolator(android.view.animation.OvershootInterpolator(1.2f)).start()
    }
}
