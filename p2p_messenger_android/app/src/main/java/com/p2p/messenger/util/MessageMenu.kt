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
 * screen. Each row is an icon and a label. Opens to the right of the finger (left when there is no room), like a desktop context menu.
 */
object MessageMenu {

    /** Last finger-down point on screen, fed by every activity's window (P2PApplication). */
    @JvmStatic var touchX = -1f
    @JvmStatic var touchY = -1f

    /** Every app popup menu's card: theme surface, rounded, thin accent border. */
    fun cardBackground(view: View): GradientDrawable {
        val density = view.resources.displayMetrics.density
        return GradientDrawable().apply {
            cornerRadius = 12 * density
            setColor(MaterialColors.getColor(view, com.google.android.material.R.attr.colorSurface))
            setStroke((1.5f * density).toInt().coerceAtLeast(1), MaterialColors.getColor(view, androidx.appcompat.R.attr.colorPrimary))
        }
    }

    class Entry(val icon: Int, val label: String, val action: () -> Unit)

    fun show(anchor: View, alignEnd: Boolean, entries: List<Entry>) {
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
        popup.height = h
        val w = dp(220)
        val rootAt = IntArray(2).also { root.getLocationOnScreen(it) }
        val at = IntArray(2).also { anchor.getLocationInWindow(it) }
        // No finger seen yet (keyboard, accessibility): the anchor's middle.
        val tx = if (touchX < 0) at[0] + anchor.width / 2 else touchX.toInt() - rootAt[0]
        val ty = if (touchY < 0) at[1] + anchor.height / 2 else touchY.toInt() - rootAt[1]
        val right = tx + gap + w <= root.width - gap
        val x = (if (right) tx + gap else tx - gap - w).coerceIn(gap, maxOf(gap, root.width - w - gap))
        val y = ty.coerceIn(minTop, maxOf(minTop, root.height - h - gap))
        popup.showAtLocation(anchor, Gravity.NO_GRAVITY, x, y)
        // Grows from the corner next to the finger.
        reveal(scroll, if (right) 0f else w.toFloat(), if (ty - y > h / 2) h.toFloat() else 0f)
    }

    /** A menu popup: the card is drawn by [content] itself (so it scales with it), and closing fades it out first. */
    fun animatedPopup(content: View, w: Int, h: Int): PopupWindow = object : PopupWindow(content, w, h, true) {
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
        setBackgroundDrawable(android.graphics.drawable.ColorDrawable(android.graphics.Color.TRANSPARENT))
        animationStyle = 0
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
