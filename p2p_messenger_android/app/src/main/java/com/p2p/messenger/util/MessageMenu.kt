package com.p2p.messenger.util

import android.graphics.drawable.GradientDrawable
import android.util.TypedValue
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.view.WindowManager
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.PopupWindow
import android.widget.ScrollView
import android.widget.TextView
import com.google.android.material.color.MaterialColors
import com.p2p.messenger.R

/**
 * The long-press menu of a message: a card next to the bubble (below it when there is room, else above), not a dialog in the middle of the
 * screen. Each row is an icon and a label. The rest of the screen is dimmed while it is open.
 */
object MessageMenu {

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
        val popup = PopupWindow(scroll, dp(220), ViewGroup.LayoutParams.WRAP_CONTENT, true).apply {
            setBackgroundDrawable(GradientDrawable().apply {
                cornerRadius = 20 * density
                setColor(MaterialColors.getColor(anchor, com.google.android.material.R.attr.colorSurfaceContainerHigh))
            })
            elevation = 8 * density
            animationStyle = R.style.QuickReactAnim
        }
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
        val at = IntArray(2).also { anchor.getLocationInWindow(it) }
        val x = (if (alignEnd) at[0] + anchor.width - w else at[0]).coerceIn(gap, maxOf(gap, root.width - w - gap))
        val below = at[1] + anchor.height + gap
        val above = at[1] - h - gap
        val y = when {
            below + h <= root.height - gap -> below
            above >= minTop -> above
            else -> (root.height - h - gap)
        }.coerceAtLeast(minTop)
        popup.showAtLocation(anchor, Gravity.NO_GRAVITY, x, y)
        dimBehind(popup)
    }

    private fun dimBehind(popup: PopupWindow) {
        val container = popup.contentView.rootView
        val params = container.layoutParams as? WindowManager.LayoutParams ?: return
        params.flags = params.flags or WindowManager.LayoutParams.FLAG_DIM_BEHIND
        params.dimAmount = 0.3f
        container.context.getSystemService(WindowManager::class.java)?.updateViewLayout(container, params)
    }
}
