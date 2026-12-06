package com.p2p.messenger.util

import android.content.res.ColorStateList
import android.graphics.drawable.GradientDrawable
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.widget.GridLayout
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.PopupWindow
import android.widget.TextView
import com.google.android.material.color.MaterialColors
import com.p2p.messenger.R

/**
 * The input bar's "+" menu: a card above the bar with one round icon and a label per action (file, camera, disappearing
 * messages, scheduled message). Shared by the 1:1 and group chat screens.
 */
object ComposeMenu {

    class Item(val icon: Int, val label: String, val color: Int, val action: () -> Unit)

    /** Fixed circle colours, so each action is found by colour as well as by icon. */
    const val COLOR_FILE = 0xFF7F66FF.toInt()
    const val COLOR_CAMERA = 0xFFFF2E74.toInt()
    const val COLOR_DISAPPEAR = 0xFF02A698.toInt()
    const val COLOR_SCHEDULE = 0xFFFFA21F.toInt()

    /** `anchor`: the whole input bar; the card opens above it, as wide as it. An open keyboard is closed first and the card
     *  opens once the bar has moved down: placed before, it would hang mid-screen. */
    fun show(anchor: View, items: List<Item>) {
        val ime = androidx.core.view.ViewCompat.getRootWindowInsets(anchor)
            ?.isVisible(androidx.core.view.WindowInsetsCompat.Type.ime()) == true
        if (!ime) return showNow(anchor, items)
        val imm = anchor.context.getSystemService(android.view.inputmethod.InputMethodManager::class.java)
        imm?.hideSoftInputFromWindow(anchor.windowToken, 0)
        var shown = false
        val listener = object : View.OnLayoutChangeListener {
            override fun onLayoutChange(v: View, l: Int, t: Int, r: Int, b: Int, ol: Int, ot: Int, or: Int, ob: Int) {
                if (shown || t == ot) return
                shown = true
                v.removeOnLayoutChangeListener(this)
                v.post { if (v.isAttachedToWindow) showNow(v, items) }
            }
        }
        anchor.addOnLayoutChangeListener(listener)
        // The keyboard may close without moving the bar (floating keyboard): open anyway.
        anchor.postDelayed({
            if (!shown) {
                shown = true
                anchor.removeOnLayoutChangeListener(listener)
                if (anchor.isAttachedToWindow) showNow(anchor, items)
            }
        }, 400)
    }

    private fun showNow(anchor: View, items: List<Item>) {
        val context = anchor.context
        val density = context.resources.displayMetrics.density
        fun dp(v: Int) = (v * density).toInt()
        val onSurface = MaterialColors.getColor(anchor, com.google.android.material.R.attr.colorOnSurface)
        val columns = 4
        val width = anchor.width.coerceAtMost(dp(420))
        val cell = (width - dp(16)) / columns
        val grid = GridLayout(context).apply {
            columnCount = columns
            setPadding(dp(8), dp(16), dp(8), dp(8))
        }
        val popup = PopupWindow(grid, width, ViewGroup.LayoutParams.WRAP_CONTENT, true).apply {
            setBackgroundDrawable(GradientDrawable().apply {
                cornerRadius = 24 * density
                setColor(MaterialColors.getColor(anchor, com.google.android.material.R.attr.colorSurfaceContainerHigh))
            })
            elevation = 8 * density
            animationStyle = R.style.QuickReactAnim
        }
        for (item in items) {
            grid.addView(LinearLayout(context).apply {
                orientation = LinearLayout.VERTICAL
                gravity = Gravity.CENTER_HORIZONTAL
                setPadding(0, 0, 0, dp(10))
                addView(ImageView(context).apply {
                    setImageResource(item.icon)
                    imageTintList = ColorStateList.valueOf(0xFFFFFFFF.toInt())
                    setPadding(dp(14), dp(14), dp(14), dp(14))
                    background = GradientDrawable().apply {
                        shape = GradientDrawable.OVAL
                        setColor(item.color)
                    }
                    contentDescription = item.label
                }, LinearLayout.LayoutParams(dp(54), dp(54)))
                addView(TextView(context).apply {
                    text = item.label
                    textSize = 12f
                    gravity = Gravity.CENTER
                    maxLines = 2
                    setTextColor(onSurface)
                    setPadding(dp(2), dp(6), dp(2), 0)
                }, LinearLayout.LayoutParams(cell, ViewGroup.LayoutParams.WRAP_CONTENT))
                isClickable = true
                setOnClickListener {
                    popup.dismiss()
                    item.action()
                }
            }, GridLayout.LayoutParams().also { it.width = cell })
        }
        grid.measure(View.MeasureSpec.makeMeasureSpec(width, View.MeasureSpec.EXACTLY), View.MeasureSpec.UNSPECIFIED)
        val at = IntArray(2).also { anchor.getLocationInWindow(it) }
        val y = (at[1] - grid.measuredHeight - dp(8)).coerceAtLeast(dp(8))
        popup.showAtLocation(anchor, Gravity.NO_GRAVITY, at[0], y)
    }
}
