package com.p2p.messenger.util

import android.content.res.ColorStateList
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.PopupWindow
import android.widget.TextView
import com.google.android.material.color.MaterialColors
import com.p2p.messenger.R

/**
 * The input bar's "+" menu: a card above the bar with one row per action (file, camera, disappearing messages,
 * scheduled message), icon on the left and label on the right, in the text colour. Shared by the 1:1 and group chat
 * screens.
 */
object ComposeMenu {

    class Item(val icon: Int, val label: String, val action: () -> Unit)

    /** `anchor`: the whole input bar; the card opens above it, at its left edge. An open keyboard is closed first and the card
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
        val list = LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(0, dp(8), 0, dp(8))
        }
        val popup = MessageMenu.animatedPopup(list, ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT)
        val ripple = android.util.TypedValue().also { context.theme.resolveAttribute(android.R.attr.selectableItemBackground, it, true) }.resourceId
        for (item in items) {
            list.addView(LinearLayout(context).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
                minimumWidth = dp(220)
                setPadding(dp(20), dp(12), dp(28), dp(12))
                setBackgroundResource(ripple)
                addView(ImageView(context).apply {
                    setImageResource(item.icon)
                    imageTintList = ColorStateList.valueOf(onSurface)
                    importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO
                }, LinearLayout.LayoutParams(dp(24), dp(24)))
                addView(TextView(context).apply {
                    text = item.label
                    textSize = 16f
                    setTextColor(onSurface)
                    setPadding(dp(18), 0, 0, 0)
                })
                isClickable = true
                setOnClickListener {
                    popup.dismiss()
                    item.action()
                }
            })
        }
        list.measure(View.MeasureSpec.UNSPECIFIED, View.MeasureSpec.UNSPECIFIED)
        val at = IntArray(2).also { anchor.getLocationInWindow(it) }
        val y = (at[1] - list.measuredHeight - dp(8)).coerceAtLeast(dp(8))
        val room = MessageMenu.shadowRoom(anchor)
        // Clamp into the window: an anchor at x=0 would otherwise put the popup
        // (and its shadow) off-screen to the left.
        val maxX = (anchor.resources.displayMetrics.widthPixels - list.measuredWidth - room).coerceAtLeast(0)
        popup.showAtLocation(anchor, Gravity.NO_GRAVITY, (at[0] - room).coerceIn(0, maxX), y - room)
        MessageMenu.reveal(list, 0f, list.measuredHeight.toFloat()) // from its bottom-left, next to "+"
    }
}
