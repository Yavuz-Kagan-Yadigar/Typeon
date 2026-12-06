package com.p2p.messenger.util

import com.google.android.material.slider.Slider

// A Material Slider used as a whole-number picker from 0 to `max` (an index into a list of steps). Whole steps only:
// a floating-point `stepSize` that does not divide the range exactly makes Slider throw.

var Slider.max: Int
    get() = valueTo.toInt()
    set(v) {
        value = 0f
        valueFrom = 0f
        valueTo = v.coerceAtLeast(1).toFloat()
        stepSize = 1f
    }

var Slider.progress: Int
    get() = value.toInt()
    set(v) {
        value = v.coerceIn(0, max).toFloat()
    }

/** `onChange(step, fromUser)` on every change; `onStart` / `onStop` when a drag begins and ends. */
fun Slider.onSteps(onStart: () -> Unit = {}, onStop: () -> Unit = {}, onChange: (Int, Boolean) -> Unit) {
    addOnChangeListener { _, v, fromUser -> onChange(v.toInt(), fromUser) }
    addOnSliderTouchListener(object : Slider.OnSliderTouchListener {
        override fun onStartTrackingTouch(slider: Slider) = onStart()
        override fun onStopTrackingTouch(slider: Slider) = onStop()
    })
}
