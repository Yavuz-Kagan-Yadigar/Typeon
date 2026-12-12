package com.p2p.messenger.util

import android.content.Context
import android.text.format.DateFormat
import android.widget.Toast
import androidx.fragment.app.FragmentActivity
import com.google.android.material.datepicker.CalendarConstraints
import com.google.android.material.datepicker.CompositeDateValidator
import com.google.android.material.datepicker.DateValidatorPointBackward
import com.google.android.material.datepicker.DateValidatorPointForward
import com.google.android.material.datepicker.MaterialDatePicker
import com.google.android.material.timepicker.MaterialTimePicker
import com.google.android.material.timepicker.TimeFormat
import com.p2p.messenger.R
import java.util.Calendar
import java.util.TimeZone

/**
 * Scheduled messages (core scheduled.rs): the text waits at the recipient's server and arrives at the picked time, even
 * when this phone is off then; a recipient without a server gets it from this phone at that time. This picks the time: a date, then a clock time, from one minute to 30 days ahead.
 */
object ScheduleMessage {
    private const val MIN_AHEAD_MS = 60_000L
    private const val MAX_AHEAD_MS = 30L * 24 * 3600 * 1000

    fun pick(context: Context, onPicked: (Long) -> Unit) {
        val fm = (context as? FragmentActivity)?.supportFragmentManager ?: return
        val now = Calendar.getInstance()
        val start = (now.clone() as Calendar).apply { add(Calendar.HOUR_OF_DAY, 1) }
        // MaterialDatePicker works in UTC midnights: convert the local date to that and back.
        val utc = TimeZone.getTimeZone("UTC")
        fun utcDay(c: Calendar) = Calendar.getInstance(utc).apply { clear(); set(c.get(Calendar.YEAR), c.get(Calendar.MONTH), c.get(Calendar.DAY_OF_MONTH)) }.timeInMillis
        val last = (now.clone() as Calendar).apply { timeInMillis += MAX_AHEAD_MS }
        val constraints = CalendarConstraints.Builder()
            .setStart(utcDay(now)).setEnd(utcDay(last))
            .setValidator(CompositeDateValidator.allOf(listOf(DateValidatorPointForward.from(utcDay(now)), DateValidatorPointBackward.before(utcDay(last) + 1))))
            .build()
        val dates = MaterialDatePicker.Builder.datePicker()
            .setTitleText(R.string.schedule_title)
            .setSelection(utcDay(start))
            .setCalendarConstraints(constraints)
            .build()
        dates.addOnPositiveButtonClickListener { sel ->
            val day = Calendar.getInstance(utc).apply { timeInMillis = sel }
            val times = MaterialTimePicker.Builder()
                .setTimeFormat(if (DateFormat.is24HourFormat(context)) TimeFormat.CLOCK_24H else TimeFormat.CLOCK_12H)
                .setHour(start.get(Calendar.HOUR_OF_DAY)).setMinute(start.get(Calendar.MINUTE))
                .setTitleText(R.string.schedule_title)
                .build()
            times.addOnPositiveButtonClickListener {
                val at = Calendar.getInstance().apply {
                    set(day.get(Calendar.YEAR), day.get(Calendar.MONTH), day.get(Calendar.DAY_OF_MONTH), times.hour, times.minute, 0)
                    set(Calendar.MILLISECOND, 0)
                }.timeInMillis
                val ahead = at - System.currentTimeMillis()
                when {
                    ahead < MIN_AHEAD_MS -> Toast.makeText(context, R.string.schedule_too_soon, Toast.LENGTH_SHORT).show()
                    ahead > MAX_AHEAD_MS -> Toast.makeText(context, R.string.schedule_too_far, Toast.LENGTH_SHORT).show()
                    else -> onPicked(at)
                }
            }
            times.show(fm, "schedule_time")
        }
        dates.show(fm, "schedule_date")
    }

    /** After a rotation the restored pickers have lost their listeners (OK would do nothing): close them, the user picks
     *  again from "+". Called for every recreated activity (P2PApplication). */
    fun dropRestored(activity: android.app.Activity) {
        val fm = (activity as? FragmentActivity)?.supportFragmentManager ?: return
        for (tag in listOf("schedule_date", "schedule_time")) {
            (fm.findFragmentByTag(tag) as? androidx.fragment.app.DialogFragment)?.dismissAllowingStateLoss()
        }
    }

    /** A failed send: the scheduling reason when the chat is armed, otherwise the plain failure. */
    fun sendErrorText(context: Context, coreError: String): String = when {
        coreError.contains("until some are delivered") -> context.getString(R.string.schedule_cap)
        else -> context.getString(R.string.error_send_failed)
    }
}
