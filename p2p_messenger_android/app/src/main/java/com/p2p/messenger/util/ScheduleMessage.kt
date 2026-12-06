package com.p2p.messenger.util

import android.app.DatePickerDialog
import android.app.TimePickerDialog
import android.content.Context
import android.text.format.DateFormat
import android.widget.Toast
import com.p2p.messenger.R
import java.util.Calendar

/**
 * Scheduled messages (core scheduled.rs): the text waits at the recipient's server and arrives at the picked time, even
 * when this phone is off then. This picks the time: a date, then a clock time, from one minute to 30 days ahead.
 */
object ScheduleMessage {
    private const val MIN_AHEAD_MS = 60_000L
    private const val MAX_AHEAD_MS = 30L * 24 * 3600 * 1000

    fun pick(context: Context, onPicked: (Long) -> Unit) {
        val now = Calendar.getInstance()
        val start = (now.clone() as Calendar).apply { add(Calendar.HOUR_OF_DAY, 1) }
        val dates = DatePickerDialog(context, { _, y, m, d ->
            TimePickerDialog(context, { _, h, min ->
                val at = Calendar.getInstance().apply { set(y, m, d, h, min, 0); set(Calendar.MILLISECOND, 0) }.timeInMillis
                val ahead = at - System.currentTimeMillis()
                when {
                    ahead < MIN_AHEAD_MS -> Toast.makeText(context, R.string.schedule_too_soon, Toast.LENGTH_SHORT).show()
                    ahead > MAX_AHEAD_MS -> Toast.makeText(context, R.string.schedule_too_far, Toast.LENGTH_SHORT).show()
                    else -> onPicked(at)
                }
            }, start.get(Calendar.HOUR_OF_DAY), start.get(Calendar.MINUTE), DateFormat.is24HourFormat(context)).show()
        }, start.get(Calendar.YEAR), start.get(Calendar.MONTH), start.get(Calendar.DAY_OF_MONTH))
        dates.datePicker.minDate = now.timeInMillis - 1000
        dates.datePicker.maxDate = now.timeInMillis + MAX_AHEAD_MS
        dates.setTitle(R.string.schedule_title)
        dates.show()
    }

    /** The core's reason, in the user's language where it is a known one. */
    fun errorText(context: Context, coreError: String): String = when {
        coreError.contains("no server") -> context.getString(R.string.schedule_no_server)
        else -> context.getString(R.string.schedule_failed)
    }

    /** A failed send: the scheduling reason when the chat is armed, otherwise the plain failure. */
    fun sendErrorText(context: Context, coreError: String): String = when {
        coreError.contains("until some are delivered") -> context.getString(R.string.schedule_cap)
        coreError.contains("no server") -> context.getString(R.string.schedule_no_server)
        else -> context.getString(R.string.error_send_failed)
    }
}
