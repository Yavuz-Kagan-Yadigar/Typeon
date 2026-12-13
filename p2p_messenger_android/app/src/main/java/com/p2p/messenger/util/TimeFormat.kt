package com.p2p.messenger.util

import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * An ABSOLUTE timestamp, for example "14:05, 3 Nov". It is not relative (the chat LIST rows in ChatAdapter show "5m ago" instead). This is the ONE shared
 * format used both under EVERY message bubble (see SimpleChatAdapter) and in the "last try"
 * column of the pending-messages list in Settings (see PendingMessagesAdapter). Both must look the same.
 */
/** One formatter per locale, reused across binds (SimpleDateFormat is expensive to
 *  build and this runs per bubble while scrolling). ThreadLocal: it is not thread-safe,
 *  and binds happen on main/IO threads alike. */
private val absoluteTimeFormat = ThreadLocal<SimpleDateFormat>()
private val absoluteTimeLocale = ThreadLocal<Locale>()

fun formatAbsoluteTime(timestampMs: Long): String {
    if (timestampMs <= 0) return ""
    val locale = Locale.getDefault()
    var format = absoluteTimeFormat.get()
    if (format == null || absoluteTimeLocale.get() != locale) {
        format = SimpleDateFormat("HH:mm, d MMM", locale)
        absoluteTimeFormat.set(format)
        absoluteTimeLocale.set(locale)
    }
    return format.format(Date(timestampMs))
}
