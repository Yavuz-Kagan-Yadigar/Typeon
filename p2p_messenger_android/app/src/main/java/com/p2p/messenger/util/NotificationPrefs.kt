package com.p2p.messenger.util

/**
 * Owner decision: notification contents (sender name AND message text) are ALWAYS hidden.
 * There is no "show messages in notifications" switch anymore (the old
 * `notif_show_message_text` pref is ignored and no longer read anywhere).
 * Notifications show only counts — see NotificationHelper.
 *
 * This object is now an empty stub kept so existing `import …NotificationPrefs`
 * lines in other files keep compiling; it holds no prefs and no API.
 */
object NotificationPrefs
