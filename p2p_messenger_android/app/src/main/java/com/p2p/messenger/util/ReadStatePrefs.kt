package com.p2p.messenger.util

import android.content.Context

/**
 * Per-conversation "last read" timestamp, used to flag chat list rows as
 * unread. `conversationId` is the peer device fingerprint for 1:1 chats,
 * or `"group:$groupId"` for groups — same convention as
 * `P2PService.activeConversationId`.
 *
 * There's no real per-message unread count (no such signal exists locally
 * or in Rust); this only answers "is there any activity since I last left
 * this conversation" via `markRead`/`lastReadAt`. `markRead` is called from
 * ChatActivity and GroupChatActivity.onPause; the chat list reads `lastReadAt`.
 */
object ReadStatePrefs {
    private const val PREFS_NAME = "chat_read_state"

    /** All writers serialize on this object: markRead (UI thread) and markReadAt
     *  (service thread) otherwise race check-then-write and an older sibling
     *  timestamp can overwrite a newer local read time. */
    private val writeLock = Any()

    fun markRead(context: Context, conversationId: String) {
        if (conversationId.isEmpty()) return
        synchronized(writeLock) {
            context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE).edit()
                .putLong(conversationId, System.currentTimeMillis())
                .apply()
        }
    }

    /**
     * Applies a "read" sync that came from a sibling device: `timestamp` moves forward if it is newer than the current value. It never moves backward.
     * See the P2PService "read_state_sync" event.
     */
    fun markReadAt(context: Context, conversationId: String, timestamp: Long) {
        if (conversationId.isEmpty()) return
        synchronized(writeLock) {
            val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            if (timestamp > prefs.getLong(conversationId, 0L)) {
                prefs.edit().putLong(conversationId, timestamp).apply()
            }
        }
    }

    /**
     * 1:1 read state for the chat list. The chat screen and the sibling sync
     * write under the contact's active device fingerprint, which changes when
     * the contact pairs a device again: the chat then read as unread. The
     * value is mirrored here under the stable contact id (as the pins are)
     * and the newer of the two counts.
     */
    fun lastReadAtForContact(context: Context, contactId: String, deviceFingerprint: String): Long {
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val byDevice = if (deviceFingerprint.isEmpty()) 0L else prefs.getLong(deviceFingerprint, 0L)
        if (contactId.isEmpty()) return byDevice
        val key = "contact:$contactId"
        val byContact = prefs.getLong(key, 0L)
        if (byDevice > byContact) synchronized(writeLock) { prefs.edit().putLong(key, byDevice).apply() }
        return maxOf(byDevice, byContact)
    }

    /** A deleted contact or group: its read times and pin are removed, so the plain prefs keep no trace of it. */
    fun forget(context: Context, pinKey: String, vararg readKeys: String) {
        synchronized(writeLock) {
            val edit = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE).edit()
            readKeys.filter { it.isNotEmpty() }.forEach { edit.remove(it) }
            edit.apply()
        }
        PinnedChatsPrefs.setPinned(context, pinKey, false)
    }

    fun lastReadAt(context: Context, conversationId: String): Long {
        if (conversationId.isEmpty()) return 0L
        return context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE).getLong(conversationId, 0L)
    }
}
