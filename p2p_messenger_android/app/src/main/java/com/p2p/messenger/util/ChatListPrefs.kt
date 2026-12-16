package com.p2p.messenger.util

import android.content.Context
import android.net.Uri

/**
 * Local-only chat-list state, in the same pattern as PinnedChatsPrefs: archived chats, chats
 * marked as unread by the user, per-contact ringtones and the auto-download gates. None of this
 * is synced to the user's other devices; like a pin, it lives only on this device.
 *
 * `conversationId` is the contact's identity id for 1:1 chats, or `"group:$groupId"` for groups —
 * the same keys ChatsFragment uses for pins. Ringtones are keyed by identity id too.
 */
object ChatListPrefs {
    private const val PREFS_NAME = "chat_list_prefs"
    private const val KEY_ARCHIVED_IDS = "archived_ids"
    // Unread marks are stored as "key|timestamp" strings in a set, so no JSON is needed.
    private const val KEY_UNREAD_MARKS = "unread_marks"
    private const val KEY_AUTODL_MAX_MB = "autodl_max_mb"

    fun isArchived(context: Context, conversationId: String): Boolean {
        if (conversationId.isEmpty()) return false
        return prefs(context).getStringSet(KEY_ARCHIVED_IDS, emptySet())?.contains(conversationId) == true
    }

    fun setArchived(context: Context, conversationId: String, archived: Boolean) {
        if (conversationId.isEmpty()) return
        val current = prefs(context).getStringSet(KEY_ARCHIVED_IDS, emptySet())?.toMutableSet() ?: mutableSetOf()
        if (archived) current.add(conversationId) else current.remove(conversationId)
        prefs(context).edit().putStringSet(KEY_ARCHIVED_IDS, HashSet(current)).apply()
    }

    fun isUnreadMarked(context: Context, conversationId: String): Boolean =
        unreadMarkTs(context, conversationId) > 0L

    fun unreadMarkTs(context: Context, conversationId: String): Long {
        if (conversationId.isEmpty()) return 0L
        val prefix = "$conversationId|"
        return prefs(context).getStringSet(KEY_UNREAD_MARKS, emptySet())
            ?.firstOrNull { it.startsWith(prefix) }
            ?.substringAfter('|')?.toLongOrNull() ?: 0L
    }

    fun setUnreadMarked(context: Context, conversationId: String, marked: Boolean) {
        if (conversationId.isEmpty()) return
        val current = prefs(context).getStringSet(KEY_UNREAD_MARKS, emptySet())?.toMutableSet() ?: mutableSetOf()
        current.removeAll { it.startsWith("$conversationId|") }
        if (marked) current.add("$conversationId|${System.currentTimeMillis()}")
        prefs(context).edit().putStringSet(KEY_UNREAD_MARKS, HashSet(current)).apply()
    }

    fun clearUnreadMarked(context: Context, conversationId: String) = setUnreadMarked(context, conversationId, false)

    /** Drops every local mark for a chat that is gone (deleted contact/group). */
    fun forget(context: Context, conversationId: String) {
        setArchived(context, conversationId, false)
        clearUnreadMarked(context, conversationId)
        prefs(context).edit().remove(ringtoneKey(context, conversationId)).apply()
        clearMute(context, conversationId)
    }

    // --- Per-contact ringtone (ContactsFragment picker, CallActivity incoming) ---

    private fun ringtoneKey(context: Context, peerKey: String): String = "ringtone_$peerKey"

    fun setRingtoneUri(context: Context, peerKey: String, uri: Uri?) {
        if (peerKey.isEmpty()) return
        prefs(context).edit().apply {
            if (uri == null) remove(ringtoneKey(context, peerKey)) else putString(ringtoneKey(context, peerKey), uri.toString())
        }.apply()
    }

    fun ringtoneUri(context: Context, peerKey: String): Uri? {
        if (peerKey.isEmpty()) return null
        return prefs(context).getString(ringtoneKey(context, peerKey), null)?.let { Uri.parse(it) }
    }

    // --- Auto-download gates (keys shared with the Settings switches) ---
    // Defaults: Wi-Fi allows every kind, mobile data allows none, size limit 50 MB.
    // `autodl_max_mb` 0 = no size limit.

    fun autoDlEnabled(context: Context, key: String): Boolean =
        prefs(context).getBoolean(key, !key.startsWith("autodl_data_"))

    fun setAutoDlEnabled(context: Context, key: String, enabled: Boolean) {
        prefs(context).edit().putBoolean(key, enabled).apply()
    }

    fun autoDlMaxMb(context: Context): Int = prefs(context).getInt(KEY_AUTODL_MAX_MB, 50)

    /** Mirrors these prefs into the core, which gates automatic downloads (unset core keys allow all). */
    fun pushAutoDlToCore(context: Context) {
        com.p2p.messenger.P2PLib.setAutodownloadPrefs(
            autoDlEnabled(context, "autodl_wifi_media"), autoDlEnabled(context, "autodl_wifi_voice"),
            autoDlEnabled(context, "autodl_wifi_file"), autoDlEnabled(context, "autodl_data_media"),
            autoDlEnabled(context, "autodl_data_voice"), autoDlEnabled(context, "autodl_data_file"),
            autoDlMaxMb(context))
    }

    fun setAutoDlMaxMb(context: Context, maxMb: Int) {
        prefs(context).edit().putInt(KEY_AUTODL_MAX_MB, maxMb).apply()
    }

    // --- Per-chat mute (epoch ms; Long.MAX_VALUE = indefinitely) ---

    fun setMuteUntil(context: Context, conversationId: String, untilEpochMs: Long) {
        if (conversationId.isEmpty()) return
        prefs(context).edit().putLong("mute_until_$conversationId", untilEpochMs).apply()
    }

    fun muteUntil(context: Context, conversationId: String): Long {
        if (conversationId.isEmpty()) return 0L
        return prefs(context).getLong("mute_until_$conversationId", 0L)
    }

    fun isMuted(context: Context, conversationId: String): Boolean =
        muteUntil(context, conversationId) > System.currentTimeMillis()

    fun clearMute(context: Context, conversationId: String) = setMuteUntil(context, conversationId, 0L)

    // --- Callsigns (local label per contact identity, shown as
    //     `{username}-{sign}` in the chat/contact lists). Stored under the
    //     older `nickname_` keys so existing values keep working. Local
    //     only: never synced, never sent to the server or the contact.

    fun callsign(context: Context, identityId: String): String? = nickname(context, identityId)

    fun setCallsign(context: Context, identityId: String, sign: String?) = setNickname(context, identityId, sign)

    // --- Nicknames (the storage behind callsigns) ---

    fun nickname(context: Context, identityId: String): String? {
        if (identityId.isEmpty()) return null
        return prefs(context).getString("nickname_$identityId", null)?.takeIf { it.isNotBlank() }
    }

    fun setNickname(context: Context, identityId: String, nickname: String?) {
        if (identityId.isEmpty()) return
        prefs(context).edit().apply {
            val trimmed = nickname?.trim()
            if (trimmed.isNullOrEmpty()) remove("nickname_$identityId") else putString("nickname_$identityId", trimmed)
        }.apply()
    }

    /**
     * Whether an automatic (not user-tapped) download may start. [kind] is one of
     * "media", "voice", "file"; the caller knows whether the device is on Wi-Fi.
     * Manual downloads are never gated by this.
     */
    fun autoDownloadAllowed(context: Context, kind: String, sizeBytes: Long, isWifi: Boolean): Boolean {
        val gate = if (isWifi) "autodl_wifi_$kind" else "autodl_data_$kind"
        if (!autoDlEnabled(context, gate)) return false
        val maxMb = autoDlMaxMb(context)
        if (maxMb > 0 && sizeBytes > maxMb * 1024L * 1024L) return false
        return true
    }

    private fun prefs(context: Context) = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
}
