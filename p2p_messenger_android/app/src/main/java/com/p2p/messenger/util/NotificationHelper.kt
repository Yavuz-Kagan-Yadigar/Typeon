package com.p2p.messenger.util

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import androidx.core.app.NotificationCompat
import com.p2p.messenger.P2PLib
import com.p2p.messenger.R
import com.p2p.messenger.ui.ChatActivity
import com.p2p.messenger.ui.GroupChatActivity
import org.json.JSONArray

/**
 * Local notifications for incoming messages. No Google Play Services or FCM is used, and none is needed:
 * this is a privacy-focused P2P app. P2PService polls the network while it runs as a foreground service
 * (see P2PService.pollRunnable). So no push notification has to be imitated. When a message really arrives,
 * the service's own loop shows the notification from here. Reliability depends on how often and how regularly
 * that service runs, not on a third-party push system. The foreground service is START_STICKY.
 */
object NotificationHelper {
    const val MESSAGE_CHANNEL_ID = "P2PMessagesChannel"
    /** Group @mentions of me, so the user can give them their own sound. */
    const val MENTION_CHANNEL_ID = "P2PMentionsChannel"

    fun createChannel(context: Context) {
        @Suppress("NAME_SHADOWING") val context = LanguagePicker.localized(context)
        val manager = context.getSystemService(NotificationManager::class.java)
        manager.createNotificationChannel(NotificationChannel(
            MESSAGE_CHANNEL_ID,
            context.getString(R.string.channel_messages_name),
            NotificationManager.IMPORTANCE_HIGH
        ))
        manager.createNotificationChannel(NotificationChannel(
            MENTION_CHANNEL_ID,
            context.getString(R.string.channel_mentions_name),
            NotificationManager.IMPORTANCE_HIGH
        ))
    }

    /** Per-chat channel id: sanitized conversation key + a hash suffix (no truncation collisions). */
    fun chatChannelId(conversationKey: String): String {
        val safe = conversationKey.replace(Regex("[^A-Za-z0-9_]"), "_").take(48)
        val suffix = (conversationKey.hashCode().toLong() and 0xFFFF_FFFFL).toString(16)
        return "notif_chat_${safe}_$suffix"
    }

    /**
     * Creates (once) the per-conversation channel, so the user can give each chat its own sound/vibration.
     * Owner decision: sender/group names are never shown in notifications, so a NEW channel gets the
     * generic "Messages" name instead of the contact/group name ([displayName] is kept only for the
     * call sites; Android never renames an already-created channel).
     */
    private fun ensureChatChannel(context: Context, conversationKey: String, displayName: String): String {
        val id = chatChannelId(conversationKey)
        if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.O) {
            val manager = context.getSystemService(NotificationManager::class.java)
            if (manager.getNotificationChannel(id) == null) {
                manager.createNotificationChannel(NotificationChannel(
                    id,
                    context.getString(R.string.channel_messages_name),
                    NotificationManager.IMPORTANCE_HIGH
                ))
            }
        }
        return id
    }

    /** When each conversation last counted a message (`clearIfReadUpTo`: chat messages have no own notification). */
    private val lastPostAt = java.util.concurrent.ConcurrentHashMap<String, Long>()

    /** Unread-seen count per conversation for the summary notification (reset when the chat's notifications clear). */
    private val groupCounts = java.util.concurrent.ConcurrentHashMap<String, Int>()

    private fun summaryId(conversationKey: String) = ("summary:$conversationKey").hashCode()

    /** The ONE global summary slot: "N new messages from M chats" (counts only, never a name or text). */
    private val GLOBAL_SUMMARY_ID = "summary:all".hashCode()

    /**
     * Posts/updates (or cancels, when nothing is counted) the global count summary from [groupCounts]:
     * total unread-seen messages and the number of distinct chats. Never alerts on update.
     */
    private fun refreshGlobalSummary(context: Context, pendingIntent: PendingIntent? = null, channel: String = MESSAGE_CHANNEL_ID, alert: Boolean = false) {
        @Suppress("NAME_SHADOWING") val context = LanguagePicker.localized(context)
        val manager = context.getSystemService(NotificationManager::class.java)
        val total = groupCounts.values.sum()
        val chats = groupCounts.values.count { it > 0 }
        if (total <= 0 || chats <= 0) {
            manager.cancel(GLOBAL_SUMMARY_ID)
            return
        }
        val intent = pendingIntent ?: PendingIntent.getActivity(
            context, GLOBAL_SUMMARY_ID,
            context.packageManager.getLaunchIntentForPackage(context.packageName)?.setPackage(null)
                ?: Intent(context, com.p2p.messenger.MainActivity::class.java),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        // One chat: "N new messages" (the plural follows N, so "from 1 chats" could not be avoided).
        val summaryText = if (chats == 1) context.resources.getQuantityString(R.plurals.notif_count_messages, total, total)
            else context.resources.getQuantityString(R.plurals.notif_summary_from_chats, total, total, chats)
        val publicVersion = NotificationCompat.Builder(context, channel)
            .setContentTitle(context.getString(R.string.app_name))
            .setContentText(context.getString(R.string.notif_new_message))
            .setSmallIcon(R.drawable.ic_notification)
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .build()
        val summary = NotificationCompat.Builder(context, channel)
            .setContentTitle(context.getString(R.string.app_name))
            .setContentText(Quote.plain(summaryText))
            .setSmallIcon(R.drawable.ic_notification)
            .setAutoCancel(true)
            // This is the only message notification, so it alerts for a new message (the chat's channel
            // sound) and stays silent on count refreshes.
            .setSilent(!alert)
            .setOnlyAlertOnce(!alert)
            .setContentIntent(intent)
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
            .setPublicVersion(publicVersion)
            .setStyle(
                NotificationCompat.BigTextStyle().bigText(Quote.plain(summaryText))
            )
            .build()
        manager.notify(GLOBAL_SUMMARY_ID, summary)
    }

    /** The message that each chat's single slot shows now. See `clearIfShowing`. */
    private val shownMessageId = java.util.concurrent.ConcurrentHashMap<Int, String>()

    /**
     * Notification slots of security alerts. `clearAll` does NOT remove them. For "new device", "my own account
     * was revoked" and "account deleted" alerts, the notification bar is the only trace. They are kept apart
     * from the message notifications, so the user cannot lose the alert before reading it.
     */
    // Marked in the notification itself: an in-memory id set was empty in a new process.
    private const val EXTRA_SECURITY_ALERT = "com.p2p.messenger.security_alert"

    /** `showDeviceAlertNotification` and `showDeviceRevokedNotification` use fixed slots, independent of identity. */
    private val DEVICE_ALERT_NOTIFICATION_ID = "device_alert".hashCode()
    private val SELF_REVOKED_NOTIFICATION_ID = "self_revoked".hashCode()

    /** A delete removes the chat's notification only when the slot shows that message, or when the slot's content is
     *  unknown. Deleting an old, read message does not remove the notification of the unread ones. */
    fun clearIfShowing(context: Context, conversationId: String, messageId: String) {
        var cancelledAny = false
        for (id in slotIds(conversationId)) {
            val shown = shownMessageId[id]
            if (shown != null && shown != messageId) continue
            shownMessageId.remove(id)
            context.getSystemService(NotificationManager::class.java).cancel(id)
            cancelledAny = true
        }
        if (cancelledAny) groupCounts.remove(conversationId)
        refreshGlobalSummary(context)
    }

    /** A group has two slots: its messages and its @mentions (`"mention:$groupId"`). So a plain message does not
     *  replace a mention alert. */
    private fun slotIds(conversationId: String): List<Int> =
        if (conversationId.startsWith("group:")) {
            listOf(conversationId.hashCode(), ("mention:" + conversationId.removePrefix("group:")).hashCode(), summaryId(conversationId))
        } else {
            listOf(conversationId.hashCode(), summaryId(conversationId))
        }

    /**
     * [text] and the sender name are NEVER put into the notification (owner decision: contents are
     * always hidden; the body is a per-chat count, see `show`). The name is resolved only for the
     * (internal, post-unlock) intent extra. [fixedBody], when given (e.g. a missed call), is shown
     * verbatim instead of the count and is not counted as a new message.
     */
    fun showMessageNotification(context: Context, peerDeviceFingerprint: String, text: String, messageId: String = "", alert: Boolean = true, countAsNew: Boolean = true, fixedBody: String? = null) {
        @Suppress("NAME_SHADOWING") val context = LanguagePicker.localized(context)
        if (ChatListPrefs.isMuted(context, muteKey(peerDeviceFingerprint))) return
        val resolved = resolveContactNameByFingerprint(peerDeviceFingerprint) ?: peerDeviceFingerprint.take(8)
        // Local callsign (ChatListPrefs): shown as `{username}-{sign}` here.
        val callsign = identityIdForFingerprint(peerDeviceFingerprint)?.let { ChatListPrefs.callsign(context, it) }
        val displayName = com.p2p.messenger.util.ContactNames.withCallsign(resolved, callsign)
        val intent = Intent(context, ChatActivity::class.java).apply {
            putExtra(ChatActivity.EXTRA_PEER_DEVICE_FINGERPRINT, peerDeviceFingerprint)
            putExtra(ChatActivity.EXTRA_PEER_DISPLAY_NAME, displayName)
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        if (messageId.isNotEmpty()) shownMessageId[peerDeviceFingerprint.hashCode()] = messageId else shownMessageId.remove(peerDeviceFingerprint.hashCode())
        val channel = ensureChatChannel(context, peerDeviceFingerprint, displayName)
        val title = if (fixedBody != null) context.getString(R.string.app_name) else context.getString(R.string.notif_new_messages_title)
        show(context, peerDeviceFingerprint.hashCode(), title, fixedBody ?: context.getString(R.string.notif_new_message), intent, alert, channel = channel, groupKey = peerDeviceFingerprint, countAsNew = countAsNew, countText = fixedBody == null)
    }

    /** Shown once, when the primary device has revoked this device. The app data is deleted and the app returns to
     *  onboarding. This one-time notification explains WHY. Tapping it opens MainActivity (onboarding). */
    fun showDeviceRevokedNotification(context: Context) {
        @Suppress("NAME_SHADOWING") val context = LanguagePicker.localized(context)
        val intent = Intent(context, com.p2p.messenger.MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        show(
            context, SELF_REVOKED_NOTIFICATION_ID,
            context.getString(R.string.app_name),
            context.getString(R.string.device_unlinked_notification),
            intent, security = true
        )
    }

    /** One slot for new message requests (the inbox in ChatsFragment): several pending requests coalesce into
     *  this one notification. Tapping it opens MainActivity, where the inbox pill shows the count. */
    private val MESSAGE_REQUEST_NOTIFICATION_ID = "message_request".hashCode()

    /** A stranger's first message is held as a message request (core `message_request` event, fired once per
     *  new request). Contents are always hidden: no sender name or preview, only the generic body. */
    fun showMessageRequestNotification(context: Context) {
        @Suppress("NAME_SHADOWING") val context = LanguagePicker.localized(context)
        val intent = Intent(context, com.p2p.messenger.MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        show(
            context, MESSAGE_REQUEST_NOTIFICATION_ID,
            context.getString(R.string.app_name),
            context.getString(R.string.notif_message_request),
            intent
        )
    }

    /** Cancels the message-request notification (its slot is never otherwise cleared). */
    fun clearMessageRequestNotification(context: Context) {
        context.getSystemService(NotificationManager::class.java).cancel(MESSAGE_REQUEST_NOTIFICATION_ID)
    }

    /**
     * "New device" alert as a notification, so it is seen when the app is not in front. Tapping it opens MainActivity,
     * where the accept, reject or block dialog is shown.
     */
    fun showDeviceAlertNotification(context: Context, contactName: String, shortCode: String) {
        @Suppress("NAME_SHADOWING") val context = LanguagePicker.localized(context)
        val intent = Intent(context, com.p2p.messenger.MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        show(
            context, DEVICE_ALERT_NOTIFICATION_ID,
            context.getString(R.string.title_security_warning_dialog),
            // Contents are always hidden: no contact name in the notification body. The app shows the name after unlock.
            context.getString(R.string.msg_security_warning),
            intent, security = true
        )
    }

    /** A code this device read was never answered, or its device refused it (`codeRefused`): the half-made contact is gone. */
    fun showPairingFailedNotification(context: Context, displayName: String, codeRefused: Boolean = false) {
        @Suppress("NAME_SHADOWING") val context = LanguagePicker.localized(context)
        val intent = Intent(context, com.p2p.messenger.MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        show(context, ("pairing-failed:$displayName").hashCode(), context.getString(R.string.app_name),
            // Contents are always hidden: the hidden variant never names the other side.
            if (codeRefused) context.getString(R.string.msg_pairing_code_refused)
            else context.getString(R.string.msg_pairing_no_answer_hidden), intent)
    }

    /** A contact deleted their account. A one-time notification with the contact's name. */
    fun showAccountDeletedNotification(context: Context, peerDeviceFingerprint: String, displayName: String) {
        @Suppress("NAME_SHADOWING") val context = LanguagePicker.localized(context)
        val name = displayName.ifBlank { resolveContactNameByFingerprint(peerDeviceFingerprint) ?: peerDeviceFingerprint.take(8) }
        val intent = Intent(context, ChatActivity::class.java).apply {
            putExtra(ChatActivity.EXTRA_PEER_DEVICE_FINGERPRINT, peerDeviceFingerprint)
            putExtra(ChatActivity.EXTRA_PEER_DISPLAY_NAME, name)
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val id = ("deleted:$peerDeviceFingerprint").hashCode()
        // Contents are always hidden: the hidden variant never names the contact.
        show(context, id, context.getString(R.string.app_name),
            context.getString(R.string.notif_contact_deleted_account_hidden), intent, security = true)
    }

    fun showGroupMessageNotification(context: Context, groupId: String, senderIdentityId: String, text: String, messageId: String = "", mention: Boolean = false, countAsNew: Boolean = true) {
        @Suppress("NAME_SHADOWING") val context = LanguagePicker.localized(context)
        val conversationKey = "group:$groupId"
        if (ChatListPrefs.isMuted(context, conversationKey)) return
        val groupName = resolveGroupName(groupId) ?: groupId.take(8)
        // Local callsign (ChatListPrefs): shown as `{username}-{sign}` here.
        val senderName = com.p2p.messenger.util.ContactNames.withCallsign(
            resolveContactNameByIdentity(senderIdentityId) ?: senderIdentityId.take(8),
            ChatListPrefs.callsign(context, senderIdentityId)
        )
        val intent = Intent(context, GroupChatActivity::class.java).apply {
            putExtra(GroupChatActivity.EXTRA_GROUP_ID, groupId)
            putExtra(GroupChatActivity.EXTRA_GROUP_NAME, groupName)
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        // See `showMessageNotification`: sender, group name and text are NEVER put into the notification;
        // the body is a per-chat count (see `show`), the title is the generic "New messages".
        if (mention) {
            // Its own slot (see `slotIds`), so a later plain message does not replace it. Opening or reading the group clears
            // both. Who and where stay hidden, like the plain group notification.
            val id = ("mention:$groupId").hashCode()
            if (messageId.isNotEmpty()) shownMessageId[id] = messageId else shownMessageId.remove(id)
            show(context, id, context.getString(R.string.notif_new_messages_title), context.getString(R.string.notif_mention_hidden), intent, channel = MENTION_CHANNEL_ID)
            return
        }
        if (messageId.isNotEmpty()) shownMessageId[("group:$groupId").hashCode()] = messageId else shownMessageId.remove(("group:$groupId").hashCode())
        val channel = ensureChatChannel(context, conversationKey, groupName)
        show(context, ("group:$groupId").hashCode(), context.getString(R.string.notif_new_messages_title), context.getString(R.string.notif_new_message), intent, channel = channel, groupKey = conversationKey, countAsNew = countAsNew)
    }

    /** "New drawing" alert for a shared whiteboard. Own slot, so it does not replace a message notification.
     *  The body never names the chat (contents are always hidden). */
    fun showWhiteboardNotification(context: Context, peerDeviceFingerprint: String, groupId: String) {
        @Suppress("NAME_SHADOWING") val context = LanguagePicker.localized(context)
        val intent: Intent
        val chatName: String
        if (groupId.isNotEmpty()) {
            chatName = resolveGroupName(groupId) ?: groupId.take(8)
            intent = Intent(context, GroupChatActivity::class.java).apply {
                putExtra(GroupChatActivity.EXTRA_GROUP_ID, groupId)
                putExtra(GroupChatActivity.EXTRA_GROUP_NAME, chatName)
                flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP
            }
        } else {
            chatName = resolveContactNameByFingerprint(peerDeviceFingerprint) ?: peerDeviceFingerprint.take(8)
            intent = Intent(context, ChatActivity::class.java).apply {
                putExtra(ChatActivity.EXTRA_PEER_DEVICE_FINGERPRINT, peerDeviceFingerprint)
                putExtra(ChatActivity.EXTRA_PEER_DISPLAY_NAME, chatName)
                flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP
            }
        }
        val body = context.getString(R.string.notif_new_drawing)
        // Every stroke batch posts again: ring only for the first one until the notification is dismissed.
        val conversationKey = if (groupId.isNotEmpty()) "group:$groupId" else peerDeviceFingerprint
        if (ChatListPrefs.isMuted(context, muteKey(conversationKey))) return
        val channel = ensureChatChannel(context, conversationKey, chatName)
        show(context, ("wb:$groupId:$peerDeviceFingerprint").hashCode(), context.getString(R.string.app_name), body, intent, alert = false, channel = channel)
    }

    /**
     * Clears ALL message notifications when the app comes to the foreground, unless the app lock is on. The user has
     * opened the app, so they should not stay in the notification bar. Called from `MainActivity.resumeWork`.
     *
     * SECURITY ALERTS and the foreground service's permanent notification are NOT cleared. For "new device", "my account
     * was revoked" and "account deleted", the notification bar is the only trace. They are kept apart
     * from the message notifications, so the user cannot lose an alert before reading it.
     */
    fun clearAll(context: Context) {
        groupCounts.clear()
        shownMessageId.clear()
        context.getSystemService(NotificationManager::class.java).cancel(GLOBAL_SUMMARY_ID)
        // Not cancelAll(): that also removes a ringing call's notification, which is the only way to answer when the call
        // screen cannot open itself.
        val manager = context.getSystemService(NotificationManager::class.java)
        manager.activeNotifications
            .filter { it.id != com.p2p.messenger.ui.CallActivity.NOTIFICATION_ID }
            // The foreground service notification is not a message. It is the service's own ongoing slot.
            .filter { it.id != com.p2p.messenger.service.P2PService.NOTIFICATION_ID }
            .filter { !it.notification.extras.getBoolean(EXTRA_SECURITY_ALERT) }
            .forEach { manager.cancel(it.tag, it.id) }
    }

    /** A sibling device read [conversationId] up to [readAt]. Its notification is removed, unless a newer message posted it after that. */
    fun clearIfReadUpTo(context: Context, conversationId: String, readAt: Long) {
        val manager = context.getSystemService(NotificationManager::class.java)
        var cleared = false
        for (id in slotIds(conversationId)) {
            val shown = manager.activeNotifications.firstOrNull { it.id == id } ?: continue
            if (shown.postTime <= readAt) {
                manager.cancel(id)
                cleared = true
            }
        }
        val posted = lastPostAt[conversationId]
        if (posted != null && posted <= readAt) cleared = true
        if (cleared) {
            groupCounts.remove(conversationId)
            lastPostAt.remove(conversationId)
            refreshGlobalSummary(context)
        }
    }

    /** When a 1:1 chat opens, ONLY that contact's notification is cleared. The ID is computed the same way as in
     *  `showMessageNotification`. It is narrower than `clearAll`. ChatActivity calls it from onResume, when unlocked. */
    fun clearForPeer(context: Context, peerDeviceFingerprint: String) {
        shownMessageId.remove(peerDeviceFingerprint.hashCode()) // no stale mapping
        groupCounts.remove(peerDeviceFingerprint)
        val manager = context.getSystemService(NotificationManager::class.java)
        manager.cancel(peerDeviceFingerprint.hashCode())
        manager.cancel(summaryId(peerDeviceFingerprint))
        refreshGlobalSummary(context)
    }

    /** See the `clearForPeer` note. This is for group chats. */
    fun clearForGroup(context: Context, groupId: String) {
        groupCounts.remove("group:$groupId")
        for (id in slotIds("group:$groupId")) {
            shownMessageId.remove(id)
            context.getSystemService(NotificationManager::class.java).cancel(id)
        }
        refreshGlobalSummary(context)
    }

    /** When a message is edited, the notification for that contact is updated with the new text, if it still shows
     *  that message. Otherwise (dismissed, or a newer message shows) nothing changes. An edit is not a "new message"
     *  event worth notifying about. See the "edit" branch of P2PService.maybeNotify. */
    fun updateMessageNotificationIfShowing(context: Context, peerDeviceFingerprint: String, messageId: String, newText: String) {
        val id = peerDeviceFingerprint.hashCode()
        if (messageId.isEmpty() || shownMessageId[id] != messageId || !isNotificationActive(context, id)) return
        showMessageNotification(context, peerDeviceFingerprint, newText, messageId = messageId, alert = false, countAsNew = false)
    }

    /** See `updateMessageNotificationIfShowing`. This is the group version. */
    fun updateGroupMessageNotificationIfShowing(context: Context, groupId: String, messageId: String, newText: String) {
        @Suppress("NAME_SHADOWING") val context = LanguagePicker.localized(context)
        val id = ("group:$groupId").hashCode()
        if (messageId.isEmpty() || shownMessageId[id] != messageId || !isNotificationActive(context, id)) return
        // Contents are always hidden: the edited text/sender name is never re-posted, only the count body.
        val groupName = resolveGroupName(groupId) ?: groupId.take(8)
        val intent = Intent(context, GroupChatActivity::class.java).apply {
            putExtra(GroupChatActivity.EXTRA_GROUP_ID, groupId)
            putExtra(GroupChatActivity.EXTRA_GROUP_NAME, groupName)
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        // See `showGroupMessageNotification`: contents are always hidden; `show` re-posts the count body.
        shownMessageId[id] = messageId
        val channel = ensureChatChannel(context, "group:$groupId", groupName)
        show(context, ("group:$groupId").hashCode(), context.getString(R.string.notif_new_messages_title), context.getString(R.string.notif_new_message), intent, alert = false, channel = channel, countAsNew = false)
    }

    private fun isNotificationActive(context: Context, notificationId: Int): Boolean {
        val manager = context.getSystemService(NotificationManager::class.java)
        return manager.activeNotifications.any { it.id == notificationId }
    }

    /**
     * Consecutive messages from the same chat share one notification ID (a hash of conversationId). So they update one
     * notification instead of stacking and filling the notification bar.
     *
     * Owner decision: contents are ALWAYS hidden. When [groupKey] is set and [countText] is true, the
     * body is replaced here with the per-chat count ("3 new messages"); callers pass only a generic
     * placeholder. Every notification is VISIBILITY_PRIVATE with a generic publicVersion, so the lock
     * screen never shows a name or text either. [countAsNew] increments the per-chat/global counters.
     */
    private fun show(context: Context, notificationId: Int, title: String, text: String, contentIntent: Intent, alert: Boolean = true, channel: String = MESSAGE_CHANNEL_ID, security: Boolean = false, groupKey: String? = null, countAsNew: Boolean = true, countText: Boolean = true) {
        @Suppress("NAME_SHADOWING") val context = LanguagePicker.localized(context)
        // Tapping the notification opens the app in the normal launcher way, not the specific chat. One back press also
        // leaves it.
        val isChat = contentIntent.component?.className.let {
            it == ChatActivity::class.java.name || it == GroupChatActivity::class.java.name
        }
        val launchIntent = if (isChat) {
            // The package is cleared: with it set, the intent does not equal the one the launcher started the task with. On
            // Android 8 to 10 the system then put a second MainActivity on top of the open chat.
            context.packageManager.getLaunchIntentForPackage(context.packageName)?.setPackage(null) ?: contentIntent
        } else contentIntent
        val pendingIntent = PendingIntent.getActivity(
            context, notificationId, launchIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        // The whole purpose of this app is end-to-end encryption. Contents are always hidden: as Signal
        // does, every notification is `VISIBILITY_PRIVATE` with a generic publicVersion ("New message"),
        // so neither an unlocked phone nor the lock screen ever shows a sender name or message text —
        // only counts. (The publicVersion is what the lock screen shows when the system "hide sensitive
        // content" setting is ON.)
        val groupCount = if (groupKey != null) {
            if (countAsNew) groupCounts.merge(groupKey, 1, Int::plus) ?: 1 else groupCounts[groupKey] ?: 0
        } else 0
        val effectiveText = if (groupKey != null && countText) {
            if (groupCount > 0) context.resources.getQuantityString(R.plurals.notif_count_messages, groupCount, groupCount)
            else context.getString(R.string.notif_new_message)
        } else text
        val manager = context.getSystemService(NotificationManager::class.java)
        // Owner decision: chat messages show ONE notification, the global count summary
        // ("N new messages from M chats"). No per-chat notification beside it.
        if (groupKey != null && countText) {
            if (countAsNew) lastPostAt[groupKey] = System.currentTimeMillis()
            manager.cancel(notificationId)
            manager.cancel(summaryId(groupKey))
            // Sound/vibration only for a chat's first unread message; later ones just update the count.
            refreshGlobalSummary(context, pendingIntent, channel, alert = alert && countAsNew && groupCount == 1)
            return
        }
        val publicVersion = NotificationCompat.Builder(context, channel)
            .setContentTitle(context.getString(R.string.app_name))
            .setContentText(context.getString(R.string.notif_new_message))
            .setSmallIcon(R.drawable.ic_notification)
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .build()
        val notification = NotificationCompat.Builder(context, channel)
            .setContentTitle(title)
            .setContentText(Quote.plain(effectiveText))
            .setSmallIcon(R.drawable.ic_notification)
            .setAutoCancel(true)
            // An edit updates the slot silently, instead of ringing again.
            .setOnlyAlertOnce(!alert)
            .setContentIntent(pendingIntent)
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
            .setPublicVersion(publicVersion)
            .apply {
                if (groupKey != null) setStyle(NotificationCompat.BigTextStyle().bigText(Quote.plain(effectiveText)))
                if (security) addExtras(android.os.Bundle().apply { putBoolean(EXTRA_SECURITY_ALERT, true) })
                // Per-chat grouping: children fold under the per-chat summary below.
                if (groupKey != null) setGroup(groupKey).setGroupAlertBehavior(NotificationCompat.GROUP_ALERT_CHILDREN)
            }
            .build()
        manager.notify(notificationId, notification)
        // Per-chat summary once more than one message is grouped there, plus the ONE global count
        // summary. Children alert (above); both summaries never alert, so a burst still rings once
        // per message slot, not per summary.
        if (groupKey != null && countAsNew) {
            if (groupCount > 1) {
                val summaryText = context.resources.getQuantityString(R.plurals.notif_count_messages, groupCount, groupCount)
                val summary = NotificationCompat.Builder(context, channel)
                    .setContentTitle(context.getString(R.string.app_name))
                    .setContentText(Quote.plain(summaryText))
                    .setSmallIcon(R.drawable.ic_notification)
                    .setAutoCancel(true)
                    .setContentIntent(pendingIntent)
                    .setPriority(NotificationCompat.PRIORITY_HIGH)
                    .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
                    .setPublicVersion(publicVersion)
                    .setStyle(NotificationCompat.BigTextStyle().bigText(Quote.plain(summaryText)))
                    .setGroup(groupKey)
                    .setGroupSummary(true)
                    // The child alerts (GROUP_ALERT_CHILDREN); the summary stays silent.
                    .setSilent(true)
                    .setGroupAlertBehavior(NotificationCompat.GROUP_ALERT_CHILDREN)
                    .build()
                manager.notify(summaryId(groupKey), summary)
            }
            if (countText) refreshGlobalSummary(context, pendingIntent, channel)
        }
    }

    /** Names are cached for 30 s, so a burst of messages does not parse the whole contact list for each one. */
    private const val NAME_CACHE_TTL_MS = 30_000L
    private var namesLoadedAt = 0L
    private var namesByFingerprint = emptyMap<String, String>()
    private var namesByIdentity = emptyMap<String, String>()
    private var identityByFingerprint = emptyMap<String, String>()
    private var groupNames = emptyMap<String, String>()

    @Synchronized
    private fun refreshNames() {
        val now = android.os.SystemClock.elapsedRealtime()
        if (namesLoadedAt != 0L && now - namesLoadedAt < NAME_CACHE_TTL_MS) return
        try {
            val byFp = HashMap<String, String>()
            val byId = HashMap<String, String>()
            val idByFp = HashMap<String, String>()
            val contacts = JSONArray(P2PLib.listContacts())
            for (i in 0 until contacts.length()) {
                val obj = contacts.getJSONObject(i)
                val name = obj.optString("display_name")
                byFp[obj.optString("active_device_fingerprint")] = name
                byId[obj.optString("identity_id")] = name
                idByFp[obj.optString("active_device_fingerprint")] = obj.optString("identity_id")
            }
            val groups = HashMap<String, String>()
            val array = JSONArray(P2PLib.listGroups())
            for (i in 0 until array.length()) {
                val obj = array.getJSONObject(i)
                groups[obj.optString("group_id")] = obj.optString("name")
            }
            namesByFingerprint = byFp
            namesByIdentity = byId
            identityByFingerprint = idByFp
            groupNames = groups
            namesLoadedAt = now
        } catch (e: Exception) {
        }
    }

    /** A name missing from the cache may belong to a contact added since. */
    private fun lookup(key: String, map: () -> Map<String, String>): String? {
        refreshNames()
        map()[key]?.let { return it }
        // Not on every miss: a group member who is not a contact never resolves, and would be retried each time.
        synchronized(this) {
            if (android.os.SystemClock.elapsedRealtime() - namesLoadedAt < 2_000L) return null
            namesLoadedAt = 0L
        }
        refreshNames()
        return map()[key]
    }

    private fun resolveContactNameByFingerprint(peerDeviceFingerprint: String): String? =
        lookup(peerDeviceFingerprint) { namesByFingerprint }

    private fun identityIdForFingerprint(peerDeviceFingerprint: String): String? =
        lookup(peerDeviceFingerprint) { identityByFingerprint }

    /** ChatListPrefs key of a conversation: a 1:1 peer (canonical device fingerprint) maps to its identity id,
     *  "group:<id>" and unknown fingerprints stay as they are. */
    fun muteKey(conversationId: String): String =
        if (conversationId.startsWith("group:")) conversationId
        else identityIdForFingerprint(conversationId)?.ifEmpty { null } ?: conversationId

    private fun resolveContactNameByIdentity(identityId: String): String? =
        lookup(identityId) { namesByIdentity }

    private fun resolveGroupName(groupId: String): String? =
        lookup(groupId) { groupNames }
}
