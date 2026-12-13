package com.p2p.messenger.ui

import android.app.Dialog
import android.content.Context
import android.graphics.BitmapFactory
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.ImageView
import android.widget.TextView
import androidx.recyclerview.widget.DiffUtil
import androidx.recyclerview.widget.ListAdapter
import androidx.recyclerview.widget.RecyclerView
import com.p2p.messenger.R
import com.p2p.messenger.util.AvatarUtil
import com.p2p.messenger.util.ImagePreview
import androidx.lifecycle.lifecycleScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Adapter for the chat and contact list. It uses `ListAdapter` with `DiffUtil`, so that when the list changes (a new contact, a changed
 * last message, and so on) only the changed rows are updated, with animation. `notifyDataSetChanged()` would redraw everything. On
 * long contact lists that makes a visible difference in speed and smoothness.
 */
class ChatAdapter(
    private val onItemClick: (ChatMessage) -> Unit
) : ListAdapter<ChatAdapter.ChatMessage, ChatAdapter.ChatViewHolder>(DIFF_CALLBACK) {

    data class ChatMessage(
        val contactId: String,
        val displayName: String,
        val lastMessage: String,
        val timestamp: Long,
        /** True if this conversation has activity since it was last opened
         *  (see ReadStatePrefs) — drives the row's accent-tinted background. */
        val hasUnread: Boolean = false,
        /** See PinnedChatsPrefs — pinned rows always sort above unpinned
         *  ones (ChatsFragment.refreshList) and get a 📌 prefix on the name. */
        val isPinned: Boolean = false,
        /** The real `contact_id` from Rust. The `contactId` field historically carries the DEVICE fingerprint (see the ChatsFragment note).
         *  It is needed only for the clear-history and delete-contact calls of the long-press menu. Empty on group rows. */
        val realContactId: String = "",
        /** Profile photo of this contact or group (720p, 85% JPEG), or `null`. The initial badge is shown when it is `null`. */
        val avatarJpeg: ByteArray? = null,
        /** Groups are listed in this list too. When `true`, `contactId` is really a `group_id`, and a tap
         *  must open `GroupChatActivity`. */
        val isGroup: Boolean = false,
        /** `true` when this person was added through a group (vouched for by the founder), not by an in-person QR. A warning mark is shown on
         *  the row (see Rust `Contact.added_via_group`). */
        val addedViaGroup: Boolean = false,
        /** On `isGroup` rows: whether WE are the founder of this group. The "Delete group for everyone" option is shown only to the founder. */
        val isGroupFounder: Boolean = false,
        /** Blocking targets the PERSON (identity), not a device. So the long-press menu needs the `identity_id`. `contactId` historically
         *  carries the device fingerprint, which does not do the job. Empty on group rows. */
        val identityId: String = "",
        /** Unsent composer text of this chat (core drafts): shown as "Draft: ..." instead of the last message. */
        val draft: String? = null
    ) {
        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is ChatMessage) return false
            return contactId == other.contactId && displayName == other.displayName &&
                lastMessage == other.lastMessage && timestamp == other.timestamp &&
                hasUnread == other.hasUnread &&
                isPinned == other.isPinned &&
                realContactId == other.realContactId && identityId == other.identityId &&
                isGroup == other.isGroup &&
                // `DiffUtil.ItemCallback.areContentsTheSame` uses this `equals`, so every field that `bind` shows must be compared here.
                // Otherwise a row whose only change is `addedViaGroup` (the "unverified" mark) is not rebound.
                addedViaGroup == other.addedViaGroup && isGroupFounder == other.isGroupFounder && draft == other.draft &&
                (avatarJpeg?.contentEquals(other.avatarJpeg) ?: (other.avatarJpeg == null))
        }

        override fun hashCode(): Int {
            var result = contactId.hashCode()
            result = 31 * result + displayName.hashCode()
            result = 31 * result + lastMessage.hashCode()
            result = 31 * result + timestamp.hashCode()
            result = 31 * result + hasUnread.hashCode()
            result = 31 * result + isPinned.hashCode()
            result = 31 * result + realContactId.hashCode()
            result = 31 * result + isGroup.hashCode()
            result = 31 * result + addedViaGroup.hashCode()
            result = 31 * result + isGroupFounder.hashCode()
            result = 31 * result + (draft?.hashCode() ?: 0)
            result = 31 * result + (avatarJpeg?.contentHashCode() ?: 0)
            return result
        }
    }

    /** Called on long press of a contact row. The clear-history and delete-contact menu is shown by ChatsFragment and ContactsFragment. */
    /** Long press on a row: the row is the anchor of the menu card (util.MessageMenu). */
    var onContactLongClick: ((ChatMessage, View) -> Unit)? = null

    companion object {
        private val DIFF_CALLBACK = object : DiffUtil.ItemCallback<ChatMessage>() {
            override fun areItemsTheSame(old: ChatMessage, new: ChatMessage) =
                old.contactId == new.contactId

            override fun areContentsTheSame(old: ChatMessage, new: ChatMessage) =
                old == new
        }

        /** The row pill (unread, selected): inset from the row edges, nearly the whole row. */
        fun pill(row: View, color: Int): android.graphics.drawable.Drawable {
            val density = row.resources.displayMetrics.density
            return android.graphics.drawable.InsetDrawable(
                android.graphics.drawable.GradientDrawable().apply {
                    cornerRadius = 40 * density
                    setColor(color)
                },
                (6 * density).toInt(), (2 * density).toInt(), (6 * density).toInt(), (2 * density).toInt(),
            )
        }

        /** An InsetDrawable background replaces the row padding with its insets; the content keeps the row's own 16dp. */
        fun keepRowPadding(row: View) {
            val p = (16 * row.resources.displayMetrics.density).toInt()
            row.setPadding(p, p, p, p)
        }
    }

    inner class ChatViewHolder(itemView: View) : RecyclerView.ViewHolder(itemView) {
        private val txtName: TextView = itemView.findViewById(R.id.txtContactName)
        private val txtLastMessage: TextView = itemView.findViewById(R.id.txtLastMessage)
        private val txtTimestamp: TextView = itemView.findViewById(R.id.txtTimestamp)
        private val imgAvatar: ImageView = itemView.findViewById(R.id.imgAvatar)

        /** only the relative time label (no avatar decode, no rebind). */
        fun bindTime(message: ChatMessage) {
            txtTimestamp.text = if (message.timestamp > 0) formatTimestamp(message.timestamp) else ""
        }

        fun bind(message: ChatMessage) {
            // Contacts added through a group (vouched for by the founder) were not verified in person with QR. A visible warning mark on the name.
            val pinPrefix = if (message.isPinned) "📌 " else ""
            val warnPrefix = if (message.addedViaGroup) "⚠ " else ""
            txtName.text = "$pinPrefix$warnPrefix${message.displayName}"
            val draft = message.draft
            txtLastMessage.text = if (draft == null) message.lastMessage else {
                val prefix = itemView.context.getString(R.string.lbl_draft_prefix)
                android.text.SpannableString("$prefix $draft").apply {
                    val red = com.google.android.material.color.MaterialColors.getColor(itemView, com.google.android.material.R.attr.colorError)
                    setSpan(android.text.style.ForegroundColorSpan(red), 0, prefix.length, android.text.Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
                }
            }
            txtTimestamp.text = if (message.timestamp > 0) formatTimestamp(message.timestamp) else ""
            AvatarUtil.renderInto(imgAvatar, message.avatarJpeg, message.displayName)
            // Saved messages: a bookmark instead of a letter badge.
            if (message.contactId == com.p2p.messenger.ui.ChatActivity.SAVED_CHAT) imgAvatar.setImageResource(R.drawable.ic_bookmark)

            // Avatar tap shows the photo full screen; with no photo (letter
            // badge) it still opens the chat. Long-press stays on the row.
            imgAvatar.setOnClickListener {
                val bytes = message.avatarJpeg
                if (bytes == null || bytes.isEmpty()) onItemClick(message)
                else showAvatarFullscreen(itemView.context, bytes)
            }
            imgAvatar.setOnLongClickListener { itemView.performLongClick() }

            // Unread rows sit on a pill of 20%-alpha accent, inset from the row edges; cleared once ReadStatePrefs marks it read.
            // The pill fills nearly the whole row and the content keeps the row's own 16dp padding inside it (an
            // InsetDrawable would otherwise replace that padding with its insets and squeeze the content to the edge).
            itemView.background = if (message.hasUnread) {
                val accent = com.google.android.material.color.MaterialColors.getColor(
                    itemView, com.google.android.material.R.attr.colorPrimary
                )
                pill(itemView, androidx.core.graphics.ColorUtils.setAlphaComponent(accent, (255 * 0.20f).toInt()))
            } else {
                null
            }
            keepRowPadding(itemView)

            itemView.setOnClickListener {
                onItemClick(message)
            }
            itemView.setOnLongClickListener {
                // Group rows have no realContactId, so the long-press menu is also allowed for isGroup rows (delete group for the founder).
                if (message.isGroup || message.realContactId.isNotEmpty()) {
                    onContactLongClick?.invoke(message, itemView)
                    true
                } else {
                    false
                }
            }
        }

        private fun formatTimestamp(timestamp: Long): String {
            val now = System.currentTimeMillis()
            val diff = now - timestamp
            val context = itemView.context
            return when {
                diff < 60000 -> context.getString(R.string.lbl_time_just_now)
                diff < 3600000 -> context.getString(R.string.lbl_time_minutes_ago, diff / 60000)
                diff < 86400000 -> context.getString(R.string.lbl_time_hours_ago, diff / 3600000)
                diff < 7 * 86400000L -> context.getString(R.string.lbl_time_days_ago, diff / 86400000)
                // Older chats show the absolute date instead of an ever-growing "N days ago".
                else -> android.text.format.DateUtils.formatDateTime(context, timestamp,
                    android.text.format.DateUtils.FORMAT_SHOW_DATE or android.text.format.DateUtils.FORMAT_SHOW_YEAR)
            }
        }
    }

    override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): ChatViewHolder {
        val view = LayoutInflater.from(parent.context)
            .inflate(R.layout.item_chat, parent, false)
        return ChatViewHolder(view)
    }

    override fun onBindViewHolder(holder: ChatViewHolder, position: Int) {
        holder.bind(getItem(position))
    }

    override fun onBindViewHolder(holder: ChatViewHolder, position: Int, payloads: MutableList<Any>) {
        if (payloads.contains(TIME_PAYLOAD)) holder.bindTime(getItem(position)) else super.onBindViewHolder(holder, position, payloads)
    }

    private val TIME_PAYLOAD = Any()
    private var labelsMinute = 0L

    /** Updates the time labels ("just now", "5 min ago") at most once a minute. Called on every list refresh. */
    fun refreshTimeLabels() {
        val minute = System.currentTimeMillis() / 60_000
        if (minute == labelsMinute) return
        labelsMinute = minute
        notifyItemRangeChanged(0, itemCount, TIME_PAYLOAD)
    }
}

/** Full-screen raw avatar JPEG in a plain Dialog — no temp file on disk
 *  (unlike AvatarUtil.openFullscreen, which needs a URI for MediaViewer).
 *  Shared with the inbox list (ChatsFragment), whose rows expand the same way. */
internal fun showAvatarFullscreen(context: Context, bytes: ByteArray) {
    // Decode off the main thread; show the dialog on Main once ready.
    val scope = (context as? androidx.lifecycle.LifecycleOwner)?.lifecycleScope
        ?: kotlinx.coroutines.CoroutineScope(kotlinx.coroutines.Dispatchers.Main)
    scope.launch(kotlinx.coroutines.Dispatchers.IO) {
        val bitmap = ImagePreview.decodeBytes(bytes, 2048) ?: return@launch
        kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.Main) {
            showAvatarFullscreenBitmap(context, bitmap)
        }
    }
}

private fun showAvatarFullscreenBitmap(context: Context, bitmap: android.graphics.Bitmap) {
    val dialog = Dialog(context, android.R.style.Theme_Black_NoTitleBar_Fullscreen)
    val image = ImageView(context).apply {
        setImageBitmap(bitmap)
        scaleType = ImageView.ScaleType.FIT_CENTER
        setOnClickListener { dialog.dismiss() }
    }
    dialog.setContentView(image, ViewGroup.LayoutParams(
        ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT
    ))
    // Bound to the screen: a recreate must not leak the window. A dismissed dialog lets go of the screen again.
    val lifecycle = (context as? androidx.lifecycle.LifecycleOwner)?.lifecycle
    val observer = object : androidx.lifecycle.DefaultLifecycleObserver {
        override fun onDestroy(owner: androidx.lifecycle.LifecycleOwner) { dialog.dismiss() }
    }
    lifecycle?.addObserver(observer)
    dialog.setOnDismissListener { lifecycle?.removeObserver(observer) }
    dialog.show()
}
