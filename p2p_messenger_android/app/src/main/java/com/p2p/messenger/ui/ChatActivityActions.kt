package com.p2p.messenger.ui

import com.p2p.messenger.util.safeSaveFileName
import androidx.appcompat.app.AlertDialog
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import android.content.ContentValues
import android.content.Intent
import android.content.pm.PackageManager
import android.content.res.ColorStateList
import android.graphics.Canvas
import android.graphics.drawable.Drawable
import android.media.MediaMetadataRetriever
import android.media.MediaPlayer
import android.media.MediaRecorder
import android.media.MediaScannerConnection
import android.media.PlaybackParams
import android.net.Uri
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.provider.OpenableColumns
import android.text.Editable
import android.text.TextWatcher
import android.view.Menu
import android.view.MenuItem
import android.view.MotionEvent
import android.view.View
import android.view.inputmethod.InputMethodManager
import android.widget.EditText
import android.widget.ImageButton
import android.widget.LinearLayout
import android.widget.ImageView
import android.widget.ProgressBar
import android.widget.TextView
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.ActionBar
import androidx.appcompat.app.AppCompatActivity
import androidx.appcompat.widget.SearchView
import androidx.core.content.ContextCompat
import androidx.core.content.FileProvider
import androidx.lifecycle.lifecycleScope
import androidx.recyclerview.widget.ItemTouchHelper
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.RecyclerView
import com.google.android.material.color.MaterialColors
import com.google.android.material.floatingactionbutton.FloatingActionButton
import com.p2p.messenger.P2PLib
import com.p2p.messenger.R
import com.p2p.messenger.service.P2PService
import com.p2p.messenger.util.AppLock
import com.p2p.messenger.util.AppRestarter
import com.p2p.messenger.util.AvatarUtil
import com.p2p.messenger.util.CapturedImage
import com.p2p.messenger.util.promptAttachmentCaption
import com.p2p.messenger.util.ReactionPicker
import com.p2p.messenger.util.ConnectionStatus
import com.p2p.messenger.util.ImagePreview
import com.p2p.messenger.util.KeyboardInsets
import com.p2p.messenger.util.NotificationHelper
import com.p2p.messenger.util.OutgoingMedia
import com.p2p.messenger.util.PlaybackSpeed
import com.p2p.messenger.util.PulsingStatusDot
import com.p2p.messenger.util.ReadStatePrefs
import com.p2p.messenger.util.ThemePrefs
import com.p2p.messenger.util.hexToBytes
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.UUID
import com.p2p.messenger.ui.ChatActivity.Companion.MAX_ATTACHMENT_SIZE
import com.p2p.messenger.ui.ChatActivity.Companion.PREVIEW_JPEG_QUALITY
import com.p2p.messenger.ui.ChatActivity.Companion.PREVIEW_MAX_DIMENSION
import com.p2p.messenger.ui.ChatActivity.Companion.RECORDING_CANCEL_SWIPE_DP
import com.p2p.messenger.ui.ChatActivity.Companion.RECORDING_MIN_DURATION_MS
import com.p2p.messenger.ui.ChatActivity.Companion.REPLY_HIGHLIGHT_DURATION_MS
import com.p2p.messenger.ui.ChatActivity.Companion.REPLY_PREVIEW_MAX_CHARS
import com.p2p.messenger.ui.ChatActivity.Companion.REPLY_SWIPE_MAX_DP
import com.p2p.messenger.ui.ChatActivity.Companion.TYPHOON_QUIET_WINDOW_MS
import com.p2p.messenger.ui.ChatActivity.Companion.TYPING_INDICATOR_TIMEOUT_MS

// ChatActivity: per-message actions (edit, delete, reactions, reply, copy, retry) and the contact info dialog.

/** Contact info plus this chat's local attachments (`StorageActivity`). */
internal fun ChatActivity.showContactInfoDialog() {
    val view = layoutInflater.inflate(R.layout.dialog_contact_info, null)
    val name = txtToolbarTitle.text.toString()
    view.findViewById<TextView>(R.id.txtContactName).text = name
    AvatarUtil.renderInto(view.findViewById(R.id.imgContactAvatarLarge), peerAvatar(), name)
    val dialog = MaterialAlertDialogBuilder(this)
        .setTitle(name)
        .setView(view)
        .setNegativeButton(android.R.string.ok, null)
        .create()
    view.findViewById<View>(R.id.btnContactFilesMedia).setOnClickListener {
        dialog.dismiss()
        startActivity(Intent(this, StorageActivity::class.java)
            .putExtra(StorageActivity.EXTRA_CHAT_KIND, "contact")
            .putExtra(StorageActivity.EXTRA_CHAT_ID, peerDeviceFingerprint)
            .putExtra(StorageActivity.EXTRA_CHAT_NAME, name))
    }
    // "Direct on same Wi-Fi" (per contact, core `set_contact_lan_direct`). Shown once the contact's identity is known.
    val lanSwitch = view.findViewById<com.google.android.material.switchmaterial.SwitchMaterial>(R.id.switchLanDirect)
    val lanDesc = view.findViewById<View>(R.id.txtLanDirectDesc)
    val fp = peerDeviceFingerprint
    lifecycleScope.launch(Dispatchers.IO) {
        val identityId = try {
            val contacts = JSONArray(P2PLib.listContacts())
            (0 until contacts.length()).map { contacts.getJSONObject(it) }
                .firstOrNull { !it.isNull("active_device_fingerprint") && it.optString("active_device_fingerprint") == fp }
                ?.optString("identity_id").orEmpty()
        } catch (e: Exception) { "" }
        if (identityId.isEmpty() || isSaved) return@launch
        val on = try { P2PLib.isContactLanDirect(identityId) } catch (e: Exception) { false }
        withContext(Dispatchers.Main) {
            lanSwitch.isChecked = on
            lanSwitch.visibility = View.VISIBLE
            lanDesc.visibility = View.VISIBLE
            lateinit var listener: android.widget.CompoundButton.OnCheckedChangeListener
            listener = android.widget.CompoundButton.OnCheckedChangeListener { button, checked ->
                lifecycleScope.launch(Dispatchers.IO) {
                    val result = try { P2PLib.setContactLanDirect(identityId, checked) } catch (e: Exception) { "Error: ${e.message}" }
                    if (result.startsWith("Error:")) withContext(Dispatchers.Main) {
                        // Revert without re-triggering, keep the dialog, say why.
                        button.setOnCheckedChangeListener(null)
                        button.isChecked = !checked
                        button.setOnCheckedChangeListener(listener)
                        android.widget.Toast.makeText(this@showContactInfoDialog, result.removePrefix("Error:").trim(), android.widget.Toast.LENGTH_LONG).show()
                    }
                }
            }
            lanSwitch.setOnCheckedChangeListener(listener)
        }
    }
    dialog.show()
}

// ---------------------------------------------------------------
// Edit / delete / copy / reply
// ---------------------------------------------------------------

internal fun ChatActivity.showEditDeleteDialog(item: SimpleChatAdapter.Item, bubble: android.view.View) {
    if (showScheduledMenu(adapter, item, bubble, { showEditMessageDialog(item) }) { copyMessageText(item) }) return
    val locked = Disappear.locked(item)
    val entries = mutableListOf<com.p2p.messenger.util.MessageMenu.Entry>()
    fun add(icon: Int, label: Int, action: () -> Unit) = entries.add(com.p2p.messenger.util.MessageMenu.Entry(icon, getString(label), action))
    // Our own message: Retry when sending failed, else who got it. Other people's messages: no edit, delete or delivery info
    // (the other side would reject an edit anyway; see Rust `message_owned_by_sender`).
    if (item.isMine) {
        // No Retry for attachment bubbles: retryFailedMessage resends TEXT, so a failed file
        // would go out as an empty text message instead of the file.
        if (item.status == SimpleChatAdapter.Status.ERROR && item.attachment == null) add(R.drawable.ic_tor_reconnect, R.string.action_retry_message) { retryFailedMessage(item) }
        if (!item.isDeleted && !isSaved) add(R.drawable.ic_status_pending, R.string.action_delivery_info) { showDeliveryInfo("", peerDeviceFingerprint, item) { retryFailedMessage(item) } }
    }
    // Saved messages have no reactions.
    if (!isSaved) add(R.drawable.ic_menu_react, R.string.action_react) { showReactionPicker(item, bubble) }
    if (item.isMine) {
        add(R.drawable.ic_menu_edit, R.string.action_edit_message) { showEditMessageDialog(item) }
        add(R.drawable.ic_menu_delete, R.string.action_delete_message) { confirmDeleteMessage(item) }
    }
    // A disappearing message: nothing that copies it out.
    if (!locked) add(R.drawable.ic_menu_copy, R.string.lbl_copy) { copyMessageText(item) }
    if (!locked && com.p2p.messenger.util.Forward.canForward(item)) add(R.drawable.ic_menu_forward, R.string.action_forward) { com.p2p.messenger.util.Forward.start(this, item) }
    if (!locked && !isSaved && com.p2p.messenger.util.Forward.canForward(item)) add(R.drawable.ic_bookmark, R.string.action_save_message) { com.p2p.messenger.util.Forward.save(this, item) }
    if (!locked) add(R.drawable.ic_menu_select, R.string.action_select) { selection.start(item) }
    adapter.setMenuMessage(item.messageId)
    com.p2p.messenger.util.MessageMenu.show(bubble, item.isMine, entries) { adapter.setMenuMessage(null) }
}

/**
 * Tapping the seen-by avatars lists who saw the message and when, newest first (1:1 and group).
 * Names come from this device's own contact list, as in `showReactionsDialog`.
 */
internal fun AppCompatActivity.showSeenByDialog(messageId: String) {
    lifecycleScope.launch(Dispatchers.IO) {
        val raw = try { P2PLib.listSeenBy(messageId) } catch (e: Exception) { "[]" }
        val names = HashMap<String, String>()
        try {
            val contacts = JSONArray(P2PLib.listContacts())
            for (i in 0 until contacts.length()) {
                val c = contacts.getJSONObject(i)
                names[c.optString("identity_id")] = c.optString("display_name")
            }
        } catch (e: Exception) {
            // Names fall back to the shortened id.
        }
        val rows = mutableListOf<String>()
        try {
            val array = JSONArray(raw)
            for (i in array.length() - 1 downTo 0) {
                val entry = array.getJSONObject(i)
                val identityId = entry.optString("identity_id")
                val who = names[identityId]?.takeIf { it.isNotBlank() } ?: identityId.take(8)
                val at = android.text.format.DateUtils.formatDateTime(
                    this@showSeenByDialog, entry.optLong("seen_at_ms"),
                    android.text.format.DateUtils.FORMAT_SHOW_DATE or android.text.format.DateUtils.FORMAT_SHOW_TIME
                )
                rows.add("$who   $at")
            }
        } catch (e: Exception) {
            // Malformed JSON: show an empty list instead of crashing.
        }
        withContext(Dispatchers.Main) {
            if (rows.isEmpty() || isFinishing) return@withContext
            MaterialAlertDialogBuilder(this@showSeenByDialog)
                .setTitle(R.string.title_seen_by)
                .setItems(rows.toTypedArray(), null)
                .setNegativeButton(android.R.string.ok, null)
                .show()
        }
    }
}

/**
 * Tapping the reaction pill opens a list of who reacted with what (WhatsApp style).
 *
 * The identities come from the network as `identity_id`. Names are resolved here, from this device's OWN contact list: the protocol carries no names,
 * since a sender could claim any name. An unknown identity is shown with its shortened id, and our own id shows as "You".
 */
internal fun ChatActivity.showReactionsDialog(item: SimpleChatAdapter.Item) {
    lifecycleScope.launch(Dispatchers.IO) {
        val raw = try { P2PLib.listReactions(item.messageId) } catch (e: Exception) { "[]" }
        val names = HashMap<String, String>()
        try {
            val contacts = JSONArray(P2PLib.listContacts())
            for (i in 0 until contacts.length()) {
                val c = contacts.getJSONObject(i)
                names[c.optString("identity_id")] = c.optString("display_name")
            }
        } catch (e: Exception) {
            // If the contact list cannot be read, names fall back to the shortened id.
        }
        val rows = mutableListOf<String>()
        var myRow = -1
        try {
            val array = JSONArray(raw)
            for (i in 0 until array.length()) {
                val entry = array.getJSONObject(i)
                val identityId = entry.optString("identity_id")
                val who = when {
                    // See Rust `list_reactions`: the 'is it me' decision is made in the core, which owns the identity.
                    entry.optBoolean("is_me", false) -> getString(R.string.lbl_you)
                    names[identityId]?.isNotBlank() == true -> names[identityId]!!
                    else -> identityId.take(8)
                }
                if (entry.optBoolean("is_me", false)) myRow = rows.size
                rows.add("${entry.optString("emoji")}   $who")
            }
        } catch (e: Exception) {
            // Malformed JSON: show an empty list instead of crashing.
        }
        withContext(Dispatchers.Main) {
            if (rows.isEmpty()) return@withContext
            MaterialAlertDialogBuilder(this@showReactionsDialog)
                .setTitle(R.string.title_reactions)
                .setItems(rows.toTypedArray()) { _, which ->
                    // Tapping my own row removes my reaction (empty emoji).
                    if (which != myRow) return@setItems
                    lifecycleScope.launch(Dispatchers.IO) {
                        val summary = try { P2PLib.reactToMessage(peerDeviceFingerprint, item.messageId, "") } catch (e: Exception) { "Error: ${e.message}" }
                        withContext(Dispatchers.Main) {
                            if (summary.startsWith("Error:")) {
                                Toast.makeText(this@showReactionsDialog, summary, Toast.LENGTH_SHORT).show()
                            } else {
                                adapter.applyReactions(item.messageId, summary)
                            }
                        }
                    }
                }
                .setNegativeButton(android.R.string.ok, null)
                .show()
        }
    }
}

/**
 * Sends a reaction. The JNI call can reach the network, so it runs OFF the main thread. The returned value is the message's CURRENT reaction summary
 * (see Rust `react_to_message`), written straight into the pill. Delivery to the other side is guaranteed by `needs_delivery_confirmation`,
 * so there is no need to wait here.
 */
/** [quickAnchor] set (double tap): the quick-reaction bar above that bubble, its "+" opens the full picker. */
internal fun ChatActivity.showReactionPicker(item: SimpleChatAdapter.Item, quickAnchor: View? = null) {
    val pick: (String) -> Unit = { emoji ->
        lifecycleScope.launch(Dispatchers.IO) {
            val summary = try {
                P2PLib.reactToMessage(peerDeviceFingerprint, item.messageId, emoji)
            } catch (e: Exception) {
                "Error: ${e.message}"
            }
            withContext(Dispatchers.Main) {
                if (summary.startsWith("Error:")) {
                    Toast.makeText(this@showReactionPicker, summary, Toast.LENGTH_SHORT).show()
                } else {
                    adapter.applyReactions(item.messageId, summary)
                }
            }
        }
    }
    if (quickAnchor != null) ReactionPicker.showQuick(quickAnchor, item.reactions.isNotBlank(), pick)
    else ReactionPicker.show(this, item.reactions.isNotBlank(), pick)
}

internal fun ChatActivity.copyMessageText(item: SimpleChatAdapter.Item) {
    com.p2p.messenger.util.copySensitive(this, "message", com.p2p.messenger.util.Quote.plain(com.p2p.messenger.util.Forward.strip(item.text)))
    Toast.makeText(this, R.string.lbl_copied, Toast.LENGTH_SHORT).show()
}

/** Swiping a bubble RIGHT starts a reply to that message. The swipe is limited to `REPLY_SWIPE_MAX_DP`, and the bubble settles back into place
 *  (it is not a real swipe-to-dismiss). */
internal fun ChatActivity.setupSwipeToReply() {
    val replyIcon: Drawable? = ContextCompat.getDrawable(this, R.drawable.ic_reply)
    val maxSwipePx = REPLY_SWIPE_MAX_DP * resources.displayMetrics.density
    val callback = object : ItemTouchHelper.SimpleCallback(0, ItemTouchHelper.RIGHT) {
        /**
         * The target is chosen by where the swipe STARTED, not where it ended. `onSwiped` gets `adapterPosition` at the moment the gesture ENDS.
         * If a new message arrives during the gesture (common in a live chat), every position shifts: that index now points to a DIFFERENT message,
         * and if the list was rebound meanwhile, `NO_POSITION` is returned and nothing is replied to. So the target is captured at the START as a stable
         * `messageId`, and the right message is replied to even if the index shifts.
         */
        override fun onSelectedChanged(viewHolder: RecyclerView.ViewHolder?, actionState: Int) {
            super.onSelectedChanged(viewHolder, actionState)
            if (actionState == ItemTouchHelper.ACTION_STATE_SWIPE && viewHolder != null) {
                @Suppress("DEPRECATION")
                val start = viewHolder.adapterPosition
                swipeStartMessageId = localMessages.getOrNull(start)?.messageId
            }
        }

        override fun onMove(
            rv: RecyclerView,
            viewHolder: RecyclerView.ViewHolder,
            target: RecyclerView.ViewHolder
        ): Boolean = false

        // The bubble stops at `maxSwipePx`: a release past 75 % of that distance replies. The threshold is a fraction of the row width.
        override fun getSwipeThreshold(viewHolder: RecyclerView.ViewHolder): Float =
            (0.75f * maxSwipePx / viewHolder.itemView.width.coerceAtLeast(1)).coerceIn(0.05f, 1f)

        override fun onChildDraw(
            c: Canvas,
            recyclerView: RecyclerView,
            viewHolder: RecyclerView.ViewHolder,
            dX: Float,
            dY: Float,
            actionState: Int,
            isCurrentlyActive: Boolean
        ) {
            val clampedDx = dX.coerceIn(0f, maxSwipePx)
            if (actionState == ItemTouchHelper.ACTION_STATE_SWIPE) {
                val itemView = viewHolder.itemView
                val progress = (clampedDx / maxSwipePx).coerceIn(0f, 1f)
                if (replyIcon != null && progress > 0f) {
                    val iconSize = (24 * resources.displayMetrics.density).toInt()
                    val top = itemView.top + (itemView.height - iconSize) / 2
                    val left = itemView.left + (12 * resources.displayMetrics.density).toInt()
                    replyIcon.setBounds(left, top, left + iconSize, top + iconSize)
                    replyIcon.alpha = (progress * 255).toInt()
                    replyIcon.draw(c)
                }
            }
            super.onChildDraw(c, recyclerView, viewHolder, clampedDx, dY, actionState, isCurrentlyActive)
        }

        override fun onSwiped(viewHolder: RecyclerView.ViewHolder, direction: Int) {
            val position = viewHolder.adapterPosition
            // Settle the bubble back into place. This is not a swipe-to-delete.
            // With change animations off (see `supportsChangeAnimations`), `notifyItemChanged` rebinds the SAME view. ItemTouchHelper keeps that view as swiped
            // and keeps drawing it offset on every frame. Detaching and re-attaching the helper clears that state and resets the offset.
            recycler.post {
                swipeHelper.attachToRecyclerView(null)
                swipeHelper.attachToRecyclerView(recycler)
            }
            if (position != RecyclerView.NO_POSITION) adapter.notifyItemChanged(position)
            // See `onSelectedChanged`: the target is the message the gesture STARTED on.
            val startedOn = swipeStartMessageId
            swipeStartMessageId = null
            val item = startedOn?.let { id -> localMessages.firstOrNull { it.messageId == id } }
            if (item != null && !item.isDeleted) startReply(item)
        }
    }
    swipeHelper = ItemTouchHelper(callback)
    swipeHelper.attachToRecyclerView(recycler)
}

internal fun ChatActivity.startReply(item: SimpleChatAdapter.Item) {
    // A quote copies the text into a message that does not disappear.
    if (Disappear.locked(item)) return
    com.p2p.messenger.util.Quote.insert(findViewById(R.id.edtMessage), item.messageId, replyPreviewFor(item))
}

/** Attachment bubbles have no text, so the file name is shown. */
internal fun ChatActivity.replyPreviewFor(item: SimpleChatAdapter.Item): String {
    val attachment = item.attachment
    return if (attachment != null) {
        getString(R.string.lbl_attachment_reply_preview, attachment.fileName)
    } else {
        com.p2p.messenger.util.Quote.ownText(com.p2p.messenger.util.Forward.strip(item.text)).takeWholeChars(REPLY_PREVIEW_MAX_CHARS)
    }
}

/** Tapping the quote box scrolls to the replied message and highlights it briefly. If the target is not loaded yet (older history), it warns. */
internal fun ChatActivity.scrollToMessage(targetMessageId: String, jumpIfMissing: Boolean = true) {
    val position = localMessages.indexOfFirst { it.messageId == targetMessageId }
    if (position < 0) {
        // Not in the loaded page: load the page around it, like a search jump (ChatJump.kt).
        if (jumpIfMissing) jumpToMessage(targetMessageId)
        return
    }
    recycler.scrollToPosition(position)
    adapter.setHighlighted(targetMessageId)
    replyHighlightHandler.removeCallbacksAndMessages(null)
    replyHighlightHandler.postDelayed({ adapter.setHighlighted(null) }, REPLY_HIGHLIGHT_DURATION_MS)
}

/** Resends a FAILED message in the SAME bubble. It does not create a second bubble (see SimpleChatAdapter.retryMessage). */
internal fun ChatActivity.retryFailedMessage(item: SimpleChatAdapter.Item) {
    // Attachment bubbles carry no text to resend (and there is no resend-by-file-id path):
    // never send an empty text message for one. The menu hides Retry for them; this is the guard.
    if (item.attachment != null) return
    val peer = peerDeviceFingerprint
    lifecycleScope.launch {
        val result = withContext(Dispatchers.IO) {
            try {
                P2PLib.sendMessage(peer, item.text, item.replyToMessageId, item.replyToPreview, item.expireSecs.toLong())
            } catch (e: Throwable) {
                "Error: ${e.message}"
            }
        }
        // The chat was rebound to another peer meanwhile: this adapter holds that chat now.
        if (peerDeviceFingerprint != peer) return@launch
        if (result.startsWith("Error:")) {
            Toast.makeText(this@retryFailedMessage, R.string.error_send_failed, Toast.LENGTH_SHORT).show()
            adapter.applyStatus(item.messageId, SimpleChatAdapter.Status.ERROR)
            return@launch
        }
        val (newMessageId, status) = try {
            val obj = JSONObject(result)
            obj.optString("message_id") to parseStatus(obj.optString("status"))
        } catch (e: Exception) {
            item.messageId to SimpleChatAdapter.Status.ERROR
        }
        adapter.retryMessage(item.messageId, newMessageId, status)
    }
}

/** Editing happens in place, inside the message's own bubble. A scheduled
 *  (not yet due, hidden) bubble cannot be edited in place, so it keeps the dialog. */
internal fun ChatActivity.showEditMessageDialog(item: SimpleChatAdapter.Item) {
    if (adapter.scheduledAt(item) != null || item.attachment != null) {
        showEditMessageDialogLegacy(item)
        return
    }
    adapter.onEditCommit = { edited, rawText ->
        // An edit keeps the "Forwarded" label.
        val newText = rawText.let { if (com.p2p.messenger.util.Forward.isForwarded(edited.text)) com.p2p.messenger.util.Forward.mark(it) else it }
        val peer = peerDeviceFingerprint
        lifecycleScope.launch {
            val result = withContext(Dispatchers.IO) {
                try { P2PLib.editMessage(peer, edited.messageId, newText) } catch (e: Throwable) { "Error: ${e.message}" }
            }
            if (peerDeviceFingerprint != peer) return@launch
            if (result.startsWith("Error:")) {
                Toast.makeText(this@showEditMessageDialog, R.string.error_edit_failed, Toast.LENGTH_SHORT).show()
                if (adapter.currentEditingMessageId == edited.messageId) adapter.cancelEditInline()
            } else {
                adapter.applyEdit(edited.messageId, newText)
            }
        }
    }
    adapter.startEditInline(item)
}

internal fun ChatActivity.showEditMessageDialogLegacy(item: SimpleChatAdapter.Item) {
    val input = EditText(this)
    com.p2p.messenger.util.Quote.attach(input)
    input.setText(com.p2p.messenger.util.Forward.strip(item.text))
    input.hint = getString(R.string.lbl_edit_message_hint)
    MaterialAlertDialogBuilder(this)
        .setTitle(R.string.action_edit_message)
        .setView(input)
        .setPositiveButton(R.string.action_edit_message) { _, _ ->
            if (input.text.isBlank()) return@setPositiveButton
            // An edit keeps the "Forwarded" label.
            val newText = input.text.toString().let { if (com.p2p.messenger.util.Forward.isForwarded(item.text)) com.p2p.messenger.util.Forward.mark(it) else it }
            val peer = peerDeviceFingerprint
            lifecycleScope.launch {
                val result = withContext(Dispatchers.IO) {
                    try { P2PLib.editMessage(peer, item.messageId, newText) } catch (e: Throwable) { "Error: ${e.message}" }
                }
                // Rebound to another peer meanwhile: this adapter holds that chat now.
                if (peerDeviceFingerprint != peer) return@launch
                if (result.startsWith("Error:")) {
                    Toast.makeText(this@showEditMessageDialogLegacy, R.string.error_edit_failed, Toast.LENGTH_SHORT).show()
                } else {
                    adapter.applyEdit(item.messageId, newText)
                }
            }
        }
        .setNegativeButton(android.R.string.cancel, null)
        .show()
}

internal fun ChatActivity.confirmDeleteMessage(item: SimpleChatAdapter.Item) {
    MaterialAlertDialogBuilder(this)
        .setMessage(R.string.confirm_delete_message)
        .setPositiveButton(R.string.action_delete_message) { _, _ ->
            val peer = peerDeviceFingerprint
            lifecycleScope.launch {
                val result = withContext(Dispatchers.IO) {
                    try { P2PLib.deleteMessage(peer, item.messageId) } catch (e: Throwable) { "Error: ${e.message}" }
                }
                if (peerDeviceFingerprint != peer) return@launch
                if (result.startsWith("Error:")) {
                    Toast.makeText(this@confirmDeleteMessage, R.string.error_delete_failed, Toast.LENGTH_SHORT).show()
                } else {
                    adapter.applyDelete(item.messageId)
                }
            }
        }
        .setNegativeButton(android.R.string.cancel, null)
        .show()
}
