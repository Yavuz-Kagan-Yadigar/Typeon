package com.p2p.messenger

import androidx.appcompat.app.AlertDialog
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import android.content.Intent
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.EditText
import android.widget.ImageView
import android.widget.SeekBar
import android.widget.TextView
import android.widget.Toast
import androidx.fragment.app.Fragment
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.RecyclerView
import com.google.android.material.floatingactionbutton.FloatingActionButton
import com.p2p.messenger.ui.ChatActivity
import com.p2p.messenger.ui.ChatAdapter
import com.p2p.messenger.ui.GroupChatActivity
import com.p2p.messenger.util.ChatListPrefs
import com.p2p.messenger.util.PinnedChatsPrefs
import com.p2p.messenger.util.ReadStatePrefs
import com.p2p.messenger.util.hexToBytes
import org.json.JSONArray
import org.json.JSONObject

/**
 * One list of known contacts and groups. A tap opens the matching chat screen. It uses a real
 * `ListAdapter` with `DiffUtil` (see ChatAdapter) and refreshes on events. The chat with the newest
 * message or attachment is at the top, for contacts and groups together on one timeline (see `refreshList`).
 * With node mode off, the "last message" field stays empty for contacts, because no message history is
 * stored then. The same limit applies to groups (see `archive_group_message`).
 *
 * Groups are listed and created here (see `btnCreateGroup`).
 */
class ChatsFragment : Fragment() {

    companion object {
        /** Delay before the list refreshes after an event. A burst of events causes one refresh. */
        private const val EVENT_REFRESH_DEBOUNCE_MS = 1000L

        /** Events that never change a chat or contact list row (progress, typing, ticks, calls). */
        private val QUIET_EVENTS = setOf(
            "typing", "file_progress", "noop", "ack", "status", "whiteboard", "call", "group_call_offer",
            "address_announce", "stickers_changed",
        )

        /** True for an event the lists can ignore; also used by ContactsFragment. */
        internal fun isQuietEvent(json: String): Boolean =
            try { org.json.JSONObject(json).optString("type") in QUIET_EVENTS } catch (e: Exception) { false }
    }

    /** Set by `ChatListDrawer`: true while the drawer that hosts this list is closed. The list is then rebuilt
     *  only when the drawer opens, not on every event of the open chat. */
    var inClosedDrawer: () -> Boolean = { false }
    private var staleWhileClosed = false

    fun onDrawerOpened() {
        if (staleWhileClosed && isResumed) {
            staleWhileClosed = false
            refreshList()
        }
    }

    /**
     * This fragment can live in two places: the MainActivity tab (full screen, this callback stays `null`),
     * and the left drawer of ChatActivity / GroupChatActivity (see the DrawerLayout in activity_chat.xml).
     * Inside the drawer, tapping a chat starts a NEW ChatActivity / GroupChatActivity (see `openGroupChat` and the
     * DM branch below). The host (see ChatActivity.setupChatListDrawer) sets this callback to `{ finish() }`, so
     * the open chat is not stacked under another one. The MainActivity tab does not set it.
     */
    var onChatOpenedFromDrawer: (() -> Unit)? = null

    private lateinit var adapter: ChatAdapter
    private lateinit var noContactsText: View
    /** The most recently loaded FULL list (contacts and groups). */
    private var allChatItems: List<ChatAdapter.ChatMessage> = emptyList()
    /** Archived view (local only, see ChatListPrefs): false = active chats, true = archived. */
    private var showArchivedOnly = false
    private var pillInboxView: View? = null
    private var pillInboxLabel: TextView? = null
    private var pillInboxIcon: ImageView? = null
    private var pillArchivedView: View? = null
    private var pillArchivedLabel: TextView? = null
    private var pillArchivedIcon: ImageView? = null
    private var inboxPulse: android.animation.ValueAnimator? = null

    /** The core returns an error as an "Error: ..." string. The text shown to the user comes from resources,
     *  not a fixed English string. */
    private fun errorText(result: String): String =
        com.p2p.messenger.util.coreErrorText(requireContext(), result)
    private val refreshHandler = Handler(Looper.getMainLooper())
    /**
     * The list is NOT fully rebuilt on a timer. A full rebuild re-reads every contact and group, the last
     * message previews and the attachments: O(chats x attachments) work under the core lock (see the `refreshList` note).
     *
     * The list is refreshed by EVENTS: on return to the screen and when the service reports an event
     * (message, read state, pairing, group update, ...).
     */
    /** A refresh is queued (`Handler.hasCallbacks` is API 29, minSdk is 26). */
    @Volatile private var eventRefreshQueued = false
    private val eventRefreshRunnable = Runnable {
        eventRefreshQueued = false
        if (inClosedDrawer()) staleWhileClosed = true else refreshList()
    }
    private val eventListener: (String) -> Unit = listener@{ msg ->
        if (isQuietEvent(msg)) return@listener
        // Events arrive one by one. A burst of 50 messages would otherwise cause 50 rebuilds, so if a refresh
        // is already pending, a new one is not added.
        if (!eventRefreshQueued) {
            eventRefreshQueued = true
            refreshHandler.postDelayed(eventRefreshRunnable, EVENT_REFRESH_DEBOUNCE_MS)
        }
    }
    /** Spinner while the service leaves power save and re-verifies its links ("syncing" in `ownConnectionStatus`).
     *  It refreshes the list when done. It polls off the main thread (the JNI call takes the core lock) and stops
     *  by itself once the core reports it is in sync. */
    /** Consecutive "syncing" polls in the current run: the poll backs off and stops instead of
     *  hammering the core lock every 400 ms forever while Tor bootstrap is stuck. */
    @Volatile private var syncPolls = 0
    private val syncRunnable = object : Runnable {
        override fun run() {
            runOnWorker {
                val syncing = try {
                    org.json.JSONObject(P2PLib.ownConnectionStatus()).optBoolean("syncing", false)
                } catch (e: Exception) { false }
                refreshHandler.post {
                    val spinner = view?.findViewById<View>(R.id.progressSync) ?: return@post
                    if (!syncing) {
                        syncPolls = 0
                        if (spinner.visibility == View.VISIBLE) refreshList()
                        spinner.visibility = View.GONE
                        return@post
                    }
                    spinner.visibility = View.VISIBLE
                    if (!isResumed) return@post
                    syncPolls++
                    // Back off: 400 ms for the first polls, then 2 s; give up after ~90 polls
                    // (the spinner would otherwise spin and poll for as long as the tab is open).
                    if (syncPolls >= 90) {
                        syncPolls = 0
                        spinner.visibility = View.GONE
                        refreshList()
                        return@post
                    }
                    refreshHandler.postDelayed(this, if (syncPolls < 10) 400L else 2000L)
                }
            }
        }
    }

    override fun onCreateView(inflater: LayoutInflater, container: ViewGroup?, savedInstanceState: Bundle?): View? {
        val view = inflater.inflate(R.layout.fragment_chats, container, false)

        val recycler = view.findViewById<RecyclerView>(R.id.recyclerChats)
        noContactsText = view.findViewById(R.id.txtNoContacts)
        pillInboxView = view.findViewById(R.id.pillInbox)
        pillInboxLabel = view.findViewById(R.id.txtPillInbox)
        pillInboxIcon = view.findViewById(R.id.imgPillInbox)
        pillArchivedView = view.findViewById(R.id.btnArchivedChats)
        pillArchivedLabel = view.findViewById(R.id.txtPillArchived)
        pillArchivedIcon = view.findViewById(R.id.imgPillArchived)
        pillInboxView?.setOnClickListener { showInboxDialog(); refreshPillCounts() }
        view.findViewById<View>(R.id.pillSearch).setOnClickListener { openMessageSearch("") }
        pillArchivedView?.setOnClickListener {
            if (!showArchivedOnly && allChatItems.none { ChatListPrefs.isArchived(requireContext(), chatKeyFor(it)) }) {
                Toast.makeText(requireContext(), R.string.feature_no_archived_chats, Toast.LENGTH_SHORT).show()
                return@setOnClickListener
            }
            showArchivedOnly = !showArchivedOnly
            applyFilter()
        }
        // Initial pill styling (surface colour) until the first counts land.
        pillInboxView?.let { stylePill(it, pillInboxLabel, pillInboxIcon, R.string.feature_inbox, 0) }
        pillArchivedView?.let { applyPillBackground(it, pillArchivedIcon, false); pillArchivedLabel?.setTextColor(com.google.android.material.color.MaterialColors.getColor(it, com.google.android.material.R.attr.colorOnPrimaryContainer)) }
        view.findViewById<View>(R.id.pillSearch).let {
            applyPillBackground(it, view.findViewById(R.id.imgPillSearch), false)
            view.findViewById<TextView>(R.id.txtPillSearch).setTextColor(com.google.android.material.color.MaterialColors.getColor(it, com.google.android.material.R.attr.colorOnPrimaryContainer))
        }
        recycler.layoutManager = LinearLayoutManager(requireContext())

        adapter = ChatAdapter { message ->
            // Opening a chat clears a user mark-as-unread (local only, see ChatListPrefs).
            ChatListPrefs.clearUnreadMarked(requireContext(), chatKeyFor(message))
            when {
                message.isGroup -> openGroupChat(message)
                message.contactId.isNotEmpty() -> {
                    val intent = Intent(requireContext(), ChatActivity::class.java)
                    intent.putExtra(ChatActivity.EXTRA_PEER_DEVICE_FINGERPRINT, message.contactId)
                    intent.putExtra(ChatActivity.EXTRA_PEER_DISPLAY_NAME, message.displayName)
                    startActivity(com.p2p.messenger.util.ShareIntake.attachTo(intent))
                    onChatOpenedFromDrawer?.invoke()
                }
            }
        }
        adapter.onContactLongClick = { message, row -> showChatLongPressMenu(message, row) }
        recycler.adapter = adapter
        // Muted (bell-off) icon next to the chat name: item_chat.xml has no slot for
        // it, so an ImageView is added to each row in code (see updateMuteIcon).
        recycler.addOnChildAttachStateChangeListener(object : RecyclerView.OnChildAttachStateChangeListener {
            override fun onChildViewAttachedToWindow(child: View) { updateMuteIcon(recycler, child) }
            override fun onChildViewDetachedFromWindow(child: View) {}
        })

        view.findViewById<FloatingActionButton>(R.id.btnCreateGroup).setOnClickListener {
            showCreateGroupDialog()
        }

        refreshList()
        return view
    }

    private fun openMessageSearch(query: String) {
        startActivity(Intent(requireContext(), com.p2p.messenger.ui.MessageSearchActivity::class.java)
            .putExtra(com.p2p.messenger.ui.MessageSearchActivity.EXTRA_QUERY, query))
    }

    // --- Inbox pill (message requests + share approvals merged) ---

    /** Same hue as [color] but much less saturated: a muted Material tone. */
    private fun mutedColor(color: Int): Int {
        val hsv = FloatArray(3)
        android.graphics.Color.colorToHSV(color, hsv)
        hsv[1] *= 0.45f
        return android.graphics.Color.HSVToColor(android.graphics.Color.alpha(color), hsv)
    }

    private fun applyPillBackground(view: View, icon: ImageView?, accent: Boolean) {
        val density = resources.displayMetrics.density
        // The pulsing (count > 0) pill keeps the bright accent; the steady
        // pills take a muted, less saturated tone of the container colour.
        val colorAttr = if (accent) com.google.android.material.R.attr.colorPrimary else com.google.android.material.R.attr.colorPrimaryContainer
        val base = com.google.android.material.color.MaterialColors.getColor(view, colorAttr)
        val color = if (accent) base else mutedColor(base)
        view.background = android.graphics.drawable.GradientDrawable().apply {
            cornerRadius = 20 * density
            setColor(color)
        }
        // The pill's icon (inbox/archive/search SVGs) follows the text colour.
        val iconColor = com.google.android.material.color.MaterialColors.getColor(
            view, if (accent) com.google.android.material.R.attr.colorOnPrimary else com.google.android.material.R.attr.colorOnPrimaryContainer
        )
        icon?.imageTintList = android.content.res.ColorStateList.valueOf(iconColor)
    }

    private fun stylePill(container: View, label: TextView?, icon: ImageView?, labelRes: Int, count: Int) {
        label?.text = if (count > 0) {
            getString(R.string.feature_inbox_count, getString(labelRes), count)
        } else getString(labelRes)
        if (count > 0) {
            applyPillBackground(container, icon, true)
            label?.setTextColor(com.google.android.material.color.MaterialColors.getColor(container, com.google.android.material.R.attr.colorOnPrimary))
            if (inboxPulse?.isRunning != true) {
                val animator = android.animation.ValueAnimator.ofFloat(1.0f, 0.45f, 1.0f).apply {
                    duration = 1200L
                    repeatMode = android.animation.ValueAnimator.RESTART
                    repeatCount = android.animation.ValueAnimator.INFINITE
                    addUpdateListener { container.alpha = it.animatedValue as Float }
                }
                inboxPulse = animator
                animator.start()
            }
        } else {
            inboxPulse?.cancel(); inboxPulse = null
            container.alpha = 1.0f
            applyPillBackground(container, icon, false)
            label?.setTextColor(com.google.android.material.color.MaterialColors.getColor(container, com.google.android.material.R.attr.colorOnPrimaryContainer))
        }
    }

    private fun refreshPillCounts() {
        offMain({
            val inbox = try { P2PLib.messageRequestCount() } catch (e: Throwable) { 0 }.coerceAtLeast(0)
            val share = try { P2PLib.introductionIncomingCount() } catch (e: Throwable) { 0 }.coerceAtLeast(0)
            val introReq = try { P2PLib.introductionRequestCount() } catch (e: Throwable) { 0 }.coerceAtLeast(0)
            // Share approvals + introduction requests merge into the Inbox pill: one combined count.
            inbox + share + introReq
        }) { total ->
            if (total == 0) {
                context?.let { com.p2p.messenger.util.NotificationHelper.clearMessageRequestNotification(it) }
            }
            pillInboxView?.let { stylePill(it, pillInboxLabel, pillInboxIcon, R.string.feature_inbox, total) }
        }
    }

    private fun updateArchivedPill() {
        val view = pillArchivedView ?: return
        val ctx = context ?: return
        val count = allChatItems.count { it.contactId != ChatActivity.SAVED_CHAT && ChatListPrefs.isArchived(ctx, chatKeyFor(it)) }
        pillArchivedLabel?.text = when {
            showArchivedOnly -> getString(R.string.feature_hide_archived)
            count > 0 -> getString(R.string.feature_archived_count, getString(R.string.feature_archived_chats), count)
            else -> getString(R.string.feature_archived_chats)
        }
        applyPillBackground(view, pillArchivedIcon, false)
        pillArchivedLabel?.setTextColor(com.google.android.material.color.MaterialColors.getColor(view, com.google.android.material.R.attr.colorOnPrimaryContainer))
    }

    // --- Inbox list: share approvals on top, then message requests. Each row
    //     carries its action buttons directly (no tap-to-detail popup); a
    //     button tap asks for confirmation first. The row avatar expands to
    //     fullscreen on tap, like a chat-list avatar. ---

    /** One inbox row: avatar (tap expands), name, optional subline, action buttons. */
    private fun inboxRow(
        ctx: android.content.Context,
        avatarHex: String?,
        name: String,
        subline: String?,
        buttons: List<Pair<Int, () -> Unit>>
    ): View {
        val density = resources.displayMetrics.density
        fun dp(v: Int) = (v * density).toInt()
        val avatarBytes = avatarHex?.takeIf { it.isNotEmpty() }?.let { try { hexToBytes(it) } catch (e: Throwable) { null } }
        val avatar = ImageView(ctx).apply {
            layoutParams = android.widget.LinearLayout.LayoutParams(dp(48), dp(48)).apply {
                marginEnd = dp(12)
            }
            contentDescription = name
            com.p2p.messenger.util.AvatarUtil.renderInto(this, avatarBytes, name)
            // Photo tap expands fullscreen (chat-list behaviour); a letter
            // badge has no photo to expand.
            setOnClickListener {
                if (avatarBytes != null && avatarBytes.isNotEmpty()) {
                    com.p2p.messenger.ui.showAvatarFullscreen(ctx, avatarBytes)
                }
            }
        }
        val texts = android.widget.LinearLayout(ctx).apply {
            orientation = android.widget.LinearLayout.VERTICAL
            layoutParams = android.widget.LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
        }
        texts.addView(TextView(ctx).apply {
            text = name
            textSize = 16f
            typeface = android.graphics.Typeface.create("sans-serif", android.graphics.Typeface.BOLD)
        })
        if (!subline.isNullOrEmpty()) {
            texts.addView(TextView(ctx).apply {
                text = subline
                textSize = 13f
                alpha = 0.7f
                setPadding(0, dp(2), 0, 0)
            })
        }
        val top = android.widget.LinearLayout(ctx).apply {
            orientation = android.widget.LinearLayout.HORIZONTAL
            gravity = android.view.Gravity.CENTER_VERTICAL
        }
        top.addView(avatar)
        top.addView(texts)
        val buttonRow = android.widget.LinearLayout(ctx).apply {
            orientation = android.widget.LinearLayout.HORIZONTAL
            gravity = android.view.Gravity.END
            setPadding(0, dp(8), 0, 0)
        }
        for ((labelRes, action) in buttons) {
            buttonRow.addView(
                com.google.android.material.button.MaterialButton(ctx, null, com.google.android.material.R.attr.materialButtonOutlinedStyle).apply {
                    text = getString(labelRes)
                    textSize = 13f
                    isAllCaps = false
                    layoutParams = android.widget.LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT
                    ).apply { marginStart = dp(8) }
                    setOnClickListener { action() }
                }
            )
        }
        return android.widget.LinearLayout(ctx).apply {
            orientation = android.widget.LinearLayout.VERTICAL
            setPadding(dp(16), dp(10), dp(16), dp(10))
            addView(top)
            addView(buttonRow)
        }
    }

    private fun inboxSectionHeader(ctx: android.content.Context, labelRes: Int): TextView {
        val density = resources.displayMetrics.density
        return TextView(ctx).apply {
            text = getString(labelRes)
            textSize = 13f
            alpha = 0.7f
            typeface = android.graphics.Typeface.create("sans-serif", android.graphics.Typeface.BOLD)
            setPadding((16 * density).toInt(), (14 * density).toInt(), (16 * density).toInt(), (2 * density).toInt())
        }
    }

    /** Confirmation popup for one inbox action, then the action off the main
     *  thread; [after] rebuilds the inbox list in place. */
    private fun confirmInboxAction(message: String, positiveRes: Int, action: () -> Boolean, after: () -> Unit, row: View? = null) {
        MaterialAlertDialogBuilder(requireContext())
            .setMessage(message)
            .setPositiveButton(positiveRes) { _, _ ->
                offMain({ try { action() } catch (e: Throwable) { false } }) { ok ->
                    if (!ok) {
                        if (isAdded) Toast.makeText(requireContext(), R.string.feature_action_failed, Toast.LENGTH_LONG).show()
                    } else {
                        refreshList()
                        refreshPillCounts()
                        // Fade the handled row out, then rebuild without it.
                        if (row != null) {
                            row.animate().alpha(0f).setDuration(250)
                                .withEndAction { after() }.start()
                        } else {
                            after()
                        }
                    }
                }
            }
            .setNegativeButton(android.R.string.cancel, null)
            .show()
    }

    private fun inboxAvatarHex(obj: JSONObject): String? =
        if (obj.isNull("avatar_hex")) null else obj.optString("avatar_hex").ifEmpty { null }

    private fun showInboxDialog() {
        val ctx = requireContext()
        val density = resources.displayMetrics.density
        val container = android.widget.LinearLayout(ctx).apply {
            orientation = android.widget.LinearLayout.VERTICAL
        }
        val scroll = android.widget.ScrollView(ctx).apply {
            layoutParams = ViewGroup.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)
            addView(container)
        }
        val dialog = MaterialAlertDialogBuilder(ctx)
            .setTitle(R.string.feature_inbox)
            .setView(scroll)
            .setNegativeButton(android.R.string.cancel, null)
            .create()
        var inboxRebuildGen = 0
        fun rebuild() {
            val gen = ++inboxRebuildGen
            container.removeAllViews()
            container.addView(TextView(ctx).apply {
                text = "…"
                setPadding((16 * density).toInt(), (16 * density).toInt(), (16 * density).toInt(), (16 * density).toInt())
            })
            offMain({
                val shareJson = try { P2PLib.listIntroductionIncoming() } catch (e: Throwable) { "" }
                val requestJson = try { P2PLib.listMessageRequests() } catch (e: Throwable) { "" }
                val contactsJson = try { P2PLib.listContacts() } catch (e: Throwable) { "" }
                val outgoingJson = try { P2PLib.listIntroductionOutgoing() } catch (e: Throwable) { "" }
                val introRequestJson = try { P2PLib.listIntroductionRequests() } catch (e: Throwable) { "" }
                listOf(shareJson, requestJson, contactsJson, outgoingJson, introRequestJson)
            }) { parts ->
                val shareJson = parts[0]
                val requestJson = parts[1]
                val contactsJson = parts[2]
                val outgoingJson = parts[3]
                val introRequestJson = parts[4]
                if (gen != inboxRebuildGen) return@offMain
                if (!isAdded || view == null) return@offMain
                container.removeAllViews()
                val shareArr = try { JSONArray(shareJson) } catch (e: Exception) { JSONArray() }
                val shareRows = (0 until shareArr.length()).mapNotNull { shareArr.optJSONObject(it) }
                    .filter { it.optString("intro_id").isNotEmpty() }
                val requestArr = try { JSONArray(requestJson) } catch (e: Exception) { JSONArray() }
                val requestRows = (0 until requestArr.length()).mapNotNull { requestArr.optJSONObject(it) }
                    .filter { it.optString("identity_id").isNotEmpty() }
                val outgoingArr = try { JSONArray(outgoingJson) } catch (e: Exception) { JSONArray() }
                val outgoingRows = (0 until outgoingArr.length()).mapNotNull { outgoingArr.optJSONObject(it) }
                    .filter { it.optString("intro_id").isNotEmpty() }
                val introRequestArr = try { JSONArray(introRequestJson) } catch (e: Exception) { JSONArray() }
                val introRequestRows = (0 until introRequestArr.length()).mapNotNull { introRequestArr.optJSONObject(it) }
                    .filter { it.optString("intro_id").isNotEmpty() }
                if (shareRows.isEmpty() && requestRows.isEmpty() && outgoingRows.isEmpty() && introRequestRows.isEmpty()) {
                    // The inbox always opens, even when there is nothing in it.
                    container.addView(TextView(ctx).apply {
                        text = getString(R.string.feature_message_requests_none)
                        setPadding((16 * density).toInt(), (16 * density).toInt(), (16 * density).toInt(), (16 * density).toInt())
                    })
                    return@offMain
                }
                // Introducer names for the share subline (identity -> display name).
                val contactsArr = try { JSONArray(contactsJson) } catch (e: Exception) { JSONArray() }
                val introducerNames = (0 until contactsArr.length()).mapNotNull { contactsArr.optJSONObject(it) }
                    .associate { it.optString("identity_id") to it.optString("display_name") }
                // Share approvals sit on top of the merged list (see pill counts).
                if (shareRows.isNotEmpty()) {
                    container.addView(inboxSectionHeader(ctx, R.string.feature_share_approvals))
                    for (obj in shareRows) {
                        val introId = obj.optString("intro_id")
                        val name = com.p2p.messenger.util.ContactNames.cleanPeerName(obj.optString("c_name"))
                            .ifEmpty { obj.optString("c_identity_id").take(8) }
                        val introducerId = obj.optString("introducer_identity_id")
                        val introducerName = introducerNames[introducerId]
                            ?.let { com.p2p.messenger.util.ContactNames.cleanPeerName(it) }
                            ?.ifEmpty { null }
                            ?: introducerId.take(8)
                        val subline = getString(R.string.feature_inbox_introduced_by, introducerName)
                        var rowRef: View? = null
                        val rowView = inboxRow(ctx, inboxAvatarHex(obj), name, subline, listOf(
                            R.string.feature_request_accept to {
                                confirmInboxAction(getString(R.string.feature_inbox_confirm_accept, name), R.string.feature_request_accept, {
                                    try { P2PLib.acceptIntroductionIncoming(introId) } catch (e: Throwable) { false }
                                }, { rebuild() }, rowRef)
                            },
                            R.string.feature_introduction_decline to {
                                confirmInboxAction(getString(R.string.feature_inbox_confirm_decline, name), R.string.feature_introduction_decline, {
                                    try { P2PLib.declineIntroductionIncoming(introId) } catch (e: Throwable) { false }
                                }, { rebuild() }, rowRef)
                            }
                        ))
                        rowRef = rowView
                        container.addView(rowView)
                    }
                }
                // C-side consent requests: A asked us (C) to consent to meet B; we decide here.
                if (introRequestRows.isNotEmpty()) {
                    container.addView(inboxSectionHeader(ctx, R.string.feature_introduction_requests))
                    for (obj in introRequestRows) {
                        val introId = obj.optString("intro_id")
                        val name = com.p2p.messenger.util.ContactNames.cleanPeerName(obj.optString("b_name"))
                            .ifEmpty { obj.optString("b_identity_id").take(8) }
                        val fromId = obj.optString("from_identity_id")
                        val subline = introducerNames[fromId]
                            ?.let { com.p2p.messenger.util.ContactNames.cleanPeerName(it) }
                            ?.ifEmpty { null }
                            ?: fromId.take(8).ifEmpty { null }
                        var rowRef: View? = null
                        val rowView = inboxRow(ctx, inboxAvatarHex(obj), name, subline, listOf(
                            R.string.feature_request_accept to {
                                confirmInboxAction(getString(R.string.feature_inbox_confirm_accept, name), R.string.feature_request_accept, {
                                    try { P2PLib.acceptIntroduction(introId) } catch (e: Throwable) { false }
                                }, { rebuild() }, rowRef)
                            },
                            R.string.feature_introduction_decline to {
                                confirmInboxAction(getString(R.string.feature_inbox_confirm_decline, name), R.string.feature_introduction_decline, {
                                    try { P2PLib.declineIntroduction(introId) } catch (e: Throwable) { false }
                                }, { rebuild() }, rowRef)
                            }
                        ))
                        rowRef = rowView
                        container.addView(rowView)
                    }
                }
                if (requestRows.isNotEmpty()) {
                    container.addView(inboxSectionHeader(ctx, R.string.feature_message_requests))
                    for (obj in requestRows) {
                        val identityId = obj.optString("identity_id")
                        val name = com.p2p.messenger.util.ContactNames.cleanPeerName(obj.optString("display_name"))
                            .ifEmpty { com.p2p.messenger.util.ContactNames.cleanPeerName(obj.optString("name")) }
                            .ifEmpty { identityId.take(8) }
                        val preview = obj.optString("first_message_preview").takeIf {
                            it.isNotEmpty() && !it.equals("null", ignoreCase = true)
                        }
                        var rowRef: View? = null
                        val rowView = inboxRow(ctx, inboxAvatarHex(obj), name, preview, listOf(
                            R.string.feature_request_accept to {
                                confirmInboxAction(getString(R.string.feature_inbox_confirm_accept, name), R.string.feature_request_accept, {
                                    try { P2PLib.acceptMessageRequest(identityId) } catch (e: Throwable) { false }
                                }, { rebuild() }, rowRef)
                            },
                            R.string.feature_request_ignore to {
                                confirmInboxAction(getString(R.string.feature_inbox_confirm_ignore, name), R.string.feature_request_ignore, {
                                    try { P2PLib.ignoreMessageRequest(identityId) } catch (e: Throwable) { false }
                                }, { rebuild() }, rowRef)
                            },
                            R.string.action_block to {
                                confirmInboxAction(getString(R.string.feature_inbox_confirm_block, name), R.string.action_block, {
                                    try { P2PLib.blockMessageRequest(identityId) } catch (e: Throwable) { false }
                                }, { rebuild() }, rowRef)
                            }
                        ))
                        rowRef = rowView
                        container.addView(rowView)
                    }
                }
                // Introductions we sent (A side): informational only, no actions.
                if (outgoingRows.isNotEmpty()) {
                    container.addView(inboxSectionHeader(ctx, R.string.feature_introductions_sent))
                    for (obj in outgoingRows) {
                        val name = if (obj.optBoolean("declined")) getString(R.string.feature_introduction_declined)
                            else com.p2p.messenger.util.ContactNames.cleanPeerName(obj.optString("b_name"))
                                .ifEmpty { obj.optString("b_identity_id").take(8) }
                        val cId = obj.optString("c_identity_id")
                        val subline = introducerNames[cId]
                            ?.let { com.p2p.messenger.util.ContactNames.cleanPeerName(it) }
                            ?.ifEmpty { null }
                            ?: cId.take(8).ifEmpty { null }
                        container.addView(inboxRow(ctx, inboxAvatarHex(obj), name, subline, emptyList()))
                    }
                }
            }
        }
        rebuild()
        dialog.show()
    }

    // --- Mute slider + list-row muted icon ---

    private fun showMuteSliderDialog(muteKey: String) {
        val ctx = requireContext()
        val density = resources.displayMetrics.density
        val labelRes = intArrayOf(
            R.string.feature_mute_1h, R.string.feature_mute_6h, R.string.feature_mute_1d,
            R.string.feature_mute_1week, R.string.feature_mute_forever,
        )
        val durationsMs = longArrayOf(3_600_000L, 21_600_000L, 86_400_000L, 604_800_000L, Long.MAX_VALUE)
        val body = android.widget.LinearLayout(ctx).apply {
            orientation = android.widget.LinearLayout.VERTICAL
            setPadding((16 * density).toInt(), (8 * density).toInt(), (16 * density).toInt(), 0)
        }
        val selectedLabel = TextView(ctx).apply {
            textSize = 16f
            gravity = android.view.Gravity.CENTER_HORIZONTAL
            text = getString(labelRes[0])
        }
        val seekBar = SeekBar(ctx).apply { max = labelRes.size - 1; progress = 0 }
        val stopsRow = android.widget.LinearLayout(ctx).apply { orientation = android.widget.LinearLayout.HORIZONTAL }
        for (res in labelRes) {
            stopsRow.addView(TextView(ctx).apply {
                layoutParams = android.widget.LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
                gravity = android.view.Gravity.CENTER_HORIZONTAL
                textSize = 9f
                text = getString(res)
            })
        }
        seekBar.setOnSeekBarChangeListener(object : SeekBar.OnSeekBarChangeListener {
            override fun onProgressChanged(sb: SeekBar?, progress: Int, fromUser: Boolean) {
                selectedLabel.text = getString(labelRes[progress.coerceIn(labelRes.indices)])
            }
            override fun onStartTrackingTouch(sb: SeekBar?) {}
            override fun onStopTrackingTouch(sb: SeekBar?) {}
        })
        body.addView(selectedLabel)
        body.addView(seekBar)
        body.addView(stopsRow)
        MaterialAlertDialogBuilder(ctx)
            .setTitle(R.string.feature_mute)
            .setView(body)
            .setPositiveButton(android.R.string.ok) { _, _ ->
                val idx = seekBar.progress.coerceIn(labelRes.indices)
                val untilMs = if (durationsMs[idx] == Long.MAX_VALUE) Long.MAX_VALUE else System.currentTimeMillis() + durationsMs[idx]
                ChatListPrefs.setMuteUntil(ctx, muteKey, untilMs)
                Toast.makeText(ctx, R.string.feature_muted, Toast.LENGTH_SHORT).show()
                refreshList()
            }
            .setNegativeButton(android.R.string.cancel, null)
            .show()
    }

    private fun updateMuteIcon(recycler: RecyclerView, child: View) {
        if (!isAdded) return
        val pos = recycler.getChildAdapterPosition(child)
        if (pos == RecyclerView.NO_POSITION) return
        val item = adapter.currentList.getOrNull(pos) ?: return
        val parent = child as? ViewGroup ?: return
        var icon = parent.findViewWithTag<ImageView>("mute_bell_off")
        if (icon == null) {
            icon = ImageView(child.context).apply {
                tag = "mute_bell_off"
                setImageResource(android.R.drawable.ic_lock_silent_mode_off)
                contentDescription = getString(R.string.feature_muted)
                val size = (18 * resources.displayMetrics.density).toInt()
                layoutParams = androidx.constraintlayout.widget.ConstraintLayout.LayoutParams(size, size).apply {
                    startToEnd = R.id.txtContactName
                    topToTop = R.id.txtContactName
                    bottomToBottom = R.id.txtContactName
                    marginStart = (6 * resources.displayMetrics.density).toInt()
                }
            }
            parent.addView(icon)
        }
        val muted = ChatListPrefs.isMuted(child.context, chatKeyFor(item))
        icon.visibility = if (muted) View.VISIBLE else View.GONE
        icon.contentDescription = getString(R.string.feature_muted)
    }

    private fun refreshVisibleMuteIcons(recycler: RecyclerView) {
        for (i in 0 until recycler.childCount) updateMuteIcon(recycler, recycler.getChildAt(i))
    }

    private fun openGroupChat(message: ChatAdapter.ChatMessage) {
        val intent = Intent(requireContext(), GroupChatActivity::class.java)
        intent.putExtra(GroupChatActivity.EXTRA_GROUP_ID, message.contactId)
        intent.putExtra(GroupChatActivity.EXTRA_GROUP_NAME, message.displayName)
        startActivity(com.p2p.messenger.util.ShareIntake.attachTo(intent))
        onChatOpenedFromDrawer?.invoke()
    }

    private fun togglePin(message: ChatAdapter.ChatMessage) {
        val key = chatKeyFor(message)
        PinnedChatsPrefs.setPinned(requireContext(), key, !message.isPinned)
        refreshList()
    }

    /** Local chat-list key (pin, archive, unread mark, mute; see ChatListPrefs): the contact's identity id, so a
     *  revoked or re-paired device keeps them; "group:<id>" for groups; the chat id for Saved messages. */
    private fun chatKeyFor(message: ChatAdapter.ChatMessage): String =
        if (message.isGroup) "group:${message.contactId}" else message.identityId.ifEmpty { message.contactId }

    private fun toggleArchive(message: ChatAdapter.ChatMessage) {
        val key = chatKeyFor(message)
        ChatListPrefs.setArchived(requireContext(), key, !ChatListPrefs.isArchived(requireContext(), key))
        refreshList()
    }

    private fun toggleMarkUnread(message: ChatAdapter.ChatMessage) {
        val key = chatKeyFor(message)
        ChatListPrefs.setUnreadMarked(requireContext(), key, !ChatListPrefs.isUnreadMarked(requireContext(), key))
        refreshList()
    }

    /** Local callsign prompt (`{username}-{sign}`, ChatListPrefs, this device only),
     *  the Contacts-tab nickname dialog pattern. Empty clears the callsign. */
    private fun showCallsignDialog(message: ChatAdapter.ChatMessage) {
        val identityId = message.identityId
        if (identityId.isEmpty()) return
        val ctx = requireContext()
        val current = com.p2p.messenger.util.ChatListPrefs.callsign(ctx, identityId) ?: ""
        val input = EditText(ctx).apply {
            hint = getString(R.string.feature_callsign_hint)
            setText(current)
            setSingleLine(true)
            setSelection(text.length)
        }
        MaterialAlertDialogBuilder(ctx)
            .setTitle(R.string.feature_callsign)
            .setMessage(message.displayName)
            .setView(input)
            .setPositiveButton(android.R.string.ok) { _, _ ->
                com.p2p.messenger.util.ChatListPrefs.setCallsign(ctx, identityId, input.text.toString())
                Toast.makeText(ctx, R.string.feature_callsign_saved, Toast.LENGTH_SHORT).show()
                refreshList()
            }
            .setNegativeButton(android.R.string.cancel, null)
            .show()
    }

    /**
     * Two separate options, agreed with the user: "clear chat history" (soft, one confirmation, the contact stays
     * paired) and "delete contact" (hard, TWO confirmations, everything including the pairing is deleted). ONLY for
     * contacts. Groups have no `realContactId` (see ChatAdapter), so this menu is never shown for them. Both contact
     * and group rows also get pin / unpin for the chat (see `togglePin`).
     */
    private fun showChatLongPressMenu(message: ChatAdapter.ChatMessage, row: android.view.View) {
        // Saved messages: no contact to delete, revoke or pin (same as the desktop list).
        if (message.contactId == ChatActivity.SAVED_CHAT) return
        // A JNI call that takes the core lock: off the main thread.
        offMain({ isRootDevice() }) { root -> if (row.isAttachedToWindow) showChatLongPressMenu(message, root, row) }
    }

    /** `root`: leaving a group, deleting it and revoking a contact device are offered on the primary device only
     *  (the core refuses them on a linked device). */
    private fun showChatLongPressMenu(message: ChatAdapter.ChatMessage, root: Boolean, row: android.view.View) {
        val entries = mutableListOf<com.p2p.messenger.util.MessageMenu.Entry>()
        fun add(icon: Int, label: Int, action: () -> Unit) = entries.add(com.p2p.messenger.util.MessageMenu.Entry(icon, getString(label), action))
        add(R.drawable.ic_menu_pin, if (message.isPinned) R.string.action_unpin_chat else R.string.action_pin_chat) { togglePin(message) }
        // Local callsign (`{username}-{sign}`), contacts only: groups have no identity to label.
        if (!message.isGroup && message.identityId.isNotEmpty()) {
            add(R.drawable.ic_menu_edit, R.string.feature_callsign) { showCallsignDialog(message) }
        }
        // Local only (not synced), like pinning: see ChatListPrefs.
        val key = chatKeyFor(message)
        add(R.drawable.ic_menu_unread,
            if (ChatListPrefs.isUnreadMarked(requireContext(), key)) R.string.feature_mark_read else R.string.feature_mark_unread) { toggleMarkUnread(message) }
        add(R.drawable.ic_menu_archive,
            if (ChatListPrefs.isArchived(requireContext(), key)) R.string.feature_unarchive_chat else R.string.feature_archive_chat) { toggleArchive(message) }
        // Per-chat mute (local only, see ChatListPrefs.setMuteUntil). The key matches
        // NotificationHelper.muteKey: 1:1 = identity id, group = "group:<id>".
        // One entry: if already muted it unmutes directly; otherwise it opens the duration slider.
        val muteKey = chatKeyFor(message)
        if (muteKey.isNotEmpty()) {
            if (ChatListPrefs.isMuted(requireContext(), muteKey)) {
                add(R.drawable.ic_menu_unread, R.string.feature_mute_unmute_chat) {
                    ChatListPrefs.clearMute(requireContext(), muteKey)
                    refreshList()
                }
            } else {
                add(R.drawable.ic_menu_unread, R.string.feature_mute) { showMuteSliderDialog(muteKey) }
            }
        }
        // Group rows do not get the DM options (clear history, revoke device, delete contact), which make no sense
        // for a group. The founder sees "Delete group for everyone". Other members see "Leave group"
        // (see Rust `leave_group`: the founder cannot leave, only delete for everyone).
        if (message.isGroup) {
            add(R.drawable.ic_menu_clear, R.string.action_clear_chat_history) { confirmClearChatHistory(message, message.contactId) }
            if (root) {
                if (message.isGroupFounder) add(R.drawable.ic_menu_delete, R.string.action_delete_group) { confirmDeleteGroup(message) }
                else add(R.drawable.ic_menu_leave, R.string.action_leave_group) { confirmLeaveGroup(message) }
            }
        } else {
            add(R.drawable.ic_menu_clear, R.string.action_clear_chat_history) { confirmClearChatHistory(message) }
            if (root) add(R.drawable.ic_menu_block, R.string.action_revoke_device) { confirmRevokeDevice(message) }
            add(R.drawable.ic_menu_delete, R.string.action_delete_contact) { confirmDeleteContactStep1(message) }
        }
        // A card at the row, like a message's long-press menu.
        // The row shows as selected while the menu is open: its pill in the selected fill.
        val oldBackground = row.background
        val surface = com.google.android.material.color.MaterialColors.getColor(row, com.google.android.material.R.attr.colorSurface)
        row.background = com.p2p.messenger.ui.ChatAdapter.pill(row, com.p2p.messenger.util.MessageMenu.selectedColor(row, surface))
        com.p2p.messenger.ui.ChatAdapter.keepRowPadding(row)
        com.p2p.messenger.util.MessageMenu.show(row, false, entries) {
            row.background = oldBackground
            com.p2p.messenger.ui.ChatAdapter.keepRowPadding(row)
        }
    }

    /** The founder deletes the group for ALL members (a signed `GroupChange::Delete` goes to everyone). This cannot
     *  be undone, so it asks for confirmation (see Rust `delete_group`). */
    private fun confirmDeleteGroup(message: ChatAdapter.ChatMessage) {
        MaterialAlertDialogBuilder(requireContext())
            .setMessage(R.string.confirm_delete_group)
            .setPositiveButton(R.string.action_delete_group) { _, _ ->
                offMain({
                    try { P2PLib.deleteGroup(message.contactId) } catch (e: Exception) { "Error: ${e.message}" }
                }) { result ->
                    if (result.startsWith("Error:")) {
                        Toast.makeText(requireContext(), errorText(result), Toast.LENGTH_LONG).show()
                    } else {
                        com.p2p.messenger.util.ReadStatePrefs.forget(requireContext(), "group:${message.contactId}", "group:${message.contactId}")
                        ChatListPrefs.forget(requireContext(), "group:${message.contactId}")
                        Toast.makeText(requireContext(), R.string.msg_group_deleted, Toast.LENGTH_SHORT).show()
                        refreshList()
                    }
                }
            }
            .setNegativeButton(android.R.string.cancel, null)
            .show()
    }

    /** A member who is NOT the founder leaves the group by their own choice (see Rust `leave_group`). This cannot be
     *  undone (rejoining needs a new invitation), so it asks for confirmation. */
    private fun confirmLeaveGroup(message: ChatAdapter.ChatMessage) {
        MaterialAlertDialogBuilder(requireContext())
            .setMessage(R.string.confirm_leave_group)
            .setPositiveButton(R.string.action_leave_group) { _, _ ->
                offMain({
                    try { P2PLib.leaveGroup(message.contactId) } catch (e: Exception) { "Error: ${e.message}" }
                }) { result ->
                    if (result.startsWith("Error:")) {
                        Toast.makeText(requireContext(), errorText(result), Toast.LENGTH_LONG).show()
                    } else {
                        com.p2p.messenger.util.ReadStatePrefs.forget(requireContext(), "group:${message.contactId}", "group:${message.contactId}")
                        ChatListPrefs.forget(requireContext(), "group:${message.contactId}")
                        Toast.makeText(requireContext(), R.string.msg_left_group, Toast.LENGTH_SHORT).show()
                        refreshList()
                    }
                }
            }
            .setNegativeButton(android.R.string.cancel, null)
            .show()
    }

    /** See the file header. It does NOT delete the contact or the history. It revokes only this ONE device
     *  (see Rust revoke_contact_device). One confirmation is enough: it is less destructive than clearing history
     *  (history is kept), and less destructive than deleting the contact (no re-pairing needed, only that device is blocked). */
    private fun confirmRevokeDevice(message: ChatAdapter.ChatMessage) {
        if (message.contactId.isEmpty()) return
        MaterialAlertDialogBuilder(requireContext())
            .setMessage(R.string.confirm_revoke_device)
            .setPositiveButton(R.string.action_revoke_device) { _, _ ->
                offMain({
                    try { P2PLib.revokeContactDevice(message.realContactId, message.contactId) }
                    catch (e: Exception) { "Error: ${e.message}" }
                }) { result ->
                    if (result.startsWith("Error:")) {
                        Toast.makeText(requireContext(), errorText(result), Toast.LENGTH_SHORT).show()
                    } else {
                        Toast.makeText(requireContext(), R.string.msg_device_revoked, Toast.LENGTH_SHORT).show()
                        refreshList()
                    }
                }
            }
            .setNegativeButton(android.R.string.cancel, null)
            .show()
    }

    private fun confirmClearChatHistory(message: ChatAdapter.ChatMessage, chatId: String = message.realContactId) {
        MaterialAlertDialogBuilder(requireContext())
            .setMessage(R.string.confirm_clear_chat_history)
            .setPositiveButton(R.string.action_clear_chat_history) { _, _ ->
                offMain({
                    try { P2PLib.clearChatHistory(chatId) }
                    catch (e: Exception) { "Error: ${e.message}" }
                }) { result ->
                    if (result.startsWith("Error:")) {
                        Toast.makeText(requireContext(), errorText(result), Toast.LENGTH_SHORT).show()
                    } else {
                        Toast.makeText(requireContext(), R.string.msg_chat_history_cleared, Toast.LENGTH_SHORT).show()
                        ChatListPrefs.clearUnreadMarked(requireContext(), chatKeyFor(message))
                        // Same forget as delete/leave: a cleared group must not keep a stale read marker.
                        if (message.isGroup) {
                            com.p2p.messenger.util.ReadStatePrefs.forget(requireContext(), "group:${message.contactId}", "group:${message.contactId}")
                        }
                        refreshList()
                    }
                }
            }
            .setNegativeButton(android.R.string.cancel, null)
            .show()
    }

    /** First confirmation. See the file header: because this action is HARD (the pairing and everything else is
     *  deleted), a second confirmation is asked. */
    private fun confirmDeleteContactStep1(message: ChatAdapter.ChatMessage) {
        MaterialAlertDialogBuilder(requireContext())
            .setMessage(R.string.confirm_delete_contact_step1)
            .setPositiveButton(R.string.action_delete_contact) { _, _ -> confirmDeleteContactStep2(message) }
            .setNegativeButton(android.R.string.cancel, null)
            .show()
    }

    private fun confirmDeleteContactStep2(message: ChatAdapter.ChatMessage) {
        MaterialAlertDialogBuilder(requireContext())
            .setMessage(R.string.confirm_delete_contact_step2)
            .setPositiveButton(R.string.action_delete_contact) { _, _ ->
                offMain({
                    try { P2PLib.deleteContact(message.realContactId) }
                    catch (e: Exception) { "Error: ${e.message}" }
                }) { result ->
                    if (result.startsWith("Error:")) {
                        Toast.makeText(requireContext(), errorText(result), Toast.LENGTH_SHORT).show()
                    } else {
                        com.p2p.messenger.util.ReadStatePrefs.forget(requireContext(), chatKeyFor(message), message.contactId, "contact:${message.realContactId}")
                        ChatListPrefs.forget(requireContext(), chatKeyFor(message))
                        Toast.makeText(requireContext(), R.string.msg_contact_deleted, Toast.LENGTH_SHORT).show()
                        refreshList()
                    }
                }
            }
            .setNegativeButton(android.R.string.cancel, null)
            .show()
    }

    /** The group creation dialog. */
    private fun showCreateGroupDialog() {
        val input = EditText(requireContext())
        input.hint = getString(R.string.lbl_new_group_name_hint)
        MaterialAlertDialogBuilder(requireContext())
            .setTitle(R.string.action_create_group)
            .setView(input)
            .setPositiveButton(R.string.action_create_group) { _, _ ->
                val name = input.text.toString().trim()
                if (name.isBlank()) return@setPositiveButton
                offMain({ P2PLib.createGroup(name) }) { groupId ->
                    if (groupId.startsWith("Error:")) {
                        Toast.makeText(requireContext(), errorText(groupId), Toast.LENGTH_LONG).show()
                    } else {
                        refreshList()
                        showAddMembersDialog(groupId)
                    }
                }
            }
            .setNegativeButton(android.R.string.cancel, null)
            .show()
    }

    /** Adds group members from the contact list in a multi-select (see section 5.4). The founder creates the
     *  invitation, and each invited member receives a GroupUpdate over their existing or new 1:1 connection. */
    private fun showAddMembersDialog(groupId: String) {
        // `listContacts` carries every contact's avatar as hex, so it is not called on the main thread.
        offMain({
            try { P2PLib.listContacts() } catch (e: Exception) { "[]" }
        }) { contactsJson ->
            val array = try {
                JSONArray(contactsJson)
            } catch (e: Exception) {
                JSONArray()
            }
            if (array.length() == 0) {
                Toast.makeText(requireContext(), R.string.msg_no_contacts_to_add, Toast.LENGTH_LONG).show()
            } else {
                val names = (0 until array.length()).map {
                    array.getJSONObject(it).optString("display_name", getString(R.string.lbl_unknown))
                }.toTypedArray()
                val identityIds = (0 until array.length()).map { array.getJSONObject(it).optString("identity_id") }
                val checked = BooleanArray(names.size)

                MaterialAlertDialogBuilder(requireContext())
                    .setTitle(R.string.lbl_add_member_to_group)
                    .setMultiChoiceItems(names, checked) { _, which, isChecked -> checked[which] = isChecked }
                    .setPositiveButton(R.string.lbl_add_member_to_group) { _, _ ->
                        offMain({
                            identityIds.indices.filter { checked[it] }
                                .map { it to P2PLib.inviteToGroup(groupId, identityIds[it]) }.filter { it.second != "OK" }
                        }) { failed ->
                            for ((i, r) in failed) {
                                Toast.makeText(requireContext(), "${names[i]}: ${errorText(r)}", Toast.LENGTH_SHORT).show()
                            }
                            refreshList()
                        }
                    }
                    .setNegativeButton(android.R.string.cancel, null)
                    .show()
            }
        }
    }

    override fun onResume() {
        super.onResume()
        // The list refreshes on return to the screen and when an event arrives from the service
        // (no full rebuild every 5 seconds, see `eventListener`).
        if (inClosedDrawer()) staleWhileClosed = true else refreshList()
        refreshPillCounts()
        com.p2p.messenger.service.P2PService.addMessageListener(eventListener)
        // 300 ms: the service leaves power save on the same resume.
        refreshHandler.postDelayed(syncRunnable, 300)
    }

    override fun onPause() {
        super.onPause()
        com.p2p.messenger.service.P2PService.removeMessageListener(eventListener)
        refreshHandler.removeCallbacks(eventRefreshRunnable)
        eventRefreshQueued = false
        refreshHandler.removeCallbacks(syncRunnable)
    }

    /** When the view is destroyed, the avatar bytes are released too. `allChatItems` held the FULL avatar of every
     *  contact and group (100-250 KB each), and it stayed in memory while the list was open in another tab. */
    override fun onDestroyView() {
        super.onDestroyView()
        inboxPulse?.cancel(); inboxPulse = null
        pillInboxView = null; pillInboxLabel = null; pillInboxIcon = null
        pillArchivedView = null; pillArchivedLabel = null; pillArchivedIcon = null
        refreshHandler.removeCallbacksAndMessages(null)
        allChatItems = emptyList()
        if (::adapter.isInitialized) adapter.submitList(emptyList())
    }

    override fun onDestroy() {
        super.onDestroy()
        // The worker is a live non-daemon thread, so it is shut down with the fragment.
        worker.shutdownNow()
    }

    /** JNI calls that take the core lock run off the main thread. [done] runs on the main thread while the
     *  fragment is still attached. */
    private val worker = java.util.concurrent.Executors.newSingleThreadExecutor()

    /** Runs [work] on the worker thread. The executor is shut down in `onDestroy`, so a late callback cannot crash the app. */
    private fun runOnWorker(work: () -> Unit) {
        try {
            worker.execute(work)
        } catch (e: java.util.concurrent.RejectedExecutionException) {
        // The fragment is gone, so there is no screen left to show the result on.
        }
    }

    private fun <T> offMain(work: () -> T, done: (T) -> Unit) {
        runOnWorker {
            // A detached fragment throws from getString, so the result is dropped.
            val result = try { work() } catch (e: Exception) {
                com.p2p.messenger.util.Log.w("ChatsFragment", "background call failed", e)
                // Do not drop the failure silently: tell the user (e.g. a delete that threw).
                refreshHandler.post {
                    if (isAdded && view != null) {
                        Toast.makeText(requireContext(), R.string.feature_action_failed, Toast.LENGTH_LONG).show()
                    }
                }
                return@runOnWorker
            }
            refreshHandler.post { if (isAdded && view != null) done(result) }
        }
    }

    @Volatile private var refreshing = false
    /** A refresh requested while one is running (after a delete, a pin, and so on) runs once more, because the running
     *  one may have read the old state. */
    @Volatile private var refreshAgain = false

    /** Rebuilds the whole list. It runs one history query and reads the whole attachment list per chat, under the core
     *  lock. On the main thread that caused stutter and an ANR behind a long poll turn. It runs when the screen comes
     *  back and when the service reports an event, NOT every 5 seconds (the cost this list had in every open chat and in
     *  every chat screen's drawer). */
    private fun refreshList() {
        if (refreshing) { refreshAgain = true; return }
        val ctx = context?.applicationContext ?: return
        refreshing = true
        runOnWorker {
            val result = try { buildChatItems(ctx) } catch (e: Exception) {
                // Keep the previous list (the null result is dropped below) instead of showing an empty one.
                com.p2p.messenger.util.Log.w("ChatsFragment", "chat list build failed, keeping previous list", e)
                null
            }
            refreshHandler.post {
                refreshing = false
                if (refreshAgain) { refreshAgain = false; refreshList() }
                if (result == null || !isAdded || view == null) return@post
                // The Saved messages row is always there: it does not count as a chat.
                noContactsText.visibility = if (result.size <= 1) View.VISIBLE else View.GONE
                allChatItems = result
                applyFilter()
                refreshPillCounts()
            }
        }
    }

    private fun buildChatItems(ctx: android.content.Context): List<ChatAdapter.ChatMessage> {
        val contacts = loadContacts(ctx)
        val groups = loadGroups()
        val previews = try { JSONObject(P2PLib.chatListPreviews()) } catch (e: Exception) { null }
        val drafts = try { JSONObject(P2PLib.listDrafts()) } catch (e: Exception) { null }
        fun draftOf(chatId: String) = drafts?.optJSONObject(chatId)?.optString("text")
            ?.let { com.p2p.messenger.util.Quote.plain(it).replace('\n', ' ').trim() }?.ifEmpty { null }

        val duplicateNames = com.p2p.messenger.util.ContactNames.duplicates(contacts.map { it.displayName })
        val contactItems = contacts.map { contact ->
            val fingerprint = contact.activeDeviceFingerprint ?: ""
            // The last row is a TEXT message or an ATTACHMENT. Whichever is newer is shown. Attachments are stored in the
            // `files` table, not in `messages`, so they are queried separately.
            val lastMessage = if (fingerprint.isNotEmpty()) previewOf(previews?.optJSONObject("contacts")?.optJSONObject(contact.identityId)) else null
            ChatAdapter.ChatMessage(
                contactId = fingerprint,
                // Local callsign (`{username}-{sign}`), this device only (ChatListPrefs).
                displayName = com.p2p.messenger.util.ContactNames.withCallsign(
                    com.p2p.messenger.util.ContactNames.label(contact.displayName, contact.identityId, duplicateNames),
                    com.p2p.messenger.util.ChatListPrefs.callsign(ctx, contact.identityId)
                ),
                identityId = contact.identityId,
                lastMessage = lastMessage?.text ?: "",
                timestamp = lastMessage?.timestamp ?: 0L,
                hasUnread = (lastMessage != null &&
                    lastMessage.timestamp > ReadStatePrefs.lastReadAtForContact(ctx, contact.contactId, fingerprint)) ||
                    // A user mark-as-unread overrides the read state (local only, see ChatListPrefs).
                    ChatListPrefs.isUnreadMarked(ctx, contact.identityId),
                // Keyed on the identity id (not the device fingerprint, which changes if the contact's device is
                // revoked or re-paired), so a pin survives that.
                isPinned = PinnedChatsPrefs.isPinned(ctx, contact.identityId),
                realContactId = contact.contactId,
                avatarJpeg = contact.avatarHex?.let { hexToBytes(it) },
                draft = if (fingerprint.isNotEmpty()) draftOf(fingerprint) else null
            )
        }
        val groupItems = groups.map { group ->
            // Groups get the same real last message and attachment preview as 1:1 contacts. The list needs a real
            // timestamp to sort by newest message. A fixed "N members" text never changes and carries no information.
            val lastMessage = previewOf(previews?.optJSONObject("groups")?.optJSONObject(group.groupId))
            ChatAdapter.ChatMessage(
                contactId = group.groupId,
                displayName = group.name,
                lastMessage = lastMessage?.text
                    ?: resources.getQuantityString(R.plurals.lbl_member_count, group.memberCount, group.memberCount),
                timestamp = lastMessage?.timestamp ?: 0L,
                hasUnread = (lastMessage != null &&
                    lastMessage.timestamp > ReadStatePrefs.lastReadAt(ctx, "group:${group.groupId}")) ||
                    ChatListPrefs.isUnreadMarked(ctx, "group:${group.groupId}"),
                isPinned = PinnedChatsPrefs.isPinned(ctx, "group:${group.groupId}"),
                avatarJpeg = group.avatarHex?.let { hexToBytes(it) },
                isGroup = true,
                isGroupFounder = group.isFounder,
                draft = draftOf(group.groupId)
            )
        }
        // The chat list is ordered by the newest message sent or received, for contacts and groups together on one
        // timeline. A chat with no messages (timestamp = 0) sinks to the BOTTOM, as the descending sort does
        // naturally. Pinned chats (there can be several) stay ABOVE this order, and among themselves are ordered by
        // newest message too.
        // "Saved messages" (notes to self, core chat "saved") always heads the list.
        val savedPreview = previewOf(previews?.optJSONObject(ChatActivity.SAVED_CHAT))
        val savedItem = ChatAdapter.ChatMessage(
            contactId = ChatActivity.SAVED_CHAT,
            displayName = ctx.getString(R.string.saved_messages),
            lastMessage = savedPreview?.text ?: "",
            timestamp = savedPreview?.timestamp ?: 0L,
            draft = draftOf(ChatActivity.SAVED_CHAT)
        )
        return listOf(savedItem) + (contactItems + groupItems)
            .sortedWith(compareByDescending<ChatAdapter.ChatMessage> { it.isPinned }.thenByDescending { it.timestamp })
    }

    /** Filters by archived state only (the in-list search bar was removed; the header
     *  search icon opens MessageSearchActivity). "Saved messages" is never archived. */
    private fun applyFilter() {
        val ctx = context ?: return
        val filtered = allChatItems.filter { item ->
            if (item.contactId == ChatActivity.SAVED_CHAT) !showArchivedOnly
            else ChatListPrefs.isArchived(ctx, chatKeyFor(item)) == showArchivedOnly
        }
        updateArchivedPill()
        adapter.submitList(filtered) {
            adapter.refreshTimeLabels()
            view?.findViewById<RecyclerView>(R.id.recyclerChats)?.let { refreshVisibleMuteIcons(it) }
        }
    }

    private data class ContactRow(
        val contactId: String,
        val displayName: String,
        val identityId: String,
        val activeDeviceFingerprint: String?,
        val avatarHex: String?
    )
    private data class GroupRow(val groupId: String, val name: String, val memberCount: Int, val avatarHex: String?, val isFounder: Boolean)
    private data class LastMessagePreview(val text: String, val timestamp: Long)

    /** The newer of the last text row and the last attachment. One `chatListPreviews` call covers the whole list,
     *  instead of two per chat. */
    private fun previewOf(entry: JSONObject?): LastMessagePreview? {
        if (entry == null) return null
        val m = entry.optJSONObject("message")
        val a = entry.optJSONObject("attachment")
        val msg = m?.let {
            // A deleted row shows the placeholder, as the bubble does.
            LastMessagePreview(
                if (it.optBoolean("is_deleted", false)) getString(R.string.msg_deleted)
                // A local share-contact card row (marker text) previews as the card, not raw JSON.
                else if (it.optString("text", "").startsWith(com.p2p.messenger.ui.INTRO_CARD_PREFIX)) getString(R.string.feature_share_contact)
                // Formatting markers stripped (spans dropped): the list shows plain text.
                else com.p2p.messenger.ui.TextFormatting.format(com.p2p.messenger.util.Quote.plain(it.optString("text", ""))).toString(),
                it.optLong("timestamp", 0L)
            )
        }
        val att = a?.let {
            LastMessagePreview(attachmentPreviewLabel(it.optString("mime_type", ""), it.optString("file_name", ""), it.optBoolean("sticker")), it.optLong("created_at", 0L))
        }
        // By send time: a history sync stamps every row with the same arrival time.
        val msgSent = m?.optLong("sent_at_ms", 0L)?.takeIf { it > 0 } ?: msg?.timestamp ?: 0L
        return when {
            msg == null -> att
            att == null -> msg
            att.timestamp > msgSent -> att
            else -> msg
        }
    }

    /** Short label by attachment type. For unknown types, the file name. */
    private fun attachmentPreviewLabel(mimeType: String, fileName: String, sticker: Boolean): String = when {
        sticker -> getString(R.string.lbl_last_sticker)
        mimeType.startsWith("image/") -> getString(R.string.lbl_last_photo)
        mimeType.startsWith("video/") -> getString(R.string.lbl_last_video)
        mimeType.startsWith("audio/") -> getString(R.string.lbl_last_voice)
        fileName.isNotEmpty() -> "📎 $fileName"
        else -> getString(R.string.lbl_last_file)
    }

    private fun loadContacts(ctx: android.content.Context): List<ContactRow> {
        val json = try {
            P2PLib.listContacts()
        } catch (e: Exception) {
            return emptyList()
        }
        val array = try {
            JSONArray(json)
        } catch (e: Exception) {
            return emptyList()
        }
        return (0 until array.length()).map { i ->
            val obj = array.getJSONObject(i)
            val fingerprint = if (obj.isNull("active_device_fingerprint")) null
                else obj.optString("active_device_fingerprint")
            ContactRow(
                contactId = obj.optString("contact_id"),
                // The fallback is the same in both tabs.
                displayName = obj.optString("display_name", ctx.getString(R.string.lbl_unknown)),
                identityId = obj.optString("identity_id"),
                activeDeviceFingerprint = fingerprint,
                avatarHex = if (obj.isNull("avatar_hex")) null else obj.optString("avatar_hex").ifEmpty { null }
            )
        }
    }

    private fun loadGroups(): List<GroupRow> {
        val json = try {
            P2PLib.listGroups()
        } catch (e: Exception) {
            return emptyList()
        }
        val array = try {
            JSONArray(json)
        } catch (e: Exception) {
            return emptyList()
        }
        return (0 until array.length()).map { i ->
            val obj = array.getJSONObject(i)
            val members = obj.optJSONArray("member_identity_ids")
            GroupRow(
                groupId = obj.optString("group_id"),
                name = obj.optString("name"),
                memberCount = members?.length() ?: 0,
                avatarHex = if (obj.isNull("avatar_hex")) null else obj.optString("avatar_hex").ifEmpty { null },
                // "Delete group for everyone" is shown only to the founder.
                isFounder = obj.optBoolean("is_founder", false)
            )
        }
    }
}
