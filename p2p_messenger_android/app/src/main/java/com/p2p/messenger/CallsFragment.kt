package com.p2p.messenger

import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.text.format.DateUtils
import android.view.Gravity
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.ImageButton
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.TextView
import androidx.fragment.app.Fragment
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.RecyclerView
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.p2p.messenger.ui.CallActivity
import com.p2p.messenger.util.AvatarUtil
import com.p2p.messenger.util.ChatListPrefs
import com.p2p.messenger.util.ContactNames
import com.p2p.messenger.util.hexToBytes
import org.json.JSONArray

/**
 * Calls tab: every recorded call of every chat (core `callHistoryAll`), newest first.
 * Each row has a call-back button that asks first, then starts the same kind of call.
 */
class CallsFragment : Fragment() {

    private class Row(
        val name: String,
        val avatar: ByteArray?,
        /** Current device to call (1:1), null when the contact is gone. */
        val peer: String?,
        val groupId: String?,
        val kind: String,
        val outgoing: Boolean,
        val video: Boolean,
        val atMs: Long,
        val durationMs: Long,
    )

    private val ui = Handler(Looper.getMainLooper())
    private val worker = java.util.concurrent.Executors.newSingleThreadExecutor()
    private lateinit var adapter: Adapter
    private lateinit var empty: TextView
    @Volatile private var loading = false

    private val refreshRunnable = Runnable { refresh() }
    private val eventListener: (String) -> Unit = { msg ->
        if (msg.contains("\"call_history\"")) {
            ui.removeCallbacks(refreshRunnable)
            ui.postDelayed(refreshRunnable, 300)
        }
    }

    override fun onCreateView(inflater: LayoutInflater, container: ViewGroup?, savedInstanceState: Bundle?): View {
        val ctx = requireContext()
        val dp = resources.displayMetrics.density
        val root = LinearLayout(ctx).apply {
            orientation = LinearLayout.VERTICAL
            setPadding((16 * dp).toInt(), (16 * dp).toInt(), (16 * dp).toInt(), 0)
        }
        root.addView(TextView(ctx).apply {
            setText(R.string.title_calls)
            textSize = 24f
            setTypeface(typeface, android.graphics.Typeface.BOLD)
        })
        empty = TextView(ctx).apply {
            setText(R.string.calls_empty)
            gravity = Gravity.CENTER
            alpha = 0.6f
            setPadding(0, (24 * dp).toInt(), 0, 0)
            visibility = View.GONE
        }
        root.addView(empty, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))
        adapter = Adapter()
        root.addView(RecyclerView(ctx).apply {
            layoutManager = LinearLayoutManager(ctx)
            adapter = this@CallsFragment.adapter
        }, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f))
        return root
    }

    override fun onResume() {
        super.onResume()
        refresh()
        com.p2p.messenger.service.P2PService.addMessageListener(eventListener)
    }

    override fun onPause() {
        super.onPause()
        com.p2p.messenger.service.P2PService.removeMessageListener(eventListener)
        ui.removeCallbacks(refreshRunnable)
    }

    override fun onDestroy() {
        super.onDestroy()
        worker.shutdownNow()
    }

    private fun refresh() {
        if (loading) return
        val ctx = context?.applicationContext ?: return
        loading = true
        try {
            worker.execute {
                val rows = try { load(ctx) } catch (e: Exception) { null }
                ui.post {
                    loading = false
                    if (rows == null || !isAdded || view == null) return@post
                    adapter.rows = rows
                    adapter.notifyDataSetChanged()
                    empty.visibility = if (rows.isEmpty()) View.VISIBLE else View.GONE
                }
            }
        } catch (e: java.util.concurrent.RejectedExecutionException) {
            loading = false
        }
    }

    /** JNI calls take the core lock: worker thread only. */
    private fun load(ctx: android.content.Context): List<Row> {
        class Who(val name: String, val avatarHex: String?, val fp: String?)
        val contacts = HashMap<String, Who>()
        val contactArray = JSONArray(P2PLib.listContacts())
        val names = (0 until contactArray.length()).map { contactArray.getJSONObject(it).optString("display_name") }
        val duplicates = ContactNames.duplicates(names)
        for (i in 0 until contactArray.length()) {
            val o = contactArray.getJSONObject(i)
            val id = o.optString("identity_id")
            val name = ContactNames.withCallsign(
                ContactNames.label(o.optString("display_name", ctx.getString(R.string.lbl_unknown)), id, duplicates),
                ChatListPrefs.callsign(ctx, id))
            contacts[id] = Who(name,
                if (o.isNull("avatar_hex")) null else o.optString("avatar_hex").ifEmpty { null },
                if (o.isNull("active_device_fingerprint")) null else o.optString("active_device_fingerprint").ifEmpty { null })
        }
        val groups = HashMap<String, Who>()
        val groupArray = JSONArray(P2PLib.listGroups())
        for (i in 0 until groupArray.length()) {
            val o = groupArray.getJSONObject(i)
            groups[o.optString("group_id")] = Who(o.optString("name"),
                if (o.isNull("avatar_hex")) null else o.optString("avatar_hex").ifEmpty { null }, null)
        }
        // One decode per chat, not per row.
        val avatars = HashMap<String, ByteArray?>()
        fun avatarOf(key: String, hex: String?) = avatars.getOrPut(key) { hex?.let { try { hexToBytes(it) } catch (e: Throwable) { null } } }

        val calls = JSONArray(P2PLib.callHistoryAll())
        return (0 until calls.length()).map { i ->
            val c = calls.getJSONObject(i)
            val groupId = c.optString("group_id").ifEmpty { null }
            val who = if (groupId != null) groups[groupId] else contacts[c.optString("identity_id")]
            Row(
                name = who?.name ?: ctx.getString(R.string.lbl_unknown),
                avatar = who?.let { avatarOf(groupId ?: c.optString("identity_id"), it.avatarHex) },
                peer = if (groupId == null) who?.fp else null,
                // A group that is gone cannot be called back.
                groupId = groupId?.takeIf { who != null },
                kind = c.optString("kind"),
                outgoing = c.optBoolean("outgoing", false),
                video = c.optBoolean("video", false),
                atMs = c.optLong("at_ms"),
                durationMs = c.optLong("duration_ms"),
            )
        }
    }

    private fun subline(row: Row): String {
        val ctx = requireContext()
        val direction = when {
            row.kind == "missed" -> getString(R.string.calls_missed)
            row.kind == "no_answer" -> getString(R.string.calls_no_answer)
            row.kind == "declined" -> getString(R.string.calls_declined)
            row.outgoing -> getString(R.string.calls_outgoing)
            else -> getString(R.string.calls_incoming)
        }
        val type = getString(if (row.video) R.string.action_video_call else R.string.action_voice_call)
        val time = DateUtils.formatDateTime(ctx, row.atMs,
            DateUtils.FORMAT_SHOW_DATE or DateUtils.FORMAT_SHOW_TIME or DateUtils.FORMAT_ABBREV_MONTH)
        val secs = row.durationMs / 1000
        val duration = if (row.kind == "ended" && secs > 0) " · " + String.format("%02d:%02d", secs / 60, secs % 60) else ""
        return "$direction · $type · $time$duration"
    }

    private fun confirmCall(row: Row) {
        MaterialAlertDialogBuilder(requireContext())
            .setMessage(getString(R.string.calls_call_back_confirm, row.name))
            .setPositiveButton(if (row.video) R.string.action_video_call else R.string.action_voice_call) { _, _ ->
                CallActivity.startOutgoing(requireContext(), row.peer, row.groupId, row.video)
            }
            .setNegativeButton(android.R.string.cancel, null)
            .show()
    }

    private inner class Holder(view: LinearLayout) : RecyclerView.ViewHolder(view) {
        val avatar: ImageView = view.getChildAt(0) as ImageView
        val name: TextView = (view.getChildAt(1) as LinearLayout).getChildAt(0) as TextView
        val sub: TextView = (view.getChildAt(1) as LinearLayout).getChildAt(1) as TextView
        val call: ImageButton = view.getChildAt(2) as ImageButton
    }

    private inner class Adapter : RecyclerView.Adapter<Holder>() {
        var rows: List<Row> = emptyList()

        override fun getItemCount() = rows.size

        override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): Holder {
            val ctx = parent.context
            val dp = ctx.resources.displayMetrics.density
            fun px(v: Int) = (v * dp).toInt()
            val row = LinearLayout(ctx).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
                setPadding(0, px(8), 0, px(8))
                layoutParams = RecyclerView.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)
            }
            row.addView(ImageView(ctx), LinearLayout.LayoutParams(px(48), px(48)).apply { marginEnd = px(12) })
            row.addView(LinearLayout(ctx).apply {
                orientation = LinearLayout.VERTICAL
                addView(TextView(ctx).apply { textSize = 16f; maxLines = 1; ellipsize = android.text.TextUtils.TruncateAt.END })
                addView(TextView(ctx).apply { textSize = 13f; alpha = 0.7f })
            }, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
            row.addView(ImageButton(ctx).apply {
                val tv = android.util.TypedValue()
                ctx.theme.resolveAttribute(android.R.attr.selectableItemBackgroundBorderless, tv, true)
                setBackgroundResource(tv.resourceId)
            }, LinearLayout.LayoutParams(px(48), px(48)))
            return Holder(row)
        }

        override fun onBindViewHolder(holder: Holder, position: Int) {
            val row = rows[position]
            AvatarUtil.renderInto(holder.avatar, row.avatar, row.name)
            holder.name.text = row.name
            holder.sub.text = subline(row)
            // Missed calls stand out, as in the chat list's unread rows.
            holder.sub.setTextColor(if (row.kind == "missed") android.graphics.Color.rgb(0xE5, 0x39, 0x35) else holder.name.currentTextColor)
            holder.call.setImageResource(if (row.video) R.drawable.videocall else R.drawable.voicecall)
            holder.call.contentDescription = getString(if (row.video) R.string.action_video_call else R.string.action_voice_call)
            val callable = row.peer != null || row.groupId != null
            holder.call.visibility = if (callable) View.VISIBLE else View.INVISIBLE
            holder.call.setOnClickListener { if (callable) confirmCall(row) }
        }
    }
}
