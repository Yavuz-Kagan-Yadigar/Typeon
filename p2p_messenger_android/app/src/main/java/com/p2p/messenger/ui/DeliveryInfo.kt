package com.p2p.messenger.ui

import androidx.appcompat.app.AlertDialog
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import android.view.Gravity
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.lifecycleScope
import com.google.android.material.button.MaterialButton
import com.p2p.messenger.P2PLib
import com.p2p.messenger.R
import com.p2p.messenger.util.formatAbsoluteTime
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONArray

/**
 * "Delivery info" on my own message: every recipient person in three sections (Read, Delivered, Not delivered yet), each with its time.
 * A person who has not got it has a Resend button; "Resend all" covers them all. See Rust `delivery_info_json` / `resend_copies`.
 * [retryFailed] runs when nothing is on record for a FAILED bubble: it is then sent again as a new message, as the Retry menu entry does.
 * Names come from this device's own contact list, as in `showSeenByDialog`.
 */
internal fun AppCompatActivity.showDeliveryInfo(groupId: String, peerFingerprint: String, item: SimpleChatAdapter.Item, retryFailed: (() -> Unit)?) {
    lifecycleScope.launch {
        val rows = withContext(Dispatchers.IO) {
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
            try {
                val array = JSONArray(P2PLib.deliveryInfo(groupId, peerFingerprint, item.messageId))
                List(array.length()) { i ->
                    val o = array.getJSONObject(i)
                    val id = o.optString("identity_id")
                    Triple(names[id]?.takeIf { it.isNotBlank() } ?: id.take(8), o.optString("state"), o.optLong("at_ms")) to id
                }
            } catch (e: Exception) {
                emptyList()
            }
        }
        if (isFinishing) return@launch

        val density = resources.displayMetrics.density
        fun dp(v: Int) = (v * density).toInt()
        val list = LinearLayout(this@showDeliveryInfo).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(24), dp(8), dp(24), 0)
        }
        fun resend(identityId: String) {
            lifecycleScope.launch {
                val touched = withContext(Dispatchers.IO) {
                    try { P2PLib.resendCopies(groupId, item.messageId, identityId) } catch (e: Throwable) { -1 }
                }
                when {
                    touched > 0 -> Toast.makeText(this@showDeliveryInfo, R.string.msg_retrying_message, Toast.LENGTH_SHORT).show()
                    retryFailed != null && item.status == SimpleChatAdapter.Status.ERROR -> retryFailed()
                    else -> Toast.makeText(this@showDeliveryInfo, R.string.msg_resend_nothing, Toast.LENGTH_SHORT).show()
                }
            }
        }
        val knownStates = setOf("read", "delivered", "waiting")
        val sections = listOf(
            "read" to R.string.lbl_delivery_read,
            "delivered" to R.string.lbl_delivery_delivered,
            "waiting" to R.string.lbl_delivery_waiting,
            // Anything else the core returns: shown instead of silently dropped, so a renamed
            // state cannot hide recipients.
            "" to R.string.feature_delivery_other,
        )
        for ((state, title) in sections) {
            // Newest first, as in the seen-by list.
            val members = rows.filter {
                if (state.isEmpty()) it.first.second !in knownStates else it.first.second == state
            }.sortedByDescending { it.first.third }
            if (members.isEmpty()) continue
            list.addView(TextView(this@showDeliveryInfo).apply {
                setText(title)
                setTextAppearance(com.google.android.material.R.style.TextAppearance_Material3_TitleSmall)
                setPadding(0, dp(12), 0, dp(4))
            })
            for ((info, identityId) in members) {
                val (name, _, at) = info
                list.addView(LinearLayout(this@showDeliveryInfo).apply {
                    orientation = LinearLayout.HORIZONTAL
                    gravity = Gravity.CENTER_VERTICAL
                    minimumHeight = dp(44)
                    addView(LinearLayout(context).apply {
                        orientation = LinearLayout.VERTICAL
                        addView(TextView(context).apply { text = name; textSize = 15f })
                        if (at > 0) addView(TextView(context).apply {
                            text = if (state == "waiting") getString(R.string.lbl_pending_last_attempt, formatAbsoluteTime(at)) else formatAbsoluteTime(at)
                            textSize = 12f
                            alpha = 0.7f
                        })
                    }, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
                    if (state == "waiting") addView(MaterialButton(context, null, com.google.android.material.R.attr.materialButtonOutlinedStyle).apply {
                        setText(R.string.action_resend_message)
                        setOnClickListener { resend(identityId) }
                    })
                })
            }
        }
        val builder = MaterialAlertDialogBuilder(this@showDeliveryInfo)
            .setTitle(R.string.action_delivery_info)
            .setView(ScrollView(this@showDeliveryInfo).apply { addView(list) })
            .setNegativeButton(android.R.string.ok, null)
        if (rows.isEmpty()) builder.setMessage(R.string.lbl_delivery_waiting)
        if (rows.any { it.first.second == "waiting" }) builder.setPositiveButton(R.string.action_resend_all) { _, _ -> resend("") }
        builder.show()
    }
}
