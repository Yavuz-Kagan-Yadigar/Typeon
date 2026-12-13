package com.p2p.messenger.ui

import android.content.Intent
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.view.View
import android.view.ViewGroup
import android.widget.ArrayAdapter
import android.widget.LinearLayout
import android.widget.ListView
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import androidx.appcompat.widget.SearchView
import androidx.lifecycle.lifecycleScope
import com.p2p.messenger.P2PLib
import com.p2p.messenger.R
import com.p2p.messenger.util.Transcripts
import com.p2p.messenger.util.formatAbsoluteTime
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.text.SimpleDateFormat
import java.util.Locale

/**
 * Search in the messages of every chat (core `searchMessages`). The query may hold filters:
 * `from:NAME has:file|image|video|voice|link in:CHAT before:YYYY-MM-DD after:YYYY-MM-DD` (a name with spaces in quotes).
 * Names are matched against this device's contacts and groups. A result opens its chat at that message.
 */
class MessageSearchActivity : AppCompatActivity() {

    companion object {
        const val EXTRA_QUERY = "query"
        private const val LIMIT = 200
        private val KEYS = listOf("from:", "has:", "in:", "before:", "after:")
        private val HAS = listOf("file", "image", "video", "voice", "link")
        /** The token being typed at the end of the query (a quoted value may hold spaces). */
        private val LAST = Regex("""(\w+:"[^"]*|\S*)$""")
        private val FILTER = Regex("""\b(from|has|in|before|after):("([^"]*)"|\S+)""", RegexOption.IGNORE_CASE)

        /** Splits [query] into the free text and its `key:value` filters (keys lower case). */
        fun parse(query: String): Pair<String, Map<String, String>> {
            val filters = HashMap<String, String>()
            // groups[3] is null for an unquoted value and "" for an empty quoted one
            // (`from:""`): only the null case falls back to the whole-value group.
            for (m in FILTER.findAll(query)) filters[m.groupValues[1].lowercase()] = m.groups[3]?.value ?: m.groupValues[2]
            return FILTER.replace(query, " ").trim().replace(Regex("\\s+"), " ") to filters
        }
    }

    private class Hit(val title: String, val snippet: String, val kind: String, val chatId: String, val chatName: String, val messageId: String) {
        override fun toString() = title
    }

    /** Contacts and groups: names for the filters and the result rows. */
    private class Names(
        val contacts: List<Triple<String, String, String>>, // display name, identity id, active device fingerprint
        val groups: List<Pair<String, String>>, // name, group id
    )

    private lateinit var results: ArrayAdapter<Hit>
    private lateinit var empty: TextView
    private val debounce = Handler(Looper.getMainLooper())
    private var names: Names? = null
    private lateinit var search: SearchView
    private lateinit var chips: com.google.android.material.chip.ChipGroup
    private var running: Job? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        supportActionBar?.title = getString(R.string.title_search_messages)
        val pad = (12 * resources.displayMetrics.density).toInt()
        search = SearchView(this).apply {
            isIconified = false
            setIconifiedByDefault(false)
            queryHint = getString(R.string.hint_search_messages)
        }
        val help = TextView(this).apply {
            text = getString(R.string.search_syntax_help)
            textSize = 12f
            setPadding(pad, 0, pad, pad / 2)
        }
        chips = com.google.android.material.chip.ChipGroup(this).apply { isSingleLine = true; setPadding(pad, 0, pad, 0) }
        empty = TextView(this).apply { setPadding(pad, pad, pad, pad); visibility = View.GONE; setText(R.string.lbl_search_no_matches) }
        results = object : ArrayAdapter<Hit>(this, android.R.layout.simple_list_item_2, android.R.id.text1) {
            override fun getView(position: Int, convertView: View?, parent: ViewGroup): View {
                val row = super.getView(position, convertView, parent)
                val hit = getItem(position)!!
                row.findViewById<TextView>(android.R.id.text1).text = hit.title
                row.findViewById<TextView>(android.R.id.text2).apply { text = hit.snippet; maxLines = 2 }
                return row
            }
        }
        val list = ListView(this).apply {
            adapter = results
            setOnItemClickListener { _, _, i, _ -> results.getItem(i)?.let { open(it) } }
        }
        setContentView(LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            addView(search)
            addView(android.widget.HorizontalScrollView(this@MessageSearchActivity).apply {
                isHorizontalScrollBarEnabled = false
                addView(chips)
            })
            addView(help)
            addView(empty)
            addView(list, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f))
        })
        search.setOnQueryTextListener(object : SearchView.OnQueryTextListener {
            override fun onQueryTextSubmit(q: String?): Boolean { run(q.orEmpty()); return true }
            override fun onQueryTextChange(q: String?): Boolean {
                debounce.removeCallbacksAndMessages(null)
                suggest(q.orEmpty())
                debounce.postDelayed({ run(q.orEmpty()) }, 350)
                return true
            }
        })
        lifecycleScope.launch {
            names = withContext(Dispatchers.IO) { loadNames() }
            suggest(search.query.toString())
        }
        intent.getStringExtra(EXTRA_QUERY)?.takeIf { it.isNotBlank() }?.let { search.setQuery(it, true) }
    }

    override fun onDestroy() {
        debounce.removeCallbacksAndMessages(null)
        super.onDestroy()
    }

    /** Chips completing the filter being typed: a key, or a value for `from:`, `in:`, `has:`. A tap puts it in the query. */
    private fun suggest(query: String) {
        val tail = LAST.find(query)?.value.orEmpty()
        val key = tail.substringBefore(':', "").lowercase()
        val typed = tail.substringAfter(':').trimStart('"')
        val n = names
        val options = when {
            ':' !in tail -> KEYS.filter { it.startsWith(tail, true) }
            key == "has" -> HAS
            key == "from" -> listOf("me") + n?.contacts?.map { it.first }.orEmpty()
            key == "in" -> listOf(getString(R.string.saved_messages)) + n?.groups?.map { it.first }.orEmpty() + n?.contacts?.map { it.first }.orEmpty()
            else -> emptyList()
        }.filter { it.isNotBlank() && it.contains(typed, true) && !it.equals(typed, true) }.distinct().take(20)
        chips.removeAllViews()
        for (o in options) chips.addView(com.google.android.material.chip.Chip(this).apply {
            text = o
            setOnClickListener {
                val done = if (':' !in tail) o else "$key:" + (if (' ' in o) "\"$o\" " else "$o ")
                search.setQuery(query.dropLast(tail.length) + done, false)
            }
        })
    }

    private fun loadNames(): Names {
        val contacts = try {
            val a = JSONArray(P2PLib.listContacts())
            (0 until a.length()).map { a.getJSONObject(it) }.map {
                Triple(it.optString("display_name"), it.optString("identity_id"), if (it.isNull("active_device_fingerprint")) "" else it.optString("active_device_fingerprint"))
            }
        } catch (e: Exception) { emptyList() }
        val groups = try {
            val a = JSONArray(P2PLib.listGroups())
            (0 until a.length()).map { a.getJSONObject(it) }.map { it.optString("name") to it.optString("group_id") }
        } catch (e: Exception) { emptyList() }
        return Names(contacts, groups)
    }

    /** Local midnight of a `YYYY-MM-DD` date, or null. */
    private fun day(text: String): Long? = try {
        SimpleDateFormat("yyyy-MM-dd", Locale.US).apply { isLenient = false }.parse(text)?.time
    } catch (e: Exception) { null }

    private fun filtersJson(filters: Map<String, String>, names: Names): JSONObject {
        val json = JSONObject()
        fun contactId(name: String) = names.contacts.firstOrNull { it.first.equals(name, true) }?.second
            ?: names.contacts.firstOrNull { it.first.contains(name, true) }?.second
        fun groupId(name: String) = names.groups.firstOrNull { it.first.equals(name, true) }?.second
            ?: names.groups.firstOrNull { it.first.contains(name, true) }?.second
        filters["from"]?.let { v -> json.put("from", if (v.equals("me", true)) "me" else contactId(v) ?: v) }
        filters["has"]?.let { json.put("has", it.lowercase()) }
        filters["in"]?.let { v ->
            val saved = v.equals(ChatActivity.SAVED_CHAT, true) || v.equals(getString(R.string.saved_messages), true)
            json.put("in", if (saved) ChatActivity.SAVED_CHAT else groupId(v) ?: contactId(v) ?: v)
        }
        filters["after"]?.let { v -> day(v)?.let { json.put("after_ms", it) } }
        filters["before"]?.let { v -> day(v)?.let { json.put("before_ms", it + 86_400_000L - 1) } }
        return json
    }

    private fun run(query: String) {
        running?.cancel()
        running = lifecycleScope.launch {
            val hits = withContext(Dispatchers.IO) {
                // Reuse the lists loaded in onCreate (reloading per search was two JNI
                // calls per keystroke batch and could reorder with the debounce).
                val loadedNames = this@MessageSearchActivity.names ?: loadNames().also { this@MessageSearchActivity.names = it }
                val (text, filters) = parse(query)
                val raw = try { P2PLib.searchMessages(text, filtersJson(filters, loadedNames).toString(), LIMIT) } catch (e: Throwable) { "[]" }
                val a = try { JSONArray(raw) } catch (e: Exception) { JSONArray() }
                val coreHits = (0 until a.length()).map { toHit(a.getJSONObject(it), loadedNames) }
                // Local voice transcripts (util/Transcripts) are searchable too: the core
                // only indexes message text, so scan the sidecar store for the free text.
                val seen = coreHits.map { it.messageId }.toHashSet()
                val transcriptHits = if (text.isBlank()) emptyList()
                    else Transcripts.search(applicationContext, text)
                        .filter { it.messageId !in seen }
                        .map { toTranscriptHit(it) }
                coreHits + transcriptHits
            }
            results.clear()
            results.addAll(hits)
            empty.visibility = if (hits.isEmpty() && query.isNotBlank()) View.VISIBLE else View.GONE
        }
    }

    private fun toTranscriptHit(t: Transcripts.Hit): Hit {
        val title = t.chatName.ifBlank { getString(R.string.feature_transcript_title) }
        val kind = if (t.chatId.isNotEmpty()) t.chatKind.ifEmpty { "contact" } else "transcript"
        return Hit(title, "🎙 " + t.snippet, kind, t.chatId, t.chatName, t.messageId)
    }

    private fun toHit(o: JSONObject, names: Names): Hit {
        val kind = o.optString("chat_kind")
        val chatId = o.optString("chat_id")
        val chatName = when (kind) {
            "group" -> names.groups.firstOrNull { it.second == chatId }?.first
            "saved" -> getString(R.string.saved_messages)
            else -> names.contacts.firstOrNull { it.third == chatId }?.first
        } ?: chatId.take(8)
        val at = o.optLong("sent_at_ms", 0L).takeIf { it > 0 } ?: o.optLong("timestamp")
        val snippet = com.p2p.messenger.util.Quote.plain(com.p2p.messenger.util.Forward.strip(o.optString("snippet"))).trim()
            .ifEmpty { if (o.isNull("attachment_kind")) "" else "📎 " + o.optString("file_name", o.optString("attachment_kind")) }
        return Hit("$chatName · ${formatAbsoluteTime(at)}", snippet, kind, chatId, chatName, o.optString("message_id"))
    }

    private fun open(hit: Hit) {
        // Transcript hit without chat meta (saved before/without a chat): just show the transcript.
        if (hit.kind == "transcript") {
            Transcripts.showDialog(this, hit.messageId)
            return
        }
        val intent = if (hit.kind == "group") {
            Intent(this, GroupChatActivity::class.java)
                .putExtra(GroupChatActivity.EXTRA_GROUP_ID, hit.chatId)
                .putExtra(GroupChatActivity.EXTRA_GROUP_NAME, hit.chatName)
        } else {
            Intent(this, ChatActivity::class.java)
                // A saved hit's chatId is the core's peer string for saved messages:
                // pass the well-known constant instead of trusting that string.
                .putExtra(ChatActivity.EXTRA_PEER_DEVICE_FINGERPRINT,
                    if (hit.kind == "saved") ChatActivity.SAVED_CHAT else hit.chatId)
                .putExtra(ChatActivity.EXTRA_PEER_DISPLAY_NAME, hit.chatName)
        }
        startActivity(intent.putExtra(EXTRA_JUMP_TO, hit.messageId))
    }
}
