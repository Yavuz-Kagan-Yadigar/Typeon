package com.p2p.messenger.ui

import android.app.Activity
import com.google.android.material.chip.Chip
import com.google.android.material.chip.ChipGroup
import com.p2p.messenger.P2PLib
import org.json.JSONArray
import org.json.JSONObject
import java.text.SimpleDateFormat
import java.util.Locale

/**
 * The `from:` / `has:` / `in:` / `before:` / `after:` query syntax shared by the global
 * search (MessageSearchActivity) and the in-chat search bar: one parser, one set of
 * autocomplete options, one JSON builder for the core (P2PLib.searchMessages).
 */
object MessageSearchFilters {

    val KEYS = listOf("from:", "has:", "in:", "before:", "after:")
    val HAS_VALUES = listOf("file", "image", "video", "voice", "link")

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

    /** Local midnight of a `YYYY-MM-DD` date, or null. */
    fun day(text: String): Long? = try {
        SimpleDateFormat("yyyy-MM-dd", Locale.US).apply { isLenient = false }.parse(text)?.time
    } catch (e: Exception) { null }

    /**
     * Autocomplete options completing the token being typed at the end of [query]: a key,
     * or a value for `from:`, `in:`, `has:`. Same source lists as the global search, except
     * that an in-chat search passes [fromScope]: the people of that one chat (in a DM: the
     * peer; in a group: its members), so `from:` only offers senders that can occur there.
     * "me" always leads the `from:` options.
     */
    fun suggestOptions(query: String, names: SearchNames?, savedLabel: String, fromScope: List<String>? = null): List<String> {
        val tail = LAST.find(query)?.value.orEmpty()
        val key = tail.substringBefore(':', "").lowercase()
        val typed = tail.substringAfter(':').trimStart('"')
        val options = when {
            ':' !in tail -> KEYS.filter { it.startsWith(tail, true) }
            key == "has" -> HAS_VALUES
            key == "from" -> listOf("me") + (fromScope ?: names?.contacts.orEmpty().map { it.first })
            key == "in" -> listOf(savedLabel) + names?.groups.orEmpty().map { it.first } + names?.contacts.orEmpty().map { it.first }
            else -> emptyList()
        }
        return options.filter { it.isNotBlank() && it.contains(typed, true) && !it.equals(typed, true) }.distinct().take(20)
    }

    /** [query] with its last token replaced by the completed [option] (quoted when it holds a space). */
    fun completeToken(query: String, option: String): String {
        val tail = LAST.find(query)?.value.orEmpty()
        val key = tail.substringBefore(':', "").lowercase()
        val done = if (':' !in tail) option else "$key:" + (if (' ' in option) "\"$option\" " else "$option ")
        return query.dropLast(tail.length) + done
    }

    /** Fills [chips] with the current suggestions; a tap reports the completed query via [onPick]. */
    fun fillChips(chips: ChipGroup, activity: Activity, query: String, names: SearchNames?, savedLabel: String, fromScope: List<String>? = null, onPick: (String) -> Unit) {
        chips.removeAllViews()
        for (o in suggestOptions(query, names, savedLabel, fromScope)) {
            chips.addView(Chip(activity).apply {
                text = o
                setOnClickListener { onPick(completeToken(query, o)) }
            })
        }
    }

    /** The core filter object for [filters]: names resolved against this device's contacts and groups. */
    fun filtersJson(filters: Map<String, String>, names: SearchNames, savedLabel: String, savedChat: String): JSONObject {
        val json = JSONObject()
        fun contactId(name: String) = names.contacts.firstOrNull { it.first.equals(name, true) }?.second
            ?: names.contacts.firstOrNull { it.first.contains(name, true) }?.second
        fun groupId(name: String) = names.groups.firstOrNull { it.first.equals(name, true) }?.second
            ?: names.groups.firstOrNull { it.first.contains(name, true) }?.second
        filters["from"]?.let { v -> json.put("from", if (v.equals("me", true)) "me" else contactId(v) ?: v) }
        filters["has"]?.let { json.put("has", it.lowercase()) }
        filters["in"]?.let { v ->
            val saved = v.equals(savedChat, true) || v.equals(savedLabel, true)
            json.put("in", if (saved) savedChat else groupId(v) ?: contactId(v) ?: v)
        }
        filters["after"]?.let { v -> day(v)?.let { json.put("after_ms", it) } }
        filters["before"]?.let { v -> day(v)?.let { json.put("before_ms", it + 86_400_000L - 1) } }
        return json
    }

    /** Message ids (newest first) matching [query] inside ONE chat. See the in-chat search in ChatActivityScroll / GroupChatActivityScroll. */
    fun searchChatMessageIds(chatId: String, query: String, names: SearchNames, savedLabel: String, savedChat: String, limit: Int = 500): List<String> {
        val (text, filters) = parse(query)
        val json = filtersJson(filters, names, savedLabel, savedChat)
        if (!json.has("in")) json.put("in", chatId)
        val raw = try { P2PLib.searchMessages(text, json.toString(), limit) } catch (e: Throwable) { "[]" }
        val a = try { JSONArray(raw) } catch (e: Exception) { return emptyList() }
        // Keep only hits of THIS chat: an `in:<this chat>` written as a name resolves to an
        // identity id, and the core then also returns the identity's other-device rows,
        // which this screen cannot jump to (its history is keyed by chatId).
        return (0 until a.length()).map { a.getJSONObject(it) }
            .filter { it.optString("chat_id") == chatId }
            .map { it.optString("message_id") }
    }
}

/** Contacts and groups for the filters and the result rows, plus this device's own identity id. */
data class SearchNames(
    /** display name, identity id, active device fingerprint */
    val contacts: List<Triple<String, String, String>>,
    /** name, group id */
    val groups: List<Pair<String, String>>,
    val ownIdentityId: String = "",
)

/** Loads [SearchNames] (JNI): call off the main thread. */
fun loadSearchNames(): SearchNames {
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
    val own = try { P2PLib.getOwnIdentityId().takeUnless { it.startsWith("Error:") } ?: "" } catch (e: Exception) { "" }
    return SearchNames(contacts, groups, own)
}
