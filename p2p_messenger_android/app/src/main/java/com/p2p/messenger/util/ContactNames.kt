package com.p2p.messenger.util

/**
 * Two contacts may carry the same display name. Where that happens, the name
 * is shown with the head of the identity id, so the user can tell them apart.
 * Display only: nothing is stored.
 *
 * Also here: the local callsign (`{username}-{sign}`, e.g. `sdf-sayyit`),
 * a free-text label only this device shows, never sent anywhere (see
 * ChatListPrefs.callsign), and peer-name cleanup.
 */
object ContactNames {
    private fun key(name: String) = name.trim().lowercase()

    /** The names (as compare keys) that more than one contact carries. */
    fun duplicates(names: List<String>): Set<String> =
        names.groupingBy { key(it) }.eachCount().filterValues { it > 1 }.keys

    fun label(name: String, identityId: String, duplicates: Set<String>): String {
        val clean = cleanPeerName(name)
        return if (identityId.isNotEmpty() && key(clean) in duplicates) "$clean (${identityId.take(6)})" else clean
    }

    /**
     * A peer-supplied name, cleaned for display: a trailing `-null` (some
     * client built "<name>-<something>" with the something null, seen in the
     * inbox as `sdf-null`) is stripped, and a bare literal `null` (a JSON
     * null read through optString) counts as no name at all.
     */
    fun cleanPeerName(name: String?): String {
        var out = (name ?: "").trim()
        if (out.equals("null", ignoreCase = true)) return ""
        while (out.length > 5 && out.endsWith("-null", ignoreCase = true)) {
            out = out.dropLast(5).trimEnd()
        }
        return out
    }

    /** `{username}-{sign}` when a callsign is set; the plain name otherwise. */
    fun withCallsign(name: String, callsign: String?): String {
        val sign = callsign?.trim().orEmpty()
        if (sign.isEmpty() || sign.equals("null", ignoreCase = true) || sign == name) return name
        return "$name-$sign"
    }
}
