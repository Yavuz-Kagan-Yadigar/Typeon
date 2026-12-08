package com.p2p.messenger.util

import android.content.ClipData
import android.content.Intent
import android.net.Uri
import androidx.core.content.IntentCompat

/**
 * Content from the Android share sheet ("Share to Typeon"): ACTION_SEND and ACTION_SEND_MULTIPLE. MainActivity holds it. When the user picks a chat
 * from the chat list, it is added to the target chat screen's Intent and consumed there (text goes to the input box, files are sent as attachments).
 */
object ShareIntake {
    const val EXTRA_SHARE = "typeon_share"

    /** A share nobody picked a chat for must not ride along with a chat
     *  opened much later. */
    private const val PENDING_TTL_MS = 5 * 60_000L
    private var pendingAt = 0L

    @Volatile
    var pending: Intent? = null
        set(value) {
            field = value
            pendingAt = android.os.SystemClock.elapsedRealtime()
            // Cleared together: one "left without picking a chat" rule.
            if (value == null) forward = null
        }

    /** A message being forwarded (see [Forward]). Kept here, not in an
     *  Intent: a share from another app must not be able to name a file. */
    @Volatile
    var forward: List<Forward.Pending>? = null
        set(value) {
            field = value
            if (value != null) pendingAt = android.os.SystemClock.elapsedRealtime()
        }

    /** The forward handed to the chat screen by [attachTo], until [takeForward] reads it. */
    private var armed: List<Forward.Pending>? = null
    private const val EXTRA_FORWARD = "typeon_forward"

    fun isShare(intent: Intent?): Boolean =
        intent?.action == Intent.ACTION_SEND || intent?.action == Intent.ACTION_SEND_MULTIPLE

    /** Adds the pending share (if any) to `target` and clears the pending one. */
    fun attachTo(target: Intent): Intent {
        forward?.let { f ->
            val expired = android.os.SystemClock.elapsedRealtime() - pendingAt > PENDING_TTL_MS
            forward = null
            if (!expired) {
                armed = f
                target.putExtra(EXTRA_FORWARD, true)
            }
            return target
        }
        val share = pending ?: return target
        val expired = android.os.SystemClock.elapsedRealtime() - pendingAt > PENDING_TTL_MS
        pending = null
        if (expired) return target
        target.putExtra(EXTRA_SHARE, share)
        val uris = uris(share)
        if (uris.isNotEmpty()) {
            // Read permission is granted in MainActivity, so it can be passed on to the chat screen.
            target.clipData = ClipData.newRawUri("share", uris[0]).also { c -> uris.drop(1).forEach { c.addItem(ClipData.Item(it)) } }
            target.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
        return target
    }

    /** Takes the share from the target Intent, once. */
    fun take(target: Intent): Intent? {
        val share = IntentCompat.getParcelableExtra(target, EXTRA_SHARE, Intent::class.java) ?: return null
        target.removeExtra(EXTRA_SHARE)
        return share
    }

    /** The forward [attachTo] put on `target`, once. */
    fun takeForward(target: Intent): List<Forward.Pending>? {
        if (!target.getBooleanExtra(EXTRA_FORWARD, false)) return null
        target.removeExtra(EXTRA_FORWARD)
        return armed.also { armed = null }
    }

    /** A copy of a share from another app with only what is used here (text, URIs). The sender controls the extras: one
     *  of a class this app does not have throws on the first read, and later in the chat screen would kill the process
     *  with P2PService. null: the extras cannot be read. */
    fun sanitize(share: Intent): Intent? = try {
        Intent(share.action).also { clean ->
            clean.type = share.type
            text(share)?.let { clean.putExtra(Intent.EXTRA_TEXT, it) }
            val uris = uris(share)
            if (share.action == Intent.ACTION_SEND_MULTIPLE) {
                clean.putParcelableArrayListExtra(Intent.EXTRA_STREAM, ArrayList(uris))
            } else {
                uris.firstOrNull()?.let { clean.putExtra(Intent.EXTRA_STREAM, it) }
            }
        }
    } catch (e: RuntimeException) {
        null
    }

    fun text(share: Intent): String? =
        share.getCharSequenceExtra(Intent.EXTRA_TEXT)?.toString()?.takeIf { it.isNotBlank() }

    /** The share target is exported: the URIs come from another app and are
     *  opened with OUR identity. Only `content:` from a foreign provider is
     *  accepted, otherwise `file:///data/data/<us>/...` or our own
     *  FileProvider would send the database or the key files to a chat. */
    fun uris(share: Intent): List<Uri> {
        val raw: List<Uri?> = if (share.action == Intent.ACTION_SEND_MULTIPLE) {
            IntentCompat.getParcelableArrayListExtra(share, Intent.EXTRA_STREAM, Uri::class.java).orEmpty()
        } else {
            listOf(IntentCompat.getParcelableExtra(share, Intent.EXTRA_STREAM, Uri::class.java))
        }
        return raw.filterNotNull().filter {
            it.scheme == "content" && it.authority?.substringAfter('@')?.startsWith(OWN_PACKAGE) != true
        }
    }

    private const val OWN_PACKAGE = "com.p2p.messenger"
}
