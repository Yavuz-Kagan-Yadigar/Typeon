package com.p2p.messenger.util

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.os.Handler
import android.os.Looper
import android.os.PersistableBundle

/** Copies [text] marked sensitive: no clipboard preview, and keyboards that
 *  honour the flag keep it out of their history and cloud sync. */
fun copySensitive(context: Context, label: String, text: String) =
    copySensitiveClip(context, ClipData.newPlainText(label, text))

/** Same for any clip (an image URI): marked sensitive, cleared after 60 s while still ours. Main thread. */
fun copySensitiveClip(context: Context, clip: ClipData) {
    val token = System.nanoTime()
    clip.description.extras = PersistableBundle().apply {
        putBoolean("android.content.extra.IS_SENSITIVE", true)
        putLong(OWN_CLIP_EXTRA, token)
    }
    // The application's manager: the listener below must be removed from the
    // same instance it was added to, and must not hold an activity.
    val clipboard = context.applicationContext.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
    clipboard.setPrimaryClip(clip)
    clipboard.scheduleSelfClear(token)
}

/** Marks our own clip: only a clip still carrying this copy's value is cleared. */
private const val OWN_CLIP_EXTRA = "com.p2p.messenger.clip"

/** Sensitive copies survived AppLock, logout, anything (preview is hidden;
 *  the text itself was not): a pairing code or a message body stayed on the
 *  clipboard indefinitely. 60 s after the copy the clipboard is emptied —
 *  ONLY while it is still ours: anything the user copies in the meantime
 *  is left exactly where it is: only a clip still carrying our marker is
 *  cleared. From the background (API 29+) the board cannot be read: the
 *  clear waits until it is readable again (the app back in front). */
private const val SELF_CLEAR_DELAY_MS = 60_000L
private const val SELF_CLEAR_RETRY_MS = 30_000L
/** Retries stop after this long: from the background (API 29+) the clipboard is
 *  unreadable, and waking the process every 30 s for the process's whole life
 *  (or forever) is wasteful. Two hours of backoff is far past the 60 s intent;
 *  a newer sensitive copy supersedes a pending clear via scheduleSelfClear. */
private const val SELF_CLEAR_GIVE_UP_MS = 2 * 60 * 60 * 1000L
private val clipClearHandler = Handler(Looper.getMainLooper())
private const val CLIP_TAG = "TypeonClip"

private fun ClipboardManager.scheduleSelfClear(token: Long) {
    // Supersedes any pending clear for an older copy (its token will not match).
    clipClearHandler.removeCallbacksAndMessages(null)
    val deadline = System.currentTimeMillis() + SELF_CLEAR_DELAY_MS + SELF_CLEAR_GIVE_UP_MS
    clipClearHandler.postDelayed({ trySelfClear(token, deadline, 0) }, SELF_CLEAR_DELAY_MS)
}

private fun ClipboardManager.trySelfClear(token: Long, deadlineMs: Long, attempt: Int) {
    try {
        val desc = primaryClipDescription
        Log.i(CLIP_TAG, "self-clear readable=${desc != null} ours=${desc?.extras?.getLong(OWN_CLIP_EXTRA) == token}")
        if (desc == null) {
            scheduleRetry(token, deadlineMs, attempt)
            return
        }
        if (desc.extras?.getLong(OWN_CLIP_EXTRA) == token) {
            clearPrimaryClip()
        }
        // Readable and not ours (the user copied something else): done.
    } catch (e: Exception) {
        Log.i(CLIP_TAG, "self-clear failed: ${e.javaClass.simpleName}")
        scheduleRetry(token, deadlineMs, attempt)
    }
}

/** Exponential backoff (30 s, 60 s, … capped at 5 min) until [deadlineMs], then give up:
 *  the process is not woken every 30 s indefinitely while backgrounded. If the process
 *  dies first the clip stays — no in-process timer can do better; the next sensitive
 *  copy re-arms a clear with its own token. */
private fun ClipboardManager.scheduleRetry(token: Long, deadlineMs: Long, attempt: Int) {
    val now = System.currentTimeMillis()
    if (now >= deadlineMs) {
        Log.i(CLIP_TAG, "self-clear giving up after ${SELF_CLEAR_GIVE_UP_MS} ms unreadable")
        return
    }
    val delay = minOf(SELF_CLEAR_RETRY_MS shl attempt.coerceAtMost(4), 5 * 60 * 1000L)
    clipClearHandler.postDelayed({ trySelfClear(token, deadlineMs, attempt + 1) }, minOf(delay, deadlineMs - now))
}
