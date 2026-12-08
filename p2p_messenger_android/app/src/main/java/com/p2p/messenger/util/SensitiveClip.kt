package com.p2p.messenger.util

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.os.Handler
import android.os.Looper
import android.os.PersistableBundle
import android.util.Log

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
// ponytail: gives up after ~2 h in the background (or on an empty board,
// which reads the same as no access); the clip then stays as before.
private const val SELF_CLEAR_MAX_RETRIES = 240
private val clipClearHandler = Handler(Looper.getMainLooper())
private const val CLIP_TAG = "TypeonClip"

private fun ClipboardManager.scheduleSelfClear(token: Long) {
    clipClearHandler.removeCallbacksAndMessages(null)
    clipClearHandler.postDelayed({ trySelfClear(token, 0) }, SELF_CLEAR_DELAY_MS)
}

private fun ClipboardManager.trySelfClear(token: Long, retries: Int) {
    try {
        val desc = primaryClipDescription
        Log.i(CLIP_TAG, "self-clear try=$retries readable=${desc != null} ours=${desc?.extras?.getLong(OWN_CLIP_EXTRA) == token}")
        if (desc == null) {
            if (retries < SELF_CLEAR_MAX_RETRIES) {
                clipClearHandler.postDelayed({ trySelfClear(token, retries + 1) }, SELF_CLEAR_RETRY_MS)
            }
            return
        }
        if (desc.extras?.getLong(OWN_CLIP_EXTRA) == token) {
            clearPrimaryClip()
        }
    } catch (e: Exception) {
        Log.i(CLIP_TAG, "self-clear failed: ${e.javaClass.simpleName}")
    }
}
