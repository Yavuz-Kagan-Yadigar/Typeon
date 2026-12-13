package com.p2p.messenger.util

import com.google.android.material.dialog.MaterialAlertDialogBuilder
import android.content.Context
import androidx.appcompat.app.AlertDialog
import com.p2p.messenger.R

/**
 * Images and videos open in the app's own viewer. Anything else goes to an
 * outside app that talks to the network outside Tor (a web page or SVG can
 * load remote content), so ask once before handing it over.
 */
fun confirmExternalOpen(context: Context, mime: String?, go: () -> Unit) {
    // Case-insensitive: a provider returning "IMAGE/SVG+XML" must not skip the confirm.
    val mimeLower = mime?.lowercase(java.util.Locale.US)
    // SVG is an image type but can load remote URLs ("Open with" sends it to a browser).
    if (mimeLower != null && ((mimeLower.startsWith("image/") && !mimeLower.contains("svg")) || mimeLower.startsWith("video/"))) {
        go()
        return
    }
    MaterialAlertDialogBuilder(context)
        .setTitle(R.string.external_open_title)
        .setMessage(R.string.external_open_message)
        .setPositiveButton(R.string.external_open_continue) { _, _ -> go() }
        .setNegativeButton(android.R.string.cancel, null)
        .show()
}
