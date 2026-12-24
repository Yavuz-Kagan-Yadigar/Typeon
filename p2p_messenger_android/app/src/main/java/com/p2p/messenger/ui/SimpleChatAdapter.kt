package com.p2p.messenger.ui

import android.graphics.Typeface
import android.text.format.Formatter
import android.view.Gravity
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.Button
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.TextView
import androidx.recyclerview.widget.RecyclerView
import com.google.android.material.color.MaterialColors
import com.google.android.material.progressindicator.LinearProgressIndicator
import com.google.android.material.slider.Slider
import com.p2p.messenger.R
import com.p2p.messenger.util.AvatarUtil
import com.p2p.messenger.util.Transcriber
import com.p2p.messenger.util.Transcripts
import com.p2p.messenger.util.formatAbsoluteTime
import java.util.Locale
import kotlin.math.roundToInt

/**
 * Minimal markdown for text bubbles (BIP-style superset): `*text*` and
 * `**text**` bold, `/text/` and `_text_` italic, `-text-` underline,
 * `~text~` strikethrough, `` `code` `` mono and ```code block``` mono block.
 * Markers are removed and spans applied; an unmatched marker stays literal,
 * so plain text renders exactly as before. Tokens are matched in one pass in
 * priority order (code block first, then code, then `**`, `*`, `/../`, `_.._`,
 * `-..-`, `~..~`), which is the single-pass form of sequential regex
 * replacements and keeps markers inside code literal. `/`, `_` and `-` tokens
 * may not touch alphanumerics at their outer edges, so URLs and snake_case
 * words are not half-formatted. Applied only to Text message bodies in the
 * adapter's text bind (never to quotes, captions or attachment names);
 * mentions/quotes/linkify run after this in the adapter.
 */
internal object TextFormatting {
    private val TOKEN = Regex(
        "```[\\s\\S]*?```" +
            "|`[^`\\n]+?`" +
            "|\\*\\*[^*\\n]+?\\*\\*" +
            "|\\*[^*\\n]+?\\*" +
            "|(?<![A-Za-z0-9_/:])/(?=[^\\s/])[^/\\n]+?(?<=[^\\s/])/(?![A-Za-z0-9_/:])" +
            "|(?<![A-Za-z0-9_])_(?=[^\\s_])[^_\\n]+?(?<=[^\\s_])_(?![A-Za-z0-9_])" +
            "|(?<![A-Za-z0-9])-(?=[^\\s-])[^\\-\\n]+?(?<=[^\\s-])-(?![A-Za-z0-9])" +
            "|~[^~\\n]+?~",
        RegexOption.DOT_MATCHES_ALL
    )

    fun format(text: String): CharSequence {
        if (text.none { it == '*' || it == '`' || it == '/' || it == '_' || it == '-' || it == '~' }) return text
        val out = android.text.SpannableStringBuilder()
        var pos = 0
        for (m in TOKEN.findAll(text)) {
            out.append(text, pos, m.range.first)
            val raw = m.value
            val body = when {
                raw.startsWith("```") -> raw.removePrefix("```").removeSuffix("```").trim('\n')
                raw.startsWith("**") -> raw.substring(2, raw.length - 2)
                raw.startsWith("`") || raw.startsWith("*") || raw.startsWith("/") ||
                    raw.startsWith("_") || raw.startsWith("-") || raw.startsWith("~") ->
                    raw.substring(1, raw.length - 1)
                else -> raw
            }
            val start = out.length
            out.append(body)
            val end = out.length
            when {
                raw.startsWith("```") || raw.startsWith("`") ->
                    out.setSpan(android.text.style.TypefaceSpan("monospace"), start, end, android.text.Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
                raw.startsWith("**") || raw.startsWith("*") ->
                    out.setSpan(android.text.style.StyleSpan(Typeface.BOLD), start, end, android.text.Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
                raw.startsWith("/") || raw.startsWith("_") ->
                    out.setSpan(android.text.style.StyleSpan(Typeface.ITALIC), start, end, android.text.Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
                raw.startsWith("-") ->
                    out.setSpan(android.text.style.UnderlineSpan(), start, end, android.text.Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
                raw.startsWith("~") ->
                    out.setSpan(android.text.style.StrikethroughSpan(), start, end, android.text.Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
            }
            pos = m.range.last + 1
        }
        out.append(text, pos, text.length)
        return out
    }

    /** Wraps the composer selection (or the whole text when nothing is selected) in [markers]. */
    fun wrapSelection(editable: android.text.Editable, markers: String) {
        val selStart = android.text.Selection.getSelectionStart(editable)
        val selEnd = android.text.Selection.getSelectionEnd(editable)
        val start = if (selStart in 0..editable.length && selEnd in 0..editable.length && selStart != selEnd)
            minOf(selStart, selEnd) else 0
        val end = if (selStart in 0..editable.length && selEnd in 0..editable.length && selStart != selEnd)
            maxOf(selStart, selEnd) else editable.length
        if (start == end) return
        if (markers.length == 6) { // code block: fences on their own lines
            editable.insert(start, "```\n"); editable.insert(end + 4, "\n```")
            android.text.Selection.setSelection(editable, end + 8)
        } else {
            editable.insert(end, markers); editable.insert(start, markers)
            // Keep the wrapped text selected, so formatting can be toggled/inspected.
            android.text.Selection.setSelection(editable, start, end + markers.length)
        }
    }

    fun wrapAsCodeBlock(editable: android.text.Editable) {
        val start = 0; val end = editable.length
        editable.insert(start, "```\n"); editable.insert(end + 4, "\n```")
    }

    /** Paste-as-code detection for the composer watcher: a large multi-line paste
     *  that is not already fenced gets fenced as a code block. Returns true if applied. */
    fun wrapPastedAsCode(editable: android.text.Editable, start: Int, count: Int): Boolean {
        if (count < 40 || start < 0 || start + count > editable.length) return false
        val inserted = editable.subSequence(start, start + count).toString()
        if (!inserted.contains('\n') || inserted.trim().startsWith("```")) return false
        // A quote inserted by swipe-to-reply (Quote.insert) is a programmatic
        // insert with the same shape (long, contains '\n'), not a paste.
        // Fencing it left stray ``` lines above and below the quote box.
        if (inserted.contains('\u2062')) return false
        editable.insert(start + count, "\n```")
        editable.insert(start, "```\n")
        android.text.Selection.setSelection(editable, start + count + 8)
        return true
    }

    /**
     * Live preview in the composer: applies the same spans as [format] to the
     * text inside each marker pair, as the user types. The markers themselves
     * stay in the text (they are what gets sent and what the bubble renderer
     * consumes); only the inner text is styled, so typing inside a pair keeps
     * the style. Quote boxes are another watcher's spans and are left alone.
     */
    fun attachLiveFormatting(edit: android.widget.EditText) {
        var applying = false
        edit.addTextChangedListener(object : android.text.TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) {}
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {}
            override fun afterTextChanged(s: android.text.Editable?) {
                if (applying || s == null) return
                applying = true
                try {
                    for (span in s.getSpans(0, s.length, android.text.style.StyleSpan::class.java)) s.removeSpan(span)
                    for (span in s.getSpans(0, s.length, android.text.style.UnderlineSpan::class.java)) s.removeSpan(span)
                    for (span in s.getSpans(0, s.length, android.text.style.StrikethroughSpan::class.java)) s.removeSpan(span)
                    for (span in s.getSpans(0, s.length, android.text.style.TypefaceSpan::class.java)) s.removeSpan(span)
                    for (span in s.getSpans(0, s.length, android.text.style.ForegroundColorSpan::class.java)) s.removeSpan(span)
                    val text = s.toString()
                    if (text.none { it == '*' || it == '`' || it == '/' || it == '_' || it == '-' || it == '~' }) return
                    // The marker characters themselves are greyed out, so the
                    // eye lands on the styled text between them.
                    val markerColor = androidx.core.graphics.ColorUtils.setAlphaComponent(edit.currentTextColor, 0x59)
                    for (m in TOKEN.findAll(text)) {
                        val raw = m.value
                        var bodyStart = m.range.first
                        var bodyEnd = m.range.last + 1
                        when {
                            raw.startsWith("```") -> {
                                bodyStart += 3; bodyEnd -= 3
                                while (bodyStart < bodyEnd && text[bodyStart] == '\n') bodyStart++
                                while (bodyEnd > bodyStart && text[bodyEnd - 1] == '\n') bodyEnd--
                            }
                            raw.startsWith("**") -> { bodyStart += 2; bodyEnd -= 2 }
                            else -> { bodyStart += 1; bodyEnd -= 1 }
                        }
                        if (bodyStart >= bodyEnd) continue
                        val span: Any = when {
                            raw.startsWith("```") || raw.startsWith("`") ->
                                android.text.style.TypefaceSpan("monospace")
                            raw.startsWith("**") || raw.startsWith("*") ->
                                android.text.style.StyleSpan(Typeface.BOLD)
                            raw.startsWith("/") || raw.startsWith("_") ->
                                android.text.style.StyleSpan(Typeface.ITALIC)
                            raw.startsWith("-") -> android.text.style.UnderlineSpan()
                            else -> android.text.style.StrikethroughSpan()
                        }
                        s.setSpan(span, bodyStart, bodyEnd, android.text.Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
                        val fenceLen = when {
                            raw.startsWith("```") -> 3
                            raw.startsWith("**") -> 2
                            else -> 1
                        }
                        s.setSpan(android.text.style.ForegroundColorSpan(markerColor), m.range.first, m.range.first + fenceLen, android.text.Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
                        s.setSpan(android.text.style.ForegroundColorSpan(markerColor), m.range.last + 1 - fenceLen, m.range.last + 1, android.text.Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
                    }
                } finally {
                    applying = false
                }
            }
        })
    }

    /** Formatting choices dialog, shown from a long press on the compose "+" button.
     *  Wrap markers: Bold `*..*`, Italic `/../`, Underline `-..-`, Code `` `..` ``,
     *  Code block ``` ```..``` ```, plus Paste-as-code (whole text fenced). */
    fun showFormattingDialog(activity: androidx.appcompat.app.AppCompatActivity, input: android.widget.EditText) {
        val kinds = listOf(
            activity.getString(R.string.feature_format_bold) to "*",
            activity.getString(R.string.feature_format_italic) to "/",
            activity.getString(R.string.ui2_format_underline) to "-",
            activity.getString(R.string.feature_format_code) to "`",
        )
        val labels = kinds.map { it.first } +
            activity.getString(R.string.feature_format_code_block) +
            activity.getString(R.string.feature_paste_as_code)
        com.google.android.material.dialog.MaterialAlertDialogBuilder(activity)
            .setTitle(activity.getString(R.string.ui2_format_title))
            .setItems(labels.toTypedArray()) { _, which ->
                if (which < kinds.size) wrapSelection(input.text, kinds[which].second)
                else if (which == kinds.size) wrapSelection(input.text, "``````") // 6-char sentinel => code block
                else wrapAsCodeBlock(input.text)
            }
            .setNegativeButton(android.R.string.cancel, null)
            .show()
    }
}

/**
 * Minimal adapter that draws the message bubbles of one chat screen.
 * Storage is not here (see ChatActivity). GroupChatActivity uses the same adapter;
 * `senderName` is filled only there.
 *
 * Every `Item` carries a stable `messageId` (the Rust `MessagePacketHeader.message_id`),
 * so an incoming edit or delete finds its row (`applyEdit` / `applyDelete`).
 * Deleted messages stay in the list as a "This message was deleted" placeholder,
 * so positions do not shift.
 */
class SimpleChatAdapter(private val items: MutableList<Item>) : RecyclerView.Adapter<SimpleChatAdapter.BubbleViewHolder>() {

    companion object {
        private val MENTION_RE = Regex("@\\S+")
        /** One thread for download cancels: repeated taps queue instead of each spawning a thread. */
        private val cancelPool = java.util.concurrent.Executors.newSingleThreadExecutor()
        /** Share-contact card states (Item.introCardState), resolved by ChatActivity. */
        const val INTRO_CARD_PENDING = 1
        const val INTRO_CARD_APPROVED = 2
        const val INTRO_CARD_DECLINED = 3
        const val INTRO_CARD_EXPIRED = 4
        private const val GROUP_WINDOW_MS = 2 * 60 * 1000L
        private const val ORDER_MAX_AGE_MS = 31L * 24 * 60 * 60 * 1000
        /** Attachment preview decodes run on one shared background thread, not per adapter. */
        private val previewDecoder = java.util.concurrent.Executors.newSingleThreadExecutor { r ->
            Thread(r, "preview-decode").apply { isDaemon = true }
        }
    }

    /** SCHEDULED: waits at the recipient's server until `sentAtMs` (core scheduled.rs); once that time passes it reads as SENT. */
    enum class Status { PENDING, SENT, ERROR, SCHEDULED }

    /** A rounded pill behind one "@word". [fg] null keeps the text colour. One word never wraps, so a span fits. */
    private class MentionPill(private val bg: Int, private val fg: Int?) : android.text.style.ReplacementSpan() {
        private val pad = 4f * android.content.res.Resources.getSystem().displayMetrics.density
        override fun getSize(paint: android.graphics.Paint, text: CharSequence, start: Int, end: Int, fm: android.graphics.Paint.FontMetricsInt?): Int {
            fm?.let { paint.getFontMetricsInt(it) }
            return (paint.measureText(text, start, end) + 2 * pad).toInt()
        }
        override fun draw(canvas: android.graphics.Canvas, text: CharSequence, start: Int, end: Int, x: Float, top: Int, y: Int, bottom: Int, paint: android.graphics.Paint) {
            val color = paint.color
            val r = android.graphics.RectF(x, y + paint.ascent(), x + paint.measureText(text, start, end) + 2 * pad, y + paint.descent())
            paint.color = bg
            canvas.drawRoundRect(r, r.height() / 2, r.height() / 2, paint)
            paint.color = fg ?: color
            canvas.drawText(text, start, end, x + pad, y.toFloat(), paint)
            paint.color = color
        }
    }

    /** Group chats: member names that are shown bold ("@Name") in bubbles. */
    var mentionNames: List<String> = emptyList()

    /** Bolds "@Name" for known members. "@everyone" is always a tag (accent pill, on-accent text);
     *  a message that mentions me also bolds every "@word". */
    private fun markMentions(view: View, text: android.text.Spannable, mentionsMe: Boolean): Boolean {
        var any = false
        // High contrast: the accent as background, colorOnPrimary (black) text. Otherwise a translucent yellow.
        // Resolved lazily: most bubbles have no @mention and never need them.
        val hc = com.p2p.messenger.util.ThemePrefs.isHighContrast(view.context)
        val accent by lazy { MaterialColors.getColor(view, androidx.appcompat.R.attr.colorPrimary) }
        val onAccent by lazy { MaterialColors.getColor(view, com.google.android.material.R.attr.colorOnPrimary) }
        val bg by lazy { if (hc) accent else 0x55FFC107 }
        // Ranges already carrying the accent pill, so the mentions-me pass never adds a second pill on top.
        val tagged = mutableListOf<IntRange>()
        fun mark(start: Int, end: Int, highlight: Boolean, tag: Boolean = false) {
            text.setSpan(android.text.style.StyleSpan(Typeface.BOLD), start, end, android.text.Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
            when {
                tag -> {
                    text.setSpan(MentionPill(accent, onAccent), start, end, android.text.Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
                    tagged += start until end
                }
                highlight -> text.setSpan(
                    MentionPill(bg, if (hc) onAccent else null),
                    start, end, android.text.Spanned.SPAN_EXCLUSIVE_EXCLUSIVE,
                )
            }
            any = true
        }
        for (name in mentionNames) {
            // @everyone is handled by the dedicated boundary-checked pass below;
            // tagging it here too would accent "@everyoneish" prefixes.
            if (name.equals("everyone", ignoreCase = true)) continue
            var i = text.indexOf("@$name")
            while (i >= 0) {
                mark(i, i + name.length + 1, false)
                i = text.indexOf("@$name", i + 1)
            }
        }
        // @everyone is a fixed keyword, so it is tagged even before the member
        // list has loaded. Same boundary rule as the send side (isLetterOrDigit)
        // and locale-safe (regionMatches, not lowercase()).
        val everyone = "@everyone"
        var at = text.indexOf('@')
        while (at >= 0) {
            val end = at + everyone.length
            if (end <= text.length
                && text.regionMatches(at, everyone, 0, everyone.length, ignoreCase = true)
                && (end == text.length || !text[end].isLetterOrDigit())
                && tagged.none { tag -> tag.first <= at && end - 1 <= tag.last }
            ) {
                mark(at, end, false, tag = true)
            }
            at = text.indexOf('@', at + 1)
        }
        if (mentionsMe) MENTION_RE.findAll(text).forEach {
            val range = it.range
            // Overlap, not just containment: "@everyone," matches past the
            // tagged range (trailing comma), and a second pill must not cover it.
            if (tagged.none { tag -> range.first <= tag.last && range.last >= tag.first }) {
                mark(range.first, range.last + 1, true)
            }
        }
        return any
    }

    /** 1:1 chats: label used for the peer's quoted messages. */
    var peerName: () -> String? = { null }
    /** Group chats: sender identity id -> name colour (see GroupChatActivity). */
    var senderColors: Map<String, Int> = emptyMap()

    /** Inline quote (see util.Quote). Shows the quoted message's own text when it is
     *  available locally; otherwise the sender's preview with no label. */
    private fun quoteOf(ctx: android.content.Context, id: String, preview: String): Pair<String?, String> {
        val t = items.firstOrNull { it.messageId == id } ?: return null to preview
        val label = if (t.isMine) ctx.getString(R.string.lbl_you) else t.senderName?.takeIf { it.isNotEmpty() } ?: peerName() ?: ""
        val text = when {
            t.isDeleted -> ctx.getString(R.string.msg_deleted)
            t.attachment != null -> ctx.getString(R.string.lbl_attachment_reply_preview, t.attachment!!.fileName)
            else -> com.p2p.messenger.util.Quote.ownText(com.p2p.messenger.util.Forward.strip(t.text)).takeWholeChars(120)
        }
        return label to text
    }

    /** Decoded attachment previews by file id. A rebind does not decode again. */
    private val previewCache = object : android.util.LruCache<String, android.graphics.Bitmap>(24 * 1024 * 1024) {
        override fun sizeOf(key: String, value: android.graphics.Bitmap): Int = value.byteCount
    }

    /** `applySeen` / `lastSeenAvatars`. `displayName` is used only to draw an initial badge
     *  when the person has no photo (see AvatarUtil). */
    data class SeenByViewer(val avatarJpeg: ByteArray?, val displayName: String)

    /** Attachment state (see P2PLib.prepareAndSendFile / downloadFile and the "file_*" poll events). */
    enum class AttachmentStatus { OFFERED, DOWNLOADING, COMPLETE, FAILED }

    data class AttachmentInfo(
        val fileId: String,
        val fileName: String,
        val mimeType: String,
        val totalSize: Long,
        var status: AttachmentStatus,
        var bytesDone: Long = 0,
        /** Download start time in ms. Set on the first "file_progress" event.
         *  Remaining time is computed from the average speed (bytesDone / elapsed). */
        var downloadStartedAt: Long = 0L,
        /** Small 480p / 85% JPEG cover made by the sender (photo and video only). When present,
         *  it is shown in `bindAttachment` before the full file is downloaded. */
        var previewJpeg: ByteArray? = null,
        /** Voice messages only (mimeType starts with "audio/"). See Rust `FileOffer.duration_ms`. */
        var durationMs: Int? = null,
        /** The three fields below mirror voice playback only. The chat screen's MediaPlayer
         *  owns them (see `updateVoicePlayback`). */
        var isPlaying: Boolean = false,
        var playbackPositionMs: Int = 0,
        var playbackSpeed: Float = 1f,
        /** Group chats only: the sender this attachment is downloaded from with `downloadFile`.
         *  1:1 chats do not need it (ChatActivity uses its `peerDeviceFingerprint`). */
        var peerDeviceFingerprint: String = "",
        /** Rust `FileOffer.sticker`: drawn without a frame (see `bindSticker`). */
        var isSticker: Boolean = false
    )

    data class Item(
        /** Retry of a failed message. `var`: the retry replaces the message id of THIS bubble
         *  with the new send's id (see `retryMessage`). No second bubble is created. */
        var messageId: String,
        var text: String,
        val isMine: Boolean,
        val timestamp: Long = System.currentTimeMillis(),
        /** Received messages (`!isMine`) only: the sender's own send time (Rust
         *  `MessageContent::Text.sent_at_ms`). Shown next to `timestamp` (local receive time),
         *  for example "10:42 (sent at: 10:41)". `null` or `0` means unknown (older sender,
         *  or loaded from local history). Then only `timestamp` is shown. */
        val sentAtMs: Long? = null,
        var status: Status = Status.SENT,
        var isEdited: Boolean = false,
        /** The row came from the contact's history answer, not from a live event. */
        val viaSync: Boolean = false,
        /** Group chats only: display name of the member who relayed this row unverified (Rust `ArchivedMessage.relayed_by`). */
        val relayedByName: String? = null,
        var isDeleted: Boolean = false,
        /** Group chats only. Shown when the message is not mine. */
        val senderName: String? = null,
        /** Group chats only: the raw `identity_id` of the sender (this device's own identity when
         *  `isMine`). `senderName` is the resolved display name. When a reply starts, this value
         *  is sent as `reply_to_sender_identity_id`. The receiver uses it as a fallback to
         *  resolve the name when the replied-to message is not stored locally (see `resolveReplyLabel`). */
        val senderIdentityId: String? = null,
        /** Group chats only, shown with `senderName`. See AvatarUtil (initial badge when no photo). */
        val senderAvatarJpeg: ByteArray? = null,
        /** When set, this row is a file attachment bubble, not text. `messageId` is then the `file_id`. */
        var attachment: AttachmentInfo? = null,
        /** Summary of the reactions on this message, for example "👍2 ❤️". Empty means none.
         *  Rust computes it (`reactions_summary`) and sends the same string in history JSON and in
         *  the live `reaction` event. The adapter does not count anything itself. */
        var reactions: String = "",
        /** Group text that @mentions me (see Rust `mentions_me`). */
        val mentionsMe: Boolean = false,
        /** Caption drawn under an attachment bubble. Empty means none. Text messages do not use
         *  it (their text is `text`). */
        var caption: String = "",
        /** Id of the message this one replies to: the stable id (`message_id` in 1:1,
         *  `group_message_local_id` in groups). When set, a small quote box is drawn in the bubble.
         *  Tapping it scrolls the chat to that message (see `onBindViewHolder` / `onReplyPreviewClick`). */
        var replyToMessageId: String? = null,
        /** Short text summary of the replied-to message, embedded by the sender. The receiver
         *  does NOT need to have that message archived locally. */
        var replyToPreview: String? = null,
        /** Label shown in the quote box for the replied-to person: fixed "You" (R.string.lbl_you)
         *  in 1:1, or the replied-to sender's name in groups. The caller (ChatActivity /
         *  GroupChatActivity) already knows the name, so no id lookup happens here. */
        var replyToSenderLabel: String? = null,
        /** Group messages only: the raw `identity_id` of the replied-to message's sender
         *  (Rust `MessageContent::Text.reply_to_sender_identity_id`). The caller that builds
         *  `replyToSenderLabel` (GroupChatActivity.resolveReplyLabel) falls back to this value
         *  when the replied-to message is not stored on this device. It maps the id to a name
         *  through the contact list (`resolveContactByIdentity`). */
        var replyToSenderIdentityId: String? = null,
        /** Disappearing message: the timer in seconds (Rust `MessageContent::Text.expire_secs`), 0 = an ordinary message. */
        var expireSecs: Int = 0,
        /** When it goes, this device's clock (ms). A received one holds a later cap until it is on screen (see `disappearTick`). */
        var expireAtMs: Long = 0L,
        /** A photo or video opened once (Rust `FileOffer.view_once`): no preview, no copy out; a received one opens in the
         *  protected viewer and is gone when it closes, my own never opens. Always disappearing too (`expireSecs`). */
        var viewOnce: Boolean = false,
        /** A view-once file this device opened: only its "opened" row is left (Rust `AttachmentSummary.view_once_opened`). */
        var viewOnceOpened: Boolean = false,
        /** Share-contact card (local-only marker row archived by the core at share time, never sent):
         *  placeholders until C's consent, then the shared contact's name/photo. State is one of the
         *  INTRO_CARD_* constants, resolved by ChatActivity.refreshIntroCards. */
        val introCardIntroId: String? = null,
        val introCardBIdentityId: String? = null,
        val introCardExpiresAtMs: Long = 0L,
        var introCardState: Int = 0,
        var introCardName: String? = null,
        var introCardAvatarJpeg: ByteArray? = null
    ) {
        /** Sort key of the row: the sender's send time (`sentAtMs`), or this device's receive or
         *  create time (`timestamp`) when unknown. A late-delivered message goes to its SEND
         *  position, not the bottom (see `addMessage`).
         *
         *  Known limit: this is the sender's raw local clock, not a synchronised logical clock.
         *  Two devices of one identity that send in the same second, with clock skew, can
         *  interleave out of order. A fix needs a per-identity logical counter (new wire field,
         *  DB column, sync over `SiblingEcho`). Not done: the gain is small and a wrong
         *  implementation could break ordering in general. */
        val orderKey: Long get() = sentAtMs?.takeIf { it > 0 }
            // The sender's clock is only trusted within bounds: a message cannot have been
            // sent after we received it, and not more than ORDER_MAX_AGE_MS before. A clock far
            // ahead is clamped to the receive time, so it cannot pin the message to the bottom.
            ?.coerceIn(timestamp - ORDER_MAX_AGE_MS, timestamp) ?: timestamp
    }

    /** Called on long press of one of my own messages. The Edit / Delete menu is shown by
     *  ChatActivity / GroupChatActivity; the adapter only passes the item. */
    /** The bubble view comes along: the menu opens next to it. */
    var onItemLongPress: ((Item, View) -> Unit)? = null
    /** Called on double tap of a text message (not while selecting). The view is the bubble, to anchor the quick-reaction bar. */
    var onItemDoubleTap: ((Item, View) -> Unit)? = null
    /** Called when the "Download" button of an attachment bubble, or a completed attachment, is tapped. */
    var onAttachmentClick: ((Item) -> Unit)? = null
    /** Called on long press of a completed attachment bubble (for example to open the
     *  "save to Downloads/P2P" menu). Enabled only when `AttachmentStatus.COMPLETE`. */
    var onAttachmentLongClick: ((Item, View) -> Unit)? = null
    /** Called when the play / pause button of a voice bubble is tapped. ChatActivity runs the
     *  real playback with one shared MediaPlayer; the adapter only passes the item. */
    var onVoicePlayClick: ((Item) -> Unit)? = null
    /** Called when the speed badge (1x / 1.25x / ... / 2x / 0.25x / ...) is tapped. */
    var onVoiceSpeedClick: ((Item) -> Unit)? = null
    /** Called when the user drags and releases a voice slider. The target position is in ms. */
    var onVoiceSeek: ((Item, Int) -> Unit)? = null
    /** Called when the small quote box inside a bubble is tapped. The target `replyToMessageId`
     *  is passed; the caller (ChatActivity / GroupChatActivity) scrolls to that message. */
    var onReplyPreviewClick: ((String) -> Unit)? = null

    /** In-place editing (see [startEditInline]): the message being edited and its
     *  unsaved draft, kept here so a scroll-off rebind does not lose typed text. */
    private var editingMessageId: String? = null
    private var editingDraft: String? = null
    /** The message currently being edited in place, if any. Callers compare it
     *  against the edited item before cancelling, so a late failure for an
     *  earlier edit does not cancel a newer edit. */
    internal val currentEditingMessageId: String? get() = editingMessageId
    /** True while a Save-triggered edit commit is in flight: further Save taps
     *  are ignored until [applyEdit] (success) or [cancelEditInline] (failure)
     *  clears it. Also marks an [applyEdit] for the editing message as ours. */
    internal var editCommitInFlight = false
    /** Set by the chat screen before [startEditInline]: runs the edit JNI for the
     *  bubble's edited text. A successful result comes back through [applyEdit]. */
    var onEditCommit: ((Item, String) -> Unit)? = null
    /** Focus+keyboard for the editor is still owed (set by [startEditInline],
     *  consumed by the bind-time post once the editor is laid out). */
    private var editFocusPending = false

    /** Starts editing [item] inside its own bubble (no dialog). The caller sets
     *  [onEditCommit] first. Scheduled (not-yet-due, hidden) items keep the dialog. */
    fun startEditInline(item: Item) {
        val idx = indexOfMessageId(item.messageId)
        if (idx < 0) return
        val previousId = editingMessageId
        if (previousId != null && previousId != item.messageId) {
            val previousIdx = indexOfMessageId(previousId)
            if (previousIdx >= 0) notifyItemChanged(previousIdx)
        }
        editingMessageId = item.messageId
        editingDraft = null
        editFocusPending = true
        editCommitInFlight = false
        notifyItemChanged(idx)
        recyclerView?.scrollToPosition(idx)
    }

    /** Abandons the in-place edit, restoring the bubble's text. */
    fun cancelEditInline() {
        val id = editingMessageId ?: return
        editingMessageId = null
        editingDraft = null
        editFocusPending = false
        editCommitInFlight = false
        val idx = indexOfMessageId(id)
        if (idx >= 0) notifyItemChanged(idx)
    }

    /** Multi-select (see [MessageSelection]): selected message ids, any mix of types.
     *  While anything is selected, tap and long press toggle the row instead of acting. */
    val selectedIds = LinkedHashSet<String>()
    var onSelectionChanged: (() -> Unit)? = null
    val selecting get() = selectedIds.isNotEmpty()
    private var recyclerView: RecyclerView? = null

    /** Selected items, in chat order. */
    fun selectedItems(): List<Item> = items.filter { it.messageId in selectedIds && !it.isDeleted }

    fun toggleSelection(item: Item) {
        // A disappearing message is never picked: selection copies and forwards.
        // A share-contact card is a local marker row: never part of a bulk copy/forward/delete.
        if (item.isDeleted || Disappear.locked(item) || item.introCardIntroId != null) return
        if (!selectedIds.remove(item.messageId)) selectedIds.add(item.messageId)
        val i = indexOfMessageId(item.messageId)
        if (i >= 0) notifyItemChanged(i)
        onSelectionChanged?.invoke()
    }

    fun clearSelection() {
        if (selectedIds.isEmpty()) return
        val was = selectedIds.toList()
        selectedIds.clear()
        was.forEach { id -> indexOfMessageId(id).takeIf { it >= 0 }?.let { notifyItemChanged(it) } }
        onSelectionChanged?.invoke()
    }

    private fun longPress(item: Item, menu: ((Item) -> Unit)?) {
        if (selecting) toggleSelection(item) else menu?.invoke(item)
    }

    private var touchListener: RecyclerView.SimpleOnItemTouchListener? = null
    private var attachedRv: RecyclerView? = null

    /** While selecting, a tap anywhere on a row toggles it. Handled on ACTION_UP, so scrolling
     *  still works and the row's own click receives a CANCEL. */
    override fun onAttachedToRecyclerView(rv: RecyclerView) {
        // Reattaching this adapter to the same RecyclerView must not stack listeners.
        if (attachedRv === rv && touchListener != null) return
        attachedRv = rv
        recyclerView = rv
        val taps = android.view.GestureDetector(rv.context, object : android.view.GestureDetector.SimpleOnGestureListener() {
            override fun onSingleTapUp(e: android.view.MotionEvent) = true
        })
        // Separate detector: a double-tap listener on `taps` would swallow the second tap's
        // `onSingleTapUp`, so quick taps while selecting would toggle only once.
        val doubleTaps = android.view.GestureDetector(rv.context, object : android.view.GestureDetector.SimpleOnGestureListener() {
            override fun onDoubleTap(e: android.view.MotionEvent): Boolean {
                if (selecting) return false
                val child = rv.findChildViewUnder(e.x, e.y) ?: return false
                val holder = rv.getChildViewHolder(child) as? BubbleViewHolder ?: return false
                val item = items.getOrNull(holder.bindingAdapterPosition) ?: return false
                if (item.isDeleted || item.attachment != null || item.introCardIntroId != null) return false
                onItemDoubleTap?.invoke(item, holder.bubble)
                return true
            }
        })
        val listener = object : RecyclerView.SimpleOnItemTouchListener() {
            override fun onInterceptTouchEvent(rv: RecyclerView, e: android.view.MotionEvent): Boolean {
                doubleTaps.onTouchEvent(e)
                val tap = taps.onTouchEvent(e) && e.actionMasked == android.view.MotionEvent.ACTION_UP
                if (!tap || !selecting) return false
                val child = rv.findChildViewUnder(e.x, e.y) ?: return true
                items.getOrNull(rv.getChildAdapterPosition(child))?.let { toggleSelection(it) }
                return true
            }
        }
        touchListener = listener
        rv.addOnItemTouchListener(listener)
    }

    /** Playback progress is pushed straight into the ViewHolder that is on screen, instead of
     *  calling a full `notifyItemChanged` every frame (see `tickVoicePlayback`). While the user
     *  drags the slider (`userSeekingFileIds`) programmatic updates are skipped, so the thumb
     *  does not jump back. */
    private val boundVoiceHolders = mutableMapOf<String, BubbleViewHolder>()
    private val userSeekingFileIds = mutableSetOf<String>()

    /** A sticker bubble's picture, resolved off the main thread (see StickerPicker.provideBubbleImages). */
    var stickerImageProvider: ((fileId: String, done: (android.graphics.drawable.Drawable?) -> Unit) -> Unit)? = null

    private val stickerImages = object : android.util.LruCache<String, android.graphics.drawable.Drawable>(STICKER_CACHE_BYTES) {
        override fun sizeOf(key: String, value: android.graphics.drawable.Drawable): Int = stickerDrawableBytes(value)
    }
    /** Decode in progress: no second request for the same file. */
    private val stickerPending = mutableSetOf<String>()

    /** Consecutive messages from the same sender within this time window are drawn as one group
     *  (tighter spacing, one trailing timestamp, sender name and avatar shown once), like
     *  WhatsApp and Telegram. */
    private fun isSameSender(a: Item, b: Item): Boolean {
        if (a.isMine != b.isMine) return false
        return a.isMine || a.senderIdentityId == b.senderIdentityId
    }

    private fun isGroupedWithPrevious(position: Int): Boolean {
        if (position <= 0) return false
        val prev = items[position - 1]
        val cur = items[position]
        // The "new messages" divider (UnreadMarker) sits above this row.
        if (cur.messageId == unreadDividerId) return false
        if (prev.isDeleted || cur.isDeleted) return false
        if (scheduledAt(prev) != null || scheduledAt(cur) != null) return false
        // A frameless sticker never joins a group with its neighbours.
        if (isSticker(cur) || isSticker(prev)) return false
        // A message with a quote box does not join the group with the one before it. The quote box
        // sits ABOVE the bubble as a separate block, so it adds a gap between the bubbles, and the
        // merged outline (see MergedBubbleDecoration) would paint over the quote. A quoted message
        // is a new visual start anyway.
        if (cur.replyToMessageId != null) return false
        if (!isSameSender(prev, cur)) return false
        // Groups follow send order, like the sort: messages sent hours apart and delivered
        // together do not form one group.
        return cur.orderKey - prev.orderKey in 0 until GROUP_WINDOW_MS
    }

    /** See MergedBubbleDecoration: it draws the merged shape and needs the group bounds and
     *  which side the group is aligned to. */
    fun isGroupedWithNextPublic(position: Int): Boolean = isGroupedWithNext(position)

    fun isMineAt(position: Int): Boolean = items.getOrNull(position)?.isMine ?: false

    /** First unread message: the "new messages" divider is drawn above it (UnreadMarker), so it starts a new group. */
    var unreadDividerId: String? = null
        set(value) {
            val old = field
            field = value
            // Corners of the rows on both sides of the old and the new divider.
            for (id in listOfNotNull(old, value)) {
                val i = indexOfMessageId(id)
                if (i >= 0) notifyItemRangeChanged(maxOf(0, i - 1), if (i > 0) 2 else 1)
            }
        }

    fun messageIdAt(position: Int): String? = items.getOrNull(position)?.messageId

    /** The message whose long-press menu is open; drawn as selected (see MergedBubbleDecoration). */
    private var menuMessageId: String? = null

    fun setMenuMessage(messageId: String?) {
        val previous = menuMessageId
        menuMessageId = messageId
        for (id in listOfNotNull(previous, messageId)) indexOfMessageId(id).takeIf { it >= 0 }?.let { notifyItemChanged(it) }
    }

    /** Selected (selection mode) or the message of the open menu: its bubble gets the selected fill. */
    fun isSelectedAt(position: Int): Boolean =
        items.getOrNull(position)?.let { it.messageId in selectedIds || it.messageId == menuMessageId } ?: false

    fun isStickerAt(position: Int): Boolean = isSticker(items.getOrNull(position))

    /** My scheduled message not due yet: listed only in the outbox, its row stays empty until the due time. */
    fun isHiddenAt(position: Int): Boolean = items.getOrNull(position)?.let { scheduledAt(it) } != null

    private val dueHandler = android.os.Handler(android.os.Looper.getMainLooper())
    /** One stable token object per scheduled message id (the handler compares tokens by
     *  identity, so a rebind replaces the pending runnable). A plain map, NOT
     *  String.intern(): interning grows the process-wide intern table once per id. */
    private val dueTokens = HashMap<String, Any>()

    /** At [at], shows the row of [messageId] and lets its neighbours regroup with it. */
    private fun showWhenDue(messageId: String, at: Long) {
        val token = dueTokens.getOrPut(messageId) { Any() }
        dueHandler.removeCallbacksAndMessages(token)
        dueHandler.postDelayed({
            dueTokens.remove(messageId)
            val i = indexOfMessageId(messageId)
            if (i >= 0) notifyItemRangeChanged((i - 1).coerceAtLeast(0), if (i > 0) 3 else 2)
        }, token, (at - System.currentTimeMillis()).coerceAtLeast(0) + 500)
    }

    override fun onDetachedFromRecyclerView(rv: RecyclerView) {
        super.onDetachedFromRecyclerView(rv)
        touchListener?.let { rv.removeOnItemTouchListener(it) }
        touchListener = null
        if (attachedRv === rv) attachedRv = null
        if (recyclerView === rv) recyclerView = null
        dueTokens.clear()
        dueHandler.removeCallbacksAndMessages(null)
    }

    /** Drawn as a sticker: no frame. Until it is downloaded it is a normal attachment bubble. */
    private fun isSticker(item: Item?): Boolean =
        item?.attachment?.let { it.isSticker && it.status == AttachmentStatus.COMPLETE && !item.isDeleted } == true

    private fun isGroupedWithNext(position: Int): Boolean {
        if (position >= items.size - 1) return false
        val cur = items[position]
        val next = items[position + 1]
        if (next.messageId == unreadDividerId) return false
        if (cur.isDeleted || next.isDeleted) return false
        if (scheduledAt(cur) != null || scheduledAt(next) != null) return false
        if (isSticker(cur) || isSticker(next)) return false
        // Same rule as `isGroupedWithPrevious`: a bubble followed by a reply ends its group.
        // Otherwise it would never show its timestamp.
        if (next.replyToMessageId != null) return false
        if (!isSameSender(cur, next)) return false
        return next.orderKey - cur.orderKey in 0 until GROUP_WINDOW_MS
    }

    /** The "seen" mark is shown only under the latest seen message that I sent. All earlier
     *  messages count as seen implicitly (WhatsApp / Telegram pattern). `applySeen` updates
     *  both values; `onBindViewHolder` shows the avatar row only on the row whose
     *  `messageId == lastSeenMessageId`. */
    private var lastSeenMessageId: String? = null
    private var lastSeenAvatars: List<SeenByViewer> = emptyList()

    /**
     * A seen notice whose target row is not in the list yet is held back. That is common: the
     * other side opens the chat right away, while our bubble is still loading from the archive
     * or arrives later in event order.
     *
     * The held notice is applied as soon as its target row is added (see `addMessage`).
     */
    private var pendingSeenMessageId: String? = null
    private var pendingSeenAvatars: List<SeenByViewer> = emptyList()

    /** In-chat message search. Temporarily highlights the current match (see `setHighlighted`;
     *  ChatActivity / GroupChatActivity search navigation buttons). */
    private var highlightedMessageId: String? = null

    class BubbleViewHolder(itemView: View) : RecyclerView.ViewHolder(itemView) {
        val container: LinearLayout = itemView as LinearLayout
        val senderRow: View = itemView.findViewById(R.id.rowSender)
        val senderAvatar: ImageView = itemView.findViewById(R.id.imgSenderAvatar)
        val senderName: TextView = itemView.findViewById(R.id.txtSenderName)
        val bubble: LinearLayout = itemView.findViewById(R.id.layoutBubble)
        val bubbleLine: LinearLayout = itemView.findViewById(R.id.rowBubbleLine)
        val sideColumn: LinearLayout = itemView.findViewById(R.id.colBubbleSide)
        val pillReactions: TextView = itemView.findViewById(R.id.pillReactions)
        val txtAttachmentCaption: TextView = itemView.findViewById(R.id.txtAttachmentCaption)
        val textView: TextView = itemView.findViewById(R.id.txtBubbleText)
        // Rare parts of a row (in-place editor, voice player, seen-by avatars) are ViewStubs,
        // inflated on first use: most rows never need them, and inflating every TextView,
        // EditText and Slider up front made each row slow to create (chat open, first scroll).
        // `*Lazy.isInitialized()` tells whether a part exists, so hiding it never inflates it.
        /** Set by onCreateViewHolder: wires up the editor once it is inflated. */
        var onEditorInflated: ((android.widget.EditText) -> Unit)? = null
        val editLazy = lazy {
            (itemView.findViewById<android.view.ViewStub>(R.id.stubBubbleEdit).inflate() as android.widget.EditText)
                .also { onEditorInflated?.invoke(it) }
        }
        val edtBubbleEdit: android.widget.EditText by editLazy
        val editActionsLazy = lazy {
            itemView.findViewById<android.view.ViewStub>(R.id.stubBubbleEditActions).inflate()
        }
        val rowBubbleEditActions: View by editActionsLazy
        val btnBubbleEditCancel: TextView by lazy { rowBubbleEditActions.findViewById(R.id.btnBubbleEditCancel) }
        val btnBubbleEditSave: TextView by lazy { rowBubbleEditActions.findViewById(R.id.btnBubbleEditSave) }
        /** The message this holder is currently bound to (edit-draft tracking). */
        var boundMessageId: String? = null
        val txtForwarded: TextView = itemView.findViewById(R.id.txtForwarded)
        val layoutReplyQuote: View = itemView.findViewById(R.id.layoutReplyQuote)
        val viewReplyQuoteBar: View = itemView.findViewById(R.id.viewReplyQuoteBar)
        val txtReplyQuoteSender: TextView = itemView.findViewById(R.id.txtReplyQuoteSender)
        val txtReplyQuoteText: TextView = itemView.findViewById(R.id.txtReplyQuoteText)
        val editedLabel: TextView = itemView.findViewById(R.id.txtEditedLabel)
        val timestamp: TextView = itemView.findViewById(R.id.txtTimestamp)
        val metaRow: View = itemView.findViewById(R.id.rowBubbleMeta)
        val status: ImageView = itemView.findViewById(R.id.imgStatus)
        val layoutAttachment: LinearLayout = itemView.findViewById(R.id.layoutAttachment)
        val imgAttachmentThumbnail: ImageView = itemView.findViewById<ImageView>(R.id.imgAttachmentThumbnail).apply {
            // 385 dp in the layout; a narrow phone gets what fits beside the bubble margins.
            val m = resources.displayMetrics
            val side = minOf(layoutParams.width, m.widthPixels - (64 * m.density).toInt())
            layoutParams = layoutParams.apply { width = side; height = side }
        }
        val imgSticker: ImageView = itemView.findViewById(R.id.imgSticker)
        val rowGenericAttachment: View = itemView.findViewById(R.id.rowGenericAttachment)
        val txtAttachmentName: TextView = itemView.findViewById(R.id.txtAttachmentName)
        val txtAttachmentSize: TextView = itemView.findViewById(R.id.txtAttachmentSize)
        val txtMediaSize: TextView = itemView.findViewById(R.id.txtMediaSize)
        /** The preview and the size pill on it show and hide together. */
        val imgMediaPlay: ImageView = itemView.findViewById(R.id.imgMediaPlay)
        /** Set before showThumb: a video preview carries a play badge. */
        var thumbIsVideo = false
        fun showThumb(v: Int) {
            imgAttachmentThumbnail.visibility = v; txtMediaSize.visibility = v
            imgMediaPlay.visibility = if (thumbIsVideo) v else View.GONE
        }
        val progressAttachment: LinearProgressIndicator = itemView.findViewById(R.id.progressAttachment)
        val txtAttachmentEta: TextView = itemView.findViewById(R.id.txtAttachmentEta)
        val btnAttachmentDownload: Button = itemView.findViewById(R.id.btnAttachmentDownload)
        private val stubVoiceMessage: View = itemView.findViewById(R.id.stubVoiceMessage)
        val voiceLazy = lazy {
            (stubVoiceMessage as android.view.ViewStub).inflate()
        }
        val layoutVoiceMessage: View by voiceLazy
        val btnVoicePlayPause: ImageView by lazy { layoutVoiceMessage.findViewById(R.id.btnVoicePlayPause) }
        val progressVoicePlayback: Slider by lazy { layoutVoiceMessage.findViewById(R.id.progressVoicePlayback) }
        val txtVoiceDuration: TextView by lazy { layoutVoiceMessage.findViewById(R.id.txtVoiceDuration) }
        val btnVoiceSpeed: TextView by lazy { layoutVoiceMessage.findViewById(R.id.btnVoiceSpeed) }
        val seenLazy = lazy {
            itemView.findViewById<android.view.ViewStub>(R.id.stubSeenBy).inflate()
        }
        val rowSeenBy: View by seenLazy
        val imgSeenBy1: ImageView by lazy { rowSeenBy.findViewById(R.id.imgSeenBy1) }
        val imgSeenBy2: ImageView by lazy { rowSeenBy.findViewById(R.id.imgSeenBy2) }
        val imgSeenBy3: ImageView by lazy { rowSeenBy.findViewById(R.id.imgSeenBy3) }
        val imgSeenBy4: ImageView by lazy { rowSeenBy.findViewById(R.id.imgSeenBy4) }
        val imgSeenBy5: ImageView by lazy { rowSeenBy.findViewById(R.id.imgSeenBy5) }
        val txtSeenByMore: TextView by lazy { rowSeenBy.findViewById(R.id.txtSeenByMore) }
        val txtExpire: TextView = itemView.findViewById(R.id.txtExpire)
        // Voice transcript rows: built in code (no layout change), inserted under the voice
        // player inside layoutAttachment and bound by bindVoiceMessage. txtTranscript shows
        // a stored transcript; btnTranscribe starts offline transcription (see Transcriber).
        val txtTranscript: TextView = TextView(itemView.context).apply {
            visibility = View.GONE
            textSize = 13f
            maxLines = 4
            ellipsize = android.text.TextUtils.TruncateAt.END
            setPadding(0, (6 * itemView.resources.displayMetrics.density).toInt(), 0, 0)
            layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)
        }
        // Share-contact card row (avatar + name/subline), built in code like the transcript
        // views; inserted before the bubble text and shown only for intro-card items.
        val introCardRow: LinearLayout = LinearLayout(itemView.context).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = android.view.Gravity.CENTER_VERTICAL
            visibility = View.GONE
            val padV = (4 * resources.displayMetrics.density).toInt()
            setPadding(0, padV, 0, padV)
            layoutParams = LinearLayout.LayoutParams(
                android.view.ViewGroup.LayoutParams.WRAP_CONTENT,
                android.view.ViewGroup.LayoutParams.WRAP_CONTENT
            )
        }
        val imgIntroCardAvatar: ImageView = ImageView(itemView.context).apply {
            val sz = (40 * resources.displayMetrics.density).toInt()
            layoutParams = LinearLayout.LayoutParams(sz, sz).apply {
                marginEnd = (10 * resources.displayMetrics.density).toInt()
            }
            scaleType = ImageView.ScaleType.CENTER_CROP
        }
        val txtIntroCardName: TextView = TextView(itemView.context).apply {
            textSize = 15f
            maxLines = 1
            ellipsize = android.text.TextUtils.TruncateAt.END
        }
        val txtIntroCardSub: TextView = TextView(itemView.context).apply {
            textSize = 12f
            maxLines = 1
            ellipsize = android.text.TextUtils.TruncateAt.END
        }
        val btnTranscribe: TextView = TextView(itemView.context).apply {
            visibility = View.GONE
            textSize = 13f
            setTypeface(typeface, Typeface.BOLD)
            val d = itemView.resources.displayMetrics.density
            setPadding((12 * d).toInt(), (5 * d).toInt(), (12 * d).toInt(), (5 * d).toInt())
            // Pill background is set in bindTranscript (colour follows the bubble).
            isClickable = true
            isFocusable = true
            layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply {
                topMargin = (6 * d).toInt()
            }
        }

        init {
            val cardTexts = LinearLayout(itemView.context).apply {
                orientation = LinearLayout.VERTICAL
                addView(txtIntroCardName)
                addView(txtIntroCardSub)
            }
            introCardRow.addView(imgIntroCardAvatar)
            introCardRow.addView(cardTexts)
            bubble.addView(introCardRow, bubble.indexOfChild(textView))
            val idx = layoutAttachment.indexOfChild(stubVoiceMessage)
            val at = if (idx >= 0) idx + 1 else layoutAttachment.childCount
            layoutAttachment.addView(txtTranscript, at)
            layoutAttachment.addView(btnTranscribe, at + 1)
        }
    }

    // --- Disappearing messages ---

    /** Bound holders of disappearing bubbles: the pulse and the time-left line touch only these. */
    private val disappearHolders = HashSet<BubbleViewHolder>()
    /** The chat screen is resumed. The pulse runs only then, and only then does a received message start counting down. */
    private var onScreen = false
    private var lastSecond = 0L
    /** A received disappearing message started counting down on screen: the caller tells the core (`P2PLib.startDisappearCountdown`). */
    var onDisappearStarted: (() -> Unit)? = null
    /** The same slow fade as the whiteboard tab and the call Attend pill. */
    private val disappearPulse = com.p2p.messenger.util.SlowPulse { disappearTick(it) }

    /** From the Activity's onResume (true) and onPause (false). */
    fun setOnScreen(visible: Boolean) {
        onScreen = visible
        updateDisappearPulse()
    }

    /** Called when a disappearing bubble comes on screen (true) or the last one goes (false): the Activity blocks screenshots. */
    var onDisappearPresent: ((Boolean) -> Unit)? = null
    private var disappearPresent = false

    /** Also called by the Activity after it empties the list (a chat switch binds no row). */
    fun updateDisappearPulse() {
        val present = items.any { it.expireSecs > 0 && !it.isDeleted }
        disappearPulse.running = onScreen && present
        if (present != disappearPresent) {
            disappearPresent = present
            onDisappearPresent?.invoke(present)
        }
    }

    /** A bind-side shortcut: binding a disappearing row proves one is present, with no
     *  list scan. (Binding never mutates the items, so a non-disappearing bind changes
     *  nothing either; the explicit callers above re-scan when items actually change —
     *  delete, view-once opened, slide-out.) This keeps the common no-disappearing chat
     *  at zero scans per bind instead of an O(n) scan per row. */
    private fun noteDisappearPresent() {
        if (disappearPresent) return
        disappearPresent = true
        disappearPulse.running = onScreen
        onDisappearPresent?.invoke(true)
    }

    /** One pulse frame: the accent edge fades with [p]. Once a second the time-left lines change, received messages on screen
     *  start counting down, and the ones whose time is up slide out. */
    private fun disappearTick(p: Float) {
        // 8 steps, as on the desktop: a drawable redraws only when its alpha changes.
        val alpha = 64 + 191 * (p * 7).roundToInt() / 7
        for (h in disappearHolders) h.bubble.foreground?.alpha = alpha
        val now = System.currentTimeMillis()
        if (!onScreen || now / 1000 == lastSecond) return
        lastSecond = now / 1000
        var started = false
        val gone = ArrayList<String>()
        for (item in items) {
            if (item.expireSecs <= 0 || item.isDeleted) continue
            val full = now + item.expireSecs * 1000L
            // A file counts from when it is downloaded, a view-once one only from its viewer (as in the core's `start_expiry`).
            val waits = item.viewOnce || item.attachment.let { it != null && it.status != AttachmentStatus.COMPLETE }
            if (!item.isMine && !waits && item.expireAtMs > full) {
                item.expireAtMs = full
                started = true
            }
            if (item.expireAtMs <= now) gone.add(item.messageId)
        }
        for (h in disappearHolders) {
            val pos = h.bindingAdapterPosition
            if (pos in items.indices) h.txtExpire.text = Disappear.formatLeft(h.itemView.context, items[pos], now)
        }
        if (started) onDisappearStarted?.invoke()
        gone.forEach { slideOut(it) }
    }

    /** A received view-once file was just opened: its bubble turns into the "opened" row at once, with no timer. */
    fun markViewOnceOpened(messageId: String) {
        val idx = indexOfMessageId(messageId)
        if (idx < 0) return
        val item = items[idx]
        item.viewOnceOpened = true
        // The caption goes with the file, as in the core (`expire_due_files`).
        item.caption = ""
        item.expireSecs = 0
        item.expireAtMs = 0L
        notifyItemChanged(idx)
        updateDisappearPulse()
    }

    /** Slides the bubble off to its own side, then drops the row. The core removes it from the archive on its own clock. */
    private fun slideOut(messageId: String) {
        val idx = indexOfMessageId(messageId)
        if (idx < 0) return
        val item = items[idx]
        item.expireSecs = 0
        val drop = {
            val i = indexOfMessageId(messageId)
            if (i >= 0) {
                items.removeAt(i)
                notifyItemRemoved(i)
                // The neighbours' grouping (merged outline, time on the last one) changes.
                if (i > 0) notifyItemChanged(i - 1)
                if (i < items.size) notifyItemChanged(i)
            }
            updateDisappearPulse()
        }
        val holder = recyclerView?.findViewHolderForAdapterPosition(idx) as? BubbleViewHolder
        if (holder == null) {
            drop()
            return
        }
        val v = holder.itemView
        // A cancelled animation skips its end action: `onViewRecycled` runs the drop then.
        slidingDrops[v] = drop
        v.animate().translationX((if (item.isMine) 1f else -1f) * v.width).alpha(0f).setDuration(300L).withEndAction { slidingDrops.remove(v)?.invoke() }.start()
    }

    private val slidingDrops = HashMap<View, () -> Unit>()

    private fun bindDisappear(holder: BubbleViewHolder, item: Item) {
        if (item.expireSecs <= 0 || item.isDeleted) {
            holder.txtExpire.visibility = View.GONE
            holder.bubble.foreground = null
            // This holder showed a disappearing bubble before: the last one may be gone now.
            if (disappearHolders.remove(holder)) updateDisappearPulse()
            return
        }
        noteDisappearPresent()
        holder.txtExpire.visibility = View.VISIBLE
        // wrap_content: a match_parent label in this wrap_content bubble is cut to the text's width ("60 min" -> "60").
        (holder.txtExpire.layoutParams as android.widget.LinearLayout.LayoutParams).gravity = if (item.isMine) Gravity.END else Gravity.START
        holder.txtExpire.text = Disappear.formatLeft(holder.itemView.context, item, System.currentTimeMillis())
        val density = holder.itemView.resources.displayMetrics.density
        holder.bubble.foreground = android.graphics.drawable.GradientDrawable().apply {
            cornerRadius = 18f * density // MergedBubbleDecoration.OUTER_RADIUS_DP
            setColor(android.graphics.Color.TRANSPARENT)
            setStroke((2 * density).toInt().coerceAtLeast(1), MaterialColors.getColor(holder.bubble, androidx.appcompat.R.attr.colorPrimary))
        }
        disappearHolders.add(holder)
    }

    override fun onViewRecycled(holder: BubbleViewHolder) {
        super.onViewRecycled(holder)
        disappearHolders.remove(holder)
        // A slid-out row comes back for another message.
        holder.itemView.animate().cancel()
        // Not during the recycle itself: the list must not change inside a layout pass.
        slidingDrops.remove(holder.itemView)?.let { drop -> android.os.Handler(android.os.Looper.getMainLooper()).post { drop() } }
        holder.itemView.translationX = 0f
        holder.itemView.alpha = 1f
        unbindVoice(holder)
    }

    /** Drops this holder's voice-row registration and clears its tag, so a holder rebound
     *  to a non-voice row (or to another voice file) cannot apply slider updates for the
     *  file it no longer shows. */
    private fun unbindVoice(holder: BubbleViewHolder) {
        val fileId = holder.itemView.getTag(R.id.layoutVoiceMessage) as? String
        if (fileId != null && boundVoiceHolders[fileId] === holder) {
            boundVoiceHolders.remove(fileId)
            userSeekingFileIds.remove(fileId)
        }
        holder.itemView.setTag(R.id.layoutVoiceMessage, null)
    }

    fun indexOfMessageId(messageId: String): Int = items.indexOfFirst { it.messageId == messageId }


    /**
     * Applies freshly loaded history to rows that are ALREADY on screen. The live listener is
     * detached while the chat is paused, so a download that finished, an edit, a delete or a
     * pending-to-sent change during that time did not reach the bubble. Returns true if any row changed.
     */
    fun refreshFrom(loaded: List<Item>): Boolean {
        val byId = loaded.associateBy { it.messageId }
        var changed = false
        for (i in items.indices) {
            val old = items[i]
            val now = byId[old.messageId] ?: continue
            val sameAttachment = old.attachment?.status == now.attachment?.status
            if (old.text == now.text && old.isEdited == now.isEdited && old.isDeleted == now.isDeleted &&
                old.reactions == now.reactions && sameAttachment && (!old.isMine || now.attachment != null || old.status == now.status)) continue
            old.text = now.text
            old.isEdited = now.isEdited
            old.isDeleted = now.isDeleted
            old.reactions = now.reactions
            // Attachment reload rows carry no message status: keep the live one (an ERROR mark).
            if (old.isMine && now.attachment == null) old.status = now.status
            if (!sameAttachment) {
                // The reload may skip the preview of a row that is on screen.
                now.attachment?.let { if (it.previewJpeg == null) it.previewJpeg = old.attachment?.previewJpeg }
                old.attachment = now.attachment
            }
            notifyItemChanged(i)
            changed = true
        }
        return changed
    }

    /**
     * Two paths can both add history rows: `loadHistoryIfAvailable` and `syncMissedMessages`
     * in `onResume`. Both read the archive on IO and add to `localMessages`, so one
     * `message_id` can occasionally appear twice. This removes the extra rows for the same
     * non-blank `message_id` and keeps the first one. Called after every merge.
     * Returns the number of rows removed.
     */
    fun dedupeByMessageId(): Int {
        val seen = HashSet<String>()
        var removed = 0
        var i = 0
        while (i < items.size) {
            val id = items[i].messageId
            if (id.isNotEmpty() && !seen.add(id)) {
                items.removeAt(i)
                notifyItemRemoved(i)
                removed++
            } else {
                i++
            }
        }
        return removed
    }

    /** Sets the search highlight (see `highlightedMessageId`). Passing `null` clears the
     *  highlight (for example after a timer, see the search navigation in ChatActivity / GroupChatActivity). */
    fun setHighlighted(messageId: String?) {
        val previous = highlightedMessageId
        highlightedMessageId = messageId
        if (previous != null && previous != messageId) {
            val idx = indexOfMessageId(previous)
            if (idx >= 0) notifyItemChanged(idx)
        }
        if (messageId != null) {
            val idx = indexOfMessageId(messageId)
            if (idx >= 0) notifyItemChanged(idx)
        }
    }

    /** The due time of my scheduled message not yet due, else null. */
    fun scheduledAt(item: Item): Long? =
        (item.sentAtMs ?: item.timestamp).takeIf { item.isMine && item.status == Status.SCHEDULED && it > System.currentTimeMillis() }

    /** Drops a row (a cancelled scheduled message). */
    fun removeMessage(messageId: String) {
        val i = indexOfMessageId(messageId)
        if (i < 0) return
        if (editingMessageId == messageId) {
            editingMessageId = null
            editingDraft = null
            editFocusPending = false
            editCommitInFlight = false
        }
        items.removeAt(i)
        notifyItemRemoved(i)
        if (i > 0) notifyItemChanged(i - 1)
        if (i < items.size) notifyItemChanged(i)
    }

    /** The time picked with "+" > Schedule (core `arm_schedule`): my rows added while it is set are scheduled for it. */
    var armedAt: Long? = null

    /** A row from an event (incoming, or my sibling device's copy): never takes the armed schedule. */
    fun addIncoming(added: Item) = addMessage(added, armed = false)

    fun addMessage(added: Item, armed: Boolean = true) {
        val at = armedAt.takeIf { armed }
        // A scheduled disappearing row counts from its due time, as the core's row does (scheduled.rs `finish_schedule`).
        val item = if (at != null && added.isMine && added.status != Status.ERROR) added.copy(status = Status.SCHEDULED, sentAtMs = at,
            expireAtMs = if (added.expireSecs > 0) at + added.expireSecs * 1000L else added.expireAtMs) else added
        // One message can arrive several times over different paths (direct, server, sibling device).
        // The add is idempotent by `messageId`: if a row with that id exists, no new bubble
        // is added. Rows with random UUIDs (failed or optimistic rows) are already unique.
        if (item.messageId.isNotEmpty() && items.any { it.messageId == item.messageId }) {
            return
        }
        // Insert in SEND order. Messages mostly arrive in order (a backwards scan is close to O(1)).
        // A late-delivered message, for example one from a sender that was offline for a while,
        // goes to its send-time position, not to the bottom. Equal keys append after the last one.
        var idx = items.size
        while (idx > 0 && items[idx - 1].orderKey > item.orderKey) idx--
        items.add(idx, item)
        notifyItemInserted(idx)
        // If a held "seen" notice targets exactly this message, apply it now. Otherwise the mark
        // would stay on the old message (see `pendingSeenMessageId`).
        val awaitingSeenId = pendingSeenMessageId
        if (awaitingSeenId != null && awaitingSeenId == item.messageId) {
            val avatars = pendingSeenAvatars
            pendingSeenMessageId = null
            applySeen(awaitingSeenId, avatars)
        }
        // The "grouped with the previous" state of the neighbours may have changed when a new
        // neighbour is added. Rebind them so the timestamp is hidden or shown correctly.
        if (idx > 0) notifyItemChanged(idx - 1)
        if (idx < items.size - 1) notifyItemChanged(idx + 1)
    }

    /** Tapping the reaction pill opens the "who reacted with what" list (see ChatActivity /
     *  GroupChatActivity `showReactionsDialog`). */
    var onReactionsClick: ((Item) -> Unit)? = null

    /** Tapping the seen-by avatars lists who saw the message and when (`showSeenByDialog`). */
    var onSeenByClick: ((Item) -> Unit)? = null

    /** Updates the reaction summary of a message (see the Rust `reaction` event and
     *  `reactions_summary`). If the target is not in this list, it is ignored silently. */
    fun applyReactions(messageId: String, summary: String) {
        val idx = indexOfMessageId(messageId)
        if (idx < 0) return
        items[idx].reactions = summary
        notifyItemChanged(idx)
    }

    /** Updates the state and progress of an attachment (see the pollNetwork "file_progress",
     *  "file_complete" and "file_failed" events). An unknown target is ignored silently. */
    fun applyAttachmentUpdate(fileId: String, status: AttachmentStatus, bytesDone: Long? = null) {
        val idx = indexOfMessageId(fileId)
        if (idx < 0) return
        val attachment = items[idx].attachment ?: return
        // Record the download start at the first DOWNLOADING transition. Reset it on complete or
        // failure, so a later retry measures from scratch.
        if (status == AttachmentStatus.DOWNLOADING) {
            if (attachment.downloadStartedAt == 0L) {
                attachment.downloadStartedAt = System.currentTimeMillis()
            }
        } else {
            attachment.downloadStartedAt = 0L
        }
        attachment.status = status
        if (bytesDone != null) attachment.bytesDone = bytesDone
        notifyItemChanged(idx)
    }

    /** Updates voice playback state. ChatActivity calls it on play, pause and speed changes
     *  (infrequent events) and it triggers a full `notifyItemChanged`. For the frequent
     *  progress ticks (every 200 ms) use `tickVoicePlayback` instead, otherwise the full rebind
     *  would move the slider under the user's finger. */
    fun updateVoicePlayback(fileId: String, isPlaying: Boolean, positionMs: Int, speed: Float) {
        val idx = indexOfMessageId(fileId)
        if (idx < 0) return
        val attachment = items[idx].attachment ?: return
        attachment.isPlaying = isPlaying
        attachment.playbackPositionMs = positionMs
        attachment.playbackSpeed = speed
        notifyItemChanged(idx)
    }

    /** Frequent position update during playback (every 200 ms). It writes straight into the
     *  ViewHolder that is on screen, without a full rebind (see `boundVoiceHolders`). If the row
     *  is off screen, the update is ignored, but `attachment.playbackPositionMs` is still
     *  updated in the item data, so the correct position shows when the row comes back. */
    fun tickVoicePlayback(fileId: String, positionMs: Int, durationMs: Int) {
        val idx = indexOfMessageId(fileId)
        if (idx >= 0) items[idx].attachment?.playbackPositionMs = positionMs
        if (fileId in userSeekingFileIds) return
        val holder = boundVoiceHolders[fileId] ?: return
        val slider = holder.progressVoicePlayback
        val safeDuration = durationMs.coerceAtLeast(1)
        if (slider.valueTo != safeDuration.toFloat()) slider.valueTo = safeDuration.toFloat()
        slider.value = positionMs.toFloat().coerceIn(0f, slider.valueTo)
        val remaining = (durationMs - positionMs).coerceAtLeast(0)
        holder.txtVoiceDuration.text = formatDuration(remaining)
    }

    /** Applies an incoming or outgoing edit event. An unknown target (for example a message
     *  that is not loaded) is ignored silently. */
    fun applyEdit(targetMessageId: String, newText: String) {
        val idx = indexOfMessageId(targetMessageId)
        if (idx < 0) return
        if (editingMessageId == targetMessageId) {
            // A remote edit must not clobber an unsaved local draft: keep the
            // editing state (the draft is re-shown on rebind) unless this edit
            // is the result of our own commit, or there is no unsaved change.
            val draft = editingDraft
            val hasUnsavedChanges = draft != null &&
                draft != com.p2p.messenger.util.Forward.strip(items[idx].text) &&
                draft != com.p2p.messenger.util.Forward.strip(newText)
            if (editCommitInFlight || !hasUnsavedChanges) {
                editingMessageId = null
                editingDraft = null
                editFocusPending = false
                editCommitInFlight = false
            }
        }
        items[idx].text = newText
        items[idx].isEdited = true
        notifyItemChanged(idx)
    }

    fun applyDelete(targetMessageId: String) {
        val idx = indexOfMessageId(targetMessageId)
        if (idx < 0) return
        if (editingMessageId == targetMessageId) {
            editingMessageId = null
            editingDraft = null
            editFocusPending = false
            editCommitInFlight = false
        }
        items[idx].isDeleted = true
        // A deleted voice message must not leave its transcript behind.
        items[idx].attachment?.let { att ->
            recyclerView?.context?.let { Transcripts.delete(it, transcriptKey(items[idx], att)) }
        }
        notifyItemChanged(idx)
        // A selected row that is deleted leaves the selection.
        if (selectedIds.remove(targetMessageId)) onSelectionChanged?.invoke()
        // A deleted message no longer groups with its neighbours. Rebind them too, so they
        // un-merge (spacing, timestamp and sender row are restored).
        if (idx > 0) notifyItemChanged(idx - 1)
        if (idx < items.size - 1) notifyItemChanged(idx + 1)
        // Replies on screen that quote this message lose the quoted text too. The core clears
        // it, but rows already on screen keep the old preview until this runs.
        items.forEachIndexed { i, it ->
            if (it.replyToMessageId == targetMessageId && it.replyToPreview != null) {
                it.replyToPreview = null
                notifyItemChanged(i)
            }
        }
        // A deleted disappearing message no longer keeps the screen secure.
        updateDisappearPulse()
    }

    /** Applies a send status update (see the Rust "status" event). A message that stayed "pending"
     *  on the first try becomes "sent" or "error" later. */
    fun applyStatus(targetMessageId: String, status: Status) {
        val idx = indexOfMessageId(targetMessageId)
        if (idx < 0) return
        items[idx].status = status
        notifyItemChanged(idx)
    }

    /**
     * Retries a failed (ERROR) message. The SAME bubble is kept, no second copy is added.
     * The retry is a new network packet with a new `message_id` / `local_id`, because the old
     * ratchet position may no longer be valid (see the Rust `MAX_UNCONFIRMED_AGE_MS` note).
     * So this bubble's id is updated to the new one, and later "status" and "seen" events match it.
     * An unknown target is ignored silently.
     */
    fun retryMessage(oldMessageId: String, newMessageId: String, status: Status) {
        val idx = indexOfMessageId(oldMessageId)
        if (idx < 0) return
        items[idx].messageId = newMessageId
        items[idx].status = status
        notifyItemChanged(idx)
    }

    /**
     * Applies a seen notice (see the `lastSeenMessageId` note at the top of the file).
     * `viewerAvatars` is the FULL current list of people who have seen this message, not a
     * delta: the caller passes the full list every time (in a group it builds up over time).
     * The row is updated if it is the current latest-seen message or newer. A notice for an
     * OLDER message (rare, for example out of order) is ignored, so the mark never moves back.
     */
    fun applySeen(targetMessageId: String, viewerAvatars: List<SeenByViewer>) {
        val idx = indexOfMessageId(targetMessageId)
        if (idx < 0) {
            // Held when its target is not loaded yet (see `pendingSeenMessageId`).
            pendingSeenMessageId = targetMessageId
            pendingSeenAvatars = viewerAvatars
            return
        }
        // Only its own held notice is cleared. An older "seen" that arrives first must not drop
        // the one held for a message that is not in the list yet.
        if (pendingSeenMessageId == targetMessageId) pendingSeenMessageId = null
        val previousId = lastSeenMessageId
        val previousIdx = previousId?.let { indexOfMessageId(it) } ?: -1
        // Monotonic in message order, not in adapter index: prepending older history
        // shifts every index, so an index comparison can discard a genuinely newer
        // notice (and the previous row's fresh index is used for its notify below).
        val previousItem = items.getOrNull(previousIdx)
        val item = items[idx]
        if (previousItem != null && previousId != targetMessageId &&
            (item.orderKey < previousItem.orderKey ||
                (item.orderKey == previousItem.orderKey && idx < previousIdx))) return
        lastSeenMessageId = targetMessageId
        lastSeenAvatars = viewerAvatars
        if (previousId != null && previousId != targetMessageId && previousIdx >= 0) {
            notifyItemChanged(previousIdx)
        }
        notifyItemChanged(idx)
    }

    /** Quoted rows outside the loaded page, read from the archive by `loadQuoteTargets`
     *  (ChatJump.kt). Only the quote box reads them; they never enter `items`, so paging is unchanged. */
    val quoteTargets = HashMap<String, Item>()
    /** Quote ids already looked up (found or not), so each one is read at most once. */
    val quoteLookups = HashSet<String>()

    /** The RecyclerView pool keeps 5 rows by default. A screen of short text rows needs about 20,
     *  and each inflate is slow (font lookup per TextView). The pool is pre-filled when idle, so the
     *  first scroll from tall media rows into text rows does not stutter. */
    fun warmPool(rv: RecyclerView, count: Int = 24) {
        val pool = rv.recycledViewPool
        pool.setMaxRecycledViews(0, count + 8)
        rv.setItemViewCacheSize(8)
        var left = count
        android.os.Looper.myQueue().addIdleHandler {
            if (!rv.isAttachedToWindow) return@addIdleHandler false
            pool.putRecycledView(createViewHolder(rv, 0))
            --left > 0
        }
    }

    /** Rows are inflated WITHOUT the AppCompat view factory, so `<TextView>` and `<ImageView>`
     *  stay framework views. The AppCompat/Material replacements run extra theme checks
     *  and styled-attribute reads in every constructor (ThemeUtils.checkAppCompatTheme,
     *  TintTypedArray), and on some ROMs each read does a slow resource lookup by name:
     *  with about 30 views per row, opening a chat with images took 0.7 s of layout on the
     *  Redmi Note 9S. The row needs none of their extras: the font comes from
     *  android:textViewStyle in the theme, and Material widgets are named explicitly in
     *  the XML. The clone keeps the Activity's theme. */
    private var rowInflaterCache: Pair<android.content.Context, LayoutInflater>? = null
    private fun rowInflater(ctx: android.content.Context): LayoutInflater =
        rowInflaterCache?.takeIf { it.first === ctx }?.second
            ?: LayoutInflater.from(ctx.applicationContext).cloneInContext(ctx).also { rowInflaterCache = ctx to it }

    override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): BubbleViewHolder {
        val view = rowInflater(parent.context).inflate(R.layout.item_message_bubble, parent, false)
        val holder = BubbleViewHolder(view)
        // The max width is derived from the screen width, so the row fits narrow screens
        // together with the side column (reactions, seen marks).
        val d = parent.resources.displayMetrics
        val screenDp = d.widthPixels / d.density
        val textMax = (minOf(340f, screenDp - 8f - 72f - 24f) * d.density).toInt()
        holder.textView.maxWidth = textMax
        holder.txtAttachmentCaption.maxWidth = textMax
        holder.txtReplyQuoteText.maxWidth = (minOf(300f, screenDp - 80f) * d.density).toInt()
        // Sticker: no frame, slightly rounded corners.
        val radius = 8 * d.density
        holder.imgSticker.outlineProvider = object : android.view.ViewOutlineProvider() {
            override fun getOutline(view: View, outline: android.graphics.Outline) {
                outline.setRoundRect(0, 0, view.width, view.height, radius)
            }
        }
        holder.imgSticker.clipToOutline = true
        // In-place editor: quote boxes and live formatting like the composer,
        // and the draft is kept in the adapter so recycling cannot lose it.
        holder.onEditorInflated = { edt ->
            com.p2p.messenger.util.Quote.attach(edt)
            TextFormatting.attachLiveFormatting(edt)
            edt.addTextChangedListener(object : android.text.TextWatcher {
                override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) {}
                override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {}
                override fun afterTextChanged(s: android.text.Editable?) {
                    if (holder.boundMessageId != null && holder.boundMessageId == editingMessageId) {
                        editingDraft = s?.toString()
                    }
                }
            })
            edt.setTextColor(MaterialColors.getColor(edt, com.google.android.material.R.attr.colorOnSurface))
            holder.btnBubbleEditSave.setTextColor(MaterialColors.getColor(holder.btnBubbleEditSave, com.google.android.material.R.attr.colorOnPrimary))
            holder.btnBubbleEditCancel.setTextColor(MaterialColors.getColor(holder.btnBubbleEditCancel, com.google.android.material.R.attr.colorOnSurface))
        }
        return holder
    }

    override fun onBindViewHolder(holder: BubbleViewHolder, position: Int) {
        // A holder rebound from a voice row to anything else drops its voice registration
        // here; bindVoiceMessage re-registers when the new row is a voice row.
        unbindVoice(holder)
        val item = items[position]
        holder.boundMessageId = item.messageId
        // The in-place editor is hidden unless this bind is the editing row
        // (the text branch below shows it); a recycled holder must not leak it.
        if (holder.editLazy.isInitialized()) holder.edtBubbleEdit.visibility = View.GONE
        if (holder.editActionsLazy.isInitialized()) holder.rowBubbleEditActions.visibility = View.GONE
        val due = scheduledAt(item)
        holder.itemView.visibility = if (due != null) View.GONE else View.VISIBLE
        holder.itemView.layoutParams = holder.itemView.layoutParams.apply { height = if (due != null) 0 else ViewGroup.LayoutParams.WRAP_CONTENT }
        if (due != null) {
            showWhenDue(item.messageId, due)
            return
        }
        val groupedWithPrevious = isGroupedWithPrevious(position)
        val groupedWithNext = isGroupedWithNext(position)
        // Physical sides: own messages are on the right in right-to-left languages too.
        holder.container.gravity = if (item.isMine) Gravity.RIGHT else Gravity.LEFT
        placeSideColumn(holder, item.isMine)
        // Grouped bubbles do NOT draw their own background. The merged outline (convex corners and
        // concave steps) is drawn as one path under the list by MergedBubbleDecoration. A drawable
        // per bubble only knows its own bounds, so a gradient across the whole list is not possible.
        // All backgrounds are drawn in one place with one shared shader (see MergedBubbleDecoration).
        holder.bubble.background = null

        // The reaction pill sits beside the bubble, on the first line (see item_message_bubble.xml
        // `colBubbleSide`). The caption exists only on attachment bubbles (a text message's text is
        // `txtBubbleText`). A sticker has no caption.
        val attachmentInfo = item.attachment
        if (attachmentInfo != null && item.caption.isNotBlank() && !item.isDeleted
            && !attachmentInfo.isSticker
        ) {
            holder.txtAttachmentCaption.visibility = View.VISIBLE
            holder.txtAttachmentCaption.text = com.p2p.messenger.util.Forward.strip(item.caption)
        } else {
            holder.txtAttachmentCaption.visibility = View.GONE
        }

        if (item.reactions.isBlank() || item.isDeleted) {
            holder.pillReactions.visibility = View.GONE
        } else {
            holder.pillReactions.visibility = View.VISIBLE
            holder.pillReactions.text = item.reactions
            holder.pillReactions.setOnClickListener { onReactionsClick?.invoke(item) }
        }

        // Corner radii are chosen per position in the group. The bubbles themselves must also touch:
        // the bottom padding of the row above is set to ZERO on the grouped edge, and the top padding
        // of the next row is zero too. The two bubbles then join into one shape
        // (see bubble_*_grouped.xml).
        val defaultPaddingPx = (4 * holder.itemView.resources.displayMetrics.density).toInt()
        holder.container.setPadding(
            defaultPaddingPx,
            if (groupedWithPrevious) 0 else defaultPaddingPx,
            defaultPaddingPx,
            if (groupedWithNext) 0 else defaultPaddingPx
        )

        // The row that matches the search is highlighted temporarily. A theme colour is set on
        // the whole row background, instead of changing the bubble drawable (that would need a light
        // and a dark variant).
        holder.container.setBackgroundColor(
            if (item.messageId == highlightedMessageId) {
                MaterialColors.getColor(holder.container, com.google.android.material.R.attr.colorTertiaryContainer)
            } else {
                android.graphics.Color.TRANSPARENT
            }
        )

        // The Text colour setting when set, else the theme's on-colour for the bubble (see bubbleTextColor).
        val onColor = bubbleTextColor(holder.textView, item.isMine)
        holder.textView.setTextColor(onColor)
        holder.txtAttachmentName.setTextColor(onColor)
        holder.txtAttachmentCaption.setTextColor(onColor)
        holder.txtForwarded.setTextColor(onColor)
        // No core-attached forwarded flag on Item, so the text marker alone must not drive
        // this label (a peer can forge the prefix). Suppress it until the core carries one.
        holder.txtForwarded.visibility = View.GONE
        // The time, "edited" label and status tick are inside the bubble. A fixed
        // `?attr/colorOnSurfaceVariant` is hard to read on an outgoing bubble with an accent
        // background. A slightly faded version of the bubble's own text colour gives the right
        // contrast on both bubble colours, in light and dark themes.
        val metaColor = androidx.core.graphics.ColorUtils.setAlphaComponent(onColor, 0xB3)
        // Secondary lines of an attachment bubble use the same colour family. A fixed
        // `?attr/colorOnSurfaceVariant` is too grey, and on an outgoing accent bubble it is almost
        // unreadable on an outgoing accent bubble.
        holder.txtAttachmentSize.setTextColor(metaColor)
        holder.txtAttachmentEta.setTextColor(metaColor)
        holder.editedLabel.setTextColor(metaColor)
        // The status tick and the "seen by" indicator are NOT inside the bubble. They sit BESIDE it,
        // directly on the chat background, so they use colorOnSurfaceVariant, not the bubble's
        // text colour (`onColor`), which only works inside the bubble.
        val sideColor = MaterialColors.getColor(
            holder.container, com.google.android.material.R.attr.colorOnSurfaceVariant
        )
        holder.status.imageTintList = android.content.res.ColorStateList.valueOf(sideColor)
        // Time sits below the bubble, on the chat background.
        holder.timestamp.setTextColor(sideColor)

        if (!item.isMine && item.senderName != null && !groupedWithPrevious) {
            holder.senderName.text = item.senderName
            holder.senderName.setTextColor(
                senderColors[item.senderIdentityId]
                    ?: MaterialColors.getColor(holder.senderName, com.google.android.material.R.attr.colorPrimary)
            )
            AvatarUtil.renderInto(holder.senderAvatar, item.senderAvatarJpeg, item.senderName)
            holder.senderRow.visibility = View.VISIBLE
        } else {
            holder.senderRow.visibility = View.GONE
        }

        // A message that replies to another one gets a small quote box inside the bubble. Tapping it
        // scrolls the chat to the replied-to message (see `onReplyPreviewClick`).
        // The "null" guard: a JSON field can arrive as the literal string "null" instead of a real
        // null (org.json's optString(key, "") does not fall back on an explicit JSON null, only on
        // a missing key). The guard is a safety net for that case.
        val replyToId = item.replyToMessageId?.takeIf { it != "null" }
        if (replyToId != null) {
            holder.layoutReplyQuote.visibility = View.VISIBLE
            holder.txtReplyQuoteSender.text = item.replyToSenderLabel?.takeIf { it != "null" }
            // No preview left: the quoted message was deleted.
            // The preview comes from the sender. When the quoted message is available locally, its own
            // text is shown instead, so the text is never put under the wrong name.
            val replyTarget = items.firstOrNull { it.messageId == replyToId } ?: quoteTargets[replyToId]
            val quoteText = when {
                // Not present locally: never show the peer-supplied preview verbatim
                // (it could be attributed to the wrong sender). Fall through to the
                // generic deleted/unavailable placeholder below.
                replyTarget == null -> null
                replyTarget.isDeleted -> null
                else -> replyTarget.attachment
                    ?.let { holder.itemView.context.getString(R.string.lbl_attachment_reply_preview, it.fileName) }
                    ?: com.p2p.messenger.util.Quote.ownText(com.p2p.messenger.util.Forward.strip(replyTarget.text)).takeWholeChars(120)
            }
            holder.txtReplyQuoteText.text = quoteText ?: holder.itemView.context.getString(R.string.msg_deleted)
            // Quote background: the design is a translucent `colorOnSurface` over the surface colour.
            // XML cannot set the alpha on `<solid>`, so the alpha is applied in code, and the colours
            // stay in the theme roles.
            //
            // The quote box is NOT inside the bubble. It is a sibling of `txtBubbleText` in
            // item_message_bubble.xml, on top of the chat background. So the base colour is the surface
            // colour, not the bubble's text colour. The timestamp below uses the same colour family.
            val quoteBase = MaterialColors.getColor(
                holder.layoutReplyQuote, com.google.android.material.R.attr.colorOnSurface
            )
            val quoteAccent = MaterialColors.getColor(
                holder.layoutReplyQuote, com.google.android.material.R.attr.colorPrimary
            )
            holder.layoutReplyQuote.backgroundTintList = android.content.res.ColorStateList.valueOf(
                androidx.core.graphics.ColorUtils.setAlphaComponent(quoteBase, 0x1F)
            )
            holder.viewReplyQuoteBar.setBackgroundColor(quoteAccent)
            holder.txtReplyQuoteSender.setTextColor(quoteAccent)
            holder.txtReplyQuoteText.setTextColor(quoteBase)
            holder.layoutReplyQuote.setOnClickListener {
                onReplyPreviewClick?.invoke(replyToId)
            }
        } else {
            holder.layoutReplyQuote.visibility = View.GONE
            holder.layoutReplyQuote.setOnClickListener(null)
        }

        val attachment = item.attachment
        if (attachment != null && item.isDeleted) {
            // An attachment that is deleted shows the same "This message was deleted" placeholder as a
            // deleted text message.
            holder.introCardRow.visibility = View.GONE
            holder.layoutAttachment.visibility = View.GONE
            holder.textView.visibility = View.VISIBLE
            holder.editedLabel.visibility = View.GONE
            holder.textView.text = holder.itemView.context.getString(R.string.msg_deleted)
            holder.textView.setTypeface(holder.textView.typeface, Typeface.ITALIC)
            holder.textView.alpha = 0.6f
        } else if (attachment != null) {
            holder.introCardRow.visibility = View.GONE
            holder.textView.visibility = View.GONE
            holder.editedLabel.visibility = View.GONE
            bindAttachment(holder, item, attachment)
        } else if (item.introCardIntroId != null) {
            // Share-contact card: placeholder until C's consent, then the shared
            // contact's name/photo (resolved into the Item by ChatActivity).
            holder.layoutAttachment.visibility = View.GONE
            holder.textView.visibility = View.GONE
            holder.editedLabel.visibility = View.GONE
            bindIntroCard(holder, item)
        } else {
            holder.introCardRow.visibility = View.GONE
            holder.layoutAttachment.visibility = View.GONE
            holder.textView.visibility = View.VISIBLE
            // In-place edit: this bubble's editor replaces its text view.
            if (!item.isDeleted && item.messageId == editingMessageId) {
                holder.textView.visibility = View.GONE
                holder.edtBubbleEdit.visibility = View.VISIBLE
                holder.rowBubbleEditActions.visibility = View.VISIBLE
                val want = editingDraft ?: com.p2p.messenger.util.Forward.strip(item.text)
                if (holder.edtBubbleEdit.text.toString() != want) {
                    holder.edtBubbleEdit.setText(want)
                    holder.edtBubbleEdit.setSelection(want.length)
                }
                holder.btnBubbleEditSave.isEnabled = !editCommitInFlight
                holder.btnBubbleEditSave.setOnClickListener {
                    if (editCommitInFlight) return@setOnClickListener
                    val t = holder.edtBubbleEdit.text.toString()
                    if (t.isNotBlank()) {
                        editCommitInFlight = true
                        holder.btnBubbleEditSave.isEnabled = false
                        try {
                            onEditCommit?.invoke(item, t)
                        } catch (e: Throwable) {
                            editCommitInFlight = false
                            holder.btnBubbleEditSave.isEnabled = true
                            throw e
                        }
                    }
                }
                holder.btnBubbleEditCancel.setOnClickListener { cancelEditInline() }
                // Focus from here: bind runs before layout, so post until the
                // editor is laid out visible, then take focus + keyboard once.
                // Retried briefly: right after the long-press menu dismisses the
                // window may not hold focus yet, and a single requestFocus then
                // silently fails to raise the keyboard.
                if (editFocusPending) {
                    val tryFocus = object : Runnable {
                        var tries = 0
                        override fun run() {
                            if (!editFocusPending) return
                            if (holder.boundMessageId != item.messageId) return
                            if (holder.edtBubbleEdit.visibility != View.VISIBLE) {
                                if (tries++ < 15) holder.edtBubbleEdit.postDelayed(this, 120)
                                return
                            }
                            if (holder.edtBubbleEdit.requestFocus() && holder.edtBubbleEdit.hasWindowFocus()) {
                                editFocusPending = false
                                holder.edtBubbleEdit.setSelection(holder.edtBubbleEdit.length())
                                val imm = holder.itemView.context.getSystemService(android.content.Context.INPUT_METHOD_SERVICE) as? android.view.inputmethod.InputMethodManager
                                imm?.showSoftInput(holder.edtBubbleEdit, android.view.inputmethod.InputMethodManager.SHOW_IMPLICIT)
                            } else if (tries++ < 15) {
                                holder.edtBubbleEdit.postDelayed(this, 120)
                            }
                        }
                    }
                    holder.edtBubbleEdit.post(tryFocus)
                }
            }
            if (item.isDeleted) {
                holder.textView.text = holder.itemView.context.getString(R.string.msg_deleted)
                holder.textView.setTypeface(holder.textView.typeface, Typeface.ITALIC)
                holder.textView.alpha = 0.6f
                holder.editedLabel.visibility = View.GONE
            } else {
                val shownText = com.p2p.messenger.util.Forward.strip(item.text)
                // Minimal markdown (see TextFormatting): markers removed, spans applied.
                // Mentions/quotes/links below then work on this formatted text.
                val formattedText = TextFormatting.format(shownText)
                holder.textView.text = formattedText
                // Reset the style (a recycled deleted-message row left it italic) without pinning the
                // family to Typeface.DEFAULT: that public static is stock Android on ROMs that apply
                // their font through the system font map, while every other view resolves the theme's
                // "sans-serif" (appFontFamily) through that map and gets the ROM font -- bubbles alone
                // looked stock on the Note 9S. Resolve the same way: the forced font when a non-default
                // selection is active, else "sans-serif" from the system map, resolved now.
                val baseTypeface = com.p2p.messenger.util.FontOverride.currentTypeface()
                    ?: Typeface.create("sans-serif", Typeface.NORMAL)
                holder.textView.setTypeface(baseTypeface, Typeface.NORMAL)
                holder.textView.alpha = 1f
                holder.editedLabel.visibility = if (item.isEdited || item.viaSync || item.relayedByName != null) View.VISIBLE else View.GONE
                holder.editedLabel.text = listOfNotNull(
                    holder.itemView.context.getString(R.string.lbl_edited).takeIf { item.isEdited },
                    holder.itemView.context.getString(R.string.lbl_synced).takeIf { item.viaSync },
                    item.relayedByName?.let { holder.itemView.context.getString(R.string.lbl_relayed_unverified, it) }
                ).joinToString(" ")
                // Links in the message text (http, https, www) are clickable. `Linkify.addLinks` sets its
                // own `LinkMovementMethod` on the TextView, which consumes ACTION_DOWN, so the long-press
                // listener of `holder.itemView` never fires (a child view that consumes touch hides it from
                // the parent). The same long-press listener is therefore also set on `holder.textView`
                // (below), so the menu opens whichever view gets the touch.
                val linked = android.text.SpannableStringBuilder(formattedText)
                if (markMentions(holder.textView, linked, item.mentionsMe)) holder.textView.text = linked
                val quoted = com.p2p.messenger.util.Quote.decorate(
                    linked, holder.textView.maxWidth - holder.textView.totalPaddingLeft - holder.textView.totalPaddingRight,
                    { id, preview -> quoteOf(holder.itemView.context, id, preview) },
                    { id -> onReplyPreviewClick?.invoke(id) }
                )
                if (quoted) holder.textView.text = linked
                if (android.text.util.Linkify.addLinks(linked, android.text.util.Linkify.WEB_URLS) || quoted) {
                    // A tap on a link leaves the app for the system browser: ask first.
                    for (span in linked.getSpans(0, linked.length, android.text.style.URLSpan::class.java)) {
                        val start = linked.getSpanStart(span)
                        val end = linked.getSpanEnd(span)
                        val flags = linked.getSpanFlags(span)
                        linked.removeSpan(span)
                        // A URL inside a quote box: the box's tap scrolls to the quoted message.
                        if (linked.getSpans(start, end, com.p2p.messenger.util.Quote.Box::class.java)
                                .any { linked.getSpanStart(it) < end && linked.getSpanEnd(it) > start }) continue
                        linked.setSpan(ConfirmUrlSpan(span.url), start, end, flags)
                        // High contrast: the default link colour is the accent,
                        // and my bubble's background is the accent too, so the
                        // link vanished. On my bubbles use black (night) or the
                        // bubble's own on-colour (day: black on black would vanish), underlined.
                        val ctx = holder.itemView.context
                        if (item.isMine && com.p2p.messenger.util.ThemePrefs.isHighContrast(ctx)) {
                            val night = (ctx.resources.configuration.uiMode and
                                android.content.res.Configuration.UI_MODE_NIGHT_MASK) ==
                                android.content.res.Configuration.UI_MODE_NIGHT_YES
                            val linkColor = if (night) android.graphics.Color.BLACK else onColor
                            linked.setSpan(android.text.style.ForegroundColorSpan(linkColor), start, end, flags)
                            linked.setSpan(android.text.style.UnderlineSpan(), start, end, flags)
                        }
                    }
                    holder.textView.text = linked
                    holder.textView.movementMethod = android.text.method.LinkMovementMethod.getInstance()
                } else {
                    // A recycled row that showed a link must stop consuming taps.
                    holder.textView.movementMethod = null
                }
            }
        }

        // The timestamp is an absolute time, for example "(sent at: HH:MM day)", which also shows the
        // day. The format is util.formatAbsoluteTime, shared with the pending-message list in Settings.
        // For received messages with a known sender send time (`Item.sentAtMs`), both times are shown,
        // for example "10:42 (sent at: 10:41)". Network delay and queuing can make them differ.
        // Otherwise (a sending bubble, an older sender, or a message loaded from history) only the
        // single receive time is shown.
        val sentAt = item.sentAtMs
        val scheduledAt = scheduledAt(item)
        holder.timestamp.text = if (scheduledAt != null) {
            holder.itemView.context.getString(R.string.schedule_label, formatAbsoluteTime(scheduledAt))
        } else if (!item.isMine && sentAt != null && sentAt > 0) {
            holder.itemView.context.getString(
                R.string.lbl_received_sent_at, formatAbsoluteTime(item.timestamp), formatAbsoluteTime(sentAt)
            )
        } else {
            // My scheduled message, once out: its due time (`sentAtMs`), not when it was written.
            val mine = if (item.isMine) sentAt?.takeIf { it > 0 } else null
            holder.itemView.context.getString(R.string.lbl_sent_at, formatAbsoluteTime(mine ?: item.timestamp))
        }
        // Only the last bubble of a grouped run shows a timestamp.
        holder.timestamp.visibility = if (groupedWithNext) View.GONE else View.VISIBLE
        // The row sits below the bubble: an empty row would still leave its margin as a gap,
        // and MergedBubbleDecoration cuts a group at any gap.
        holder.metaRow.visibility = holder.timestamp.visibility

        // Only a message that is not yet out, or that failed, carries a status mark. A sent message
        // shows nothing; its read state is the seen-by avatars below.
        val statusIcon = if (!item.isMine || item.isDeleted) 0 else when (item.status) {
            Status.PENDING -> R.drawable.ic_status_pending
            Status.ERROR -> R.drawable.ic_status_error
            Status.SCHEDULED -> if (scheduledAt != null) R.drawable.ic_schedule else 0
            Status.SENT -> 0
        }
        if (statusIcon != 0) {
            holder.status.visibility = View.VISIBLE
            holder.status.setImageResource(statusIcon)
        } else {
            holder.status.visibility = View.GONE
        }

        if (item.isMine && !item.isDeleted && item.messageId == lastSeenMessageId && lastSeenAvatars.isNotEmpty()) {
            bindSeenBy(holder)
            holder.rowSeenBy.setOnClickListener { onSeenByClick?.invoke(item) }
        } else {
            if (holder.seenLazy.isInitialized()) holder.rowSeenBy.visibility = View.GONE
        }

        val longPressListener = View.OnLongClickListener {
            // Attachment bubbles support no edit, delete or copy. Only plain
            // text messages react to long press. Both my own and received messages react. The
            // caller (ChatActivity / GroupChatActivity) shows only "Copy" for received messages and the
            // full menu for my own.
            val att = item.attachment
            when {
                item.isDeleted -> false
                // A share-contact card is a local marker row: no edit/delete/copy/forward
                // (an edit or delete would go out to the peer for a row it never received).
                item.introCardIntroId != null -> false
                att == null -> { longPress(item) { onItemLongPress?.invoke(it, holder.bubble) }; true }
                // Caption text and the rest of an attachment bubble open the same menu as the file row.
                else -> { longPress(item) { onAttachmentLongClick?.invoke(it, holder.bubble) }; true }
            }
        }
        holder.itemView.setOnLongClickListener(longPressListener)
        // See the `Linkify.addLinks` note above. A text with links can consume the touch on
        // `holder.textView` through its own `LinkMovementMethod`, so the same listener is set there too.
        holder.textView.setOnLongClickListener(longPressListener)
        bindDisappear(holder, item)
    }

    /**
     * The side column (reactions, pending or error mark, seen-by avatars) is on the OUTER side of
     * the bubble: right of a received bubble, LEFT of my own. My bubbles share their right edge,
     * so the side column stays outside the bubble. MergedBubbleDecoration draws a run from that
     * shared edge.
     */
    private fun placeSideColumn(holder: BubbleViewHolder, isMine: Boolean) {
        val line = holder.bubbleLine
        val first = if (isMine) holder.sideColumn else holder.bubble
        if (line.getChildAt(0) !== first) {
            line.removeView(first)
            line.addView(first, 0)
        }
        val gap = (4 * holder.itemView.resources.displayMetrics.density).toInt()
        // The row is ordered left to right in every language. Its two children keep the language's direction.
        line.layoutDirection = View.LAYOUT_DIRECTION_LTR
        holder.bubble.layoutDirection = View.LAYOUT_DIRECTION_LOCALE
        holder.sideColumn.layoutDirection = View.LAYOUT_DIRECTION_LOCALE
        val params = holder.sideColumn.layoutParams as ViewGroup.MarginLayoutParams
        val left = if (isMine) 0 else gap
        val right = if (isMine) gap else 0
        if (params.leftMargin != left || params.rightMargin != right || params.isMarginRelative) {
            params.marginStart = Int.MIN_VALUE // unset: relative margins would override left/right
            params.marginEnd = Int.MIN_VALUE
            params.leftMargin = left
            params.rightMargin = right
            holder.sideColumn.layoutParams = params
        }
        holder.sideColumn.gravity = Gravity.TOP or (if (isMine) Gravity.RIGHT else Gravity.LEFT)
    }

    /** Fills an attachment bubble. OFFERED / FAILED: "Download" button. DOWNLOADING: progress indicator.
     *  COMPLETE: tap opens the file (download button and progress hidden, whole row tappable).
     *  A sender's preview image, when present, is shown above the name and size row. Tapping a
     *  completed image opens the system viewer (see ChatActivity openAttachmentFile).
     */
    /** Share-contact card: placeholders only until approval; the approved state shows the
     *  shared contact's photo (initial badge when it has none) and name. */
    private fun bindIntroCard(holder: BubbleViewHolder, item: Item) {
        val ctx = holder.itemView.context
        holder.introCardRow.visibility = View.VISIBLE
        val approved = item.introCardState == INTRO_CARD_APPROVED
        val name = if (approved) item.introCardName else null
        AvatarUtil.renderInto(
            holder.imgIntroCardAvatar,
            if (approved) item.introCardAvatarJpeg else null,
            name ?: ""
        )
        holder.txtIntroCardName.text = name ?: ctx.getString(R.string.feature_share_contact)
        holder.txtIntroCardSub.setText(when (item.introCardState) {
            INTRO_CARD_APPROVED -> R.string.feature_intro_card_shared
            INTRO_CARD_DECLINED -> R.string.feature_introduction_declined
            INTRO_CARD_EXPIRED -> R.string.feature_intro_card_expired
            else -> R.string.feature_intro_card_pending
        })
        val onColor = bubbleTextColor(holder.txtIntroCardName, item.isMine)
        holder.txtIntroCardName.setTextColor(onColor)
        holder.txtIntroCardSub.setTextColor(
            androidx.core.graphics.ColorUtils.setAlphaComponent(onColor, 0xB3)
        )
    }

    private fun bindAttachment(holder: BubbleViewHolder, item: Item, attachment: AttachmentInfo) {
        holder.layoutAttachment.visibility = View.VISIBLE
        if (isSticker(item)) {
            bindSticker(holder, item, attachment)
            return
        }
        holder.imgSticker.visibility = View.GONE

        // Only a REAL voice message is drawn as a player. A plain audio FILE that the user added from the
        // file manager has no duration. Drawn as a player, the bubble lost its file name, size and any
        // useful label, so the receiver could not see what it was. The sender puts `duration_ms` into
        // FileOffer for real voice notes, so a voice note that is NOT downloaded yet is still drawn as a player.
        if (attachment.mimeType.startsWith("audio/") && (attachment.durationMs ?: 0) > 0) {
            holder.showThumb(View.GONE)
            holder.rowGenericAttachment.visibility = View.GONE
            holder.layoutVoiceMessage.visibility = View.VISIBLE
            // A recycled holder keeps the state of the previous FILE row: stale progress, and a tap that
            // would open the other message's file. Both are reset here.
            holder.progressAttachment.visibility = View.GONE
            holder.txtAttachmentEta.visibility = View.GONE
            val voiceClick = View.OnClickListener {
                if (attachment.status != AttachmentStatus.DOWNLOADING && attachment.status != AttachmentStatus.COMPLETE) {
                    onAttachmentClick?.invoke(item)
                }
            }
            holder.btnAttachmentDownload.setOnClickListener(voiceClick)
            holder.layoutAttachment.setOnClickListener(voiceClick)
            holder.layoutAttachment.setOnLongClickListener(null)
            bindVoiceMessage(holder, item, attachment)
            return
        }
        if (holder.voiceLazy.isInitialized()) holder.layoutVoiceMessage.visibility = View.GONE
        // An audio file (for example a voice message forwarded by an older version) can be transcribed too.
        if (attachment.mimeType.startsWith("audio/")) bindTranscript(holder, item, attachment)
        else {
            holder.txtTranscript.visibility = View.GONE
            holder.btnTranscribe.visibility = View.GONE
        }
        holder.rowGenericAttachment.visibility = View.VISIBLE
        holder.txtAttachmentName.text = attachment.fileName
        // The picture says what it is: no file name under a preview (view-once keeps its label).
        holder.txtAttachmentName.visibility = if (attachment.previewJpeg != null && !item.viewOnce) View.GONE else View.VISIBLE
        val context = holder.itemView.context
        // With a preview the size sits on the media (txtMediaSize), not in the row below.
        holder.txtAttachmentSize.visibility = if (attachment.previewJpeg != null && !item.viewOnceOpened) View.GONE else View.VISIBLE
        if (item.viewOnce) {
            holder.txtAttachmentName.text = context.getString(if (attachment.mimeType.startsWith("video/")) R.string.view_once_video else R.string.view_once_photo)
        }
        if (item.viewOnceOpened) {
            // Its one view is spent: a plain "opened" row, nothing to tap.
            holder.imgAttachmentThumbnail.tag = null
            holder.showThumb(View.GONE)
            holder.txtAttachmentSize.text = context.getString(R.string.view_once_opened)
            holder.progressAttachment.visibility = View.GONE
            holder.txtAttachmentEta.visibility = View.GONE
            holder.btnAttachmentDownload.visibility = View.GONE
            holder.btnAttachmentDownload.setOnClickListener(null)
            holder.layoutAttachment.setOnClickListener(null)
            holder.layoutAttachment.setOnLongClickListener(null)
            return
        }

        holder.thumbIsVideo = attachment.mimeType.startsWith("video/")
        // If the preview is present, it is shown without downloading the full file.
        val preview = attachment.previewJpeg
        val thumb = holder.imgAttachmentThumbnail
        if (preview != null) {
            // The sender controls the bytes: decode with a bounded size (see ImagePreview.decodeBytes).
            // The cache key includes the bytes too, so a re-sent file with the same id gets its new preview.
            val cacheKey = attachment.fileId + ":" + preview.contentHashCode()
            val cached = previewCache.get(cacheKey)
            thumb.tag = cacheKey
            if (cached != null) {
                holder.showThumb(View.VISIBLE)
                thumb.setImageBitmap(cached)
            } else {
                // A cache miss decodes on a worker thread. The recycled holder is checked by its tag.
                holder.showThumb(View.GONE)
                previewDecoder.execute {
                    val bmp = com.p2p.messenger.util.ImagePreview.decodeBytes(preview, 1024) ?: return@execute
                    previewCache.put(cacheKey, bmp)
                    thumb.post {
                        if (thumb.tag == cacheKey) {
                            holder.showThumb(View.VISIBLE)
                            thumb.setImageBitmap(bmp)
                        }
                    }
                }
            }
        } else {
            thumb.tag = null
            holder.showThumb(View.GONE)
        }

        holder.txtAttachmentSize.text = when (attachment.status) {
            AttachmentStatus.DOWNLOADING -> context.getString(R.string.msg_attachment_downloading) +
                " " + Formatter.formatShortFileSize(context, attachment.bytesDone) + " / " +
                Formatter.formatShortFileSize(context, attachment.totalSize)
            AttachmentStatus.FAILED -> context.getString(R.string.msg_attachment_failed)
            else -> Formatter.formatShortFileSize(context, attachment.totalSize)
        }
        holder.txtMediaSize.text = holder.txtAttachmentSize.text

        if (attachment.status == AttachmentStatus.DOWNLOADING) {
            holder.progressAttachment.visibility = View.VISIBLE
            val max = attachment.totalSize.coerceAtLeast(1L)
            // `setProgressCompat(.., true)` animates the progress instead of jumping to the new percentage.
            holder.progressAttachment.max = 1000
            val fraction = ((attachment.bytesDone.toDouble() / max.toDouble()) * 1000).toInt().coerceIn(0, 1000)
            holder.progressAttachment.setProgressCompat(fraction, true)
            // Remaining time (ETA) is computed from the average speed (bytes received / elapsed time).
            // It stays hidden until there is enough data to measure, rather than showing a misleading estimate.
            val etaText = formatEta(context, attachment)
            if (etaText != null) {
                holder.txtAttachmentEta.visibility = View.VISIBLE
                holder.txtAttachmentEta.text = etaText
            } else {
                holder.txtAttachmentEta.visibility = View.GONE
            }
        } else {
            holder.progressAttachment.visibility = View.GONE
            holder.txtAttachmentEta.visibility = View.GONE
        }
        holder.btnAttachmentDownload.setText(when {
            attachment.status == AttachmentStatus.DOWNLOADING -> android.R.string.cancel
            attachment.status == AttachmentStatus.FAILED && attachment.bytesDone > 0 -> R.string.action_resume_download
            else -> R.string.lbl_download
        })
        holder.btnAttachmentDownload.visibility = if (attachment.status != AttachmentStatus.COMPLETE) View.VISIBLE else View.GONE

        val clickListener = View.OnClickListener {
            if (attachment.status != AttachmentStatus.DOWNLOADING) {
                onAttachmentClick?.invoke(item)
            }
        }
        // While downloading the button stops the download and deletes the partial file.
        holder.btnAttachmentDownload.setOnClickListener { v ->
            if (attachment.status == AttachmentStatus.DOWNLOADING) {
                val fileId = attachment.fileId
                cancelPool.execute { com.p2p.messenger.P2PLib.cancelDownload(fileId) }
            } else clickListener.onClick(v)
        }
        holder.layoutAttachment.setOnClickListener(clickListener)
        val longClick = View.OnLongClickListener {
            // Before the download the menu holds only what needs no file.
            longPress(item) { onAttachmentLongClick?.invoke(it, holder.bubble) }
            true
        }
        holder.layoutAttachment.setOnLongClickListener(longClick)
        thumb.setOnLongClickListener(longClick)
        // Not downloaded yet: the preview opens zoomable, with a Download button on top.
        thumb.setOnClickListener(if (preview == null || attachment.status == AttachmentStatus.COMPLETE) clickListener else View.OnClickListener { v ->
            val offered = attachment.status == AttachmentStatus.OFFERED || attachment.status == AttachmentStatus.FAILED
            MediaViewerActivity.onPreviewDownload = if (offered) ({ onAttachmentClick?.invoke(item) }) else null
            v.context.startActivity(android.content.Intent(v.context, MediaViewerActivity::class.java).apply {
                putExtra(MediaViewerActivity.EXTRA_PREVIEW_JPEG, preview)
                putExtra(MediaViewerActivity.EXTRA_PREVIEW_DOWNLOAD, offered)
                putExtra(MediaViewerActivity.EXTRA_PROTECTED, item.expireSecs > 0)
            })
        })
    }

    /** A sticker: the picture fitted into 160 dp, no frame (MergedBubbleDecoration skips it), no name row. */
    private fun bindSticker(holder: BubbleViewHolder, item: Item, attachment: AttachmentInfo) {
        holder.rowGenericAttachment.visibility = View.GONE
        if (holder.voiceLazy.isInitialized()) holder.layoutVoiceMessage.visibility = View.GONE
        holder.txtTranscript.visibility = View.GONE
        holder.btnTranscribe.visibility = View.GONE
        holder.showThumb(View.GONE)
        holder.progressAttachment.visibility = View.GONE
        holder.txtAttachmentEta.visibility = View.GONE
        holder.btnAttachmentDownload.visibility = View.GONE
        holder.txtAttachmentName.text = ""
        holder.txtAttachmentSize.text = ""
        holder.imgSticker.visibility = View.VISIBLE

        val cached = stickerImages.get(attachment.fileId)
        if (cached != null) {
            holder.imgSticker.setImageDrawable(cached)
            // Play a few loops, then stop on the last frame. A looping sticker on screen kept the whole
            // chat redrawing at about 35 fps, which cost half a core on a Samsung 9S.
            (cached as? android.graphics.drawable.AnimatedImageDrawable)?.apply { repeatCount = 2; start() }
        } else {
            holder.imgSticker.setImageDrawable(null)
            val provider = stickerImageProvider
            if (provider != null && stickerPending.add(attachment.fileId)) {
                provider(attachment.fileId) { drawable ->
                    stickerPending.remove(attachment.fileId)
                    if (drawable != null) {
                        stickerImages.put(attachment.fileId, drawable)
                        val idx = indexOfMessageId(attachment.fileId)
                        if (idx >= 0) notifyItemChanged(idx)
                    }
                }
            }
        }

        holder.layoutAttachment.setOnClickListener { onAttachmentClick?.invoke(item) }
        holder.layoutAttachment.setOnLongClickListener {
            longPress(item) { onAttachmentLongClick?.invoke(it, holder.bubble) }
            true
        }
    }

    /**
     * Text colour inside a bubble. The Text colour setting wins (outside high contrast): the theme moves it
     * only to the on-surface roles, so my bubbles (colorOnPrimaryContainer) kept an accent-derived tint.
     */
    private fun bubbleTextColor(view: View, mine: Boolean): Int {
        val ctx = view.context
        if (!com.p2p.messenger.util.ThemePrefs.isHighContrast(ctx)) {
            com.p2p.messenger.util.ThemePrefs.getTextColor(ctx)?.let { return it }
        }
        return MaterialColors.getColor(view,
            if (mine) com.google.android.material.R.attr.colorOnPrimaryContainer
            else com.google.android.material.R.attr.colorOnSurfaceVariant)
    }

    /** Transcript key for a voice item (see Transcripts.save/read). */
    private fun transcriptKey(item: Item, attachment: AttachmentInfo): String =
        item.messageId.ifEmpty { attachment.fileId }

    private fun bindTranscript(holder: BubbleViewHolder, item: Item, attachment: AttachmentInfo) {
        val ctx = holder.itemView.context
        // Disappearing / view-once audio: no transcript, it would outlive the message.
        if (item.expireSecs > 0 || item.viewOnce) {
            holder.txtTranscript.visibility = View.GONE
            holder.txtTranscript.setOnClickListener(null)
            holder.btnTranscribe.visibility = View.GONE
            holder.btnTranscribe.setOnClickListener(null)
            return
        }
        val key = transcriptKey(item, attachment)
        val transcript = try { Transcripts.read(ctx, key) } catch (e: Throwable) { null }
        // Same colour as the bubble's own text: colorOnSurfaceVariant / colorPrimary equal the
        // accent under high contrast and vanished on my accent bubble. The button sits on a pill.
        val onColor = bubbleTextColor(holder.txtTranscript, item.isMine)
        holder.txtTranscript.setTextColor(onColor)
        holder.btnTranscribe.setTextColor(onColor)
        holder.btnTranscribe.background = android.graphics.drawable.GradientDrawable().apply {
            cornerRadius = 100f * ctx.resources.displayMetrics.density
            setColor(androidx.core.graphics.ColorUtils.setAlphaComponent(onColor, 0x26))
            val stroke = com.p2p.messenger.util.ThemePrefs.hcStrokePx(ctx).toInt()
            if (stroke > 0) setStroke(stroke, onColor)
        }
        if (transcript != null) {
            holder.txtTranscript.text = transcript
            holder.txtTranscript.visibility = View.VISIBLE
            holder.txtTranscript.setOnClickListener {
                val act = activityOf(it) ?: return@setOnClickListener
                Transcripts.showDialog(act, key) {
                    indexOfMessageId(item.messageId).takeIf { it >= 0 }?.let { notifyItemChanged(it) }
                }
            }
            holder.btnTranscribe.visibility = View.GONE
            holder.btnTranscribe.setOnClickListener(null)
            return
        }
        holder.txtTranscript.visibility = View.GONE
        holder.txtTranscript.setOnClickListener(null)
        val showButton = attachment.status == AttachmentStatus.COMPLETE
        holder.btnTranscribe.visibility = if (showButton) View.VISIBLE else View.GONE
        holder.btnTranscribe.text = ctx.getString(R.string.feature_transcribe)
        holder.btnTranscribe.isEnabled = true
        holder.btnTranscribe.setOnClickListener(if (showButton) View.OnClickListener { v ->
            val act = activityOf(v) ?: return@OnClickListener
            Transcriber.start(act, key, attachment.fileId) {
                indexOfMessageId(item.messageId).takeIf { it >= 0 }?.let { notifyItemChanged(it) }
            }
        } else null)
    }

    private fun activityOf(view: View): androidx.appcompat.app.AppCompatActivity? {
        var ctx: android.content.Context? = view.context
        while (ctx is android.content.ContextWrapper) {
            if (ctx is androidx.appcompat.app.AppCompatActivity) return ctx
            ctx = ctx.baseContext
        }
        return ctx as? androidx.appcompat.app.AppCompatActivity
    }

    /**
     * Voice message bubble. In OFFERED, DOWNLOADING and FAILED states the bar shows the download
     * progress, and the play button starts the download (`onAttachmentClick`, the same trigger as the
     * generic attachment). In COMPLETE the bar returns to the playback position, and the play / pause
     * and speed badge are enabled.
     */
    private fun bindVoiceMessage(holder: BubbleViewHolder, item: Item, attachment: AttachmentInfo) {
        val isComplete = attachment.status == AttachmentStatus.COMPLETE
        val durationMs = attachment.durationMs ?: 0
        val slider = holder.progressVoicePlayback
        // Same faded bubble-text colour as the time (set in onBindViewHolder).
        holder.txtVoiceDuration.setTextColor(holder.txtAttachmentSize.currentTextColor)

        holder.itemView.setTag(R.id.layoutVoiceMessage, attachment.fileId)
        boundVoiceHolders[attachment.fileId] = holder
        bindTranscript(holder, item, attachment)

        if (isComplete) {
            slider.isEnabled = true
            val safeDuration = durationMs.coerceAtLeast(1)
            // Order matters: set `valueTo` before `value`, so `value` never leaves the valid range
            // (a Slider throws IllegalStateException when value > valueTo).
            slider.value = 0f
            slider.valueTo = safeDuration.toFloat()
            slider.value = attachment.playbackPositionMs.toFloat().coerceIn(0f, safeDuration.toFloat())
            val remaining = (durationMs - attachment.playbackPositionMs).coerceAtLeast(0)
            holder.txtVoiceDuration.text = formatDuration(if (attachment.isPlaying || attachment.playbackPositionMs > 0) remaining else durationMs)
            holder.btnVoicePlayPause.setImageResource(if (attachment.isPlaying) R.drawable.ic_pause else R.drawable.ic_play)
            holder.btnVoiceSpeed.visibility = View.VISIBLE
            holder.btnVoiceSpeed.text = formatSpeed(attachment.playbackSpeed)
            holder.btnVoicePlayPause.setOnClickListener { onVoicePlayClick?.invoke(item) }
            holder.btnVoiceSpeed.setOnClickListener { onVoiceSpeedClick?.invoke(item) }
            holder.layoutVoiceMessage.setOnLongClickListener {
                longPress(item) { onAttachmentLongClick?.invoke(it, holder.bubble) }
                true
            }
            slider.clearOnSliderTouchListeners()
            slider.addOnSliderTouchListener(object : Slider.OnSliderTouchListener {
                override fun onStartTrackingTouch(s: Slider) { userSeekingFileIds.add(attachment.fileId) }
                override fun onStopTrackingTouch(s: Slider) {
                    userSeekingFileIds.remove(attachment.fileId)
                    onVoiceSeek?.invoke(item, s.value.toInt())
                }
            })
        } else {
            slider.isEnabled = false
            val safeTotal = attachment.totalSize.coerceAtLeast(1L).toFloat()
            slider.value = 0f
            slider.valueTo = safeTotal
            val downloaded = if (attachment.status == AttachmentStatus.DOWNLOADING) attachment.bytesDone.toFloat() else 0f
            slider.value = downloaded.coerceIn(0f, safeTotal)
            holder.txtVoiceDuration.text = when (attachment.status) {
                AttachmentStatus.FAILED -> holder.itemView.context.getString(R.string.msg_attachment_failed)
                AttachmentStatus.DOWNLOADING -> holder.itemView.context.getString(R.string.msg_attachment_downloading)
                else -> if (durationMs > 0) formatDuration(durationMs) else ""
            }
            holder.btnVoicePlayPause.setImageResource(R.drawable.ic_play)
            holder.btnVoiceSpeed.visibility = View.GONE
            val downloadListener = View.OnClickListener {
                if (attachment.status != AttachmentStatus.DOWNLOADING) onAttachmentClick?.invoke(item)
            }
            holder.btnVoicePlayPause.setOnClickListener(downloadListener)
            holder.btnVoiceSpeed.setOnClickListener(null)
            holder.layoutVoiceMessage.setOnLongClickListener(null)
            slider.clearOnSliderTouchListeners()
        }
    }

    /** Shows the 5 latest viewers as small avatars (the list is in seen order). The rest is summarised
     *  as "+N". In 1:1 chats `lastSeenAvatars` always has one entry. */
    private fun bindSeenBy(holder: BubbleViewHolder) {
        holder.rowSeenBy.visibility = View.VISIBLE
        // Beside the bubble, like the status tick (colorOnSurfaceVariant, set in onBindViewHolder).
        holder.status.imageTintList?.let { holder.txtSeenByMore.setTextColor(it.defaultColor) }
        val slots = listOf(holder.imgSeenBy1, holder.imgSeenBy2, holder.imgSeenBy3, holder.imgSeenBy4, holder.imgSeenBy5)
        val avatars = lastSeenAvatars.takeLast(slots.size)
        for (i in slots.indices) {
            if (i < avatars.size) {
                slots[i].visibility = View.VISIBLE
                AvatarUtil.renderInto(slots[i], avatars[i].avatarJpeg, avatars[i].displayName)
            } else {
                slots[i].visibility = View.GONE
            }
        }
        val overflow = lastSeenAvatars.size - avatars.size
        if (overflow > 0) {
            holder.txtSeenByMore.visibility = View.VISIBLE
            holder.txtSeenByMore.text = "+$overflow"
        } else {
            holder.txtSeenByMore.visibility = View.GONE
        }
    }

    /** Remaining time (ETA) text. Computed from the average speed (bytes received / elapsed time).
     *  The average is steadier than the instantaneous speed on a fluctuating network. Returns `null`
     *  when there is not enough data yet (not started, less than 1 s elapsed, or no bytes received),
     *  and the counter is hidden. */
    private fun formatEta(context: android.content.Context, attachment: AttachmentInfo): String? {
        val startedAt = attachment.downloadStartedAt
        if (startedAt <= 0L) return null
        val elapsedMs = System.currentTimeMillis() - startedAt
        if (elapsedMs < 1000L) return null
        val done = attachment.bytesDone
        if (done <= 0L) return null
        val remaining = attachment.totalSize - done
        if (remaining <= 0L) return null
        val bytesPerMs = done.toDouble() / elapsedMs.toDouble()
        if (bytesPerMs <= 0.0) return null
        val etaSeconds = (remaining.toDouble() / bytesPerMs / 1000.0).toLong()
        return if (etaSeconds >= 60) {
            context.getString(R.string.lbl_eta_minutes, etaSeconds / 60, etaSeconds % 60)
        } else {
            context.getString(R.string.lbl_eta_seconds, etaSeconds.coerceAtLeast(1))
        }
    }

    private fun formatDuration(ms: Int): String {
        val totalSeconds = ms / 1000
        val minutes = totalSeconds / 60
        val seconds = totalSeconds % 60
        return String.format(Locale.getDefault(), "%d:%02d", minutes, seconds)
    }

    private fun formatSpeed(speed: Float): String {
        val trimmed = if (speed == speed.toInt().toFloat()) speed.toInt().toString() else speed.toString()
        return "${trimmed}x"
    }

    override fun getItemCount(): Int = items.size
}

/** A link in a message: shows the real host and asks before it opens. */
private class ConfirmUrlSpan(url: String) : android.text.style.URLSpan(url) {
    override fun onClick(widget: View) {
        val host = try {
            java.net.IDN.toASCII(android.net.Uri.parse(url).host ?: "")
        } catch (e: Exception) {
            ""
        }
        com.google.android.material.dialog.MaterialAlertDialogBuilder(widget.context)
            .setTitle(host.ifEmpty { url })
            .setMessage(widget.context.getString(R.string.msg_open_link_warning, url))
            .setPositiveButton(R.string.action_open) { _, _ -> open(widget) }
            .setNegativeButton(android.R.string.cancel, null)
            .show()
    }

    private fun open(widget: View) {
        try {
            super.onClick(widget)
        } catch (e: Exception) {
            android.widget.Toast.makeText(widget.context, R.string.error_link_open_failed, android.widget.Toast.LENGTH_SHORT).show()
        }
    }
}

/** `take(n)` on UTF-16 can split a surrogate pair (emoji) in half; back off one unit then. */
fun String.takeWholeChars(n: Int): String =
    if (length <= n) this else substring(0, if (n > 0 && Character.isHighSurrogate(this[n - 1])) n - 1 else n)
