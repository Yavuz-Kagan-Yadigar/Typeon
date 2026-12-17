package com.p2p.messenger.util

import android.content.Intent
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.Color
import android.net.Uri
import android.provider.OpenableColumns
import android.text.TextUtils
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.widget.EditText
import android.widget.FrameLayout
import android.widget.ImageButton
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.FileProvider
import androidx.lifecycle.lifecycleScope
import com.p2p.messenger.P2PLib
import com.p2p.messenger.R
import com.p2p.messenger.ui.MediaViewerActivity
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File
import java.util.UUID

/** One attachment the user kept in the caption dialog: its position in the
 *  `uris` list (0 for the camera's `jpeg`), its own lossless choice and what
 *  to send — the picked [uri] or camera [jpeg], or the editor's PNG in their
 *  place (as our own FileProvider URI, or its bytes for the camera). Call
 *  [release] once the send has copied it: an edited file is then deleted. */
class PickedAttachment(
    val index: Int, val hiRes: Boolean, val uri: Uri?, val jpeg: ByteArray?, private val editedFile: File? = null, val viewOnce: Boolean = false,
    val videoLevel: Int = OutgoingMedia.DEFAULT_VIDEO_LEVEL,
) {
    fun release() {
        editedFile?.parentFile?.deleteRecursively()
    }
}

/**
 * Full-screen send page shown before attachments go out (shared by the 1:1
 * and group chats). Any reply the chat holds travels with them, so the page
 * only asks for the caption, which may stay empty.
 *
 * Every file in `uris` (or the camera's `jpeg`) is a page in a swipeable
 * strip, its neighbours peeking in: a picture or video frame (the file name
 * otherwise) that opens the viewer, a remove button, and tags for the
 * file's Lossless and View once choices. Below: the Lossless and View once
 * pills (per file), Editor (still images), "+" to pick more files, the
 * caption box and Send.
 * Removing the last page cancels.
 */
fun AppCompatActivity.promptAttachmentCaption(
    onCancel: () -> Unit = {},
    uris: List<Uri> = emptyList(),
    jpeg: ByteArray? = null,
    onRetake: (() -> Unit)? = null,
    onConfirm: (caption: String, picked: List<PickedAttachment>) -> Unit,
) {
    val density = resources.displayMetrics.density
    fun dp(v: Int) = (v * density).toInt()
    if (jpeg == null && uris.isEmpty()) {
        // No file (a voice message): the caption alone, in a small dialog.
        val input = EditText(this).apply {
            hint = getString(R.string.hint_attachment_caption)
            setSingleLine(false)
            maxLines = 4
        }
        com.google.android.material.dialog.MaterialAlertDialogBuilder(this)
            .setTitle(R.string.title_attachment_caption)
            .setView(FrameLayout(this).apply { setPadding(dp(20), dp(10), dp(20), 0); addView(input) })
            .setPositiveButton(R.string.btn_send) { _, _ -> onConfirm(input.text.toString(), emptyList()) }
            .setNegativeButton(android.R.string.cancel) { _, _ -> onCancel() }
            .setOnCancelListener { onCancel() }
            .show()
        return
    }
    val thumbSize = resources.displayMetrics.widthPixels
    val previewDir = File(cacheDir, "attachment_preview")
    // Edited picked files: still read by the send after the screen closes, so
    // not in `previewDir`; the send deletes them (`release`), a cancel here.
    // An edited camera shot stays in memory, like the shot itself.
    val editDir = File(cacheDir, "attachment_edit")

    /** One file on the page strip. `uri` is null only for the camera's shot. */
    class Item(val uri: Uri?) {
        var hiRes = false
        var viewOnce = false
        var edited: Any? = null // File (picked) or PNG ByteArray (camera)
        var name: String? = null
        var label: String? = null
        var thumb: Bitmap? = null
        var editedThumb: Bitmap? = null
        var jxl = false
        var video = false
        var media = false // photo or video: view once applies
        var mime: String? = null
        var loaded = false
        var size = 0L // bytes, 0 if the provider does not say
        var videoInfo: OutgoingMedia.VideoInfo? = null
        var videoLevel = OutgoingMedia.DEFAULT_VIDEO_LEVEL
        var clips: List<VideoClip>? = null // the video editor's fragments
        var originalInfo: OutgoingMedia.VideoInfo? = null
        var originalSize = 0L
    }
    val items = if (jpeg != null) mutableListOf(Item(null)) else uris.map { Item(it) }.toMutableList()
    val kept = items.toMutableList()
    var sent = false

    val dialog = android.app.Dialog(this, R.style.Theme_P2PMessenger)
    val pager = androidx.viewpager2.widget.ViewPager2(this)
    fun attr(id: Int) = android.util.TypedValue().also { theme.resolveAttribute(id, it, true) }.data
    val primary = attr(androidx.appcompat.R.attr.colorPrimary)
    val onPrimary = attr(com.google.android.material.R.attr.colorOnPrimary)
    val pillGrey = 0xFF3A3A3A.toInt()
    // High contrast: black pills with an outline, text in the theme's light colour (accent in dark mode).
    val hc = ThemePrefs.isHighContrast(this)
    val fg = if (!hc) Color.WHITE else attr(com.google.android.material.R.attr.colorOnSurface)
        .let { if (androidx.core.graphics.ColorUtils.calculateLuminance(it) > 0.4) it else Color.WHITE }
    val pillBg = if (hc) Color.BLACK else pillGrey
    val stroke = if (hc) ThemePrefs.hcStrokePx(this) else 0f
    fun pill(text: Int, checkable: Boolean) = com.google.android.material.chip.Chip(this).apply {
        setText(text)
        textSize = 16f
        chipMinHeight = dp(48).toFloat()
        chipStrokeWidth = stroke; chipStrokeColor = android.content.res.ColorStateList.valueOf(fg)
        chipStartPadding = dp(12).toFloat()
        chipEndPadding = dp(12).toFloat()
        shapeAppearanceModel = shapeAppearanceModel.withCornerSize(dp(24).toFloat())
        val states = arrayOf(intArrayOf(android.R.attr.state_checked), intArrayOf())
        chipBackgroundColor = android.content.res.ColorStateList(states, intArrayOf(primary, pillBg))
        setTextColor(android.content.res.ColorStateList(states, intArrayOf(onPrimary, fg)))
        chipIconTint = android.content.res.ColorStateList.valueOf(fg)
        checkedIconTint = android.content.res.ColorStateList.valueOf(onPrimary)
        isCheckable = checkable
        if (checkable) {
            setCheckedIconResource(R.drawable.ic_check)
            isCheckedIconVisible = true
        }
    }
    val lossless = pill(R.string.attachment_hi_res, true).apply { visibility = View.GONE }
    val viewOnce = pill(R.string.view_once_option, true).apply { visibility = View.GONE }
    // Video quality (not lossless): a coarse slider and the estimated size of this file and of the whole send.
    val quality = com.google.android.material.slider.Slider(this).apply {
        valueFrom = 0f
        valueTo = (OutgoingMedia.VIDEO_LEVELS.size - 1).toFloat()
        stepSize = 1f
        value = OutgoingMedia.DEFAULT_VIDEO_LEVEL.toFloat()
        labelBehavior = com.google.android.material.slider.LabelFormatter.LABEL_GONE
        contentDescription = getString(R.string.video_quality)
    }
    val estimate = TextView(this).apply {
        setTextColor(fg)
        textSize = 14f
        gravity = Gravity.CENTER
    }
    val videoBox = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        visibility = View.GONE
        setPadding(dp(24), dp(8), dp(24), 0)
        addView(quality, LinearLayout.LayoutParams(MATCH, WRAP))
        addView(estimate, LinearLayout.LayoutParams(MATCH, WRAP))
    }
    val editor = pill(R.string.attachment_editor, false).apply {
        setChipIconResource(R.drawable.ic_pen)
        visibility = View.INVISIBLE
    }
    val input = EditText(this).apply {
        hint = getString(R.string.hint_attachment_caption)
        setSingleLine(false)
        maxLines = 4
        background = android.graphics.drawable.GradientDrawable().apply {
            cornerRadius = dp(24).toFloat()
            setColor(pillBg); setStroke(stroke.toInt(), fg)
        }
        setTextColor(fg)
        setHintTextColor((fg and 0xFFFFFF) or 0x99000000.toInt())
        setPadding(dp(18), dp(12), dp(18), dp(12))
    }
    fun roundButton(icon: Int, bg: android.graphics.drawable.Drawable, tint: Int, desc: String) = ImageButton(this).apply {
        background = bg
        setImageResource(icon)
        setColorFilter(tint)
        scaleType = ImageView.ScaleType.FIT_CENTER
        setPadding(dp(12), dp(12), dp(12), dp(12))
        contentDescription = desc
    }
    val send = roundButton(R.drawable.ic_send_cloud, getDrawable(R.drawable.send_button_background)!!, onPrimary, getString(R.string.btn_send))
    val more = roundButton(
        R.drawable.ic_add,
        android.graphics.drawable.GradientDrawable().apply { shape = android.graphics.drawable.GradientDrawable.OVAL; setColor(pillBg); setStroke(stroke.toInt(), fg) },
        fg, getString(R.string.attachment_add_more),
    )

    fun current(): Item? = kept.getOrNull(pager.currentItem)
    fun picked(item: Item): PickedAttachment {
        val i = items.indexOf(item)
        val once = item.media && item.viewOnce
        return when (val e = item.edited) {
            is ByteArray -> PickedAttachment(i, item.hiRes, null, e, viewOnce = once)
            // An edited video was encoded at its quality in the editor: it goes as it is.
            is File -> PickedAttachment(i, item.hiRes || item.video, FileProvider.getUriForFile(this, "$packageName.fileprovider", e), null, e, once, item.videoLevel)
            else -> PickedAttachment(i, item.hiRes, item.uri, jpeg, viewOnce = once, videoLevel = item.videoLevel)
        }
    }
    lateinit var adapter: androidx.recyclerview.widget.RecyclerView.Adapter<androidx.recyclerview.widget.RecyclerView.ViewHolder>
    fun refresh(item: Item) {
        kept.indexOf(item).takeIf { it >= 0 }?.let { adapter.notifyItemChanged(it) }
    }
    // The pills follow the page on screen. Lossless: still images and videos (a lossless video is not re-encoded).
    // Editor: still images only; a JPEG XL goes as it is and has no Android decoder to edit with.
    fun reencodes(item: Item) = item.video && !item.hiRes && item.videoInfo != null && item.edited == null
    fun updateEstimate(item: Item) {
        val info = item.videoInfo ?: return
        val mine = OutgoingMedia.estimateVideoBytes(info, item.videoLevel, item.size)
        val bps = OutgoingMedia.videoTarget(info, item.videoLevel)?.bitrate?.toLong() ?: info.bitrate
        val mbps = String.format(java.util.Locale.getDefault(), "%.1f", bps / 1_000_000.0)
        val size = android.text.format.Formatter.formatShortFileSize(this, mine)
        estimate.text = if (kept.size > 1) {
            val total = kept.sumOf { if (reencodes(it)) OutgoingMedia.estimateVideoBytes(it.videoInfo!!, it.videoLevel, it.size) else it.size }
            getString(R.string.video_estimate_total, mbps, size, android.text.format.Formatter.formatShortFileSize(this, total))
        } else {
            getString(R.string.video_estimate, mbps, size)
        }
    }
    fun syncControls() {
        val item = current() ?: return
        // A lossless video keeps the space, so the pills do not jump under the finger.
        videoBox.visibility = when {
            item.loaded && reencodes(item) -> View.VISIBLE
            item.video && item.videoInfo != null -> View.INVISIBLE
            else -> View.GONE
        }
        quality.value = item.videoLevel.toFloat()
        updateEstimate(item)
        val image = item.loaded && item.thumb != null && !item.jxl && !item.video
        lossless.setOnCheckedChangeListener(null)
        viewOnce.setOnCheckedChangeListener(null)
        lossless.isChecked = item.hiRes
        viewOnce.isChecked = item.viewOnce
        lossless.setOnCheckedChangeListener { _, checked -> current()?.let { it.hiRes = checked; refresh(it); syncControls() } }
        viewOnce.setOnCheckedChangeListener { _, checked -> current()?.let { it.viewOnce = checked; refresh(it) } }
        // An edited video shows the editor's choice; it changes only there.
        lossless.isEnabled = !(item.video && item.edited != null)
        lossless.visibility = if (image || (item.loaded && item.video)) View.VISIBLE else View.GONE
        viewOnce.visibility = if (item.media) View.VISIBLE else View.GONE
        editor.visibility = if (image || (item.loaded && item.video && item.uri != null && item.originalInfo != null)) View.VISIBLE else View.INVISIBLE
    }

    fun editVideo(item: Item) {
        val uri = item.uri ?: return
        val info = item.originalInfo ?: return
        openVideoEditor(uri, info, item.name, editDir, item.clips, item.videoLevel, item.hiRes) { file, clips, level, keep ->
            item.videoLevel = level
            item.hiRes = keep
            (item.edited as? File)?.parentFile?.deleteRecursively()
            item.edited = file
            item.clips = clips
            item.editedThumb = null
            item.size = file?.length() ?: item.originalSize
            item.videoInfo = if (file == null) info else OutgoingMedia.probeVideo { it.setDataSource(file.absolutePath) } ?: info
            refresh(item)
            syncControls()
            if (file != null) lifecycleScope.launch(Dispatchers.IO) {
                val t = decodeVideoThumb(Uri.fromFile(file), thumbSize)
                withContext(Dispatchers.Main) { if (item.edited === file && t != null) { item.editedThumb = t; refresh(item) } }
            }
        }
    }
    fun edit(item: Item) {
        if (item.loaded && item.video) return editVideo(item)
        if (!item.loaded || item.thumb == null || item.jxl || item.video) return
        val box = arrayOf(item.edited)
        val names = arrayOf(item.name)
        editTile(0, item.uri, jpeg, names, box, editDir, onRetake?.let { retake -> { dialog.dismiss(); retake() } }) { result ->
            item.edited = result
            if (result == null) {
                item.editedThumb = null
                return@editTile refresh(item)
            }
            lifecycleScope.launch(Dispatchers.IO) {
                val t = when (result) {
                    is ByteArray -> ImagePreview.decodeBytes(result, thumbSize)
                    else -> decodeBitmapThumb(Uri.fromFile(result as File), thumbSize)
                }
                withContext(Dispatchers.Main) {
                    if (item.edited === result && t != null) {
                        item.editedThumb = t
                        refresh(item)
                    }
                }
            }
        }
    }
    // Tap: the full-screen viewer, of the edit when there is one.
    fun view(item: Item) {
        if (!item.loaded) return
        when (val e = item.edited) {
            is ByteArray -> openPreview(null, e, false, previewDir, "image/png")
            is File -> openPreview(FileProvider.getUriForFile(this, "$packageName.fileprovider", e), null, false, previewDir, if (item.video) "video/mp4" else "image/png")
            else -> openPreview(item.uri, jpeg, item.jxl, previewDir, item.mime)
        }
    }

    adapter = object : androidx.recyclerview.widget.RecyclerView.Adapter<androidx.recyclerview.widget.RecyclerView.ViewHolder>() {
        override fun getItemCount() = kept.size
        override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): androidx.recyclerview.widget.RecyclerView.ViewHolder {
            fun tag(text: Int) = TextView(parent.context).apply {
                setText(text)
                setTextColor(fg)
                textSize = 12f
                setPadding(dp(10), dp(4), dp(10), dp(4))
                background = android.graphics.drawable.GradientDrawable().apply {
                    cornerRadius = dp(12).toFloat()
                    setColor(0xFF000000.toInt())
                }
                alpha = 0.75f
            }
            val card = com.google.android.material.card.MaterialCardView(parent.context).apply {
                layoutParams = ViewGroup.LayoutParams(MATCH, MATCH)
                radius = dp(24).toFloat()
                cardElevation = 0f
                strokeWidth = stroke.toInt()
                strokeColor = fg
                setCardBackgroundColor(if (hc) Color.BLACK else 0xFF2A2A2A.toInt())
                addView(TextView(context).apply {
                    gravity = Gravity.CENTER
                    setTextColor(fg)
                    setPadding(dp(16), dp(16), dp(16), dp(16))
                    ellipsize = TextUtils.TruncateAt.MIDDLE
                    maxLines = 4
                }, FrameLayout.LayoutParams(MATCH, MATCH))
                addView(ImageView(context).apply { scaleType = ImageView.ScaleType.FIT_CENTER }, FrameLayout.LayoutParams(MATCH, MATCH))
                addView(ImageView(context).apply {
                    setImageResource(R.drawable.ic_play)
                    setColorFilter(fg)
                    background = android.graphics.drawable.GradientDrawable().apply { shape = android.graphics.drawable.GradientDrawable.OVAL; setColor(0x99000000.toInt()) }
                    setPadding(dp(14), dp(14), dp(14), dp(14))
                }, FrameLayout.LayoutParams(dp(64), dp(64), Gravity.CENTER))
                addView(ImageButton(context).apply {
                    setImageResource(R.drawable.ic_close)
                    setColorFilter(fg)
                    background = android.graphics.drawable.GradientDrawable().apply {
                        cornerRadius = dp(10).toFloat()
                        setColor(0x99000000.toInt())
                    }
                    contentDescription = getString(R.string.action_delete_message)
                }, FrameLayout.LayoutParams(dp(40), dp(40), Gravity.TOP or Gravity.END).apply { setMargins(dp(10), dp(10), dp(10), dp(10)) })
                addView(LinearLayout(context).apply {
                    orientation = LinearLayout.VERTICAL
                    addView(tag(R.string.attachment_hi_res))
                    addView(tag(R.string.view_once_option), LinearLayout.LayoutParams(WRAP, WRAP).apply { topMargin = dp(6) })
                }, FrameLayout.LayoutParams(WRAP, WRAP, Gravity.TOP or Gravity.START).apply { setMargins(dp(12), dp(12), dp(12), dp(12)) })
            }
            return object : androidx.recyclerview.widget.RecyclerView.ViewHolder(card) {}
        }
        override fun onBindViewHolder(holder: androidx.recyclerview.widget.RecyclerView.ViewHolder, position: Int) {
            val item = kept[position]
            val card = holder.itemView as ViewGroup
            (card.getChildAt(0) as TextView).text = if (item.loaded && item.thumb == null) item.label ?: "?" else ""
            (card.getChildAt(1) as ImageView).apply {
                setImageBitmap(item.editedThumb ?: item.thumb)
                setOnClickListener { view(item) }
            }
            card.getChildAt(2).visibility = if (item.video && item.thumb != null) View.VISIBLE else View.GONE
            card.getChildAt(3).setOnClickListener {
                val pos = kept.indexOf(item)
                if (pos < 0) return@setOnClickListener
                kept.removeAt(pos)
                if (kept.isEmpty()) return@setOnClickListener dialog.cancel()
                notifyItemRemoved(pos)
                pager.post { syncControls() }
            }
            val tags = card.getChildAt(4) as ViewGroup
            tags.getChildAt(0).visibility = if (item.hiRes && !item.jxl) View.VISIBLE else View.GONE
            tags.getChildAt(1).visibility = if (item.viewOnce && item.media) View.VISIBLE else View.GONE
        }
    }
    pager.adapter = adapter
    pager.offscreenPageLimit = 1
    // Neighbours peek in at both sides.
    pager.setPadding(dp(40), 0, dp(40), 0)
    pager.clipToPadding = false
    pager.clipChildren = false
    (pager.getChildAt(0) as? androidx.recyclerview.widget.RecyclerView)?.clipToPadding = false
    pager.setPageTransformer(androidx.viewpager2.widget.MarginPageTransformer(dp(12)))
    pager.registerOnPageChangeCallback(object : androidx.viewpager2.widget.ViewPager2.OnPageChangeCallback() {
        override fun onPageSelected(position: Int) = syncControls()
    })
    editor.setOnClickListener { current()?.let { edit(it) } }
    quality.addOnChangeListener { _, value, fromUser ->
        if (fromUser) current()?.let { it.videoLevel = value.toInt(); updateEstimate(it) }
    }
    send.setOnClickListener {
        sent = true
        dialog.dismiss()
        onConfirm(input.text.toString(), kept.map { picked(it) })
    }

    fun load(batch: List<Item>) = lifecycleScope.launch(Dispatchers.IO) {
        for (item in batch) {
            // Provider reads are IPC to another app: off the main thread.
            val uri = item.uri
            val mime = if (uri != null) contentResolver.getType(uri) else "image/jpeg"
            val video = mime?.startsWith("video/") == true
            val isJxl = uri != null && !video && isJxl(uri)
            val thumb = when {
                jpeg != null -> ImagePreview.decodeBytes(jpeg, thumbSize)
                video -> decodeVideoThumb(uri!!, thumbSize)
                isJxl -> decodeJxlThumb(uri!!, thumbSize)
                else -> decodeBitmapThumb(uri!!, thumbSize)
            }
            val label = if (uri != null) queryName(uri) else null
            val size = if (uri != null) querySize(uri) else jpeg?.size?.toLong() ?: 0L
            val info = if (video) OutgoingMedia.probeVideo { it.setDataSource(this@promptAttachmentCaption, uri!!) } else null
            val media = (thumb != null && !isJxl) || isJxl || com.p2p.messenger.ui.Disappear.viewOnceKind(mime ?: "")
            withContext(Dispatchers.Main) {
                item.mime = mime
                item.video = video
                item.jxl = isJxl
                item.label = label
                item.name = label
                item.thumb = thumb
                item.media = media
                item.size = size
                item.videoInfo = info
                item.originalInfo = info
                item.originalSize = size
                item.loaded = true
                refresh(item)
                syncControls()
                // The in-app camera's shot opens straight in the editor; OK lands on this screen.
                if (jpeg != null && thumb != null && dialog.isShowing && item in kept) edit(item)
            }
        }
    }

    // More files, appended after the current ones. Not for the camera's single shot.
    val addMore = if (jpeg != null) null else activityResultRegistry.register("attachment-more-${UUID.randomUUID()}", OpenMultipleDocumentsAtHome()) { picked ->
        if (picked.isNullOrEmpty() || !dialog.isShowing) return@register
        val added = picked.map { Item(it) }
        items.addAll(added)
        val start = kept.size
        kept.addAll(added)
        adapter.notifyItemRangeInserted(start, added.size)
        pager.setCurrentItem(start, true)
        load(added)
    }
    more.setOnClickListener { addMore?.launch(arrayOf("*/*")) }
    if (addMore == null) more.visibility = View.GONE

    val gap = dp(12)
    val root = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        setBackgroundColor(0xF0121212.toInt())
        setPadding(0, dp(24), 0, dp(16))
        addView(pager, LinearLayout.LayoutParams(MATCH, 0, 1f))
        addView(LinearLayout(context).apply {
            gravity = Gravity.CENTER
            addView(lossless, LinearLayout.LayoutParams(WRAP, WRAP).apply { marginStart = gap / 2; marginEnd = gap / 2 })
            addView(viewOnce, LinearLayout.LayoutParams(WRAP, WRAP).apply { marginStart = gap / 2; marginEnd = gap / 2 })
        }, LinearLayout.LayoutParams(MATCH, WRAP).apply { topMargin = dp(20) })
        addView(videoBox, LinearLayout.LayoutParams(MATCH, WRAP))
        addView(editor, LinearLayout.LayoutParams(WRAP, WRAP).apply { gravity = Gravity.CENTER_HORIZONTAL; topMargin = gap / 2 })
        addView(LinearLayout(context).apply {
            gravity = Gravity.CENTER_VERTICAL
            setPadding(dp(16), gap, dp(16), 0)
            addView(more, LinearLayout.LayoutParams(dp(48), dp(48)).apply { marginEnd = gap })
            addView(input, LinearLayout.LayoutParams(0, WRAP, 1f).apply { marginEnd = gap })
            addView(send, LinearLayout.LayoutParams(dp(48), dp(48)))
        }, LinearLayout.LayoutParams(MATCH, WRAP).apply { topMargin = gap / 2 })
    }
    dialog.setContentView(root)
    dialog.window?.apply {
        setLayout(MATCH, MATCH)
        setSoftInputMode(android.view.WindowManager.LayoutParams.SOFT_INPUT_ADJUST_RESIZE)
    }
    dialog.setOnCancelListener { onCancel() }
    dialog.setOnDismissListener {
        addMore?.unregister()
        // Age sweep only: a preview file handed to MediaViewerActivity may still be
        // on screen when this screen goes, and an in-flight write can recreate files.
        // Files older than an hour are nobody's viewer anymore.
        val stale = System.currentTimeMillis() - 3_600_000
        previewDir.listFiles()?.forEach { if (it.lastModified() < stale) it.delete() }
        // Unsent, or removed before sending: nobody will read these.
        items.forEach { if (!sent || it !in kept) (it.edited as? File)?.parentFile?.deleteRecursively() }
    }
    dialog.show()

    lifecycleScope.launch(Dispatchers.IO) {
        // Left over by a send the process did not live to finish.
        val stale = System.currentTimeMillis() - 3_600_000
        editDir.listFiles()?.forEach { if (it.lastModified() < stale) it.deleteRecursively() }
    }
    load(items.toList())
}

/** Opens tile [i] in the editor: from its last edit if any, Original goes
 *  back to the picked file. [edited] gets the new PNG — bytes for the camera
 *  (never on disk, like the shot), a file for a picked one — or null. */
private fun AppCompatActivity.editTile(
    i: Int, uri: Uri?, jpeg: ByteArray?, names: Array<String?>, edited: Array<Any?>, editDir: File,
    onRetake: (() -> Unit)?,
    onChanged: (Any?) -> Unit,
) {
    val original = { decodeForEdit { jpeg?.inputStream() ?: contentResolver.openInputStream(uri!!) } }
    val current = edited[i]
    // A provider's display name may hold anything: no path separators in ours.
    val base = names[i]?.substringBeforeLast('.')?.replace('/', '_')?.replace('\u0000', '_')?.take(80)?.takeIf { it.isNotBlank() } ?: "IMG"
    openImageEditor(
        load = {
            when (current) {
                is ByteArray -> decodeForEdit { current.inputStream() }
                is File -> decodeForEdit { current.inputStream() }
                else -> original()
            }
        },
        original = original,
        startEdited = current != null,
        save = { bmp ->
            if (jpeg != null) {
                java.io.ByteArrayOutputStream().also { if (!bmp.compress(Bitmap.CompressFormat.PNG, 100, it)) throw java.io.IOException("png") }.toByteArray()
            } else {
                val out = File(editDir, "${UUID.randomUUID()}/$base.png")
                try {
                    out.parentFile!!.mkdirs()
                    if (!out.outputStream().use { bmp.compress(Bitmap.CompressFormat.PNG, 100, it) }) throw java.io.IOException("png")
                } catch (e: Throwable) {
                    out.parentFile?.deleteRecursively()
                    throw e
                }
                out
            }
        },
        onRetake = onRetake,
    ) { result ->
        (edited[i] as? File)?.parentFile?.deleteRecursively()
        edited[i] = result
        onChanged(result)
    }
}

private const val MATCH = ViewGroup.LayoutParams.MATCH_PARENT
private const val WRAP = ViewGroup.LayoutParams.WRAP_CONTENT

/** Full-screen look at a tile. The viewer reads a picked `content://` URI
 *  directly; the camera's bytes and a JPEG XL (no Android decoder: its
 *  first frames as GIF) go through a temp file the dialog deletes. */
private fun AppCompatActivity.openPreview(uri: Uri?, jpeg: ByteArray?, jxl: Boolean, dir: File, mime: String? = null) {
    lifecycleScope.launch(Dispatchers.IO) {
        val (viewUri, mime) = try {
            when {
                jpeg != null -> shareable(dir, if (mime == "image/png") "png" else "jpg") { it.writeBytes(jpeg) } to (mime ?: "image/jpeg")
                jxl -> shareable(dir, "gif") { out ->
                    val src = File(dir.apply { mkdirs() }, "src-${UUID.randomUUID()}")
                    try {
                        // Foreign `content://` bytes: capped, else the preview fails.
                        val copied = contentResolver.openInputStream(uri!!)?.use { it.copyToCapped(src, MAX_FOREIGN_URI_BYTES) } ?: false
                        if (!copied) throw java.io.IOException("jxl")
                        if (P2PLib.jxlToGif(src.absolutePath, out.absolutePath) != "OK") throw java.io.IOException("jxl")
                    } finally {
                        src.delete()
                    }
                } to "image/gif"
                else -> uri!! to (mime ?: contentResolver.getType(uri) ?: "image/*")
            }
        } catch (e: Exception) {
            return@launch
        }
        withContext(Dispatchers.Main) {
            startActivity(Intent(this@openPreview, MediaViewerActivity::class.java).apply {
                putExtra(MediaViewerActivity.EXTRA_URI, viewUri)
                putExtra(MediaViewerActivity.EXTRA_MIME_TYPE, mime)
            })
        }
    }
}

private fun AppCompatActivity.shareable(dir: File, ext: String, write: (File) -> Unit): Uri {
    val file = File(dir.apply { mkdirs() }, "${UUID.randomUUID()}.$ext")
    write(file)
    return FileProvider.getUriForFile(this, "$packageName.fileprovider", file)
}

private fun AppCompatActivity.isJxl(uri: Uri): Boolean = try {
    val head = ByteArray(12)
    val n = contentResolver.openInputStream(uri)?.use { it.read(head) } ?: 0
    ImagePreview.isJxl(head.copyOf(maxOf(n, 0)))
} catch (e: Exception) {
    false
}

private fun AppCompatActivity.querySize(uri: Uri): Long = try {
    contentResolver.query(uri, arrayOf(OpenableColumns.SIZE), null, null, null)?.use { c ->
        if (c.moveToFirst() && !c.isNull(0)) c.getLong(0) else 0L
    } ?: 0L
} catch (e: Exception) {
    0L
}

private fun AppCompatActivity.queryName(uri: Uri): String? = try {
    contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c ->
        if (c.moveToFirst()) c.getString(0) else null
    }
} catch (e: Exception) {
    null
}

/** BitmapFactory cannot read JPEG XL: copy to a temp file and go through
 *  the same first-frame path the attachment preview uses. */
private fun AppCompatActivity.decodeJxlThumb(uri: Uri, maxDimension: Int): Bitmap? {
    val tmp = File(File(cacheDir, "outgoing").apply { mkdirs() }, "thumb-${UUID.randomUUID()}")
    return try {
        // Foreign `content://` bytes: capped, else no thumbnail (tmp deleted in `finally`).
        val copied = contentResolver.openInputStream(uri)?.use { it.copyToCapped(tmp, MAX_FOREIGN_URI_BYTES) } ?: false
        if (!copied) return null
        ImagePreview.compressFile(tmp, maxDimension, 85)?.let { ImagePreview.decodeBytes(it, maxDimension) }
    } catch (e: Throwable) {
        null
    } finally {
        tmp.delete()
    }
}

/** A video's first frame, scaled to fit [maxDimension]. */
private fun AppCompatActivity.decodeVideoThumb(uri: Uri, maxDimension: Int): Bitmap? {
    val r = android.media.MediaMetadataRetriever()
    return try {
        r.setDataSource(this, uri)
        r.getScaledFrameAtTime(0, android.media.MediaMetadataRetriever.OPTION_CLOSEST_SYNC, maxDimension, maxDimension)
    } catch (e: Throwable) {
        null
    } finally {
        try { r.release() } catch (e: Throwable) {}
    }
}

/** Sampled decode straight from the provider; what does not decode (a
 *  video, a document) gets its file name instead. */
private fun AppCompatActivity.decodeBitmapThumb(uri: Uri, maxDimension: Int): Bitmap? = try {
    decodeBitmapThumbOrThrow(uri, maxDimension)
} catch (e: Throwable) {
    null
}

private fun AppCompatActivity.decodeBitmapThumbOrThrow(uri: Uri, maxDimension: Int): Bitmap? {
    val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
    contentResolver.openInputStream(uri)?.use { BitmapFactory.decodeStream(it, null, bounds) }
    if (bounds.outWidth <= 0 || bounds.outHeight <= 0) return null
    val options = BitmapFactory.Options().apply {
        inSampleSize = ImagePreview.sampleSizeFor(bounds.outWidth, bounds.outHeight, maxDimension)
    }
    val bmp = contentResolver.openInputStream(uri)?.use { BitmapFactory.decodeStream(it, null, options) } ?: return null
    val exif = try {
        contentResolver.openInputStream(uri)?.use { android.media.ExifInterface(it) }
    } catch (e: Exception) {
        null
    }
    return if (exif != null) ImagePreview.rotateForExif(bmp, exif) else bmp
}
