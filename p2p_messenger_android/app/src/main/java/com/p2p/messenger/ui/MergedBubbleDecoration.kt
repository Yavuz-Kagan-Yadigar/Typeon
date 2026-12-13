package com.p2p.messenger.ui

import android.graphics.Canvas
import android.graphics.Paint
import android.graphics.Path
import android.graphics.RectF
import android.view.View
import androidx.recyclerview.widget.RecyclerView
import com.google.android.material.color.MaterialColors
import com.p2p.messenger.R

/**
 * Draws consecutive grouped messages as ONE outline.
 *
 * WHY A BUBBLE'S OWN BACKGROUND IS NOT ENOUGH: shrinking the corner radius on the joined edge and zeroing the gap between
 * bubbles still leaves each bubble visibly separate. The merged shape has two features that single rounded rectangles
 * cannot produce:
 *
 *  1. Rounded outer corners, only where the outline is actually exposed. Where two bubbles touch there is no corner.
 *  2. At a width change (a step), a CONCAVE fillet. Going from a narrow bubble to a wider one, the outline does not make a
 *     sharp 270-degree corner. It curves inward. A rectangle's corner radius only describes convex corners. A concave fillet
 *     exists only when the whole group is drawn as ONE Path.
 *
 * So the grouped bubbles have no background of their own (see SimpleChatAdapter: group members get no background), and the
 * merged shape is drawn once, below the list. `ItemDecoration.onDraw` is the right place: layout is finished, the real bounds
 * of all visible children are known, and the drawing lands BEHIND the children.
 *
 * During swipe-to-reply the row moves with `translationX`. Those translations are included in the bounds, so the background
 * moves with the bubble.
 */
class MergedBubbleDecoration(
    private val adapter: SimpleChatAdapter
) : RecyclerView.ItemDecoration() {

    private val paint = Paint(Paint.ANTI_ALIAS_FLAG)
    /** High contrast outline (ThemePrefs.hcStrokePx); -1 until the first frame resolves it. 0: none. */
    private var outlinePx = -1f
    private val outlinePaint = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.STROKE }
    private val path = Path()
    private val scratch = RectF()
    private val matrix = android.graphics.Matrix()

    // The colour gradient runs from the top of the list to the bottom. Upper bubbles are lighter, lower bubbles keep the current
    // colour. The colour comes from one vertical `LinearGradient` stretched over the whole list, not from each bubble's own
    // background. So a bubble's tone changes with its position on screen as it scrolls. The shaders are rebuilt only when
    // the list height or the colours change.
    private var mineShader: android.graphics.LinearGradient? = null
    private var theirsShader: android.graphics.LinearGradient? = null
    private var shaderHeight = 0
    private var shaderMine = 0
    private var shaderTheirs = 0

    // --- Zero allocation on the draw path ---
    //
    // `onDraw` runs on every frame during scrolling. Allocating a new `mutableListOf<RectF>()` per group, a new `RectF` per member,
    // or another list with `map { it.width() }` would mean hundreds of short-lived objects a second at 60 fps, and the garbage
    // collector causes stutter while scrolling. Intermediate data lives in arrays that are reused. As long as
    // the arrays do not grow, nothing is allocated.
    private var tops = FloatArray(16)
    private var bottoms = FloatArray(16)
    private var widths = FloatArray(16)
    private var lefts = FloatArray(16)
    private var rights = FloatArray(16)
    private var memberCount = 0

    // Swipe-to-reply separation: 0 = the swiped bubble still sits flush in its group (square joints), 1 = fully apart (round corners).
    // The corners at the cut grow from square to round over the first SEPARATE_DP of the swipe, on the swiped bubble and on its
    // neighbours, so the bubble peels out of the merged shape instead of jumping apart.
    // Aligned side (the straight edge) and variable side separately: a corner that sticks out past the neighbour across the cut was
    // never joined, so it stays round.
    private var topAligned = 1f
    private var topVariable = 1f
    private var bottomAligned = 1f
    private var bottomVariable = 1f

    private companion object {
        /** Outer (convex) corner radius, the same as for single bubbles. */
        const val OUTER_RADIUS_DP = 18f
        /** Concave fillet at the steps. It must be smaller than the outer radius: when equal, the step looks melted and the outline
         *  is unreadable. */
        const val INNER_RADIUS_DP = 12f
        /** Swipe distance over which a bubble's joints round off as it leaves its group. */
        const val SEPARATE_DP = 28f
    }

    override fun onDraw(canvas: Canvas, parent: RecyclerView, state: RecyclerView.State) {
        val childCount = parent.childCount
        if (childCount == 0) return
        val density = parent.resources.displayMetrics.density
        val outer = OUTER_RADIUS_DP * density
        val inner = INNER_RADIUS_DP * density
        // Theme colours stay fixed across the frame, so they are resolved once per frame, not once per group.
        val mineColor = MaterialColors.getColor(parent, com.google.android.material.R.attr.colorPrimaryContainer)
        val theirsColor = MaterialColors.getColor(parent, com.google.android.material.R.attr.colorSurfaceVariant)
        ensureShaders(parent.height, mineColor, theirsColor)
        if (outlinePx < 0f) {
            outlinePx = com.p2p.messenger.util.ThemePrefs.hcStrokePx(parent.context)
            outlinePaint.strokeWidth = outlinePx
        }
        outlinePaint.color = MaterialColors.getColor(parent, com.google.android.material.R.attr.colorOutline)

        var index = 0
        // The skip must not depend on `adapter.isGroupStart(position)`. The inner loop cuts a group when it sees a vertical gap
        // between two consecutive bubbles (the side column, such as the reaction or seen line, is taller than the bubble). The member
        // cut off there is NOT a group start (the adapter counts it as grouped with the previous message), so the outer loop would
        // skip its background too. So the code tracks whether a position was drawn yet, not whether it is a group start. Every visible
        // bubble that is not drawn yet gets a path.
        var drawnThroughPosition = RecyclerView.NO_POSITION
        val separate = SEPARATE_DP * density
        fun sepOf(view: View, position: Int) =
            if (adapter.isSelectedAt(position)) 1f else minOf(1f, kotlin.math.abs(view.translationX) / separate)
        // Neighbours are found by ADAPTER position, not child index: child order can differ
        // from adapter order (prefetched children, hidden GONE rows still attached).
        fun widthAtAdapterPosition(target: Int): Float {
            if (target < 0) return 0f
            for (i in 0 until childCount) {
                val child = parent.getChildAt(i) ?: continue
                if (parent.getChildAdapterPosition(child) == target) {
                    return bubbleOf(child)?.width?.toFloat() ?: 0f
                }
            }
            return 0f
        }
        // A corner stays round when its bubble is wider than the neighbour across the cut (it was a loose end).
        fun joint(own: Float, other: Float, sep: Float) = if (own > other + 0.5f) 1f else sep
        // Top factors for the next group: set when a swiped bubble was just drawn above it.
        var carryAligned = 1f
        var carryVariable = 1f
        while (index < childCount) {
            val child = parent.getChildAt(index)
            val position = parent.getChildAdapterPosition(child)
            // Skip only positions that a PREVIOUS group actually painted.
            if (position == RecyclerView.NO_POSITION ||
                (drawnThroughPosition != RecyclerView.NO_POSITION && position <= drawnThroughPosition)
            ) {
                index++
                continue
            }
            // A sticker has no bubble.
            if (adapter.isStickerAt(position) || adapter.isHiddenAt(position)) {
                carryAligned = 1f; carryVariable = 1f
                index++
                continue
            }
            memberCount = 0
            var cutSep = 1f
            var cutWidth = 0f
            var headMoved = false
            var cursor = index
            var cursorPosition = position
            while (cursor < childCount) {
                val member = parent.getChildAt(cursor)
                if (parent.getChildAdapterPosition(member) != cursorPosition) break
                if (!collectBubble(member)) break
                // A row that is swiped (translationX != 0) is drawn on its own. Otherwise the merged shape would move or distort the whole group.
                // A selected bubble is drawn on its own too, in the selected fill.
                val moved = member.translationX != 0f || adapter.isSelectedAt(cursorPosition)
                if (moved && memberCount >= 2) {
                    memberCount--
                    cutSep = sepOf(member, cursorPosition)
                    cutWidth = widths[memberCount]
                    break
                }
                // The group continues only while the bubbles really touch. Every vertical gap between them (a quote box, a sender line) would
                // make the merged shape fill that gap too, which broke the quotes. So the group is cut at that point.
                if (memberCount >= 2 && tops[memberCount - 1] - bottoms[memberCount - 2] > 1f) {
                    memberCount--
                    break
                }
                cursor++
                cursorPosition++
                if (moved) { headMoved = true; break }
                if (!adapter.isGroupedWithNextPublic(cursorPosition - 1)) break
            }
            if (headMoved) {
                val sep = sepOf(child, position)
                val own = widths[0]
                if (position > 0 && adapter.isGroupedWithNextPublic(position - 1)) {
                    topAligned = sep; topVariable = joint(own, widthAtAdapterPosition(position - 1), sep)
                } else {
                    topAligned = 1f; topVariable = 1f
                }
                if (adapter.isGroupedWithNextPublic(position)) {
                    val below = widthAtAdapterPosition(position + 1)
                    bottomAligned = sep; bottomVariable = joint(own, below, sep)
                    carryAligned = sep; carryVariable = joint(below, own, sep)
                } else {
                    bottomAligned = 1f; bottomVariable = 1f
                    carryAligned = 1f; carryVariable = 1f
                }
            } else {
                topAligned = carryAligned; topVariable = carryVariable
                bottomAligned = cutSep
                bottomVariable = if (cutSep < 1f) joint(widths[maxOf(0, memberCount - 1)], cutWidth, cutSep) else 1f
                carryAligned = 1f; carryVariable = 1f
            }
            val isMine = adapter.isMineAt(position)
            if (memberCount == 1 && adapter.isSelectedAt(position)) {
                paint.shader = null
                paint.color = com.p2p.messenger.util.MessageMenu.selectedColor(parent, if (isMine) mineColor else theirsColor)
            } else if (outlinePx > 0f) {
                // High contrast: flat colour, no light-to-dark gradient.
                paint.shader = null
                paint.color = if (isMine) mineColor else theirsColor
            } else {
                paint.shader = if (isMine) mineShader else theirsShader
            }
            if (memberCount >= 2) {
                buildUnionPath(isMine, outer, inner)
                canvas.drawPath(path, paint)
                if (outlinePx > 0f) canvas.drawPath(path, outlinePaint)
            } else if (memberCount == 1) {
                // SINGLE bubbles are drawn here too. A drawable only knows its own
                // bounds, so it cannot take its slice of a gradient stretched over the whole list. Drawing all of them in one place means
                // grouped and single bubbles share the SAME gradient.
                buildSinglePath(isMine, outer)
                canvas.drawPath(path, paint)
                if (outlinePx > 0f) canvas.drawPath(path, outlinePaint)
            }
            paint.shader = null
            if (memberCount >= 1) {
                // In this pass, `position .. position + memberCount - 1` have been painted.
                drawnThroughPosition = position + memberCount - 1
            }
            index = if (cursor > index) cursor else index + 1
        }
    }

    /** Writes the bubble's bounds into the buffers. Returns `false` if they cannot be found. */
    private fun collectBubble(itemView: View): Boolean {
        val bubble = bubbleOf(itemView) ?: return false
        var offsetX = 0f
        var offsetY = 0f
        var node: View = bubble
        while (node !== itemView) {
            offsetX += node.left
            offsetY += node.top
            node = node.parent as? View ?: return false
        }
        if (memberCount == tops.size) grow()
        val left = itemView.left + itemView.translationX + offsetX
        val top = itemView.top + itemView.translationY + offsetY
        tops[memberCount] = top
        bottoms[memberCount] = top + bubble.height
        lefts[memberCount] = left
        rights[memberCount] = left + bubble.width
        widths[memberCount] = bubble.width.toFloat()
        memberCount++
        return true
    }

    private fun grow() {
        val size = tops.size * 2
        tops = tops.copyOf(size)
        bottoms = bottoms.copyOf(size)
        widths = widths.copyOf(size)
        lefts = lefts.copyOf(size)
        rights = rights.copyOf(size)
    }

    /** The `findViewById` result lives in the row's own `tag`, so it is not looked up for EVERY child on EVERY frame. Even when the view
     *  is recycled, the row's `layoutBubble` stays the same instance. */
    private fun bubbleOf(itemView: View): View? {
        (itemView.getTag(R.id.layoutBubble) as? View)?.let { return it }
        val found = itemView.findViewById<View>(R.id.layoutBubble) ?: return null
        itemView.setTag(R.id.layoutBubble, found)
        return found
    }

    /**
     * Gradient shaders. They are rebuilt only when the list height or the theme colours change (creating a `LinearGradient` every frame
     * would be needless allocation).
     *
     * Top end: the base colour blended toward white, so the top bubbles are lighter.
     * Bottom end: the base colour itself, so the lower bubbles keep the current colour.
     */
    private fun ensureShaders(height: Int, mineColor: Int, theirsColor: Int) {
        if (height <= 0) return
        if (height == shaderHeight && mineColor == shaderMine && theirsColor == shaderTheirs) return
        shaderHeight = height
        shaderMine = mineColor
        shaderTheirs = theirsColor
        val lightMine = androidx.core.graphics.ColorUtils.blendARGB(mineColor, android.graphics.Color.WHITE, 0.30f)
        val lightTheirs = androidx.core.graphics.ColorUtils.blendARGB(theirsColor, android.graphics.Color.WHITE, 0.24f)
        mineShader = android.graphics.LinearGradient(
            0f, 0f, 0f, height.toFloat(), lightMine, mineColor, android.graphics.Shader.TileMode.CLAMP
        )
        theirsShader = android.graphics.LinearGradient(
            0f, 0f, 0f, height.toFloat(), lightTheirs, theirsColor, android.graphics.Shader.TileMode.CLAMP
        )
    }

    /**
     * Path for a SINGLE, ungrouped bubble. The geometry matches the `bubble_mine` and `bubble_theirs` drawables: three rounded corners
     * and a small "tail" corner. It is a `Path`, so it can be filled with the gradient.
     */
    private val singleRadii = FloatArray(8)

    private fun buildSinglePath(isMine: Boolean, outer: Float) {
        path.reset()
        val top = tops[0]
        val bottom = bottoms[0]
        val left = lefts[0]
        val right = rights[0]
        val r = minOf(outer, (bottom - top) / 2f, (right - left) / 2f)
        // Tail corner: bottom right for my own messages, bottom left for received ones.
        val tail = r * 0.22f
        scratch.set(left, top, right, bottom)
        // reused array, no allocation per frame.
        val radii = singleRadii
        // Mine: aligned side is the right. Theirs: the left.
        val tl = r * (if (isMine) topVariable else topAligned)
        val tr = r * (if (isMine) topAligned else topVariable)
        val br = r * (if (isMine) bottomAligned else bottomVariable)
        val bl = r * (if (isMine) bottomVariable else bottomAligned)
        radii[0] = tl; radii[1] = tl; radii[2] = tr; radii[3] = tr
        radii[4] = if (isMine) minOf(tail, br) else br; radii[5] = radii[4]
        radii[6] = if (isMine) bl else minOf(tail, bl); radii[7] = radii[6]
        path.addRoundRect(scratch, radii, Path.Direction.CW)
    }

    /**
     * Builds the merged outline of a group.
     *
     * The path is built in "u space": `u` is the horizontal distance from the aligned edge, growing toward the variable edge. So my
     * messages (aligned right) and received messages (aligned left) share ONE geometry. Mirroring is done at the very end with a `Matrix`.
     * Doing it by hand in the coordinates needed the sign of every arc flipped separately, and a matrix removes that whole class of error.
     *
     * The aligned edge is straight from end to end. Only its top and bottom corners are rounded. On the variable edge, each width change
     * has TWO corners: a convex one (normal rounding) and a CONCAVE fillet at the step.
     */
    private fun buildUnionPath(isMine: Boolean, outer: Float, inner: Float) {
        path.reset()
        val top = tops[0]
        val bottom = bottoms[memberCount - 1]
        // Radii cannot be bigger than the bubble itself. On a short or narrow bubble (for example a single emoji), the arc would go beyond
        // the rectangle and fold over the shape.
        var minHeight = Float.MAX_VALUE
        var minWidth = Float.MAX_VALUE
        var flushLeft = Float.MAX_VALUE
        var flushRight = -Float.MAX_VALUE
        for (i in 0 until memberCount) {
            val h = bottoms[i] - tops[i]
            if (h < minHeight) minHeight = h
            if (widths[i] < minWidth) minWidth = widths[i]
            if (lefts[i] < flushLeft) flushLeft = lefts[i]
            if (rights[i] > flushRight) flushRight = rights[i]
        }
        // The path measures every member from ONE aligned edge. A bubble with
        // a reaction pill or seen avatars beside it starts further in, so its
        // background is measured from the same edge and drawn shifted.
        for (i in 0 until memberCount) {
            widths[i] = if (isMine) flushRight - lefts[i] else rights[i] - flushLeft
        }
        val outerR = minOf(outer, minHeight / 2f, minWidth / 2f)
        // Corners at a swipe cut (see topAligned); never exactly 0, an empty arc rectangle draws nothing.
        val topAlR = maxOf(0.01f, outerR * topAligned)
        val topVarR = maxOf(0.01f, outerR * topVariable)
        val bottomAlR = maxOf(0.01f, outerR * bottomAligned)
        val bottomVarR = maxOf(0.01f, outerR * bottomVariable)
        path.moveTo(topAlR, top)
        path.lineTo(widths[0] - topVarR, top)
        corner(widths[0] - topVarR, top + topVarR, topVarR, -90f, 90f)  // top outer corner

        for (i in 0 until memberCount) {
            val current = widths[i]
            if (i == memberCount - 1) {
                path.lineTo(current, bottom - bottomVarR)
                corner(current - bottomVarR, bottom - bottomVarR, bottomVarR, 0f, 90f)  // bottom outer corner
                break
            }
            val junction = bottoms[i]
            val next = widths[i + 1]
            // When a step is small, both radii are reduced to match. Otherwise, with a width difference of a few pixels, the arcs overlapped
            // each other and formed a knot.
            val step = kotlin.math.abs(next - current)
            val stepOuter = minOf(outerR, step / 2f)
            val stepInner = minOf(inner, step / 2f)
            when {
                next > current + 0.5f -> {
                    // Narrow to wide: open outward with a concave fillet.
                    path.lineTo(current, junction - stepInner)
                    corner(current + stepInner, junction - stepInner, stepInner, 180f, -90f)
                    path.lineTo(next - stepOuter, junction)
                    corner(next - stepOuter, junction + stepOuter, stepOuter, -90f, 90f)
                }
                next < current - 0.5f -> {
                    // Wide to narrow: convex corner first, then a concave fillet.
                    path.lineTo(current, junction - stepOuter)
                    corner(current - stepOuter, junction - stepOuter, stepOuter, 0f, 90f)
                    path.lineTo(next + stepInner, junction)
                    corner(next + stepInner, junction + stepInner, stepInner, -90f, -90f)
                }
            // Same width: a continuous straight edge, no corner.
            }
        }

        path.lineTo(bottomAlR, bottom)
        corner(bottomAlR, bottom - bottomAlR, bottomAlR, 90f, 90f)  // bottom aligned corner
        path.lineTo(0f, top + topAlR)
        corner(topAlR, top + topAlR, topAlR, 180f, 90f)  // top aligned corner
        path.close()

        // From u space to screen coordinates.
        matrix.reset()
        if (isMine) {
            // Right-aligned: u is measured from the right edge going LEFT.
            matrix.setScale(-1f, 1f)
            matrix.postTranslate(flushRight, 0f)
        } else {
            matrix.setTranslate(flushLeft, 0f)
        }
        path.transform(matrix)
    }

    /**
     * A quarter arc with its centre and angles given explicitly.
     *
     * Guessing the centre from the two endpoints does not work. There are TWO candidate centres at equal distance from both
     * endpoints, and which one is picked decides whether the corner is drawn convex or concave. So each corner gives its own centre
     * and turn direction (the sign of `sweep`): positive is
     * clockwise (convex), negative is counter-clockwise (concave fillet).
     */
    private fun corner(cx: Float, cy: Float, radius: Float, startAngle: Float, sweep: Float) {
        scratch.set(cx - radius, cy - radius, cx + radius, cy + radius)
        path.arcTo(scratch, startAngle, sweep)
    }
}
