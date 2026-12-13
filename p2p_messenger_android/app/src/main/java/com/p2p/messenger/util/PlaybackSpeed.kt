package com.p2p.messenger.util

/** Speed levels shared by the voice message bubble AND the video player. Each tap cycles in 0.25 steps (1x -> 1.25x -> 1.5x -> 1.75x -> 2x -> 0.25x -> 0.5x -> 0.75x -> 1x). */
object PlaybackSpeed {
    val LEVELS = floatArrayOf(1f, 1.25f, 1.5f, 1.75f, 2f, 0.25f, 0.5f, 0.75f)

    fun next(current: Float): Float {
        val idx = LEVELS.indexOfFirst { it == current }
        return LEVELS[(idx + 1).mod(LEVELS.size)]
    }
}
