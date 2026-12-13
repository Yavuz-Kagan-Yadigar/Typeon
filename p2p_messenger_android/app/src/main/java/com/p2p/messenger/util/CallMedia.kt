package com.p2p.messenger.util

import android.media.AudioAttributes
import android.media.AudioFormat
import android.media.AudioRecord
import android.media.AudioTrack
import android.media.Image
import android.media.MediaCodec
import android.media.MediaCodecInfo
import android.media.MediaFormat
import android.media.MediaRecorder
import android.os.Bundle
import com.p2p.messenger.util.Log
import android.view.Surface
import androidx.camera.core.ImageProxy
import com.p2p.messenger.P2PLib
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.concurrent.ConcurrentHashMap

/**
 * Call media engine: capture + encode, decode + play per remote participant.
 * Transport and encryption live in Rust (`call.rs`); this side only moves
 * opaque frames:
 *  - send:    `P2PLib.callSend(kind, payload)`
 *  - receive: `P2PLib.callRecv()` -> `[kind][slot][payload]`
 *
 * Audio: 16 kHz mono Opus at 24 kbps, three 20 ms packets per frame (60 ms).
 * A Tor cell carries ~500 bytes; one ~30-byte packet per cell would waste most
 * of every cell. Transport is TCP (Tor), so nothing is ever lost, only late:
 * the jitter buffer pads with silence after an underrun and drops when a burst
 * piles up, instead of concealing losses.
 *
 * Video: hardware HEVC (H.264 fallback) up to 640x480, every encoder knob set
 * explicitly in [VideoTuning]: VBR, no B-frames, latency 1, QP clamp, long GOP
 * with keyframes on request, intra refresh where supported, and our own VRR —
 * a frame whose luma barely changed is not encoded at all. Frame rate and
 * bitrate follow the congestion signal from Rust (`callBacklog`).
 */
object CallMedia {
    const val KIND_AUDIO = 1
    const val KIND_VIDEO = 2
    /** `[flags]` bit 0 muted, bit 1 camera off, bit 2 screen share — Rust `KIND_STATE`. */
    private const val KIND_STATE = 4
    private const val STATE_EVERY_MS = 1000L
    private const val TAG = "CallMedia"
    private const val SAMPLE_RATE = 16000
    private const val FRAME_SAMPLES = 320 // 20 ms
    private const val PACKETS_PER_FRAME = 3
    /** While the path queues: 120 ms per write, half the Tor cells (a cell is a
     *  fixed ~500 bytes, so lowering the Opus bitrate alone saves none). */
    private const val PACKETS_PER_FRAME_LOW = 6
    /** A 60 ms bundle at 24 kbps is ~180 bytes, 120 ms ~360: one Tor cell
     *  either way, so the higher bitrate costs no extra cells. 12 kbps, and
     *  6 kbps while the path queued, sounded muffled ("noise-cancelled"). */
    private const val AUDIO_BITRATE = 24000
    /** `callBacklog` (frames, 100 ms each when reported by the peer) to drop / to restore. */
    private const val AUDIO_LOW_AT = 4
    private const val AUDIO_HIGH_AT = 1
    /** Stay low at least this long: while audio is held the queue empties at once
     *  and an immediate climb back flapped every ~4 s. */
    private const val AUDIO_LOW_HOLD_MS = 10_000L
    /** Frames a decode lane may hold (~1 s of audio bundles or video). */
    private const val LANE_QUEUE = 24

    @Volatile var muted = false
    /** Plays silence; local only, the peers are not told. */
    @Volatile var speakerMuted = false
    /** Microphone picked on the call screen; null = system choice. */
    @Volatile var micDevice: android.media.AudioDeviceInfo? = null
        set(value) { field = value; try { recorder?.setPreferredDevice(value) } catch (_: Exception) {} }
    @Volatile private var recorder: AudioRecord? = null
    @Volatile private var running = false
    private var audioThread: Thread? = null
    private var recvThread: Thread? = null
    private val audioSinks = ConcurrentHashMap<Int, AudioSink>()
    private val videoSinks = ConcurrentHashMap<Int, VideoSink>()
    /** Decoder types that refused `KEY_LOW_LATENCY` once. */
    private val noLowLatency = java.util.Collections.newSetFromMap(ConcurrentHashMap<String, Boolean>())
    /** Set while a video call runs; fed by the camera analyzer. */
    @Volatile var videoEncoder: VideoEncoder? = null
    /** True while the local video source is a screen capture instead of the
     *  camera; announced to the peers as `KIND_STATE` flag bit 2 (see the
     *  flags computation in [captureSession]). */
    @Volatile var screenSharing = false

    /** Each call's threads carry their own number: `running` alone let a
     *  thread that outlived `stop()` come back to life with the next call. */
    @Volatile private var generation = 0

    /** Last incoming-audio decode failure (elapsedRealtime); 0 = none this call. */
    @Volatile private var audioFailAt = 0L

    /** True while some participant's audio cannot be played (retries run every 2 s). */
    fun audioPlaybackFailing(): Boolean =
        running && audioFailAt != 0L && android.os.SystemClock.elapsedRealtime() - audioFailAt < 5_000

    fun start(video: Boolean) {
        if (running) return
        val gen = ++generation
        // A lane left by a frame that raced the last `stop()` would swallow the
        // same slot of this call.
        lanes.values.forEach { it.alive = false }
        lanes.clear()
        running = true
        audioFailAt = 0L
        captureFailing = false
        muted = false
        speakerMuted = false
        screenSharing = false
        if (video) videoEncoder = VideoEncoder()
        audioThread = Thread({ captureLoop(gen) }, "call-audio-tx").apply { start() }
        recvThread = Thread({ receiveLoop(gen) }, "call-rx").apply { start() }
    }

    /** Called on the UI thread: everything is detached here, the waiting
     *  (up to 1.5 s per thread, 1 s per lane) happens on a thread of its own. */
    fun stop() {
        if (!running) return
        running = false
        val threads = listOfNotNull(audioThread, recvThread)
        audioThread = null
        recvThread = null
        val oldLanes = lanes.values.toList()
        lanes.clear()
        oldLanes.forEach { it.alive = false }
        val oldAudio = audioSinks.values.toList()
        audioSinks.clear()
        // Video sinks: their Surface goes away with the screen.
        videoSinks.values.forEach { it.release() }
        videoSinks.clear()
        val encoder = videoEncoder
        videoEncoder = null
        encoder?.enabled = false
        screenSharing = false
        Thread({
            threads.forEach { it.join(1500) }
            oldLanes.forEach { it.stop() }
            oldAudio.forEach { it.release() }
            encoder?.release()
        }, "call-stop").start()
    }

    // --- Screen capture (util/ScreenShareService feeds RGBA frames here) ---
    // Scratch planes for [feedScreenFrame]; only its single listener thread
    // touches them, reallocated when the capture size changes.
    private var scrRgba: ByteArray? = null
    private var scrY: ByteArray? = null
    private var scrU: ByteArray? = null
    private var scrV: ByteArray? = null
    private var scrW = 0
    private var scrH = 0

    /**
     * One RGBA_8888 screen frame -> packed I420 -> the video encoder.
     * Stride-aware (the plane's row stride may exceed width*4); BT.601
     * limited range, matching the encoder format in
     * [VideoEncoder.configureAndStart]. Odd sizes and non-RGBA frames are
     * dropped. The caller closes [image].
     */
    @Synchronized
    fun feedScreenFrame(image: Image) {
        val enc = videoEncoder ?: return
        val w = image.width
        val h = image.height
        if (w <= 0 || h <= 0 || (w and 1) != 0 || (h and 1) != 0) return
        val plane = image.planes.firstOrNull() ?: return
        val buf = plane.buffer
        val rowStride = plane.rowStride
        if (plane.pixelStride != 4 || rowStride < w * 4 || buf.remaining() < rowStride * (h - 1) + w * 4) return
        if (scrW != w || scrH != h) {
            scrW = w; scrH = h
            scrRgba = ByteArray(rowStride * h)
            scrY = ByteArray(w * h)
            scrU = ByteArray(w * h / 4)
            scrV = ByteArray(w * h / 4)
        }
        val rgba = scrRgba!!.takeIf { it.size == rowStride * h } ?: ByteArray(rowStride * h).also { scrRgba = it }
        val yPlane = scrY!!
        val uPlane = scrU!!
        val vPlane = scrV!!
        // Row by row: the last row may carry no padding, so one bulk read of
        // rowStride*h bytes could underflow the plane buffer.
        val dup = buf.duplicate()
        for (row in 0 until h) {
            dup.position(row * rowStride)
            dup.get(rgba, row * rowStride, w * 4)
        }
        // Luma per pixel; chroma per 2x2 block (averaged RGB first).
        for (row in 0 until h) {
            val ro = row * rowStride
            val yo = row * w
            for (x in 0 until w) {
                val o = ro + x * 4
                val r = rgba[o].toInt() and 0xff
                val g = rgba[o + 1].toInt() and 0xff
                val b = rgba[o + 2].toInt() and 0xff
                yPlane[yo + x] = (((66 * r + 129 * g + 25 * b + 128) shr 8) + 16).coerceIn(0, 255).toByte()
            }
        }
        val cw = w / 2
        for (cy in 0 until h / 2) {
            val co = cy * cw
            for (cx in 0 until cw) {
                var rSum = 0; var gSum = 0; var bSum = 0
                for (dy in 0..1) {
                    val ro = (cy * 2 + dy) * rowStride + cx * 8
                    for (dx in 0..1) {
                        val o = ro + dx * 4
                        rSum += rgba[o].toInt() and 0xff
                        gSum += rgba[o + 1].toInt() and 0xff
                        bSum += rgba[o + 2].toInt() and 0xff
                    }
                }
                val r = (rSum + 2) shr 2
                val g = (gSum + 2) shr 2
                val b = (bSum + 2) shr 2
                uPlane[co + cx] = (((-38 * r - 74 * g + 112 * b + 128) shr 8) + 128).coerceIn(0, 255).toByte()
                vPlane[co + cx] = (((112 * r - 94 * g - 18 * b + 128) shr 8) + 128).coerceIn(0, 255).toByte()
            }
        }
        enc.encodeYuv(yPlane, uPlane, vPlane, w, h)
    }

    /** Renders [slot]'s video into [surface]; [onSize] gets the displayed (rotated) size. */
    fun attachVideo(slot: Int, surface: Surface, onSize: (Int, Int) -> Unit) {
        Log.i(TAG, "attachVideo slot $slot")
        videoSinks.remove(slot)?.release()
        videoSinks[slot] = VideoSink(slot, surface, onSize)
    }

    /** True while [slot]'s audio is clearly above its own noise floor. */
    fun isSpeaking(slot: Int): Boolean =
        (audioSinks[slot]?.speakingUntil ?: 0L) > android.os.SystemClock.elapsedRealtime()

    fun dropSlot(slot: Int) {
        Log.i(TAG, "dropSlot $slot")
        // UI thread, see `stop`.
        // The lanes stay in the map as tombstones (alive = false) until their threads
        // have stopped: a frame for this slot that was already queued in the socket
        // must not resurrect a decode lane via getOrPut and keep it for the whole call.
        // Once the tombstones are removed, a participant rejoining on this slot gets
        // a fresh lane again.
        val oldLanes = listOf(KIND_AUDIO, KIND_VIDEO).mapNotNull { lanes[slot * 4 + it] }
        oldLanes.forEach { it.alive = false }
        val oldAudio = audioSinks.remove(slot)
        videoSinks.remove(slot)?.release()
        Thread({
            oldLanes.forEach { it.stop() }
            oldLanes.forEach { lane -> lanes.remove(lane.slot * 4 + lane.kind, lane) }
            oldAudio?.release()
        }, "call-drop").start()
    }

    private fun captureLoop(gen: Int) {
        android.os.Process.setThreadPriority(android.os.Process.THREAD_PRIORITY_URGENT_AUDIO)
        // A recorder that stops delivering (audio server restart) is built
        // again at once; any other failure (microphone busy or blocked) is
        // retried every 2 s for as long as the call runs.
        while (running && generation == gen) {
            val stalled = captureSession(gen)
            if (!running || generation != gen) break
            Thread.sleep(if (stalled) 500 else 2_000)
        }
    }

    /** True while the microphone cannot be opened; the call screen shows it. */
    @Volatile var captureFailing = false
        private set

    private class CaptureStalled(message: String) : Exception(message)

    /** @return true when the recorder stalled, false when it failed to run. */
    private fun captureSession(gen: Int): Boolean {
        var rec: AudioRecord? = null
        var enc: MediaCodec? = null
        try {
            val minBuf = AudioRecord.getMinBufferSize(SAMPLE_RATE, AudioFormat.CHANNEL_IN_MONO, AudioFormat.ENCODING_PCM_16BIT)
            rec = AudioRecord(
                MediaRecorder.AudioSource.VOICE_COMMUNICATION, SAMPLE_RATE,
                AudioFormat.CHANNEL_IN_MONO, AudioFormat.ENCODING_PCM_16BIT,
                maxOf(minBuf, FRAME_SAMPLES * 2 * 8)
            )
            rec.setPreferredDevice(micDevice)
            recorder = rec
            enc = MediaCodec.createEncoderByType(MediaFormat.MIMETYPE_AUDIO_OPUS)
            val fmt = MediaFormat.createAudioFormat(MediaFormat.MIMETYPE_AUDIO_OPUS, SAMPLE_RATE, 1).apply {
                setInteger(MediaFormat.KEY_BIT_RATE, AUDIO_BITRATE)
                setInteger(MediaFormat.KEY_COMPLEXITY, 10)
            }
            enc.configure(fmt, null, null, MediaCodec.CONFIGURE_FLAG_ENCODE)
            enc.start()
            rec.startRecording()
            captureFailing = false
            val pcm = ByteArray(FRAME_SAMPLES * 2)
            val info = MediaCodec.BufferInfo()
            val bundle = ArrayList<ByteArray>(PACKETS_PER_FRAME)
            var pts = 0L
            var lastFlags = -1
            var stateAt = 0L
            var peak = 0
            var sentBundles = 0
            var droppedFrames = 0
            var logAt = System.currentTimeMillis()
            var perFrame = PACKETS_PER_FRAME
            var rateAt = 0L
            var lowAt = 0L
            while (running && generation == gen) {
                val nowMs = System.currentTimeMillis()
                if (nowMs - rateAt >= 1000) {
                    rateAt = nowMs
                    val backlog = P2PLib.callBacklog()
                    if (backlog >= AUDIO_LOW_AT) lowAt = nowMs
                    val want = if (backlog >= AUDIO_LOW_AT) PACKETS_PER_FRAME_LOW
                        else if (backlog <= AUDIO_HIGH_AT && nowMs - lowAt >= AUDIO_LOW_HOLD_MS) PACKETS_PER_FRAME
                        else perFrame
                    if (want != perFrame) {
                        perFrame = want
                        Log.i(TAG, "audio ${perFrame * 20} ms per packet (backlog $backlog)")
                    }
                }
                val flags = (if (muted) 1 else 0) or (if (videoEncoder?.enabled == false) 2 else 0) or
                    (if (screenSharing) 4 else 0)
                if (flags != lastFlags || nowMs - stateAt >= STATE_EVERY_MS) {
                    P2PLib.callSend(KIND_STATE, byteArrayOf(flags.toByte()))
                    lastFlags = flags
                    stateAt = nowMs
                }
                if (nowMs - logAt >= 5000) {
                    Log.i(TAG, "audio tx: $sentBundles bundles/5s, peak ${dbfs(peak)} dBFS, muted=$muted, droppedFrames=$droppedFrames")
                    peak = 0; sentBundles = 0; droppedFrames = 0; logAt = nowMs
                }
                var read = 0
                var dry = 0
                while (read < pcm.size && running) {
                    val n = rec.read(pcm, read, pcm.size - read)
                    if (n > 0) { read += n; dry = 0; continue }
                    // A stalled mic (100 empty reads in a row) throws CaptureStalled
                    // instead of spinning silently until the call ends.
                    if (++dry > 100) throw CaptureStalled("AudioRecord.read = $n")
                    Thread.sleep(10)
                }
                if (read < pcm.size) continue
                peak = maxOf(peak, peakOf(pcm))
                var inIdx = enc.dequeueInputBuffer(10_000)
                // Under load the first wait can time out with a buffer about to free up:
                // wait twice more (each ~10 ms) before dropping the frame.
                var tries = 0
                while (inIdx < 0 && tries++ < 2) inIdx = enc.dequeueInputBuffer(10_000)
                if (inIdx >= 0) {
                    enc.getInputBuffer(inIdx)!!.apply { clear(); put(pcm) }
                    enc.queueInputBuffer(inIdx, 0, pcm.size, pts, 0)
                    pts += 20_000
                } else {
                    // Counted (and logged every 5 s above) instead of a silent hole.
                    droppedFrames++
                }
                while (true) {
                    val outIdx = enc.dequeueOutputBuffer(info, 0)
                    if (outIdx == MediaCodec.INFO_TRY_AGAIN_LATER) break
                    if (outIdx < 0) continue
                    if (info.flags and MediaCodec.BUFFER_FLAG_CODEC_CONFIG == 0 && info.size > 0) {
                        val b = ByteArray(info.size)
                        enc.getOutputBuffer(outIdx)!!.apply { position(info.offset); get(b) }
                        bundle.add(b)
                    }
                    enc.releaseOutputBuffer(outIdx, false)
                    if (bundle.size >= perFrame) {
                        if (!muted && P2PLib.callSend(KIND_AUDIO, packBundle(bundle))) sentBundles++
                        bundle.clear()
                    }
                }
            }
        } catch (e: CaptureStalled) {
            Log.w(TAG, "Audio capture stalled, restarting", e)
            return true
        } catch (e: Exception) {
            Log.e(TAG, "Audio capture failed", e)
            if (running && generation == gen) captureFailing = true
        } finally {
            try { rec?.stop() } catch (_: Exception) {}
            if (recorder === rec) recorder = null
            rec?.release()
            try { enc?.stop() } catch (_: Exception) {}
            enc?.release()
        }
        return false
    }

    /**
     * Only demultiplexes: every (participant, kind) gets its own decode lane
     * and thread. One shared decode thread let a codec that is slow to answer
     * (Codec2 calls wait on the codec's looper: up to 0.5 s each on the Note
     * 9S in a 3-way video call) starve every other participant's audio.
     */
    private fun receiveLoop(gen: Int) {
        while (running && generation == gen) {
            val f = P2PLib.callRecv(200) ?: continue
            // `stop()` may have cleared the lanes while this call blocked.
            if (!running || generation != gen) break
            if (f.size < 3) continue
            val kind = f[0].toInt()
            val slot = f[1].toInt() and 0xff
            if (kind != KIND_AUDIO && kind != KIND_VIDEO) continue
            val lane = lanes.getOrPut(slot * 4 + kind) { Lane(slot, kind, gen) }
            if (!lane.alive) continue // tombstone of a dropped slot, see dropSlot
            if (!lane.queue.offer(f)) {
                // Lane behind: shed the oldest; a video hole needs a keyframe.
                lane.queue.poll()
                lane.queue.offer(f)
                if (kind == KIND_VIDEO) { videoSinks[slot]?.skipped(); P2PLib.callRequestKeyframe(slot) }
            }
        }
    }

    private val lanes = ConcurrentHashMap<Int, Lane>()

    private class Lane(val slot: Int, val kind: Int, val gen: Int) {
        val queue = java.util.concurrent.ArrayBlockingQueue<ByteArray>(LANE_QUEUE)
        @Volatile var alive = true
        private val thread = Thread({
            android.os.Process.setThreadPriority(
                if (kind == KIND_AUDIO) android.os.Process.THREAD_PRIORITY_URGENT_AUDIO
                else android.os.Process.THREAD_PRIORITY_DISPLAY
            )
            while (alive && running) {
                val f = queue.poll(200, java.util.concurrent.TimeUnit.MILLISECONDS) ?: continue
                decode(f)
            }
        }, "call-rx-$kind-$slot").apply { start() }

        private var audioRetryAt = 0L

        private fun decode(f: ByteArray) {
            if (!alive) return
            when (kind) {
                KIND_AUDIO -> {
                    // Not on every 60 ms packet after a failure.
                    if (android.os.SystemClock.elapsedRealtime() < audioRetryAt) return
                    // `stop()` cleared audioSinks on another thread and waits
                    // for this lane on its own: a lane still running its last
                    // frame must not build a fresh, untracked sink here. A
                    // sink that outlives stop() is exactly the leak this
                    // guards (see `generation`).
                    if (!running || generation != gen) return
                    var sink: AudioSink? = null
                    try {
                        var created = false
                        sink = audioSinks[slot] ?: AudioSink().let { fresh ->
                            val prev = audioSinks.putIfAbsent(slot, fresh)
                            if (prev != null) { fresh.release(); prev } else { created = true; fresh }
                        }
                        // stop() ran between the check above and the put: only a sink this lane put is not this call's;
                        // one found in the map may already be the next call's.
                        if (!running || generation != gen) {
                            if (created && audioSinks.remove(slot, sink)) sink.release()
                            return
                        }
                        sink.feed(f, 2)
                    } catch (e: Exception) {
                        Log.w(TAG, "Audio decode failed (slot $slot), resetting", e)
                        // Only the sink this lane used: after stop() the slot
                        // may already hold the next call's sink.
                        if (sink != null && audioSinks.remove(slot, sink)) sink.release()
                        if (generation == gen) audioFailAt = android.os.SystemClock.elapsedRealtime()
                        audioRetryAt = android.os.SystemClock.elapsedRealtime() + 2_000
                    }
                }
                KIND_VIDEO -> try {
                    videoSinks[slot]?.feed(f, 2)
                } catch (e: Exception) {
                    Log.w(TAG, "Video decode failed (slot $slot), waiting for next keyframe", e)
                    // A decoder that cannot take this sender's HEVC at all (the
                    // MTK one on the Note 8 with the tablet's stream): ask for H.264.
                    if (videoSinks[slot]?.hevcNeverRendered() == true) {
                        Log.i(TAG, "HEVC from slot $slot never decoded, asking for H.264")
                        P2PLib.callRequestAvc(slot)
                    }
                    videoSinks[slot]?.resync()
                }
            }
        }

        fun stop() {
            alive = false
            thread.join(1000)
        }
    }

    /** Largest |sample| of 16-bit little-endian PCM. */
    private fun peakOf(pcm: ByteArray, len: Int = pcm.size): Int {
        var p = 0
        var i = 0
        while (i + 1 < len) {
            val v = ((pcm[i + 1].toInt() shl 8) or (pcm[i].toInt() and 0xff)).toShort().toInt()
            if (v > p) p = v else if (-v > p) p = -v
            i += 2
        }
        return p
    }

    private fun dbfs(peak: Int): Int =
        if (peak <= 0) -99 else (20 * kotlin.math.log10(peak / 32768.0)).toInt()

    /** `[n][len u16]*n [packet]*n` */
    private fun packBundle(packets: List<ByteArray>): ByteArray {
        val out = ByteBuffer.allocate(1 + packets.size * 2 + packets.sumOf { it.size })
        out.put(packets.size.toByte())
        packets.forEach { out.putShort(it.size.toShort()) }
        packets.forEach { out.put(it) }
        return out.array()
    }

    private fun unpackBundle(b: ByteArray, off: Int): List<ByteArray> {
        val n = b[off].toInt() and 0xff
        var pos = off + 1 + n * 2
        val out = ArrayList<ByteArray>(n)
        for (i in 0 until n) {
            val lenAt = off + 1 + i * 2
            if (lenAt + 1 >= b.size) break
            val len = ((b[lenAt].toInt() and 0xff) shl 8) or (b[lenAt + 1].toInt() and 0xff)
            if (pos + len > b.size) break
            out.add(b.copyOfRange(pos, pos + len))
            pos += len
        }
        return out
    }

    private class AudioSink {
        private val dec = MediaCodec.createDecoderByType(MediaFormat.MIMETYPE_AUDIO_OPUS)
        private val info = MediaCodec.BufferInfo()
        private var track: AudioTrack? = null
        private var outRate = 48000
        private var outChannels = 1
        private var written = 0L
        /** Playback-head reading at the moment [written] was last zeroed. AudioTrack.flush()
         *  does NOT reset the playback head, so subtracting the raw head after a flush made
         *  `buffered` strongly negative (permanent underrun padding, overflow cap dead).
         *  The difference is taken modulo 2^32, matching the head counter's own wrap. */
        private var headBase = 0L
        private var pts = 0L
        private var underruns = 0
        private var lastUnderrunAt = 0L
        /** Since when [buffered] stands above [CATCHUP_MS]; 0 = not. */
        private var overSince = 0L
        private var catchupTick = 0
        private var statPackets = 0
        private var statPeak = 0
        private var statOverflow = 0
        private var statAt = System.currentTimeMillis()
        /** Noise floor (peak units) and last time the level stood clear of it. */
        private var noise = 400f
        @Volatile var speakingUntil = 0L

        /** SNR proxy, ~50 ops per 20 ms frame: strided peak against a
         *  min-tracking noise floor. Speaking = >= ~10 dB over the floor and
         *  above an absolute minimum; held 400 ms so the frame does not flicker. */
        private fun trackLevel(pcm: ByteArray) {
            var p = 0
            var i = 0
            while (i + 1 < pcm.size) { // every 16th sample
                val v = ((pcm[i + 1].toInt() shl 8) or (pcm[i].toInt() and 0xff)).toShort().toInt()
                val a = if (v < 0) -v else v
                if (a > p) p = a
                i += 32
            }
            noise = if (p < noise) p.toFloat().coerceAtLeast(60f) else noise + (p - noise) * 0.002f
            if (p > 1500 && p > noise * 3.2f) speakingUntil = android.os.SystemClock.elapsedRealtime() + 400
        }

        init {
            val fmt = MediaFormat.createAudioFormat(MediaFormat.MIMETYPE_AUDIO_OPUS, 48000, 1).apply {
                setByteBuffer("csd-0", ByteBuffer.wrap(opusHead()))
                setByteBuffer("csd-1", nativeLong(0))
                setByteBuffer("csd-2", nativeLong(80_000_000))
            }
            try {
                dec.configure(fmt, null, null, 0)
                dec.start()
            } catch (e: Exception) {
                dec.release()
                throw e
            }
        }

        fun feed(frame: ByteArray, off: Int) {
            for (pkt in unpackBundle(frame, off)) {
                drain()
                // Own lane thread: wait for a buffer instead of dropping the
                // packet (each drop was a 20 ms hole in the audio).
                var i = dec.dequeueInputBuffer(5_000)
                var tries = 0
                while (i < 0 && tries++ < 8) { drain(); i = dec.dequeueInputBuffer(5_000) }
                if (i >= 0) {
                    dec.getInputBuffer(i)!!.apply { clear(); put(pkt) }
                    dec.queueInputBuffer(i, 0, pkt.size, pts, 0)
                    pts += 20_000
                }
                drain()
            }
        }

        private fun drain() {
            while (true) {
                val o = dec.dequeueOutputBuffer(info, 0)
                when {
                    o == MediaCodec.INFO_OUTPUT_FORMAT_CHANGED -> {
                        outRate = dec.outputFormat.getInteger(MediaFormat.KEY_SAMPLE_RATE)
                        outChannels = dec.outputFormat.getInteger(MediaFormat.KEY_CHANNEL_COUNT)
                        track?.release()
                        track = null
                        written = 0
                        headBase = 0L
                    }
                    o == MediaCodec.INFO_TRY_AGAIN_LATER -> return
                    o < 0 -> {}
                    else -> {
                        if (info.size > 0) {
                            val pcm = ByteArray(info.size)
                            dec.getOutputBuffer(o)!!.apply { position(info.offset); get(pcm) }
                            play(pcm)
                        }
                        dec.releaseOutputBuffer(o, false)
                    }
                }
            }
        }

        /** Jitter buffer on top of AudioTrack's own buffer: after an underrun
         *  pad with silence (more after each one), and drop output when a
         *  network burst has queued more than [MAX_BUFFER_MS]. */
        private fun play(pcm: ByteArray) {
            // A lane still decoding after `release()` (its join timed out) must not open a new track.
            if (released) return
            val t = track ?: newTrack().also {
                track = it
                written = 0
                headBase = it.playbackHeadPosition.toLong() and 0xffffffffL
            }
            val frameBytes = 2 * outChannels
            val head = t.playbackHeadPosition.toLong() and 0xffffffffL
            val buffered = written - ((head - headBase) and 0xffffffffL)
            statPackets++
            trackLevel(pcm)
            statPeak = maxOf(statPeak, peakOf(pcm))
            val now = System.currentTimeMillis()
            if (now - statAt >= 5000) {
                Log.i(TAG, "audio rx: $statPackets pkts/5s, peak ${dbfs(statPeak)} dBFS, buffered ${buffered * 1000 / outRate} ms, " +
                    "underruns $underruns, overflow drops $statOverflow, track state ${t.playState} rate $outRate ch $outChannels ")
                statPackets = 0; statPeak = 0; statOverflow = 0; statAt = now
            }
            val nowMs = android.os.SystemClock.elapsedRealtime()
            // Sit on a low target: a standing buffer above it for
            // CATCHUP_AFTER_MS plays 25 % fast (every 4th packet skipped).
            // Each recent underrun raises the target: catching up to 250 ms
            // on a path whose jitter is 400+ ms drained the buffer just in
            // time for the next spike (measured ~0.6 gaps/s over Tor).
            val target = CATCHUP_MS + CATCHUP_STEP_MS * minOf(underruns, 3)
            if (buffered > outRate.toLong() * target / 1000) {
                if (overSince == 0L) overSince = nowMs
                if (nowMs - overSince >= CATCHUP_AFTER_MS && ++catchupTick % 4 == 0) { statOverflow++; return }
            } else overSince = 0
            if (buffered <= 0) {
                if (nowMs - lastUnderrunAt > UNDERRUN_FORGET_MS) underruns = 0
                val padMs = (PAD_BASE_MS + PAD_STEP_MS * minOf(underruns, 3)) // <= 200 ms, under the cap
                if (written > 0) { underruns++; lastUnderrunAt = nowMs }
                val pad = ByteArray(outRate * padMs / 1000 * frameBytes)
                written += t.write(pad, 0, pad.size, AudioTrack.WRITE_NON_BLOCKING).coerceAtLeast(0) / frameBytes
            } else if (android.os.Build.VERSION.SDK_INT >= 31 && buffered > outRate.toLong() * MAX_BUFFER_MS / 1000) {
                // Skip ahead: drop what is queued (stale), keep this packet.
                // Dropping the newest left the stale audio playing.
                statOverflow++
                try { t.pause(); t.flush(); t.play() } catch (_: Exception) {}
                // flush() keeps the playback head where it was: rebase `written`
                // on the current head reading, or `buffered` goes strongly
                // negative and stays there (every packet padded as an underrun,
                // the overflow cap above unreachable) for the rest of the call.
                written = 0
                headBase = t.playbackHeadPosition.toLong() and 0xffffffffL
                overSince = 0
            }
            if (speakerMuted) pcm.fill(0)
            val n = t.write(pcm, 0, pcm.size, AudioTrack.WRITE_NON_BLOCKING)
            if (n < 0) {
                // ERROR_DEAD_OBJECT and friends: the track is gone, the next
                // packet builds a new one. Adding the code to `written` only
                // skewed the jitter maths and left this participant silent.
                Log.w(TAG, "AudioTrack write failed ($n), recreating")
                t.release()
                track = null
                return
            }
            written += n / frameBytes
        }

        private fun newTrack(): AudioTrack = AudioTrack.Builder()
            .setAudioAttributes(
                AudioAttributes.Builder()
                    .setUsage(AudioAttributes.USAGE_VOICE_COMMUNICATION)
                    .setContentType(AudioAttributes.CONTENT_TYPE_SPEECH)
                    .build()
            )
            .setAudioFormat(
                AudioFormat.Builder()
                    .setSampleRate(outRate)
                    .setEncoding(AudioFormat.ENCODING_PCM_16BIT)
                    .setChannelMask(if (outChannels == 2) AudioFormat.CHANNEL_OUT_STEREO else AudioFormat.CHANNEL_OUT_MONO)
                    .build()
            )
            .setBufferSizeInBytes(
                outRate * 2 * outChannels *
                    (if (android.os.Build.VERSION.SDK_INT >= 31) BUFFER_MS else LEGACY_BUFFER_MS) / 1000
            )
            .setTransferMode(AudioTrack.MODE_STREAM)
            .build()
            .also {
                // A stream track only starts once this much is queued, and
                // the default is the WHOLE buffer — while the jitter cap
                // above stops writing below that, so the track would never start and
                // every packet would be dropped. Below API 31 the cap is off instead and a
                // full buffer just makes the non-blocking write come up short.
                if (android.os.Build.VERSION.SDK_INT >= 31) it.setStartThresholdInFrames(outRate * START_MS / 1000)
                it.play()
            }

        @Volatile private var released = false

        fun release() {
            released = true
            try { track?.stop() } catch (_: Exception) {}
            track?.release()
            try { dec.stop() } catch (_: Exception) {}
            dec.release()
        }

        companion object {
            const val PAD_BASE_MS = 80
            const val PAD_STEP_MS = 40
            /** AudioTrack buffer, start threshold, and jitter cap (API 31+). */
            const val BUFFER_MS = 1200
            /** Below API 31 there is no start threshold: the track starts
             *  when its WHOLE buffer is full, so the buffer size is the added
             *  delay ([LEGACY_BUFFER_MS], 300 ms). Not measured on a device:
             *  raise it if audio breaks up on LTE bursts there. */
            const val LEGACY_BUFFER_MS = 300
            const val START_MS = 60
            /** Above the highest catch-up target (550 ms): a flush there throws the whole buffer away. */
            const val MAX_BUFFER_MS = 900 // LTE+Tor delivers audio in ~1 s bursts
            const val CATCHUP_MS = 250
            const val CATCHUP_STEP_MS = 100
            const val CATCHUP_AFTER_MS = 2_000L
            const val UNDERRUN_FORGET_MS = 30_000L

            /** RFC 7845 identification header, mono, 16 kHz input. */
            fun opusHead(): ByteArray = ByteBuffer.allocate(19).order(ByteOrder.LITTLE_ENDIAN).apply {
                put("OpusHead".toByteArray())
                put(1) // version
                put(1) // channels
                putShort(0) // pre-skip
                putInt(SAMPLE_RATE)
                putShort(0) // gain
                put(0) // mapping family
            }.array()

            fun nativeLong(v: Long): ByteBuffer =
                ByteBuffer.allocate(8).order(ByteOrder.nativeOrder()).putLong(v).apply { flip() }
        }
    }

    /**
     * Every encoder knob, set explicitly. Vendor defaults are tuned for
     * recording a video file (B-frames, 1 s keyframes, look-ahead, full QP
     * range, constant frame rate), which is the wrong trade for a call over Tor.
     */
    object VideoTuning {
        /** HEVC first (~30-40 % fewer bits than H.264 at equal quality, hardware
         *  on all three test phones); H.264 only if no hardware HEVC encoder.
         *  AV1 is decode-only in hardware on these phones — a software AV1
         *  encoder at 24 fps would burn the CPU and add latency. */
        val MIME_PREFERENCE = listOf(MediaFormat.MIMETYPE_VIDEO_HEVC, MediaFormat.MIMETYPE_VIDEO_AVC)
        const val MAX_FPS = 24
        const val MIN_FPS = 4
        /** Bitrates for HEVC; H.264 gets [AVC_BITRATE_FACTOR]x. */
        const val START_BITRATE = 180_000
        const val MIN_BITRATE = 40_000
        const val MAX_BITRATE = 320_000
        const val AVC_BITRATE_FACTOR = 1.4
        /** Long GOP: receivers ask for a keyframe (report flag) when they lose
         *  sync, so we do not pay for one every 10 s "just in case". */
        const val KEYFRAME_INTERVAL_S = 10
        /** Where supported, spread intra refresh over this many frames instead
         *  of one big keyframe burst (which stalls a Tor stream). */
        const val INTRA_REFRESH_FRAMES = 48
        /** Minimum gap between keyframes sent on request. */
        const val KEYFRAME_MIN_GAP_MS = 2000L
        /** QP clamp (HEVC/H.264 0..51). Min 22: finer quantisation is invisible
         *  at 480p on a phone and only costs bits. Max 44: coarser turns faces
         *  into mush; drop frames (below) instead. */
        const val QP_MIN = 22
        const val QP_MAX = 44
        /** VRR: a luma sample (1/64 grid) whose |ΔY| against the last SENT
         *  frame exceeds [CHANGE_LEVEL] moved; fewer than 1/[CHANGE_FRACTION]
         *  of the samples moved = nothing moved, the frame is not encoded.
         *  A mean over the whole frame let a talking mouth (a few % of the
         *  picture) read as still: ~2 fps of a face. */
        const val CHANGE_LEVEL = 12
        const val CHANGE_FRACTION = 400
        /** ...but never longer than this without a frame, so a still scene
         *  still shows up to date (and the encoder's rate control keeps ticking). */
        const val MAX_STILL_MS = 1000L
        /** Luma sampling step for the change detector (every Nth pixel and row). */
        const val SAMPLE_STEP = 8
        /** Congestion control, in units of `callBacklog` (100 ms of queue):
         *  decide every ADAPT_MS, halve bitrate above CUT_AT, pause video at
         *  PAUSE_AT and resume at RESUME_AT. */
        const val ADAPT_MS = 500L
        const val CUT_AT = 4
        const val PAUSE_AT = 15
        const val RESUME_AT = 3
    }

    /**
     * Debug builds only: a synthetic moving picture painted over the camera
     * frame, so call video can be tested on unattended phones (a still room
     * sends ~1 fps through VRR). `adb shell setprop debug.typeon.testcam 1`.
     */
    object TestCam {
        private var checkedAt = 0L
        private var enabled = false
        private var t = 0

        fun on(): Boolean {
            if (!com.p2p.messenger.BuildConfig.DEBUG) return false
            val now = android.os.SystemClock.elapsedRealtime()
            if (now - checkedAt > 2000) {
                checkedAt = now
                enabled = try {
                    Class.forName("android.os.SystemProperties")
                        .getMethod("get", String::class.java).invoke(null, "debug.typeon.testcam") == "1"
                } catch (_: Exception) { false }
            }
            return enabled
        }

        /** Scrolling XOR texture (detail everywhere, like a moving face) plus a bouncing block. */
        fun paint(dst: Image, w: Int, h: Int) {
            t++
            val p = dst.planes[0]
            val b = p.buffer
            val ps = p.pixelStride
            val row = ByteArray((w - 1) * ps + 1)
            val bx = (t * 9) % (w - 80)
            val by = (t * 5) % (h - 80)
            for (y in 0 until h) {
                val yy = y + t * 3
                for (x in 0 until w) {
                    val v = if (x in bx until bx + 80 && y in by until by + 80) 235
                        else (((x + t * 7) xor yy) and 0xff) / 2 + 40
                    row[x * ps] = v.toByte()
                }
                b.position(y * p.rowStride); b.put(row, 0, row.size)
            }
        }
    }

    /** Camera frames (CameraX `ImageAnalysis`) -> HEVC/H.264 -> `callSend`. */
    class VideoEncoder {
        private var codec: MediaCodec? = null
        private var hevc = false
        private var width = 0
        private var height = 0
        private var csd: ByteArray? = null
        private var bitrate = VideoTuning.START_BITRATE
        private var fps = VideoTuning.MAX_FPS
        private var lastFrameNs = 0L
        /** Earliest time the next frame may go out, see [encode]. */
        private var nextDueNs = 0L
        private var lastAdaptMs = 0L
        private var lastKeyNs = 0L
        private var prevLuma: ByteArray? = null
        private var stillSkips = 0
        /** Frames handed to the encoder since the last [adapt] log line. */
        private var sentFrames = 0
        private val info = MediaCodec.BufferInfo()
        @Volatile var enabled = true
        /** Congestion pause, see [adapt]. */
        private var paused = false
        /** The encoder could not be created: do not retry on every frame. */
        private var failed = false
        /** A keyframe was asked for inside the minimum gap: send it when the gap ends. */
        private var keyPending = false
        /** A receiver could not decode our HEVC. */
        private var forceAvc = false

        /** Current encoder input size (0 before the first frame created it). */
        val frameWidth: Int get() = width
        val frameHeight: Int get() = height

        /** Called on the analyzer thread; the caller closes [image]. */
        @Synchronized
        fun encode(image: ImageProxy) {
            encodeCore(image.width, image.height, image.imageInfo.rotationDegrees,
                paintTestCam = TestCam.on(), lumaOf = { sampleLuma(image) }) { dst ->
                copyYuv(image, dst)
            }
        }

        /**
         * Packed I420 planes (Y row stride [w], U/V row stride w/2), e.g.
         * converted from a screen-capture RGBA frame (see [feedScreenFrame]).
         * Shares the camera path's scheduling, VRR, congestion and keyframe
         * logic ([encodeCore]); rotation is 0 (the capture is already upright).
         */
        @Synchronized
        fun encodeYuv(y: ByteArray, u: ByteArray, v: ByteArray, w: Int, h: Int) {
            if (w <= 0 || h <= 0 || (w and 1) != 0 || (h and 1) != 0) return
            encodeCore(w, h, 0, paintTestCam = false, lumaOf = { sampleLumaPacked(y, w, h) }) { dst ->
                copyPackedYuv(y, u, v, w, h, dst)
            }
        }

        private fun encodeCore(
            w: Int, h: Int, rotation: Int, paintTestCam: Boolean,
            lumaOf: () -> ByteArray, copyInto: (Image) -> Unit,
        ) {
            if (!enabled || failed) return
            adapt()
            if (paused) return
            val now = System.nanoTime()
            // A schedule, not "time since the last frame": with a 30 fps
            // camera and a 24 fps cap the frame 33 ms after a sent one was too
            // early, the next one passed, and the call ran at 15 fps.
            if (now < nextDueNs) return
            val c = codec ?: create(w, h)
            if (w != width || h != height) { release(); return }
            // At most one on-demand keyframe per KEYFRAME_MIN_GAP_MS: a
            // receiver stuck in a decode loop must not turn the stream into
            // all-keyframes (seen: ~2 Mbps).
            // A receiver cannot decode our HEVC: H.264 for the rest of the call.
            if (P2PLib.callTakeAvcRequest() && hevc) {
                Log.i(TAG, "Receiver asked for H.264, switching encoder")
                forceAvc = true
                release()
                return
            }
            if (P2PLib.callTakeKeyframeRequest()) keyPending = true
            val keyAsked = keyPending && now - lastKeyNs > VideoTuning.KEYFRAME_MIN_GAP_MS * 1_000_000
            if (keyAsked) {
                keyPending = false
                lastKeyNs = now
                c.setParameters(Bundle().apply { putInt(MediaCodec.PARAMETER_KEY_REQUEST_SYNC_FRAME, 0) })
            }
            // VRR: skip frames that did not change enough.
            val luma = lumaOf()
            val stillFor = (now - lastFrameNs) / 1_000_000
            val prev = prevLuma
            if (!paintTestCam && !keyAsked && prev != null && stillFor < VideoTuning.MAX_STILL_MS &&
                !moved(prev, luma)) {
                stillSkips++
                return
            }
            prevLuma = luma
            lastFrameNs = now
            val interval = 1_000_000_000L / fps
            nextDueNs = maxOf(nextDueNs + interval, now - interval / 2)
            sentFrames++
            val idx = c.dequeueInputBuffer(0)
            if (idx >= 0) {
                val dst = c.getInputImage(idx)
                if (dst != null) {
                    copyInto(dst)
                    if (paintTestCam) TestCam.paint(dst, width, height)
                    c.queueInputBuffer(idx, 0, width * height * 3 / 2, now / 1000, 0)
                } else {
                    c.queueInputBuffer(idx, 0, 0, now / 1000, 0)
                }
            }
            drain(c, rotation)
        }

        private fun pickEncoder(w: Int, h: Int): Pair<String, String?> {
            val infos = android.media.MediaCodecList(android.media.MediaCodecList.REGULAR_CODECS).codecInfos
            for (mime in VideoTuning.MIME_PREFERENCE) {
                if (forceAvc && mime == MediaFormat.MIMETYPE_VIDEO_HEVC) continue
                val hw = infos.firstOrNull { ci ->
                    ci.isEncoder && ci.supportedTypes.any { it.equals(mime, true) } &&
                        !ci.name.startsWith("c2.android.") && !ci.name.startsWith("OMX.google.") &&
                        !ci.name.contains("secure") && !ci.name.endsWith(".cq") &&
                        (android.os.Build.VERSION.SDK_INT < 29 || ci.isHardwareAccelerated) &&
                        ci.getCapabilitiesForType(mime).videoCapabilities.isSizeSupported(w, h)
                }
                if (hw != null) return mime to hw.name
            }
            return MediaFormat.MIMETYPE_VIDEO_AVC to null
        }

        private fun create(w: Int, h: Int): MediaCodec {
            width = w
            height = h
            // `pickEncoder`/`createByCodecName` must be inside the try too: outside it
            // an exception there never set `failed`, so every camera frame retried (and threw) again.
            var c: MediaCodec? = null
            var mime = ""
            try {
                val (pickedMime, name) = pickEncoder(w, h)
                mime = pickedMime
                hevc = mime == MediaFormat.MIMETYPE_VIDEO_HEVC
                if (!hevc) bitrate = (VideoTuning.START_BITRATE * VideoTuning.AVC_BITRATE_FACTOR).toInt()
                val created = if (name != null) MediaCodec.createByCodecName(name) else MediaCodec.createEncoderByType(mime)
                c = created
                configureAndStart(created, mime, w, h)
            } catch (e: Exception) {
                try { c?.release() } catch (_: Exception) {}
                failed = true
                throw e
            }
            c = c ?: error("encoder creation produced no codec")
            codec = c
            Log.i(TAG, "Video encoder ${c.name} $mime ${w}x$h accepted=${c.outputFormat}")
            return c
        }

        private fun configureAndStart(c: MediaCodec, mime: String, w: Int, h: Int) {
            val caps = c.codecInfo.getCapabilitiesForType(mime)
            val enc = caps.encoderCapabilities
            // A function, not `MediaFormat(base)`: the copy constructor is API 29+
            // and killed the process on the first camera frame on Android 8-9.
            fun baseFormat() = MediaFormat.createVideoFormat(mime, w, h).apply {
                setInteger(MediaFormat.KEY_COLOR_FORMAT, MediaCodecInfo.CodecCapabilities.COLOR_FormatYUV420Flexible)
                setInteger(MediaFormat.KEY_BIT_RATE, bitrate)
                // VBR: a still scene may cost almost nothing; CBR would pad it.
                setInteger(MediaFormat.KEY_BITRATE_MODE,
                    if (enc.isBitrateModeSupported(MediaCodecInfo.EncoderCapabilities.BITRATE_MODE_VBR))
                        MediaCodecInfo.EncoderCapabilities.BITRATE_MODE_VBR
                    else MediaCodecInfo.EncoderCapabilities.BITRATE_MODE_CBR)
                setInteger(MediaFormat.KEY_FRAME_RATE, VideoTuning.MAX_FPS)
                setInteger(MediaFormat.KEY_I_FRAME_INTERVAL, VideoTuning.KEYFRAME_INTERVAL_S)
            }
            val base = baseFormat()
            val tuned = baseFormat().apply {
                setInteger(MediaFormat.KEY_OPERATING_RATE, VideoTuning.MAX_FPS)
                setInteger(MediaFormat.KEY_PRIORITY, 0) // real time
                setInteger(MediaFormat.KEY_MAX_B_FRAMES, 0)
                // No KEY_PREPEND_HEADER_TO_SYNC_FRAMES: `drain` already puts the
                // codec config in front of every keyframe, and an encoder that
                // honoured the key sent it twice. The Note 8's MTK HEVC decoder
                // rejects such a keyframe (OMX 0x80001005) and never decoded the
                // tablet's stream.
                if (android.os.Build.VERSION.SDK_INT >= 30) setInteger(MediaFormat.KEY_LATENCY, 1)
                if (android.os.Build.VERSION.SDK_INT >= 31) {
                    setInteger(MediaFormat.KEY_VIDEO_QP_MIN, VideoTuning.QP_MIN)
                    setInteger(MediaFormat.KEY_VIDEO_QP_MAX, VideoTuning.QP_MAX)
                }
                if (caps.isFeatureSupported(MediaCodecInfo.CodecCapabilities.FEATURE_IntraRefresh)) {
                    setInteger(MediaFormat.KEY_INTRA_REFRESH_PERIOD, VideoTuning.INTRA_REFRESH_FRAMES)
                }
                val profile = if (hevc) MediaCodecInfo.CodecProfileLevel.HEVCProfileMain
                    else MediaCodecInfo.CodecProfileLevel.AVCProfileHigh
                if (caps.profileLevels.any { it.profile == profile }) setInteger(MediaFormat.KEY_PROFILE, profile)
                setInteger(MediaFormat.KEY_COLOR_RANGE, MediaFormat.COLOR_RANGE_LIMITED)
                setInteger(MediaFormat.KEY_COLOR_STANDARD, MediaFormat.COLOR_STANDARD_BT601_NTSC)
                setInteger(MediaFormat.KEY_COLOR_TRANSFER, MediaFormat.COLOR_TRANSFER_SDR_VIDEO)
            }
            try {
                c.configure(tuned, null, null, MediaCodec.CONFIGURE_FLAG_ENCODE)
            } catch (e: Exception) {
                // An encoder that rejects one of the extras still gets the essentials.
                Log.w(TAG, "Encoder rejected tuned format, using base: ${e.message}")
                c.reset()
                c.configure(base, null, null, MediaCodec.CONFIGURE_FLAG_ENCODE)
            }
            c.start()
        }

        private fun drain(c: MediaCodec, rotation: Int) {
            while (true) {
                val o = c.dequeueOutputBuffer(info, 0)
                if (o == MediaCodec.INFO_TRY_AGAIN_LATER) return
                if (o < 0) continue
                val buf = c.getOutputBuffer(o)!!.apply { position(info.offset); limit(info.offset + info.size) }
                val flags = info.flags
                if (flags and MediaCodec.BUFFER_FLAG_CODEC_CONFIG != 0) {
                    csd = ByteArray(info.size).also { buf.get(it) }
                    c.releaseOutputBuffer(o, false)
                    continue
                }
                if (info.size == 0) { c.releaseOutputBuffer(o, false); continue }
                val key = flags and MediaCodec.BUFFER_FLAG_KEY_FRAME != 0
                // Headers are prepended by the encoder too (PREPEND_HEADER...);
                // repeating them is harmless where it is not.
                val head = if (key) csd else null
                // Straight from the codec buffer into the packet.
                val out = ByteBuffer.allocate(6 + (head?.size ?: 0) + info.size)
                    .put(((if (key) 1 else 0) or (if (hevc) 2 else 0)).toByte())
                    .put((rotation / 90).toByte())
                    .putShort(width.toShort())
                    .putShort(height.toShort())
                head?.let { out.put(it) }
                out.put(buf)
                c.releaseOutputBuffer(o, false)
                P2PLib.callSend(KIND_VIDEO, out.array())
            }
        }

        /** Every [VideoTuning.ADAPT_MS]: back off hard when the path queues,
         *  pause video outright when it is seconds deep (audio keeps flowing
         *  and the queue drains), creep back up when it is empty. */
        private fun adapt() {
            val nowMs = System.currentTimeMillis()
            if (nowMs - lastAdaptMs < VideoTuning.ADAPT_MS) return
            lastAdaptMs = nowMs
            val f = if (hevc) 1.0 else VideoTuning.AVC_BITRATE_FACTOR
            val min = (VideoTuning.MIN_BITRATE * f).toInt()
            val max = (VideoTuning.MAX_BITRATE * f).toInt()
            val backlog = P2PLib.callBacklog() // 1 = 100 ms of queue
            val before = bitrate
            if (backlog >= VideoTuning.PAUSE_AT) paused = true
            else if (backlog <= VideoTuning.RESUME_AT) paused = false
            if (backlog > VideoTuning.CUT_AT) {
                bitrate = maxOf(min, bitrate / 2)
                fps = maxOf(VideoTuning.MIN_FPS, fps - 6)
            } else if (backlog <= 1) {
                bitrate = minOf(max, bitrate + (25_000 * f).toInt())
                fps = minOf(VideoTuning.MAX_FPS, fps + 1)
            }
            if (bitrate != before) {
                codec?.setParameters(Bundle().apply { putInt(MediaCodec.PARAMETER_KEY_VIDEO_BITRATE, bitrate) })
            }
            if (stillSkips > 0 || paused) Log.d(TAG, "VRR: sent $sentFrames, skipped $stillSkips still frames, bitrate=$bitrate fps<=$fps paused=$paused backlog=$backlog")
            stillSkips = 0
            sentFrames = 0
        }

        @Synchronized
        fun release() {
            codec?.let {
                try { it.stop() } catch (_: Exception) {}
                it.release()
            }
            codec = null
            csd = null
            prevLuma = null
        }

        companion object {
            private fun sampleLuma(src: ImageProxy): ByteArray {
                val p = src.planes[0]
                val b = p.buffer
                val step = VideoTuning.SAMPLE_STEP
                val cols = src.width / step
                val rows = src.height / step
                val out = ByteArray(cols * rows)
                var i = 0
                for (y in 0 until rows) {
                    val ro = y * step * p.rowStride
                    for (x in 0 until cols) out[i++] = b.get(ro + x * step * p.pixelStride)
                }
                return out
            }

            private fun moved(a: ByteArray, b: ByteArray): Boolean {
                if (a.size != b.size || a.isEmpty()) return true
                val need = maxOf(4, a.size / VideoTuning.CHANGE_FRACTION)
                var n = 0
                for (i in a.indices) {
                    if (kotlin.math.abs((a[i].toInt() and 0xff) - (b[i].toInt() and 0xff)) > VideoTuning.CHANGE_LEVEL && ++n >= need) return true
                }
                return false
            }

            /** Same [VideoTuning.SAMPLE_STEP] grid on a packed luma plane. */
            private fun sampleLumaPacked(y: ByteArray, w: Int, h: Int): ByteArray {
                val step = VideoTuning.SAMPLE_STEP
                val cols = w / step
                val rows = h / step
                val out = ByteArray(cols * rows)
                var i = 0
                for (row in 0 until rows) {
                    val ro = row * step * w
                    for (x in 0 until cols) out[i++] = y[ro + x * step]
                }
                return out
            }

            @Volatile private var packedDstLogged = false

            /** Packed I420 -> the codec's flexible YUV input image, any dst strides. */
            fun copyPackedYuv(y: ByteArray, u: ByteArray, v: ByteArray, w: Int, h: Int, dst: Image) {
                if (!packedDstLogged) {
                    packedDstLogged = true
                    Log.i(TAG, "encodeYuv dst planes: " + dst.planes.joinToString { "rs=${it.rowStride},ps=${it.pixelStride}" })
                }
                val srcs = arrayOf(y, u, v)
                for (p in 0 until 3) {
                    val dp = dst.planes[p]
                    val pw = if (p == 0) w else w / 2
                    val ph = if (p == 0) h else h / 2
                    val sb = srcs[p]
                    val db = dp.buffer
                    val dps = dp.pixelStride
                    val drs = dp.rowStride
                    if (dps == 1) {
                        val row = ByteArray(pw)
                        for (rowY in 0 until ph) {
                            System.arraycopy(sb, rowY * pw, row, 0, pw)
                            db.position(rowY * drs); db.put(row, 0, pw)
                        }
                    } else {
                        // Interleaved chroma (semi-planar dst): read the dst row first so the other
                        // plane's bytes survive -- writing a zero-filled row here zeroed both chroma
                        // planes and the shared screen decoded green (the camera path's copyYuv does
                        // the read-first for the same reason).
                        val dLen = (pw - 1) * dps + 1
                        val dRow = ByteArray(dLen)
                        for (rowY in 0 until ph) {
                            db.position(rowY * drs); db.get(dRow, 0, dLen)
                            var di = 0
                            val so = rowY * pw
                            for (x in 0 until pw) { dRow[di] = sb[so + x]; di += dps }
                            db.position(rowY * drs); db.put(dRow, 0, dLen)
                        }
                    }
                }
            }

            /** YUV_420_888 -> the codec's flexible YUV input image, any strides. */
            fun copyYuv(src: ImageProxy, dst: Image) {
                val w = src.width
                val h = src.height
                for (p in 0 until 3) {
                    val sp = src.planes[p]
                    val dp = dst.planes[p]
                    val pw = if (p == 0) w else w / 2
                    val ph = if (p == 0) h else h / 2
                    val sb = sp.buffer
                    val db = dp.buffer
                    val sps = sp.pixelStride
                    val dps = dp.pixelStride
                    val srs = sp.rowStride
                    val drs = dp.rowStride
                    if (sps == 1 && dps == 1) {
                        val row = ByteArray(pw)
                        for (y in 0 until ph) {
                            sb.position(y * srs); sb.get(row, 0, pw)
                            db.position(y * drs); db.put(row, 0, pw)
                        }
                    } else {
                        // Interleaved chroma: one bulk read per row on each side,
                        // the per-pixel work on plain arrays (per-element
                        // ByteBuffer calls cost a core on the Note 9S). The dst
                        // row is read first so the other plane's interleaved
                        // bytes survive.
                        val sLen = (pw - 1) * sps + 1
                        val dLen = (pw - 1) * dps + 1
                        val sRow = ByteArray(sLen)
                        val dRow = ByteArray(dLen)
                        for (y in 0 until ph) {
                            sb.position(y * srs); sb.get(sRow, 0, sLen)
                            db.position(y * drs); db.get(dRow, 0, dLen)
                            var si = 0
                            var di = 0
                            for (x in 0 until pw) { dRow[di] = sRow[si]; si += sps; di += dps }
                            db.position(y * drs); db.put(dRow, 0, dLen)
                        }
                    }
                }
            }
        }
    }

    /** HEVC/H.264 -> [surface]. Waits for a keyframe (headers inline), asking
     *  the sender for one when it has to wait. */
    private class VideoSink(private val slot: Int, private val surface: Surface, private val onSize: (Int, Int) -> Unit) {
        private var codec: MediaCodec? = null
        private var mime = ""
        private var w = 0
        private var h = 0
        private var rot = 0
        private var pts = 0L
        private var askedAt = 0L
        private var createdAt = -1000L
        /** Frames the current decoder has rendered. */
        private var rendered = 0
        private var statFrames = 0L
        private var statAt = android.os.SystemClock.elapsedRealtime()
        /** A frame was skipped: feed nothing until the next keyframe. */
        @Volatile private var waitKey = false
        private val info = MediaCodec.BufferInfo()

        /** feed() runs on the receive thread, release() on the UI thread. */
        @Synchronized
        fun feed(f: ByteArray, off: Int) {
            if (released || f.size < off + 7) return
            val flags = f[off].toInt()
            val key = flags and 1 != 0
            val m = if (flags and 2 != 0) MediaFormat.MIMETYPE_VIDEO_HEVC else MediaFormat.MIMETYPE_VIDEO_AVC
            val r = (f[off + 1].toInt() and 3) * 90
            val fw = ((f[off + 2].toInt() and 0xff) shl 8) or (f[off + 3].toInt() and 0xff)
            val fh = ((f[off + 4].toInt() and 0xff) shl 8) or (f[off + 5].toInt() and 0xff)
            // The header is the peer's: no vendor decoder is asked for 65535x65535.
            if (fw !in 16..4096 || fh !in 16..4096) return
            if (codec == null || fw != w || fh != h || r != rot || m != mime) {
                if (!key) { askKeyframe(); return }
                // One new decoder a second per slot, whatever the peer's
                // keyframes claim: alternating sizes would churn hardware
                // decoders at frame rate.
                val now = android.os.SystemClock.elapsedRealtime()
                if (now - createdAt < 1000) return
                createdAt = now
                reset()
                w = fw; h = fh; rot = r; mime = m
                val fmt = MediaFormat.createVideoFormat(mime, w, h).apply {
                    setInteger(MediaFormat.KEY_ROTATION, rot)
                    setInteger(MediaFormat.KEY_PRIORITY, 0)
                }
                // Output each frame as soon as it is decoded instead of holding a
                // reorder window (we never send B-frames). Some vendor decoders
                // (Spreadtrum on the Tab, MTK OMX on the Note 8) reject it, and
                // a rejected instance is unusable even after reset(): start a
                // fresh one and never ask that decoder type again.
                val c = if (android.os.Build.VERSION.SDK_INT >= 30 && mime !in noLowLatency) {
                    try {
                        newDecoder(MediaFormat(fmt).apply { setInteger(MediaFormat.KEY_LOW_LATENCY, 1) })
                    } catch (e: Exception) {
                        // Marked only when the plain format works: a bad size
                        // from the peer or a dead Surface fails both, and used
                        // to switch low latency off for every later call.
                        newDecoder(fmt).also { noLowLatency.add(mime) }
                    }
                } else newDecoder(fmt)
                codec = c
                rendered = 0
                Log.i(TAG, "Video decoder ${c.name} $mime ${w}x$h (slot $slot)")
                if (rot % 180 == 0) onSize(w, h) else onSize(h, w)
            }
            val c = codec ?: return
            // After a skipped frame every P-frame decodes to garbage.
            if (waitKey) { if (!key) { askKeyframe(); return }; waitKey = false }
            val len = f.size - off - 6
            render(c)
            // Own lane thread: wait up to ~100 ms for an input buffer. A frame
            // dropped here left the decoder with a hole until the next keyframe.
            var i = c.dequeueInputBuffer(5_000)
            var tries = 0
            while (i < 0 && tries++ < 20) { render(c); i = c.dequeueInputBuffer(5_000) }
            if (i >= 0) {
                c.getInputBuffer(i)!!.apply { clear(); put(f, off + 6, len) }
                c.queueInputBuffer(i, 0, len, pts, 0)
                pts += 41_000
            } else {
                waitKey = true
                askKeyframe()
            }
            render(c)
        }

        private fun newDecoder(fmt: MediaFormat): MediaCodec {
            val c = MediaCodec.createDecoderByType(fmt.getString(MediaFormat.KEY_MIME)!!)
            try {
                c.configure(fmt, surface, null, 0)
                c.start()
            } catch (e: Exception) {
                c.release()
                throw e
            }
            return c
        }

        private fun askKeyframe() {
            val now = System.currentTimeMillis()
            if (now - askedAt < 1000) return
            askedAt = now
            P2PLib.callRequestKeyframe(slot)
        }

        private fun render(c: MediaCodec) {
            while (true) {
                val o = c.dequeueOutputBuffer(info, 0)
                if (o == MediaCodec.INFO_TRY_AGAIN_LATER) break
                if (o >= 0) { c.releaseOutputBuffer(o, true); rendered++; statFrames++ }
            }
            val now = android.os.SystemClock.elapsedRealtime()
            if (now - statAt >= 5000) {
                Log.i(TAG, "video rx slot $slot: ${statFrames * 1000 / (now - statAt)} fps rendered")
                statFrames = 0; statAt = now
            }
        }

        fun reset() {
            codec?.let {
                try { it.stop() } catch (_: Exception) {}
                it.release()
            }
            codec = null
            w = 0
        }

        /** A frame for this sink was dropped before it got here. Not synchronized: the
         *  receive thread calls it, and feed() can hold the lock ~100 ms waiting for a buffer. */
        fun skipped() { waitKey = true }

        @Synchronized
        fun hevcNeverRendered() = mime == MediaFormat.MIMETYPE_VIDEO_HEVC && rendered == 0

        /** After a decode error: start over from the next keyframe. */
        @Synchronized
        fun resync() {
            reset()
            askKeyframe()
        }

        @Volatile private var released = false

        /** Called on the UI thread: [feed] can hold the lock for 0.1-1 s on a
         *  slow vendor codec, so the codec is let go on a thread of its own. */
        fun release() {
            released = true
            Thread({ synchronized(this) { reset(); surface.release() } }, "call-video-release").start()
        }
    }
}
