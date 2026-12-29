package com.l1ratch.wsbridge.tunnel

import java.io.OutputStream
import kotlin.random.Random

/**
 * Фрагментация исходящих TCP-хендшейков (`TCP_NODELAY = true` на сокете):
 * - Режим `NORMAL`: 2 сегмента (`ClientHello` посреди `SNI`, `SOCKS5 CONNECT` на `[:4]+[4:]`).
 * - Режим `EXTREME`: 3–5 случайных сегментов (минимум один разрез внутри `SNI`
 *   для `ee`, первый разрез в `2..4` байта для `SOCKS5`) со случайным jitter.
 */
object HandshakeFragmenter {
    enum class SplitMode(val raw: String, val title: String) {
        NORMAL("normal", "Обычный"),
        ENHANCED("enhanced", "Улучшенный");

        companion object {
            fun of(raw: String?): SplitMode = when (raw?.lowercase()) {
                "normal" -> NORMAL
                "enhanced", "extreme" -> ENHANCED
                else -> ENHANCED
            }
        }
    }

    enum class DelayPreset(val raw: String, val title: String) {
        AUTO("auto", "Авто (15–35 / 50 мс)"),
        SOFT("soft", "Мягко (15–30 мс)"),
        ARTICLE("article", "Как в статье (50 мс)");

        fun delayMs(forSocks5: Boolean): Long = when (this) {
            AUTO -> if (forSocks5) 50L else Random.nextLong(15L, 36L)
            SOFT -> Random.nextLong(15L, 31L)
            ARTICLE -> 50L
        }

        fun extremeDelayMs(): Long = when (this) {
            AUTO -> Random.nextLong(10L, 46L)
            SOFT -> Random.nextLong(10L, 31L)
            ARTICLE -> 50L
        }

        companion object {
            fun of(raw: String?): DelayPreset = entries.firstOrNull { it.raw == raw } ?: AUTO
        }
    }

    fun sniRange(data: ByteArray): IntRange? {
        if (data.size <= 43 || (data[0].toInt() and 0xFF) != 0x16 || (data[5].toInt() and 0xFF) != 0x01) {
            return null
        }
        var offset = 43
        if (offset >= data.size) return null
        offset += 1 + (data[offset].toInt() and 0xFF) // session id
        if (offset + 2 > data.size) return null
        val cipherLen = u16(data, offset)
        offset += 2 + cipherLen
        if (offset + 1 > data.size) return null
        offset += 1 + (data[offset].toInt() and 0xFF) // compression
        if (offset + 2 > data.size) return null
        val extsLen = u16(data, offset)
        offset += 2
        val extsEnd = minOf(offset + extsLen, data.size)
        while (offset + 4 <= extsEnd) {
            val extType = u16(data, offset)
            val extLen = u16(data, offset + 2)
            offset += 4
            if (offset + extLen > extsEnd) break
            if (extType == 0x0000 && extLen >= 5) {
                val nameType = data[offset + 2].toInt() and 0xFF
                val nameLen = u16(data, offset + 3)
                if (nameType == 0x00 && offset + 5 + nameLen <= extsEnd && nameLen > 0) {
                    return (offset + 5) until (offset + 5 + nameLen)
                }
            }
            offset += extLen
        }
        return null
    }

    fun splitTLSClientHello(data: ByteArray): Pair<ByteArray, ByteArray> {
        val r = sniRange(data)
        if (r != null && (r.last - r.first + 1) >= 2) {
            val mid = r.first + ((r.last - r.first + 1) / 2)
            return data.copyOfRange(0, mid) to data.copyOfRange(mid, data.size)
        }
        return if (data.size > 6) {
            data.copyOfRange(0, 5) to data.copyOfRange(5, data.size)
        } else {
            data to ByteArray(0)
        }
    }

    fun splitTLSClientHelloChunks(data: ByteArray, mode: SplitMode): List<ByteArray> {
        if (mode != SplitMode.ENHANCED || data.size < 12) {
            val (p1, p2) = splitTLSClientHello(data)
            return if (p2.isEmpty()) listOf(p1) else listOf(p1, p2)
        }
        val targetChunks = Random.nextInt(3, 6) // 3..5
        val neededCuts = targetChunks - 1
        val cuts = sortedSetOf<Int>()
        val r = sniRange(data)
        if (r != null && (r.last - r.first + 1) >= 2) {
            cuts.add(Random.nextInt(r.first + 1, r.last + 1))
        } else {
            cuts.add(5)
        }
        var tries = 0
        while (cuts.size < neededCuts && tries < 32) {
            cuts.add(Random.nextInt(5, data.size - 1))
            tries++
        }
        return sliceByCuts(data, cuts.toList())
    }

    fun splitSOCKS5Connect(data: ByteArray): Pair<ByteArray, ByteArray> =
        if (data.size > 4) data.copyOfRange(0, 4) to data.copyOfRange(4, data.size)
        else data to ByteArray(0)

    fun splitSOCKS5ConnectChunks(data: ByteArray, mode: SplitMode): List<ByteArray> {
        if (mode != SplitMode.ENHANCED || data.size < 6) {
            val (p1, p2) = splitSOCKS5Connect(data)
            return if (p2.isEmpty()) listOf(p1) else listOf(p1, p2)
        }
        val targetChunks = minOf(Random.nextInt(3, 6), data.size)
        val neededCuts = targetChunks - 1
        val cuts = sortedSetOf<Int>()
        val firstMax = minOf(4, data.size - 1)
        val firstCut = Random.nextInt(2, firstMax + 1)
        cuts.add(firstCut)
        var tries = 0
        while (cuts.size < neededCuts && tries < 32) {
            cuts.add(Random.nextInt(firstCut + 1, data.size))
            tries++
        }
        return sliceByCuts(data, cuts.toList())
    }

    private fun sliceByCuts(data: ByteArray, cuts: List<Int>): List<ByteArray> {
        val out = ArrayList<ByteArray>(cuts.size + 1)
        var prev = 0
        for (c in cuts) {
            if (c <= prev || c >= data.size) continue
            out.add(data.copyOfRange(prev, c))
            prev = c
        }
        out.add(data.copyOfRange(prev, data.size))
        return out
    }

    fun sendFragmented(out: OutputStream, parts: Pair<ByteArray, ByteArray>, delayMs: Long) {
        val list = if (parts.second.isEmpty()) listOf(parts.first) else listOf(parts.first, parts.second)
        sendChunks(out, list, SplitMode.NORMAL, if (delayMs == 50L) DelayPreset.ARTICLE else DelayPreset.AUTO, false)
    }

    fun sendChunks(
        out: OutputStream,
        chunks: List<ByteArray>,
        splitMode: SplitMode,
        delayPreset: DelayPreset,
        forSocks5: Boolean,
    ) {
        for (i in chunks.indices) {
            val ch = chunks[i]
            if (ch.isEmpty()) continue
            out.write(ch)
            out.flush()
            if (i < chunks.size - 1) {
                val delay = if (splitMode == SplitMode.ENHANCED) delayPreset.extremeDelayMs()
                else delayPreset.delayMs(forSocks5)
                if (delay > 0) Thread.sleep(delay)
            }
        }
    }

    private fun u16(b: ByteArray, off: Int): Int =
        ((b[off].toInt() and 0xFF) shl 8) or (b[off + 1].toInt() and 0xFF)
}
