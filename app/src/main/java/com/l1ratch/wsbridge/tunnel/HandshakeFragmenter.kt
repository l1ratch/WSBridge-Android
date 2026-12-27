package com.l1ratch.wsbridge.tunnel

import java.io.OutputStream
import kotlin.random.Random

/**
 * Фрагментация исходящих TCP-хендшейков (`TCP_NODELAY = true` на сокете):
 * - FakeTLS MTProto: разрез `TLS ClientHello` посреди поля `SNI` (2 сегмента + пауза).
 * - SOCKS5: разрез `CONNECT` на `[:4]` + пауза + `[4:]` (подход Habr 1124888).
 */
object HandshakeFragmenter {
    enum class DelayPreset(val raw: String, val title: String) {
        AUTO("auto", "Авто (15–35 / 50 мс)"),
        SOFT("soft", "Мягко (15–30 мс)"),
        ARTICLE("article", "Как в статье (50 мс)");

        fun delayMs(forSocks5: Boolean): Long = when (this) {
            AUTO -> if (forSocks5) 50L else Random.nextLong(15L, 36L)
            SOFT -> Random.nextLong(15L, 31L)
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

    fun splitSOCKS5Connect(data: ByteArray): Pair<ByteArray, ByteArray> =
        if (data.size > 4) data.copyOfRange(0, 4) to data.copyOfRange(4, data.size)
        else data to ByteArray(0)

    fun sendFragmented(out: OutputStream, parts: Pair<ByteArray, ByteArray>, delayMs: Long) {
        out.write(parts.first)
        out.flush()
        if (parts.second.isNotEmpty()) {
            if (delayMs > 0) Thread.sleep(delayMs)
            out.write(parts.second)
            out.flush()
        }
    }

    private fun u16(b: ByteArray, off: Int): Int =
        ((b[off].toInt() and 0xFF) shl 8) or (b[off + 1].toInt() and 0xFF)
}
