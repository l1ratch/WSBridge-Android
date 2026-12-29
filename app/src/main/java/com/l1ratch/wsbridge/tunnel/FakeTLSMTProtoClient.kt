package com.l1ratch.wsbridge.tunnel

import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.concurrent.atomic.AtomicBoolean
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import kotlin.random.Random

/**
 * Клиент `FakeTLS MTProto` (`ee`-ссылки) поверх TCP с `TCP_NODELAY`:
 * 1. Строит TLS 1.3 ClientHello с SNI и HMAC-меткой от 16-байтового ключа.
 * 2. При включённой фрагментации режет ClientHello посреди SNI (2 сегмента + пауза).
 * 3. Проверяет HMAC ответа сервера (ServerHello + CCS + AppData).
 * 4. Шлёт клиентский ChangeCipherSpec (0x14 0x03 0x03 0x00 0x01 0x01).
 * 5. Генерирует внутренний obfuscated2 init с выровненным 64B AES-256-CTR шифрованием
 *    и переводит abridged (0xEFEFEFEF) <-> padded_intermediate (0xDDDDDDDD).
 */
class FakeTLSMTProtoClient(
    private val connId: Long,
    private val endpoint: ProxyEndpoint,
    clientInit: ByteArray,
    parsedInit: InitParser.ParsedInit,
    private val dcIdxRaw: Short,
    private val fragmentEnabled: Boolean,
    private val splitMode: HandshakeFragmenter.SplitMode = HandshakeFragmenter.SplitMode.ENHANCED,
    private val delayPreset: HandshakeFragmenter.DelayPreset,
) {
    private val secret16 = endpoint.mtprotoSecret!!
    private val sni = endpoint.fakeTLSSNI!!
    private val translateAbridgedToPadded = (parsedInit.protoTag == 0xEFEFEFEFL)
    private val proxyProtoTag: Long = if (translateAbridgedToPadded) 0xDDDDDDDDL else parsedInit.protoTag

    private val clientRxCipher = AESCTR(parsedInit.key, parsedInit.iv).also { it.fastForward(InitParser.handshakeLen) }
    private val clientTxCipher: AESCTR
    private lateinit var proxyTxCipher: AESCTR
    private lateinit var proxyRxCipher: AESCTR

    private var socket: Socket? = null
    private var outStream: OutputStream? = null
    private val closed = AtomicBoolean(false)
    private val handshakeDone = AtomicBoolean(false)
    private val sendLock = Any()
    private val pendingPlain = ByteArrayOutputStream()
    private val clientPlainBuf = ByteArrayOutputStream()
    private val proxyPlainBuf = ByteArrayOutputStream()

    init {
        val rev = clientInit.copyOfRange(8, 56).reversedArray()
        clientTxCipher = AESCTR(rev.copyOfRange(0, 32), rev.copyOfRange(32, 48))
    }

    fun start(
        onReady: () -> Unit,
        onData: (ByteArray) -> Unit,
        onClose: () -> Unit,
    ) {
        Thread({
            var closeReason = "close"
            try {
                val sock = Socket()
                sock.tcpNoDelay = true
                sock.connect(InetSocketAddress(endpoint.host, endpoint.port), 7000)
                sock.soTimeout = 7000
                socket = sock
                val inp = sock.getInputStream()
                val out = sock.getOutputStream()
                outStream = out

                val (hello, clientRandom) = buildClientHello(sni, secret16)
                if (fragmentEnabled) {
                    val chunks = HandshakeFragmenter.splitTLSClientHelloChunks(hello, splitMode)
                    HandshakeFragmenter.sendChunks(out, chunks, splitMode, delayPreset, forSocks5 = false)
                } else {
                    out.write(hello)
                    out.flush()
                }

                val (hsBytes, serverRandomRange, leftover) = readServerHandshake(inp)
                    ?: run {
                        closeReason = "hs_eof"
                        return@Thread
                    }
                if (!verifyServerHandshake(clientRandom, secret16, hsBytes, serverRandomRange)) {
                    closeReason = "hs_hmac_fail"
                    return@Thread
                }

                val proxyInit = makeProxyInit()
                val firstOut = ByteArrayOutputStream()
                firstOut.write(byteArrayOf(0x14, 0x03, 0x03, 0x00, 0x01, 0x01))
                firstOut.write(wrapTLSRecord(proxyInit))
                val proxyPayload = synchronized(sendLock) {
                    handshakeDone.set(true)
                    val buf = pendingPlain.toByteArray()
                    pendingPlain.reset()
                    val translated = translateClientPlain(buf)
                    if (translated.isNotEmpty()) {
                        firstOut.write(wrapTLSRecords(proxyTxCipher.update(translated)))
                    }
                    translated
                }
                val firstBytes = firstOut.toByteArray()
                synchronized(sendLock) {
                    out.write(firstBytes)
                    out.flush()
                }
                EventLog.upBytes.addAndGet(firstBytes.size.toLong())
                EventLog.append("ft:c$connId:tx:buf=${proxyPayload.size}B:dc=$dcIdxRaw:p=0x${proxyProtoTag.toString(16)}")
                onReady()

                sock.soTimeout = 0
                val tlsBuf = ByteArrayOutputStream()
                if (leftover.isNotEmpty()) tlsBuf.write(leftover)
                val tmp = ByteArray(16384)
                while (!closed.get()) {
                    drainTLSBuffer(tlsBuf, onData) ?: run {
                        closeReason = "rx_tls_err"
                        return@Thread
                    }
                    val n = inp.read(tmp)
                    if (n < 0) {
                        closeReason = "rx_eof"
                        break
                    }
                    if (n > 0) tlsBuf.write(tmp, 0, n)
                }
            } catch (e: Exception) {
                if (!closed.get()) closeReason = "err:${e.javaClass.simpleName}"
            } finally {
                if (closed.compareAndSet(false, true)) {
                    EventLog.append("ft:c$connId:$closeReason")
                    runCatching { socket?.close() }
                    socket = null
                    outStream = null
                    onClose()
                }
            }
        }, "wsb-ft-$connId").apply { isDaemon = true }.start()
    }

    fun sendClientBytes(encryptedFromClient: ByteArray) {
        if (closed.get() || encryptedFromClient.isEmpty()) return
        val plain = clientRxCipher.update(encryptedFromClient)
        if (!handshakeDone.get()) {
            synchronized(sendLock) {
                if (!handshakeDone.get()) {
                    pendingPlain.write(plain)
                    return
                }
            }
        }
        val toWrite = synchronized(sendLock) {
            val translated = translateClientPlain(plain)
            if (translated.isEmpty()) return
            wrapTLSRecords(proxyTxCipher.update(translated))
        }
        val out = outStream ?: return
        try {
            synchronized(sendLock) {
                out.write(toWrite)
                out.flush()
            }
            EventLog.upBytes.addAndGet(toWrite.size.toLong())
        } catch (_: Exception) {
            close()
        }
    }

    fun close() {
        if (closed.compareAndSet(false, true)) {
            EventLog.append("ft:c$connId:close")
            runCatching { socket?.close() }
            socket = null
            outStream = null
        }
    }

    private fun makeProxyInit(): ByteArray {
        val rng = SecureRandom()
        val init = ByteArray(64)
        while (true) {
            rng.nextBytes(init)
            if ((init[0].toInt() and 0xFF) == 0xEF) continue
            if (startsWith(init, "HEAD") || startsWith(init, "POST") || startsWith(init, "GET ")) continue
            if (init[0] == 0xEE.toByte() && init[1] == 0xEE.toByte() && init[2] == 0xEE.toByte() && init[3] == 0xEE.toByte()) continue
            if (init[0] == 0xDD.toByte() && init[1] == 0xDD.toByte() && init[2] == 0xDD.toByte() && init[3] == 0xDD.toByte()) continue
            if (init[4] == 0.toByte() && init[5] == 0.toByte() && init[6] == 0.toByte() && init[7] == 0.toByte()) continue
            break
        }
        val txPre = init.copyOfRange(8, 40)
        val txIV = init.copyOfRange(40, 56)
        val rev = init.copyOfRange(8, 56).reversedArray()
        val rxPre = rev.copyOfRange(0, 32)
        val rxIV = rev.copyOfRange(32, 48)

        val txCipher = AESCTR(sha256(txPre + secret16), txIV)
        val rxCipher = AESCTR(sha256(rxPre + secret16), rxIV)

        init[56] = (proxyProtoTag and 0xFF).toByte()
        init[57] = ((proxyProtoTag shr 8) and 0xFF).toByte()
        init[58] = ((proxyProtoTag shr 16) and 0xFF).toByte()
        init[59] = ((proxyProtoTag shr 24) and 0xFF).toByte()
        val dcU = dcIdxRaw.toInt()
        init[60] = (dcU and 0xFF).toByte()
        init[61] = ((dcU shr 8) and 0xFF).toByte()

        val fullEnc = txCipher.update(init)
        System.arraycopy(fullEnc, 56, init, 56, 8)
        proxyTxCipher = txCipher
        proxyRxCipher = rxCipher
        return init
    }

    private fun translateClientPlain(data: ByteArray): ByteArray {
        if (!translateAbridgedToPadded) return data
        clientPlainBuf.write(data)
        val buf = clientPlainBuf.toByteArray()
        val out = ByteArrayOutputStream()
        var off = 0
        while (off < buf.size) {
            val lenField = buf[off].toInt() and 0x7F
            val headerLen: Int
            val payloadLen: Int
            if (lenField < 0x7F) {
                headerLen = 1
                payloadLen = lenField * 4
            } else {
                if (buf.size - off < 4) break
                headerLen = 4
                val w = (buf[off + 1].toInt() and 0xFF) or
                    ((buf[off + 2].toInt() and 0xFF) shl 8) or
                    ((buf[off + 3].toInt() and 0xFF) shl 16)
                payloadLen = w * 4
            }
            if (buf.size - off < headerLen + payloadLen) break
            val padLen = Random.nextInt(0, 16)
            val totalLen = payloadLen + padLen
            out.write(totalLen and 0xFF)
            out.write((totalLen shr 8) and 0xFF)
            out.write((totalLen shr 16) and 0xFF)
            out.write((totalLen shr 24) and 0xFF)
            out.write(buf, off + headerLen, payloadLen)
            if (padLen > 0) {
                val pad = ByteArray(padLen)
                SecureRandom().nextBytes(pad)
                out.write(pad)
            }
            off += headerLen + payloadLen
        }
        clientPlainBuf.reset()
        if (off < buf.size) clientPlainBuf.write(buf, off, buf.size - off)
        return out.toByteArray()
    }

    private fun translateProxyPlain(data: ByteArray): ByteArray {
        if (!translateAbridgedToPadded) return data
        proxyPlainBuf.write(data)
        val buf = proxyPlainBuf.toByteArray()
        val out = ByteArrayOutputStream()
        var off = 0
        while (buf.size - off >= 4) {
            val rawLen = (buf[off].toLong() and 0xFF) or
                ((buf[off + 1].toLong() and 0xFF) shl 8) or
                ((buf[off + 2].toLong() and 0xFF) shl 16) or
                ((buf[off + 3].toLong() and 0xFF) shl 24)
            val quickAck = (rawLen and 0x80000000L) != 0L
            val frameLen = (rawLen and 0x7FFFFFFFL).toInt()
            if (buf.size - off < 4 + frameLen) break
            val alignedLen = frameLen and 3.inv()
            val words = alignedLen / 4
            val flag = if (quickAck) 0x80 else 0x00
            if (words < 0x7F) {
                out.write(words or flag)
            } else {
                out.write(0x7F or flag)
                out.write(words and 0xFF)
                out.write((words shr 8) and 0xFF)
                out.write((words shr 16) and 0xFF)
            }
            out.write(buf, off + 4, alignedLen)
            off += 4 + frameLen
        }
        proxyPlainBuf.reset()
        if (off < buf.size) proxyPlainBuf.write(buf, off, buf.size - off)
        return out.toByteArray()
    }

    private fun drainTLSBuffer(tlsBuf: ByteArrayOutputStream, onData: (ByteArray) -> Unit): Unit? {
        val buf = tlsBuf.toByteArray()
        var off = 0
        while (buf.size - off >= 5) {
            val type = buf[off].toInt() and 0xFF
            val len = ((buf[off + 3].toInt() and 0xFF) shl 8) or (buf[off + 4].toInt() and 0xFF)
            if (buf.size - off < 5 + len) break
            val payload = buf.copyOfRange(off + 5, off + 5 + len)
            off += 5 + len
            when (type) {
                0x17 -> if (payload.isNotEmpty()) {
                    val plain = proxyRxCipher.update(payload)
                    val clientPlain = translateProxyPlain(plain)
                    if (clientPlain.isNotEmpty()) {
                        onData(clientTxCipher.update(clientPlain))
                    }
                }
                0x14 -> Unit
                else -> return null
            }
        }
        tlsBuf.reset()
        if (off < buf.size) tlsBuf.write(buf, off, buf.size - off)
        return Unit
    }

    companion object {
        private const val MAX_TLS_PAYLOAD = 16384

        private fun readServerHandshake(inp: InputStream): Triple<ByteArray, IntRange, ByteArray>? {
            val acc = ByteArrayOutputStream()
            val tmp = ByteArray(4096)
            while (acc.size() <= 65536) {
                val n = inp.read(tmp)
                if (n < 0) return null
                if (n > 0) acc.write(tmp, 0, n)
                val buf = acc.toByteArray()
                var off = 0
                var seenSH = false
                var seenCCS = false
                var seenApp = false
                var srvRand: IntRange? = null
                while (off + 5 <= buf.size) {
                    val t = buf[off].toInt() and 0xFF
                    val len = ((buf[off + 3].toInt() and 0xFF) shl 8) or (buf[off + 4].toInt() and 0xFF)
                    if (off + 5 + len > buf.size) break
                    if (!seenSH) {
                        if (t != 0x16 || len < 38) return null
                        seenSH = true
                        srvRand = (off + 11) until (off + 43)
                    } else if (!seenCCS) {
                        if (t != 0x14) return null
                        seenCCS = true
                    } else if (!seenApp) {
                        if (t != 0x17) return null
                        seenApp = true
                        off += 5 + len
                        break
                    }
                    off += 5 + len
                }
                if (seenSH && seenCCS && seenApp && srvRand != null) {
                    val hs = buf.copyOfRange(0, off)
                    val left = if (off < buf.size) buf.copyOfRange(off, buf.size) else ByteArray(0)
                    return Triple(hs, srvRand, left)
                }
            }
            return null
        }

        private fun verifyServerHandshake(
            clientRandom: ByteArray,
            secret16: ByteArray,
            hs: ByteArray,
            serverRandomRange: IntRange,
        ): Boolean {
            val serverRand = hs.copyOfRange(serverRandomRange.first, serverRandomRange.last + 1)
            val zeroed = hs.copyOf()
            for (i in serverRandomRange) zeroed[i] = 0
            val expected = hmacSha256(secret16, clientRandom + zeroed)
            return serverRand.contentEquals(expected)
        }

        private fun randomGREASE(): Int {
            val vals = intArrayOf(
                0x0A0A, 0x1A1A, 0x2A2A, 0x3A3A, 0x4A4A, 0x5A5A, 0x6A6A, 0x7A7A,
                0x8A8A, 0x9A9A, 0xAAAA, 0xBABA, 0xCACA, 0xDADA, 0xEAEA, 0xFAFA,
            )
            return vals[Random.nextInt(vals.size)]
        }

        private fun buildClientHello(sni: String, secret16: ByteArray): Pair<ByteArray, ByteArray> {
            val rng = SecureRandom()
            val greaseCipher = randomGREASE()
            val greaseGroup = randomGREASE()
            val greaseVer = randomGREASE()
            val sniBytes = sni.toByteArray(Charsets.UTF_8)

            val sniExt = ByteArrayOutputStream()
            writeU16(sniExt, 1 + 2 + sniBytes.size)
            sniExt.write(0x00)
            writeU16(sniExt, sniBytes.size)
            sniExt.write(sniBytes)

            val groups = ByteArrayOutputStream()
            writeU16(groups, 8)
            writeU16(groups, greaseGroup); writeU16(groups, 0x001D); writeU16(groups, 0x0017); writeU16(groups, 0x0018)

            val alpn = ByteArrayOutputStream()
            val h2 = "h2".toByteArray(); val h11 = "http/1.1".toByteArray()
            writeU16(alpn, 1 + h2.size + 1 + h11.size)
            alpn.write(h2.size); alpn.write(h2)
            alpn.write(h11.size); alpn.write(h11)

            val sigAlgs = intArrayOf(0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601)
            val sigBody = ByteArrayOutputStream()
            writeU16(sigBody, sigAlgs.size * 2)
            sigAlgs.forEach { writeU16(sigBody, it) }

            val supVer = ByteArrayOutputStream()
            supVer.write(6)
            writeU16(supVer, greaseVer); writeU16(supVer, 0x0304); writeU16(supVer, 0x0303)

            val pub = ByteArray(32).also { rng.nextBytes(it) }
            val ks = ByteArrayOutputStream()
            writeU16(ks, (2 + 2 + 1) + (2 + 2 + 32))
            writeU16(ks, greaseGroup); writeU16(ks, 1); ks.write(0x00)
            writeU16(ks, 0x001D); writeU16(ks, 32); ks.write(pub)

            val extList = mutableListOf(
                0x0000 to sniExt.toByteArray(),
                0x0017 to ByteArray(0),
                0xFF01 to byteArrayOf(0x00),
                0x000A to groups.toByteArray(),
                0x000B to byteArrayOf(0x01, 0x00),
                0x0010 to alpn.toByteArray(),
                0x000D to sigBody.toByteArray(),
                0x002B to supVer.toByteArray(),
                0x002D to byteArrayOf(0x01, 0x01),
                0x0033 to ks.toByteArray(),
            )
            extList.shuffle()

            val exts = ByteArrayOutputStream()
            for ((t, b) in extList) writeExt(exts, t, b)

            val body = ByteArrayOutputStream()
            body.write(byteArrayOf(0x03, 0x03))
            body.write(ByteArray(32)) // random placeholder
            val sid = ByteArray(32).also { rng.nextBytes(it) }
            body.write(sid.size); body.write(sid)

            val ciphers = intArrayOf(greaseCipher, 0x1301, 0x1302, 0x1303, 0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8, 0xC013, 0xC014)
            writeU16(body, ciphers.size * 2)
            ciphers.forEach { writeU16(body, it) }
            body.write(byteArrayOf(0x01, 0x00))

            val currentTotal = 5 + 4 + body.size() + 2 + exts.size()
            if (currentTotal < 513) {
                val padLen = 513 - currentTotal - 4
                if (padLen > 0) writeExt(exts, 0x0015, ByteArray(padLen))
            }
            val extsBytes = exts.toByteArray()
            writeU16(body, extsBytes.size)
            body.write(extsBytes)

            val bodyBytes = body.toByteArray()
            val hs = ByteArrayOutputStream()
            hs.write(0x01)
            hs.write((bodyBytes.size shr 16) and 0xFF)
            hs.write((bodyBytes.size shr 8) and 0xFF)
            hs.write(bodyBytes.size and 0xFF)
            hs.write(bodyBytes)
            val hsBytes = hs.toByteArray()

            val rec = ByteArrayOutputStream()
            rec.write(byteArrayOf(0x16, 0x03, 0x01))
            writeU16(rec, hsBytes.size)
            rec.write(hsBytes)
            val record = rec.toByteArray()

            val digest = hmacSha256(secret16, record)
            val ts = (System.currentTimeMillis() / 1000L).toInt()
            digest[28] = (digest[28].toInt() xor (ts and 0xFF)).toByte()
            digest[29] = (digest[29].toInt() xor ((ts shr 8) and 0xFF)).toByte()
            digest[30] = (digest[30].toInt() xor ((ts shr 16) and 0xFF)).toByte()
            digest[31] = (digest[31].toInt() xor ((ts shr 24) and 0xFF)).toByte()
            System.arraycopy(digest, 0, record, 11, 32)
            return record to digest
        }

        private fun wrapTLSRecords(data: ByteArray): ByteArray {
            if (data.size <= MAX_TLS_PAYLOAD) return wrapTLSRecord(data)
            val out = ByteArrayOutputStream()
            var off = 0
            while (off < data.size) {
                val end = minOf(off + MAX_TLS_PAYLOAD, data.size)
                out.write(wrapTLSRecord(data.copyOfRange(off, end)))
                off = end
            }
            return out.toByteArray()
        }

        private fun wrapTLSRecord(payload: ByteArray): ByteArray {
            val out = ByteArray(5 + payload.size)
            out[0] = 0x17; out[1] = 0x03; out[2] = 0x03
            out[3] = ((payload.size shr 8) and 0xFF).toByte()
            out[4] = (payload.size and 0xFF).toByte()
            System.arraycopy(payload, 0, out, 5, payload.size)
            return out
        }

        private fun writeU16(o: ByteArrayOutputStream, v: Int) {
            o.write((v shr 8) and 0xFF); o.write(v and 0xFF)
        }

        private fun writeExt(o: ByteArrayOutputStream, type: Int, body: ByteArray) {
            writeU16(o, type); writeU16(o, body.size); o.write(body)
        }

        private fun sha256(data: ByteArray): ByteArray =
            MessageDigest.getInstance("SHA-256").digest(data)

        private fun hmacSha256(key: ByteArray, data: ByteArray): ByteArray {
            val mac = Mac.getInstance("HmacSHA256")
            mac.init(SecretKeySpec(key, "HmacSHA256"))
            return mac.doFinal(data)
        }

        private fun startsWith(a: ByteArray, s: String): Boolean {
            val b = s.toByteArray(Charsets.US_ASCII)
            if (a.size < b.size) return false
            for (i in b.indices) if (a[i] != b[i]) return false
            return true
        }
    }
}
