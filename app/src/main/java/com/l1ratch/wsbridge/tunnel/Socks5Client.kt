package com.l1ratch.wsbridge.tunnel

import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.atomic.AtomicBoolean

/**
 * SOCKS5-клиент с `TCP_NODELAY = true` и фрагментацией `CONNECT`
 * (`buf[:4]` + пауза + `buf[4:]` по подходу Habr 1124888).
 */
class Socks5Client(
    private val connId: Long,
    private val endpoint: ProxyEndpoint,
    private val dstIp: String,
    private val dstPort: Int = 443,
    private val fragmentConnect: Boolean,
    private val splitMode: HandshakeFragmenter.SplitMode = HandshakeFragmenter.SplitMode.ENHANCED,
    private val delayPreset: HandshakeFragmenter.DelayPreset = HandshakeFragmenter.DelayPreset.AUTO,
) {
    private var socket: Socket? = null
    private var outStream: OutputStream? = null
    private val closed = AtomicBoolean(false)
    private val ready = AtomicBoolean(false)
    private val sendLock = Any()
    private val pending = ByteArrayOutputStream()

    fun start(
        onReady: () -> Unit,
        onData: (ByteArray) -> Unit,
        onClose: () -> Unit,
    ) {
        Thread({
            try {
                val sock = Socket()
                sock.tcpNoDelay = true
                sock.connect(InetSocketAddress(endpoint.host, endpoint.port), 5000)
                sock.soTimeout = 5000
                socket = sock
                val inp = sock.getInputStream()
                val out = sock.getOutputStream()
                outStream = out

                val hasAuth = endpoint.user != null
                val greeting = if (hasAuth) byteArrayOf(0x05, 0x02, 0x00, 0x02) else byteArrayOf(0x05, 0x01, 0x00)
                out.write(greeting); out.flush()
                val resp = readExact(inp, 2) ?: return@Thread
                if (resp[0] != 0x05.toByte()) return@Thread
                when (resp[1].toInt() and 0xFF) {
                    0x00 -> Unit
                    0x02 -> {
                        val u = (endpoint.user ?: "").toByteArray(Charsets.UTF_8)
                        val p = (endpoint.password ?: "").toByteArray(Charsets.UTF_8)
                        val auth = ByteArrayOutputStream()
                        auth.write(0x01); auth.write(u.size); auth.write(u); auth.write(p.size); auth.write(p)
                        out.write(auth.toByteArray()); out.flush()
                        val aResp = readExact(inp, 2) ?: return@Thread
                        if (aResp[1] != 0x00.toByte()) return@Thread
                    }
                    else -> return@Thread
                }

                val req = buildConnectRequest(dstIp, dstPort)
                if (fragmentConnect) {
                    val chunks = HandshakeFragmenter.splitSOCKS5ConnectChunks(req, splitMode)
                    HandshakeFragmenter.sendChunks(out, chunks, splitMode, delayPreset, forSocks5 = true)
                } else {
                    out.write(req); out.flush()
                }
                val head = readExact(inp, 4) ?: return@Thread
                if (head[1] != 0x00.toByte()) return@Thread
                val tailLen = when (head[3].toInt() and 0xFF) {
                    0x01 -> 4 + 2
                    0x04 -> 16 + 2
                    0x03 -> {
                        val l = readExact(inp, 1) ?: return@Thread
                        (l[0].toInt() and 0xFF) + 2
                    }
                    else -> 2
                }
                readExact(inp, tailLen) ?: return@Thread

                sock.soTimeout = 0
                val buffered = synchronized(sendLock) {
                    ready.set(true)
                    val b = pending.toByteArray()
                    pending.reset()
                    b
                }
                if (buffered.isNotEmpty()) {
                    synchronized(sendLock) {
                        out.write(buffered); out.flush()
                    }
                    EventLog.upBytes.addAndGet(buffered.size.toLong())
                }
                onReady()

                val tmp = ByteArray(16384)
                while (!closed.get()) {
                    val n = inp.read(tmp)
                    if (n < 0) break
                    if (n > 0) onData(tmp.copyOf(n))
                }
            } catch (_: Exception) {
            } finally {
                if (closed.compareAndSet(false, true)) {
                    runCatching { socket?.close() }
                    socket = null; outStream = null
                    onClose()
                }
            }
        }, "wsb-s5-$connId").apply { isDaemon = true }.start()
    }

    fun send(data: ByteArray) {
        if (closed.get() || data.isEmpty()) return
        if (!ready.get()) {
            synchronized(sendLock) {
                if (!ready.get()) {
                    pending.write(data)
                    return
                }
            }
        }
        val out = outStream ?: return
        try {
            synchronized(sendLock) {
                out.write(data); out.flush()
            }
            EventLog.upBytes.addAndGet(data.size.toLong())
        } catch (_: Exception) {
            close()
        }
    }

    fun close() {
        if (closed.compareAndSet(false, true)) {
            runCatching { socket?.close() }
            socket = null; outStream = null
        }
    }

    private fun buildConnectRequest(host: String, port: Int): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(byteArrayOf(0x05, 0x01, 0x00))
        val octets = host.split('.').mapNotNull { it.toIntOrNull() }
        if (octets.size == 4 && octets.all { it in 0..255 }) {
            out.write(0x01)
            octets.forEach { out.write(it) }
        } else {
            val name = host.toByteArray(Charsets.UTF_8)
            out.write(0x03); out.write(name.size); out.write(name)
        }
        out.write((port shr 8) and 0xFF)
        out.write(port and 0xFF)
        return out.toByteArray()
    }

    private fun readExact(inp: InputStream, count: Int): ByteArray? {
        val buf = ByteArray(count)
        var off = 0
        while (off < count) {
            val n = inp.read(buf, off, count - off)
            if (n < 0) return null
            off += n
        }
        return buf
    }
}
