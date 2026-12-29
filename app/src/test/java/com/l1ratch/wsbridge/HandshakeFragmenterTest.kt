package com.l1ratch.wsbridge

import com.l1ratch.wsbridge.tunnel.HandshakeFragmenter
import com.l1ratch.wsbridge.tunnel.ProxyEndpoint
import com.l1ratch.wsbridge.tunnel.ProxyHealth
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream

class HandshakeFragmenterTest {

    private fun buildMinimalTLSClientHello(sni: String): ByteArray {
        val sniBytes = sni.toByteArray(Charsets.UTF_8)
        val sniExt = ByteArrayOutputStream().apply {
            val listLen = 1 + 2 + sniBytes.size
            write((listLen shr 8) and 0xFF); write(listLen and 0xFF)
            write(0x00)
            write((sniBytes.size shr 8) and 0xFF); write(sniBytes.size and 0xFF)
            write(sniBytes)
        }.toByteArray()

        val exts = ByteArrayOutputStream().apply {
            write(0x00); write(0x00)
            write((sniExt.size shr 8) and 0xFF); write(sniExt.size and 0xFF)
            write(sniExt)
        }.toByteArray()

        val body = ByteArrayOutputStream().apply {
            write(byteArrayOf(0x03, 0x03))
            write(ByteArray(32)) // random
            write(0x00) // session id len
            write(byteArrayOf(0x00, 0x02, 0x13, 0x01)) // cipher suites
            write(byteArrayOf(0x01, 0x00)) // compression
            write((exts.size shr 8) and 0xFF); write(exts.size and 0xFF)
            write(exts)
        }.toByteArray()

        val hs = ByteArrayOutputStream().apply {
            write(0x01)
            write((body.size shr 16) and 0xFF)
            write((body.size shr 8) and 0xFF)
            write(body.size and 0xFF)
            write(body)
        }.toByteArray()

        return ByteArrayOutputStream().apply {
            write(byteArrayOf(0x16, 0x03, 0x01))
            write((hs.size shr 8) and 0xFF); write(hs.size and 0xFF)
            write(hs)
        }.toByteArray()
    }

    @Test
    fun `splitTLSClientHello cuts strictly inside SNI`() {
        val sni = "example.com"
        val hello = buildMinimalTLSClientHello(sni)
        val range = HandshakeFragmenter.sniRange(hello)
        assertNotNull(range)
        val extracted = String(hello.copyOfRange(range!!.first, range.last + 1), Charsets.UTF_8)
        assertEquals(sni, extracted)

        val (p1, p2) = HandshakeFragmenter.splitTLSClientHello(hello)
        assertTrue(p1.size > range.first && p1.size <= range.last)
        assertArrayEquals(hello, p1 + p2)
    }

    @Test
    fun `splitSOCKS5Connect splits at byte 4`() {
        val req = byteArrayOf(0x05, 0x01, 0x00, 0x01, 149.toByte(), 154.toByte(), 167.toByte(), 50, 0x01, 0xBB.toByte())
        val (p1, p2) = HandshakeFragmenter.splitSOCKS5Connect(req)
        assertEquals(4, p1.size)
        assertEquals(req.size - 4, p2.size)
        assertArrayEquals(req, p1 + p2)
    }

    @Test
    fun `parse socks5 with and without credentials`() {
        val plain = ProxyEndpoint.parse("socks5://127.0.0.1:1080")
        assertNotNull(plain)
        assertEquals(ProxyEndpoint.Kind.SOCKS5, plain!!.kind)
        assertEquals("127.0.0.1", plain.host)
        assertEquals(1080, plain.port)
        assertNull(plain.user)

        val auth = ProxyEndpoint.parse("socks5://alice:secret@proxy.example:1081")
        assertNotNull(auth)
        assertEquals("alice", auth!!.user)
        assertEquals("secret", auth.password)
        assertEquals("socks5://***@proxy.example:1081", auth.display)

        assertNull(ProxyEndpoint.parse("http://example.com:8080"))
    }

    @Test
    fun `proxy health resets failures on network change`() {
        val a = ProxyEndpoint.parse("socks5://a.example:1080")!!
        val b = ProxyEndpoint.parse("socks5://b.example:1080")!!
        repeat(4) { ProxyHealth.recordFailure(a.healthKey) }
        val orderedBefore = ProxyHealth.order(listOf(a, b))
        assertEquals(listOf(b), orderedBefore)

        ProxyHealth.resetOnNetworkChange()
        val orderedAfter = ProxyHealth.order(listOf(a, b))
        assertEquals(2, orderedAfter.size)
    }

    @Test
    fun `extreme split produces 3 to 5 chunks cutting inside SNI`() {
        val sni = "example.com"
        val hello = buildMinimalTLSClientHello(sni)
        val range = HandshakeFragmenter.sniRange(hello)!!
        val chunks = HandshakeFragmenter.splitTLSClientHelloChunks(hello, HandshakeFragmenter.SplitMode.ENHANCED)
        assertTrue(chunks.size in 3..5)
        var off = 0
        var cutInSNI = false
        for (ch in chunks) {
            off += ch.size
            if (off > range.first && off <= range.last) cutInSNI = true
        }
        assertTrue(cutInSNI)
        val joined = chunks.fold(ByteArray(0)) { acc, b -> acc + b }
        assertArrayEquals(hello, joined)

        val req = byteArrayOf(0x05, 0x01, 0x00, 0x01, 149.toByte(), 154.toByte(), 167.toByte(), 50, 0x01, 0xBB.toByte())
        val s5 = HandshakeFragmenter.splitSOCKS5ConnectChunks(req, HandshakeFragmenter.SplitMode.ENHANCED)
        assertTrue(s5.size in 3..5)
        assertTrue(s5[0].size in 2..4)
    }
}
