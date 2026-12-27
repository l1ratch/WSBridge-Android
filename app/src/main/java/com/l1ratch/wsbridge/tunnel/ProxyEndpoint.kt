package com.l1ratch.wsbridge.tunnel

import android.net.Uri

/**
 * Описание прокси для Telegram без VDS:
 * - `tg://proxy?server=...&port=...&secret=ee...` (FakeTLS MTProto)
 * - `https://t.me/proxy?server=...&port=...&secret=ee...`
 * - `socks5://[user:pass@]host:port`
 */
data class ProxyEndpoint(
    val kind: Kind,
    val host: String,
    val port: Int,
    val user: String? = null,
    val password: String? = null,
    val secretHex: String? = null,
    val mtprotoSecret: ByteArray? = null,
    val fakeTLSSNI: String? = null,
) {
    enum class Kind { SOCKS5, MTPROTO_FAKETLS }

    val healthKey: String
        get() = when (kind) {
            Kind.SOCKS5 -> "socks5://$host:$port"
            Kind.MTPROTO_FAKETLS -> "ee://$host:$port"
        }

    val display: String
        get() = when (kind) {
            Kind.SOCKS5 -> "socks5://${if (user != null) "***@" else ""}$host:$port"
            Kind.MTPROTO_FAKETLS -> "mtproto(ee)://$host:$port [${fakeTLSSNI ?: "faketls"}]"
        }

    companion object {
        fun parse(raw: String): ProxyEndpoint? {
            val s = raw.trim()
            val lower = s.lowercase()
            if (lower.startsWith("tg://proxy?") || lower.startsWith("https://t.me/proxy?")) {
                return parseMTProto(s)
            }
            if (!lower.startsWith("socks5://")) return null
            val rest = s.substring(9)
            val at = rest.lastIndexOf('@')
            val creds = if (at >= 0) rest.substring(0, at) else null
            val hostPort = if (at >= 0) rest.substring(at + 1) else rest
            var user: String? = null
            var password: String? = null
            if (creds != null) {
                val p = creds.split(':', limit = 2)
                user = p[0]
                password = p.getOrNull(1)
            }
            val hp = hostPort.split(':')
            if (hp.size != 2 || hp[0].isEmpty()) return null
            val port = hp[1].toIntOrNull() ?: return null
            if (port !in 1..65535) return null
            return ProxyEndpoint(Kind.SOCKS5, hp[0], port, user, password)
        }

        fun isLegacyMTProtoLink(raw: String): Boolean {
            val lower = raw.trim().lowercase()
            if (!lower.startsWith("tg://proxy?") && !lower.startsWith("https://t.me/proxy?")) return false
            return parseMTProto(raw) == null
        }

        private fun parseMTProto(raw: String): ProxyEndpoint? {
            val uri = try { Uri.parse(raw) } catch (_: Exception) { return null }
            val server = uri.getQueryParameter("server")?.trim().orEmpty()
            val port = uri.getQueryParameter("port")?.trim()?.toIntOrNull() ?: return null
            val secretRaw = uri.getQueryParameter("secret")?.trim()?.lowercase().orEmpty()
            if (server.isEmpty() || port !in 1..65535) return null
            if (!secretRaw.startsWith("ee") || secretRaw.length < 2 + 32 + 2) return null
            val bytes = hexToBytes(secretRaw) ?: return null
            if (bytes.size < 18) return null
            val key16 = bytes.copyOfRange(1, 17)
            val sni = String(bytes.copyOfRange(17, bytes.size), Charsets.UTF_8).trim().lowercase()
            if (sni.isEmpty()) return null
            return ProxyEndpoint(
                kind = Kind.MTPROTO_FAKETLS,
                host = server,
                port = port,
                secretHex = secretRaw,
                mtprotoSecret = key16,
                fakeTLSSNI = sni,
            )
        }

        private fun hexToBytes(hex: String): ByteArray? {
            if (hex.length % 2 != 0) return null
            val out = ByteArray(hex.length / 2)
            for (i in out.indices) {
                val b = hex.substring(i * 2, i * 2 + 2).toIntOrNull(16) ?: return null
                out[i] = b.toByte()
            }
            return out
        }

        fun displayOf(raw: String): String = parse(raw)?.display ?: raw
    }
}
