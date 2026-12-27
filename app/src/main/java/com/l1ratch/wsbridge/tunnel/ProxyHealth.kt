package com.l1ratch.wsbridge.tunnel

/**
 * Лёгкий потокобезопасный реестр здоровья для прокси Telegram (ee / socks5).
 * Сбрасывает временные счётчики отказов при смене сети (Wi-Fi ↔ Cellular).
 */
object ProxyHealth {
    private data class Entry(
        var failCount: Int = 0,
        var lastSuccess: Long = 0L,
        var lastFail: Long = 0L,
    )

    private val entries = HashMap<String, Entry>()

    @Synchronized
    fun recordSuccess(key: String) {
        val e = entries.getOrPut(key) { Entry() }
        e.failCount = 0
        e.lastSuccess = System.currentTimeMillis()
    }

    @Synchronized
    fun recordFailure(key: String) {
        val e = entries.getOrPut(key) { Entry() }
        e.failCount += 1
        e.lastFail = System.currentTimeMillis()
    }

    @Synchronized
    fun resetOnNetworkChange() {
        for (e in entries.values) e.failCount = 0
    }

    @Synchronized
    fun order(proxies: List<ProxyEndpoint>): List<ProxyEndpoint> {
        val now = System.currentTimeMillis()
        val alive = proxies.filter { p ->
            val e = entries[p.healthKey] ?: return@filter true
            !(e.failCount >= 3 && now - e.lastSuccess > 86_400_000L)
        }
        val pool = if (alive.isNotEmpty()) alive else proxies
        return pool.sortedByDescending { entries[it.healthKey]?.lastSuccess ?: 0L }
    }
}
