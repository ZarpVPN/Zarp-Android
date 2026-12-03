package io.github.feg55.zarp.core

import java.net.InetAddress

/** Numeric addresses only: validation must never perform DNS from the UI. */
object EndpointParser {
    fun parse(text: String): List<String> = text.lineSequence()
        .map { it.substringBefore('#').trim() }.filter { it.isNotEmpty() }
        .map { line ->
            val ipv6 = line.startsWith('[')
            val host = if (ipv6) line.substringAfter('[').substringBefore(']') else line.substringBefore(':')
            val portText = if (ipv6) line.substringAfter("]:", "") else line.substringAfter(':', "")
            val port = portText.toIntOrNull()
            require(port != null && port in 1..65535) { "endpoint.invalid" }
            if (ipv6) {
                require(ipv6Address(host) != null) { "endpoint.invalid" }
            } else {
                val parts = host.split('.')
                require(parts.size == 4 && parts.all { p ->
                    p.isNotEmpty() && p.all(Char::isDigit) && p.toIntOrNull() in 0..255 && (p == "0" || !p.startsWith('0'))
                }) { "endpoint.invalid" }
            }
            if (ipv6) "[$host]:$port" else "$host:$port"
        }.distinct().toList()

    /** A native tunnel can report a different spelling of the same IPv6 address. */
    internal fun addressKey(endpoint: String): String {
        if (!endpoint.startsWith('[')) return endpoint
        val address = ipv6Address(endpoint.substringAfter('[').substringBefore(']'))?.hostAddress ?: return endpoint
        val port = endpoint.substringAfter("]:")
        return if (':' in address) "[$address]:$port" else "$address:$port"
    }

    private fun ipv6Address(host: String): InetAddress? {
        if (':' !in host || !host.all { it in "0123456789abcdefABCDEF:." }) return null
        return runCatching { InetAddress.getByName(host) }.getOrNull()
    }
}
