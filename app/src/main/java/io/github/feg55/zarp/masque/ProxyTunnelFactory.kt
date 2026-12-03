package io.github.feg55.zarp.masque

import io.github.feg55.zarp.core.*
import io.github.feg55.zarpcore.Zarpcore
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.*
import io.github.feg55.zarp.net.OperationResolver
import io.github.feg55.zarp.strategy.BlobSource
import io.github.feg55.zarpcore.SocketFactory
import kotlinx.coroutines.CancellationException

/** The same local SOCKS interface serves WARP and imported server profiles. */
class ProxyTunnelFactory(
    private val warp: TunnelFactory,
    private val settings: suspend () -> AppSettings,
    private val routingRules: suspend (RoutingSettings) -> JsonArray,
    private val blobs: BlobSource,
    private val protector: SocketProtector,
    private val resolver: OperationResolver = OperationResolver(),
) : TunnelFactory {
    private var operationSettings: AppSettings? = null
    override fun beginOperation(settings: AppSettings) {
        operationSettings = settings
        resolver.clear()
        warp.beginOperation(settings)
    }
    override suspend fun open(
        strategy: Strategy, endpoint: String?, timeoutMs: Int, persistent: Boolean,
        onStatus: (Boolean, String) -> Unit,
    ): TunnelHandle {
        val s = operationSettings ?: settings()
        val profile = strategy.profile
        if (strategy.cascade && profile?.supportsCascade(s.allowPlainServer) != true) {
            throw ZarpException(Msg("cascade.unsupported"))
        }
        val base = try {
            if (strategy.usesWarp) {
                warp.open(strategy.warpStrategy ?: strategy, endpoint, timeoutMs, persistent, onStatus)
            } else null
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            if (strategy.cascade) throw ZarpException(Msg("cascade.warpFailed"))
            throw e
        }
        if (strategy.isWarp && (!persistent || !s.routing.enabled)) return requireNotNull(base)
        var native: io.github.feg55.zarpcore.Proxy? = null
        try {
            strategy.unsupported?.let { throw ZarpException(it) }
            val address = profile?.takeUnless { strategy.cascade }?.let { resolver.resolve(it.host) }
            val outbound = profile?.outbound ?: buildJsonObject {
                put("type", "socks"); put("tag", "proxy")
                put("server", "127.0.0.1"); put("server_port", base!!.socksPort)
                put("version", "5")
            }
            val rules = if (persistent) routingRules(s.routing) else JsonArray(emptyList())
            val dial = when {
                strategy.cascade && profile?.xrayOutbound == null -> ProxyConfig.warpServerDial(requireNotNull(base).socksPort)
                profile != null && profile.xrayOutbound == null -> buildJsonObject {
                    put("type", "zarp-dial"); put("tag", "server-dial"); put("server", profile.host); put("server_port", profile.port)
                }
                else -> null
            }
            val config = ProxyConfig.build(outbound, s.tunnelIpv6, rules, s.dns, dial)
            // Keep creation and ownership transfer in one context; cancellation must close native resources.
            return withContext(Dispatchers.IO) {
                val proxy = if (profile == null || (strategy.cascade && profile.xrayOutbound == null)) {
                    try { Zarpcore.newProxy(config) }
                    catch (e: Exception) {
                        if (strategy.cascade) throw ZarpException(Msg("cascade.serverFailed"))
                        throw e
                    }
                } else {
                    val options = Zarpcore.newServerOptions().apply {
                        setServer(profile.host, address ?: profile.host, profile.port.toLong())
                        setQUIC(profile.outerTransport == Transport.MasqueH3)
                        setConnectTimeoutMs(timeoutMs.toLong())
                        if (strategy.cascade) {
                            setWarpSocksPort(requireNotNull(base).socksPort.toLong())
                            setXrayOutbound(requireNotNull(profile.xrayOutbound).toString())
                        } else {
                            setTCPDesync(strategy.plan.tcpDesync.orEmpty())
                            strategy.plan.fakes.forEach { fake ->
                                addBlob(fake.blob.key, blobs.bytes(fake.blob))
                                addFake(fake.blob.key, fake.repeats.toLong(), (fake.ipTtl ?: 0).toLong(), (fake.ip6Ttl ?: 0).toLong())
                            }
                            profile.xrayOutbound?.let { setXrayOutbound(profile.buildXrayOutbound(requireNotNull(address)).toString()) }
                        }
                    }
                    val sockets = object : SocketFactory {
                        override fun openUDP(host: String, port: Long): Long = error("server sockets are owned by the core")
                        override fun protect(fd: Long) = protector.protect(fd.toInt())
                    }
                    try { Zarpcore.newServerProxy(config, options, sockets) }
                    catch (e: Exception) {
                        if (strategy.cascade) throw ZarpException(Msg("cascade.serverFailed"))
                        throw ZarpException(ServerErrors.describe("", e.message.orEmpty()))
                    }
                }
                native = proxy
                object : TunnelHandle {
                    override val connectMs = base?.connectMs ?: 0
                    override val socksPort = proxy.socksPort().toInt()
                    override val endpoint = profile?.endpoint ?: requireNotNull(base).endpoint
                    override val warpUpstream = if (strategy.cascade) requireNotNull(base).let { WarpUpstream(it.endpoint, it.socksPort) } else null
                    override fun failure(): Msg? = when {
                        strategy.cascade -> Msg("cascade.serverFailed")
                        profile == null -> null
                        else -> ServerErrors.describe(proxy.lastError(), proxy.lastDetail())
                    }
                    override fun strategyApplied(): Boolean = when {
                        strategy.cascade -> requireNotNull(base).strategyApplied()
                        profile == null || strategy.plain -> true
                        profile.outerTransport == Transport.MasqueH3 -> proxy.fakeFlowCount() > 0 && proxy.fakeFlowCount() == proxy.serverConnections()
                        else -> proxy.splitCount() > 0 && proxy.splitCount() == proxy.serverConnections()
                    }
                    override fun metrics() = if (profile == null || strategy.cascade) null else TunnelMetrics(proxy.serverConnections(), proxy.splitCount(),
                        proxy.fakeFlowCount(), proxy.fakePacketCount(), proxy.foreignConnections())
                    override fun close() {
                        try { proxy.close() } finally { base?.close() }
                    }
                }
            }
        } catch (e: Throwable) {
            try { native?.close() } finally { base?.close() }
            throw e
        }
    }
}

object ProxyConfig {
    fun warpServerDial(port: Int): JsonObject = buildJsonObject {
        put("type", "socks")
        put("tag", "server-dial")
        put("server", "127.0.0.1")
        put("server_port", port)
        put("version", "5")
    }

    fun build(outbound: JsonObject, ipv6: Boolean, rules: JsonArray = JsonArray(emptyList()), dns: String = "1.1.1.1", serverDial: JsonObject? = null): String = buildJsonObject {
        // Disable destination logging: URLs, IPs and credentials do not belong in the app log.
        put("log", buildJsonObject { put("disabled", true) })
        put("inbounds", buildJsonArray { add(buildJsonObject {
            put("type", "socks"); put("tag", "in")
            put("listen", "127.0.0.1"); put("listen_port", 0)
        }) })
        put("outbounds", buildJsonArray {
            add(outbound)
            serverDial?.let(::add)
            add(buildJsonObject { put("type", "direct"); put("tag", "direct"); put("domain_resolver", "bootstrap") })
        })
        put("dns", buildJsonObject {
            put("servers", buildJsonArray {
                add(buildJsonObject { put("type", "local"); put("tag", "bootstrap") })
                add(buildJsonObject { put("type", "udp"); put("tag", "remote"); put("server", dns.split(',').firstOrNull { it.isNotBlank() }?.trim() ?: "1.1.1.1"); put("detour", "proxy") })
            })
            put("final", "remote")
            put("strategy", if (ipv6) "prefer_ipv4" else "ipv4_only")
            put("reverse_mapping", rules.isNotEmpty())
        })
        put("route", buildJsonObject {
            put("final", "proxy")
            put("default_domain_resolver", "remote")
            put("rules", buildJsonArray {
                if (rules.isNotEmpty()) add(buildJsonObject {
                    put("action", "sniff")
                    put("sniffer", buildJsonArray { add(JsonPrimitive("http")); add(JsonPrimitive("tls")); add(JsonPrimitive("quic")) })
                    put("timeout", "300ms")
                })
                // Health checks must measure the proxy, even if a country bypass matches Cloudflare.
                add(buildJsonObject { put("domain", buildJsonArray { add(JsonPrimitive("www.cloudflare.com")) }); put("outbound", "proxy") })
                if (rules.isNotEmpty()) {
                    add(buildJsonObject { put("port", 53); put("action", "hijack-dns") })
                    add(buildJsonObject { put("action", "resolve"); put("strategy", if (ipv6) "prefer_ipv4" else "ipv4_only") })
                    rules.forEach(::add)
                }
            })
        })
    }.toString()
}
