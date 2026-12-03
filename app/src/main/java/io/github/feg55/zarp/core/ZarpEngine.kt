package io.github.feg55.zarp.core

import io.github.feg55.zarp.net.Measurement
import io.github.feg55.zarp.net.WarpProbe
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import kotlin.coroutines.coroutineContext
import java.util.concurrent.atomic.AtomicLong

/** An error with a message in the current language. */
open class ZarpException(val msg: Msg, cause: Throwable? = null) : Exception(msg.toString(), cause)

/** The VPN could not be started; this is not the strategy's fault. */
class VpnStartException(reason: String, cause: Throwable? = null) : ZarpException(Msg("detail.vpnFailed", reason), cause)

/**
 * Port of Zarp's Engine (Engine.cs): strategy search, independent re-check,
 * scoring, remembering the best strategy and connecting with it.
 *
 * Differences from Windows: there is no warp-cli. Each test starts its own MASQUE
 * tunnel ([TunnelFactory]) on its own WARP endpoint, and WARP is verified through
 * that tunnel with cdn-cgi/trace ([WarpProbe]). Connecting keeps the tunnel and puts
 * the Android VPN in front of it ([VpnController]).
 */
class ZarpEngine(
    private val scope: CoroutineScope,
    private val store: ZarpStore,
    private val tunnels: TunnelFactory,
    private val probe: WarpProbe,
    private val vpn: VpnController,
    private val account: WarpAccount,
    private val network: NetworkInspector,
    private val log: LogBus,
    private val endpoints: WarpEndpoints = WarpEndpoints(),
    private val clock: () -> Long = System::currentTimeMillis,
    private val refreshServers: suspend (AppSettings) -> AppSettings = { it },
    private val capabilities: StrategyCapabilities = CapabilitySnapshot(),
    private val lifetime: OperationLifetime? = null,
) {
    private val _status = MutableStateFlow(EngineStatus())
    val status: StateFlow<EngineStatus> = _status.asStateFlow()

    private val _results = MutableStateFlow<Map<String, TestResult>>(emptyMap())
    val results: StateFlow<Map<String, TestResult>> = _results.asStateFlow()

    private val _strategies = MutableStateFlow(StrategyCatalog.builtIn)
    val strategies: StateFlow<List<Strategy>> = _strategies.asStateFlow()

    private val _selectedId = MutableStateFlow<String?>(null)
    val selectedId: StateFlow<String?> = _selectedId.asStateFlow()
    private val _activePair = MutableStateFlow<Strategy?>(null)
    val activePair: StateFlow<Strategy?> = _activePair.asStateFlow()

    private val _accountBusy = MutableStateFlow(false)
    val accountBusy: StateFlow<Boolean> = _accountBusy.asStateFlow()

    private val busy = Mutex()
    private val loaded = CompletableDeferred<Unit>()
    private var job: Job? = null
    private var accountJob: Job? = null
    private var preserveWarpFailures = false
    private val generation = AtomicLong()
    private data class Recovery(
        val strategy: Strategy,
        val generation: Long,
        val failedEndpoint: String,
        val attempts: Int = 0,
        val retryAt: Long = 0,
    )
    @Volatile private var recovery: Recovery? = null
    private var probeFailures = 0
    @Volatile private var activeToken: Any? = null
    @Volatile private var settings = AppSettings()
    val serverMode: Boolean get() = settings.useProxy || _activePair.value?.profile != null

    @Volatile
    private var active: TunnelHandle? = null

    val selected: Strategy? get() = candidates().firstOrNull { it.id == _selectedId.value }

    /** Quick scan stops after this many working strategies. */
    val quickStopAfter: Int get() = maxOf(1, settings.stopAfterWorking)

    /** Load persisted state; call once at startup. */
    suspend fun load() {
        settings = store.settings()
        reloadStrategies()
        // results of strategies that no longer exist are dropped, as in Zarp
        val known = _strategies.value.map { it.id }.toSet()
        _results.value = store.results().filterKeys { it in known }
        _selectedId.value = store.selectedStrategyId()?.takeIf { it in known }
        store.saveResults(_results.value)
        store.setSelectedStrategyId(_selectedId.value)
        val s = selected
        set(EngineState.Idle, if (s != null) Msg("detail.strategy", s.name) else Msg("detail.noStrategy"))
        loaded.complete(Unit)
    }

    private fun reloadStrategies() {
        _strategies.value = StrategyCatalog.forSettings(settings) { log.write(L.t("log.customSkippedApp", it)) }
            .map(::withCapabilities)
    }

    fun withCapabilities(strategy: Strategy): Strategy {
        val issue = when {
            !capabilities.udpTtl && strategy.plan.fakes.any { it.ipTtl != null || it.ip6Ttl != null } -> Msg("unsup.udpTtl")
            !capabilities.tcpTtl && strategy.plan.tcpDesync?.startsWith("disorder:") == true -> Msg("unsup.tcpTtl")
            else -> null
        }
        return strategy.copy(deviceIssue = issue)
    }

    private fun candidates() = StrategyFilter.apply(_strategies.value, settings.strategyCountry).filter {
        !settings.useProxy || settings.serverSelectionId == null || it.profile?.id == settings.serverSelectionId
    }

    private suspend fun pruneSavedState() {
        val known = _strategies.value.map { it.id }.toSet()
        _results.value = store.results().filterKeys { it in known }
        _selectedId.value = store.selectedStrategyId()?.takeIf { it in known }
        store.saveResults(_results.value)
        store.setSelectedStrategyId(_selectedId.value)
    }

    /** Refresh saved results without changing the state of a running VPN. */
    suspend fun refreshSavedState() {
        if (busy.isLocked) return
        settings = store.settings()
        reloadStrategies()
        pruneSavedState()
        if (active == null && !_status.value.state.busy) {
            set(EngineState.Idle, selected?.let { Msg("detail.strategy", it.name) } ?: Msg("detail.noStrategy"), strategy = null)
        }
    }

    // ------------------------------------------------------------ top-level scenarios

    /** Main button: saved strategy, confirmed alternatives, then the first newly confirmed working one. */
    fun connect(): Boolean = launchOp {
        prepare()
        val s = selected
        if (s != null) {
            if (apply(s)) return@launchOp
            markFailed(s)
            val others = confirmedStrategies(except = s)
            if (others.isNotEmpty()) {
                log.write(L.t("log.savedFailed", s.logName))
                if (applyFirstWorking(others)) return@launchOp
            }
            log.write(L.t("log.verifiedFailed"))
            if (settings.useProxy && candidates().size <= 1) return@launchOp
        }
        val list = candidates()
        searchAndApply(list, 1, L.t("log.searchQuick", list.size, 1), connectFirst = true)
    }

    /** Quick scan stops after [quickStopAfter] working strategies; Full scan tests all of them. */
    fun search(full: Boolean): Boolean = launchOp {
        prepare()
        val list = candidates()
        if (full) searchAndApply(list, 0, L.t("log.searchFull", list.size))
        else searchAndApply(list, quickStopAfter, L.t("log.searchQuick", list.size, quickStopAfter))
    }

    /** Test only the given strategies (all of them, no early stop). */
    fun testStrategies(only: List<Strategy>): Boolean = launchOp {
        prepare()
        val allowed = candidates().map { it.id }.toSet()
        val list = only.filter { it.id in allowed }
        searchAndApply(list, 0, L.t("log.searchSelected", list.size))
    }

    /** Connect with a specific strategy and remember it. */
    fun useStrategy(s: Strategy): Boolean = launchOp {
        prepare()
        val current = candidates().firstOrNull { it.id == s.id } ?: throw ZarpException(Msg("filter.excluded"))
        if (apply(current)) saveSelected(current)
    }

    fun disconnect(): Boolean = launchOp {
        set(EngineState.Disconnecting, Msg("detail.disconnecting"))
        stopAll()
        // the status already says "Disconnected"; the line under it names the strategy to reconnect with
        set(EngineState.Idle, selected?.let { Msg("detail.strategy", it.name) } ?: Msg("detail.disconnected"))
    }

    fun cancel() {
        val pending = recovery
        generation.incrementAndGet()
        recovery = null
        job?.cancel()
        accountJob?.cancel()
        if (pending != null && job?.isActive != true && active == null) set(EngineState.Idle, Msg("detail.cancelled"))
    }

    /** Closing the UI cancels unfinished checks; an established VPN can keep running. */
    fun onUiClosed() = cancel()

    /** One bounded traffic check; the application schedules it every seven seconds. */
    suspend fun observeConnection() {
        if (busy.isLocked) return
        recovery?.let { pending ->
            if (clock() >= pending.retryAt && network.internetAvailable()) recoverConnection(pending)
            return
        }
        val tunnel = active ?: return
        val strategy = _activePair.value ?: return
        val observedGeneration = generation.get()
        // A slow network must not block the user's Disconnect or account commands.
        val observation = withTimeoutOrNull(8_000) {
            try { measure(strategy, tunnel.socksPort, 0) }
            catch (e: CancellationException) { throw e }
            catch (_: Exception) { Measurement.NoTraffic(null) }
        }
        if (!busy.tryLock()) return
        var pending: Recovery? = null
        try {
            if (active !== tunnel || _activePair.value != strategy || generation.get() != observedGeneration) return
            if (observation is Measurement.Ok && tunnel.strategyApplied()) {
                probeFailures = 0
                _status.update { it.copy(state = EngineState.Connected, detail = Msg("detail.strategy", strategy.name), pingMs = observation.pingMs) }
            } else {
                set(EngineState.Connecting, Msg("detail.reconnecting"), strategy)
                // Keep the native reconnect loop alive while the underlying link
                // is offline; a scan at that point would only discard good results.
                if (!network.internetAvailable()) probeFailures = 0
                else if (++probeFailures >= 2) {
                    pending = Recovery(strategy, observedGeneration, tunnel.warpUpstream?.endpoint ?: tunnel.endpoint)
                    recovery = pending
                }
            }
        } finally { busy.unlock() }
        pending?.let(::recoverConnection)
    }

    /** Recovery keeps the strategy and gives each custom address at least one bounded attempt. */
    private fun recoverConnection(pending: Recovery) = launchOp(expectedGeneration = pending.generation) {
        if (recovery !== pending) return@launchOp
        val strategy = candidates().firstOrNull { it.id == pending.strategy.id }
        if (strategy == null || network.foreignVpnActive()) {
            recovery = null
            stopAll()
            set(EngineState.Error, Msg(if (strategy == null) "detail.connectFailed" else "server.otherVpn"))
            return@launchOp
        }
        val addresses = connectionEndpoints(strategy, pending.failedEndpoint)
        val endpoint = addresses[pending.attempts % addresses.size]
        val attempt = pending.attempts + 1
        val connected = try {
            tunnels.beginOperation(settings)
            withTimeoutOrNull(15_000) { apply(strategy, listOf(endpoint)) } == true
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            log.write(L.t("log.error", if (strategy.isWarp) L.t("detail.connectFailed") else ServerErrors.describe("", e.message.orEmpty()).toString()))
            false
        }
        coroutineContext.ensureActive()
        if (connected) {
            recovery = null
            probeFailures = 0
        } else {
            stopAll()
            recovery = if (attempt < maxOf(3, addresses.size)) {
                pending.copy(attempts = attempt, retryAt = clock() + minOf(attempt, 2) * 1000L)
            } else null
            set(if (recovery == null) EngineState.Error else EngineState.Connecting,
                Msg(if (recovery == null) "detail.connectFailed" else "detail.reconnecting"))
        }
    }

    /** Account commands share the operation lock and keep an active tunnel intact. */
    suspend fun warpAccount(license: String? = null): WarpAccountType {
        if (license != null && !WarpAccountType.validLicense(license)) throw WarpAccountException("invalid")
        if (!busy.tryLock()) throw ZarpException(Msg("warpPlus.busy"))
        _accountBusy.value = true
        accountJob = coroutineContext[Job]
        try {
            loaded.await()
            settings = store.settings()
            lifetime?.start()
            return if (license == null) account.readAccount() else account.applyLicense(
                license, registrationStrategies(), active == null && !network.foreignVpnActive(),
            ) { _, _, _ -> }
        } finally {
            withContext(NonCancellable) { runCatching { lifetime?.stop() } }
            _accountBusy.value = false
            accountJob = null
            busy.unlock()
        }
    }

    /** Registers against Cloudflare without preparing or starting the Android VPN. */
    suspend fun registerWarp(viaVpn: Boolean) {
        if (!busy.tryLock()) throw ZarpException(Msg("warpPlus.busy"))
        accountJob = coroutineContext[Job]
        var started = false
        try {
            loaded.await()
            settings = store.settings()
            if (account.registered) return
            if (active != null) throw ZarpException(Msg("warpPlus.busy"))
            set(EngineState.Preparing, Msg("warpRegistration.working"))
            started = true
            lifetime?.start()
            ensureWarpRegistered(viaVpn)
            set(EngineState.Idle, Msg("log.warpRegistered"))
        } catch (e: CancellationException) {
            if (started) set(EngineState.Idle, Msg("detail.cancelled"))
            throw e
        } catch (e: Exception) {
            if (started) set(EngineState.Error, (e as? ZarpException)?.msg ?: Msg("detail.registerFailed"))
            throw e
        } finally {
            if (started) withContext(NonCancellable) { runCatching { lifetime?.stop() } }
            accountJob = null
            busy.unlock()
        }
    }

    /** API candidates are never server pairs and never become verified tunnel results. */
    private fun registrationStrategies(): List<Strategy> =
        StrategyFilter.apply(StrategyCatalog.load(settings.customStrategies).map(::withCapabilities), settings.strategyCountry)
            .filter { it.isWarp && it.supported && it.transport == Transport.MasqueH2 && !it.plan.tcpDesync.isNullOrEmpty() }
            .sortedWith(compareByDescending<Strategy> { it.id == _selectedId.value }
                .thenByDescending { _results.value[it.id]?.let { r -> r.ok && r.confirmed } == true }
                .thenByDescending { it.plan.tcpDesync == "disorder:1,midsld" })

    /** The VPN went away (revoked by the system or another VPN app, or stopped from the notification). */
    fun onVpnStopped(reason: Msg) {
        val stoppedJob = job
        cancel()
        val stoppedGeneration = generation.get()
        scope.launch {
            stoppedJob?.join()
            busy.withLock {
                if (generation.get() != stoppedGeneration) return@withLock
                val had = active != null
                active?.close()
                active = null
                activeToken = null
                _activePair.value = null
                if (had) {
                    log.write(reason.toString())
                    set(EngineState.Idle, reason)
                }
            }
        }
    }

    @OptIn(kotlinx.coroutines.DelicateCoroutinesApi::class)
    private fun launchOp(expectedGeneration: Long? = null, body: suspend () -> Unit): Boolean {
        if (!busy.tryLock()) return false // already busy
        if (expectedGeneration != null && generation.get() != expectedGeneration) {
            busy.unlock()
            return false
        }
        if (expectedGeneration == null) {
            generation.incrementAndGet()
            recovery = null
            probeFailures = 0
        }
        val operationGeneration = generation.get()
        // Cancellation before dispatch must still enter finally and release the operation lock.
        job = scope.launch(start = CoroutineStart.ATOMIC) {
            try {
                coroutineContext.ensureActive()
                loaded.await()
                settings = store.settings()
                reloadStrategies()
                pruneSavedState()
                lifetime?.start()
                if (generation.get() != operationGeneration) throw CancellationException("operation cancelled")
                body()
            } catch (e: CancellationException) {
                recovery = null
                log.write(L.t("log.cancelled"))
                withContext(NonCancellable) {
                    try { if (loaded.isCompleted) saveResults() } finally { stopAll() }
                }
                set(EngineState.Idle, Msg("detail.cancelled"))
            } catch (e: Exception) {
                recovery = null
                val msg = (e as? ZarpException)?.msg ?: if (settings.useProxy) ServerErrors.describe("", e.message.orEmpty())
                    else Msg("detail.error", e.message ?: e.javaClass.simpleName)
                log.write(L.t("log.error", msg.toString()))
                withContext(NonCancellable) { stopAll() }
                set(EngineState.Error, msg)
            } finally {
                withContext(NonCancellable) { runCatching { lifetime?.stop() } }
                _status.update { it.copy(progressDone = 0, progressTotal = 0) }
                busy.unlock()
            }
        }
        return true
    }

    // ------------------------------------------------------------ steps

    private suspend fun prepare() {
        set(EngineState.Preparing, Msg("detail.preparing"))
        // our own tunnel and VPN go first: tests must not run through them
        stopAll()
        if (settings.perAppProxy && settings.proxyApps.isEmpty()) throw VpnStartException(L.t("apps.empty"))
        if (network.foreignVpnActive()) {
            if (settings.useProxy) throw ZarpException(Msg("server.otherVpn"))
            log.write(L.t("log.otherVpnActive"))
        }
        preserveWarpFailures = !settings.useProxy && network.foreignVpnActive()
        if (settings.useProxy) {
            Subscription.explainSource(settings.proxyUri)?.let { throw ZarpException(it) }
            settings = refreshServers(settings)
            reloadStrategies()
            pruneSavedState()
            val profiles = ServerPairs.profiles(settings)
            if (settings.serverSelectionId != null && profiles.none { it.id == settings.serverSelectionId }) {
                throw ZarpException(Msg("server.unavailable"))
            }
            val chosen = profiles.filter { settings.serverSelectionId == null || it.id == settings.serverSelectionId }
            if (candidates().none { it.supported }) {
                throw ZarpException(when {
                    settings.cascade && chosen.isNotEmpty() && chosen.none { it.supportsCascade(settings.allowPlainServer) } ->
                        Msg("cascade.unsupported")
                    !settings.cascade && chosen.isNotEmpty() && chosen.all { !it.hasTls } -> Msg("proxy.noHandshake")
                    else -> Msg("server.noStrategy")
                })
            }
        }
        tunnels.beginOperation(settings)
        if (settings.usesWarp) {
            EndpointParser.parse(settings.customEndpoints)
            ensureWarpRegistered(viaVpn = network.foreignVpnActive())
        }
    }

    private suspend fun ensureWarpRegistered(viaVpn: Boolean) {
        if (account.registered) return
        log.write(L.t(if (viaVpn) "log.warpRegisteringViaVpn" else "log.warpRegistering"))
        try {
            if (viaVpn) {
                if (!network.foreignVpnActive()) throw WarpAccountException("vpnUnavailable")
                account.ensureRegisteredViaVpn()
            } else {
                account.ensureRegistered(registrationStrategies(), !network.foreignVpnActive()) { done, total, strategy ->
                    set(EngineState.Preparing, Msg("detail.warpRegistrationStrategy", done, total, strategy.name))
                }
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            val failure = e as? ZarpException ?: ZarpException(Msg("detail.registerFailed"), e)
            log.write(L.t("log.warpRegisterFailed", failure.msg))
            throw failure
        }
    }

    /** Verify a strategy on a fresh tunnel, trying other custom WARP addresses on failure. */
    internal suspend fun test(s: Strategy, previousEndpoint: String? = null): TestResult {
        val now = clock()
        s.unsupported?.let { return TestResult.unsupported(s.id, it, now) }
        val custom = if (s.usesWarp) EndpointParser.parse(settings.customEndpoints) else emptyList()
        val endpoint = when {
            !s.usesWarp -> null
            settings.isolateTests -> endpoints.next(s.transport, custom)
            else -> custom.firstOrNull()
        }
        if (custom.isEmpty()) return testEndpoint(s, endpoint, now)

        val addresses = orderEndpoints(custom, endpoint, previousEndpoint.takeIf { settings.isolateTests })
        var result = testEndpoint(s, addresses.first(), now)
        for (next in addresses.drop(1)) {
            if (result.ok) break
            coroutineContext.ensureActive()
            result = testEndpoint(s, next, now)
        }
        return result
    }

    private suspend fun testEndpoint(s: Strategy, endpoint: String?, now: Long): TestResult {
        val tunnel = try {
            tunnels.open(s, endpoint, settings.testTimeoutSec * 1000, persistent = false)
        } catch (e: CancellationException) {
            throw e
        } catch (e: TunnelException) {
            if (!s.isWarp) return TestResult.failed(s.id, ServerErrors.describe(if (e.timeout) "timeout" else "", e.message.orEmpty()), now)
            return if (e.timeout) TestResult.failed(s.id, Msg("err.timeout", settings.testTimeoutSec), now, endpoint)
            else TestResult.failedRaw(s.id, e.message.orEmpty(), now, endpoint)
        } catch (e: Exception) {
            return if (!s.isWarp) TestResult.failed(s.id, (e as? ZarpException)?.msg ?: ServerErrors.describe("", e.message.orEmpty()), now)
                else TestResult.failedRaw(s.id, e.message ?: e.javaClass.simpleName, now, endpoint)
        }
        try {
            verifyCascadeWarp(s, tunnel)
            var first: Measurement.Ok? = null
            if (!s.isWarp) {
                val initial = probe.probeProxy(tunnel.socksPort)
                if (initial !is Measurement.Ok) return TestResult.failed(s.id, tunnel.failure() ?: Msg("server.err.other"), now, tunnel.endpoint)
                first = initial
            }
            return when (val m = measure(s, tunnel.socksPort, 3)) {
                is Measurement.Ok -> if (!tunnel.strategyApplied()) TestResult.failed(s.id, Msg("proxy.noHandshake"), now, tunnel.endpoint)
                else TestResult(
                    strategyId = s.id, ok = true, connectMs = first?.firstResponseMs ?: m.firstResponseMs ?: tunnel.connectMs,
                    pingMs = m.pingMs, endpoint = tunnel.endpoint, timestamp = now, warpEndpoint = tunnel.warpUpstream?.endpoint,
                )
                is Measurement.NotWarp -> TestResult.failed(s.id, Msg("err.notWarp", m.warp ?: "?"), now, tunnel.endpoint)
                is Measurement.NoTraffic -> if (s.isWarp) TestResult.failed(s.id, Msg("err.noTraffic"), now, tunnel.endpoint).copy(error = m.lastError)
                    else TestResult.failed(s.id, tunnel.failure() ?: Msg("server.err.other"), now, tunnel.endpoint)
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            return if (s.isWarp) TestResult.failedRaw(s.id, e.message ?: e.javaClass.simpleName, now, tunnel.endpoint)
                else TestResult.failed(s.id, (e as? ZarpException)?.msg ?: tunnel.failure() ?: ServerErrors.describe("", e.message.orEmpty()), now)
        } finally {
            tunnel.close()
        }
    }

    /** @param stopAfter stop phase 1 after this many working strategies; 0 = test all. */
    private suspend fun searchAndApply(list: List<Strategy>, stopAfter: Int, title: String, connectFirst: Boolean = false) {
        if (settings.useProxy || connectFirst) {
            searchInline(list, stopAfter, title, connectFirst)
            return
        }
        log.write(title)
        var scanned = 0
        var confirmedCount = 0
        var hadCandidates = false
        val confirmedIds = mutableSetOf<String>()

        do {
            val candidates = mutableListOf<Pair<Strategy, TestResult>>()
            val needed = stopAfter - confirmedCount
            setProgress(scanned, list.size)

            // ---- phase 1: go through the list
            for (s in list.drop(scanned)) {
                coroutineContext.ensureActive()
                set(EngineState.Searching, Msg("detail.testing", progressDone() + 1, list.size, s.name), strategy = s)
                val r = test(s)
                putResult(r)
                scanned++
                setProgress(progressDone() + 1, list.size)
                log.write("  " + if (r.ok) L.t("log.testOk", s.name, r.connectMs, r.pingMs) else L.t("log.testFail", s.name, r.logError))
                if (r.ok) {
                    candidates += s to r
                    hadCandidates = true
                    if (stopAfter > 0 && candidates.size >= needed) break
                }
            }
            saveResults()

            // ---- phase 2: independent re-check of every candidate on a fresh tunnel.
            // Weeds out strategies that "passed" only thanks to the previous successful connection.
            if (candidates.isNotEmpty()) {
                log.write(L.t("log.recheck", candidates.size))
                setProgress(0, candidates.size)
                for ((k, pair) in candidates.sortedBy { it.second.score }.withIndex()) {
                    val (s, r1) = pair
                    coroutineContext.ensureActive()
                    set(EngineState.Searching, Msg("detail.rechecking", k + 1, candidates.size, s.name), strategy = s)
                    val r2 = test(s, r1.warpEndpoint ?: r1.endpoint)
                    setProgress(k + 1, candidates.size)
                    if (r2.ok) {
                        val merged = TestResult.confirmed(r1, r2)
                        putResult(merged)
                        confirmedIds += s.id
                        confirmedCount++
                        log.write("  " + L.t("log.recheckOk", s.name, r2.connectMs, r2.pingMs))
                    } else {
                        putResult(r2.copy(rechecked = true))
                        log.write("  " + L.t("log.testFail", s.name, r2.copy(rechecked = true).logError))
                    }
                    saveResults()
                }
            }

        // A failed confirmation does not consume Quick Scan's working quota.
        } while (stopAfter > 0 && scanned < list.size && confirmedCount < stopAfter)

        val confirmed = confirmedStrategies(except = null).filter { it.id in confirmedIds }
        if (confirmed.isEmpty()) {
            stopAll()
            log.write(
                if (hadCandidates) L.t("log.candidatesFailed") else L.t("log.noneWorked")
            )
            set(EngineState.Error, Msg("detail.notFound"))
            return
        }

        setProgress(0, 0)
        val best = confirmed[0]
        val br = _results.value.getValue(best.id)
        log.write(L.t("log.best", best.name, br.connectMs, br.pingMs))
        if (!applyFirstWorking(confirmed)) set(EngineState.Error, Msg("detail.foundButFailed"))
    }

    /** Confirm immediately; the main button also applies immediately and continues if applying fails. */
    private suspend fun searchInline(list: List<Strategy>, stopAfter: Int, title: String, connectFirst: Boolean) {
        log.write(title)
        setProgress(0, list.size)
        var confirmedCount = 0
        val confirmedIds = mutableSetOf<String>()
        for ((index, s) in list.withIndex()) {
            coroutineContext.ensureActive()
            set(EngineState.Searching, Msg("detail.testing", index + 1, list.size, s.name), strategy = s)
            val first = test(s)
            var result = first
            if (first.ok) {
                set(EngineState.Searching, Msg(if (s.isWarp) "detail.rechecking" else "detail.confirmingPair", index + 1, list.size, s.name), strategy = s)
                val second = test(s, first.warpEndpoint ?: first.endpoint)
                result = if (second.ok) TestResult.confirmed(first, second) else second.copy(rechecked = true)
            }
            putResult(result)
            saveResults()
            setProgress(index + 1, list.size)
            log.write(if (result.ok) L.t("log.recheckOk", s.logName, result.connectMs, result.pingMs)
                else L.t("log.testFail", s.logName, result.logError))
            if (result.ok && result.confirmed) {
                confirmedCount++
                confirmedIds += s.id
                if (connectFirst) {
                    if (applyFirstWorking(listOf(s))) return
                    continue
                }
                if (stopAfter > 0 && confirmedCount >= stopAfter) break
            }
        }
        val ordered = confirmedStrategies(null).filter { it.id in confirmedIds }
        if (connectFirst) {
            stopAll()
            set(EngineState.Error, Msg(if (confirmedCount > 0) "detail.foundButFailed" else "detail.notFound"))
            return
        }
        if (ordered.isEmpty()) {
            stopAll()
            set(EngineState.Error, Msg("detail.notFound"))
        } else if (!applyFirstWorking(ordered)) set(EngineState.Error, Msg("detail.foundButFailed"))
    }

    /** Confirmed strategies, best (lowest score) first. */
    fun confirmedStrategies(except: Strategy?): List<Strategy> {
        val res = _results.value
        return candidates()
            .filter { it.id != except?.id && it.supported && res[it.id]?.let { r -> r.ok && r.confirmed } == true }
            .sortedBy { res.getValue(it.id).score }
    }

    /** Connect with the first strategy in the list that really connects; remember it. */
    private suspend fun applyFirstWorking(ordered: List<Strategy>): Boolean {
        for (s in ordered) {
            coroutineContext.ensureActive()
            if (apply(s)) {
                saveSelected(s)
                return true
            }
            markFailed(s)
            log.write(L.t("log.tryNext", s.logName))
        }
        return false
    }

    private suspend fun markFailed(s: Strategy) {
        putResult(TestResult.failed(s.id, if (s.isWarp) Msg("result.applyFailed") else _status.value.detail, clock()))
        saveResults()
    }

    private fun orderEndpoints(custom: List<String>, preferred: String?, last: String?): List<String> {
        val preferredKey = preferred?.let(EndpointParser::addressKey)
        val lastKey = last?.let(EndpointParser::addressKey)
        return custom.map { it to EndpointParser.addressKey(it) }.distinctBy { it.second }
            .sortedBy { (_, key) ->
                when (key) {
                    lastKey -> 1
                    preferredKey -> -1
                    else -> 0
                }
            }.map { it.first }
    }

    private fun connectionEndpoints(s: Strategy, failedEndpoint: String? = null): List<String?> {
        val custom = if (s.usesWarp) EndpointParser.parse(settings.customEndpoints) else emptyList()
        if (custom.isEmpty()) return listOf(null)
        val previous = _results.value[s.id]
        return orderEndpoints(custom, previous?.warpEndpoint ?: previous?.endpoint, failedEndpoint)
    }

    /** Connect with the given strategy: persistent tunnel, WARP check, then the VPN. */
    private suspend fun apply(s: Strategy, addresses: List<String?> = connectionEndpoints(s)): Boolean {
        set(EngineState.Connecting, Msg("detail.connectingTo", s.name), strategy = s)
        log.write(L.t("log.connectingWith", s.logName))
        stopAll()
        s.unsupported?.let {
            log.write(L.t("log.unsupported", s.logName, it.toString()))
            set(EngineState.Error, it)
            return false
        }

        var failure = Msg("detail.connectFailed")
        for (endpoint in addresses) {
            coroutineContext.ensureActive()
            failure = applyEndpoint(s, endpoint) ?: return true
        }
        set(EngineState.Error, failure)
        return false
    }

    private suspend fun applyEndpoint(s: Strategy, endpoint: String?): Msg? {
        val timeoutMs = maxOf(30, settings.testTimeoutSec * 2) * 1000
        val token = Any()
        val tunnel = try {
            tunnels.open(s, endpoint, timeoutMs, persistent = true, onStatus = { connected, message ->
                if (!s.cascade || !connected) onTunnelStatus(token, connected, message)
            })
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            val msg = if (s.isWarp) Msg("detail.connectFailed") else (e as? ZarpException)?.msg ?: ServerErrors.describe("", e.message.orEmpty())
            log.write(if (s.isWarp) L.t("log.warpNotConnectedReason", e.message.orEmpty()) else msg.toString())
            return msg
        }
        val m = try {
            verifyCascadeWarp(s, tunnel)
            measure(s, tunnel.socksPort, 1)
        } catch (e: Throwable) {
            tunnel.close()
            if (s.cascade && e is ZarpException) {
                log.write(e.msg.toString())
                return e.msg
            }
            throw e
        }
        if (m !is Measurement.Ok || !tunnel.strategyApplied()) {
            val failure = if (!s.isWarp) {
                if (m is Measurement.Ok) Msg("proxy.noHandshake") else tunnel.failure() ?: Msg("server.err.other")
            } else Msg("detail.connectFailed")
            tunnel.close()
            log.write(
                when (m) {
                    is Measurement.NotWarp -> L.t("err.notWarp", m.warp ?: "?")
                    else -> L.t("err.noTraffic")
                }
            )
            if (s.isWarp && m is Measurement.NoTraffic && !m.lastError.isNullOrBlank()) {
                log.write(L.t("log.warpNotConnectedReason", m.lastError))
            }
            return failure
        }
        try {
            vpn.start(tunnel.socksPort, s.name)
            if (!s.isWarp && probe.probeProxy(tunnel.socksPort) !is Measurement.Ok) {
                throw ZarpException(tunnel.failure() ?: Msg("server.err.other"))
            }
            coroutineContext.ensureActive()
        } catch (e: Throwable) {
            tunnel.close()
            withContext(NonCancellable) { vpn.stop() }
            if (e is CancellationException) throw e
            if (e is ZarpException) throw e
            throw if (!s.isWarp) ZarpException(ServerErrors.describe("", e.message.orEmpty()))
                else VpnStartException(e.message ?: e.javaClass.simpleName, e)
        }
        active = tunnel
        activeToken = token
        _activePair.value = s
        val connectMs = m.firstResponseMs ?: tunnel.connectMs
        log.write(L.t(if (s.isWarp) "log.warpConnected" else "log.proxyConnected", connectMs, m.pingMs,
            if (s.isWarp) tunnel.endpoint else s.logName))
        set(
            EngineState.Connected, Msg("detail.strategy", s.name), strategy = s,
            connectMs = connectMs, pingMs = m.pingMs, endpoint = tunnel.endpoint,
        )
        return null
    }

    private suspend fun measure(strategy: Strategy, port: Int, samples: Int): Measurement =
        if (strategy.isWarp) probe.measure(port, samples) else probe.measureProxy(port, samples)

    private suspend fun verifyCascadeWarp(strategy: Strategy, tunnel: TunnelHandle) {
        if (!strategy.cascade) return
        val upstream = tunnel.warpUpstream
        if (upstream == null || probe.measure(upstream.socksPort, 0) !is Measurement.Ok) {
            throw ZarpException(Msg("cascade.warpFailed"))
        }
    }

    private fun onTunnelStatus(token: Any, connected: Boolean, message: String) {
        if (active == null || activeToken !== token) return
        _status.update {
            if (connected) it.copy(state = EngineState.Connected, detail = Msg("detail.strategy", it.strategy?.name.orEmpty()))
            else it.copy(state = EngineState.Connecting, detail = Msg("detail.reconnecting"))
        }
    }

    private suspend fun stopAll() {
        val t = active
        active = null
        activeToken = null
        _activePair.value = null
        try { t?.close() } finally { vpn.stop() }
    }

    // ------------------------------------------------------------ state helpers

    private suspend fun saveSelected(s: Strategy) {
        _selectedId.value = s.id
        store.setSelectedStrategyId(s.id)
    }

    private fun putResult(r: TestResult) {
        if (preserveWarpFailures && (!r.ok || !r.confirmed)) return
        _results.update { it + (r.strategyId to r) }
    }

    private suspend fun saveResults() = store.saveResults(_results.value)

    private fun progressDone() = _status.value.progressDone

    private fun setProgress(done: Int, total: Int) {
        _status.update { it.copy(progressDone = done, progressTotal = total) }
    }

    private fun set(
        state: EngineState,
        detail: Msg,
        strategy: Strategy? = _status.value.strategy,
        connectMs: Int? = null,
        pingMs: Int? = null,
        endpoint: String? = null,
    ) {
        _status.update {
            it.copy(state = state, detail = detail, strategy = strategy, connectMs = connectMs, pingMs = pingMs, endpoint = endpoint)
        }
    }
}
