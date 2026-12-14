package io.github.feg55.zarp.ui

import android.app.Application
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import io.github.feg55.zarp.BuildConfig
import io.github.feg55.zarp.ZarpApp
import io.github.feg55.zarp.core.AppSettings
import io.github.feg55.zarp.core.L
import io.github.feg55.zarp.core.Strategy
import io.github.feg55.zarp.core.ZarpException
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.flowOn
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import io.github.feg55.zarp.core.StrategyCatalog
import io.github.feg55.zarp.core.StrategyFilter
import io.github.feg55.zarp.core.ServerPairs
import io.github.feg55.zarp.core.RoutingPreset
import io.github.feg55.zarp.core.RoutingSettings
import io.github.feg55.zarp.net.AppRelease
import io.github.feg55.zarp.net.AppUpdates
import kotlinx.coroutines.launch

class MainViewModel(app: Application) : AndroidViewModel(app) {
    private val zarp = app as ZarpApp
    val engine = zarp.engine
    val log = zarp.log
    var appRelease by mutableStateOf<AppRelease?>(null)
        private set

    init {
        if (!BuildConfig.DEBUG) viewModelScope.launch { appRelease = AppUpdates.check(BuildConfig.VERSION_NAME) }
    }

    val status = engine.status
    val results = engine.results
    val selectedId = engine.selectedId
    val activePair = engine.activePair
    val accountBusy = engine.accountBusy
    val importState = zarp.servers.importState
    val lines = log.lines
    val settings: StateFlow<AppSettings?> =
        zarp.store.settingsFlow.stateIn(viewModelScope, SharingStarted.Eagerly, null)

    val strategies = zarp.store.settingsFlow.map { s ->
        StrategyFilter.apply(StrategyCatalog.forSettings(s).map(engine::withCapabilities), s.strategyCountry)
            .filter { !s.useProxy || s.serverSelectionId == null || it.profile?.id == s.serverSelectionId }
    }.flowOn(Dispatchers.Default).stateIn(viewModelScope, SharingStarted.Eagerly, emptyList())
    val serverProfiles = zarp.store.settingsFlow.map(ServerPairs::profiles)
        .flowOn(Dispatchers.Default).stateIn(viewModelScope, SharingStarted.Eagerly, emptyList())

    val accountRegistered: Boolean get() = zarp.account.registered
    var registrationFailure by mutableStateOf<ZarpException?>(null)
    val geoFiles = zarp.geoData.files
    fun geoKey(kind: String, url: String) = zarp.geoData.key(kind, url)
    fun refreshGeo(settings: RoutingSettings) { viewModelScope.launch { zarp.geoData.refresh(settings) } }
    fun downloadGeo(kind: String, url: String) {
        if (!RoutingSettings.validSource(url)) return
        // The app scope keeps an explicit download alive across screen/activity recreation.
        zarp.appScope.launch {
            zarp.store.updateSettings { s -> s.copy(routing = if (kind == "geoip") s.routing.copy(geoipUrl = url) else s.routing.copy(geositeUrl = url)) }
            zarp.geoData.download(kind, url)
        }
    }
    suspend fun validateRules(preset: RoutingPreset) = zarp.geoData.validate(preset)

    fun connect() = engine.connect()
    fun disconnect() = engine.disconnect()
    fun cancel() = engine.cancel()
    fun quickScan() = engine.search(full = false)
    fun fullScan() = engine.search(full = true)
    fun use(s: Strategy) = engine.useStrategy(s)
    fun test(list: List<Strategy>) = engine.testStrategies(list)

    fun updateSettings(transform: (AppSettings) -> AppSettings) {
        viewModelScope.launch {
            zarp.store.updateSettings(transform)
            engine.refreshSavedState()
        }
    }

    fun setServerMode(enabled: Boolean) {
        if (status.value.state.busy || zarp.serverImportJob?.isActive == true) return
        zarp.appScope.launch(start = CoroutineStart.UNDISPATCHED) {
            zarp.servers.setServerMode(enabled)
            engine.refreshSavedState()
        }
    }

    fun saveSource(source: String, endpoints: String, cascade: Boolean, serverMode: Boolean? = null) {
        if (status.value.state.busy || zarp.serverImportJob?.isActive == true) return
        zarp.serverImportJob = zarp.appScope.launch {
            if (zarp.servers.save(source, endpoints, cascade, serverMode)) engine.refreshSavedState()
        }
    }
    fun refreshSource() {
        val s = settings.value ?: return
        saveSource(s.proxyUri, s.customEndpoints, s.cascade)
    }
    fun deleteSource() {
        if (status.value.state.busy || zarp.serverImportJob?.isActive == true) return
        zarp.serverImportJob = zarp.appScope.launch { zarp.servers.delete(); engine.refreshSavedState() }
    }
    fun cancelImport() { zarp.serverImportJob?.cancel() }
    fun selectServer(id: String?) = updateSettings { it.copy(serverSelectionId = id) }
    fun foreignVpnActive() = io.github.feg55.zarp.AndroidNetworkInspector(getApplication()).foreignVpnActive()

    fun clearResults() {
        viewModelScope.launch {
            zarp.store.clearResults()
            engine.refreshSavedState()
        }
    }

    /** null follows the system language. */
    fun setLanguage(code: String?) = zarp.setLanguage(code)

    suspend fun acceptWarpTos() { zarp.store.updateSettings { it.copy(tosAccepted = true) } }

    fun resetAccount() {
        if (engine.accountBusy.value || status.value.state.busy || status.value.state == io.github.feg55.zarp.core.EngineState.Connected) return
        zarp.account.reset()
        log.write(L.t("log.accountReset"))
    }
}
