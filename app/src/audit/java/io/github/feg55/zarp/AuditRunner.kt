package io.github.feg55.zarp

import android.app.Instrumentation
import android.os.Bundle
import io.github.feg55.zarp.core.*
import io.github.feg55.zarp.data.ServerRepository
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout

/** Only in the self-instrumenting audit APK. No access to release or debug data. */
class AuditRunner : Instrumentation() {
    private var suite = ""
    private var step = "startup"

    override fun onCreate(arguments: Bundle?) {
        super.onCreate(arguments)
        suite = arguments?.getString("suite").orEmpty()
        start()
    }

    override fun onStart() {
        val result = try {
            waitForIdleSync()
            val app = targetContext.applicationContext as ZarpApp
            check(app.packageName == "io.github.feg55.zarp.audit")
            when (suite) {
                "OfflineAudit" -> {
                    runBlocking { withTimeout(12_000) { verifyStorage(app) } }
                    "ZARP_AUDIT_OK"
                }
                "WifiAudit" -> {
                    step = "wifi"
                    verifyWifi(app)
                }
                else -> error("unknown suite")
            }
        } catch (e: Exception) {
            "ZARP_FAIL_" + step + "_" + e.javaClass.simpleName
        }
        finish(if (result.endsWith("_OK")) -1 else 0, Bundle().apply { putString("audit", result) })
    }

    private suspend fun verifyStorage(app: ZarpApp) {
        step = "storage"
        val store = app.store
        var offline = false
        val servers = ServerRepository({ store.settings() }, { store.updateSettings(it) }, {
            if (offline) error("simulated offline")
            Subscription.parse("trojan://demo@one.example:443#One\ntrojan://demo@two.example:443#Two")
        }, app.log)
        servers.delete()
        servers.setServerMode(true)
        check(!store.settings().useProxy)
        step = "subscription"
        val url = "https://offline.example/list"
        check(servers.save(url, "invalid", serverMode = true))
        val profiles = ServerPairs.profiles(store.settings())
        check(profiles.size == 2 && store.settings().customEndpoints != "invalid")
        val chosen = profiles.last().id
        store.updateSettings { it.copy(serverSelectionId = chosen) }
        step = "switch"
        servers.setServerMode(false)
        check(!store.settings().useProxy)
        servers.setServerMode(true)
        check(store.settings().useProxy && store.settings().serverSelectionId == chosen)
        step = "cache"
        offline = true
        check(!servers.save(url, ""))
        val saved = store.settings()
        check(saved.serverSelectionId == chosen && ServerPairs.profiles(saved).size == 2)
        step = "catalog"
        check(StrategyCatalog.forSettings(saved).any { it.profile?.id == chosen })
        servers.delete()
        check(store.settings().subscription == null)
    }
}
