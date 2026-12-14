package io.github.feg55.zarp

import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import io.github.feg55.zarp.net.Trace
import java.net.URL
import javax.net.ssl.HttpsURLConnection

internal fun verifyWifi(app: ZarpApp): String {
    val cm = app.getSystemService(ConnectivityManager::class.java)
    val wifi = cm.activeNetwork
    val caps = wifi?.let { cm.getNetworkCapabilities(it) }
    if (wifi == null || caps == null ||
        !caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) ||
        caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) ||
        caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) ||
        !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)) {
        return "ZARP_WIFI_SKIP"
    }
    // This particular network owns DNS and the socket, including after a default route change.
    val url = URL("https://www.cloudflare.com/cdn-cgi/trace")
    val connection = wifi.openConnection(url) as HttpsURLConnection
    try {
        connection.instanceFollowRedirects = false
        connection.useCaches = false
        connection.connectTimeout = 3000
        connection.readTimeout = 3000
        check(connection.responseCode == 200)
        val trace = Trace.parse(connection.inputStream.bufferedReader().use { it.readText() })
        check(!trace.fields["ip"].isNullOrBlank() && trace.warp in setOf("on", "off", "plus"))
        check(cm.activeNetwork == wifi)
        return "ZARP_WIFI_OK"
    } finally {
        connection.disconnect()
    }
}
