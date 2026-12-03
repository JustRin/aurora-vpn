package com.aurora.vpn

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.util.Log
import java.net.NetworkInterface as JavaNetworkInterface

private const val TAG = "AuroraNetMon"

/**
 * Единый монитор активной физической сети для обоих движков (Aura и libbox).
 *
 * Что чинит по сравнению с прежней реализацией в `BoxPlatform`:
 * - На API < 31 использует `registerDefaultNetworkCallback`, а не
 *   `registerNetworkCallback`: отвал фоновой сотовой сети при живом Wi-Fi
 *   больше не шлёт `onLost` и не обнуляет интерфейс по умолчанию.
 * - Отслеживает `currentNetwork` и игнорирует `onLost` чужих/устаревших сетей;
 *   при потере текущей сети сразу проверяет `activeNetwork` на случай
 *   бесшовного переключения Wi-Fi ↔ LTE.
 * - Дедуплицирует частые события `onCapabilitiesChanged` (колебания RSSI
 *   Wi-Fi), чтобы не дёргать сброс соединений без реальной смены сети.
 * - Обновляет `VpnService.setUnderlyingNetworks`, чтобы Android видел живой
 *   Wi-Fi/LTE под VPN и не помечал сеть как «без интернета» или лимитную.
 */
class DefaultNetworkMonitor(
    private val service: AuroraVpnService,
    private val onChanged: (name: String, index: Int, expensive: Boolean, changedNetwork: Boolean) -> Unit,
) {
    private val connectivity =
        service.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
    private val mainHandler = Handler(Looper.getMainLooper())

    @Volatile
    private var started = false
    private var callback: ConnectivityManager.NetworkCallback? = null

    private var currentNetwork: Network? = null
    private var lastHandle: Long = -1L
    private var lastName: String = ""
    private var lastIndex: Int = -1
    private var lastExpensive: Boolean = false
    private var lastAddrs: List<String> = emptyList()

    @Synchronized
    fun start() {
        if (started) return
        started = true

        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                if (!isPhysical(network, null)) return
                update(network, null, null)
            }

            override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
                if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)) return
                synchronized(this@DefaultNetworkMonitor) {
                    if (currentNetwork != null && currentNetwork != network) return
                }
                update(network, null, caps)
            }

            override fun onLinkPropertiesChanged(network: Network, lp: LinkProperties) {
                synchronized(this@DefaultNetworkMonitor) {
                    if (currentNetwork != null && currentNetwork != network) return
                }
                if (!isPhysical(network, null)) return
                update(network, lp, null)
            }

            override fun onLost(network: Network) {
                handleLost(network)
            }
        }
        callback = cb

        try {
            if (Build.VERSION.SDK_INT >= 31) {
                val request = NetworkRequest.Builder()
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                    .build()
                connectivity.registerBestMatchingNetworkCallback(request, cb, mainHandler)
            } else if (Build.VERSION.SDK_INT >= 26) {
                connectivity.registerDefaultNetworkCallback(cb, mainHandler)
            } else {
                connectivity.registerDefaultNetworkCallback(cb)
            }
        } catch (e: Exception) {
            Log.w(TAG, "register network callback: ${e.message}")
        }

        // Начальное состояние: не ждём первого асинхронного колбэка.
        findPhysicalDefault()?.let { net ->
            update(net, null, null)
        }
    }

    @Synchronized
    fun stop() {
        if (!started) return
        started = false
        callback?.let {
            try {
                connectivity.unregisterNetworkCallback(it)
            } catch (_: Exception) {
            }
        }
        callback = null
        currentNetwork = null
        lastHandle = -1L
        lastName = ""
        lastIndex = -1
        lastExpensive = false
        lastAddrs = emptyList()
        try {
            service.setUnderlyingNetworks(null)
        } catch (_: Exception) {
        }
    }

    private fun isPhysical(network: Network, knownCaps: NetworkCapabilities?): Boolean {
        val caps = knownCaps ?: try {
            connectivity.getNetworkCapabilities(network)
        } catch (_: Exception) {
            null
        } ?: return false
        return caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) &&
            caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
    }

    private fun findPhysicalDefault(): Network? {
        val active = try {
            connectivity.activeNetwork
        } catch (_: Exception) {
            null
        }
        if (active != null && isPhysical(active, null)) return active

        // Если activeNetwork уже указывает на сам VPN, ищем живую физическую сеть среди allNetworks.
        @Suppress("DEPRECATION")
        val all = try {
            connectivity.allNetworks
        } catch (_: Exception) {
            emptyArray()
        }
        var fallback: Network? = null
        for (net in all) {
            val caps = try {
                connectivity.getNetworkCapabilities(net)
            } catch (_: Exception) {
                null
            } ?: continue
            if (!isPhysical(net, caps)) continue
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) ||
                caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)
            ) {
                return net
            }
            if (fallback == null) fallback = net
        }
        return fallback
    }

    private fun update(
        network: Network,
        knownLp: LinkProperties?,
        knownCaps: NetworkCapabilities?,
    ) {
        val lp = knownLp ?: try {
            connectivity.getLinkProperties(network)
        } catch (_: Exception) {
            null
        } ?: return
        val name = lp.interfaceName ?: return
        if (name.isEmpty()) return

        val index = try {
            JavaNetworkInterface.getByName(name)?.index ?: 0
        } catch (_: Exception) {
            0
        }
        val caps = knownCaps ?: try {
            connectivity.getNetworkCapabilities(network)
        } catch (_: Exception) {
            null
        }
        val expensive =
            caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED) == false
        val handle = network.networkHandle
        val addrs = lp.linkAddresses.mapNotNull { it.address?.hostAddress }.sorted()

        val changedNet: Boolean
        synchronized(this) {
            if (!started) return
            val sameState = handle == lastHandle &&
                name == lastName &&
                index == lastIndex &&
                expensive == lastExpensive &&
                addrs == lastAddrs
            if (sameState) return
            changedNet = lastHandle != -1L && (handle != lastHandle || name != lastName || addrs != lastAddrs)
            currentNetwork = network
            lastHandle = handle
            lastName = name
            lastIndex = index
            lastExpensive = expensive
            lastAddrs = addrs
        }

        try {
            service.setUnderlyingNetworks(arrayOf(network))
        } catch (e: Exception) {
            Log.w(TAG, "setUnderlyingNetworks: ${e.message}")
        }
        onChanged(name, index, expensive, changedNet)
    }

    private fun handleLost(network: Network) {
        synchronized(this) {
            if (!started) return
            if (currentNetwork != null && currentNetwork != network) {
                // Потеряна неактивная сеть (например, сотовая при живом Wi-Fi) — игнорируем.
                return
            }
        }
        // При переходе Wi-Fi ↔ LTE новая физическая сеть часто уже активна.
        val replacement = findPhysicalDefault()?.takeIf { it != network }
        if (replacement != null) {
            update(replacement, null, null)
            return
        }
        synchronized(this) {
            if (!started) return
            if (lastName.isEmpty() && lastIndex == -1) return
            currentNetwork = null
            lastHandle = -1L
            lastName = ""
            lastIndex = -1
            lastExpensive = false
            lastAddrs = emptyList()
        }
        try {
            service.setUnderlyingNetworks(null)
        } catch (_: Exception) {
        }
        onChanged("", -1, false, true)
    }
}
