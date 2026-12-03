package com.aurora.vpn

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.Process
import android.util.Log
import io.nekohasekai.libbox.ConnectionOwner
import io.nekohasekai.libbox.InterfaceUpdateListener
import io.nekohasekai.libbox.Libbox
import io.nekohasekai.libbox.LocalDNSTransport
import io.nekohasekai.libbox.NetworkInterfaceIterator
import io.nekohasekai.libbox.PlatformInterface
import io.nekohasekai.libbox.StringIterator
import io.nekohasekai.libbox.TunOptions
import io.nekohasekai.libbox.WIFIState
import java.net.InetSocketAddress
import java.net.NetworkInterface as JavaNetworkInterface
import io.nekohasekai.libbox.NetworkInterface as BoxNetworkInterface

private const val TAG = "AuroraBoxPlatform"

/** Kotlin list → gomobile string iterator. */
class StringList(private val values: List<String>) : StringIterator {
    private var index = 0
    override fun len(): Int = values.size
    override fun hasNext(): Boolean = index < values.size
    override fun next(): String = values[index++]
}

/**
 * Everything libbox asks the platform for. The half that matters is
 * [openTun] — the TUN device can only come from VpnService.Builder — and
 * [autoDetectInterfaceControl], which keeps the engine's own sockets out of
 * its own tunnel via protect().
 */
class BoxPlatform(private val service: AuroraVpnService) : PlatformInterface {

    private val connectivity =
        service.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager

    // ------------------------------------------------------------------ TUN

    /**
     * The live TUN interface. Android keeps it up while *any* descriptor for it
     * is open, and libbox works on a dup of what [openTun] hands back — so this
     * side has to keep its own handle and close it, or the tunnel outlives the
     * engine by the whole life of the process.
     */
    private var tun: ParcelFileDescriptor? = null

    @Synchronized
    private fun swapTun(next: ParcelFileDescriptor?) {
        val previous = tun
        tun = next
        if (previous == null) return
        try {
            previous.close()
        } catch (e: Exception) {
            Log.w(TAG, "closeTun: ${e.message}")
        }
    }

    override fun openTun(options: TunOptions): Int {
        val builder = service.Builder()
        builder.setSession("Aurora VPN")
        builder.setMtu(options.mtu)
        // Иначе на Android 10+ система считает VPN-сеть лимитной даже поверх Wi-Fi,
        // из-за чего фоновые проверки и Wi-Fi-валидация ведут себя нестабильно.
        if (Build.VERSION.SDK_INT >= 29) {
            builder.setMetered(false)
        }

        val inet4 = options.inet4Address
        while (inet4.hasNext()) {
            val prefix = inet4.next()
            builder.addAddress(prefix.address(), prefix.prefix())
        }
        val inet6 = options.inet6Address
        while (inet6.hasNext()) {
            val prefix = inet6.next()
            builder.addAddress(prefix.address(), prefix.prefix())
        }

        if (options.autoRoute) {
            try {
                options.dnsServerAddress?.let { builder.addDnsServer(it.value) }
            } catch (e: Exception) {
                Log.w(TAG, "tun: no DNS hijack address: ${e.message}")
            }

            val route4 = options.inet4RouteRange
            while (route4.hasNext()) {
                val prefix = route4.next()
                builder.addRoute(prefix.address(), prefix.prefix())
            }
            val route6 = options.inet6RouteRange
            while (route6.hasNext()) {
                val prefix = route6.next()
                builder.addRoute(prefix.address(), prefix.prefix())
            }

            val include = options.includePackage
            while (include.hasNext()) {
                try {
                    builder.addAllowedApplication(include.next())
                } catch (_: Exception) {
                }
            }
            val exclude = options.excludePackage
            while (exclude.hasNext()) {
                try {
                    builder.addDisallowedApplication(exclude.next())
                } catch (_: Exception) {
                }
            }
        }

        val pfd = builder.establish()
            ?: throw IllegalStateException("VpnService.establish() вернул null — разрешение отозвано?")

        swapTun(pfd)
        return pfd.fd
    }

    /** Takes the interface down. Idempotent — stop and destroy both call it. */
    fun closeTun() = swapTun(null)

    override fun autoDetectInterfaceControl(fd: Int) {
        if (!service.protect(fd)) {
            throw IllegalStateException("protect() failed")
        }
    }

    override fun usePlatformAutoDetectInterfaceControl(): Boolean = true

    // ------------------------------------------------------ default interface

    private var monitor: DefaultNetworkMonitor? = null

    override fun startDefaultInterfaceMonitor(listener: InterfaceUpdateListener) {
        monitor?.stop()
        val mon = DefaultNetworkMonitor(service) { name, index, expensive, _ ->
            listener.updateDefaultInterface(name, index, expensive, false)
        }
        monitor = mon
        mon.start()
    }

    override fun closeDefaultInterfaceMonitor(listener: InterfaceUpdateListener) {
        monitor?.stop()
        monitor = null
        listener.updateDefaultInterface("", -1, false, false)
    }

    // ------------------------------------------------------------ interfaces

    /**
     * Берём список интерфейсов через `ConnectivityManager` (LinkProperties +
     * NetworkCapabilities), а не только `JavaNetworkInterface.getNetworkInterfaces()`:
     * на Android 11+ вызовы `raw.mtu`/`isUp`/`supportsMulticast()` могут бросать
     * `SocketException`, из-за чего прежний код молча выбрасывал `wlan0` из списка
     * и отдавал пустой `dnsServer`.
     */
    override fun getInterfaces(): NetworkInterfaceIterator {
        val result = ArrayList<BoxNetworkInterface>()
        val seen = HashSet<String>()

        @Suppress("DEPRECATION")
        val networks = try {
            connectivity.allNetworks
        } catch (_: Exception) {
            emptyArray()
        }

        for (network in networks) {
            val lp = try {
                connectivity.getLinkProperties(network)
            } catch (_: Exception) {
                null
            } ?: continue
            val caps = try {
                connectivity.getNetworkCapabilities(network)
            } catch (_: Exception) {
                null
            } ?: continue
            val name = lp.interfaceName ?: continue
            if (name.isEmpty() || !seen.add(name)) continue

            val raw = try {
                JavaNetworkInterface.getByName(name)
            } catch (_: Exception) {
                null
            }

            val box = BoxNetworkInterface()
            box.name = name
            box.index = raw?.index ?: 0
            val lpMtu = if (Build.VERSION.SDK_INT >= 29) lp.mtu.takeIf { it > 0 } else null
            box.mtu = lpMtu ?: safeMtu(raw)
            // Зона IPv6 (`fe80::…%wlan0`) уронила бы netip.MustParsePrefix в Go.
            box.addresses = StringList(
                lp.linkAddresses.mapNotNull { la ->
                    la.address.hostAddress
                        ?.substringBefore('%')
                        ?.let { "$it/${la.prefixLength}" }
                },
            )
            box.dnsServer = StringList(
                lp.dnsServers.mapNotNull { dns ->
                    dns.hostAddress?.substringBefore('%')
                },
            )
            box.flags = safeFlags(raw, caps)
            box.type = transportType(caps, name)
            box.metered = !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)
            result.add(box)
        }

        // Фолбэк, если ConnectivityManager не вернул ни одного интерфейса.
        if (result.isEmpty()) {
            val rawList = try {
                JavaNetworkInterface.getNetworkInterfaces()?.toList().orEmpty()
            } catch (_: Exception) {
                emptyList()
            }
            for (raw in rawList) {
                val name = raw.name ?: continue
                if (!seen.add(name)) continue
                val box = BoxNetworkInterface()
                box.name = name
                box.index = raw.index
                box.mtu = safeMtu(raw)
                box.addresses = StringList(
                    raw.interfaceAddresses.mapNotNull { entry ->
                        entry.address.hostAddress
                            ?.substringBefore('%')
                            ?.let { "$it/${entry.networkPrefixLength}" }
                    },
                )
                box.dnsServer = StringList(emptyList())
                box.flags = safeFlags(raw, null)
                box.type = guessType(name)
                box.metered = false
                result.add(box)
            }
        }

        return object : NetworkInterfaceIterator {
            private var index = 0
            override fun hasNext(): Boolean = index < result.size
            override fun next(): BoxNetworkInterface = result[index++]
        }
    }

    private fun safeMtu(raw: JavaNetworkInterface?): Int = try {
        raw?.mtu?.takeIf { it > 0 } ?: 1500
    } catch (_: Exception) {
        1500
    }

    /** Unix IFF_* bits, which is what libbox's linkFlags expects. */
    private fun safeFlags(raw: JavaNetworkInterface?, caps: NetworkCapabilities?): Int {
        var flags = 0
        val up = try {
            raw?.isUp ?: (caps != null)
        } catch (_: Exception) {
            caps != null
        }
        if (up) flags = flags or 0x1 or 0x40 // IFF_UP | IFF_RUNNING
        if (try { raw?.isLoopback == true } catch (_: Exception) { false }) {
            flags = flags or 0x8 // IFF_LOOPBACK
        }
        if (try { raw?.isPointToPoint == true } catch (_: Exception) { false }) {
            flags = flags or 0x10 // IFF_POINTOPOINT
        }
        if (try { raw?.supportsMulticast() == true } catch (_: Exception) { true }) {
            flags = flags or 0x1000 // IFF_MULTICAST
        }
        return flags
    }

    private fun transportType(caps: NetworkCapabilities, name: String): Int = when {
        caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> Libbox.InterfaceTypeWIFI
        caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> Libbox.InterfaceTypeCellular
        caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> Libbox.InterfaceTypeEthernet
        else -> guessType(name)
    }

    private fun guessType(name: String): Int = when {
        name.startsWith("wlan") || name.startsWith("ap") -> Libbox.InterfaceTypeWIFI
        name.startsWith("rmnet") || name.startsWith("ccmni") -> Libbox.InterfaceTypeCellular
        name.startsWith("eth") -> Libbox.InterfaceTypeEthernet
        else -> Libbox.InterfaceTypeOther
    }

    // ------------------------------------------------------ process matching

    override fun useProcFS(): Boolean = Build.VERSION.SDK_INT < 29

    override fun findConnectionOwner(
        ipProtocol: Int,
        sourceAddress: String,
        sourcePort: Int,
        destinationAddress: String,
        destinationPort: Int,
    ): ConnectionOwner {
        if (Build.VERSION.SDK_INT < 29) {
            throw IllegalStateException("недоступно до Android 10")
        }
        val uid = connectivity.getConnectionOwnerUid(
            ipProtocol,
            InetSocketAddress(sourceAddress, sourcePort),
            InetSocketAddress(destinationAddress, destinationPort),
        )
        if (uid == Process.INVALID_UID) {
            throw IllegalStateException("владелец соединения не найден")
        }
        val owner = ConnectionOwner()
        owner.userId = uid
        val packages = service.packageManager.getPackagesForUid(uid)?.toList().orEmpty()
        owner.setAndroidPackageNames(StringList(packages))
        return owner
    }

    // ------------------------------------------------------------------ misc

    override fun localDNSTransport(): LocalDNSTransport? = null

    override fun underNetworkExtension(): Boolean = false

    override fun includeAllNetworks(): Boolean = false

    override fun readWIFIState(): WIFIState? = null

    override fun systemCertificates(): StringIterator? = null

    override fun clearDNSCache() {}

    override fun sendNotification(notification: io.nekohasekai.libbox.Notification) {
        service.showRuleNotification(notification.title, notification.body)
    }
}
