package com.aurora.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.IpPrefix
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import android.util.Log
import io.nekohasekai.libbox.CommandServer
import io.nekohasekai.libbox.CommandServerHandler
import io.nekohasekai.libbox.Libbox
import io.nekohasekai.libbox.OverrideOptions
import io.nekohasekai.libbox.SetupOptions
import io.nekohasekai.libbox.SystemProxyStatus
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.concurrent.thread

private const val TAG = "AuroraVpnService"
private const val CHANNEL_TUNNEL = "vpn"
private const val CHANNEL_ALERTS = "vpn-alerts"
private const val NOTIFICATION_ID = 1

/**
 * Foreground service that owns the tunnel.
 *
 * Поддерживает два встроенных движка:
 * - **Aura** (по умолчанию): наш Rust-движок через прямой JNI-мост [AuraNative],
 *   работает поверх `smoltcp` без локального TCP-слушателя и без запуска Go-рантайма.
 * - **sing-box** (`libbox`): используется при выборе пользователем или при
 *   автоматическом откате для узлов WireGuard/WARP, TUIC, gRPC/HTTP, multiplex.
 *
 * Виджеты, плитка быстрых настроек и `START_STICKY` поднимают последний
 * сохранённый конфиг и движок автономно, без запущенного Tauri/WebView.
 */
class AuroraVpnService : VpnService(), CommandServerHandler {

    // ---- libbox state ----
    @Volatile
    private var server: CommandServer? = null

    @Volatile
    private var platform: BoxPlatform? = null

    private var stats: StatsClient? = null

    // ---- Aura state ----
    @Volatile
    private var auraRunning = false

    private var auraTun: ParcelFileDescriptor? = null

    @Volatile
    private var auraMonitor: DefaultNetworkMonitor? = null

    private var auraStatsStop: AtomicBoolean? = null

    override fun onCreate() {
        super.onCreate()
        VpnState.service = this
    }

    /** Ленивая инициализация Go/libbox — только если реально нужен sing-box. */
    private fun ensureLibbox() {
        if (VpnState.libboxReady.compareAndSet(false, true)) {
            val options = SetupOptions()
            options.basePath = filesDir.absolutePath
            options.workingPath = File(filesDir, "libbox").absolutePath
            options.tempPath = cacheDir.absolutePath
            // Workaround for golang/go#68760 crashes on Android.
            options.fixAndroidStack = true
            options.logMaxLines = 3000L
            Libbox.setup(options)
        }
    }

    @Synchronized
    private fun swapAuraTun(next: ParcelFileDescriptor?) {
        val previous = auraTun
        auraTun = next
        if (previous == null) return
        try {
            previous.close()
        } catch (e: Exception) {
            Log.w(TAG, "closeAuraTun: ${e.message}")
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopTunnel(StopReason.USER)
                return START_NOT_STICKY
            }
            ACTION_TOGGLE -> {
                startAsForeground()
                if (VpnState.phase != Phase.IDLE) {
                    stopTunnel(StopReason.USER)
                    return START_NOT_STICKY
                }
                return startFromSaved()
            }
            ACTION_CONNECT -> {
                startAsForeground()
                return startFromSaved()
            }
        }

        startAsForeground()

        if (intent == null) {
            return startFromSaved()
        }

        val configPath = intent.getStringExtra(EXTRA_CONFIG_PATH)
        if (configPath.isNullOrEmpty()) {
            VpnState.finishStart("сервису не передан путь к конфигурации")
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
            return START_NOT_STICKY
        }
        val engine = intent.getStringExtra(EXTRA_ENGINE)?.takeIf { it.isNotEmpty() } ?: "aura"
        TunnelPrefs.saveConfigPath(this, configPath)
        TunnelPrefs.saveEngine(this, engine)
        launch(configPath, engine, external = false)
        return START_STICKY
    }

    private fun startFromSaved(): Int {
        if (VpnState.phase != Phase.IDLE) {
            return START_STICKY
        }
        val path = TunnelPrefs.configPath(this)
        if (path == null || !File(path).isFile) {
            giveUp("нет сохранённой конфигурации — откройте приложение", R.string.widget_err_no_config)
            return START_NOT_STICKY
        }
        if (VpnService.prepare(this) != null) {
            giveUp("нет разрешения на VPN — откройте приложение", R.string.widget_err_no_consent)
            return START_NOT_STICKY
        }
        val engine = TunnelPrefs.engine(this)
        launch(path, engine, external = true)
        return START_STICKY
    }

    private fun giveUp(message: String, hint: Int) {
        Log.w(TAG, message)
        VpnState.lastError = message
        VpnState.lastErrorHint = hint
        VpnState.stopReason = StopReason.ERROR
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
        TunnelBus.changed(this)
    }

    private fun launch(configPath: String, engine: String, external: Boolean) {
        VpnState.phase = Phase.STARTING
        VpnState.engine = engine
        VpnState.stopReason = StopReason.NONE
        VpnState.lastError = ""
        VpnState.lastErrorHint = 0
        TunnelBus.changed(this)

        if (engine == "aura") {
            launchAura(configPath, external)
        } else {
            launchLibbox(configPath, external)
        }
    }

    // ------------------------------------------------------------- Aura engine

    private fun launchAura(configPath: String, external: Boolean) {
        thread(name = "aura-start") {
            try {
                // Снимаем прежний движок (мог работать libbox или прошлый Aura).
                closeBoxKeepStarting()

                val content = File(configPath).readText()
                val root = JSONObject(content)
                val logPath = root.optJSONObject("log")?.optString("output")
                    ?.takeIf { it.isNotEmpty() }
                    ?: File(File(configPath).parentFile, "core.log").absolutePath

                val pfd = openAuraTun(root)
                swapAuraTun(pfd)

                val monitor = DefaultNetworkMonitor(this) { _, _, _, changedNetwork ->
                    if (changedNetwork && auraRunning) {
                        try {
                            AuraNative.notifyNetworkChange()
                        } catch (e: Exception) {
                            Log.w(TAG, "notifyNetworkChange: ${e.message}")
                        }
                    }
                }
                auraMonitor = monitor
                monitor.start()

                val err = AuraNative.start(configPath, pfd.fd, logPath, this)
                if (err != null) {
                    throw IllegalStateException(err)
                }

                auraRunning = true
                VpnState.engine = "aura"
                VpnState.startedAtMs = System.currentTimeMillis()
                VpnState.startedAtElapsed = SystemClock.elapsedRealtime()
                VpnState.traffic = Traffic()
                VpnState.phase = Phase.RUNNING
                VpnState.lastError = ""
                VpnState.finishStart(null)
                TunnelBus.changed(this)
                if (external) {
                    VpnState.emit("started", mapOf("source" to "external"))
                }
                syncStats()
            } catch (e: Exception) {
                val message = e.message ?: e.toString()
                Log.e(TAG, "aura start failed: $message")
                VpnState.lastError = message
                appendFatalToLog(configPath, message)
                VpnState.finishStart(message)
                stopTunnel(StopReason.ERROR)
            }
        }
    }

    private fun openAuraTun(root: JSONObject): ParcelFileDescriptor {
        val inbounds = root.optJSONArray("inbounds") ?: JSONArray()
        var tunObj: JSONObject? = null
        for (i in 0 until inbounds.length()) {
            val item = inbounds.optJSONObject(i) ?: continue
            if (item.optString("type") == "tun") {
                tunObj = item
                break
            }
        }
        val tun = tunObj ?: throw IllegalStateException("в конфиге нет tun-входа")

        val builder = Builder()
        builder.setSession("Aurora VPN")
        val mtu = tun.optInt("mtu", 9000).let { if (it <= 0) 9000 else it }
        builder.setMtu(mtu)
        if (Build.VERSION.SDK_INT >= 29) {
            builder.setMetered(false)
        }

        val addresses = readStringList(tun, "address").ifEmpty { listOf("172.19.0.1/30") }
        var hasV4 = false
        var hasV6 = false
        var dnsV4: String? = null
        var dnsV6: String? = null
        for (cidr in addresses) {
            val (ipStr, prefix) = parseCidr(cidr) ?: continue
            val addr = InetAddress.getByName(ipStr)
            builder.addAddress(addr, prefix)
            if (addr is Inet4Address) {
                hasV4 = true
                if (dnsV4 == null) dnsV4 = nextIpv4(addr)
            } else if (addr is Inet6Address) {
                hasV6 = true
                if (dnsV6 == null) dnsV6 = nextIpv6(addr)
            }
        }

        val autoRoute = tun.optBoolean("auto_route", true)
        if (autoRoute) {
            dnsV4?.let {
                try {
                    builder.addDnsServer(it)
                } catch (e: Exception) {
                    Log.w(TAG, "addDnsServer v4: ${e.message}")
                }
            }
            dnsV6?.let {
                try {
                    builder.addDnsServer(it)
                } catch (e: Exception) {
                    Log.w(TAG, "addDnsServer v6: ${e.message}")
                }
            }

            val excludes = readStringList(tun, "route_exclude_address")
            val excludesV4 = ArrayList<Pair<Long, Int>>()
            val excludesV6 = ArrayList<Pair<Inet6Address, Int>>()
            for (cidr in excludes) {
                val (ipStr, prefix) = parseCidr(cidr) ?: continue
                val addr = try {
                    InetAddress.getByName(ipStr)
                } catch (_: Exception) {
                    continue
                }
                if (addr is Inet4Address && prefix in 0..32) {
                    excludesV4.add(ipv4ToLong(addr) to prefix)
                } else if (addr is Inet6Address && prefix in 0..128) {
                    excludesV6.add(addr to prefix)
                }
            }

            if (Build.VERSION.SDK_INT >= 33) {
                if (hasV4) builder.addRoute("0.0.0.0", 0)
                if (hasV6) builder.addRoute("::", 0)
                for ((ipLong, prefix) in excludesV4) {
                    if (!hasV4) continue
                    try {
                        val addr = InetAddress.getByName(longToIpv4(ipLong))
                        builder.excludeRoute(IpPrefix(addr, prefix))
                    } catch (e: Exception) {
                        Log.w(TAG, "excludeRoute v4: ${e.message}")
                    }
                }
                for ((addr, prefix) in excludesV6) {
                    if (!hasV6) continue
                    try {
                        builder.excludeRoute(IpPrefix(addr, prefix))
                    } catch (e: Exception) {
                        Log.w(TAG, "excludeRoute v6: ${e.message}")
                    }
                }
            } else {
                if (hasV4) {
                    for ((ip, prefix) in subtractIpv4Cidrs(excludesV4)) {
                        builder.addRoute(ip, prefix)
                    }
                }
                if (hasV6) {
                    if (excludesV6.isEmpty()) {
                        builder.addRoute("::", 0)
                    } else {
                        // Публичный IPv6 + подсеть нашего TUN/DNS + fake-ip диапазон;
                        // fe80::/10 и ff00::/8 остаются напрямую на Wi-Fi.
                        builder.addRoute("2000::", 3)
                        builder.addRoute("fdfe:dcba:9876::", 126)
                        builder.addRoute("fc00::", 18)
                    }
                }
            }

            val include = readStringList(tun, "include_package")
            if (include.isNotEmpty()) {
                for (pkg in include) {
                    try {
                        builder.addAllowedApplication(pkg)
                    } catch (_: Exception) {
                    }
                }
            } else {
                for (pkg in readStringList(tun, "exclude_package")) {
                    try {
                        builder.addDisallowedApplication(pkg)
                    } catch (_: Exception) {
                    }
                }
            }
        }

        return builder.establish()
            ?: throw IllegalStateException("VpnService.establish() вернул null — разрешение отозвано?")
    }

    // ------------------------------------------------------------- libbox engine

    private fun launchLibbox(configPath: String, external: Boolean) {
        thread(name = "libbox-start") {
            try {
                // Если до этого работал Aura — останавливаем его и освобождаем TUN.
                if (auraRunning || auraTun != null) {
                    stopAuraOnly()
                }
                ensureLibbox()

                val content = File(configPath).readText()
                val server = this.server ?: run {
                    val platform = BoxPlatform(this)
                    this.platform = platform
                    Libbox.newCommandServer(this, platform).also {
                        this.server = it
                        openCommandSocket(it)
                    }
                }
                server.startOrReloadService(content, OverrideOptions())
                VpnState.engine = "sing-box"
                VpnState.startedAtMs = System.currentTimeMillis()
                VpnState.startedAtElapsed = SystemClock.elapsedRealtime()
                VpnState.traffic = Traffic()
                VpnState.phase = Phase.RUNNING
                VpnState.lastError = ""
                VpnState.finishStart(null)
                TunnelBus.changed(this)
                if (external) {
                    VpnState.emit("started", mapOf("source" to "external"))
                }
                syncStats()
            } catch (e: Exception) {
                val message = e.message ?: e.toString()
                Log.e(TAG, "libbox start failed: $message")
                VpnState.lastError = message
                appendFatalToLog(configPath, message)
                VpnState.finishStart(message)
                stopTunnel(StopReason.ERROR)
            }
        }
    }

    private fun openCommandSocket(server: CommandServer) {
        try {
            server.start()
        } catch (e: Exception) {
            Log.w(TAG, "command socket unavailable: ${e.message}")
        }
    }

    /**
     * Start or stop the status stream. It runs only while the tunnel is up and
     * some widget shows traffic — a phone with the toggle alone on its home
     * screen should not pay for a stream nobody reads.
     */
    fun syncStats() {
        val wanted = VpnState.phase == Phase.RUNNING && WidgetUpdater.wantsTraffic(this)
        val isAura = VpnState.engine == "aura"
        synchronized(this) {
            if (isAura) {
                stats?.close()
                stats = null
                if (wanted && auraStatsStop == null) {
                    val stop = AtomicBoolean(false)
                    auraStatsStop = stop
                    startAuraStatsLoop(stop)
                } else if (!wanted && auraStatsStop != null) {
                    auraStatsStop?.set(true)
                    auraStatsStop = null
                }
            } else {
                auraStatsStop?.set(true)
                auraStatsStop = null
                val current = stats
                if (wanted && current == null) {
                    stats = StatsClient(this).also { it.start() }
                } else if (!wanted && current != null) {
                    current.close()
                    stats = null
                }
            }
        }
    }

    private fun startAuraStatsLoop(stop: AtomicBoolean) {
        thread(name = "aura-stats", isDaemon = true) {
            var prevUp = 0L
            var prevDown = 0L
            var prevAt = 0L
            while (!stop.get() && auraRunning && VpnState.phase == Phase.RUNNING) {
                try {
                    val snap = AuraNative.stats()
                    if (snap.size >= 3) {
                        val up = snap[0]
                        val down = snap[1]
                        val conns = snap[2].toInt()
                        val now = SystemClock.elapsedRealtime()
                        val (upSpd, downSpd) = if (prevAt > 0 && now > prevAt) {
                            val dtMs = (now - prevAt).coerceAtLeast(1L)
                            ((up - prevUp).coerceAtLeast(0L) * 1000L / dtMs) to
                                ((down - prevDown).coerceAtLeast(0L) * 1000L / dtMs)
                        } else {
                            0L to 0L
                        }
                        prevUp = up
                        prevDown = down
                        prevAt = now
                        VpnState.traffic = Traffic(
                            upSpeed = upSpd,
                            downSpeed = downSpd,
                            upTotal = up,
                            downTotal = down,
                            connections = conns,
                        )
                        TunnelBus.trafficTick(this)
                    }
                } catch (e: Exception) {
                    Log.w(TAG, "aura stats: ${e.message}")
                }
                try {
                    Thread.sleep(2000L)
                } catch (_: InterruptedException) {
                    break
                }
            }
        }
    }

    /** The system revoked the VPN (another app took it, or the user killed it). */
    override fun onRevoke() {
        Log.w(TAG, "VPN revoked by the system")
        stopTunnel(StopReason.REVOKED)
    }

    override fun onDestroy() {
        closeBox()
        VpnState.service = null
        super.onDestroy()
    }

    fun stopTunnel(reason: String) {
        val wasUp = VpnState.phase != Phase.IDLE || server != null || auraRunning
        closeBox()
        if (wasUp) {
            VpnState.stopReason = reason
        }
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
        TunnelBus.changed(this)
        if (wasUp) {
            VpnState.emit("stopped", mapOf("reason" to reason))
        }
    }

    private fun stopAuraOnly() {
        synchronized(this) {
            auraStatsStop?.set(true)
            auraStatsStop = null
        }
        auraMonitor?.stop()
        auraMonitor = null
        if (auraRunning) {
            auraRunning = false
            try {
                AuraNative.stop()
            } catch (e: Exception) {
                Log.w(TAG, "AuraNative.stop: ${e.message}")
            }
        }
        swapAuraTun(null)
    }

    private fun stopLibboxOnly() {
        synchronized(this) {
            stats?.close()
            stats = null
        }
        val server = this.server
        if (server != null) {
            this.server = null
            try {
                server.closeService()
            } catch (e: Exception) {
                Log.w(TAG, "closeService: ${e.message}")
            }
            try {
                server.close()
            } catch (e: Exception) {
                Log.w(TAG, "close: ${e.message}")
            }
        }
        platform?.closeTun()
        platform = null
    }

    /** Останавливает оба движка перед новым стартом, не сбрасывая `Phase.STARTING`. */
    private fun closeBoxKeepStarting() {
        stopAuraOnly()
        stopLibboxOnly()
    }

    private fun closeBox() {
        stopAuraOnly()
        stopLibboxOnly()
        VpnState.phase = Phase.IDLE
        VpnState.traffic = Traffic()
        VpnState.selectedTag = ""
    }

    // ------------------------------------------------- CommandServerHandler

    override fun serviceStop() {
        stopTunnel(StopReason.CORE)
    }

    override fun serviceReload() {
        // Reload always arrives as a fresh `start` from the Rust side.
    }

    override fun getSystemProxyStatus(): SystemProxyStatus = SystemProxyStatus()

    override fun setSystemProxyEnabled(enabled: Boolean) {}

    override fun writeDebugMessage(message: String) {
        Log.d(TAG, message)
    }

    // ---------------------------------------------------------- notification

    private fun startAsForeground() {
        val manager = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        if (Build.VERSION.SDK_INT >= 26) {
            manager.createNotificationChannel(
                NotificationChannel(
                    CHANNEL_TUNNEL,
                    getString(R.string.vpn_channel_name),
                    NotificationManager.IMPORTANCE_LOW,
                ),
            )
        }

        val open = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE,
        )
        val stop = PendingIntent.getService(
            this,
            1,
            Intent(this, AuroraVpnService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_IMMUTABLE,
        )

        val builder = if (Build.VERSION.SDK_INT >= 26) {
            Notification.Builder(this, CHANNEL_TUNNEL)
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }
        val notification = builder
            .setContentTitle("Aurora VPN")
            .setContentText(getString(R.string.vpn_active))
            .setSmallIcon(R.drawable.ic_notification)
            .setOngoing(true)
            .setContentIntent(open)
            .addAction(
                Notification.Action.Builder(null, getString(R.string.vpn_disconnect), stop).build(),
            )
            .build()

        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(
                NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE,
            )
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    /** Rule actions (`notify`) surfaced by libbox. */
    fun showRuleNotification(title: String, body: String) {
        val manager = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        if (Build.VERSION.SDK_INT >= 26) {
            manager.createNotificationChannel(
                NotificationChannel(
                    CHANNEL_ALERTS,
                    getString(R.string.vpn_alerts_channel_name),
                    NotificationManager.IMPORTANCE_DEFAULT,
                ),
            )
        }
        val builder = if (Build.VERSION.SDK_INT >= 26) {
            Notification.Builder(this, CHANNEL_ALERTS)
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }
        try {
            manager.notify(
                (System.currentTimeMillis() % 10000).toInt() + 10,
                builder
                    .setContentTitle(title)
                    .setContentText(body)
                    .setSmallIcon(R.drawable.ic_notification)
                    .build(),
            )
        } catch (_: Exception) {
        }
    }

    /** Make a pre-log-file failure visible to the Rust log tail. */
    private fun appendFatalToLog(configPath: String, message: String) {
        try {
            val config = JSONObject(File(configPath).readText())
            val output = config.optJSONObject("log")?.optString("output")
            if (!output.isNullOrEmpty()) {
                File(output).appendText("FATAL start: $message\n")
            }
        } catch (_: Exception) {
        }
    }

    // ---------------------------------------------------------- CIDR helpers

    private fun readStringList(obj: JSONObject, key: String): List<String> {
        val raw = obj.opt(key) ?: return emptyList()
        return when (raw) {
            is JSONArray -> (0 until raw.length()).mapNotNull { i ->
                raw.optString(i).takeIf { it.isNotEmpty() }
            }
            is String -> if (raw.isNotEmpty()) listOf(raw) else emptyList()
            else -> emptyList()
        }
    }

    private fun parseCidr(cidr: String): Pair<String, Int>? {
        val parts = cidr.split('/')
        if (parts.size != 2) return null
        val prefix = parts[1].toIntOrNull() ?: return null
        return parts[0] to prefix
    }

    private fun ipv4ToLong(addr: Inet4Address): Long {
        val b = addr.address
        return ((b[0].toLong() and 0xFF) shl 24) or
            ((b[1].toLong() and 0xFF) shl 16) or
            ((b[2].toLong() and 0xFF) shl 8) or
            (b[3].toLong() and 0xFF)
    }

    private fun longToIpv4(v: Long): String =
        "${(v ushr 24) and 0xFF}.${(v ushr 16) and 0xFF}.${(v ushr 8) and 0xFF}.${v and 0xFF}"

    private fun nextIpv4(addr: Inet4Address): String =
        longToIpv4((ipv4ToLong(addr) + 1L) and 0xFFFF_FFFFL)

    private fun nextIpv6(addr: Inet6Address): String {
        val bytes = addr.address.copyOf()
        for (i in bytes.lastIndex downTo 0) {
            val next = (bytes[i].toInt() and 0xFF) + 1
            bytes[i] = (next and 0xFF).toByte()
            if (next <= 0xFF) break
        }
        return InetAddress.getByAddress(bytes).hostAddress ?: "fdfe:dcba:9876::2"
    }

    /** Вычесть список исключённых IPv4 CIDR из `0.0.0.0/0` (для Android API < 33). */
    private fun subtractIpv4Cidrs(excludes: List<Pair<Long, Int>>): List<Pair<String, Int>> {
        var ranges = listOf(0L to 0xFFFF_FFFFL)
        for ((base, prefix) in excludes) {
            val mask = if (prefix == 0) 0L else (0xFFFF_FFFFL shl (32 - prefix)) and 0xFFFF_FFFFL
            val start = base and mask
            val end = start or (mask.inv() and 0xFFFF_FFFFL)
            val next = ArrayList<Pair<Long, Long>>(ranges.size + 1)
            for ((a, b) in ranges) {
                if (end < a || start > b) {
                    next.add(a to b)
                } else {
                    if (a < start) next.add(a to (start - 1L))
                    if (end < b) next.add((end + 1L) to b)
                }
            }
            ranges = next
        }
        val out = ArrayList<Pair<String, Int>>()
        for ((a, b) in ranges) {
            var cur = a
            while (cur <= b) {
                var maxBits = if (cur == 0L) 32 else java.lang.Long.numberOfTrailingZeros(cur).coerceAtMost(32)
                val remaining = b - cur + 1L
                while (maxBits > 0 && (1L shl maxBits) > remaining) {
                    maxBits--
                }
                out.add(longToIpv4(cur) to (32 - maxBits))
                cur += (1L shl maxBits)
            }
        }
        return out
    }

    companion object {
        const val ACTION_STOP = "com.aurora.vpn.STOP"
        /** Widgets: up when down, down when up. */
        const val ACTION_TOGGLE = "com.aurora.vpn.TOGGLE"
        /** The tile: up with the last config, no-op when already up. */
        const val ACTION_CONNECT = "com.aurora.vpn.CONNECT"
        const val EXTRA_CONFIG_PATH = "configPath"
        const val EXTRA_ENGINE = "engine"
    }
}
