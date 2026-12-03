package com.aurora.vpn

import android.net.VpnService

/**
 * Прямой JNI-мост к встроенному `aura-engine` внутри `libaurora_vpn_lib.so`.
 *
 * Библиотека подгружается здесь сама, поэтому `AuroraVpnService` может
 * запускать Aura напрямую из виджетов, плитки и `START_STICKY` без запущенного
 * Tauri/WebView. Повторный `System.loadLibrary` при открытии Activity — no-op.
 */
object AuraNative {
    init {
        System.loadLibrary("aurora_vpn_lib")
    }

    /** Запустить движок на переданном `tunFd`. `null` — успех, иначе текст ошибки. */
    @JvmStatic
    external fun start(configPath: String, tunFd: Int, logPath: String, service: VpnService): String?

    @JvmStatic
    external fun stop()

    @JvmStatic
    external fun isAlive(): Boolean

    @JvmStatic
    external fun version(): String

    /** Сбросить пулы соединений и DNS-кэш после смены Wi-Fi/сотовой сети. */
    @JvmStatic
    external fun notifyNetworkChange()

    /** `[uploadBytes, downloadBytes, activeConnections]` для виджетов. */
    @JvmStatic
    external fun stats(): LongArray
}
