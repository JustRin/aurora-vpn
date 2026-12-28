use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub enum TunnelMode {
    /// Virtual adapter captures everything system-wide. Needs administrator
    /// rights; this is the only mode where per-application rules work.
    #[default]
    Tun,
    /// SOCKS/HTTP listener registered as the Windows system proxy. No elevation,
    /// but only proxy-aware apps are covered.
    SystemProxy,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum TunStack {
    /// gVisor for TCP + kernel for UDP: the best throughput/compatibility trade-off.
    #[default]
    Mixed,
    System,
    Gvisor,
}

/// Какое ядро ведёт трафик. Переключается без переустановки: оба лежат рядом.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum CoreEngine {
    SingBox,
    /// Свой движок на Rust (`engine/`): меньше памяти, нативные Veil, XHTTP,
    /// MASQUE и VLESS Encryption. Узел, который он пока не везёт (WireGuard/WARP,
    /// multiplex), на это подключение уходит на sing-box.
    #[default]
    Aura,
}

impl TunStack {
    pub fn as_str(self) -> &'static str {
        match self {
            TunStack::Mixed => "mixed",
            TunStack::System => "system",
            TunStack::Gvisor => "gvisor",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Settings {
    pub tunnel_mode: TunnelMode,
    pub core_engine: CoreEngine,
    pub mixed_port: u16,
    pub clash_port: u16,
    pub allow_lan: bool,

    pub tun_stack: TunStack,
    pub tun_mtu: u32,
    pub strict_route: bool,
    pub ipv6: bool,

    pub log_level: String,

    pub dns_remote: String,
    pub dns_direct: String,
    pub dns_strategy: String,
    pub fake_ip: bool,

    /// «Дополнительная защита через WARP»: трафик, уже ушедший в выбранный
    /// сервер, заворачивается ещё и в бесплатный WireGuard-туннель Cloudflare.
    /// Сервер при этом видит только шифрованный поток до Cloudflare, а сайт на
    /// выходе — адрес Cloudflare, а не адрес сервера.
    pub warp_over_proxy: bool,

    pub auto_connect: bool,
    pub start_minimized: bool,
    pub close_to_tray: bool,
    pub notifications: bool,

    /// `system`, `ru` or `en`. The frontend resolves `system` from the browser
    /// locale; Rust resolves it via `sys-locale` for the tray menu.
    pub language: String,

    /// Palette id, or `system`. Autostart is deliberately *not* stored here: the
    /// OS is its only source of truth, since the user can revoke it outside the
    /// app.
    pub theme: String,
    /// Resolved appearance of `theme`, mirrored from the frontend so the window
    /// can be painted before the WebView has loaded and can tell us itself.
    pub theme_dark: bool,
    pub theme_background: String,
    pub latency_url: String,
    /// Кто выбирает сервер: пользователь или балансировщик (core/balancer.rs).
    pub balancer: Balancer,
    /// Период полного обхода серверов балансировщиком, минуты.
    pub balancer_interval_min: u32,
    /// «Самый быстрый»: на сколько миллисекунд другой сервер должен быть
    /// быстрее, чтобы на него перейти.
    pub balancer_tolerance_ms: u32,
    /// Прежний тумблер «выбирать самый быстрый». Читается только ради переезда
    /// в `balancer` (`migrate`) и обратно не записывается.
    #[serde(skip_serializing)]
    pub auto_select: bool,
    /// Minutes between automatic subscription refreshes; 0 disables it.
    pub sub_auto_update_min: u32,
    /// Сколько дней хранить расширенную статистику на диске; 0 — только текущая
    /// сессия в памяти. По умолчанию 30 дней (1 месяц).
    pub stats_retention_days: u32,
    /// Разовый переезд на Aura: прежний выбор sing-box был значением по
    /// умолчанию, а не решением пользователя. Дальше выбор пользователя не трогаем.
    pub aura_default_applied: bool,
    /// Разовый переезд `dns_remote` с голого IP `1.1.1.1` на DoH.
    pub dns_doh_applied: bool,
    /// Разовый переезд Android `tun_mtu` с десктопного `9000` на `1400`.
    pub android_mtu_applied: bool,
}

/// Дефолтный MTU TUN: на Android мобильные сети плохо переносят 9000 (особенно QUIC/UDP).
pub const DEFAULT_TUN_MTU: u32 = if cfg!(target_os = "android") { 1400 } else { 9000 };
/// Дефолтный удалённый DNS: DoH по IP SAN `1.1.1.1` без bootstrap и без потерь XUDP.
pub const DEFAULT_DNS_REMOTE: &str = "https://1.1.1.1/dns-query";
/// Дефолтный прямой DNS: IP (у `77.88.8.8` сертификат выдан на `common.dot.dns.yandex.net`,
/// а не на IP; в `aura-engine` для UDP предусмотрен автопереход на TCP/53).
pub const DEFAULT_DNS_DIRECT: &str = "77.88.8.8";
const OLD_DNS_REMOTE_UDP: &str = "1.1.1.1";
const INVALID_DNS_DIRECT_DOH: &str = "https://77.88.8.8/dns-query";
const ANDROID_DEFAULT_MTU: u32 = 1400;
const DESKTOP_DEFAULT_MTU: u32 = 9000;

/// Адрес замера задержки. Именно http, не https: после дозвона до узла https
/// стоит двух кругов до цели (рукопожатие TLS и сам запрос), http — одного, как
/// у Hiddify и speedtest. С https число выходило вдвое больше настоящего пинга.
pub const LATENCY_URL: &str = "http://www.gstatic.com/generate_204";
/// Прежнее значение по умолчанию; `migrate` заменяет его на `LATENCY_URL`.
const OLD_LATENCY_URL: &str = "https://www.gstatic.com/generate_204";

/// Кто выбирает сервер. Стратегии описаны в core/balancer.rs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub enum Balancer {
    /// Работает выбранный сервер; само ничего не переключается.
    #[default]
    Manual,
    /// Выбранный сервер основной: упал — лучший из живых, ожил — обратно.
    Failover,
    /// Самый быстрый по обходам, с допуском и без метаний.
    Fastest,
    /// Каждый обход — следующий живой по списку.
    Rotate,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            tunnel_mode: TunnelMode::Tun,
            core_engine: CoreEngine::Aura,
            mixed_port: 2080,
            clash_port: 9191,
            allow_lan: false,

            tun_stack: TunStack::Mixed,
            tun_mtu: DEFAULT_TUN_MTU,
            strict_route: true,
            ipv6: false,

            log_level: "info".into(),

            dns_remote: DEFAULT_DNS_REMOTE.into(),
            dns_direct: DEFAULT_DNS_DIRECT.into(),
            dns_strategy: "prefer_ipv4".into(),
            fake_ip: false,

            warp_over_proxy: false,

            auto_connect: false,
            start_minimized: false,
            close_to_tray: true,
            notifications: true,

            language: "system".into(),

            theme: "dark".into(),
            theme_dark: true,
            theme_background: "#0a0c12".into(),
            latency_url: LATENCY_URL.into(),
            balancer: Balancer::Manual,
            balancer_interval_min: 3,
            balancer_tolerance_ms: 100,
            auto_select: false,
            // Refresh once a day out of the box: a silently stale server list is
            // the most common way one of these clients stops working.
            sub_auto_update_min: 1440,
            stats_retention_days: 30,
            // false и у нового файла: serde берёт недостающие поля отсюда, и
            // только так переезд сработает для старых файлов без этого поля.
            aura_default_applied: false,
            dns_doh_applied: false,
            android_mtu_applied: false,
        }
    }
}

impl Settings {
    /// Whether switching from `self` to `next` changes the running tunnel —
    /// that is, any field the generated core document is built from. UI-only
    /// preferences (theme, language, tray behaviour…) must not bounce a live
    /// connection.
    ///
    /// The destructuring is exhaustive on purpose: a new field refuses to
    /// compile until it is filed into one of the two groups.
    pub fn tunnel_changed(&self, next: &Settings) -> bool {
        let Settings {
            tunnel_mode,
            // Смена ядра — это перезапуск туннеля.
            core_engine,
            mixed_port,
            clash_port,
            allow_lan,
            tun_stack,
            tun_mtu,
            strict_route,
            ipv6,
            log_level,
            dns_remote,
            dns_direct,
            dns_strategy,
            fake_ip,
            // Adds an endpoint the whole routing table is re-pointed at.
            warp_over_proxy,
            // Baked into the `urltest` outbound of the generated document.
            latency_url,
            // Живут в приложении, а не в документе: балансировщик
            // перенастраивается на ходу, без перезапуска ядра.
            balancer: _,
            balancer_interval_min: _,
            balancer_tolerance_ms: _,
            auto_select: _,
            aura_default_applied: _,
            dns_doh_applied: _,
            android_mtu_applied: _,
            // UI-only: never part of the generated document.
            auto_connect: _,
            start_minimized: _,
            close_to_tray: _,
            notifications: _,
            language: _,
            theme: _,
            theme_dark: _,
            theme_background: _,
            sub_auto_update_min: _,
            stats_retention_days: _,
        } = self;

        *tunnel_mode != next.tunnel_mode
            || *core_engine != next.core_engine
            || *mixed_port != next.mixed_port
            || *clash_port != next.clash_port
            || *allow_lan != next.allow_lan
            || *tun_stack != next.tun_stack
            || *tun_mtu != next.tun_mtu
            || *strict_route != next.strict_route
            || *ipv6 != next.ipv6
            || *log_level != next.log_level
            || *dns_remote != next.dns_remote
            || *dns_direct != next.dns_direct
            || *dns_strategy != next.dns_strategy
            || *fake_ip != next.fake_ip
            || *warp_over_proxy != next.warp_over_proxy
            || *latency_url != next.latency_url
    }

    /// Переменилось ли что-то для балансировщика. Ядро при этом не трогают:
    /// стратегия живёт в приложении и переустанавливается на ходу.
    pub fn balancer_changed(&self, next: &Settings) -> bool {
        self.balancer != next.balancer
            || self.balancer_interval_min != next.balancer_interval_min
            || self.balancer_tolerance_ms != next.balancer_tolerance_ms
    }

    /// Переезд с тумблера «выбирать самый быстрый» на стратегии. Возвращает,
    /// изменилось ли что-то — тогда файл стоит перезаписать.
    pub fn migrate(&mut self) -> bool {
        let mut changed = false;
        if self.auto_select {
            self.auto_select = false;
            if self.balancer == Balancer::Manual {
                self.balancer = Balancer::Fastest;
            }
            changed = true;
        }
        if !self.aura_default_applied {
            self.aura_default_applied = true;
            self.core_engine = CoreEngine::Aura;
            changed = true;
        }
        if self.latency_url == OLD_LATENCY_URL {
            self.latency_url = LATENCY_URL.into();
            changed = true;
        }
        if !self.dns_doh_applied {
            self.dns_doh_applied = true;
            if self.dns_remote.trim() == OLD_DNS_REMOTE_UDP {
                self.dns_remote = DEFAULT_DNS_REMOTE.into();
            }
            changed = true;
        }
        // Сертификат 77.88.8.8 выдан на common.dot.dns.yandex.net, а не на IP.
        if self.dns_direct.trim().trim_end_matches('/').eq_ignore_ascii_case(INVALID_DNS_DIRECT_DOH) {
            self.dns_direct = DEFAULT_DNS_DIRECT.into();
            changed = true;
        }
        if cfg!(target_os = "android") && self.migrate_android_mtu() {
            changed = true;
        }
        changed
    }

    fn migrate_android_mtu(&mut self) -> bool {
        if self.android_mtu_applied {
            return false;
        }
        self.android_mtu_applied = true;
        if self.tun_mtu == DESKTOP_DEFAULT_MTU || self.tun_mtu == 0 {
            self.tun_mtu = ANDROID_DEFAULT_MTU;
        }
        true
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub enum SplitMode {
    /// Every application goes through the tunnel.
    #[default]
    Off,
    /// Only the listed applications are tunnelled; everything else stays direct.
    Include,
    /// The listed applications bypass the tunnel; everything else is tunnelled.
    Exclude,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct AppRule {
    pub id: String,
    /// Executable file name, e.g. `chrome.exe`.
    pub name: String,
    /// Full path when the user picked a specific binary; empty means match by name.
    pub path: String,
    pub enabled: bool,
}

impl Default for AppRule {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            path: String::new(),
            enabled: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct SplitConfig {
    pub mode: SplitMode,
    pub apps: Vec<AppRule>,

    pub direct_domains: Vec<String>,
    pub direct_ips: Vec<String>,
    pub proxy_domains: Vec<String>,
    pub proxy_ips: Vec<String>,
    pub block_domains: Vec<String>,

    /// Keep LAN/loopback traffic off the tunnel. Turning this off usually breaks
    /// printers, NAS and router admin pages.
    pub bypass_private: bool,
    /// Российские сайты мимо туннеля. Не только скорость: крупные российские
    /// платформы обязаны выявлять VPN и видят IP сервера, если их трафик идёт
    /// через туннель, — после этого сервер блокируют для всех.
    pub bypass_ru: bool,
    pub bypass_cn: bool,
    pub block_ads: bool,
    /// Android: известные российские приложения целиком мимо туннеля
    /// ([`crate::core::rules::RU_PACKAGES`]). В режиме «только выбранные» не
    /// действует: там в туннеле и так лишь то, что выбрал пользователь.
    pub ru_apps_direct: bool,
    /// Разовый переезд ноября 2026: защита от утечки IP включается у всех один
    /// раз, дальше выбор пользователя не трогаем.
    pub ru_guard_applied: bool,
}

impl Default for SplitConfig {
    fn default() -> Self {
        Self {
            mode: SplitMode::Off,
            apps: Vec::new(),
            direct_domains: Vec::new(),
            direct_ips: Vec::new(),
            proxy_domains: Vec::new(),
            proxy_ips: Vec::new(),
            block_domains: Vec::new(),
            bypass_private: true,
            bypass_ru: true,
            bypass_cn: false,
            block_ads: false,
            ru_apps_direct: true,
            // false и у нового файла: serde берёт недостающие поля отсюда, и
            // только так переезд сработает для старых файлов без этого поля.
            ru_guard_applied: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Balancer, CoreEngine, Settings, SplitConfig};

    #[test]
    fn ui_preferences_do_not_touch_the_tunnel() {
        let base = Settings::default();
        let ui = Settings {
            theme: "crimson".into(),
            theme_dark: false,
            theme_background: "#ffffff".into(),
            language: "en".into(),
            close_to_tray: false,
            notifications: false,
            auto_connect: true,
            start_minimized: true,
            sub_auto_update_min: 0,
            stats_retention_days: 7,
            ..base.clone()
        };
        assert!(!base.tunnel_changed(&ui));
    }

    #[test]
    fn config_inputs_do_touch_the_tunnel() {
        let base = Settings::default();
        assert!(base.tunnel_changed(&Settings { dns_remote: "9.9.9.9".into(), ..base.clone() }));
        assert!(base.tunnel_changed(&Settings { mixed_port: 1080, ..base.clone() }));
    }

    #[test]
    fn the_balancer_is_reconfigured_live_rather_than_by_a_restart() {
        let base = Settings::default();
        let next = Settings { balancer: Balancer::Fastest, balancer_tolerance_ms: 200, ..base.clone() };
        assert!(!base.tunnel_changed(&next));
        assert!(base.balancer_changed(&next));
        assert!(!base.balancer_changed(&base.clone()));
    }

    #[test]
    fn the_old_fastest_toggle_becomes_the_fastest_strategy() {
        let mut settings: Settings = serde_json::from_str(r#"{"autoSelect": true}"#).unwrap();
        assert!(settings.migrate());
        assert_eq!(settings.balancer, Balancer::Fastest);
        // И не записывается обратно: следующий запуск ничего не переедет заново.
        assert!(!serde_json::to_string(&settings).unwrap().contains("autoSelect"));

        let mut explicit: Settings =
            serde_json::from_str(r#"{"autoSelect": true, "balancer": "failover"}"#).unwrap();
        assert!(explicit.migrate());
        assert_eq!(explicit.balancer, Balancer::Failover);

        let mut untouched = Settings {
            aura_default_applied: true,
            dns_doh_applied: true,
            android_mtu_applied: cfg!(target_os = "android"),
            ..Settings::default()
        };
        assert!(!untouched.migrate());
    }

    #[test]
    fn remote_dns_migrates_to_doh_once_and_preserves_custom_values() {
        let mut old: Settings = serde_json::from_str(r#"{"dnsRemote": "1.1.1.1", "auraDefaultApplied": true}"#).unwrap();
        assert!(old.migrate());
        assert_eq!(old.dns_remote, "https://1.1.1.1/dns-query");
        assert!(old.dns_doh_applied);

        // Повторно не перезаписываем выбор пользователя, даже если он вернул голый IP.
        old.dns_remote = "1.1.1.1".into();
        let mut again: Settings = serde_json::from_str(&serde_json::to_string(&old).unwrap()).unwrap();
        assert!(!again.migrate());
        assert_eq!(again.dns_remote, "1.1.1.1");

        // Кастомный DNS пользователя остаётся нетронутым.
        let mut custom: Settings = serde_json::from_str(r#"{"dnsRemote": "9.9.9.9"}"#).unwrap();
        assert!(custom.migrate());
        assert_eq!(custom.dns_remote, "9.9.9.9");

        // Невалидный DoH по голому IP Яндекса заменяется на рабочий 77.88.8.8.
        let mut broken_direct: Settings = serde_json::from_str(
            r#"{"dnsDirect": "https://77.88.8.8/dns-query", "auraDefaultApplied": true, "dnsDohApplied": true}"#,
        )
        .unwrap();
        assert!(broken_direct.migrate());
        assert_eq!(broken_direct.dns_direct, "77.88.8.8");
    }

    #[test]
    fn android_mtu_migrates_desktop_9000_once() {
        let mut old = Settings { tun_mtu: 9000, android_mtu_applied: false, ..Settings::default() };
        assert!(old.migrate_android_mtu());
        assert_eq!(old.tun_mtu, 1400);
        old.tun_mtu = 9000;
        assert!(!old.migrate_android_mtu());
        assert_eq!(old.tun_mtu, 9000);
    }

    #[test]
    fn aura_becomes_the_engine_once() {
        let mut old: Settings = serde_json::from_str(r#"{"coreEngine": "sing-box"}"#).unwrap();
        assert!(old.migrate());
        assert_eq!(old.core_engine, CoreEngine::Aura);
        old.core_engine = CoreEngine::SingBox;
        old.android_mtu_applied = cfg!(target_os = "android");
        let mut again: Settings = serde_json::from_str(&serde_json::to_string(&old).unwrap()).unwrap();
        assert!(!again.migrate());
        assert_eq!(again.core_engine, CoreEngine::SingBox);
        assert_eq!(Settings::default().core_engine, CoreEngine::Aura);
    }

    #[test]
    fn russian_bypass_is_switched_on_once() {
        // Старый файл: тумблер выключен, поля-маркера нет.
        let mut old: SplitConfig =
            serde_json::from_str(r#"{"bypassRu": false, "ruAppsDirect": false}"#).unwrap();
        assert!(old.guard_ru());
        assert!(old.bypass_ru && old.ru_apps_direct && old.ru_guard_applied);
        // Пользователь выключил снова — второй раз не включаем.
        old.bypass_ru = false;
        let stored = serde_json::to_string(&old).unwrap();
        let mut again: SplitConfig = serde_json::from_str(&stored).unwrap();
        assert!(!again.guard_ru());
        assert!(!again.bypass_ru);
        // Новая установка приходит с включённой защитой.
        let mut fresh = SplitConfig::default();
        assert!(fresh.bypass_ru && fresh.ru_apps_direct);
        assert!(fresh.guard_ru());
    }
}

impl SplitConfig {
    /// Включить защиту от утечки IP, если её ещё ни разу не включали. Возвращает,
    /// изменилось ли что-то, — тогда файл стоит перезаписать.
    pub fn guard_ru(&mut self) -> bool {
        if self.ru_guard_applied {
            return false;
        }
        self.bypass_ru = true;
        self.ru_apps_direct = true;
        self.ru_guard_applied = true;
        true
    }

    /// Enabled rules that match by executable name.
    pub fn active_names(&self) -> Vec<String> {
        self.apps
            .iter()
            .filter(|a| a.enabled && a.path.is_empty() && !a.name.is_empty())
            .map(|a| a.name.clone())
            .collect()
    }

    /// Enabled rules that match by full executable path.
    pub fn active_paths(&self) -> Vec<String> {
        self.apps
            .iter()
            .filter(|a| a.enabled && !a.path.is_empty())
            .map(|a| a.path.clone())
            .collect()
    }

    pub fn has_active_apps(&self) -> bool {
        !self.active_names().is_empty() || !self.active_paths().is_empty()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Subscription {
    pub id: String,
    pub name: String,
    pub url: String,
    pub enabled: bool,
    /// RFC3339 timestamp of the last successful refresh.
    pub last_updated: String,
    pub node_count: usize,
    pub last_error: String,

    // ---- plan status, reported by the panel in `subscription-userinfo` ----
    pub upload: u64,
    pub download: u64,
    /// Traffic allowance in bytes; 0 means unlimited.
    pub total: u64,
    /// Unix seconds when the plan lapses; 0 means it never does.
    pub expire: i64,
    /// Refresh cadence the provider suggests, in hours; 0 when not advertised.
    pub update_interval_hours: u32,
    /// True once the panel actually reported a quota, so the UI can tell
    /// "unlimited" apart from "never asked".
    pub has_usage: bool,
    /// Пул FREE (см. free.rs): серверы тянутся из открытых списков, а не по
    /// `url`, и обновляются в начале каждого часа.
    pub free: bool,
}

impl Default for Subscription {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            url: String::new(),
            enabled: true,
            last_updated: String::new(),
            node_count: 0,
            last_error: String::new(),
            upload: 0,
            download: 0,
            total: 0,
            expire: 0,
            update_interval_hours: 0,
            has_usage: false,
            free: false,
        }
    }
}
