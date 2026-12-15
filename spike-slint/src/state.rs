use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, AtomicU64};
use std::sync::Arc;

use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};

#[cfg(target_os = "android")]
use crate::core::android::AndroidEngine;
use crate::core::balancer::Brain;
use crate::core::clash::ClashApi;
use crate::core::geoip::{self, Country, CountryMap};
#[cfg(not(target_os = "android"))]
use crate::core::process::{CoreSupervisor, Engine};
use crate::error::Result;
use crate::model::ServerNode;
use crate::settings::{Settings, SplitConfig, Subscription, TunnelMode};
use crate::store::Store;
use crate::sys::elevate;
use crate::warp::WarpAccount;

pub struct Paths {
    /// User documents: servers, settings, split rules.
    pub config_dir: PathBuf,
    /// Working directory handed to the core: rule-set cache and fake-ip database.
    pub work_dir: PathBuf,
    pub config_file: PathBuf,
    #[cfg_attr(target_os = "android", allow(dead_code))]
    pub xray_config: PathBuf,
    pub cache_file: PathBuf,
    pub pid_file: PathBuf,
    /// In-process libbox has no stdout to capture; it writes here instead.
    #[cfg_attr(not(target_os = "android"), allow(dead_code))]
    pub log_file: PathBuf,
    /// Cached geo rule-sets, downloaded by us rather than by the core.
    pub rule_set_dir: PathBuf,
}

impl Paths {
    pub fn new(config_dir: PathBuf) -> Self {
        let work_dir = config_dir.join("core");
        Self {
            config_file: work_dir.join("config.json"),
            xray_config: work_dir.join("xray.json"),
            cache_file: work_dir.join("cache.db"),
            pid_file: work_dir.join("core.pid"),
            log_file: work_dir.join("core.log"),
            rule_set_dir: work_dir.join("rulesets"),
            work_dir,
            config_dir,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub enum ConnState {
    #[default]
    Disconnected,
    Connecting,
    Connected,
    Error,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Status {
    pub state: ConnState,
    pub message: String,
    /// Unix milliseconds of the moment the tunnel came up, for the uptime clock.
    pub since_ms: Option<i64>,
    pub mode: String,
    pub tunnel_mode: TunnelMode,
    /// Сервер, выбранный пользователем: у балансировщика — основной.
    pub active_id: String,
    /// Узел, через который трафик идёт прямо сейчас. Совпадает с `active_id`,
    /// пока балансировщик не увёл трафик на другой; пуст без подключения.
    pub routed_id: String,
    /// Связь через текущий сервер — то, что интерфейс показывает поверх
    /// «туннель поднят»: поднятый туннель ещё не подключение.
    pub link: Link,
    pub elevated: bool,
    pub system_proxy: bool,
}

/// Что известно о сервере, через который идёт трафик. Проверяет сторож
/// балансировщика (core/balancer.rs); «Подключено» на экране — только `Up`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub enum Link {
    /// Туннель только что поднят, первая проверка ещё не прошла.
    #[default]
    Connecting,
    /// Сервер сменили — руками или балансировщиком, — новый ещё не проверен.
    Switching,
    /// Последняя проверка прошла.
    Up,
    /// Две осечки подряд: трафик через сервер не идёт.
    Down,
}

impl Default for Status {
    fn default() -> Self {
        Self {
            state: ConnState::Disconnected,
            message: String::new(),
            since_ms: None,
            mode: "Rule".into(),
            tunnel_mode: TunnelMode::default(),
            active_id: String::new(),
            routed_id: String::new(),
            link: Link::Connecting,
            elevated: false,
            system_proxy: false,
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct Traffic {
    pub upload: u64,
    pub download: u64,
    pub up_speed: u64,
    pub down_speed: u64,
    pub connections: usize,
}

/// Small companion document for things the UI remembers but that are not
/// settings proper.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct UiState {
    pub active_id: String,
}

pub struct AppState {
    pub paths: Paths,
    pub store: Store,
    /// Bearer token for the core's control API, regenerated on every launch so a
    /// stale value can never be replayed against a new core.
    pub secret: String,

    pub settings: RwLock<Settings>,
    // Интерфейс и фоновые задачи читают один снимок. Менять через edit_nodes().
    pub nodes: RwLock<Arc<Vec<ServerNode>>>,
    pub subs: RwLock<Vec<Subscription>>,
    pub split: RwLock<SplitConfig>,
    pub active_id: RwLock<String>,
    /// Аккаунт Cloudflare WARP — один на установку: и самостоятельный узел, и
    /// слой поверх прокси берут его же, потому что живую сессию Cloudflare
    /// держит ровно одну на ключ. Пустой, пока WARP ни разу не включали.
    pub warp: RwLock<WarpAccount>,

    /// node id → last measured latency; `None` means "probed and unreachable".
    pub latency: RwLock<HashMap<String, Option<u32>>>,
    /// Адрес узла → страна (из офлайн-базы DB-IP, кэшируется на диске).
    pub countries: RwLock<Arc<CountryMap>>,
    /// node id → outbound tag of the currently running core.
    pub tags: RwLock<HashMap<String, String>>,
    /// Теги узлов, которые балансировщик вправе мерить и выбирать — состав
    /// auto-группы запущенного конфига, в порядке списка.
    pub candidates: RwLock<Vec<String>>,
    /// Автомат выбора сервера текущего подключения: под балансировщиком
    /// решает, куда идёт трафик, «вручную» только сторожит текущий узел.
    pub balancer: Mutex<Option<Brain>>,
    /// Будильник поводыря автомата: смена сервера или стратегии не должна ждать
    /// конца его паузы — проверка нового узла нужна сразу.
    pub balancer_wake: tokio::sync::Notify,

    /// node id → the `encryption` value its server was probed to reject.
    /// While the node's link still carries that exact value, the node is
    /// demoted to the sing-box engine with the layer dropped; once the link
    /// changes, the entry goes stale and the node is probed again.
    pub engine_overrides: RwLock<HashMap<String, String>>,
    /// node id → loopback SOCKS port of the running Xray engine, kept for the
    /// post-connect probe that verifies those nodes actually carry traffic.
    pub xray_ports: RwLock<HashMap<String, u16>>,
    /// Nodes Xray refused on this start. They stay out of the sing-box document
    /// too: there it could only render them without their transport.
    pub xray_rejected: RwLock<HashSet<String>>,

    #[cfg(not(target_os = "android"))]
    pub core: Mutex<CoreSupervisor>,
    /// On Android sing-box runs in-process (libbox) inside the VpnService;
    /// the driver mirrors the supervisor's surface so callers cannot tell.
    #[cfg(target_os = "android")]
    pub core: Mutex<AndroidEngine>,
    /// Secondary engine, present only when the Xray binary was found. Nodes that
    /// sing-box cannot speak are dialled through it.
    #[cfg(not(target_os = "android"))]
    pub xray: Mutex<Option<CoreSupervisor>>,
    pub clash: RwLock<Option<ClashApi>>,
    /// Замерочный вход запущенного sing-box (core/probe.rs); у Aura его нет.
    pub probe: RwLock<Option<crate::core::probe::ProbeAccess>>,
    pub status: RwLock<Status>,
    pub traffic: RwLock<Traffic>,
    pub stats: Arc<crate::stats::StatsRecorder>,

    /// Incremented on every connect. Background pollers carry the value they
    /// started with and stop as soon as it no longer matches, so a fast
    /// disconnect/reconnect cannot leave two of them reporting at once.
    pub session: AtomicU64,

    /// Аварийные завершения ядра подряд, каждое — раньше 30 секунд аптайма.
    /// Прожил дольше — счётчик обнуляется (это делает поллер трафика). По
    /// порогу автоперезапуск прекращается: ядро, падающее прямо на старте,
    /// перезапуском не лечится, и крутить бут-луп незачем.
    pub fast_crashes: AtomicU32,
}

impl AppState {
    pub fn new(
        config_dir: PathBuf,
        #[cfg(target_os = "android")] app: tauri::AppHandle,
        #[cfg(not(target_os = "android"))] core_exe: PathBuf,
        #[cfg(not(target_os = "android"))] xray_exe: Option<PathBuf>,
    ) -> Result<Self> {
        let paths = Paths::new(config_dir);
        std::fs::create_dir_all(&paths.work_dir)?;

        let store = Store::new(paths.config_dir.clone())?;
        let mut settings: Settings = store.load("settings");
        // Прежний тумблер «выбирать самый быстрый» переезжает в стратегию — и
        // сразу на диск, чтобы не переезжать заново при каждом запуске.
        if settings.migrate() {
            let _ = store.save("settings", &settings);
        }
        let mut nodes: Vec<ServerNode> = store.load("servers");
        nodes.shrink_to_fit();
        // Починка на входе: id должен быть у каждой строки свой. Прежние
        // обновления подписок раздавали один id всем узлам с общим отпечатком
        // (у панелей это десяток строк на одном адресе), а по id адресуются и
        // выбор сервера, и задержка, и удаление.
        {
            let has_dups = {
                let mut seen = std::collections::HashSet::with_capacity(nodes.len());
                nodes.iter().any(|n| !seen.insert(n.id.as_str()))
            };
            if has_dups {
                let mut seen = std::collections::HashSet::with_capacity(nodes.len());
                for node in &mut nodes {
                    if !seen.insert(node.id.clone()) {
                        node.id = uuid::Uuid::new_v4().to_string();
                        seen.insert(node.id.clone());
                    }
                }
                // Сразу на диск: иначе каждый запуск раздавал бы дубликатам новые
                // случайные id, и выбранный сервер переезжал бы вместе с ними.
                let _ = store.save_compact("servers", &nodes);
            }
        }
        let subs: Vec<Subscription> = store.load("subscriptions");
        let mut split = crate::core::rules::normalize_split(store.load("split"));
        // «Россия напрямую» включается у всех один раз: с ней российские
        // приложения не видят IP сервера и не сдают его в блокировку.
        if split.guard_ru() {
            let _ = store.save("split", &split);
        }
        let ui: UiState = store.load("ui");
        let warp: WarpAccount = store.load("warp");
        let engine_overrides: HashMap<String, String> = store.load("engines");
        let raw_countries: HashMap<String, Country> = store.load("countries");
        let valid_addrs: HashSet<&str> = nodes.iter().map(|n| n.address.as_str()).collect();
        let raw_len = raw_countries.len();
        let mut countries: CountryMap = raw_countries
            .into_iter()
            .filter(|(addr, _)| valid_addrs.contains(addr.as_str()))
            .map(|(addr, country)| (addr, geoip::intern_country(country)))
            .collect();
        countries.shrink_to_fit();
        if countries.len() < raw_len {
            let _ = store.save_compact("countries", &countries);
        }

        // Ядро, пережившее прошлый сеанс, здесь больше не снимается молча:
        // оно держит и файл кэша, и виртуальный адаптер, и через него всё ещё
        // идёт трафик — такое закрывают с ведома пользователя. Ищет и
        // спрашивает `api::connect`, когда окно уже есть; здесь остаётся лишь
        // подчистить запись, если ядра за ней уже нет.
        //
        // Аварийный выход в режиме системного прокси, наоборот, чинится сразу:
        // система указывает на несуществующий порт, и спрашивать тут не о чем.
        #[cfg(not(target_os = "android"))]
        {
            crate::core::process::forget_dead_pid(&paths.pid_file, &core_exe);
            crate::sys::sysproxy::init(paths.config_dir.join("sysproxy-backup.json"));
            crate::sys::sysproxy::restore_after_crash(settings.mixed_port);
        }

        let status = Status {
            tunnel_mode: settings.tunnel_mode,
            active_id: ui.active_id.clone(),
            elevated: elevate::is_elevated(),
            // Means "this app turned the system proxy on", not "a proxy is set".
            // Seeding it from the OS would make the first teardown clobber a
            // proxy the user configured themselves.
            system_proxy: false,
            ..Default::default()
        };

        let stats = Arc::new(crate::stats::StatsRecorder::new(
            paths.config_dir.join("stats"),
            settings.stats_retention_days,
        ));

        Ok(Self {
            #[cfg(not(target_os = "android"))]
            core: Mutex::new(CoreSupervisor::new(
                Engine::SingBox,
                core_exe,
                paths.work_dir.clone(),
            )),
            #[cfg(target_os = "android")]
            core: Mutex::new(AndroidEngine::new(app, paths.log_file.clone())),
            #[cfg(not(target_os = "android"))]
            xray: Mutex::new(xray_exe.map(|exe| {
                CoreSupervisor::new(Engine::Xray, exe, paths.work_dir.clone())
            })),
            paths,
            store,
            secret: uuid::Uuid::new_v4().to_string(),
            settings: RwLock::new(settings),
            nodes: RwLock::new(Arc::new(nodes)),
            subs: RwLock::new(subs),
            split: RwLock::new(split),
            active_id: RwLock::new(ui.active_id),
            warp: RwLock::new(warp),
            latency: RwLock::new(HashMap::new()),
            countries: RwLock::new(Arc::new(countries)),
            tags: RwLock::new(HashMap::new()),
            candidates: RwLock::new(Vec::new()),
            balancer: Mutex::new(None),
            balancer_wake: tokio::sync::Notify::new(),
            engine_overrides: RwLock::new(engine_overrides),
            xray_ports: RwLock::new(HashMap::new()),
            xray_rejected: RwLock::new(HashSet::new()),
            clash: RwLock::new(None),
            probe: RwLock::new(None),
            status: RwLock::new(status),
            traffic: RwLock::new(Traffic::default()),
            stats,
            session: AtomicU64::new(0),
            fast_crashes: AtomicU32::new(0),
        })
    }

    /// Привести супервизор к ядру из настроек. `true` — выбран Aura, но для TUN нет
    /// wintun.dll, и работать будет sing-box.
    #[cfg(not(target_os = "android"))]
    pub fn sync_core_engine(&self) -> bool {
        use crate::settings::CoreEngine;
        let (wanted, tun) = {
            let settings = self.settings.read();
            (settings.core_engine, settings.tunnel_mode == TunnelMode::Tun)
        };
        // Veil знает только Aura: выбранный Veil-сервер включает его на это
        // подключение, какой бы движок ни стоял в настройках.
        let veil = {
            let active = self.resolve_active_id();
            self.nodes.read().iter().any(|n| n.id == active && n.needs_aura())
        };
        let want_aura = wanted == CoreEngine::Aura || veil;
        let wintun = crate::app::locate_wintun();
        let fallback = want_aura && tun && wintun.is_none();
        let engine = if want_aura && !fallback { Engine::Aura } else { Engine::SingBox };
        self.core.lock().use_engine(engine, wintun);
        fallback
    }

    pub fn save_settings(&self) -> Result<()> {
        self.store.save("settings", &*self.settings.read())
    }

    /// Копия нужна только при правке списка, пока читатели держат старую версию.
    pub fn edit_nodes(&self) -> parking_lot::MappedRwLockWriteGuard<'_, Vec<ServerNode>> {
        parking_lot::RwLockWriteGuard::map(self.nodes.write(), Arc::make_mut)
    }

    pub fn save_nodes(&self) -> Result<()> {
        self.store.save_compact("servers", &*self.nodes.read())
    }

    pub fn save_subs(&self) -> Result<()> {
        self.store.save("subscriptions", &*self.subs.read())
    }

    pub fn save_split(&self) -> Result<()> {
        self.store.save("split", &*self.split.read())
    }

    pub fn save_warp(&self) -> Result<()> {
        self.store.save("warp", &*self.warp.read())
    }

    pub fn save_ui(&self) -> Result<()> {
        self.store.save(
            "ui",
            &UiState {
                active_id: self.active_id.read().clone(),
            },
        )
    }

    /// The node the tunnel should use: the pinned one, or the first available
    /// when the pin points at something that no longer exists.
    pub fn resolve_active_id(&self) -> String {
        let nodes = self.nodes.read();
        let current = self.active_id.read().clone();
        if nodes.iter().any(|n| n.id == current) {
            return current;
        }
        nodes.first().map(|n| n.id.clone()).unwrap_or_default()
    }
}
