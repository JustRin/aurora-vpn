//! Ручка приложения и канал к интерфейсу.
//!
//! Раньше это давал Tauri: команда получала `AppHandle`, доставала из него
//! состояние ядра и слала события в окно. Здесь то же самое — только события
//! едут в событийный цикл Slint, а асинхронное крутится в своей рантайме
//! tokio: у Slint цикл свой и ничего про futures не знает.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};


use crate::api::UpdateProgress;
use crate::core::log::LogLine;
use crate::error::{AppError, Result};
use crate::model::ServerNode;
use crate::settings::Subscription;
use crate::state::{AppState, Status, Traffic};
use crate::AppWindow;

/// Идентификатор приложения — тот же, что стоял в tauri.conf.json. По нему
/// собирается путь к настройкам, поэтому менять его нельзя: пользователь
/// потеряет накопленные серверы.
const IDENTIFIER: &str = "com.aurora.vpn";

/// Версия приложения. Один источник — package.json, оттуда её достаёт build.rs.
pub const VERSION: &str = env!("APP_VERSION");

/// Всё, что ядро сообщает интерфейсу само, без запроса. Раньше эти же семь
/// вещей ехали событиями `app://*` через мост Tauri.
pub enum Event {
    Status(Status),
    Traffic(Traffic),
    Log(LogLine),
    Nodes(Arc<Vec<ServerNode>>),
    Subscriptions(Vec<Subscription>),
    Latency(HashMap<String, Option<u32>>),
    /// Узлы, которые сейчас меряются. Приходит в начале обхода и пустым в
    /// конце; значения по одному подъезжают своим чередом в Latency.
    Measuring(std::collections::HashSet<String>),
    /// Адрес узла → страна.
    Countries(Arc<HashMap<String, crate::core::geoip::Country>>),
    UpdateProgress(UpdateProgress),
    /// Найдено ядро от прошлого сеанса: спросить, снимать ли его.
    Orphan(crate::core::process::Orphan),
}

/// Рантайм для всего асинхронного. Отдельные потоки, потому что главный занят
/// циклом Slint: заблокировать его на сетевом запросе — значит подвесить окно.
static RUNTIME: OnceLock<tokio::runtime::Runtime> = OnceLock::new();

pub fn runtime() -> &'static tokio::runtime::Runtime {
    RUNTIME.get_or_init(|| {
        // Трафик обрабатывает свой рантайм Aura. Подпискам и командам
        // интерфейса не нужен ещё один пул на все логические процессоры.
        let workers = std::thread::available_parallelism().map_or(2, |n| n.get()).clamp(2, 4);
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(workers)
            .enable_all()
            .build()
            .expect("не удалось запустить рантайм tokio")
    })
}

#[derive(Clone)]
pub struct AppHandle {
    state: Arc<AppState>,
    ui: slint::Weak<AppWindow>,
}

impl AppHandle {
    pub fn new(state: Arc<AppState>, ui: slint::Weak<AppWindow>) -> Self {
        Self { state, ui }
    }

    pub fn state(&self) -> &AppState {
        &self.state
    }

    /// Событие в интерфейс. Раскладывает его по глобалам разметки view.rs — уже
    /// в потоке цикла, куда бы ни попал вызов.
    pub fn emit(&self, event: Event) {
        self.with_ui(move |ui| crate::view::apply(ui, event));
    }

    /// Выполнить что-нибудь над окном из чужого потока.
    pub fn with_ui(&self, f: impl FnOnce(&AppWindow) + Send + 'static) {
        let _ = self.ui.upgrade_in_event_loop(move |ui| f(&ui));
    }

    /// Завершить приложение — та же дорога, что у «Выхода» в трее: значок
    /// снимается, туннель опускается, процесс уходит. Зовут отсюда обычно из
    /// задач tokio (обновление, перезапуск с правами), и на цикл интерфейса
    /// эта дорога не опирается.
    pub fn exit(&self) {
        crate::shell::quit(self);
    }
}

/// Папка с данными пользователя. Тот же путь, что давал Tauri
/// (`app_config_dir` = `%APPDATA%\<identifier>`), чтобы приложение подхватило
/// уже накопленные серверы, подписки и настройки, а не начало с чистого листа.
pub fn config_dir() -> Result<PathBuf> {
    #[cfg(windows)]
    let base = std::env::var_os("APPDATA").map(PathBuf::from);
    #[cfg(not(windows))]
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".config")));

    base.map(|dir| dir.join(IDENTIFIER))
        .ok_or_else(|| AppError::msg("не удалось определить папку настроек"))
}

/// Ядро рядом с приложением.
///
/// В собранном виде sing-box лежит рядом с exe без суффикса, в дереве сборки —
/// с целевой тройкой в имени. Проверяются обе раскладки и обе папки: своя и
/// оставшаяся от сборки Tauri, пока та не убрана.
pub fn locate_core() -> Option<PathBuf> {
    locate_binary("sing-box")
}

/// Xray необязателен: без него узлы, которые умеет только он, честно скажут об
/// этом, а всё остальное продолжит работать на sing-box.
pub fn locate_xray() -> Option<PathBuf> {
    locate_binary("xray")
}

/// Драйвер адаптера для встроенного движка. Лежит рядом с exe, а в дереве сборки —
/// там, куда его кладёт `npm run wintun`. Без него движок работает только в режиме
/// системного прокси.
pub fn locate_wintun() -> Option<PathBuf> {
    let beside_exe = std::env::current_exe().ok().and_then(|exe| exe.parent().map(|dir| dir.join("wintun.dll")));
    let in_tree = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../src-tauri/binaries/wintun.dll");
    beside_exe.into_iter().chain(std::iter::once(in_tree)).find(|p| p.is_file())
}

fn locate_binary(stem: &str) -> Option<PathBuf> {
    let exe_name = if cfg!(windows) {
        format!("{stem}.exe")
    } else {
        stem.to_string()
    };
    let triple = env!("TARGET_TRIPLE");
    let suffixed = if cfg!(windows) {
        format!("{stem}-{triple}.exe")
    } else {
        format!("{stem}-{triple}")
    };

    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join(&exe_name));
            candidates.push(dir.join(&suffixed));
        }
    }
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    for dir in [manifest.join("binaries"), manifest.join("../src-tauri/binaries")] {
        candidates.push(dir.join(&suffixed));
        candidates.push(dir.join(&exe_name));
    }

    candidates.into_iter().find(|p| p.is_file())
}
