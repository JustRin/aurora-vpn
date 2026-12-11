//! Every operation the UI can trigger.
//!
//! Guards from `parking_lot` are deliberately scoped inside blocks: an async
//! command that held one across `.await` would not be `Send`, and would also
//! stall the core supervisor for the duration of a network round-trip.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use tauri::{AppHandle, Emitter, Manager};
use tauri_plugin_opener::OpenerExt;

use crate::core::balancer::{self, Brain, Reason, Step};
use crate::core::clash::ClashApi;
use crate::core::config::{self, BuildInput, TAG_PROXY};
use crate::core::geoip::{self, Country};
use crate::core::log::LogLine;
use crate::core::ruleset;
#[cfg(not(target_os = "android"))]
use crate::core::xray;
use crate::error::{AppError, Result};
use crate::free;
use crate::link;
use crate::model::{Protocol, ServerNode};
use crate::qr;
#[cfg(target_os = "android")]
use crate::settings::CoreEngine;
use crate::settings::{Balancer, Settings, SplitConfig, Subscription, TunnelMode};
use crate::state::{AppState, ConnState, Link, Status, Traffic};
use crate::sys::autostart::{self, AutostartMode};
use crate::sys::{elevate, procs, sysproxy};
use crate::warp::{self, WarpAccount};

pub const EVT_STATUS: &str = "app://status";
pub const EVT_TRAFFIC: &str = "app://traffic";
pub const EVT_LOG: &str = "app://log";
pub const EVT_NODES: &str = "app://nodes";
pub const EVT_SUBS: &str = "app://subscriptions";
pub const EVT_LATENCY: &str = "app://latency";
pub const EVT_COUNTRIES: &str = "app://countries";
pub const EVT_UPDATE_PROGRESS: &str = "app://update-progress";

// ---------------------------------------------------------------- payloads

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Snapshot {
    settings: Settings,
    nodes: Vec<ServerNode>,
    subscriptions: Vec<Subscription>,
    split: SplitConfig,
    status: Status,
    traffic: Traffic,
    latency: HashMap<String, Option<u32>>,
    countries: HashMap<String, Country>,
    active_id: String,
    core_version: String,
    /// Read back from the OS, not from settings — the user may have removed the
    /// registry value or the scheduled task behind our back.
    autostart: AutostartMode,
    /// How to start the app as root where the app cannot do it itself (Linux,
    /// macOS); `None` where elevation is automatic or meaningless.
    root_command: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportReport {
    pub added: usize,
    pub skipped: usize,
    /// `(source line, reason)` pairs so the user can see *why* a node was dropped.
    pub errors: Vec<(String, String)>,
}

// ---------------------------------------------------------------- helpers

pub fn emit_status(app: &AppHandle) {
    let state = app.state::<AppState>();
    let status = state.status.read().clone();
    // Виджеты и плитка показывают имя сервера и жива ли связь — это знает
    // только Rust, и узнаёт он об этом здесь.
    #[cfg(target_os = "android")]
    {
        let id = if status.routed_id.is_empty() {
            &status.active_id
        } else {
            &status.routed_id
        };
        let name = state
            .nodes
            .read()
            .iter()
            .find(|n| &n.id == id)
            .map(|n| n.name.clone())
            .unwrap_or_default();
        crate::core::android::sync_status(app, &status, name);
    }
    let _ = app.emit(EVT_STATUS, status);
}

fn update_status<T>(app: &AppHandle, mutate: impl FnOnce(&mut Status) -> T) -> T {
    let state = app.state::<AppState>();
    let mut status = state.status.write();
    #[cfg(target_os = "macos")]
    let previous = (status.state, status.link);
    let result = mutate(&mut status);
    #[cfg(target_os = "macos")]
    let notice = crate::sys::notify::transition(previous, &status);
    drop(status);
    #[cfg(target_os = "macos")]
    if let Some(notice) = notice {
        crate::sys::notify::show(app, notice);
    }
    result
}

fn set_status(app: &AppHandle, mutate: impl FnOnce(&mut Status)) {
    update_status(app, mutate);
    emit_status(app);
}

/// Whether TUN mode can start right now — the app is elevated, or the core
/// binary is (macOS). Re-read on every snapshot rather than cached: the
/// binary's rights change under the app's feet on grant, update and reinstall.
fn tun_allowed(state: &AppState) -> bool {
    #[cfg(not(target_os = "android"))]
    {
        let core = state.core.lock();
        #[cfg(target_os = "macos")]
        {
            elevate::tun_allowed(core.exe())
                || core.aura_exe().is_some_and(elevate::core_has_root)
        }
        #[cfg(not(target_os = "macos"))]
        {
            elevate::tun_allowed(core.exe())
        }
    }
    #[cfg(target_os = "android")]
    {
        let _ = state;
        elevate::is_elevated()
    }
}

/// Запущен ли (или выбран на это подключение) наш движок Aura.
fn core_runs_aura(state: &AppState) -> bool {
    #[cfg(not(target_os = "android"))]
    {
        state.core.lock().engine() == crate::core::process::Engine::Aura
    }
    #[cfg(target_os = "android")]
    {
        state.core.lock().engine() == CoreEngine::Aura
    }
}

/// Поставить в супервизор ядро из настроек и сообщить в журнал, если пришлось
/// откатиться на sing-box.
fn choose_core_engine(app: &AppHandle) {
    let state = app.state::<AppState>();
    if let Some(reason) = state.sync_core_engine() {
        log_line(app, "warn", reason);
    }
}

/// Aura — ядро по умолчанию, но часть протоколов он пока не везёт (WireGuard/WARP,
/// TUIC, транспорты gRPC и HTTP, мультиплекс). Если выбранный узел или слой WARP
/// попал в заглушки, на это подключение переключаемся на sing-box; настройка
/// пользователя при этом не меняется.
fn fall_back_from_aura(app: &AppHandle) -> bool {
    let state = app.state::<AppState>();
    if !core_runs_aura(&state) {
        return false;
    }
    let active = state.resolve_active_id();
    // Veil без Aura работает только через сайдкар, но на Aura он нативен.
    if state.nodes.read().iter().any(|n| n.id == active && n.needs_aura()) {
        return false;
    }
    let Ok(skipped) = aura_engine::check_outbounds(&state.paths.config_file) else {
        return false;
    };
    let active_tag = state.tags.read().get(&active).cloned();
    let Some((tag, reason)) = skipped
        .iter()
        .find(|(tag, _)| Some(tag) == active_tag.as_ref() || tag == config::TAG_WARP)
    else {
        return false;
    };
    #[cfg(not(target_os = "android"))]
    state
        .core
        .lock()
        .use_engine(crate::core::process::Engine::SingBox, crate::locate_wintun());
    #[cfg(target_os = "android")]
    state.core.lock().use_engine(CoreEngine::SingBox);
    log_line(
        app,
        "warn",
        format!("«{tag}»: {reason} — это подключение идёт через sing-box"),
    );
    true
}

fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

/// The core logs why it is unhappy before it exits; surface that instead of a
/// generic failure the user cannot act on.
///
/// Хроника отдельных соединений (`is_connection_churn`) пропускается: ядро
/// пишет её как ERROR, но оборванный вкладкой запрос — не причина сбоя, и
/// показанная в тосте такая строка только уводит от настоящей.
fn core_error_line(app: &AppHandle) -> Option<String> {
    core_failure_since(app, 0).map(|detail| failure_detail(&detail))
}

fn core_failure_since(app: &AppHandle, log_seq: u64) -> Option<String> {
    let state = app.state::<AppState>();
    let core = state.core.lock();
    let logs = core.logs.lock();
    logs.failure_since(log_seq)
}

fn failure_detail(detail: &str) -> String {
    match crate::core::log::explain(detail) {
        Some(hint) => format!("{hint}\n{detail}"),
        None => detail.to_owned(),
    }
}

/// Дождаться панель управления, глядя на само ядро, а не только на часы.
///
/// Панель поднимается последней — после TUN-адаптера и маршрутов, чья первая
/// установка на Windows легко переживает жёсткие 12 секунд (драйвер wintun,
/// антивирусные фильтры). Прежний таймаут в этот момент убивал здоровое ядро —
/// уже принимавшее соединения — и показывал вместо причины последнюю ERROR-
/// строку журнала: случайный сетевой мусор. Поэтому пока процесс жив, ждём
/// дольше; а мёртвый — наоборот, не заставляет высиживать таймаут до конца.
async fn await_control_plane(
    app: &AppHandle,
    api: &ClashApi,
    log_seq: u64,
) -> std::result::Result<String, String> {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if let Ok(version) = api.version().await {
            return Ok(version);
        }
        let alive = {
            let state = app.state::<AppState>();
            let mut core = state.core.lock();
            core.is_running()
        };
        if !alive {
            // The process can exit before the pipe reader delivers its last line.
            tokio::time::sleep(Duration::from_millis(150)).await;
            return Err(core_failure_since(app, log_seq).unwrap_or_else(|| {
                "ядро неожиданно завершилось при запуске — подробности в журнале".into()
            }));
        }
        if Instant::now() >= deadline {
            // Слой WARP — единственное, что умеет задержать сам старт: узел
            // выходит на связь лениво, а endpoint поднимает туннель ещё во
            // время загрузки, и через `detour` это значит дозвон до сервера.
            // До недоступного сервера дозвон высиживает свой таймаут (15 с на
            // Windows, дольше на Linux), и без этой подсказки причиной выглядит
            // ядро, а не мёртвый сервер под слоем.
            let layered = app.state::<AppState>().settings.read().warp_over_proxy;
            return Err(if layered {
                "ядро запущено, но панель управления не ответила за 30 с. Включена \
                 дополнительная защита через WARP: её туннель поднимается через выбранный \
                 сервер, и недоступный сервер задерживает запуск. Проверьте сервер или \
                 выключите WARP"
                    .into()
            } else {
                "ядро запущено, но панель управления не ответила за 30 с — подробности в журнале"
                    .to_string()
            });
        }
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
}

/// The node list with the runtime engine decisions applied.
///
/// A node whose VLESS Encryption the server was probed to reject is carried by
/// sing-box with the layer dropped — classic VLESS is what that server speaks.
/// The demotion is keyed to the exact `encryption` value that failed, so a
/// refreshed link with a new value goes back to Xray and is probed again.
fn effective_nodes(state: &AppState) -> Vec<ServerNode> {
    let overrides = state.engine_overrides.read();
    state
        .nodes
        .read()
        .iter()
        .cloned()
        .map(|mut node| {
            if overrides.get(&node.id) == Some(&node.encryption) {
                node.encryption = "none".into();
            }
            node
        })
        .collect()
}

/// Whether the core is the sing-box-lx build, the one that reads AmneziaWG.
///
/// Asked only when an AmneziaWG node exists, since on the desktop it costs a
/// run of the binary.
fn core_runs_awg(state: &AppState) -> bool {
    let version = state.core.lock().version().unwrap_or_default();
    version.contains("-lx")
}

#[cfg(not(target_os = "android"))]
const AWG_CORE_MISSING: &str = "серверам AmneziaWG нужно ядро sing-box-lx — \
     стандартный sing-box их не принимает";
#[cfg(target_os = "android")]
const AWG_CORE_MISSING: &str = "AmneziaWG на Android пока не поддерживается";

/// [`effective_nodes`], minus what the running core cannot carry.
///
/// Upstream sing-box — and Android's libbox — refuses AmneziaWG fields along
/// with the whole document, so on such a core those nodes stay out and every
/// other server still connects. Only a list of nothing else is an error.
fn nodes_for_core(state: &AppState) -> Result<Vec<ServerNode>> {
    let mut nodes = effective_nodes(state);
    {
        let rejected = state.xray_rejected.read();
        nodes.retain(|n| !rejected.contains(&n.id));
    }
    if nodes.iter().any(ServerNode::needs_awg_core) && !core_runs_awg(state) {
        nodes.retain(|n| !n.needs_awg_core());
        if nodes.is_empty() {
            return Err(AppError::msg(AWG_CORE_MISSING));
        }
    }
    // Узлы Veil везёт встроенный движок (core/veil.rs); без его порта
    // config.rs их в документ sing-box не пустит.
    Ok(nodes)
}

/// Say which AmneziaWG nodes [`nodes_for_core`] is about to leave out.
fn warn_about_awg_core(app: &AppHandle) {
    let state = app.state::<AppState>();
    let names: Vec<String> = state
        .nodes
        .read()
        .iter()
        .filter(|n| n.needs_awg_core())
        .map(|n| format!("«{}»", n.name))
        .collect();
    if !names.is_empty() && !core_runs_awg(&state) {
        log_line(
            app,
            "warn",
            format!("пропущены узлы {}: {AWG_CORE_MISSING}", names.join(", ")),
        );
    }
}

/// No Xray on Android: nodes that need it are carried by sing-box with the
/// extra layer dropped (`can_fall_back_to_singbox`), the rest fail with a
/// readable log line. The second engine here is aura-engine for Veil nodes;
/// its ports go into the document but not into `xray_ports`, whose probe
/// knocks without the password those listeners require.
#[cfg(target_os = "android")]
fn start_xray_if_needed(app: &AppHandle) -> Result<HashMap<String, u16>> {
    let state = app.state::<AppState>();
    // Когда основным ядром идёт Aura, Veil и XHTTP/MASQUE/VLESS-Enc встроены
    // в него нативно — отдельный сайдкар `core/veil.rs` не нужен.
    if core_runs_aura(&state) {
        crate::core::veil::stop(app);
        return Ok(HashMap::new());
    }
    let nodes = effective_nodes(&state);
    crate::core::veil::start(app, &nodes)
}

/// The second engines of a desktop run: Xray for the nodes only it speaks and
/// aura-engine for Veil. When Aura itself is the primary core, it speaks XHTTP,
/// VLESS Encryption, MASQUE and Veil natively so neither sidecar is needed.
#[cfg(not(target_os = "android"))]
fn start_xray_if_needed(app: &AppHandle) -> Result<HashMap<String, u16>> {
    let state = app.state::<AppState>();
    if core_runs_aura(&state) {
        if let Some(engine) = state.xray.lock().as_mut() {
            engine.stop();
        }
        state.xray_ports.write().clear();
        state.xray_rejected.write().clear();
        crate::core::veil::stop(app);
        return Ok(HashMap::new());
    }
    let mut ports = start_xray(app)?;
    let nodes = effective_nodes(&state);
    ports.extend(crate::core::veil::start(app, &nodes)?);
    Ok(ports)
}

/// Start the Xray engine if any node needs it, and report the loopback ports it
/// listens on. Returns an empty map when sing-box can handle everything.
#[cfg(not(target_os = "android"))]
fn start_xray(app: &AppHandle) -> Result<HashMap<String, u16>> {
    let (mut nodes, log_level) = {
        let state = app.state::<AppState>();
        let mut nodes = effective_nodes(&state);
        let settings = state.settings.read();
        // В ручном режиме (без автобалансировщика) поднимаем Xray только для
        // выбранного узла, а не для сотен неиспользуемых серверов из списка.
        if settings.balancer == Balancer::Manual {
            let active = state.resolve_active_id();
            nodes.retain(|n| n.id == active);
        }
        let level = settings.log_level.clone();
        (nodes, level)
    };

    let state = app.state::<AppState>();
    state.xray_rejected.write().clear();
    let config_path = state.paths.xray_config.clone();

    // A node Xray refuses must not take the others down with it: it stays out
    // of this run and the rest go ahead. Only the server the user picked is an
    // error, since connecting through another one instead would be a lie.
    let built = loop {
        let Some(built) =
            xray::build(&nodes, xray::DEFAULT_BASE_PORT, xray::log_level(&log_level))?
        else {
            if let Some(engine) = state.xray.lock().as_mut() {
                engine.stop();
            }
            state.xray_ports.write().clear();
            return Ok(HashMap::new());
        };
        std::fs::write(&config_path, serde_json::to_vec_pretty(&built.json)?)?;

        let checked = state
            .xray
            .lock()
            .as_ref()
            .ok_or_else(|| {
                AppError::msg(
                    "часть серверов требует движка Xray, но его бинарник не найден — \
                     выполните npm run fetch-core или переустановите приложение",
                )
            })?
            .check_config(&config_path);
        let Err(error) = checked else { break built };

        let message = error.to_string();
        let Some(id) = built.rejected_node(&message).map(str::to_owned) else {
            return Err(error);
        };
        if *state.active_id.read() == id {
            return Err(error);
        }
        let name = nodes.iter().find(|n| n.id == id).map(|n| n.name.clone());
        log_line(
            app,
            "warn",
            format!(
                "сервер «{}» пропущен: {}",
                name.unwrap_or_default(),
                message.rsplit(" > ").next().unwrap_or(&message)
            ),
        );
        nodes.retain(|n| n.id != id);
        state.xray_rejected.write().insert(id);
    };

    let mut guard = state.xray.lock();
    let engine = guard
        .as_mut()
        .expect("the engine was there to check the document");

    engine.stop();
    let log_app = app.clone();
    engine.start(&config_path, move |line: LogLine| {
        // Tag the source: two engines share one log view.
        let _ = log_app.emit(
            EVT_LOG,
            LogLine {
                text: format!("xray: {}", line.text),
                ..line
            },
        );
    })?;

    *state.xray_ports.write() = built.ports.clone();
    Ok(built.ports)
}

/// Geo sets already on disk, without touching the network.
fn cached_rule_sets(dir: &std::path::Path, split: &SplitConfig) -> HashSet<String> {
    required_rule_sets(split)
        .into_iter()
        .filter(|spec| ruleset::path_for(dir, &spec.tag).is_file())
        .map(|spec| spec.tag)
        .collect()
}

/// The node describing the WARP layer, when it is switched on and there is an
/// account to build it from.
///
/// The layer and the standalone WARP node share one account on purpose:
/// Cloudflare keeps a single live session per key, so a second registration
/// would only give the two tunnels something to fight over.
fn warp_chain_node(state: &AppState) -> Option<ServerNode> {
    if !state.settings.read().warp_over_proxy {
        return None;
    }
    let account = state.warp.read().clone();
    account
        .is_usable()
        .then(|| account.to_node(String::new(), "WARP".into()))
}

/// Which geo sets the current rules ask for.
fn required_rule_sets(split: &SplitConfig) -> Vec<ruleset::Spec> {
    let mut tags: Vec<&str> = Vec::new();
    if split.block_ads {
        tags.push("geosite-ads");
    }
    if split.bypass_ru {
        tags.extend(["geosite-ru", "geoip-ru"]);
    }
    if split.bypass_cn {
        tags.extend(["geosite-cn", "geoip-cn"]);
    }
    tags.into_iter().filter_map(ruleset::spec).collect()
}

/// Render the current model into a sing-box document with the given control
/// secret. `build_and_write` uses this process's own secret; the adoption of a
/// tunnel started without the app compares against the secret already in the
/// running document.
fn build_document(
    state: &AppState,
    clash_secret: &str,
    xray_ports: &HashMap<String, u16>,
    rule_sets: &HashSet<String>,
) -> Result<config::BuiltConfig> {
    let nodes = nodes_for_core(state)?;
    let settings = state.settings.read().clone();
    let split = state.split.read().clone();
    let active_id = state.resolve_active_id();
    #[cfg(not(target_os = "android"))]
    let xray_exe = state.xray.lock().as_ref().map(|e| e.exe().to_path_buf());
    #[cfg(target_os = "android")]
    let xray_exe: Option<std::path::PathBuf> = None;
    let warp_chain = warp_chain_node(state);

    let aura_native = core_runs_aura(state);
    config::build_for(
        &BuildInput {
            nodes: &nodes,
            active_id: &active_id,
            settings: &settings,
            split: &split,
            clash_secret,
            cache_path: &state.paths.cache_file,
            xray_ports,
            xray_exe: xray_exe.as_deref(),
            rule_sets,
            rule_set_dir: &state.paths.rule_set_dir,
            warp_chain: warp_chain.as_ref(),
            #[cfg(target_os = "android")]
            log_file: &state.paths.log_file,
        },
        aura_native,
    )
}

/// Render the current model into a sing-box document and remember the tag map.
fn build_and_write(
    state: &AppState,
    xray_ports: &HashMap<String, u16>,
    rule_sets: &HashSet<String>,
) -> Result<Value> {
    let built = build_document(state, &state.secret, xray_ports, rule_sets)?;

    *state.tags.write() = built.tags.iter().cloned().collect();
    *state.candidates.write() = built.candidates.clone();

    std::fs::create_dir_all(&state.paths.work_dir)?;
    std::fs::write(
        &state.paths.config_file,
        serde_json::to_vec_pretty(&built.json)?,
    )?;
    Ok(built.json)
}

/// Аптайм, после которого аварийное завершение ядра не считается бут-лупом.
const FAST_CRASH_WINDOW_MS: i64 = 30_000;
/// Сколько аварий подряд раньше этого окна терпим, прежде чем сдаться.
const FAST_CRASH_LIMIT: u32 = 3;

/// Ядро умерло само — не по нашей команде.
///
/// Так падает sing-box: у него есть паники, убивающие весь процесс (например,
/// типизированный nil в vmess+ws при плановом urltest-обходе узлов — апстримный
/// баг, живой и в 1.14). Ронять из-за этого туннель до ручного клика нельзя —
/// перезапускаемся сами. Но ядро, умирающее моложе 30 секунд, перезапуском не
/// лечится (битый конфиг, занятый порт): после трёх таких подряд остановка с
/// честным сообщением.
async fn handle_core_death(app: &AppHandle, session: u64, uptime_ms: Option<i64>) {
    // На Android ядро в процессе не падает само — его останавливают: пользователь
    // из уведомления, виджета или шторки, либо система, отдав VPN другому
    // клиенту. Ни то ни другое перезапуском не лечится — это чистое отключение.
    #[cfg(target_os = "android")]
    {
        let reason = {
            let state = app.state::<AppState>();
            let core = state.core.lock();
            core.status().map(|s| s.stop_reason).unwrap_or_default()
        };
        match reason.as_str() {
            "user" => {
                shutdown(app, "");
                return;
            }
            "revoked" => {
                shutdown(app, REVOKED_MESSAGE);
                return;
            }
            _ => {}
        }
    }

    let detail = core_error_line(app)
        .unwrap_or_else(|| "ядро неожиданно завершилось — подробности в журнале".into());

    let fast = uptime_ms.map(|u| u < FAST_CRASH_WINDOW_MS).unwrap_or(true);
    let strikes = {
        let state = app.state::<AppState>();
        if state.session.load(Ordering::SeqCst) != session {
            // Пока констатировали смерть, пользователь уже переподключился
            // или отключился сам — не мешаем.
            return;
        }
        if fast {
            state.fast_crashes.fetch_add(1, Ordering::SeqCst) + 1
        } else {
            // Дожил до зрелости — серия аварийных стартов прервана.
            state.fast_crashes.store(0, Ordering::SeqCst);
            0
        }
    };

    if fast && strikes >= FAST_CRASH_LIMIT {
        shutdown(
            app,
            &format!("ядро падает сразу после запуска, автоперезапуск остановлен: {detail}"),
        );
        return;
    }

    let _ = app.emit(
        EVT_LOG,
        LogLine {
            seq: 0,
            level: "warn".into(),
            text: format!("ядро аварийно завершилось ({detail}) — перезапускаю туннель"),
        },
    );
    // Ядро упало, пока трафик шёл через хрупкий узел (vmess+ws: неудачный
    // дозвон роняет процесс) — для балансировщика это смерть узла. После
    // перезапуска он уйдёт с него, а не будет ронять ядро снова и снова.
    {
        let state = app.state::<AppState>();
        let routed = {
            let status = state.status.read();
            state.tags.read().get(&status.routed_id).cloned()
        };
        let mut guard = state.balancer.lock();
        if let (Some(tag), Some(brain)) = (routed, guard.as_mut()) {
            // «Вручную» уходить всё равно некуда — и хоронить узел по одной
            // аварии незачем: сторож перепроверит его через секунды.
            if brain.strategy() != Balancer::Manual && !brain.is_safe(&tag) {
                brain.mark_dead(&tag, Instant::now());
            }
        }
    }
    // connect_inner (а не connect: тот открывает новый эпизод и обнулил бы
    // счётчик аварий) сам поднимет статус, ядро и поллеры; о неудаче он тоже
    // сообщает сам — путь фоновый, причина остаётся в статусе «Ошибка».
    let _ = connect_inner(app.clone()).await;
}

/// Sample the counters once a second and turn them into a rate.
fn spawn_traffic_poller(app: AppHandle, session: u64) {
    tauri::async_runtime::spawn(async move {
        let mut previous: Option<(u64, u64, Instant)> = None;
        let mut failures: u32 = 0;

        loop {
            tokio::time::sleep(Duration::from_secs(1)).await;

            let (api, still_ours, uptime_ms) = {
                let state = app.state::<AppState>();
                let ours = state.session.load(Ordering::SeqCst) == session
                    && state.status.read().state == ConnState::Connected;
                let api = state.clash.read().clone();
                let uptime = state.status.read().since_ms.map(|s| now_ms() - s);
                (api, ours, uptime)
            };
            if !still_ours {
                return;
            }
            let Some(api) = api else { return };

            // Туннель прожил дольше 30 секунд — прошлые аварийные старты
            // прощаются, автоперезапуск снова в полном запасе.
            if uptime_ms.unwrap_or(0) > FAST_CRASH_WINDOW_MS {
                let state = app.state::<AppState>();
                state.fast_crashes.store(0, Ordering::SeqCst);
            }

            let snap = match api.telemetry().await {
                Ok(snap) => {
                    failures = 0;
                    snap
                }
                Err(_) => {
                    // Мёртвый процесс распознаётся на первом же промахе:
                    // try_wait дёшев, а каждая секунда с «Подключено» поверх
                    // мёртвого туннеля — это оборванные соединения у
                    // пользователя.
                    let dead = {
                        let state = app.state::<AppState>();
                        let mut core = state.core.lock();
                        !core.is_running()
                    };
                    if dead {
                        handle_core_death(&app, session, uptime_ms).await;
                        return;
                    }
                    // A single miss is usually just a busy core; a run of them
                    // with the process alive is survivable — keep polling.
                    failures += 1;
                    if failures >= 5 {
                        failures = 0;
                    }
                    continue;
                }
            };

            let now = Instant::now();
            let (up_speed, down_speed, elapsed_secs) = match previous {
                Some((prev_up, prev_down, at)) => {
                    let seconds = now.duration_since(at).as_secs_f64().max(0.001);
                    (
                        ((snap.upload.saturating_sub(prev_up)) as f64 / seconds) as u64,
                        ((snap.download.saturating_sub(prev_down)) as f64 / seconds) as u64,
                        seconds,
                    )
                }
                None => (0, 0, 1.0),
            };
            previous = Some((snap.upload, snap.download, now));

            let traffic = Traffic {
                upload: snap.upload,
                download: snap.download,
                up_speed,
                down_speed,
                connections: snap.connections,
            };
            {
                let state = app.state::<AppState>();
                if state.session.load(Ordering::SeqCst) != session {
                    return;
                }
                *state.traffic.write() = traffic;
                let server = active_server_context(&state);
                let cur_lat = state.latency.read().get(&server.id).copied().flatten();
                state
                    .stats
                    .record_tick(now_ms(), elapsed_secs, server, &snap, cur_lat);
            }
            let _ = app.emit(EVT_TRAFFIC, traffic);
        }
    });
}

/// One end-to-end request through a loopback SOCKS listener: greet, CONNECT to
/// a well-known plain-HTTP endpoint, expect an HTTP status line back. Anything
/// short of that means the engine cannot actually carry traffic to its server.
async fn socks_probe(port: u16) -> bool {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let attempt = async {
        let mut s = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .ok()?;
        s.write_all(&[0x05, 0x01, 0x00]).await.ok()?;
        let mut hello = [0u8; 2];
        s.read_exact(&mut hello).await.ok()?;
        if hello != [0x05, 0x00] {
            return None;
        }

        let host = b"www.gstatic.com";
        let mut req = vec![0x05, 0x01, 0x00, 0x03, host.len() as u8];
        req.extend_from_slice(host);
        req.extend_from_slice(&80u16.to_be_bytes());
        s.write_all(&req).await.ok()?;

        let mut head = [0u8; 4];
        s.read_exact(&mut head).await.ok()?;
        if head[1] != 0x00 {
            return None;
        }
        // Drain BND.ADDR + BND.PORT, whose length depends on the address type.
        let addr = match head[3] {
            0x01 => 4,
            0x04 => 16,
            0x03 => {
                let mut len = [0u8; 1];
                s.read_exact(&mut len).await.ok()?;
                len[0] as usize
            }
            _ => return None,
        };
        let mut skip = vec![0u8; addr + 2];
        s.read_exact(&mut skip).await.ok()?;

        s.write_all(
            b"GET /generate_204 HTTP/1.1\r\nHost: www.gstatic.com\r\nConnection: close\r\n\r\n",
        )
        .await
        .ok()?;
        let mut status = [0u8; 12];
        s.read_exact(&mut status).await.ok()?;
        status.starts_with(b"HTTP/").then_some(())
    };

    tokio::time::timeout(Duration::from_secs(8), attempt)
        .await
        .ok()
        .flatten()
        .is_some()
}

/// Verify that the Xray-backed nodes actually carry traffic, and demote the
/// ones whose server rejects the Xray-only layer to the sing-box engine.
///
/// This is the "by connection" half of engine selection: the link decides the
/// preferred engine, the probe decides whether that choice survives contact
/// with the server. A demotion is persisted keyed to the failing `encryption`
/// value and applied by reconnecting, which rebuilds both engines' documents.
fn spawn_engine_probe(app: AppHandle, session: u64) {
    tauri::async_runtime::spawn(async move {
        // Let the engines finish their own start-up before judging them.
        tokio::time::sleep(Duration::from_secs(3)).await;

        let (ports, nodes, active_id) = {
            let state = app.state::<AppState>();
            if state.session.load(Ordering::SeqCst) != session {
                return;
            }
            let active = {
                let s = state.status.read();
                if !s.routed_id.is_empty() {
                    s.routed_id.clone()
                } else {
                    state.resolve_active_id()
                }
            };
            let snapshot = (state.xray_ports.read().clone(), state.nodes.read().clone(), active);
            snapshot
        };
        if ports.is_empty() {
            return;
        }
        let Some(&active_port) = ports.get(&active_id) else {
            return;
        };

        let mut demoted: Vec<(String, String, String)> = Vec::new();
        for (id, port) in [(active_id, active_port)] {
            let Some(node) = nodes.iter().find(|n| n.id == id) else {
                continue;
            };
            // Two attempts: the first can race the server's own warm-up.
            let mut ok = false;
            for attempt in 0..2 {
                if attempt > 0 {
                    tokio::time::sleep(Duration::from_secs(2)).await;
                }
                if socks_probe(port).await {
                    ok = true;
                    break;
                }
            }
            if ok {
                continue;
            }

            if node.can_fall_back_to_singbox() {
                demoted.push((id.clone(), node.encryption.clone(), node.name.clone()));
            } else {
                let why = if node.protocol == Protocol::Masque { "MASQUE" } else { "XHTTP" };
                let _ = app.emit(
                    EVT_LOG,
                    LogLine {
                        seq: 0,
                        level: "warn".into(),
                        text: format!(
                            "узел «{}» не отвечает через Xray, а замена движка для него невозможна ({why})",
                            node.name
                        ),
                    },
                );
            }
        }
        if demoted.is_empty() {
            return;
        }

        {
            let state = app.state::<AppState>();
            if state.session.load(Ordering::SeqCst) != session {
                return;
            }
            let mut overrides = state.engine_overrides.write();
            for (id, encryption, name) in &demoted {
                overrides.insert(id.clone(), encryption.clone());
                let _ = app.emit(
                    EVT_LOG,
                    LogLine {
                        seq: 0,
                        level: "warn".into(),
                        text: format!(
                            "узел «{name}»: сервер не принял VLESS Encryption — переключаю на классический VLESS через sing-box"
                        ),
                    },
                );
            }
            // Ids that no longer exist only accumulate noise in the store.
            overrides.retain(|id, _| nodes.iter().any(|n| &n.id == id));
            let _ = state.store.save("engines", &*overrides);
        }

        // The decision lives in the generated documents; reconnect applies it.
        let _ = connect(app.clone()).await;
    });
}

/// Bring the tunnel down. Safe to call when it is already down.
fn shutdown(app: &AppHandle, message: &str) {
    let state = app.state::<AppState>();
    state.session.fetch_add(1, Ordering::SeqCst);
    state.stats.end_session();

    {
        let mut core = state.core.lock();
        core.stop();
    }
    #[cfg(not(target_os = "android"))]
    if let Some(engine) = state.xray.lock().as_mut() {
        engine.stop();
    }
    crate::core::veil::stop(app);
    let _ = std::fs::remove_file(&state.paths.pid_file);
    *state.clash.write() = None;
    *state.balancer.lock() = None;
    *state.traffic.write() = Traffic::default();

    // Only touch the system proxy if this app is the one that switched it on —
    // a user's own proxy configuration must survive a disconnect untouched.
    let ours = state.status.read().system_proxy;
    if ours {
        let _ = sysproxy::disable();
    }

    update_status(app, |status| {
        status.state = if message.is_empty() {
            ConnState::Disconnected
        } else {
            ConnState::Error
        };
        status.message = message.to_string();
        status.since_ms = None;
        status.core_version.clear();
        status.routed_id.clear();
        status.link = Link::Connecting;
        status.system_proxy = false;
    });
    let _ = app.emit(EVT_TRAFFIC, Traffic::default());
    emit_status(app);
}

// --------------------------------------------------------------- balancer

/// Строка в журнал от самого приложения — рядом со строками ядра.
fn log_line(app: &AppHandle, level: &str, text: impl Into<String>) {
    let _ = app.emit(
        EVT_LOG,
        LogLine {
            seq: 0,
            level: level.into(),
            text: text.into(),
        },
    );
}

/// Узел по тегу исходящего.
fn id_of(state: &AppState, tag: &str) -> Option<String> {
    state
        .tags
        .read()
        .iter()
        .find(|(_, t)| t.as_str() == tag)
        .map(|(id, _)| id.clone())
}

/// Имя узла по тегу — для журнала; без узла остаётся тег.
fn name_of(state: &AppState, tag: &str) -> String {
    id_of(state, tag)
        .and_then(|id| state.nodes.read().iter().find(|n| n.id == id).map(|n| n.name.clone()))
        .unwrap_or_else(|| tag.to_string())
}

fn strategy_name(strategy: Balancer) -> &'static str {
    match strategy {
        Balancer::Manual => "вручную",
        Balancer::Failover => "с резервом",
        Balancer::Fastest => "самый быстрый",
        Balancer::Rotate => "по кругу",
    }
}

/// «2 проверки», «5 проверок», «21 проверку» — для журнала.
fn checks(n: u32) -> String {
    let word = match (n % 10, n % 100) {
        (1, tail) if tail != 11 => "проверку",
        (2..=4, tail) if !(12..=14).contains(&tail) => "проверки",
        _ => "проверок",
    };
    format!("{n} {word}")
}

/// Собрать автомат под текущие настройки и конфиг. Возвращает тег узла, на
/// который должен смотреть селектор; None — узла в конфиге нет.
fn install_brain(state: &AppState, new_tunnel: bool) -> Option<String> {
    let settings = state.settings.read().clone();
    let mut guard = state.balancer.lock();
    let active = state.resolve_active_id();
    let primary = state.tags.read().get(&active).cloned()?;
    let cfg = balancer::Config {
        strategy: settings.balancer,
        tolerance: settings.balancer_tolerance_ms,
        interval: Duration::from_secs(60 * u64::from(settings.balancer_interval_min.max(1))),
    };
    // «Вручную» автомат тоже есть — сторожем текущего узла, без кандидатов:
    // выбирать ему не между кем, но знать, отвечает ли сервер, интерфейс
    // должен всегда, а не только под балансировщиком.
    let candidates = if settings.balancer == Balancer::Manual {
        Vec::new()
    } else {
        state.candidates.read().clone()
    };
    let mut brain = Brain::new(cfg, primary, candidates);
    if let Some(old) = guard.as_ref() {
        brain = brain.inherit(old);
    }
    if new_tunnel {
        brain.probe_routed_now();
    }
    let routed = brain.routed().to_string();
    *guard = Some(brain);
    state.balancer_wake.notify_one();
    Some(routed)
}

/// Стратегию сменили при живом подключении: ядро не трогают, меняется только
/// автомат.
fn apply_balancer_settings(app: &AppHandle) {
    let state = app.state::<AppState>();
    if state.status.read().state != ConnState::Connected {
        *state.balancer.lock() = None;
        return;
    }
    // Узел, через который идёт трафик, становится выбранным: для «вручную»
    // это и есть сервер, для «с резервом» — основной, остальным всё равно.
    // Так смена стратегии сама по себе трафик не дёргает, а пользователь
    // получает тот сервер, который видел подсвеченным, а не закреплённый до
    // балансировщика.
    let routed = state.status.read().routed_id.clone();
    let known = !routed.is_empty() && state.nodes.read().iter().any(|n| n.id == routed);
    if known && *state.active_id.read() != routed {
        *state.active_id.write() = routed.clone();
        let _ = state.save_ui();
        set_status(app, |s| s.active_id = routed);
    }
    let strategy = state.settings.read().balancer;
    install_brain(&state, false);
    if strategy == Balancer::Manual {
        log_line(app, "info", "балансировщик выключен: сервер выбирается вручную");
    } else {
        log_line(app, "info", format!("балансировщик: режим «{}»", strategy_name(strategy)));
    }
}

/// Отметить, что показала проверка текущего сервера. Смена связи — событие:
/// она видна в шапке «Обзора» вместо «Подключено» и остаётся в журнале.
fn note_link(app: &AppHandle, alive: bool, down: bool) {
    let next = if down {
        Link::Down
    } else if alive {
        Link::Up
    } else {
        // Одна осечка — ещё не приговор, но и не подтверждение.
        return;
    };
    let changed = update_status(app, |status| {
        if status.state != ConnState::Connected || status.link == next {
            return None;
        }
        let previous = std::mem::replace(&mut status.link, next);
        Some((previous, status.routed_id.clone()))
    });
    let Some((previous, routed)) = changed else {
        return;
    };
    let name = app
        .state::<AppState>()
        .nodes
        .read()
        .iter()
        .find(|n| n.id == routed)
        .map(|n| n.name.clone())
        .unwrap_or_default();
    emit_status(app);
    match next {
        Link::Down => log_line(
            app,
            "warn",
            format!("сервер «{name}» не отвечает на проверки — трафик через туннель не идёт"),
        ),
        Link::Up if previous == Link::Down => {
            log_line(app, "info", format!("сервер «{name}» снова отвечает"));
        }
        _ => {}
    }
}

/// Пауза поводыря, которую прерывает будильник: смена сервера или стратегии
/// ставит новый узел на проверку сразу, а не после паузы.
async fn nap(app: &AppHandle, wait: Duration) {
    let state = app.state::<AppState>();
    tokio::select! {
        _ = tokio::time::sleep(wait) => {}
        _ = state.balancer_wake.notified() => {}
    }
}

/// Измерить узлы через ядро — один запрос на узел, все разом.
async fn probe_tags(app: &AppHandle, api: &ClashApi, tags: &[String]) -> Vec<(String, Option<u32>)> {
    let (url, warm) = {
        let state = app.state::<AppState>();
        let url = state.settings.read().latency_url.clone();
        let warm = state.status.read().link != Link::Connecting;
        (url, warm)
    };
    let mut tasks = Vec::with_capacity(tags.len());
    for tag in tags {
        let (api, url, tag) = (api.clone(), url.clone(), tag.clone());
        tasks.push(tokio::spawn(async move {
            let value = api.measure_delay(&tag, &url, 5000, warm).await.unwrap_or(None);
            (tag, value)
        }));
    }
    let mut results = Vec::with_capacity(tags.len());
    for task in tasks {
        if let Ok(pair) = task.await {
            results.push(pair);
        }
    }
    results
}

/// Замеры балансировщика — те же, что мерит кнопка «Проверить»: показать их
/// в списке, а не держать при себе.
fn publish_latency(app: &AppHandle, results: &[(String, Option<u32>)]) {
    let state = app.state::<AppState>();
    let mut batch: HashMap<String, Option<u32>> = HashMap::new();
    for (tag, value) in results {
        if let Some(id) = id_of(&state, tag) {
            batch.insert(id, *value);
        }
    }
    if batch.is_empty() {
        return;
    }
    {
        let mut latency = state.latency.write();
        for (id, value) in &batch {
            latency.insert(id.clone(), *value);
        }
    }
    let _ = app.emit(EVT_LATENCY, batch);
}

/// Переключить селектор по решению автомата.
async fn apply_switch(app: &AppHandle, api: &ClashApi, session: u64, from: &str, to: &str, reason: Reason) {
    let selected = api.select(TAG_PROXY, to).await;
    let (from_name, to_name, to_id) = {
        let state = app.state::<AppState>();
        if state.session.load(Ordering::SeqCst) != session {
            return;
        }
        {
            let mut guard = state.balancer.lock();
            let Some(brain) = guard.as_mut() else { return };
            match &selected {
                Ok(()) => brain.commit(to),
                Err(_) => brain.abort(),
            }
        }
        (name_of(&state, from), name_of(&state, to), id_of(&state, to))
    };
    if let Err(e) = selected {
        log_line(app, "warn", format!("балансировщик: ядро отклонило переход на «{to_name}» ({e})"));
        return;
    }
    // С мёртвого узла соединения уносятся вместе с трафиком: им всё равно не
    // жить, а приложения, ждущие от него ответа, узнают об этом сразу.
    if matches!(reason, Reason::Dead { .. }) {
        let _ = api.close_via(from).await;
    }
    set_status(app, |s| {
        s.routed_id = to_id.unwrap_or_default();
        // Автомат перепроверит новый узел тут же (Brain::commit); до тех пор —
        // «Переподключение…».
        s.link = Link::Switching;
    });
    let text = match reason {
        Reason::Initial { gain } => format!(
            "балансировщик: первый обход — «{to_name}» быстрее «{from_name}» на {gain} мс, переключаюсь"
        ),
        Reason::Dead { fails } => format!(
            "балансировщик: «{from_name}» не ответил на {} подряд — переключаюсь на «{to_name}»",
            checks(fails)
        ),
        Reason::Faster { gain } => format!(
            "балансировщик: «{to_name}» быстрее «{from_name}» на {gain} мс два обхода подряд — переключаюсь"
        ),
        Reason::Recovered => format!(
            "балансировщик: основной сервер «{to_name}» снова отвечает — возвращаюсь на него"
        ),
        Reason::Rotation => format!("балансировщик: по кругу — следующий сервер «{to_name}»"),
    };
    log_line(app, "info", text);
}

/// Поводырь балансировщика: спрашивает автомат, что делать, и делает — меряет
/// узлы через панель ядра, переключает селектор, пишет в журнал. Живёт, пока
/// жив сеанс; без автомата (ручной выбор) просто ждёт — стратегию могут
/// включить на ходу.
fn spawn_balancer(app: AppHandle, session: u64) {
    tauri::async_runtime::spawn(async move {
        loop {
            let (api, still_ours) = {
                let state = app.state::<AppState>();
                let ours = state.session.load(Ordering::SeqCst) == session
                    && state.status.read().state == ConnState::Connected;
                let api = state.clash.read().clone();
                (api, ours)
            };
            if !still_ours {
                return;
            }
            let Some(api) = api else { return };

            let step = {
                let state = app.state::<AppState>();
                let mut guard = state.balancer.lock();
                guard.as_mut().map(|brain| brain.next(Instant::now()))
            };
            match step {
                None => nap(&app, Duration::from_secs(5)).await,
                Some(Step::Idle(wait)) => nap(&app, wait.min(Duration::from_secs(5))).await,
                Some(Step::Probe(tags)) => {
                    let results = probe_tags(&app, &api, &tags).await;
                    let state = app.state::<AppState>();
                    if state.session.load(Ordering::SeqCst) != session {
                        return;
                    }
                    let (verdict, routed_probe) = {
                        let mut guard = state.balancer.lock();
                        let mut rp = None;
                        let v = guard.as_mut().and_then(|brain| {
                            brain.report_batch(&results, Instant::now());
                            // О связи судят только по проверке текущего узла:
                            // обход остальных о нём ничего не говорит.
                            let routed = brain.routed();
                            if let Some((_, val)) = results.iter().find(|(tag, _)| tag == routed) {
                                rp = Some((routed.to_string(), *val));
                                Some((brain.routed_alive(), brain.routed_down()))
                            } else {
                                None
                            }
                        });
                        (v, rp)
                    };
                    if let Some((routed_tag, val)) = routed_probe {
                        if let Some(id) = id_of(&state, &routed_tag) {
                            state.stats.record_probe(&id, val);
                        }
                    }
                    publish_latency(&app, &results);
                    if let Some((alive, down)) = verdict {
                        note_link(&app, alive, down);
                    }
                }
                Some(Step::Switch { from, to, reason }) => {
                    apply_switch(&app, &api, session, &from, &to, reason).await;
                }
                Some(Step::Stranded) => {
                    let name = {
                        let state = app.state::<AppState>();
                        let routed = state
                            .balancer
                            .lock()
                            .as_ref()
                            .map(|brain| brain.routed().to_string())
                            .unwrap_or_default();
                        name_of(&state, &routed)
                    };
                    log_line(
                        &app,
                        "warn",
                        format!("балансировщик: «{name}» не отвечает, а живых серверов среди остальных нет — остаюсь на нём"),
                    );
                }
            }
        }
    });
}

// ---------------------------------------------------------------- commands

#[tauri::command]
pub async fn get_snapshot(app: AppHandle) -> Result<Snapshot> {
    let state = app.state::<AppState>();
    let (connection, running_version) = {
        let status = state.status.read();
        (status.state, status.core_version.clone())
    };
    if matches!(connection, ConnState::Disconnected | ConnState::Error) {
        let _ = state.sync_core_engine();
    }
    let core_version = if running_version.is_empty() {
        let core = state.core.lock();
        core.version().unwrap_or_else(|_| "недоступно".into())
    } else {
        running_version
    };

    {
        let elevated = tun_allowed(&state);
        let mut status = state.status.write();
        status.elevated = elevated;
        status.tunnel_mode = state.settings.read().tunnel_mode;
        status.active_id = state.resolve_active_id();
    }

    let snapshot = Snapshot {
        settings: state.settings.read().clone(),
        nodes: state.nodes.read().clone(),
        subscriptions: state.subs.read().clone(),
        split: state.split.read().clone(),
        status: state.status.read().clone(),
        traffic: *state.traffic.read(),
        latency: state.latency.read().clone(),
        countries: state.countries.read().clone(),
        active_id: state.resolve_active_id(),
        core_version,
        autostart: autostart::current(),
        root_command: elevate::root_command(),
    };
    Ok(snapshot)
}

#[tauri::command]
pub async fn connect(app: AppHandle) -> Result<()> {
    // Явное подключение открывает новый эпизод: серия аварийных стартов,
    // из-за которой автоперезапуск когда-то сдался, к нему не относится.
    // Автоперезапуск сюда не заходит — он зовёт connect_inner напрямую,
    // иначе предохранитель обнулял бы сам себя.
    {
        let state = app.state::<AppState>();
        state.fast_crashes.store(0, Ordering::SeqCst);
    }
    connect_inner(app).await
}

async fn connect_inner(app: AppHandle) -> Result<()> {
    let (tunnel_mode, mixed_port, clash_port, node_count) = {
        let state = app.state::<AppState>();
        let settings = state.settings.read();
        let node_count = state.nodes.read().len();
        let values = (
            settings.tunnel_mode,
            settings.mixed_port,
            settings.clash_port,
            node_count,
        );
        drop(settings);
        values
    };
    // VpnService is the only tunnel Android offers; a stale system-proxy
    // preference carried over from a desktop-era store must not disable it.
    #[cfg(target_os = "android")]
    let tunnel_mode = {
        let _ = tunnel_mode;
        TunnelMode::Tun
    };

    if node_count == 0 {
        #[cfg(target_os = "macos")]
        crate::sys::notify::show(&app, crate::sys::notify::Notice::NoServers);
        return Err(AppError::msg(
            "нет ни одного сервера — добавьте ссылку vless:// или подписку",
        ));
    }
    #[cfg(not(target_os = "android"))]
    if tunnel_mode == TunnelMode::Tun && !tun_allowed(&app.state::<AppState>()) {
        #[cfg(target_os = "macos")]
        crate::sys::notify::show(&app, crate::sys::notify::Notice::NeedsTunPermission);
        return Err(AppError::msg(
            "ELEVATION_REQUIRED",
        ));
    }
    // The one-time system consent dialog, before anything is torn down or
    // started: a refusal must leave the current state untouched.
    #[cfg(target_os = "android")]
    crate::core::android::prepare(&app).await?;

    choose_core_engine(&app);

    let resolved_active = {
        let state = app.state::<AppState>();
        state.resolve_active_id()
    };
    set_status(&app, |s| {
        s.state = ConnState::Connecting;
        s.message.clear();
        s.core_version.clear();
        s.tunnel_mode = tunnel_mode;
        // Report the node the core will actually use, which may differ from the
        // pin when that server has since been removed.
        s.active_id = resolved_active;
    });

    let session = {
        let state = app.state::<AppState>();
        state.session.fetch_add(1, Ordering::SeqCst) + 1
    };

    // ---- geo data ---------------------------------------------------------
    // Fetched here, before the core starts, so an unreachable GitHub costs the
    // user a filter rather than the whole tunnel.
    let (split, rule_dir) = {
        let state = app.state::<AppState>();
        let split = state.split.read().clone();
        let dir = state.paths.rule_set_dir.clone();
        (split, dir)
    };
    let sets = ruleset::ensure(&required_rule_sets(&split), &rule_dir).await;
    for failure in &sets.failures {
        let _ = app.emit(
            EVT_LOG,
            LogLine {
                seq: 0,
                level: "warn".into(),
                text: format!("гео-набор {failure}"),
            },
        );
    }
    warn_about_awg_core(&app);
    if app.state::<AppState>().session.load(Ordering::SeqCst) != session {
        return Ok(());
    }

    // ---- generate + validate + spawn -------------------------------------
    let start_result = (|| -> Result<u64> {
        // A still-running core keeps routing with the rules of its old config
        // while the new engines come up; an Xray node added since then would
        // loop through it. Take the tunnel down before Xray starts dialling.
        {
            let state = app.state::<AppState>();
            state.core.lock().stop();
        }

        // Xray first: sing-box's config references its listeners, and a node
        // pointed at a port nobody is serving would just fail on first use.
        let xray_ports = start_xray_if_needed(&app)?;

        let state = app.state::<AppState>();
        build_and_write(&state, &xray_ports, &sets.available)?;
        // Узел, который Aura пока не везёт: документ пересобирается под
        // sing-box/libbox (для Xray/Veil при необходимости поднимаются сайдкары).
        if fall_back_from_aura(&app) {
            let xray_ports = start_xray_if_needed(&app)?;
            build_and_write(&state, &xray_ports, &sets.available)?;
        }

        start_prepared_core(&app)
    })();

    let log_seq = match start_result {
        Ok(log_seq) => log_seq,
        Err(e) => {
            shutdown(&app, &failure_detail(&e.to_string()));
            return Err(e);
        }
    };

    // ---- wait for the control plane --------------------------------------
    let secret = {
        let state = app.state::<AppState>();
        state.secret.clone()
    };
    let api = ClashApi::new(clash_port, &secret);

    let ready = await_control_plane(&app, &api, log_seq).await;
    #[cfg(windows)]
    let ready = match ready {
        Err(detail)
            if crate::core::log::is_wintun_adapter_conflict(&detail)
                && app.state::<AppState>().session.load(Ordering::SeqCst) == session =>
        {
            log_line(&app, "warn", "конфликт адаптера Wintun — повторяю запуск ядра");
            tokio::time::sleep(Duration::from_millis(300)).await;
            if app.state::<AppState>().session.load(Ordering::SeqCst) != session {
                return Ok(());
            }
            match start_prepared_core(&app) {
                Ok(log_seq) => await_control_plane(&app, &api, log_seq).await,
                Err(err) => Err(err.to_string()),
            }
        }
        ready => ready,
    };
    if app.state::<AppState>().session.load(Ordering::SeqCst) != session {
        return Ok(());
    }
    let version = match ready {
        Ok(version) => version,
        Err(detail) => {
            let detail = failure_detail(&detail);
            shutdown(&app, &detail);
            return Err(AppError::msg(detail));
        }
    };

    // Ядро хранит режим в cache.db и при старте поднимает прошлый поверх
    // `default_mode`. Global стоит выше всех правил пользователя, так что один
    // раз нажатый «Глобальный» переживал бы каждый перезапуск — а экран, всегда
    // стартующий с «Правила», этого бы не показывал: «напрямую» не работает,
    // и причины не видно.
    if let Err(e) = api.set_mode("Rule").await {
        log_line(&app, "warn", format!("не удалось сбросить режим маршрутизации ({e})"));
    }
    if app.state::<AppState>().session.load(Ordering::SeqCst) != session {
        return Ok(());
    }
    set_status(&app, |s| s.mode = "Rule".into());

    attach_session(&app, session, api, tunnel_mode, mixed_port, now_ms(), &version).await?;
    spawn_rule_set_retry(app, session, &split, &sets.available, mixed_port);
    Ok(())
}

fn start_prepared_core(app: &AppHandle) -> Result<u64> {
    let state = app.state::<AppState>();
    let log_app = app.clone();
    let mut core = state.core.lock();
    core.stop();
    let log_seq = core.logs.lock().next_seq();
    let pid = core.start(&state.paths.config_file, move |line: LogLine| {
        let _ = log_app.emit(EVT_LOG, line);
    })?;
    let _ = std::fs::write(&state.paths.pid_file, pid.to_string());
    Ok(log_seq)
}

/// Всё после того, как панель ядра ответила: стартовый узел для селектора,
/// системный прокси, статус «Подключено» и фоновые задачи сеанса. Общая часть
/// своего подключения и подхвата чужого (`adopt_running_tunnel`).
async fn attach_session(
    app: &AppHandle,
    session: u64,
    api: ClashApi,
    tunnel_mode: TunnelMode,
    mixed_port: u16,
    since_ms: i64,
    version: &str,
) -> Result<()> {
    {
        let state = app.state::<AppState>();
        *state.clash.write() = Some(api.clone());
    }

    // ---- стартовый узел ---------------------------------------------------
    // Селектор помнит прошлый выбор в cache.db и ставит его выше `default`,
    // так что указать узел явно — единственный способ знать, через что идёт
    // трафик. У балансировщика это узел, на котором он остановился до
    // перезапуска ядра; без него — выбранный сервер.
    let (initial_tag, initial_id) = {
        let state = app.state::<AppState>();
        let tag = install_brain(&state, true).or_else(|| {
            let active = state.resolve_active_id();
            state.tags.read().get(&active).cloned()
        });
        let id = tag.as_deref().and_then(|tag| id_of(&state, tag));
        (tag, id)
    };
    if let Some(tag) = &initial_tag {
        if let Err(e) = api.select(TAG_PROXY, tag).await {
            log_line(app, "warn", format!("не удалось указать стартовый сервер ({e})"));
        }
    }
    if app.state::<AppState>().session.load(Ordering::SeqCst) != session {
        return Ok(());
    }

    // ---- post-connect wiring ---------------------------------------------
    if tunnel_mode == TunnelMode::SystemProxy {
        if let Err(e) = sysproxy::enable(mixed_port) {
            shutdown(app, &format!("не удалось включить системный прокси: {e}"));
            return Err(e);
        }
    }

    let version = match version.trim() {
        "" => String::new(),
        version if version.contains(" version ") => version.to_string(),
        version => format!("sing-box version {}", version.trim_start_matches(['v', 'V'])),
    };
    set_status(app, |s| {
        s.state = ConnState::Connected;
        s.message.clear();
        s.since_ms = Some(since_ms);
        s.core_version = version;
        s.routed_id = initial_id.unwrap_or_default();
        // Туннель поднят, но «Подключено» на экране появится после первой
        // удачной проверки сервера.
        s.link = Link::Connecting;
        s.system_proxy = tunnel_mode == TunnelMode::SystemProxy;
    });
    {
        let state = app.state::<AppState>();
        state.stats.start_session(active_server_context(&state), since_ms);
    }

    spawn_traffic_poller(app.clone(), session);
    spawn_engine_probe(app.clone(), session);
    spawn_balancer(app.clone(), session);
    spawn_countries_retry(app.clone(), mixed_port);
    Ok(())
}

/// Если база стран не скачалась до подключения или часть адресов не удалось
/// определить напрямую — повторяем уже через поднятый туннель.
fn spawn_countries_retry(app: AppHandle, mixed_port: u16) {
    let missing = {
        let state = app.state::<AppState>();
        geoip::has_unknown_nodes(&state)
    };
    if !missing {
        return;
    }
    tauri::async_runtime::spawn(async move {
        let proxy = {
            let state = app.state::<AppState>();
            let settings = state.settings.read().clone();
            config::local_proxy_url(&Settings { mixed_port, ..settings }, &route_secret(&state))
        };
        refresh_countries_via(&app, Some(&proxy)).await;
    });
}

/// Гео-наборы, которые не скачались до подключения, — ещё одна попытка, уже
/// через туннель. Без неё «блокировать рекламу» молча не работает ровно там,
/// где GitHub недоступен напрямую. Удалось — ядро перезапускается с ними;
/// нет — правило так и остаётся выключенным, предупреждение уже в журнале.
fn spawn_rule_set_retry(
    app: AppHandle,
    session: u64,
    split: &SplitConfig,
    available: &HashSet<String>,
    mixed_port: u16,
) {
    let missing: Vec<ruleset::Spec> = required_rule_sets(split)
        .into_iter()
        .filter(|spec| !available.contains(&spec.tag))
        .collect();
    if missing.is_empty() {
        return;
    }
    let dir = {
        let state = app.state::<AppState>();
        let dir = state.paths.rule_set_dir.clone();
        dir
    };
    tauri::async_runtime::spawn(async move {
        let proxy = {
            let state = app.state::<AppState>();
            let settings = state.settings.read().clone();
            let url = config::local_proxy_url(&Settings { mixed_port, ..settings }, &route_secret(&state));
            url
        };
        let outcome = ruleset::ensure_via(&missing, &dir, Some(&proxy)).await;
        if outcome.available.is_empty() {
            return;
        }
        let ours = {
            let state = app.state::<AppState>();
            let ours = state.session.load(Ordering::SeqCst) == session;
            ours
        };
        if !ours {
            return;
        }
        let tags: Vec<String> = outcome.available.into_iter().collect();
        log_line(
            &app,
            "info",
            format!("гео-наборы {} скачаны через туннель — применяю", tags.join(", ")),
        );
        let _ = restart_if_running(&app).await;
    });
}

// ------------------------------------------------------ туннель без Rust

#[cfg(target_os = "android")]
const REVOKED_MESSAGE: &str = "система отозвала VPN — туннель занял другой клиент";

/// Что-то случилось с туннелем помимо Rust: виджет или плитка подняли его,
/// кто-то опустил, либо ярлык попросил подключиться. События шлёт
/// `VpnPlugin.watch` (core/android.rs).
#[cfg(target_os = "android")]
pub async fn on_service_event(app: AppHandle, event: crate::core::android::ServiceEvent) {
    let live = || {
        let state = app.state::<AppState>();
        let live = matches!(
            state.status.read().state,
            ConnState::Connected | ConnState::Connecting
        );
        live
    };
    match event.kind.as_str() {
        "started" => {
            if event.source == "external" {
                adopt_running_tunnel(&app).await;
            }
        }
        "stopped" => {
            if !live() {
                return;
            }
            match event.reason.as_str() {
                "user" => shutdown(&app, ""),
                "revoked" => shutdown(&app, REVOKED_MESSAGE),
                // Ядро остановилось само или не поднялось: этим займётся
                // поллер трафика — у него предохранитель от бут-лупа.
                _ => {}
            }
        }
        "connectRequested" => {
            if live() {
                return;
            }
            if let Err(e) = connect(app.clone()).await {
                // Просил ярлык, а не экран — тост показать некому; причина
                // остаётся в статусе, откуда её видно на «Обзоре».
                shutdown(&app, &e.to_string());
            }
        }
        _ => {}
    }
}

/// Подхватить туннель, поднятый без приложения: виджетом, плиткой или
/// перезапуском сервиса после того, как система убила процесс. Сервис поднял
/// последний сгенерированный конфиг; если приложение собрало бы сейчас тот же
/// документ, туннель остаётся как есть и просто становится нашим — панель,
/// поллеры, балансировщик. Иначе — перезапуск с актуальным. Возвращает, есть
/// ли в итоге подключение под управлением Rust.
#[cfg(target_os = "android")]
pub async fn adopt_running_tunnel(app: &AppHandle) -> bool {
    let snapshot = {
        let state = app.state::<AppState>();
        if matches!(
            state.status.read().state,
            ConnState::Connected | ConnState::Connecting
        ) {
            return true;
        }
        let core = state.core.lock();
        core.status()
    };
    let Some(snapshot) = snapshot.filter(|s| s.running) else {
        return false;
    };
    {
        let state = app.state::<AppState>();
        let running_engine = if snapshot.engine == "sing-box" {
            CoreEngine::SingBox
        } else {
            CoreEngine::Aura
        };
        state.core.lock().use_engine(running_engine);
    }

    // Документ, с которым живёт ядро, и его секрет для панели.
    let (config_path, clash_port) = {
        let state = app.state::<AppState>();
        let port = state.settings.read().clash_port;
        (state.paths.config_file.clone(), port)
    };
    let running: Option<Value> = std::fs::read_to_string(&config_path)
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok());
    let clash = running.as_ref().map(|c| &c["experimental"]["clash_api"]);
    let secret = clash.and_then(|c| c["secret"].as_str()).map(str::to_owned);
    let port = clash
        .and_then(|c| c["external_controller"].as_str())
        .and_then(|address| address.rsplit(':').next())
        .and_then(|port| port.parse::<u16>().ok())
        .unwrap_or(clash_port);

    // Собрало бы приложение сейчас тот же документ? Секрет берётся из файла —
    // иначе документы разошлись бы из-за него одного.
    let fresh = {
        let state = app.state::<AppState>();
        let split = state.split.read().clone();
        secret.as_deref().and_then(|secret| {
            build_document(
                &state,
                secret,
                &HashMap::new(),
                &cached_rule_sets(&state.paths.rule_set_dir, &split),
            )
            .ok()
        })
    };
    let (Some(secret), Some(built), Some(running)) = (secret, fresh, running) else {
        // Файл не читается или документ не собирается — честный перезапуск.
        return connect_inner(app.clone()).await.is_ok();
    };
    if built.json != running {
        log_line(
            app,
            "info",
            "туннель поднят без приложения, но настройки с тех пор изменились — перезапускаю",
        );
        return connect_inner(app.clone()).await.is_ok();
    }

    let api = ClashApi::new(port, &secret);
    let version = match api.version().await {
        Ok(version) => version,
        Err(_) => {
            log_line(
                app,
                "warn",
                "туннель поднят без приложения, но панель ядра не отвечает — перезапускаю",
            );
            return connect_inner(app.clone()).await.is_ok();
        }
    };

    let (session, active) = {
        let state = app.state::<AppState>();
        *state.tags.write() = built.tags.iter().cloned().collect();
        *state.candidates.write() = built.candidates.clone();
        state.fast_crashes.store(0, Ordering::SeqCst);
        let session = state.session.fetch_add(1, Ordering::SeqCst) + 1;
        (session, state.resolve_active_id())
    };
    set_status(app, |s| {
        s.state = ConnState::Connecting;
        s.message.clear();
        s.tunnel_mode = TunnelMode::Tun;
        s.active_id = active;
    });
    {
        let state = app.state::<AppState>();
        let log_app = app.clone();
        state.core.lock().attach(move |line: LogLine| {
            let _ = log_app.emit(EVT_LOG, line);
        });
    }
    let since = if snapshot.started_at_ms > 0 {
        snapshot.started_at_ms
    } else {
        now_ms()
    };
    let attached = attach_session(app, session, api, TunnelMode::Tun, 0, since, &version)
        .await
        .is_ok();
    if attached {
        log_line(
            app,
            "info",
            "туннель был поднят виджетом или плиткой — подключение подхвачено",
        );
    }
    attached
}

#[tauri::command]
pub async fn disconnect(app: AppHandle) -> Result<()> {
    shutdown(&app, "");
    Ok(())
}

/// Apply a change that is baked into the generated document (settings, split
/// rules) by restarting the core, but only when it is actually running.
async fn restart_if_running(app: &AppHandle) -> Result<()> {
    let running = {
        let state = app.state::<AppState>();
        let running = state.status.read().state == ConnState::Connected;
        running
    };
    if running {
        connect(app.clone()).await?;
    }
    Ok(())
}

#[tauri::command]
pub async fn save_settings(app: AppHandle, settings: Settings) -> Result<()> {
    let tunnel_mode = settings.tunnel_mode;
    let stats_retention = settings.stats_retention_days;
    #[cfg(desktop)]
    let language_changed = {
        let state = app.state::<AppState>();
        let changed = state.settings.read().language != settings.language;
        changed
    };
    // Decided before the write below: afterwards both sides are the new value.
    let (tunnel_changed, balancer_changed) = {
        let state = app.state::<AppState>();
        let current = state.settings.read();
        (current.tunnel_changed(&settings), current.balancer_changed(&settings))
    };
    #[cfg(target_os = "macos")]
    let enable_notifications;
    {
        let state = app.state::<AppState>();
        {
            let mut current = state.settings.write();
            #[cfg(target_os = "macos")]
            {
                enable_notifications = settings.notifications && !current.notifications;
            }
            *current = settings;
        }
        state.save_settings()?;
        state.stats.set_retention_days(stats_retention);
    }
    #[cfg(target_os = "macos")]
    if enable_notifications {
        crate::sys::notify::request_permission(&app);
    }
    #[cfg(desktop)]
    if language_changed {
        let choice = {
            let state = app.state::<AppState>();
            let choice = state.settings.read().language.clone();
            choice
        };
        crate::update_tray_language(&app, &choice);
    }
    set_status(&app, |s| s.tunnel_mode = tunnel_mode);
    // A theme click or a tray preference must not drop a live connection —
    // only settings the core document is built from are worth a restart.
    if tunnel_changed {
        return restart_if_running(&app).await;
    }
    // Стратегия балансировщика живёт в приложении: переставляется на ходу,
    // ядро не перезапускается.
    if balancer_changed {
        apply_balancer_settings(&app);
    }
    Ok(())
}

fn protocol_label(p: Protocol) -> &'static str {
    match p {
        Protocol::Vless => "VLESS",
        Protocol::Vmess => "VMess",
        Protocol::Trojan => "Trojan",
        Protocol::Shadowsocks => "Shadowsocks",
        Protocol::Hysteria2 => "Hysteria2",
        Protocol::Tuic => "TUIC",
        Protocol::Wireguard => "WireGuard",
        Protocol::Amneziawg => "AmneziaWG",
        Protocol::Masque => "MASQUE",
        Protocol::Veil => "Veil",
    }
}

fn active_server_context(state: &AppState) -> crate::stats::ServerContext {
    let status = state.status.read();
    let id = if !status.routed_id.is_empty() {
        status.routed_id.clone()
    } else {
        status.active_id.clone()
    };
    drop(status);
    if let Some(node) = state.nodes.read().iter().find(|n| n.id == id) {
        crate::stats::ServerContext {
            id: node.id.clone(),
            name: node.name.clone(),
            proto: protocol_label(node.protocol).to_string(),
        }
    } else {
        crate::stats::ServerContext {
            id,
            name: String::new(),
            proto: String::new(),
        }
    }
}

#[tauri::command]
pub async fn get_stats_report(
    app: AppHandle,
    query: crate::stats::StatsQuery,
) -> Result<crate::stats::StatsReport> {
    let stats = app.state::<AppState>().stats.clone();
    tokio::task::spawn_blocking(move || stats.query(&query))
        .await
        .map_err(|e| AppError::msg(format!("статистика: {e}")))
}

#[tauri::command]
pub async fn get_stats_storage(app: AppHandle) -> Result<crate::stats::StorageInfo> {
    let stats = app.state::<AppState>().stats.clone();
    tokio::task::spawn_blocking(move || stats.storage_info())
        .await
        .map_err(|e| AppError::msg(format!("статистика: {e}")))
}

#[tauri::command]
pub async fn clear_stats_history(app: AppHandle) -> Result<crate::stats::StorageInfo> {
    let stats = app.state::<AppState>().stats.clone();
    tokio::task::spawn_blocking(move || stats.clear_history())
        .await
        .map_err(|e| AppError::msg(format!("статистика: {e}")))
}

#[tauri::command]
/// Возвращает правила в том виде, в каком они сохранены: из ссылок вырезаны
/// хосты, адреса и домены разложены по своим спискам — форма показывает это.
pub async fn set_split(app: AppHandle, split: SplitConfig) -> Result<SplitConfig> {
    let split = crate::core::rules::normalize_split(split);
    {
        let state = app.state::<AppState>();
        *state.split.write() = split.clone();
        state.save_split()?;
    }
    restart_if_running(&app).await?;
    Ok(split)
}

/// Выбрать сервер. Возвращает, пришлось ли ради этого выключить балансировщик.
#[tauri::command]
pub async fn set_active_server(app: AppHandle, id: String) -> Result<bool> {
    let (api, tag, old_tag, turned_off, need_reconnect) = {
        let state = app.state::<AppState>();
        let selected = {
            let nodes = state.nodes.read();
            let Some(node) = nodes.iter().find(|n| n.id == id).cloned() else {
                return Err(AppError::msg("сервер не найден"));
            };
            node
        };
        // Выбор сервера руками — отказ от автоматики, как выбор конкретного
        // узла вместо группы в Hiddify: в списке подсвечен ровно один пункт,
        // и это тот, кто решает, куда идёт трафик. Иначе «самый быстрый»
        // увёл бы трафик обратно через минуту, а «с резервом» показывал бы
        // одно, делая другое. Основной для резерва выбирается наоборот:
        // сначала сервер, потом пункт «С резервом» — он берёт текущий.
        let strategy = state.settings.read().balancer;
        let turned_off = strategy != Balancer::Manual;
        if turned_off {
            state.settings.write().balancer = Balancer::Manual;
            state.save_settings()?;
        }
        let old_tag = {
            let status = state.status.read();
            let tags = state.tags.read();
            tags.get(&status.routed_id)
                .or_else(|| tags.get(&status.active_id))
                .cloned()
        };
        *state.active_id.write() = id.clone();
        state.save_ui()?;
        // Сторож переезжает на новый узел; без ядра тегов нет и сторожить нечего.
        let connected = state.status.read().state == ConnState::Connected;
        if connected {
            install_brain(&state, false);
        }
        let tag = state.tags.read().get(&id).cloned();
        let api = state.clash.read().clone();
        let aura_active = core_runs_aura(&state);
        let engine_mismatch = if aura_active {
            !selected.aura_supports()
        } else {
            (selected.needs_xray() && !state.xray_ports.read().contains_key(&id))
                || (selected.needs_aura() && state.veil.lock().is_none())
        };
        let need_reconnect = connected && (tag.is_none() || engine_mismatch);
        (api, tag, old_tag, turned_off, need_reconnect)
    };

    if need_reconnect {
        if turned_off {
            log_line(&app, "info", "балансировщик выключен: сервер выбран вручную");
        }
        restart_if_running(&app).await?;
        return Ok(turned_off);
    }

    let live = api.is_some() && tag.is_some();
    set_status(&app, |s| {
        s.active_id = id.clone();
        if live {
            s.routed_id = id.clone();
            // Новый узел ещё не проверен: «Переподключение…», пока сторож не
            // подтвердит, что он отвечает.
            s.link = Link::Switching;
        }
    });

    // While connected, retarget the selector instead of rebuilding the tunnel.
    if let (Some(api), Some(tag)) = (api, tag) {
        api.select(TAG_PROXY, &tag).await?;
        // Ручная смена — единственная, что рвёт соединения: селектор сам этого
        // больше не делает (config.rs), а доживать на прежнем узле им незачем.
        let stale = old_tag.filter(|old| *old != tag);
        let _ = api.close_via(stale.as_deref().unwrap_or(TAG_PROXY)).await;
    }
    if turned_off {
        log_line(&app, "info", "балансировщик выключен: сервер выбран вручную");
    }
    Ok(turned_off)
}

#[tauri::command]
pub async fn set_clash_mode(app: AppHandle, mode: String) -> Result<()> {
    if !matches!(mode.as_str(), "Rule" | "Global" | "Direct") {
        return Err(AppError::msg("неизвестный режим маршрутизации"));
    }
    let api = {
        let state = app.state::<AppState>();
        let api = state.clash.read().clone();
        api
    };
    if let Some(api) = api {
        api.set_mode(&mode).await?;
    }
    set_status(&app, |s| s.mode = mode);
    Ok(())
}

// ---------------------------------------------------------------- servers

/// Split pasted import text into node-link material and subscription URLs.
///
/// Pasting the panel's subscription URL into the «Добавить» box is the natural
/// first move, so http(s) lines are routed into the subscription flow instead
/// of being refused with «протокол не поддерживается».
fn split_import_text(text: &str) -> (String, Vec<String>) {
    let mut sub_urls: Vec<String> = Vec::new();
    let mut plain = String::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
            sub_urls.push(trimmed.to_string());
        } else {
            plain.push_str(line);
            plain.push('\n');
        }
    }
    (plain, sub_urls)
}

#[tauri::command]
pub async fn add_links(app: AppHandle, text: String) -> Result<ImportReport> {
    let (plain, sub_urls) = split_import_text(&text);

    let report = link::parse_subscription(&plain);
    let mut added = 0;
    let mut skipped = 0;
    let mut errors = report.errors;
    let mut fresh = report.nodes;

    // A `warp://` link carries no credentials: they belong to the account, not
    // to the link. Register one (or reuse the existing) the moment such a link
    // turns up, and drop those nodes if Cloudflare cannot be reached — a WARP
    // node without keys is a server that silently carries nothing.
    if fresh.iter().any(needs_warp_account) {
        match ensure_warp_account(&app).await {
            Ok(account) => {
                for node in fresh.iter_mut().filter(|n| needs_warp_account(n)) {
                    apply_warp_account(node, &account);
                }
            }
            Err(e) => {
                fresh.retain(|n| !needs_warp_account(n));
                errors.push(("warp://".to_string(), e.to_string()));
            }
        }
    }

    {
        let state = app.state::<AppState>();
        let mut nodes = state.nodes.write();
        let existing: Vec<String> = nodes.iter().map(|n| n.fingerprint_key()).collect();

        for node in fresh {
            if existing.contains(&node.fingerprint_key()) {
                skipped += 1;
                continue;
            }
            nodes.push(node);
            added += 1;
        }
        drop(nodes);
        state.save_nodes()?;
    }

    emit_nodes(&app);

    for url in sub_urls {
        // A panel that is already registered just refreshes — pasting the
        // same URL twice must not produce a second identical subscription.
        let known = {
            let state = app.state::<AppState>();
            let subs = state.subs.read();
            subs.iter().find(|s| s.url == url).map(|s| s.id.clone())
        };
        let result = match known {
            Some(id) => refresh_subscription(app.clone(), id).await,
            None => {
                add_subscription(
                    app.clone(),
                    SubInput {
                        name: String::new(),
                        url: url.clone(),
                    },
                )
                .await
            }
        };
        match result {
            Ok(sub) => {
                added += sub.added;
                skipped += sub.skipped;
                errors.extend(sub.errors);
            }
            Err(e) => errors.push((url, e.to_string())),
        }
    }

    Ok(ImportReport {
        added,
        skipped,
        errors,
    })
}

// ------------------------------------------------------------------- qr

/// Room for a preview frame from any camera a phone or a laptop has, and no
/// more: the command runs on every tick of the preview, and the length prefix
/// it trusts comes from the page.
const MAX_FRAME_PIXELS: usize = 16_000_000;

/// The bytes of a picture arrive as a raw IPC body rather than as JSON —
/// a megabyte of pixels written out as a list of numbers would cost more to
/// parse than to decode.
fn raw_body<'a>(request: &'a tauri::ipc::Request<'_>) -> Result<&'a [u8]> {
    match request.body() {
        tauri::ipc::InvokeBody::Raw(bytes) => Ok(bytes),
        _ => Err(AppError::msg("ожидались двоичные данные картинки")),
    }
}

/// Read the QR codes out of a picture: what the file picker returned, or what
/// the gallery handed over.
///
/// What comes back goes straight into `add_links`, so a code carrying a share
/// link, a subscription URL or a base64 blob of either needs nothing special
/// here — the paste box already understands all three.
#[tauri::command]
pub fn scan_qr_image(request: tauri::ipc::Request<'_>) -> Result<Vec<String>> {
    qr::decode_image_file(raw_body(&request)?)
}

/// Split the wire format the preview sends: width and height as little-endian
/// `u32`, then one luminance byte per pixel.
///
/// The only place the two sides of the app agree on a layout by hand, so it is
/// separate from the command and pinned by tests. Raw luminance rather than a
/// re-encoded PNG because this runs several times a second while the preview is
/// open, and on a phone the encoding would cost more than the detection.
fn split_frame(body: &[u8]) -> Result<(usize, usize, &[u8])> {
    let Some(header) = body.get(..8) else {
        return Err(AppError::msg("кадр пришёл пустым"));
    };
    let width = u32::from_le_bytes(header[..4].try_into().unwrap()) as usize;
    let height = u32::from_le_bytes(header[4..].try_into().unwrap()) as usize;
    if width == 0 || height == 0 || width.saturating_mul(height) > MAX_FRAME_PIXELS {
        return Err(AppError::msg("кадр неправдоподобного размера"));
    }
    Ok((width, height, &body[8..]))
}

/// Read the QR codes out of one frame of the camera preview.
#[tauri::command]
pub fn scan_qr_frame(request: tauri::ipc::Request<'_>) -> Result<Vec<String>> {
    let (width, height, luma) = split_frame(raw_body(&request)?)?;
    Ok(qr::decode_luma(width, height, luma))
}

/// The bar the window shrinks into for «scan from the screen», in logical
/// pixels, and how far it sits from the edge of the work area. Same numbers as
/// the native Windows build uses.
#[cfg(desktop)]
const SCAN_BAR: (f64, f64) = (270.0, 80.0);
#[cfg(desktop)]
const SCAN_BAR_MARGIN: f64 = 16.0;
/// What the main window looked like before it became the bar. Window geometry
/// is not persisted anywhere, so the only copy of it is this one.
#[cfg(desktop)]
static SCAN_RETURN: parking_lot::Mutex<
    Option<(tauri::PhysicalSize<u32>, tauri::PhysicalPosition<i32>)>,
> = parking_lot::Mutex::new(None);

/// Turn «scan from the screen» on or off.
///
/// On, the window becomes a small bar above every other window: the code has to
/// be opened first — in a browser, in a chat — and only then is there anything
/// to photograph. The page keeps rendering; it just has 270×80 to do it in, and
/// draws the bar over everything else (`QrScanner.tsx`).
#[tauri::command]
pub fn set_screen_scan(app: AppHandle, on: bool) -> Result<()> {
    #[cfg(desktop)]
    {
        let Some(window) = app.get_webview_window("main") else {
            return Err(AppError::msg("окно не найдено"));
        };
        let wrap = |e: tauri::Error| AppError::msg(format!("окно: {e}"));

        if on {
            *SCAN_RETURN.lock() = Some((
                window.outer_size().map_err(wrap)?,
                window.outer_position().map_err(wrap)?,
            ));
            // The lower bound the window was built with would refuse the bar.
            window
                .set_min_size(None::<tauri::LogicalSize<f64>>)
                .map_err(wrap)?;
            window.set_resizable(false).map_err(wrap)?;
            window.set_always_on_top(true).map_err(wrap)?;
            // Windows has no frame to take off; the other two do, and a title
            // bar taller than the bar itself would be all one could see.
            #[cfg(not(windows))]
            window.set_decorations(false).map_err(wrap)?;
            window
                .set_size(tauri::LogicalSize::new(SCAN_BAR.0, SCAN_BAR.1))
                .map_err(wrap)?;
            place_scan_bar(&window)?;
        } else {
            window.set_always_on_top(false).map_err(wrap)?;
            #[cfg(not(windows))]
            window.set_decorations(true).map_err(wrap)?;
            window.set_resizable(true).map_err(wrap)?;
            window
                .set_min_size(Some(tauri::LogicalSize::new(960.0, 640.0)))
                .map_err(wrap)?;
            if let Some((size, position)) = SCAN_RETURN.lock().take() {
                window.set_size(size).map_err(wrap)?;
                window.set_position(position).map_err(wrap)?;
            }
        }
        let _ = window.set_focus();
        Ok(())
    }
    #[cfg(not(desktop))]
    {
        let _ = (app, on);
        Err(AppError::msg("режим доступен только на компьютере"))
    }
}

/// The bar goes to the right edge of the work area, halfway down: the far edge
/// is where it is least likely to end up covering the code itself.
#[cfg(desktop)]
fn place_scan_bar(window: &tauri::WebviewWindow) -> Result<()> {
    let monitor = window
        .current_monitor()
        .or_else(|_| window.primary_monitor())
        .map_err(|e| AppError::msg(format!("экран: {e}")))?;
    let Some(monitor) = monitor else { return Ok(()) };

    let scale = monitor.scale_factor();
    let area = monitor.work_area();
    let width = (SCAN_BAR.0 * scale) as i32;
    let height = (SCAN_BAR.1 * scale) as i32;
    let margin = (SCAN_BAR_MARGIN * scale) as i32;
    let x = (area.position.x + area.size.width as i32 - width - margin).max(area.position.x);
    let y = (area.position.y + (area.size.height as i32 - height) / 2).max(area.position.y);
    window
        .set_position(tauri::PhysicalPosition::new(x, y))
        .map_err(|e| AppError::msg(format!("окно: {e}")))?;
    Ok(())
}

/// Read the QR codes off the desktop itself — the usual case on a computer,
/// where the code is being shown by a browser or a messenger rather than
/// printed on paper.
///
/// The bar is taken out of the way first: small as it is, it is still on top of
/// the very screen being photographed.
#[tauri::command]
pub async fn scan_qr_screen(app: AppHandle) -> Result<Vec<String>> {
    #[cfg(desktop)]
    {
        let window = app.get_webview_window("main");
        let hidden = match &window {
            Some(w) => w.is_visible().unwrap_or(false) && w.hide().is_ok(),
            None => false,
        };
        // Long enough for the compositor to finish painting what was under us.
        tokio::time::sleep(Duration::from_millis(180)).await;
        let shots = crate::sys::screen::capture(&app).await;
        if hidden {
            if let Some(w) = &window {
                let _ = w.show();
                let _ = w.set_focus();
            }
        }
        let shots = shots?;

        // Detection over a few megapixels is long enough to be felt on the
        // runtime's thread, and there is nothing to await inside it.
        tokio::task::spawn_blocking(move || {
            let mut found: Vec<String> = Vec::new();
            for shot in shots {
                for text in qr::decode_luma(shot.width, shot.height, &shot.luma) {
                    if !found.contains(&text) {
                        found.push(text);
                    }
                }
            }
            found
        })
        .await
        .map_err(|e| AppError::msg(format!("снимок экрана: {e}")))
    }
    #[cfg(not(desktop))]
    {
        let _ = app;
        Err(AppError::msg("снимок экрана доступен только на компьютере"))
    }
}

#[tauri::command]
pub async fn delete_server(app: AppHandle, id: String) -> Result<()> {
    {
        let state = app.state::<AppState>();
        state.nodes.write().retain(|n| n.id != id);
        state.latency.write().remove(&id);
        state.save_nodes()?;
        state.save_ui()?;
    }
    emit_nodes(&app);
    restart_if_running(&app).await
}

#[tauri::command]
pub async fn update_server(app: AppHandle, node: ServerNode) -> Result<()> {
    {
        let state = app.state::<AppState>();
        let mut nodes = state.nodes.write();
        let Some(slot) = nodes.iter_mut().find(|n| n.id == node.id) else {
            return Err(AppError::msg("сервер не найден"));
        };
        *slot = node;
        drop(nodes);
        state.save_nodes()?;
    }
    emit_nodes(&app);
    restart_if_running(&app).await
}

/// Пока сервер не выбирали явно, выбранным считается первый в списке — и
/// перестановка молча сменила бы его. Поэтому перед ней выбор закрепляется:
/// порядок строк не повод подключаться к другому серверу.
fn pin_active(state: &AppState) -> Result<()> {
    let resolved = state.resolve_active_id();
    *state.active_id.write() = resolved;
    state.save_ui()
}

/// Переставить серверы в порядок `ids` — то, что пользователь собрал
/// перетаскиванием.
///
/// Ядро при этом не перезапускается, и это намеренно: теги запущенного
/// документа держатся в `state.tags` по идентификатору узла, а не по позиции,
/// так что и панель, и балансировщик после перестановки указывают туда же, куда
/// указывали. Новый порядок попадает в документ при следующем подключении —
/// рвать живое соединение ради порядка строк в списке не за что.
#[tauri::command]
pub async fn reorder_servers(app: AppHandle, ids: Vec<String>) -> Result<()> {
    {
        let state = app.state::<AppState>();
        pin_active(&state)?;
        let mut nodes = state.nodes.write();

        let rank: HashMap<&str, usize> = ids
            .iter()
            .enumerate()
            .map(|(index, id)| (id.as_str(), index))
            .collect();

        // Сортировка устойчивая, а неизвестные идентификаторы получают ранг за
        // концом списка: если подписка обновилась, пока тянули строку, её новые
        // узлы просто останутся в хвосте в своём порядке, а не перемешаются.
        let tail = ids.len();
        nodes.sort_by_key(|node| rank.get(node.id.as_str()).copied().unwrap_or(tail));

        drop(nodes);
        state.save_nodes()?;
    }
    emit_nodes(&app);
    Ok(())
}

/// Разложить узлы по разделам в порядке `order`, свои серверы — в конец.
///
/// Порядок разделов на экране — это порядок подписок, но вместе с ними должны
/// переезжать и узлы: из этого списка собирается документ ядра, и «по кругу»
/// обходил бы серверы в одном порядке, пока на экране стоял бы другой. Узел
/// подписки, которой больше нет, попадает к своим — ровно туда, куда его
/// кладёт и список.
fn reflow_nodes_by_subs(nodes: &mut Vec<ServerNode>, order: &[String]) {
    // Функцией, а не замыканием: время жизни ответа привязано к узлу, а
    // замыкание такую связь выразить не умеет.
    fn group_of<'a>(node: &'a ServerNode, order: &[String]) -> &'a str {
        match node.subscription_id.as_deref() {
            Some(id) if order.iter().any(|known| known == id) => id,
            _ => "",
        }
    }
    let mut reflowed: Vec<ServerNode> = Vec::with_capacity(nodes.len());
    for id in order {
        reflowed.extend(nodes.iter().filter(|n| group_of(n, order) == id).cloned());
    }
    reflowed.extend(nodes.iter().filter(|n| group_of(n, order).is_empty()).cloned());
    *nodes = reflowed;
}

/// Поставить подписки в порядок `ids` и вернуть то, что получилось. Сортировка
/// устойчивая: подписка, добавленная, пока тянули раздел, остаётся в хвосте.
fn sort_subs(subs: &mut [Subscription], ids: &[String]) -> Vec<String> {
    let rank: HashMap<&str, usize> = ids
        .iter()
        .enumerate()
        .map(|(index, id)| (id.as_str(), index))
        .collect();
    let tail = ids.len();
    subs.sort_by_key(|sub| rank.get(sub.id.as_str()).copied().unwrap_or(tail));
    subs.iter().map(|sub| sub.id.clone()).collect()
}

/// Переставить разделы — подписки целиком — в порядок `ids`.
///
/// Ядро не перезапускается по той же причине, что и при перестановке строк:
/// теги запущенного документа держатся по идентификаторам узлов, а не по
/// позициям.
#[tauri::command]
pub async fn reorder_subscriptions(app: AppHandle, ids: Vec<String>) -> Result<()> {
    {
        let state = app.state::<AppState>();
        pin_active(&state)?;
        // Замки берутся по одному: обновление подписки берёт сначала узлы, потом
        // подписки, и встречный порядок здесь однажды сцепился бы с ним намертво.
        let order = sort_subs(&mut state.subs.write(), &ids);
        reflow_nodes_by_subs(&mut state.nodes.write(), &order);
        state.save_subs()?;
        state.save_nodes()?;
    }
    emit_subs(&app);
    emit_nodes(&app);
    Ok(())
}

fn emit_nodes(app: &AppHandle) {
    let (resolved, via) = {
        let state = app.state::<AppState>();
        let nodes = state.nodes.read().clone();
        let _ = app.emit(EVT_NODES, nodes);
        (state.resolve_active_id(), warp_route(&state))
    };

    let handle = app.clone();
    tauri::async_runtime::spawn(async move {
        refresh_countries_via(&handle, via.as_deref()).await;
    });

    // The list just changed: it may have gained its first node, or lost the one
    // that was pinned. The core resolves this on its own when connecting, so
    // without syncing the status the UI would report "сервер не выбран" over a
    // perfectly working tunnel.
    let changed = {
        let state = app.state::<AppState>();
        let mut status = state.status.write();
        let changed = status.active_id != resolved;
        status.active_id = resolved;
        changed
    };
    if changed {
        emit_status(app);
    }
}

pub async fn refresh_countries(app: &AppHandle) {
    let via = {
        let state = app.state::<AppState>();
        warp_route(&state)
    };
    refresh_countries_via(app, via.as_deref()).await;
}

pub async fn refresh_countries_via(app: &AppHandle, proxy: Option<&str>) {
    let state = app.state::<AppState>();
    let outcome = geoip::resolve_nodes_via(&state, proxy).await;
    if let Some(err) = outcome.error {
        log_line(app, "warn", err);
    }
    if !outcome.countries.is_empty() {
        let _ = app.emit(EVT_COUNTRIES, outcome.countries);
    }
}

/// Push the subscription list, including plan usage. Needed because refreshes
/// also happen on a timer, with no UI action to hang a reload off.
fn emit_subs(app: &AppHandle) {
    let state = app.state::<AppState>();
    let subs = state.subs.read().clone();
    let _ = app.emit(EVT_SUBS, subs);
}

// ---------------------------------------------------------- subscriptions

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SubInput {
    pub name: String,
    pub url: String,
}

/// `https://panel.example.com:2096/subs/abc` → `panel.example.com:2096`.
fn host_of(url: &str) -> String {
    let without_scheme = url.split("://").nth(1).unwrap_or(url);
    let host = without_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or(without_scheme);
    if host.is_empty() {
        url.to_string()
    } else {
        host.to_string()
    }
}

// ------------------------------------------------------------------- warp

/// What the UI needs to know about the Cloudflare account behind both the WARP
/// layer and the standalone WARP node.
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WarpInfo {
    pub registered: bool,
    /// `free`, or `limited`/`unlimited` once a WARP+ licence is applied.
    pub account_type: String,
    pub license: String,
    pub created: String,
    /// Whether a node running on this account is in the server list.
    pub has_node: bool,
}

fn warp_info(state: &AppState) -> WarpInfo {
    let account = state.warp.read();
    WarpInfo {
        registered: account.is_usable(),
        account_type: account.account_type.clone(),
        license: account.license.clone(),
        created: account.created.clone(),
        has_node: state.nodes.read().iter().any(|n| n.protocol == Protocol::Wireguard),
    }
}

/// Локальный вход работающего ядра, если оно поднято.
///
/// Через него регистрация идёт тем же путём, что и трафик пользователя, — а
/// напрямую клиентский API Cloudflare пускают не все сети.
/// Пароль локального входа — секрет панели работающего ядра. После того как
/// приложение подхватило туннель, поднятый виджетом, это секрет из его
/// документа, а не `state.secret`.
fn route_secret(state: &AppState) -> String {
    state.clash.read().as_ref().map(|api| api.secret().to_string()).unwrap_or_else(|| state.secret.clone())
}

fn warp_route(state: &AppState) -> Option<String> {
    let connected = state.status.read().state == ConnState::Connected;
    connected.then(|| config::local_proxy_url(&state.settings.read(), &route_secret(state)))
}

/// The account, registering one on first use.
///
/// Registration is deliberately lazy: an install that never switches WARP on
/// never tells Cloudflare it exists.
async fn ensure_warp_account(app: &AppHandle) -> Result<WarpAccount> {
    {
        let state = app.state::<AppState>();
        let account = state.warp.read().clone();
        if account.is_usable() {
            return Ok(account);
        }
    }
    let via = warp_route(&app.state::<AppState>());
    let account = warp::register(via.as_deref()).await.map_err(|e| {
        // Напрямую клиентский API Cloudflare пускают не все сети, и это первое,
        // обо что спотыкается включение. Через поднятый туннель запрос уходит
        // сам — сказать об этом стоит здесь, а не оставлять «сетевую ошибку».
        if via.is_none() {
            AppError::msg(format!(
                "{e}. Cloudflare недоступен напрямую — подключитесь к серверу и включите WARP снова"
            ))
        } else {
            e
        }
    })?;
    {
        let state = app.state::<AppState>();
        *state.warp.write() = account.clone();
        state.save_warp()?;
    }
    Ok(account)
}

/// A WARP node still waiting for the account behind it — what a `warp://` link
/// parses into, since such a link carries no keys of its own.
fn needs_warp_account(node: &ServerNode) -> bool {
    node.protocol == Protocol::Wireguard && node.private_key.is_empty()
}

/// Copy an account's credentials onto a WARP node.
///
/// The entry point is left as it stands whenever the node already names one:
/// address and port are the part of a WARP node worth editing by hand, since
/// which of Cloudflare's ports survives a given network is a local question.
fn apply_warp_account(node: &mut ServerNode, account: &WarpAccount) {
    let refreshed = account.to_node(node.id.clone(), node.name.clone());
    node.private_key = refreshed.private_key;
    node.peer_public_key = refreshed.peer_public_key;
    node.local_v4 = refreshed.local_v4;
    node.local_v6 = refreshed.local_v6;
    node.reserved = refreshed.reserved;
    if node.address.is_empty() {
        node.address = refreshed.address;
        node.port = refreshed.port;
    }
}

/// Point every WARP node at the given account. Called after a re-registration,
/// so nodes carrying the retired keys do not quietly stop passing traffic.
fn rekey_warp_nodes(state: &AppState, account: &WarpAccount) -> bool {
    let mut nodes = state.nodes.write();
    let mut touched = false;
    for node in nodes.iter_mut().filter(|n| n.protocol == Protocol::Wireguard) {
        apply_warp_account(node, account);
        touched = true;
    }
    touched
}

#[tauri::command]
pub async fn warp_status(app: AppHandle) -> Result<WarpInfo> {
    Ok(warp_info(&app.state::<AppState>()))
}

/// Register an account if there is none yet. The layer itself is a setting, so
/// the frontend follows this with `save_settings`.
#[tauri::command]
pub async fn enable_warp(app: AppHandle) -> Result<WarpInfo> {
    ensure_warp_account(&app).await?;
    Ok(warp_info(&app.state::<AppState>()))
}

/// Throw the registration away and take a fresh one — a new key, and with it a
/// new address on the way out.
#[tauri::command]
pub async fn reset_warp(app: AppHandle) -> Result<WarpInfo> {
    let account = warp::register(warp_route(&app.state::<AppState>()).as_deref()).await?;
    let rekeyed = {
        let state = app.state::<AppState>();
        *state.warp.write() = account.clone();
        state.save_warp()?;
        let rekeyed = rekey_warp_nodes(&state, &account);
        if rekeyed {
            state.save_nodes()?;
        }
        rekeyed
    };
    if rekeyed {
        emit_nodes(&app);
    }
    // The running document carries the retired keys either way — through a node
    // or through the layer — so it has to be rebuilt.
    restart_if_running(&app).await?;
    Ok(warp_info(&app.state::<AppState>()))
}

/// Put WARP in the server list as a server of its own.
///
/// A second one would be pointless — both would share the single session
/// Cloudflare allows — so an existing WARP node is refreshed in place instead.
#[tauri::command]
pub async fn add_warp_node(app: AppHandle) -> Result<()> {
    let account = ensure_warp_account(&app).await?;
    {
        let state = app.state::<AppState>();
        if !rekey_warp_nodes(&state, &account) {
            let node = account.to_node(uuid::Uuid::new_v4().to_string(), "WARP".into());
            state.nodes.write().push(node);
        }
        state.save_nodes()?;
    }
    emit_nodes(&app);
    Ok(())
}

/// Fold a freshly fetched subscription into the server list.
///
/// The node a refresh re-issues is replaced **where it stands** rather than
/// dropped and re-appended. Two things ride on that. Ids, so the pinned server
/// and its measured latency survive a refresh — that part predates dragging.
/// And position: the order of the list is the user's own, arranged by hand, and
/// a nightly refresh that shuffled every server of a subscription back to the
/// bottom would quietly undo it.
fn merge_subscription_nodes(
    existing: Vec<ServerNode>,
    incoming: Vec<ServerNode>,
    sub_id: &str,
) -> Vec<ServerNode> {
    // `Option` per slot rather than a map keyed by fingerprint: a provider that
    // lists the same node twice should still yield two nodes, and each incoming
    // one may be claimed only once.
    let mut incoming: Vec<Option<ServerNode>> = incoming
        .into_iter()
        .map(|mut node| {
            node.subscription_id = Some(sub_id.to_string());
            Some(node)
        })
        .collect();

    let mut merged: Vec<ServerNode> = Vec::with_capacity(existing.len());
    for node in existing {
        // Manual servers and other subscriptions are not this refresh's
        // business; they keep their places untouched.
        if node.subscription_id.as_deref() != Some(sub_id) {
            merged.push(node);
            continue;
        }
        let key = node.fingerprint_key();
        let slot = incoming
            .iter_mut()
            .find(|candidate| candidate.as_ref().is_some_and(|n| n.fingerprint_key() == key));
        // No slot means the provider stopped serving this node, and it goes
        // away with it.
        if let Some(slot) = slot {
            let mut fresh = slot.take().expect("совпадение ищется только среди занятых мест");
            fresh.id = node.id;
            merged.push(fresh);
        }
    }

    // Whatever the provider has added since last time goes to the end, in the
    // order it listed them.
    merged.extend(incoming.into_iter().flatten());
    merged
}

#[tauri::command]
pub async fn add_subscription(app: AppHandle, input: SubInput) -> Result<ImportReport> {
    let id = uuid::Uuid::new_v4().to_string();
    {
        let state = app.state::<AppState>();
        state.subs.write().push(Subscription {
            id: id.clone(),
            name: if input.name.trim().is_empty() {
                // A full subscription URL is long and mostly opaque token; the
                // host alone identifies the panel and fits in a card.
                host_of(&input.url)
            } else {
                input.name.clone()
            },
            url: input.url.clone(),
            ..Default::default()
        });
        state.save_subs()?;
    }
    refresh_subscription(app, id).await
}

#[tauri::command]
pub async fn refresh_subscription(app: AppHandle, id: String) -> Result<ImportReport> {
    let (url, is_free) = {
        let state = app.state::<AppState>();
        let subs = state.subs.read();
        subs.iter()
            .find(|s| s.id == id)
            .map(|s| (s.url.clone(), s.free))
            .ok_or_else(|| AppError::msg("подписка не найдена"))?
    };

    let fetch = async {
        // У пула FREE адреса нет — есть списки двух репозиториев, сведённые в один, и
        // тарифа с заголовками тоже нет. Списки сами просят обновлять их раз в час.
        if is_free {
            let pool = free::fetch().await?;
            let report = link::ParseReport {
                nodes: pool.nodes,
                errors: pool.errors,
            };
            return Ok((report, pool.duplicates, None, 1, None));
        }

        let client = crate::net::http_builder()
            .timeout(Duration::from_secs(30))
            // A subscription URL is normally reachable without the tunnel; going
            // through a half-configured system proxy would deadlock the refresh.
            .no_proxy()
            .user_agent("Aurora-VPN/0.1 (sing-box)")
            .build()?;

        let response = client.get(&url).send().await?.error_for_status()?;

        // The plan status rides along in headers, so read them before the body
        // is consumed.
        let header = |name: &str| {
            response
                .headers()
                .get(name)
                .and_then(|value| value.to_str().ok())
                .map(str::to_owned)
        };
        let usage = header("subscription-userinfo").map(|raw| link::parse_user_info(&raw));
        let interval = header("profile-update-interval")
            .and_then(|raw| raw.trim().parse::<u32>().ok())
            .unwrap_or(0);
        let title = header("profile-title").and_then(|raw| link::parse_profile_title(&raw));

        let body = response.text().await?;
        Ok::<_, AppError>((link::parse_subscription(&body), 0, usage, interval, title))
    };

    let (report, skipped, usage, interval, title) = match fetch.await {
        Ok(result) => result,
        Err(e) => {
            let state = app.state::<AppState>();
            let mut subs = state.subs.write();
            if let Some(sub) = subs.iter_mut().find(|s| s.id == id) {
                sub.last_error = e.to_string();
            }
            drop(subs);
            let _ = state.save_subs();
            return Err(e);
        }
    };

    let fetched = report.nodes.len();

    {
        let state = app.state::<AppState>();
        let mut nodes = state.nodes.write();

        *nodes = merge_subscription_nodes(nodes.drain(..).collect(), report.nodes, &id);
        drop(nodes);

        let mut subs = state.subs.write();
        if let Some(sub) = subs.iter_mut().find(|s| s.id == id) {
            sub.node_count = fetched;
            sub.last_updated = chrono::Utc::now().to_rfc3339();
            sub.update_interval_hours = interval;

            // A fetch that succeeded but yielded nothing usable is not a success.
            // The toast explaining why is transient; without this the card would
            // just read "0 серверов" with no reason attached.
            sub.last_error = match (fetched, report.errors.first()) {
                (0, Some((_, reason))) => reason.clone(),
                _ => String::new(),
            };

            if let Some(usage) = usage {
                sub.upload = usage.upload;
                sub.download = usage.download;
                sub.total = usage.total;
                sub.expire = usage.expire;
                sub.has_usage = true;
            }
            // Only adopt the provider's title while the entry still carries the
            // placeholder name; a name the user typed is theirs to keep.
            if let Some(title) = title {
                if sub.name == sub.url {
                    sub.name = title;
                }
            }
        }
        drop(subs);

        state.save_nodes()?;
        state.save_subs()?;
    }

    emit_nodes(&app);
    emit_subs(&app);
    Ok(ImportReport {
        added: fetched,
        skipped,
        errors: report.errors,
    })
}

/// Включить пул FREE, а если он уже есть — обновить: второй такой же принёс бы
/// те же серверы дважды.
///
/// Согласие спрашивает интерфейс, до вызова. Пул, который при включении не
/// собрал ни одного сервера, не остаётся висеть пустым разделом — включение
/// просто не состоялось.
#[tauri::command]
pub async fn add_free_pool(app: AppHandle) -> Result<ImportReport> {
    let existing = {
        let state = app.state::<AppState>();
        let subs = state.subs.read();
        subs.iter().find(|s| s.free).map(|s| s.id.clone())
    };
    if let Some(id) = existing {
        return refresh_subscription(app, id).await;
    }

    let id = uuid::Uuid::new_v4().to_string();
    {
        let state = app.state::<AppState>();
        state.subs.write().push(Subscription {
            id: id.clone(),
            name: free::NAME.into(),
            url: free::SOURCE.into(),
            free: true,
            ..Default::default()
        });
        state.save_subs()?;
    }
    let report = refresh_subscription(app.clone(), id.clone()).await;
    if report.is_err() {
        {
            let state = app.state::<AppState>();
            state.subs.write().retain(|s| s.id != id);
            state.save_subs()?;
        }
        emit_subs(&app);
    }
    report
}

/// Часовой круг пула FREE: пока пул включён, он обновляется в начале каждого
/// часа по часам компьютера — бесплатные серверы живут недолго. Молча, как и
/// остальные фоновые обновления.
pub async fn keep_free_fresh(app: AppHandle) {
    // Когда обновление сорвалось в последний раз: следующая попытка в тот же
    // час — не раньше чем через `free::RETRY`.
    let mut failed_at: Option<Instant> = None;
    loop {
        let due = {
            let state = app.state::<AppState>();
            let subs = state.subs.read();
            subs.iter()
                .find(|s| s.free && s.enabled && free::due_now(&s.last_updated))
                .map(|s| s.id.clone())
        };
        let resting = failed_at.is_some_and(|at| at.elapsed() < free::RETRY);
        if let (Some(id), false) = (due, resting) {
            failed_at = match refresh_subscription(app.clone(), id).await {
                Ok(_) => None,
                Err(_) => Some(Instant::now()),
            };
        }
        tokio::time::sleep(free::TICK).await;
    }
}

/// Refresh every enabled subscription. Failures are collected rather than
/// aborting the sweep, so one dead provider cannot block the others.
#[tauri::command]
pub async fn refresh_all_subscriptions(app: AppHandle) -> Result<ImportReport> {
    let ids: Vec<String> = {
        let state = app.state::<AppState>();
        let subs = state.subs.read();
        subs.iter().filter(|s| s.enabled).map(|s| s.id.clone()).collect()
    };

    let mut total = ImportReport {
        added: 0,
        skipped: 0,
        errors: Vec::new(),
    };
    for id in ids {
        let name = {
            let state = app.state::<AppState>();
            let subs = state.subs.read();
            let name = subs
                .iter()
                .find(|s| s.id == id)
                .map(|s| s.name.clone())
                .unwrap_or_default();
            name
        };
        match refresh_subscription(app.clone(), id).await {
            Ok(report) => {
                total.added += report.added;
                total.errors.extend(report.errors);
            }
            Err(e) => total.errors.push((name, e.to_string())),
        }
    }
    Ok(total)
}

/// Refresh subscriptions whose contents have gone stale. Driven by a timer in
/// `lib.rs`; silent by design, since it runs without the user asking.
pub async fn refresh_stale_subscriptions(app: &AppHandle) {
    let (interval_min, candidates) = {
        let state = app.state::<AppState>();
        let interval = state.settings.read().sub_auto_update_min;
        let subs = state.subs.read();
        // У пула FREE свои часы — `keep_free_fresh`.
        let candidates: Vec<(String, String)> = subs
            .iter()
            .filter(|s| s.enabled && !s.free)
            .map(|s| (s.id.clone(), s.last_updated.clone()))
            .collect();
        (interval, candidates)
    };

    if interval_min == 0 {
        return;
    }
    let max_age = chrono::Duration::minutes(i64::from(interval_min));
    let now = chrono::Utc::now();

    for (id, last_updated) in candidates {
        let stale = match chrono::DateTime::parse_from_rfc3339(&last_updated) {
            Ok(when) => now.signed_duration_since(when.with_timezone(&chrono::Utc)) >= max_age,
            // Never fetched, or an unreadable timestamp: treat as due.
            Err(_) => true,
        };
        if stale {
            let _ = refresh_subscription(app.clone(), id).await;
        }
    }
}

#[tauri::command]
pub async fn delete_subscription(app: AppHandle, id: String) -> Result<()> {
    {
        let state = app.state::<AppState>();
        state.subs.write().retain(|s| s.id != id);
        state
            .nodes
            .write()
            .retain(|n| n.subscription_id.as_deref() != Some(id.as_str()));
        state.save_subs()?;
        state.save_nodes()?;
    }
    emit_nodes(&app);
    emit_subs(&app);
    restart_if_running(&app).await
}

// ---------------------------------------------------------------- latency

/// How many nodes a latency sweep dials at once.
const PROBE_PARALLEL: usize = 64;

/// Time a bare TCP handshake to the node. Used when the core is down, where the
/// Clash API is unavailable — it measures reachability, not proxy throughput.
async fn tcp_ping(host: &str, port: u16, timeout: Duration) -> Option<u32> {
    let target = format!("{host}:{port}");
    let started = Instant::now();
    match tokio::time::timeout(timeout, tokio::net::TcpStream::connect(target)).await {
        Ok(Ok(_)) => Some(started.elapsed().as_millis() as u32),
        _ => None,
    }
}

#[tauri::command]
pub async fn test_latency(app: AppHandle, ids: Vec<String>) -> Result<HashMap<String, Option<u32>>> {
    let (targets, api, tags, url) = {
        let state = app.state::<AppState>();
        let nodes = state.nodes.read();
        let wanted: Vec<(String, String, u16)> = nodes
            .iter()
            .filter(|n| ids.is_empty() || ids.contains(&n.id))
            .map(|n| (n.id.clone(), n.address.clone(), n.port))
            .collect();
        let api = state.clash.read().clone();
        let tags = state.tags.read().clone();
        let url = state.settings.read().latency_url.clone();
        (wanted, api, tags, url)
    };

    // Probe concurrently; a serial sweep over 40 nodes would take a minute.
    // But not all at once: the FREE pool alone is thousands of nodes, and as
    // many simultaneous dials overflow a home router's NAT table.
    let gate = std::sync::Arc::new(tokio::sync::Semaphore::new(PROBE_PARALLEL));
    let mut tasks = Vec::new();
    for (id, host, port) in targets {
        let api = api.clone();
        let tag = tags.get(&id).cloned();
        let url = url.clone();
        let gate = gate.clone();
        tasks.push(tokio::spawn(async move {
            let _permit = gate.acquire_owned().await;
            let value = match (api, tag) {
                (Some(api), Some(tag)) => api.delay(&tag, &url, 5000).await.unwrap_or(None),
                _ => tcp_ping(&host, port, Duration::from_secs(5)).await,
            };
            (id, value)
        }));
    }

    let mut results = HashMap::new();
    for task in tasks {
        if let Ok((id, value)) = task.await {
            results.insert(id, value);
        }
    }

    {
        let state = app.state::<AppState>();
        let mut latency = state.latency.write();
        for (id, value) in &results {
            latency.insert(id.clone(), *value);
        }
        let _ = app.emit(EVT_LATENCY, latency.clone());
    }
    Ok(results)
}

// ---------------------------------------------------------------- system

#[cfg(not(target_os = "android"))]
#[tauri::command]
pub async fn list_running_apps(include_system: bool) -> Result<Vec<procs::RunningApp>> {
    // Enumerating processes touches the whole process table; keep it off the UI thread.
    tokio::task::spawn_blocking(move || procs::running_apps(include_system))
        .await
        .map_err(|e| AppError::msg(format!("не удалось получить список процессов: {e}")))
}

/// Same command, different well: a sandboxed app cannot see other processes,
/// but it can list installed packages. `path` carries the package name — the
/// value the tun inbound's include/exclude lists match on.
#[cfg(target_os = "android")]
#[tauri::command]
pub async fn list_running_apps(
    app: AppHandle,
    include_system: bool,
) -> Result<Vec<procs::RunningApp>> {
    let packages = tokio::task::spawn_blocking(move || crate::core::android::list_packages(&app))
        .await
        .map_err(|e| AppError::msg(format!("не удалось получить список приложений: {e}")))??;
    Ok(packages
        .into_iter()
        .filter(|p| include_system || !p.system)
        .map(|p| procs::RunningApp {
            name: p.name,
            path: p.package,
            instances: 1,
            system: p.system,
        })
        .collect())
}

/// Icons for the picker's packages. The interface only asks on Android, where
/// a package name is something the OS can draw; desktop answers with none.
#[cfg(not(target_os = "android"))]
#[tauri::command]
pub async fn app_icons(packages: Vec<String>) -> Result<HashMap<String, String>> {
    let _ = packages;
    Ok(HashMap::new())
}

/// Rows ask in small batches as they scroll into view; drawing a few dozen
/// icons still takes the PackageManager a while, so not on the async runtime.
#[cfg(target_os = "android")]
#[tauri::command]
pub async fn app_icons(
    app: AppHandle,
    packages: Vec<String>,
) -> Result<HashMap<String, String>> {
    tokio::task::spawn_blocking(move || crate::core::android::app_icons(&app, packages))
        .await
        .map_err(|e| AppError::msg(format!("не удалось получить иконки приложений: {e}")))?
}

/// Live memory/CPU of the whole process family — GUI, WebView2 children, the
/// engines — so the user does not have to reassemble the total from scattered
/// Task Manager rows.
#[cfg(not(target_os = "android"))]
#[tauri::command]
pub async fn resource_usage() -> Result<Vec<procs::ResourceGroup>> {
    // Enumerating processes touches the whole process table; keep it off the UI thread.
    tokio::task::spawn_blocking(procs::resource_usage)
        .await
        .map_err(|e| AppError::msg(format!("не удалось измерить потребление ресурсов: {e}")))
}

/// On Android everything already lives in this one process (libbox is
/// in-process) and the OS shows the app as a single entry — nothing to fold.
#[cfg(target_os = "android")]
#[tauri::command]
pub async fn resource_usage() -> Result<Vec<procs::ResourceGroup>> {
    Ok(Vec::new())
}

#[tauri::command]
pub async fn get_logs(app: AppHandle) -> Result<Vec<LogLine>> {
    let state = app.state::<AppState>();
    let core = state.core.lock();
    let logs = core.logs.lock();
    Ok(logs.snapshot())
}

#[tauri::command]
pub async fn clear_logs(app: AppHandle) -> Result<()> {
    let state = app.state::<AppState>();
    let core = state.core.lock();
    core.logs.lock().clear();
    Ok(())
}

/// Render the document that *would* be used, for inspection and bug reports.
#[tauri::command]
pub async fn preview_config(app: AppHandle) -> Result<String> {
    let state = app.state::<AppState>();
    if state.status.read().state != ConnState::Connected {
        let _ = state.sync_core_engine();
    }
    let aura_native = core_runs_aura(&state);
    let nodes = nodes_for_core(&state)?;
    let settings = state.settings.read().clone();
    let split = state.split.read().clone();
    let active_id = state.resolve_active_id();

    // Preview the shape the tunnel would take, including the Xray hand-off, so
    // a bug report shows what the engines actually receive.
    #[cfg(not(target_os = "android"))]
    let xray_built = if aura_native {
        None
    } else {
        xray::build(
            &nodes,
            xray::DEFAULT_BASE_PORT,
            xray::log_level(&settings.log_level),
        )?
    };
    #[cfg(not(target_os = "android"))]
    let xray_ports = xray_built
        .as_ref()
        .map(|b| b.ports.clone())
        .unwrap_or_default();
    #[cfg(not(target_os = "android"))]
    let xray_exe = state.xray.lock().as_ref().map(|e| e.exe().to_path_buf());

    #[cfg(target_os = "android")]
    let xray_ports = HashMap::new();
    #[cfg(target_os = "android")]
    let xray_exe: Option<std::path::PathBuf> = None;

    let built = config::build_for(
        &BuildInput {
            nodes: &nodes,
            active_id: &active_id,
            settings: &settings,
            split: &split,
            clash_secret: "<hidden>",
            cache_path: &state.paths.cache_file,
            xray_ports: &xray_ports,
            xray_exe: xray_exe.as_deref(),
            // Preview what the current cache allows, not an optimistic view of it.
            rule_sets: &cached_rule_sets(&state.paths.rule_set_dir, &split),
            rule_set_dir: &state.paths.rule_set_dir,
            warp_chain: warp_chain_node(&state).as_ref(),
            #[cfg(target_os = "android")]
            log_file: &state.paths.log_file,
        },
        aura_native,
    )?;

    #[allow(unused_mut)]
    let mut text = serde_json::to_string_pretty(&built.json)?;
    #[cfg(not(target_os = "android"))]
    if let Some(xray) = xray_built {
        text.push_str("\n\n// ---- Xray (второй движок) ----\n");
        text.push_str(&serde_json::to_string_pretty(&xray.json)?);
    }
    Ok(text)
}

/// Drop every live connection so applications re-dial through the current route.
/// Useful right after changing rules, when long-lived sockets would otherwise
/// keep flowing down the old path.
#[tauri::command]
pub async fn close_connections(app: AppHandle) -> Result<()> {
    let api = {
        let state = app.state::<AppState>();
        let api = state.clash.read().clone();
        api
    };
    let Some(api) = api else {
        return Err(AppError::msg("нет активного подключения"));
    };
    api.close_connections().await
}

// ---------------------------------------------------------------- updates

/// GitHub repository the updater watches. Its releases carry the NSIS
/// installer produced by the `release` workflow.
const UPDATE_REPO: &str = "JustRin/aurora-vpn";

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateInfo {
    pub version: String,
    pub url: String,
    pub notes: String,
}

/// Download ticks for an in-flight `install_update`, throttled on this side so
/// a fast connection does not flood the IPC bridge. `total` is absent when the
/// server sent no Content-Length.
#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateProgress {
    pub downloaded: u64,
    pub total: Option<u64>,
}

/// `"v1.2.3-beta"` → `[1, 2, 3]`. Lenient on purpose: a tag that fails to
/// parse compares as `0.0.0` and therefore never triggers an update.
fn parse_version(v: &str) -> [u64; 3] {
    let mut out = [0u64; 3];
    let cleaned = v.trim().trim_start_matches(['v', 'V']);
    for (i, part) in cleaned.split('.').take(3).enumerate() {
        let digits: String = part.chars().take_while(|c| c.is_ascii_digit()).collect();
        out[i] = digits.parse().unwrap_or(0);
    }
    out
}

/// The release-asset suffix that installs on this machine.
fn installer_suffix() -> &'static str {
    if cfg!(windows) {
        "-setup.exe"
    } else if cfg!(target_os = "macos") {
        ".pkg"
    } else if cfg!(target_os = "android") {
        ".apk"
    } else {
        ".AppImage"
    }
}

/// Pick the asset for this platform, preferring the matching architecture when
/// a release ships more than one (the two macOS builds, for instance). Both
/// common spellings of each architecture are accepted, because the asset
/// naming convention has already changed once.
fn pick_installer_url(assets: &[Value]) -> Option<String> {
    let suffix = installer_suffix();
    // 32-bit ARM phones are still around: without their own row they would be
    // handed the x64 APK and refuse it as incompatible.
    let arch: &[&str] = match std::env::consts::ARCH {
        "aarch64" => &["aarch64", "arm64"],
        "arm" => &["arm32", "armv7"],
        _ => &["x64", "x86_64", "amd64"],
    };
    let named = |a: &&Value| {
        a["name"]
            .as_str()
            .is_some_and(|n| n.ends_with(suffix))
    };
    let candidates: Vec<&Value> = assets.iter().filter(named).collect();
    candidates
        .iter()
        .find(|a| {
            a["name"]
                .as_str()
                .is_some_and(|n| arch.iter().any(|m| n.contains(m)))
        })
        .or_else(|| candidates.first())
        .and_then(|a| a["browser_download_url"].as_str())
        .map(str::to_string)
}

/// The newest published release, if it is ahead of the running build.
///
/// Silence is deliberate for everything except transport errors: no releases
/// yet, a rate-limited API or a release without an installer asset are all
/// "no update", not failures the user can act on.
#[tauri::command]
pub async fn check_update(app: AppHandle) -> Result<Option<UpdateInfo>> {
    let current = app.package_info().version.to_string();
    let api = format!("https://api.github.com/repos/{UPDATE_REPO}/releases/latest");

    let resp = crate::net::http_client()
        .get(&api)
        .header("User-Agent", "aurora-vpn-updater")
        .header("Accept", "application/vnd.github+json")
        .timeout(Duration::from_secs(15))
        .send()
        .await
        .map_err(|e| AppError::msg(format!("проверка обновлений: {e}")))?;
    if !resp.status().is_success() {
        return Ok(None);
    }
    let release: Value = resp
        .json()
        .await
        .map_err(|e| AppError::msg(format!("проверка обновлений: {e}")))?;

    let tag = release["tag_name"].as_str().unwrap_or_default();
    if parse_version(tag) <= parse_version(&current) {
        return Ok(None);
    }

    let assets = release["assets"].as_array().cloned().unwrap_or_default();
    // A release without an asset for this platform still gets announced — the
    // release page is a perfectly good place to send the user instead.
    let url = match pick_installer_url(&assets) {
        Some(url) => url,
        None => match release["html_url"].as_str() {
            Some(page) => page.to_string(),
            None => return Ok(None),
        },
    };

    Ok(Some(UpdateInfo {
        version: tag.trim_start_matches(['v', 'V']).to_string(),
        url,
        notes: release["body"]
            .as_str()
            .unwrap_or_default()
            .chars()
            .take(2000)
            .collect(),
    }))
}

/// Скачать файл целиком, дозакачивая после обрывов.
///
/// Релизы GitHub отдаёт CDN, который понимает Range, а связь при скачивании
/// рвётся нередко — особенно без туннеля, когда до GitHub доходят через
/// дросселирующего провайдера. «error decoding response body» у reqwest —
/// ровно такой обрыв посреди тела ответа, и до сих пор он был приговором всей
/// загрузке. Теперь — поводом попросить остаток с того же байта.
async fn download_resumable(
    url: &str,
    mut progress: impl FnMut(u64, Option<u64>),
) -> Result<Vec<u8>> {
    const ATTEMPTS: u32 = 6;
    let client = crate::net::http_client();
    let mut bytes: Vec<u8> = Vec::new();
    let mut total: Option<u64> = None;
    let mut last_error = String::new();
    for attempt in 1..=ATTEMPTS {
        if attempt > 1 {
            tokio::time::sleep(Duration::from_secs(2 * u64::from(attempt - 1))).await;
        }
        let mut request = client
            .get(url)
            .header("User-Agent", "aurora-vpn-updater")
            .timeout(Duration::from_secs(600));
        if !bytes.is_empty() {
            request = request.header("Range", format!("bytes={}-", bytes.len()));
        }
        let mut resp = match request.send().await.and_then(|r| r.error_for_status()) {
            Ok(resp) => resp,
            Err(e) => {
                last_error = e.to_string();
                continue;
            }
        };
        if resp.status() == reqwest::StatusCode::PARTIAL_CONTENT {
            // «bytes 1234-99999/100000»: полный размер — после косой черты.
            total = resp
                .headers()
                .get(reqwest::header::CONTENT_RANGE)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.rsplit('/').next())
                .and_then(|v| v.parse().ok())
                .or(total);
        } else {
            // Сервер докачку не понял и прислал файл с начала.
            bytes.clear();
            total = resp.content_length();
        }
        let mut broken = false;
        loop {
            match resp.chunk().await {
                Ok(Some(chunk)) => {
                    bytes.extend_from_slice(&chunk);
                    progress(bytes.len() as u64, total);
                }
                Ok(None) => break,
                Err(e) => {
                    last_error = e.to_string();
                    broken = true;
                    break;
                }
            }
        }
        if !broken {
            if total.is_none_or(|t| bytes.len() as u64 >= t) {
                return Ok(bytes);
            }
            // Сервер закрыл соединение раньше конца файла — тот же обрыв.
            last_error = format!("получено {} из {} байт", bytes.len(), total.unwrap_or(0));
        }
    }
    Err(AppError::msg(format!(
        "не удалось скачать обновление ({ATTEMPTS} попыток): {last_error}. \
         Без туннеля до GitHub доходит не всегда — подключитесь и попробуйте ещё раз"
    )))
}

/// Where the installer package puts the app: non-relocatable by design (see
/// release.yml), so this is where the fresh build lives after an update,
/// whichever copy happens to be running now.
#[cfg(target_os = "macos")]
const INSTALLED_APP: &str = "/Applications/Aurora VPN.app";

/// The core binary of the freshly installed bundle, which needs its root bit
/// back (`elevate::grant_core_root`) once the installer has replaced it.
#[cfg(target_os = "macos")]
fn installed_core_path(core: &std::path::Path) -> std::path::PathBuf {
    let name = core
        .file_name()
        .map(|n| n.to_os_string())
        .unwrap_or_else(|| "sing-box".into());
    std::path::Path::new(INSTALLED_APP)
        .join("Contents")
        .join("MacOS")
        .join(name)
}

/// `installer -pkg` as root behind the system password dialog — the one step
/// of a macOS update that needs rights — and, in the same breath, the setuid
/// bit back on the new core when the old one carried it, so TUN survives the
/// update without a second prompt. The command-line installer does not run
/// the downloaded package through Gatekeeper, which is what used to make the
/// unsigned .pkg a two-step affair in the Installer app.
#[cfg(target_os = "macos")]
fn install_pkg(pkg: &std::path::Path, regrant: Vec<std::path::PathBuf>) -> Result<()> {
    let mut script = format!(
        "/usr/sbin/installer -pkg {} -target /",
        elevate::shell_quote(&pkg.to_string_lossy())
    );
    for core in regrant {
        let core = elevate::shell_quote(&core.to_string_lossy());
        script.push_str(&format!(
            " && (test ! -f {core} || (chown root:admin {core} && chmod 4750 {core}))"
        ));
    }
    elevate::run_as_root(&script).map(|_| ())
}

/// Start the installed bundle once this process is gone — earlier, and the
/// single-instance guard would hand the launch straight back to us. A shell
/// in its own process group, so our exit does not take it along.
#[cfg(target_os = "macos")]
fn relaunch_after_exit() {
    use std::os::unix::process::CommandExt;
    use std::process::Stdio;

    let script = format!(
        "while kill -0 {} 2>/dev/null; do sleep 0.2; done; /usr/bin/open {}",
        std::process::id(),
        elevate::shell_quote(INSTALLED_APP)
    );
    let _ = std::process::Command::new("/bin/sh")
        .arg("-c")
        .arg(script)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn();
}

/// Download the installer (streaming progress to the UI), release the tunnel
/// and the system proxy, then hand control to the platform's installer and
/// come back as the new build. Windows: a silent NSIS install (`/S /UPDATE
/// /R`) that restarts the app when the files are replaced. macOS: `installer
/// -pkg` behind the system password dialog, then a relaunch of the installed
/// bundle. Elsewhere the package (or the release page) opens in the browser —
/// an .AppImage install is inherently manual.
#[tauri::command]
pub async fn install_update(app: AppHandle, url: String) -> Result<()> {
    // The URL round-trips through the WebView; accept only GitHub's own
    // release hosts rather than trusting the IPC boundary.
    let trusted = url.starts_with("https://github.com/")
        || url.starts_with("https://objects.githubusercontent.com/");
    if !trusted {
        return Err(AppError::msg("недопустимый адрес обновления"));
    }

    let in_app = (cfg!(windows) && url.ends_with("-setup.exe"))
        || (cfg!(target_os = "macos") && url.ends_with(".pkg"));
    if !in_app {
        // Through the app handle, not the standalone helper: the helper shells
        // out to xdg-open & co., which do not exist on Android (os error 2) —
        // the plugin routes this through an Intent instead.
        return app
            .opener()
            .open_url(url, None::<&str>)
            .map_err(|e| AppError::msg(format!("не удалось открыть страницу загрузки: {e}")));
    }

    let mut last_tick = Instant::now();
    let bytes = download_resumable(&url, |downloaded, total| {
        if last_tick.elapsed() >= Duration::from_millis(150) {
            last_tick = Instant::now();
            let _ = app.emit(EVT_UPDATE_PROGRESS, UpdateProgress { downloaded, total });
        }
    })
    .await?;
    // A truncated download would install nothing but still kill the session.
    if bytes.len() < 1_000_000 {
        return Err(AppError::msg("скачанный установщик неполный — попробуйте ещё раз"));
    }
    // The closing tick is also the UI's cue to switch from «downloading» to
    // «installing».
    let done = bytes.len() as u64;
    let _ = app.emit(
        EVT_UPDATE_PROGRESS,
        UpdateProgress {
            downloaded: done,
            total: Some(done),
        },
    );

    let file_name = if cfg!(windows) {
        "aurora-vpn-update-setup.exe"
    } else {
        "aurora-vpn-update.pkg"
    };
    let path = std::env::temp_dir().join(file_name);
    std::fs::write(&path, &bytes)?;

    #[cfg(windows)]
    {
        // A silent installer does not ask about a running instance — it
        // hard-kills it, skipping RunEvent::Exit. Tear the session down first
        // so the adapter, the engines and the system proxy are already
        // released whatever happens to this process afterwards.
        let was_connected = {
            let state = app.state::<AppState>();
            let connected = state.status.read().state == ConnState::Connected;
            connected
        };
        shutdown(&app, "");

        // Through the shell, not CreateProcess: the per-machine installer
        // carries a `requireAdministrator` manifest, and only the shell can
        // raise the UAC prompt for it (otherwise: os error 740). /S — no
        // installer UI at all; /UPDATE — existing shortcuts and WebView2 are
        // kept as they are; /R — the freshly installed build is started when
        // the copy is done (unelevated; the startup hand-off re-elevates it
        // through the autostart task when one is registered). The prompt
        // blocks until answered, hence the dedicated thread.
        let launch = tauri::async_runtime::spawn_blocking(move || {
            elevate::shell_launch(&path, Some("/S /UPDATE /R"))
        })
        .await
        .map_err(|e| AppError::msg(format!("не удалось запустить установщик: {e}")))?;
        if let Err(e) = launch {
            // The UAC prompt was declined: put the session back the way it was.
            if was_connected {
                let _ = connect(app.clone()).await;
            }
            return Err(e);
        }

        // Let the Ok cross the IPC bridge, then exit; the teardown above
        // already did the real work, and RunEvent::Exit is idempotent.
        tauri::async_runtime::spawn(async move {
            tokio::time::sleep(Duration::from_millis(300)).await;
            app.exit(0);
        });
    }
    #[cfg(target_os = "macos")]
    {
        // Same order as Windows: the session comes down first, so the adapter
        // and the engines are released before the bundle under them changes.
        let (was_connected, regrant) = {
            let state = app.state::<AppState>();
            let connected = state.status.read().state == ConnState::Connected;
            let core_lock = state.core.lock();
            let sb = core_lock.exe().to_path_buf();
            let aura = core_lock.aura_exe().map(|p| p.to_path_buf());
            let had_root = elevate::core_has_root(&sb)
                || aura.as_deref().is_some_and(elevate::core_has_root);
            let mut list = Vec::new();
            if had_root {
                list.push(installed_core_path(&sb));
                list.push(
                    std::path::Path::new(INSTALLED_APP)
                        .join("Contents")
                        .join("MacOS")
                        .join("aura-engine"),
                );
            }
            (connected, list)
        };
        shutdown(&app, "");

        // The password dialog blocks until answered, hence the dedicated thread.
        let pkg = path.clone();
        let installed = tauri::async_runtime::spawn_blocking(move || install_pkg(&pkg, regrant))
        .await
        .map_err(|e| AppError::msg(format!("не удалось запустить установку: {e}")))?;
        let _ = std::fs::remove_file(&path);
        if let Err(e) = installed {
            // The password dialog was dismissed or the installer refused: put
            // the session back the way it was.
            if was_connected {
                let _ = connect(app.clone()).await;
            }
            return Err(e);
        }

        relaunch_after_exit();
        // Let the Ok cross the IPC bridge, then leave through RunEvent::Exit,
        // which is idempotent after the teardown above.
        tauri::async_runtime::spawn(async move {
            tokio::time::sleep(Duration::from_millis(300)).await;
            app.exit(0);
        });
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        // Unreachable: `in_app` is false everywhere else. Kept so the download
        // above compiles the same on every platform.
        let _ = std::fs::remove_file(&path);
    }
    Ok(())
}

/// Reveal the main window once the interface has actually painted.
///
/// The window starts hidden: showing it earlier means the user stares at an
/// empty white WebView for a beat before the dark UI replaces it.
#[tauri::command]
pub async fn app_ready(app: AppHandle) -> Result<()> {
    // Every window is created hidden, and a boot that wants the tray creates
    // no window at all — so by the time the frontend reports it has painted,
    // showing is always the right move.
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
        let _ = window.set_focus();
    }
    Ok(())
}

#[tauri::command]
pub async fn get_autostart() -> Result<AutostartMode> {
    Ok(autostart::current())
}

/// Register or clear launch-at-login. Returns the mode actually in force, which
/// lets the UI correct itself if the OS refused part of the request.
#[tauri::command]
pub async fn set_autostart(mode: AutostartMode) -> Result<AutostartMode> {
    // Registering the elevated variant writes to the system task store, so it
    // must not block the UI thread.
    tokio::task::spawn_blocking(move || autostart::apply(mode))
        .await
        .map_err(|e| AppError::msg(format!("не удалось изменить автозапуск: {e}")))??;
    Ok(autostart::current())
}

/// Keep the native window chrome in step with the in-page palette.
///
/// The palette itself lives in the frontend; this only receives the two facts
/// the OS needs. Repainting the background here is what stops the *next* launch
/// from opening on the previous theme's colour.
#[tauri::command]
pub async fn set_window_theme(app: AppHandle, dark: bool, background: String) -> Result<()> {
    let Some(window) = app.get_webview_window("main") else {
        return Ok(());
    };
    apply_window_theme(&window, dark, &background);
    Ok(())
}

pub fn apply_window_theme(window: &tauri::WebviewWindow, dark: bool, background: &str) {
    let theme = if dark {
        tauri::Theme::Dark
    } else {
        tauri::Theme::Light
    };
    let _ = window.set_theme(Some(theme));

    if let Some(color) = parse_hex_color(background) {
        let _ = window.set_background_color(Some(color));
    }
}

/// `#RRGGBB` → an opaque colour. Anything malformed is ignored rather than
/// substituted, so a bad value leaves the previous background intact.
fn parse_hex_color(text: &str) -> Option<tauri::window::Color> {
    let hex = text.trim().strip_prefix('#')?;
    if hex.len() != 6 {
        return None;
    }
    let channel = |range: std::ops::Range<usize>| u8::from_str_radix(&hex[range], 16).ok();
    Some(tauri::window::Color(
        channel(0..2)?,
        channel(2..4)?,
        channel(4..6)?,
        255,
    ))
}

#[tauri::command]
pub async fn is_elevated() -> Result<bool> {
    Ok(elevate::is_elevated())
}

/// macOS: one system password dialog, after which the core binary starts as
/// root on its own and TUN works — now, after autostart, on every launch until
/// the binary is replaced. The new rights go out through the status event so
/// the banners disappear at once.
#[tauri::command]
pub async fn grant_core_root(app: AppHandle) -> Result<()> {
    #[cfg(target_os = "macos")]
    {
        let cores = {
            let state = app.state::<AppState>();
            let core = state.core.lock();
            let mut list = vec![core.exe().to_path_buf()];
            if let Some(aura) = core.aura_exe() {
                list.push(aura.to_path_buf());
            }
            list
        };
        // The password dialog blocks until answered; keep it off the runtime.
        tauri::async_runtime::spawn_blocking(move || {
            let refs: Vec<&std::path::Path> = cores.iter().map(std::path::PathBuf::as_path).collect();
            elevate::grant_core_root(&refs)
        })
        .await
        .map_err(|e| AppError::msg(format!("не удалось выдать права ядру: {e}")))??;
        set_status(&app, |s| s.elevated = true);
        Ok(())
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = app;
        Err(AppError::msg(
            "выдача прав ядру поддерживается только на macOS",
        ))
    }
}

#[tauri::command]
pub async fn relaunch_elevated(app: AppHandle) -> Result<()> {
    // Order matters against the single-instance guard: `runas` only creates the
    // process after the user accepts the UAC prompt, so this instance releases
    // its lock — and the virtual adapter — long before the new one boots.
    elevate::relaunch_elevated()?;
    shutdown(&app, "");
    app.exit(0);
    Ok(())
}

/// Windows: open the system snip overlay in response to a PrintScreen press.
///
/// This app usually runs elevated (TUN needs it), and UIPI hides keystrokes
/// from lower-integrity listeners — so while our window has focus, the
/// Snipping Tool never learns that PrtScn was pressed and the key appears
/// dead. The webview does receive it, though, so the frontend relays the
/// press here and the overlay is launched by hand.
#[tauri::command]
pub async fn open_screen_snip() -> Result<()> {
    #[cfg(windows)]
    {
        // Honour the user's «PrtScn opens Snipping Tool» switch (on by default
        // in Windows 11). When it is off, the key means «copy the screen to the
        // clipboard», which the OS handles fine even over an elevated window —
        // popping the overlay then would be worse than doing nothing.
        use winreg::enums::HKEY_CURRENT_USER;
        use winreg::RegKey;
        let enabled = RegKey::predef(HKEY_CURRENT_USER)
            .open_subkey("Control Panel\\Keyboard")
            .and_then(|key| key.get_value::<u32, _>("PrintScreenKeyForSnippingEnabled"))
            .map(|value| value != 0)
            .unwrap_or(true);
        if enabled {
            tauri_plugin_opener::open_url("ms-screenclip:", None::<&str>)
                .map_err(|e| AppError::msg(format!("не удалось открыть «Ножницы»: {e}")))?;
        }
    }
    Ok(())
}

#[tauri::command]
pub async fn open_config_dir(app: AppHandle) -> Result<()> {
    let dir = {
        let state = app.state::<AppState>();
        state.store.dir().to_path_buf()
    };
    tauri_plugin_opener::open_path(dir.to_string_lossy().to_string(), None::<&str>)
        .map_err(|e| AppError::msg(format!("не удалось открыть папку: {e}")))
}

#[cfg(test)]
mod tests {
    use super::{
        installer_suffix, merge_subscription_nodes, parse_version, pick_installer_url, pin_active,
        reflow_nodes_by_subs, sort_subs, split_frame, split_import_text, ServerNode, Subscription,
    };
    use serde_json::json;

    fn section_node(name: &str, sub: Option<&str>) -> ServerNode {
        ServerNode {
            id: name.into(),
            name: name.into(),
            subscription_id: sub.map(str::to_string),
            ..Default::default()
        }
    }

    fn section(id: &str) -> Subscription {
        Subscription {
            id: id.into(),
            ..Default::default()
        }
    }

    fn node_names(nodes: &[ServerNode]) -> Vec<&str> {
        nodes.iter().map(|n| n.name.as_str()).collect()
    }

    #[test]
    fn a_section_moved_takes_its_servers_with_it() {
        // Список, который видно, и список, из которого собирается документ,
        // должны совпадать: иначе «по кругу» обходил бы серверы в одном
        // порядке, а на экране стоял бы другой.
        let mut subs = vec![section("s1"), section("s2")];
        let mut nodes = vec![
            section_node("A", Some("s1")),
            section_node("Свой", None),
            section_node("B", Some("s2")),
        ];

        let order = sort_subs(&mut subs, &["s2".to_string(), "s1".to_string()]);
        assert_eq!(order, vec!["s2".to_string(), "s1".to_string()]);
        reflow_nodes_by_subs(&mut nodes, &order);

        // Свои серверы всегда в конце — там же, где их показывает список.
        assert_eq!(node_names(&nodes), vec!["B", "A", "Свой"]);
    }

    #[cfg(not(target_os = "android"))]
    #[test]
    fn a_server_nobody_picked_stays_chosen_when_the_list_is_reordered() {
        // Без явного выбора выбран первый в списке: перетаскивание не должно
        // незаметно отправить следующее подключение на другой сервер.
        let dir = std::env::temp_dir().join("aurora-pin-active-tauri");
        let _ = std::fs::remove_dir_all(&dir);
        let state = crate::state::AppState::new(dir.clone(), "sing-box".into(), None, None).unwrap();
        *state.nodes.write() = vec![section_node("A", Some("s1")), section_node("B", Some("s2"))];
        *state.active_id.write() = "исчезнувший".into();

        pin_active(&state).unwrap();
        reflow_nodes_by_subs(
            &mut state.nodes.write(),
            &["s2".to_string(), "s1".to_string()],
        );

        assert_eq!(node_names(&state.nodes.read()), vec!["B", "A"]);
        assert_eq!(state.resolve_active_id(), "A");
        // И после перезапуска: выбор лежит на диске.
        let saved = std::fs::read_to_string(dir.join("ui.json")).unwrap();
        assert!(saved.contains("\"A\""), "{saved}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_subscription_added_during_the_drag_stays_in_the_tail() {
        let mut subs = vec![section("new"), section("s1"), section("s2")];
        let order = sort_subs(
            &mut subs,
            &["s2".to_string(), "s1".to_string(), "gone".to_string()],
        );
        assert_eq!(
            order,
            vec!["s2".to_string(), "s1".to_string(), "new".to_string()]
        );
    }

    #[test]
    fn a_node_of_a_subscription_that_is_gone_joins_the_manual_ones() {
        // Подписку удалили, а её узел ещё лежит в списке: он должен попасть к
        // своим, а не исчезнуть при перекладке.
        let mut nodes = vec![
            section_node("Осиротевший", Some("gone")),
            section_node("A", Some("s1")),
        ];
        reflow_nodes_by_subs(&mut nodes, &["s1".to_string()]);
        assert_eq!(node_names(&nodes), vec!["A", "Осиротевший"]);
    }

    #[test]
    fn subscription_urls_are_split_from_node_links() {
        let text = "vless://uuid@host:443?type=tcp#node\n  https://panel.example:2096/subs/token  \nмусор\nhttp://plain.example/sub";
        let (plain, urls) = split_import_text(text);
        assert_eq!(
            urls,
            vec![
                "https://panel.example:2096/subs/token".to_string(),
                "http://plain.example/sub".to_string(),
            ]
        );
        assert!(plain.contains("vless://uuid@host:443"));
        assert!(plain.contains("мусор"));
        assert!(!plain.contains("panel.example"));
    }

    #[test]
    fn version_ordering_survives_prefixes_and_suffixes() {
        assert!(parse_version("v0.1.2") > parse_version("0.1.1"));
        assert!(parse_version("1.0.0") > parse_version("v0.9.9"));
        assert_eq!(parse_version("v1.2.3-beta"), [1, 2, 3]);
        // Garbage must compare as 0.0.0 and never announce an update.
        assert_eq!(parse_version("latest"), [0, 0, 0]);
    }

    /// The layout `takeFrame` in `src/lib/qr.ts` writes. Both sides are hand
    /// written, so the agreement is worth a test on this one.
    #[test]
    fn a_camera_frame_is_split_into_its_size_and_its_pixels() {
        let mut body = Vec::from(3u32.to_le_bytes());
        body.extend_from_slice(&2u32.to_le_bytes());
        body.extend_from_slice(&[10, 20, 30, 40, 50, 60]);

        let (width, height, luma) = split_frame(&body).expect("a well-formed frame");
        assert_eq!((width, height), (3, 2));
        assert_eq!(luma, &[10, 20, 30, 40, 50, 60]);
    }

    #[test]
    fn a_frame_that_makes_no_sense_is_refused() {
        // Shorter than the header itself.
        assert!(split_frame(&[0, 0, 0]).is_err());
        // Zero on either side.
        let mut empty = Vec::from(0u32.to_le_bytes());
        empty.extend_from_slice(&8u32.to_le_bytes());
        assert!(split_frame(&empty).is_err());
        // A size no camera produces, and no machine should try to allocate.
        let mut huge = Vec::from(u32::MAX.to_le_bytes());
        huge.extend_from_slice(&u32::MAX.to_le_bytes());
        assert!(split_frame(&huge).is_err());
    }

    #[test]
    fn installer_pick_matches_platform_and_architecture() {
        let asset = |name: &str| {
            json!({
                "name": name,
                "browser_download_url": format!("https://github.com/x/y/releases/download/v1/{name}")
            })
        };
        // One asset per platform/arch, both architecture spellings represented.
        let assets = vec![
            asset("AuroraVPN-1.0.0-windows-x64-setup.exe"),
            asset("AuroraVPN-1.0.0-linux-x64.AppImage"),
            asset("AuroraVPN-1.0.0-linux-x64.deb"),
            asset("AuroraVPN-1.0.0-macos-arm64.pkg"),
            asset("AuroraVPN-1.0.0-macos-x64.pkg"),
        ];

        let url = pick_installer_url(&assets).expect("an installer for the host platform");
        assert!(url.ends_with(installer_suffix()), "{url}");

        // On every platform the pick must be a concrete asset, never a page.
        assert!(url.starts_with("https://github.com/"));

        // The architecture preference kicks in whenever two assets share the
        // platform suffix (the macOS pair here).
        if cfg!(target_os = "macos") {
            let marker = if std::env::consts::ARCH == "aarch64" { "arm64" } else { "x64" };
            assert!(url.contains(marker), "{url}");
        }
    }

    // ------------------------------------------- обновление подписки на месте

    fn sub_node(name: &str, id: &str, address: &str, sub: Option<&str>) -> ServerNode {
        ServerNode {
            id: id.into(),
            name: name.into(),
            protocol: crate::model::Protocol::Vless,
            address: address.into(),
            port: 443,
            uuid: "b831381d-6324-4d53-ad4f-8cda48b30811".into(),
            subscription_id: sub.map(str::to_string),
            ..Default::default()
        }
    }

    #[test]
    fn a_refresh_keeps_every_node_where_the_user_put_it() {
        // Порядок в списке — ручной, собранный перетаскиванием. Обновление,
        // сбрасывающее узлы подписки в конец, молча его отменяло бы.
        let existing = vec![
            sub_node("B", "b", "b.example", Some("s1")),
            sub_node("Свой", "m", "manual.example", None),
            sub_node("A", "a", "a.example", Some("s1")),
        ];
        // Провайдер отдаёт их в своём порядке — он ничего не решает.
        let incoming = vec![
            sub_node("A", "new-a", "a.example", None),
            sub_node("B", "new-b", "b.example", None),
        ];

        let merged = merge_subscription_nodes(existing, incoming, "s1");
        let order: Vec<&str> = merged.iter().map(|n| n.name.as_str()).collect();
        assert_eq!(order, vec!["B", "Свой", "A"]);
        // Идентификаторы переживают обновление: на них держатся закреплённый
        // сервер и измеренная задержка.
        assert_eq!(merged[0].id, "b");
        assert_eq!(merged[2].id, "a");
        assert!(merged.iter().all(|n| n.subscription_id.is_some() == (n.id != "m")));
    }

    #[test]
    fn a_node_the_provider_dropped_goes_away_and_a_new_one_lands_at_the_end() {
        let existing = vec![
            sub_node("A", "a", "a.example", Some("s1")),
            sub_node("Ушедший", "gone", "gone.example", Some("s1")),
        ];
        let incoming = vec![
            sub_node("A", "x", "a.example", None),
            sub_node("Новый", "y", "new.example", None),
        ];

        let merged = merge_subscription_nodes(existing, incoming, "s1");
        let order: Vec<&str> = merged.iter().map(|n| n.name.as_str()).collect();
        assert_eq!(order, vec!["A", "Новый"]);
        assert_eq!(merged[0].id, "a");
    }

    #[test]
    fn another_subscriptions_nodes_are_not_touched_by_this_refresh() {
        let existing = vec![
            sub_node("Чужой", "o", "other.example", Some("s2")),
            sub_node("A", "a", "a.example", Some("s1")),
        ];
        let incoming = vec![sub_node("A", "x", "a.example", None)];

        let merged = merge_subscription_nodes(existing, incoming, "s1");
        assert_eq!(merged.len(), 2);
        assert_eq!(merged[0].id, "o");
        assert_eq!(merged[0].subscription_id.as_deref(), Some("s2"));
    }

    #[test]
    fn a_provider_listing_the_same_node_twice_still_yields_two() {
        // Совпадение ищется по одному разу на входящий узел: иначе дубль в
        // выдаче панели молча схлопывался бы, и счётчик серверов расходился бы
        // со списком.
        let existing = vec![sub_node("A", "a", "a.example", Some("s1"))];
        let incoming = vec![
            sub_node("A", "x", "a.example", None),
            sub_node("A-копия", "y", "a.example", None),
        ];

        let merged = merge_subscription_nodes(existing, incoming, "s1");
        assert_eq!(merged.len(), 2);
        assert_eq!(merged[0].id, "a");
    }
}
