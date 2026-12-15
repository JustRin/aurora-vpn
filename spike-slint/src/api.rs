//! Every operation the UI can trigger.
//!
//! Guards from `parking_lot` are deliberately scoped inside blocks: an async
//! command that held one across `.await` would not be `Send`, and would also
//! stall the core supervisor for the duration of a network round-trip.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use crate::app::{AppHandle, Event};
use crate::core::balancer::{self, Brain, Reason, Step};
use crate::core::clash::ClashApi;
use crate::core::config::{self, BuildInput, TAG_PROXY};
use crate::core::geoip;
use crate::core::log::LogLine;
use crate::core::probe;
use crate::core::ruleset;
#[cfg(not(target_os = "android"))]
use crate::core::process::{CoreSupervisor, Engine};
#[cfg(not(target_os = "android"))]
use crate::core::xray;
use crate::error::{AppError, Result};
use crate::free;
use crate::link;
use crate::model::{Protocol, ServerNode};
use crate::settings::{Balancer, Settings, SplitConfig, Subscription, TunnelMode};
use crate::state::{AppState, ConnState, Link, Status, Traffic};
use crate::warp::WarpAccount;
use crate::sys::autostart::{self, AutostartMode};
use crate::sys::{elevate, sysproxy};

/// Сговор ядра с интерфейсом, как `ELEVATION_REQUIRED`: подключение прервано
/// не ошибкой, а вопросом — окно уже спрашивает про ядро от прошлого сеанса.
/// До всплывашки эта строка доходить не должна (bind.rs, `silent`).
#[cfg(not(target_os = "android"))]
pub const ORPHAN_CORE: &str = "ORPHAN_CORE";

// ---------------------------------------------------------------- payloads

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Snapshot {
    pub settings: Settings,
    pub nodes: Arc<Vec<ServerNode>>,
    pub countries: Arc<geoip::CountryMap>,
    pub subscriptions: Vec<Subscription>,
    pub split: SplitConfig,
    pub status: Status,
    pub traffic: Traffic,
    pub latency: HashMap<String, Option<u32>>,
    pub active_id: String,
    pub core_version: String,
    /// Read back from the OS, not from settings — the user may have removed the
    /// registry value or the scheduled task behind our back.
    pub autostart: AutostartMode,
    /// Заведён ли уже анонимный аккаунт Cloudflare: от этого зависит, спросит
    /// ли первое включение WARP согласия.
    pub warp_registered: bool,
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
    let state = app.state();
    let status = state.status.read().clone();
    let _ = app.emit(Event::Status(status));
}

fn set_status(app: &AppHandle, mutate: impl FnOnce(&mut Status)) {
    {
        let state = app.state();
        let mut status = state.status.write();
        mutate(&mut status);
    }
    emit_status(app);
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
    let state = app.state();
    let core = state.core.lock();
    let logs = core.logs.lock();
    logs.snapshot()
        .iter()
        .rev()
        .find(|line| {
            matches!(line.level.as_str(), "fatal" | "error" | "panic")
                && !crate::core::log::is_connection_churn(&line.text)
        })
        .map(|line| line.text.clone())
}

/// Дождаться панель управления, глядя на само ядро, а не только на часы.
///
/// Панель поднимается последней — после TUN-адаптера и маршрутов, чья первая
/// установка на Windows легко переживает жёсткие 12 секунд (драйвер wintun,
/// антивирусные фильтры). Прежний таймаут в этот момент убивал здоровое ядро —
/// уже принимавшее соединения — и показывал вместо причины последнюю ERROR-
/// строку журнала: случайный сетевой мусор. Поэтому пока процесс жив, ждём
/// дольше; а мёртвый — наоборот, не заставляет высиживать таймаут до конца.
async fn await_control_plane(app: &AppHandle, api: &ClashApi) -> std::result::Result<(), String> {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if api.version().await.is_ok() {
            return Ok(());
        }
        let alive = {
            let state = app.state();
            let mut core = state.core.lock();
            core.is_running()
        };
        if !alive {
            return Err(core_error_line(app).unwrap_or_else(|| {
                "ядро неожиданно завершилось при запуске — подробности в журнале".into()
            }));
        }
        if Instant::now() >= deadline {
            return Err(
                "ядро запущено, но панель управления не ответила за 30 с — подробности в журнале"
                    .into(),
            );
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
fn effective_nodes(state: &AppState, ids: &[String]) -> Arc<Vec<ServerNode>> {
    // В обычном сеансе подходит тот же неизменяемый снимок, что уже есть
    // у интерфейса. Копия нужна только для выборки или реальной правки.
    let mut nodes = state.nodes.read().clone();
    if !ids.is_empty() {
        let wanted: HashSet<_> = ids.iter().collect();
        let mut selected = Vec::with_capacity(wanted.len().min(nodes.len()));
        selected.extend(nodes.iter().filter(|n| wanted.contains(&n.id)).cloned());
        nodes = Arc::new(selected);
    }
    let overrides = state.engine_overrides.read();
    if !overrides.is_empty() {
        for i in 0..nodes.len() {
            let node = &nodes[i];
            if overrides.get(&node.id).map(String::as_str) == Some(node.encryption()) {
                Arc::make_mut(&mut nodes)[i].set_encryption("none");
            }
        }
    }
    nodes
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
fn nodes_for_core(state: &AppState, ids: &[String]) -> Result<Arc<Vec<ServerNode>>> {
    let mut nodes = effective_nodes(state, ids);
    {
        let rejected = state.xray_rejected.read();
        if !rejected.is_empty() {
            Arc::make_mut(&mut nodes).retain(|n| !rejected.contains(&n.id));
        }
    }
    if nodes.iter().any(ServerNode::needs_awg_core) && !core_runs_awg(state) {
        Arc::make_mut(&mut nodes).retain(|n| !n.needs_awg_core());
        if nodes.is_empty() {
            return Err(AppError::msg(AWG_CORE_MISSING));
        }
    }
    if nodes.iter().any(ServerNode::needs_aura) && !core_runs_aura(state) {
        Arc::make_mut(&mut nodes).retain(|n| !n.needs_aura());
        if nodes.is_empty() {
            return Err(AppError::msg(VEIL_NEEDS_AURA));
        }
    }
    Ok(nodes)
}

/// Veil знает только aura-engine: на sing-box его узел уронил бы весь конфиг.
#[cfg(not(target_os = "android"))]
fn core_runs_aura(state: &AppState) -> bool {
    state.core.lock().engine() == crate::core::process::Engine::Aura
}
#[cfg(target_os = "android")]
fn core_runs_aura(_: &AppState) -> bool {
    false
}

const VEIL_NEEDS_AURA: &str = "серверам Veil нужен движок Aura — включите его в настройках      (на Android Veil пока не работает)";

/// Say which AmneziaWG nodes [`nodes_for_core`] is about to leave out.
fn warn_about_awg_core(app: &AppHandle) {
    let state = app.state();
    let names: Vec<String> = state
        .nodes
        .read()
        .iter()
        .filter(|n| n.needs_awg_core())
        .map(|n| format!("«{}»", n.name))
        .collect();
    if !names.is_empty() && !core_runs_awg(state) {
        log_line(
            app,
            "warn",
            format!("пропущены узлы {}: {AWG_CORE_MISSING}", names.join(", ")),
        );
    }
}

/// No second engine on Android: nodes that need Xray are carried by sing-box
/// with the extra layer dropped (`can_fall_back_to_singbox`), the rest fail
/// with a readable log line. Building libxray is tracked separately.
#[cfg(target_os = "android")]
fn start_xray_if_needed(_app: &AppHandle) -> Result<HashMap<String, u16>> {
    Ok(HashMap::new())
}

/// Start the Xray engine if any node needs it, and report the loopback ports it
/// listens on. Returns an empty map when aura-engine is active (Aura speaks
/// XHTTP, VLESS Encryption and MASQUE natively) or when sing-box needs no Xray.
#[cfg(not(target_os = "android"))]
fn start_xray_if_needed(app: &AppHandle) -> Result<HashMap<String, u16>> {
    let state = app.state();
    // Встроенный aura-engine сам умеет XHTTP, VLESS Encryption и MASQUE —
    // фоновый процесс xray.exe ему вообще не нужен.
    if core_runs_aura(state) {
        if let Some(engine) = state.xray.lock().as_mut() {
            engine.stop();
        }
        state.xray_ports.write().clear();
        state.xray_rejected.write().clear();
        return Ok(HashMap::new());
    }

    let (manual, log_level) = {
        let settings = state.settings.read();
        (settings.balancer == Balancer::Manual, settings.log_level.clone())
    };
    // В ручном режиме копируем для Xray только выбранный узел.
    let active = manual.then(|| state.resolve_active_id());
    let mut nodes = effective_nodes(state, active.as_slice());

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
        crate::store::write_json(&config_path, &built.json)?;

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
        Arc::make_mut(&mut nodes).retain(|n| n.id != id);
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
        let _ = log_app.emit(Event::Log(LogLine {
                text: format!("xray: {}", line.text),
                ..line
            }));
    })?;

    *state.xray_ports.write() = built.ports.clone();
    Ok(built.ports)
}

/// Geo sets already on disk, without touching the network.
fn cached_rule_sets(dir: &std::path::Path, split: &SplitConfig) -> HashSet<String> {
    required_rule_sets(split)
        .into_iter()
        .filter(|spec| ruleset::cached(&ruleset::path_for(dir, &spec.tag)))
        .map(|spec| spec.tag)
        .collect()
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

/// Render the current model into a sing-box document and remember the tag map.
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

fn build_and_write(
    state: &AppState,
    xray_ports: &HashMap<String, u16>,
    rule_sets: &HashSet<String>,
) -> Result<()> {
    let settings = state.settings.read().clone();
    let split = state.split.read().clone();
    let active_id = state.resolve_active_id();
    #[cfg(not(target_os = "android"))]
    let xray_exe = state.xray.lock().as_ref().map(|e| e.exe().to_path_buf());
    #[cfg(target_os = "android")]
    let xray_exe: Option<std::path::PathBuf> = None;
    let warp_chain = warp_chain_node(state);

    let aura_native = core_runs_aura(state);
    // В ручном режиме Aura стартует с одним активным узлом вместо тысяч из
    // FREE-списка: остальные подгружаются в селектор на лету при переключении
    // и пробируются временным обработчиком без удержания в памяти.
    let only_active = aura_native
        && settings.balancer == Balancer::Manual
        && warp_chain.is_none()
        && !active_id.is_empty();
    let nodes = if only_active {
        nodes_for_core(state, std::slice::from_ref(&active_id))?
    } else {
        nodes_for_core(state, &[])?
    };
    let input = BuildInput {
        nodes: &nodes,
        active_id: &active_id,
        settings: &settings,
        split: &split,
        clash_secret: &state.secret,
        cache_path: &state.paths.cache_file,
        xray_ports,
        xray_exe: xray_exe.as_deref(),
        rule_sets,
        rule_set_dir: &state.paths.rule_set_dir,
        warp_chain: warp_chain.as_ref(),
        #[cfg(target_os = "android")]
        log_file: &state.paths.log_file,
    };
    std::fs::create_dir_all(&state.paths.work_dir)?;
    if aura_native {
        let (tags, candidates) = config::write_aura(&input, &state.paths.config_file)?;
        *state.tags.write() = tags.into_iter().collect();
        *state.candidates.write() = candidates;
        *state.probe.write() = None;
        return Ok(());
    }

    let built = config::build(&input)?;
    drop(nodes);

    // Замерочный вход — только у sing-box: Aura мерит тёплым соединением сама.
    let mut json = built.json;
    let mut access = None;
    #[cfg(not(target_os = "android"))]
    if state.core.lock().engine() == crate::core::process::Engine::SingBox {
        if let Some(port) = free_port() {
            let tags: Vec<String> = built.tags.iter().map(|(_, tag)| tag.clone()).collect();
            let granted = probe::ProbeAccess::new(port);
            probe::install(&mut json, &tags, &granted);
            access = Some(granted);
        }
    }
    *state.tags.write() = built.tags.into_iter().collect();
    *state.candidates.write() = built.candidates;
    *state.probe.write() = access;

    crate::store::write_json(&state.paths.config_file, &json)
}

/// Sample the counters once a second and turn them into a rate.
fn spawn_traffic_poller(app: AppHandle, session: u64) {
    tokio::spawn(async move {
        let mut previous: Option<(u64, u64, Instant)> = None;
        let mut failures: u32 = 0;

        loop {
            tokio::time::sleep(Duration::from_secs(1)).await;

            let (api, still_ours, uptime_ms) = {
                let state = app.state();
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
                let state = app.state();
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
                        let state = app.state();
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
                let state = app.state();
                if state.session.load(Ordering::SeqCst) != session {
                    return;
                }
                *state.traffic.write() = traffic;
                let server = active_server_context(state);
                let cur_lat = state.latency.read().get(&server.id).copied().flatten();
                state
                    .stats
                    .record_tick(now_ms(), elapsed_secs, server, &snap, cur_lat);
            }
            let _ = app.emit(Event::Traffic(traffic));
        }
    });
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
    let detail = core_error_line(app)
        .unwrap_or_else(|| "ядро неожиданно завершилось — подробности в журнале".into());

    let fast = uptime_ms.map(|u| u < FAST_CRASH_WINDOW_MS).unwrap_or(true);
    let strikes = {
        let state = app.state();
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

    let _ = app.emit(Event::Log(LogLine {
        seq: 0,
        level: "warn".into(),
        text: format!("ядро аварийно завершилось ({detail}) — перезапускаю туннель"),
    }));
    // Ядро упало, пока трафик шёл через хрупкий узел (vmess+ws: неудачный
    // дозвон роняет процесс) — для балансировщика это смерть узла. После
    // перезапуска он уйдёт с него, а не будет ронять ядро снова и снова.
    {
        let state = app.state();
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
    tokio::spawn(async move {
        // Let the engines finish their own start-up before judging them.
        tokio::time::sleep(Duration::from_secs(3)).await;

        let (ports, nodes, active_id) = {
            let state = app.state();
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
            (state.xray_ports.read().clone(), state.nodes.read().clone(), active)
        };
        if ports.is_empty() {
            return;
        }
        // Проверяем только активный узел, чтобы не рассылать фоновые пробы
        // по десяткам/сотням неиспользуемых серверов из подписки.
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
                demoted.push((id.clone(), node.encryption().to_string(), node.name.clone()));
            } else {
                let why = if node.protocol == Protocol::Masque { "MASQUE" } else { "XHTTP" };
                let _ = app.emit(Event::Log(LogLine {
                        seq: 0,
                        level: "warn".into(),
                        text: format!(
                            "узел «{}» не отвечает через Xray, а замена движка для него невозможна ({why})",
                            node.name
                        ),
                    }));
            }
        }
        if demoted.is_empty() {
            return;
        }

        {
            let state = app.state();
            if state.session.load(Ordering::SeqCst) != session {
                return;
            }
            let mut overrides = state.engine_overrides.write();
            for (id, encryption, name) in &demoted {
                overrides.insert(id.clone(), encryption.clone());
                let _ = app.emit(Event::Log(LogLine {
                        seq: 0,
                        level: "warn".into(),
                        text: format!(
                            "узел «{name}»: сервер не принял VLESS Encryption — переключаю на классический VLESS через sing-box"
                        ),
                    }));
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
    let state = app.state();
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
    let _ = std::fs::remove_file(&state.paths.pid_file);
    *state.clash.write() = None;
    *state.balancer.lock() = None;
    *state.tags.write() = HashMap::new();
    *state.candidates.write() = Vec::new();
    *state.probe.write() = None;
    *state.xray_ports.write() = HashMap::new();
    *state.xray_rejected.write() = HashSet::new();
    *state.traffic.write() = Traffic::default();

    // Only touch the system proxy if this app is the one that switched it on —
    // a user's own proxy configuration must survive a disconnect untouched.
    let ours = state.status.read().system_proxy;
    if ours {
        let _ = sysproxy::disable();
    }

    {
        let mut status = state.status.write();
        status.state = if message.is_empty() {
            ConnState::Disconnected
        } else {
            ConnState::Error
        };
        status.message = message.to_string();
        status.since_ms = None;
        status.routed_id.clear();
        status.link = Link::Connecting;
        status.system_proxy = false;
    }
    let _ = app.emit(Event::Traffic(Traffic::default()));
    emit_status(app);
    // После остановки встроенного Aura и сброса рабочих таблиц возвращаем
    // освобождённые страницы системе.
    crate::sys::procs::trim_memory();
}

// --------------------------------------------------------------- balancer

/// Строка в журнал от самого приложения — рядом со строками ядра.
fn log_line(app: &AppHandle, level: &str, text: impl Into<String>) {
    app.emit(Event::Log(LogLine {
        seq: 0,
        level: level.into(),
        text: text.into(),
    }));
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
fn install_brain(state: &AppState) -> Option<String> {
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
    let routed = brain.routed().to_string();
    *guard = Some(brain);
    state.balancer_wake.notify_one();
    Some(routed)
}

/// Стратегию сменили при живом подключении: ядро не трогают, меняется только
/// автомат.
fn apply_balancer_settings(app: &AppHandle) {
    let state = app.state();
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
    install_brain(state);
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
    let (previous, name, since_ms) = {
        let state = app.state();
        let mut status = state.status.write();
        if status.state != ConnState::Connected || status.link == next {
            return;
        }
        let previous = std::mem::replace(&mut status.link, next);
        let routed = status.routed_id.clone();
        let since_ms = status.since_ms;
        drop(status);
        let name = state
            .nodes
            .read()
            .iter()
            .find(|n| n.id == routed)
            .map(|n| n.name.clone())
            .unwrap_or_default();
        (previous, name, since_ms)
    };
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
        Link::Up if previous == Link::Connecting => {
            if let Some(since) = since_ms {
                let elapsed = (now_ms() - since).max(0);
                log_line(app, "info", format!("связь подтверждена через {elapsed} мс после запуска туннеля"));
            }
        }
        _ => {}
    }
}

/// Пауза поводыря, которую прерывает будильник: смена сервера или стратегии
/// ставит новый узел на проверку сразу, а не после паузы.
async fn nap(app: &AppHandle, wait: Duration) {
    let state = app.state();
    tokio::select! {
        _ = tokio::time::sleep(wait) => {}
        _ = state.balancer_wake.notified() => {}
    }
}

/// Измерить узлы через ядро — один запрос на узел, все разом.
async fn probe_tags(app: &AppHandle, api: &ClashApi, tags: &[String]) -> Vec<(String, Option<u32>)> {
    let url = {
        let state = app.state();
        let url = state.settings.read().latency_url.clone();
        url
    };
    let mut tasks = Vec::with_capacity(tags.len());
    for tag in tags {
        let (api, url, tag) = (api.clone(), url.clone(), tag.clone());
        tasks.push(tokio::spawn(async move {
            let value = api.delay(&tag, &url, 5000).await.unwrap_or(None);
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
    let state = app.state();
    let mut batch: HashMap<String, Option<u32>> = HashMap::new();
    for (tag, value) in results {
        if let Some(id) = id_of(state, tag) {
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
    app.emit(Event::Latency(batch));
}

/// Переключить селектор по решению автомата.
async fn apply_switch(app: &AppHandle, api: &ClashApi, session: u64, from: &str, to: &str, reason: Reason) {
    let selected = api.select(TAG_PROXY, to).await;
    let (from_name, to_name, to_id) = {
        let state = app.state();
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
        (name_of(state, from), name_of(state, to), id_of(state, to))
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
/// жив сеанс. Вручную проверяет только выбранный сервер.
fn spawn_balancer(app: AppHandle, session: u64) {
    tokio::spawn(async move {
        // Панель уже ответила и селектор настроен. Первую проверку можно
        // начать сразу, не дожидаясь обхода остальных серверов.
        loop {
            let (api, still_ours) = {
                let state = app.state();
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
                let state = app.state();
                let mut guard = state.balancer.lock();
                guard.as_mut().map(|brain| brain.next(Instant::now()))
            };
            match step {
                None => nap(&app, Duration::from_secs(5)).await,
                Some(Step::Idle(wait)) => nap(&app, wait.min(Duration::from_secs(5))).await,
                Some(Step::Probe(tags)) => {
                    let results = probe_tags(&app, &api, &tags).await;
                    let state = app.state();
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
                        if let Some(id) = id_of(state, &routed_tag) {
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
                        let state = app.state();
                        let routed = state
                            .balancer
                            .lock()
                            .as_ref()
                            .map(|brain| brain.routed().to_string())
                            .unwrap_or_default();
                        name_of(state, &routed)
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

pub async fn get_snapshot(app: AppHandle) -> Result<Snapshot> {
    #[cfg(not(target_os = "android"))]
    choose_core_engine(&app);
    let state = app.state();
    let core_version = {
        let core = state.core.lock();
        core.version().unwrap_or_else(|_| "недоступно".into())
    };

    {
        let mut status = state.status.write();
        status.elevated = elevate::is_elevated();
        status.tunnel_mode = state.settings.read().tunnel_mode;
        status.active_id = state.resolve_active_id();
    }

    let snapshot = Snapshot {
        settings: state.settings.read().clone(),
        nodes: state.nodes.read().clone(),
        countries: state.countries.read().clone(),
        subscriptions: state.subs.read().clone(),
        split: state.split.read().clone(),
        status: state.status.read().clone(),
        traffic: *state.traffic.read(),
        latency: state.latency.read().clone(),
        active_id: state.resolve_active_id(),
        core_version,
        autostart: autostart::current(),
        warp_registered: state.warp.read().is_usable(),
    };
    Ok(snapshot)
}

pub async fn connect(app: AppHandle) -> Result<()> {
    // Явное подключение открывает новый эпизод: серия аварийных стартов,
    // из-за которой автоперезапуск когда-то сдался, к нему не относится.
    // Автоперезапуск сюда не заходит — он зовёт connect_inner напрямую,
    // иначе предохранитель обнулял бы сам себя.
    {
        let state = app.state();
        state.fast_crashes.store(0, Ordering::SeqCst);
    }
    connect_inner(app).await
}

/// Aura — ядро по умолчанию, но пока не всё умеет: WireGuard и WARP,
/// мультиплекс. Если выбранный узел или слой WARP ему
/// не по силам, это подключение идёт на sing-box; настройка не меняется.
/// Решает сам движок: его проверка называет узлы, ставшие заглушками.
#[cfg(not(target_os = "android"))]
fn fall_back_from_aura(app: &AppHandle, skipped: &[(String, String)]) -> bool {
    use crate::core::process::Engine;
    let state = app.state();
    if state.core.lock().engine() != Engine::Aura {
        return false;
    }
    let active = state.resolve_active_id();
    // Veil не везёт никто, кроме Aura: здесь отступать некуда.
    if state.nodes.read().iter().any(|n| n.id == active && n.needs_aura()) {
        return false;
    }
    let active_tag = state.tags.read().get(&active).cloned();
    let Some((tag, reason)) = skipped
        .iter()
        .find(|(tag, _)| Some(tag) == active_tag.as_ref() || tag == crate::core::config::TAG_WARP)
    else {
        return false;
    };
    state.core.lock().use_engine(Engine::SingBox, crate::app::locate_wintun());
    let _ = app.emit(Event::Log(LogLine {
        seq: 0,
        level: "warn".into(),
        text: format!("«{tag}»: {reason} — это подключение идёт через sing-box"),
    }));
    true
}

/// Поставить в супервизор ядро из настроек. TUN без драйвера не поднимется: работаем на
/// sing-box и пишем об этом — подключение важнее выбора.
#[cfg(not(target_os = "android"))]
fn choose_core_engine(app: &AppHandle) {
    let state = app.state();
    if state.sync_core_engine() {
        let _ = app.emit(Event::Log(LogLine {
            seq: 0,
            level: "warn".into(),
            text: "рядом с приложением нет wintun.dll — работаю на sing-box".into(),
        }));
    }
}

async fn connect_inner(app: AppHandle) -> Result<()> {
    let started = Instant::now();
    let (tunnel_mode, mixed_port, clash_port, node_count) = {
        let state = app.state();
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
        return Err(AppError::msg(
            "нет ни одного сервера — добавьте ссылку vless:// или подписку",
        ));
    }
    #[cfg(not(target_os = "android"))]
    if tunnel_mode == TunnelMode::Tun && !elevate::is_elevated() {
        return Err(AppError::msg(
            "ELEVATION_REQUIRED",
        ));
    }
    // The one-time system consent dialog, before anything is torn down or
    // started: a refusal must leave the current state untouched.
    #[cfg(target_os = "android")]
    crate::core::android::prepare(&app).await?;

    #[cfg(not(target_os = "android"))]
    choose_core_engine(&app);

    // ---- ядро от прошлого сеанса -----------------------------------------
    // Оно открывает cache.db монопольно, и новое ядро десять секунд ждёт
    // блокировку, а потом уходит с «start service: initialize cache-file:
    // timeout». Снять его молча нельзя: процесс чужой, и через его туннель
    // прямо сейчас может идти трафик. Поэтому здесь только вопрос — окно
    // спрашивает, а подключение начинается заново по кнопке «Да».
    //
    // Проверка до set_status: отказ должен оставить экран ровно как был, а не
    // подвесить его на «Подключение».
    #[cfg(not(target_os = "android"))]
    {
        let (pid_file, core_exe) = {
            let state = app.state();
            let exe = state.core.lock().exe().to_path_buf();
            (state.paths.pid_file.clone(), exe)
        };
        let found = tokio::task::spawn_blocking(move || {
            crate::core::process::find_orphan(&pid_file, &core_exe)
        })
        .await
        .ok()
        .flatten();
        if let Some(orphan) = found {
            app.emit(Event::Orphan(orphan));
            return Err(AppError::msg(ORPHAN_CORE));
        }
    }

    let resolved_active = {
        let state = app.state();
        state.resolve_active_id()
    };
    set_status(&app, |s| {
        s.state = ConnState::Connecting;
        s.message.clear();
        s.tunnel_mode = tunnel_mode;
        // Report the node the core will actually use, which may differ from the
        // pin when that server has since been removed.
        s.active_id = resolved_active;
    });

    let session = {
        let state = app.state();
        state.session.fetch_add(1, Ordering::SeqCst) + 1
    };

    // ---- geo data ---------------------------------------------------------
    // Fetched here, before the core starts, so an unreachable GitHub costs the
    // user a filter rather than the whole tunnel.
    let (split, rule_dir) = {
        let state = app.state();
        let split = state.split.read().clone();
        let dir = state.paths.rule_set_dir.clone();
        (split, dir)
    };
    let geo_started = Instant::now();
    let sets = ruleset::ensure(&required_rule_sets(&split), &rule_dir).await;
    for failure in &sets.failures {
        let _ = app.emit(Event::Log(LogLine {
                seq: 0,
                level: "warn".into(),
                text: format!("гео-набор {failure}"),
            }));
    }
    warn_about_awg_core(&app);

    // ---- generate + validate + spawn -------------------------------------
    let core_started = Instant::now();
    let start_result: Result<u32> = (|| {
        // A still-running core keeps routing with the rules of its old config
        // while the new engines come up; an Xray node added since then would
        // loop through it. Take the tunnel down before Xray starts dialling.
        {
            let state = app.state();
            state.core.lock().stop();
        }

        // Xray first: sing-box's config references its listeners, and a node
        // pointed at a port nobody is serving would just fail on first use.
        let xray_ports = start_xray_if_needed(&app)?;

        let state = app.state();
        build_and_write(state, &xray_ports, &sets.available)?;
        let config_path = state.paths.config_file.clone();
        // У Aura проверка совместимости одновременно готовит исходящие к
        // запуску. DNS и файлы правил загружает только запускаемое ядро.
        let prepared = if core_runs_aura(state) {
            let ready = aura_engine::prepare(&config_path)
                .map_err(|e| AppError::msg(format!("aura-engine: {e}")))?;
            if fall_back_from_aura(&app, ready.skipped()) {
                drop(ready);
                let xray_ports = start_xray_if_needed(&app)?;
                build_and_write(state, &xray_ports, &sets.available)?;
                None
            } else {
                Some(ready)
            }
        } else {
            None
        };

        let pid_path = state.paths.pid_file.clone();
        let log_app = app.clone();

        let mut core = state.core.lock();
        core.stop();
        let pid = core.start_prepared(&config_path, prepared, move |line: LogLine| {
            let _ = log_app.emit(Event::Log(line));
        })?;
        let _ = std::fs::write(&pid_path, pid.to_string());
        Ok(pid)
    })();

    if let Err(e) = start_result {
        shutdown(&app, &e.to_string());
        return Err(e);
    }

    // ---- wait for the control plane --------------------------------------
    let control_started = Instant::now();
    let secret = {
        let state = app.state();
        state.secret.clone()
    };
    let api = ClashApi::new(clash_port, &secret).with_probe(app.state().probe.read().clone());

    if let Err(detail) = await_control_plane(&app, &api).await {
        shutdown(&app, &detail);
        return Err(AppError::msg(detail));
    }

    {
        let state = app.state();
        *state.clash.write() = Some(api.clone());
    }

    // ---- режим маршрутизации ----------------------------------------------
    // Ядро хранит режим в cache.db и при старте поднимает прошлый поверх
    // `default_mode`. Global стоит выше всех правил пользователя, так что один
    // раз нажатый «Глобальный» переживал бы каждый перезапуск — а экран, всегда
    // стартующий с «Правила», этого бы не показывал: «напрямую» не работает,
    // и причины не видно.
    if let Err(e) = api.set_mode("Rule").await {
        log_line(&app, "warn", format!("не удалось сбросить режим маршрутизации ({e})"));
    }
    set_status(&app, |s| s.mode = "Rule".into());

    // ---- стартовый узел ---------------------------------------------------
    // Селектор помнит прошлый выбор в cache.db и ставит его выше `default`,
    // так что указать узел явно — единственный способ знать, через что идёт
    // трафик. У балансировщика это узел, на котором он остановился до
    // перезапуска ядра; без него — выбранный сервер.
    let (initial_tag, initial_id) = {
        let state = app.state();
        let tag = install_brain(state).or_else(|| {
            let active = state.resolve_active_id();
            state.tags.read().get(&active).cloned()
        });
        let id = tag.as_deref().and_then(|tag| id_of(state, tag));
        (tag, id)
    };
    if let Some(tag) = &initial_tag {
        if let Err(e) = api.select(TAG_PROXY, tag).await {
            log_line(&app, "warn", format!("не удалось указать стартовый сервер ({e})"));
        }
    }

    // ---- post-connect wiring ---------------------------------------------
    if tunnel_mode == TunnelMode::SystemProxy {
        if let Err(e) = sysproxy::enable(mixed_port) {
            shutdown(&app, &format!("не удалось включить системный прокси: {e}"));
            return Err(e);
        }
    }

    log_line(&app, "info", format!(
        "запуск туннеля за {} мс (подготовка {} мс, гео-наборы {} мс, запуск ядра {} мс, настройка {} мс)",
        started.elapsed().as_millis(),
        geo_started.duration_since(started).as_millis(),
        core_started.duration_since(geo_started).as_millis(),
        control_started.duration_since(core_started).as_millis(),
        control_started.elapsed().as_millis(),
    ));
    let since = now_ms();
    set_status(&app, |s| {
        s.state = ConnState::Connected;
        s.message.clear();
        s.since_ms = Some(since);
        s.routed_id = initial_id.unwrap_or_default();
        // Туннель поднят, но «Подключено» на экране появится после первой
        // удачной проверки сервера.
        s.link = Link::Connecting;
        s.system_proxy = tunnel_mode == TunnelMode::SystemProxy;
    });
    {
        let state = app.state();
        state.stats.start_session(active_server_context(state), since);
    }

    spawn_traffic_poller(app.clone(), session);
    spawn_engine_probe(app.clone(), session);
    spawn_balancer(app.clone(), session);
    spawn_rule_set_retry(app.clone(), session, &split, &sets.available, mixed_port);
    spawn_countries_retry(app.clone(), mixed_port);
    Ok(())
}

/// Если база стран не скачалась до подключения или часть адресов не удалось
/// определить напрямую — повторяем уже через поднятый туннель.
fn spawn_countries_retry(app: AppHandle, mixed_port: u16) {
    if !geoip::has_unknown_nodes(app.state()) {
        return;
    }
    tokio::spawn(async move {
        let proxy = format!("http://127.0.0.1:{mixed_port}");
        refresh_countries_via(&app, Some(&proxy)).await;
    });
}

/// Через туннель догружаем недостающие наборы и обновляем старые копии.
/// Перезапуск нужен только для правил, которые впервые удалось включить.
fn spawn_rule_set_retry(
    app: AppHandle,
    session: u64,
    split: &SplitConfig,
    available: &HashSet<String>,
    mixed_port: u16,
) {
    let dir = app.state().paths.rule_set_dir.clone();
    let pending: Vec<_> = required_rule_sets(split)
        .into_iter()
        .filter(|spec| !available.contains(&spec.tag) || !ruleset::is_fresh(&ruleset::path_for(&dir, &spec.tag)))
        .collect();
    if pending.is_empty() {
        return;
    }
    let in_use = available.clone();
    tokio::spawn(async move {
        let proxy = format!("http://127.0.0.1:{mixed_port}");
        let outcome = ruleset::ensure_via(&pending, &dir, Some(&proxy)).await;
        if app.state().session.load(Ordering::SeqCst) != session {
            return;
        }
        for failure in outcome.failures {
            log_line(&app, "warn", format!("гео-набор {failure}"));
        }
        // Обновлённые версии подхватит следующий запуск без обрыва связи.
        // Перезапуск нужен только для ранее отсутствовавших правил.
        let tags: Vec<_> = outcome.available.difference(&in_use).cloned().collect();
        if tags.is_empty() {
            return;
        }
        log_line(
            &app,
            "info",
            format!("гео-наборы {} скачаны через туннель — применяю", tags.join(", ")),
        );
        let _ = restart_if_running(&app).await;
    });
}

pub async fn disconnect(app: AppHandle) -> Result<()> {
    shutdown(&app, "");
    Ok(())
}

/// «Да» в окне про ядро от прошлого сеанса: снять его и подключиться.
///
/// Ищет заново — пока шёл разговор, пользователь мог снять процесс сам, а
/// номер мог достаться кому-то другому.
#[cfg(not(target_os = "android"))]
pub async fn kill_stale_core(app: AppHandle) -> Result<()> {
    use crate::core::process::Killed;

    let (pid_file, core_exe) = {
        let state = app.state();
        let exe = state.core.lock().exe().to_path_buf();
        (state.paths.pid_file.clone(), exe)
    };
    let outcome = tokio::task::spawn_blocking(move || {
        match crate::core::process::find_orphan(&pid_file, &core_exe) {
            Some(orphan) => crate::core::process::kill_orphan(&orphan, &pid_file),
            None => Killed::Gone,
        }
    })
    .await
    .unwrap_or(Killed::Denied);

    match outcome {
        Killed::Gone => connect(app).await,
        // Обычный процесс не завершает процесс с правами администратора, а
        // ядро от прошлого сеанса почти всегда запущено именно с ними.
        Killed::Denied => Err(AppError::msg(concat!(
            "не удалось завершить ядро от прошлого сеанса: у него больше прав, ",
            "чем у приложения. Перезапустите приложение от имени администратора ",
            "или снимите sing-box.exe в диспетчере задач",
        ))),
    }
}

/// Apply a change that is baked into the generated document (settings, split
/// rules) by restarting the core, but only when it is actually running.
async fn restart_if_running(app: &AppHandle) -> Result<()> {
    let running = {
        let state = app.state();
        let running = state.status.read().state == ConnState::Connected;
        running
    };
    if running {
        connect(app.clone()).await?;
    }
    Ok(())
}

pub async fn save_settings(app: AppHandle, settings: Settings) -> Result<()> {
    let tunnel_mode = settings.tunnel_mode;
    let stats_retention = settings.stats_retention_days;
    // Decided before the write below: afterwards both sides are the new value.
    let (tunnel_changed, balancer_changed) = {
        let state = app.state();
        let current = state.settings.read();
        (current.tunnel_changed(&settings), current.balancer_changed(&settings))
    };
    {
        let state = app.state();
        *state.settings.write() = settings;
        state.save_settings()?;
        state.stats.set_retention_days(stats_retention);
    }
    #[cfg(not(target_os = "android"))]
    {
        choose_core_engine(&app);
        let version = app.state().core.lock().version().unwrap_or_default();
        app.with_ui(move |ui| crate::bind::show_core_version(ui, &version));
    }
    set_status(&app, |s| s.tunnel_mode = tunnel_mode);
    // A theme click or a tray preference must not drop a live connection —
    // only settings the core document is built from are worth a restart.
    if tunnel_changed {
        return restart_if_running(&app).await;
    }
    // Стратегия балансировщика живёт в приложении: переставляется на ходу,
    // ядро не перезапускается — кроме случая, когда Aura запускалась в ручном
    // режиме с одним активным узлом и для балансировщика нужны остальные кандидаты.
    if balancer_changed {
        let need_reload = {
            let state = app.state();
            state.status.read().state == ConnState::Connected
                && core_runs_aura(state)
                && state.settings.read().balancer != Balancer::Manual
                && state.tags.read().len() < state.nodes.read().len()
        };
        if need_reload {
            return restart_if_running(&app).await;
        }
        apply_balancer_settings(&app);
    }
    Ok(())
}

pub fn query_stats(
    app: &AppHandle,
    query: &crate::stats::StatsQuery,
) -> crate::stats::StatsReport {
    app.state().stats.query(query)
}

pub fn stats_storage_info(app: &AppHandle) -> crate::stats::StorageInfo {
    app.state().stats.storage_info()
}

pub fn clear_stats_history(app: &AppHandle) -> crate::stats::StorageInfo {
    app.state().stats.clear_history()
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

pub async fn set_split(app: AppHandle, split: SplitConfig) -> Result<()> {
    let split = crate::core::rules::normalize_split(split);
    {
        let state = app.state();
        *state.split.write() = split;
        state.save_split()?;
    }
    restart_if_running(&app).await
}

/// Выбрать сервер. Возвращает, пришлось ли ради этого выключить балансировщик.
pub async fn set_active_server(app: AppHandle, id: String) -> Result<bool> {
    let (api, tag, old_tag, turned_off, need_reconnect) = {
        let state = app.state();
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
        let connected = state.status.read().state == ConnState::Connected;
        let aura = core_runs_aura(state);
        let mut tag = state.tags.read().get(&id).cloned();
        let api = state.clash.read().clone();
        let mut aura_needs_fallback = false;
        // В ручном режиме Aura загружает на старте только один узел: при
        // переключении на другой регистрируем его в работающем движке на лету.
        // Если протокол Aura не умеет (WireGuard/AmneziaWG/mux), перезапускаем
        // подключение — оно автоматически уйдёт на sing-box.
        if connected && aura && tag.is_none() {
            if selected.is_endpoint() {
                aura_needs_fallback = true;
            } else {
                let mut node = selected.clone();
                if state
                    .engine_overrides
                    .read()
                    .get(&node.id)
                    .map(String::as_str)
                    == Some(node.encryption())
                {
                    node.set_encryption("none");
                }
                let dyn_tag = config::dynamic_tag(&node);
                let json = node.to_outbound_for(&dyn_tag, config::TAG_DNS_DIRECT, true);
                match serde_json::to_vec(&json)
                    .map_err(|e| e.to_string())
                    .and_then(|raw| aura_engine::upsert_outbound_json(&raw, Some(TAG_PROXY)))
                {
                    Ok(()) => {
                        state.tags.write().insert(id.clone(), dyn_tag.clone());
                        tag = Some(dyn_tag);
                    }
                    Err(_) => {
                        aura_needs_fallback = true;
                    }
                }
            }
        }
        // Сторож переезжает на новый узел; без ядра тегов нет и сторожить нечего.
        if connected {
            install_brain(state);
        }
        // На sing-box в ручном режиме Xray поднимается лениво: если выбранный
        // узел требует Xray, но слушателя для него ещё нет (или узел выпал из
        // конфига), переподключаемся, чтобы поднять его по требованию.
        let need_reconnect = connected
            && (aura_needs_fallback
                || (!aura
                    && (tag.is_none()
                        || (selected.needs_xray()
                            && !state.xray_ports.read().contains_key(&id)))));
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

pub async fn set_clash_mode(app: AppHandle, mode: String) -> Result<()> {
    if !matches!(mode.as_str(), "Rule" | "Global" | "Direct") {
        return Err(AppError::msg("неизвестный режим маршрутизации"));
    }
    let api = {
        let state = app.state();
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
        let state = app.state();
        let mut nodes = state.edit_nodes();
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
            let state = app.state();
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

// ------------------------------------------------------------------- warp

/// What the interface needs to know about the Cloudflare account behind both
/// the WARP layer and the standalone WARP node.
#[derive(Debug, Clone, Default)]
pub struct WarpInfo {
    pub registered: bool,
    /// `free`, or `limited`/`unlimited` once a WARP+ licence is applied.
    pub account_type: String,
}

fn warp_info(state: &AppState) -> WarpInfo {
    let account = state.warp.read();
    WarpInfo {
        registered: account.is_usable(),
        account_type: account.account_type.clone(),
    }
}

/// Локальный вход работающего ядра, если оно поднято.
///
/// Через него регистрация идёт тем же путём, что и трафик пользователя, — а
/// напрямую клиентский API Cloudflare пускают не все сети.
fn warp_route(state: &AppState) -> Option<String> {
    let connected = state.status.read().state == ConnState::Connected;
    connected.then(|| format!("http://127.0.0.1:{}", state.settings.read().mixed_port))
}

/// The account, registering one on first use.
///
/// Registration is deliberately lazy: an install that never switches WARP on
/// never tells Cloudflare it exists.
async fn ensure_warp_account(app: &AppHandle) -> Result<WarpAccount> {
    {
        let state = app.state();
        let account = state.warp.read().clone();
        if account.is_usable() {
            return Ok(account);
        }
    }
    let via = warp_route(&app.state());
    let account = crate::warp::register(via.as_deref()).await.map_err(|e| {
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
        let state = app.state();
        *state.warp.write() = account.clone();
        state.save_warp()?;
    }
    Ok(account)
}

/// A WARP node still waiting for the account behind it — what a `warp://` link
/// parses into, since such a link carries no keys of its own.
fn needs_warp_account(node: &ServerNode) -> bool {
    node.protocol == Protocol::Wireguard && node.private_key().is_empty()
}

/// Copy an account's credentials onto a WARP node.
///
/// The entry point is left as it stands whenever the node already names one:
/// address and port are the part of a WARP node worth editing by hand, since
/// which of Cloudflare's ports survives a given network is a local question.
fn apply_warp_account(node: &mut ServerNode, account: &WarpAccount) {
    let refreshed = account.to_node(node.id.clone(), node.name.clone());
    node.set_private_key(refreshed.private_key());
    node.set_peer_public_key(refreshed.peer_public_key());
    node.set_local_v4(refreshed.local_v4());
    node.set_local_v6(refreshed.local_v6());
    node.set_reserved(refreshed.reserved().to_vec());
    if node.address.is_empty() {
        node.address = refreshed.address;
        node.port = refreshed.port;
    }
}

/// Point every WARP node at the given account. Called after a re-registration,
/// so nodes carrying the retired keys do not quietly stop passing traffic.
fn rekey_warp_nodes(state: &AppState, account: &WarpAccount) -> bool {
    let mut nodes = state.edit_nodes();
    let mut touched = false;
    for node in nodes.iter_mut().filter(|n| n.protocol == Protocol::Wireguard) {
        apply_warp_account(node, account);
        touched = true;
    }
    touched
}

/// Register an account if there is none yet, then switch the layer on.
pub async fn enable_warp(app: AppHandle, on: bool) -> Result<WarpInfo> {
    if on {
        ensure_warp_account(&app).await?;
    }
    {
        let state = app.state();
        state.settings.write().warp_over_proxy = on;
        state.save_settings()?;
    }
    // Слой живёт в документе ядра, а не в приложении: без пересборки он не
    // появится и не исчезнет.
    restart_if_running(&app).await?;
    Ok(warp_info(&app.state()))
}

/// Throw the registration away and take a fresh one — a new key, and with it a
/// new address on the way out.
pub async fn reset_warp(app: AppHandle) -> Result<WarpInfo> {
    let account = crate::warp::register(warp_route(&app.state()).as_deref()).await?;
    let rekeyed = {
        let state = app.state();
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
    Ok(warp_info(&app.state()))
}

/// Put WARP in the server list as a server of its own.
///
/// A second one would be pointless — both would share the single session
/// Cloudflare allows — so an existing WARP node is refreshed in place instead.
pub async fn add_warp_node(app: AppHandle) -> Result<()> {
    let account = ensure_warp_account(&app).await?;
    {
        let state = app.state();
        if !rekey_warp_nodes(&state, &account) {
            let node = account.to_node(uuid::Uuid::new_v4().to_string(), "WARP".into());
            state.edit_nodes().push(node);
        }
        state.save_nodes()?;
    }
    emit_nodes(&app);
    Ok(())
}

/// Fold a freshly fetched subscription into the server list.
///
/// The node a refresh re-issues is replaced **where it stands** rather than
/// dropped and re-appended. Two things ride on that.
///
/// Ids, so the pinned server and its measured latency survive a refresh — and
/// each old id is handed out at most once. Panels serve a dozen rows on one
/// address and port, differing only by name, and their fingerprint is shared;
/// handing ids out "by key" collapsed them all onto one id, and everything
/// addressed by it broke after that: picking a server, its latency, deleting
/// one row taking its neighbours with it.
///
/// And position: the order of the list is the user's own, arranged by
/// dragging, and a nightly refresh that shuffled every server of a
/// subscription back to the bottom would quietly undo it.
fn merge_subscription_nodes(
    existing: Vec<ServerNode>,
    incoming: Vec<ServerNode>,
    sub_id: &str,
) -> Vec<ServerNode> {
    let sub_arc = crate::model::intern_sub_id(sub_id);
    // Index incoming nodes by fingerprint into FIFO queues so each repeated
    // address is claimed once in O(1) instead of an O(N^2) linear scan.
    let mut incoming: Vec<Option<ServerNode>> = incoming
        .into_iter()
        .map(|mut node| {
            node.subscription_id = Some(sub_arc.clone());
            Some(node)
        })
        .collect();
    let mut by_key: HashMap<String, VecDeque<usize>> = HashMap::with_capacity(incoming.len());
    for (idx, slot) in incoming.iter().enumerate() {
        if let Some(node) = slot {
            by_key.entry(node.fingerprint_key()).or_default().push_back(idx);
        }
    }

    let mut merged: Vec<ServerNode> = Vec::with_capacity(existing.len().max(incoming.len()));
    for node in existing {
        // Manual servers and other subscriptions are not this refresh's
        // business; they keep their places untouched.
        if node.subscription_id.as_deref() != Some(sub_id) {
            merged.push(node);
            continue;
        }
        let key = node.fingerprint_key();
        if let Some(idx) = by_key.get_mut(&key).and_then(VecDeque::pop_front) {
            if let Some(mut fresh) = incoming[idx].take() {
                fresh.id = node.id;
                merged.push(fresh);
            }
        }
    }
    drop(by_key);

    merged.extend(incoming.into_iter().flatten());
    merged.shrink_to_fit();
    merged
}

/// Remove latency entries whose node no longer exists and release slack capacity.
fn prune_latency(state: &AppState) {
    let valid: HashSet<String> = state.nodes.read().iter().map(|n| n.id.clone()).collect();
    let mut latency = state.latency.write();
    let before = latency.len();
    latency.retain(|id, _| valid.contains(id));
    if latency.len() < before {
        latency.shrink_to_fit();
    }
}

fn move_sub_order(subs: &mut Vec<Subscription>, id: &str, to: i32) -> Option<Vec<String>> {
    let from = subs.iter().position(|s| s.id == id)?;
    let to = to.clamp(0, subs.len().saturating_sub(1) as i32) as usize;
    if from == to {
        return None;
    }
    let moved = subs.remove(from);
    subs.insert(to, moved);
    Some(subs.iter().map(|s| s.id.clone()).collect())
}


fn pin_active(state: &AppState) -> Result<()> {
    let resolved = state.resolve_active_id();
    *state.active_id.write() = resolved;
    state.save_ui()
}


fn reflow_nodes_by_subs(nodes: &mut Vec<ServerNode>, order: &[String]) {
    // Функцией, а не замыканием: время жизни ответа привязано к узлу, а
    // замыкание такую связь выразить не умеет — то же, что в view::render_groups.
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


pub async fn reorder_sub(app: AppHandle, id: String, to: i32) -> Result<()> {
    let state = app.state();
    // Замки берутся по одному: обновление подписки берёт сначала узлы, потом
    // подписки, и встречный порядок здесь однажды сцепился бы с ним намертво.
    let order = {
        let mut subs = state.subs.write();
        match move_sub_order(&mut subs, &id, to) {
            Some(order) => order,
            None => return Ok(()),
        }
    };
    pin_active(state)?;
    {
        let mut nodes = state.edit_nodes();
        reflow_nodes_by_subs(&mut nodes, &order);
    }
    state.save_subs()?;
    state.save_nodes()?;
    emit_subs(&app);
    emit_nodes(&app);
    Ok(())
}


fn move_within_group(nodes: &mut [ServerNode], id: &str, to: i32) -> bool {
    let Some(moved_at) = nodes.iter().position(|n| n.id == id) else {
        return false;
    };
    let group = nodes[moved_at].subscription_id.clone();

    let slots: Vec<usize> = nodes
        .iter()
        .enumerate()
        .filter(|(_, n)| n.subscription_id == group)
        .map(|(index, _)| index)
        .collect();
    let Some(from) = slots.iter().position(|&index| index == moved_at) else {
        return false;
    };
    let to = to.clamp(0, slots.len().saturating_sub(1) as i32) as usize;
    if from == to {
        return false;
    }

    // Переставляем только узлы своей группы, не копируя их параметры.
    if from < to {
        for pair in slots[from..=to].windows(2) {
            nodes.swap(pair[0], pair[1]);
        }
    } else {
        for pair in slots[to..=from].windows(2).rev() {
            nodes.swap(pair[0], pair[1]);
        }
    }
    true
}


pub async fn reorder_node(app: AppHandle, id: String, to: i32) -> Result<()> {
    {
        let state = app.state();
        pin_active(state)?;
        let mut nodes = state.edit_nodes();
        if !move_within_group(&mut nodes, &id, to) {
            return Ok(());
        }
        drop(nodes);
        state.save_nodes()?;
    }
    emit_nodes(&app);
    Ok(())
}

pub async fn delete_server(app: AppHandle, id: String) -> Result<()> {
    let (pruned_countries, need_restart) = {
        let state = app.state();
        {
            let mut guard = state.nodes.write();
            let mut kept: Vec<ServerNode> = guard
                .iter()
                .filter(|n| n.id != id)
                .cloned()
                .collect();
            kept.shrink_to_fit();
            *guard = Arc::new(kept);
        }
        state.latency.write().remove(&id);
        let pruned = geoip::prune_to_nodes(state);
        state.save_nodes()?;
        state.save_ui()?;
        let restart = !core_runs_aura(state)
            || state.settings.read().balancer != Balancer::Manual
            || state.tags.read().contains_key(&id);
        (pruned, restart)
    };
    emit_nodes(&app);
    if let Some(countries) = pruned_countries {
        app.emit(Event::Countries(countries));
    }
    if need_restart {
        restart_if_running(&app).await
    } else {
        Ok(())
    }
}

pub async fn update_server(app: AppHandle, node: ServerNode) -> Result<()> {
    {
        let state = app.state();
        let mut nodes = state.edit_nodes();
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

fn emit_nodes(app: &AppHandle) {
    let (resolved, via) = {
        let state = app.state();
        let nodes = state.nodes.read().clone();
        let _ = app.emit(Event::Nodes(nodes));
        (state.resolve_active_id(), warp_route(state))
    };

    let handle = app.clone();
    tokio::spawn(async move {
        refresh_countries_via(&handle, via.as_deref()).await;
    });

    let changed = {
        let state = app.state();
        let mut status = state.status.write();
        let changed = status.active_id != resolved;
        status.active_id = resolved;
        changed
    };
    if changed {
        emit_status(app);
    }
}


fn emit_subs(app: &AppHandle) {
    let state = app.state();
    let subs = state.subs.read().clone();
    let _ = app.emit(Event::Subscriptions(subs));
}


pub async fn refresh_countries(app: &AppHandle) {
    let via = warp_route(app.state());
    refresh_countries_via(app, via.as_deref()).await;
}

pub async fn refresh_countries_via(app: &AppHandle, proxy: Option<&str>) {
    // Кэш уже передан в начальном снимке. Обновляем экран только при изменениях.
    match geoip::resolve_nodes_via(app.state(), proxy).await {
        Ok(Some(countries)) => app.emit(Event::Countries(countries)),
        Ok(None) => {}
        Err(err) => log_line(app, "warn", err.to_string()),
    }
}

// ---------------------------------------------------------- subscriptions


type Fetched = (String, Option<link::UserInfo>, u32, Option<String>);


async fn fetch_once(url: &str, trust_any_cert: bool) -> Result<Fetched> {
    let client = if trust_any_cert {
        crate::net::http_builder()
            .timeout(Duration::from_secs(30))
            .no_proxy()
            .danger_accept_invalid_certs(true)
            .user_agent("Aurora-VPN/0.1 (sing-box)")
            .build()?
    } else {
        crate::net::direct_client()
    };

    let response = client
        .get(url)
        .header(reqwest::header::USER_AGENT, "Aurora-VPN/0.1 (sing-box)")
        .timeout(Duration::from_secs(30))
        .send()
        .await?;

    let status = response.status();
    if !status.is_success() {
        let code = status.as_u16();
        return Err(AppError::msg(match code {
            404 | 410 => format!(
                "панель не знает такой ссылки ({code}) — проверьте адрес подписки, обычно его выдают заново"
            ),
            401 | 403 => {
                format!("панель не пустила по этой ссылке ({code}) — подписка закрыта или просрочена")
            }
            _ if status.is_server_error() => {
                format!("панель отвечает ошибкой ({code}) — попробуйте позже")
            }
            _ => format!("панель ответила {code}"),
        }));
    }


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
    Ok((body, usage, interval, title))
}

fn looks_like_tls(err: &AppError) -> bool {
    let text = err.to_string().to_lowercase();
    ["certificate", "cert", "tls", "ssl", "handshake", "unknownissuer", "expired"]
        .iter()
        .any(|marker| text.contains(marker))
}


async fn fetch_subscription(url: &str) -> Result<Fetched> {
    let first = fetch_once(url, false).await;
    let err = match first {
        Ok(result) => return Ok(result),
        Err(err) => err,
    };

    let Some(rest) = url.strip_prefix("https://") else {
        return Err(err);
    };
    if !looks_like_tls(&err) {
        return Err(err);
    }

    if let Ok(result) = fetch_once(url, true).await {
        return Ok(result);
    }
    fetch_once(&format!("http://{rest}"), false).await.map_err(|_| err)
}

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

pub async fn add_subscription(app: AppHandle, input: SubInput) -> Result<ImportReport> {
    let id = uuid::Uuid::new_v4().to_string();
    {
        let state = app.state();
        state.subs.write().push(Subscription {
            id: id.clone(),
            name: if input.name.trim().is_empty() {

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

pub async fn refresh_subscription(app: AppHandle, id: String) -> Result<ImportReport> {
    let (url, is_free) = {
        let state = app.state();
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
        let (body, usage, interval, title) = fetch_subscription(&url).await?;
        Ok::<_, AppError>((link::parse_subscription(&body), 0, usage, interval, title))
    };

    let (report, skipped, usage, interval, title) = match fetch.await {
        Ok(result) => result,
        Err(e) => {
            let state = app.state();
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

    let pruned_countries = {
        let state = app.state();
        {
            let mut guard = state.nodes.write();
            let existing = match Arc::try_unwrap(std::mem::replace(&mut *guard, Arc::new(Vec::new()))) {
                Ok(vec) => vec,
                Err(shared) => (*shared).clone(),
            };
            let merged = merge_subscription_nodes(existing, report.nodes, &id);
            *guard = Arc::new(merged);
        }
        prune_latency(state);
        let pruned = geoip::prune_to_nodes(state);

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
        pruned
    };

    emit_nodes(&app);
    emit_subs(&app);
    if let Some(countries) = pruned_countries {
        app.emit(Event::Countries(countries));
    }
    if fetched >= 100 {
        app.with_ui(|_| crate::sys::procs::trim_memory());
    }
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
pub async fn add_free_pool(app: AppHandle) -> Result<ImportReport> {
    let existing = {
        let state = app.state();
        let subs = state.subs.read();
        subs.iter().find(|s| s.free).map(|s| s.id.clone())
    };
    if let Some(id) = existing {
        return refresh_subscription(app, id).await;
    }

    let id = uuid::Uuid::new_v4().to_string();
    {
        let state = app.state();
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
            let state = app.state();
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
            let state = app.state();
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
pub async fn refresh_all_subscriptions(app: AppHandle) -> Result<ImportReport> {
    let ids: Vec<String> = {
        let state = app.state();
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
            let state = app.state();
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
        let state = app.state();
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

pub async fn delete_subscription(app: AppHandle, id: String) -> Result<()> {
    let (pruned_countries, need_restart) = {
        let state = app.state();
        state.subs.write().retain(|s| s.id != id);
        // Build the retained slice directly instead of `Arc::make_mut` cloning
        // 5 000 nodes just to drop 4 990 of them and leave an unshrunk buffer.
        {
            let mut guard = state.nodes.write();
            let kept_count = guard
                .iter()
                .filter(|n| n.subscription_id.as_deref() != Some(id.as_str()))
                .count();
            let mut kept = Vec::with_capacity(kept_count);
            kept.extend(
                guard
                    .iter()
                    .filter(|n| n.subscription_id.as_deref() != Some(id.as_str()))
                    .cloned(),
            );
            *guard = Arc::new(kept);
        }
        prune_latency(state);
        let pruned = geoip::prune_to_nodes(state);
        state.save_subs()?;
        state.save_nodes()?;
        // Если Aura работает в ручном режиме и активный/текущий узел не был
        // удалён вместе с подпиской, рвать живой туннель незачем.
        let active_removed = {
            let status = state.status.read();
            let nodes = state.nodes.read();
            let current = if !status.routed_id.is_empty() {
                status.routed_id.as_str()
            } else {
                status.active_id.as_str()
            };
            !current.is_empty() && !nodes.iter().any(|n| n.id == current)
        };
        let restart = !core_runs_aura(state)
            || state.settings.read().balancer != Balancer::Manual
            || active_removed;
        (pruned, restart)
    };
    emit_nodes(&app);
    emit_subs(&app);
    if let Some(countries) = pruned_countries {
        app.emit(Event::Countries(countries));
    }
    let res = if need_restart {
        restart_if_running(&app).await
    } else {
        Ok(())
    };
    // Wait a tick for the UI thread to swap its old `Arc<Vec<ServerNode>>`
    // and drop the deleted nodes before compacting the process heap.
    app.with_ui(|_| crate::sys::procs::trim_memory());
    res
}

// ---------------------------------------------------------------- latency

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

/// Задержка до узла, когда ядро не поднято.
///
/// Сначала рукопожатие TCP: оно меряет ровно ту дорогу, по которой пойдёт
/// трафик. Не вышло — спрашиваем ICMP: у Hysteria2 и TUIC порт на TCP молчит
/// по устройству (они целиком на UDP), и прочерк в этих строках означал не
/// «сервер лёг», а «мы не спрашивали».
async fn ping(host: &str, port: u16, timeout: Duration) -> Option<u32> {
    if let Some(ms) = tcp_ping(host, port, timeout).await {
        return Some(ms);
    }
    let Ok(Ok(mut addrs)) =
        tokio::time::timeout(timeout, tokio::net::lookup_host((host, port))).await
    else {
        return None;
    };
    let ip = addrs.find_map(|addr| match addr.ip() {
        std::net::IpAddr::V4(ip) => Some(ip),
        std::net::IpAddr::V6(_) => None,
    })?;
    // IcmpSendEcho блокирует поток на всё время ожидания — значит, не в цикле.
    tokio::task::spawn_blocking(move || crate::sys::icmp::ping(ip, timeout))
        .await
        .ok()
        .flatten()
}

/// Свободный порт: занимаем и тут же отпускаем — ядру он достанется через
/// доли секунды, а гадать номер вслепую значило бы иногда попадать в занятый.
#[cfg(not(target_os = "android"))]
fn free_port() -> Option<u16> {
    std::net::TcpListener::bind("127.0.0.1:0")
        .ok()?
        .local_addr()
        .ok()
        .map(|addr| addr.port())
}

/// Сколько узлов замер дёргает одновременно. Все разом нельзя: один пул FREE —
/// тысячи узлов, и столько дозвонов в один миг переполняют таблицу NAT
/// домашнего роутера.
const PROBE_PARALLEL: usize = 64;

/// Создаём HTTP-задачи по мере освобождения мест. Иначе при большой подписке
/// тысячи задач с клиентом и буферами просто ждут семафора.
async fn collect_delays<F>(
    mut jobs: impl Iterator<Item = F>,
    tx: &tokio::sync::mpsc::UnboundedSender<(String, Option<u32>)>,
) -> HashMap<String, Option<u32>>
where
    F: std::future::Future<Output = (String, Option<u32>)> + Send + 'static,
{
    let mut tasks = tokio::task::JoinSet::new();
    let mut results = HashMap::new();
    loop {
        while tasks.len() < PROBE_PARALLEL {
            let Some(job) = jobs.next() else { break };
            tasks.spawn(job);
        }
        let Some(result) = tasks.join_next().await else { break };
        if let Ok((id, value)) = result {
            let _ = tx.send((id.clone(), value));
            results.insert(id, value);
        }
    }
    results
}

/// Задержки, измеренные собственным ядром, поднятым на время замера.
///
/// Рукопожатием TCP это не меряется, и дело не только в Hysteria2 с TUIC, у
/// которых его нет вовсе. На машине может быть поднят чужой туннель — другой
/// клиент на sing-tun принимает рукопожатие своим стеком, у себя в памяти, и
/// до любого сервера мира выходит 1–10 мс. Ядро же спрашивает каждый узел его
/// собственным протоколом, и отвечает настоящее время ответа.
///
/// Ядро поднимается без туннеля и без правил маршрутизации: только исходящие
/// и Clash API на свободном порту. Возвращает None, если поднять его не
/// удалось, — тогда остаётся старая дорога.
#[cfg(not(target_os = "android"))]
async fn probe_delays(
    app: &AppHandle,
    ids: &[String],
    tx: &tokio::sync::mpsc::UnboundedSender<(String, Option<u32>)>,
) -> Option<HashMap<String, Option<u32>>> {
    let (nodes, active_id, settings, exe, work_dir, rule_set_dir) = {
        let state = app.state();
        // Один узел, который ядро не примет, сорвал бы замер для всех. Замер
        // всегда ведёт sing-box, поэтому Veil в него не попадает и при Aura.
        let mut nodes = nodes_for_core(state, ids).ok()?;
        if nodes.iter().any(ServerNode::needs_aura) {
            Arc::make_mut(&mut nodes).retain(|n| !n.needs_aura());
        }
        // Просят один-два узла — ядро поднимается только с ними: на пуле в
        // тысячи серверов конфиг целиком — секунды старта и сотни мегабайт ради
        // одной строки. Активный узел в конфиге не нужен: build() без него
        // берёт первый.
        if nodes.is_empty() {
            return None;
        }
        (
            nodes,
            state.resolve_active_id(),
            state.settings.read().clone(),
            state.core.lock().exe().to_path_buf(),
            state.paths.work_dir.clone(),
            state.paths.rule_set_dir.clone(),
        )
    };

    let mut probe = settings.clone();
    // Ни туннеля, ни системного прокси: адаптер ради замера поднимать нельзя,
    // а входы замеру и не нужны — ядро дозванивается само.
    probe.tunnel_mode = TunnelMode::SystemProxy;
    probe.mixed_port = free_port()?;
    probe.clash_port = free_port()?;
    probe.allow_lan = false;
    let secret = uuid::Uuid::new_v4().to_string();
    let cache_path = work_dir.join("probe-cache.db");

    let mut built = config::build(&BuildInput {
        nodes: &nodes,
        active_id: &active_id,
        settings: &probe,
        // Правила разделения к замеру отношения не имеют, а ошибка в них
        // уронила бы всю проверку.
        split: &SplitConfig::default(),
        clash_secret: &secret,
        cache_path: &cache_path,
        xray_ports: &HashMap::new(),
        xray_exe: None,
        rule_sets: &HashSet::new(),
        rule_set_dir: &rule_set_dir,
        // Мерят узел, а не цепочку: слой поверх исказил бы и число, и смысл.
        warp_chain: None,
    })
    .ok()?;

    // Списка тегов достаточно до конца замера. Освобождаем узлы и весь
    // JSON до старта временного процесса, а не в конце многоминутного обхода.
    drop(nodes);
    let access = probe::ProbeAccess::new(free_port()?);
    let config_path = work_dir.join("probe.json");
    {
        let tags: Vec<String> = built.tags.iter().map(|(_, tag)| tag.clone()).collect();
        probe::install(&mut built.json, &tags, &access);
        std::fs::create_dir_all(&work_dir).ok()?;
        crate::store::write_json(&config_path, &built.json).ok()?;
    }
    drop(built.json);
    drop(built.candidates);
    let mut core = CoreSupervisor::new(Engine::SingBox, exe, work_dir);
    if core.start(&config_path, |_| {}).is_err() {
        let _ = std::fs::remove_file(&config_path);
        return None;
    }

    let api = ClashApi::new(probe.clash_port, &secret).with_probe(Some(access));
    let mut measured = HashMap::new();
    if api.wait_ready(Duration::from_secs(10)).await.is_ok() {
        let jobs = built.tags.into_iter().map(|(id, tag)| {
            let (api, url) = (api.clone(), probe.latency_url.clone());
            async move {
                let value = api.delay(&tag, &url, 5000).await.unwrap_or(None);
                (id, value)
            }
        });
        measured = collect_delays(jobs, tx).await;
    }
    core.stop();
    let _ = std::fs::remove_file(&config_path);
    let _ = std::fs::remove_file(cache_path);
    (!measured.is_empty()).then_some(measured)
}

/// Отправщик измерений в интерфейс.
///
/// Значения копятся и уезжают пачками раз в 150 мс. По событию на каждое было
/// бы под сотню пересборок списка за шесть секунд — а список из сотни строк
/// собирается целиком, и вместо ощущения хода вышла бы дёрганая картинка.
fn spawn_publisher(
    app: AppHandle,
) -> (
    tokio::sync::mpsc::UnboundedSender<(String, Option<u32>)>,
    tokio::task::JoinHandle<()>,
) {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<(String, Option<u32>)>();
    let task = tokio::spawn(async move {
        let mut batch: HashMap<String, Option<u32>> = HashMap::new();
        let mut tick = tokio::time::interval(Duration::from_millis(150));
        let flush = |batch: &mut HashMap<String, Option<u32>>| {
            if batch.is_empty() {
                return;
            }
            let ready = std::mem::take(batch);
            {
                let state = app.state();
                let mut latency = state.latency.write();
                for (id, value) in &ready {
                    latency.insert(id.clone(), *value);
                }
            }
            let _ = app.emit(Event::Latency(ready));
        };
        loop {
            tokio::select! {
                got = rx.recv() => match got {
                    Some((id, value)) => { batch.insert(id, value); }
                    // Отправитель закрылся — обход кончился.
                    None => break,
                },
                _ = tick.tick() => flush(&mut batch),
            }
        }
        flush(&mut batch);
    });
    (tx, task)
}

pub async fn test_latency(app: AppHandle, ids: Vec<String>) -> Result<HashMap<String, Option<u32>>> {
    let (nodes_arc, targets, api, tags, url, aura_live) = {
        let state = app.state();
        let nodes_arc = state.nodes.read().clone();
        let wanted: Vec<(usize, String, String, u16)> = nodes_arc
            .iter()
            .enumerate()
            .filter(|(_, n)| ids.is_empty() || ids.contains(&n.id))
            .map(|(idx, n)| (idx, n.id.clone(), n.address.clone(), n.port))
            .collect();
        let api = state.clash.read().clone();
        let tags = state.tags.read().clone();
        let url = state.settings.read().latency_url.clone();
        let aura_live = api.is_some() && core_runs_aura(state);
        (nodes_arc, wanted, api, tags, url, aura_live)
    };

    // Один узел без туннеля меряется тем же замерным ядром, что и весь список,
    // только конфиг у него собран из одного этого узла (см. probe_delays): так
    // одиночная проверка недорога. Голый сокет тут не годится — чужой туннель в
    // системе (а он в системе бывает) ответит на рукопожатие сам, у себя в
    // памяти.

    // Строки помечаются «меряется» до начала обхода: дальше значения
    // подъезжают по одному, и видно, что работа идёт.
    let pending: HashSet<String> = targets.iter().map(|(_, id, _, _)| id.clone()).collect();
    let _ = app.emit(Event::Measuring(pending));
    let (tx, publisher) = spawn_publisher(app.clone());

    // Туннель не поднят — поднимаем своё ядро на время замера: только оно
    // умеет спросить каждый узел его же протоколом.
    #[cfg(not(target_os = "android"))]
    let probed = match api {
        Some(_) => None,
        None => probe_delays(&app, &ids, &tx).await,
    };
    #[cfg(target_os = "android")]
    let probed: Option<HashMap<String, Option<u32>>> = None;

    // Ядро-замерщик уже опубликовало свои результаты. Проверяем только
    // оставшиеся узлы, не создавая для остальных даже коротких задач.
    let mut results = probed.unwrap_or_default();
    let jobs = targets
        .into_iter()
        .filter(|(_, id, _, _)| !results.contains_key(id))
        .map(|(idx, id, host, port)| {
            let api = api.clone();
            let tag = tags.get(&id).cloned();
            let url = url.clone();
            let nodes_arc = nodes_arc.clone();
            async move {
                let value = match (api, tag) {
                    (Some(api), Some(tag)) => api.delay(&tag, &url, 5000).await.unwrap_or(None),
                    // Aura в ручном режиме не держит в памяти все 5 000 узлов:
                    // пробируем нужный узел временным обработчиком и сразу
                    // освобождаем его.
                    (Some(_), None) if aura_live => {
                        let node = &nodes_arc[idx];
                        if node.is_endpoint() {
                            None
                        } else {
                            let json = node.to_outbound_for("probe", config::TAG_DNS_DIRECT, true);
                            match serde_json::to_vec(&json) {
                                Ok(raw) => aura_engine::probe_outbound_json(&raw, &url, 5000)
                                    .await
                                    .ok(),
                                Err(_) => None,
                            }
                        }
                    }
                    // При поднятом туннеле локальное TCP-рукопожатие покажет
                    // задержку до адаптера, если узла в конфиге пока нет.
                    (Some(_), None) => None,
                    _ => ping(&host, port, Duration::from_secs(5)).await,
                };
                (id, value)
            }
        });
    let extra = collect_delays(jobs, &tx).await;
    results.extend(extra);
    // Отправщик доживает до последней пачки и только потом закрывается.
    drop(tx);
    let _ = publisher.await;

    // Последняя пачка уже записана и отправлена в UI через spawn_publisher.
    // Узлы, за которые никто не отчитался (ядро-замерщик их пропустило),
    // не должны остаться дышащими навсегда.
    let _ = app.emit(Event::Measuring(HashSet::new()));
    Ok(results)
}

// ---------------------------------------------------------------- system

pub async fn get_logs(app: AppHandle) -> Result<Vec<LogLine>> {
    let state = app.state();
    let core = state.core.lock();
    let logs = core.logs.lock();
    Ok(logs.snapshot())
}

pub async fn clear_logs(app: AppHandle) -> Result<()> {
    let state = app.state();
    let core = state.core.lock();
    core.logs.lock().clear();
    Ok(())
}

/// Render the document that *would* be used, for inspection and bug reports.
pub async fn preview_config(app: AppHandle) -> Result<String> {
    let state = app.state();
    let nodes = nodes_for_core(state, &[])?;
    let settings = state.settings.read().clone();
    let split = state.split.read().clone();
    let active_id = state.resolve_active_id();

    let aura_native = core_runs_aura(state);
    // Preview the shape the tunnel would take, including the Xray hand-off for
    // sing-box, so a bug report shows what the engines actually receive.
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
            warp_chain: warp_chain_node(state).as_ref(),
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
pub async fn close_connections(app: AppHandle) -> Result<()> {
    let api = {
        let state = app.state();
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
        ".dmg"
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
pub async fn check_update() -> Result<Option<UpdateInfo>> {
    let current = crate::app::VERSION.to_string();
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

/// Windows: download the installer (streaming progress to the UI), release the
/// tunnel and the system proxy, then hand control to a silent NSIS install
/// (`/S /UPDATE /R`) that restarts the app when the files are replaced.
/// Elsewhere the package (or the release page) opens in the browser — .dmg and
/// .AppImage installs are inherently manual.
pub async fn install_update(app: AppHandle, url: String) -> Result<()> {
    // The URL round-trips through the WebView; accept only GitHub's own
    // release hosts rather than trusting the IPC boundary.
    let trusted = url.starts_with("https://github.com/")
        || url.starts_with("https://objects.githubusercontent.com/");
    if !trusted {
        return Err(AppError::msg("недопустимый адрес обновления"));
    }

    if !(cfg!(windows) && url.ends_with("-setup.exe")) {
        // Не наш случай на Windows: там установщик скачивается и запускается
        // сам. Остальным платформам открываем страницу релиза.
        return crate::sys::open::uri(&url)
            .map_err(|e| AppError::msg(format!("не удалось открыть страницу загрузки: {e}")));
    }

    let mut last_tick = Instant::now();
    let bytes = download_resumable(&url, |downloaded, total| {
        if last_tick.elapsed() >= Duration::from_millis(150) {
            last_tick = Instant::now();
            app.emit(Event::UpdateProgress(UpdateProgress { downloaded, total }));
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
    let _ = app.emit(Event::UpdateProgress(UpdateProgress {
            downloaded: done,
            total: Some(done),
        }));

    let path = std::env::temp_dir().join("aurora-vpn-update-setup.exe");
    std::fs::write(&path, &bytes)?;

    #[cfg(windows)]
    {
        // A silent installer does not ask about a running instance — it
        // hard-kills it, skipping RunEvent::Exit. Tear the session down first
        // so the adapter, the engines and the system proxy are already
        // released whatever happens to this process afterwards.
        let was_connected = {
            let state = app.state();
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
        let launch = tokio::task::spawn_blocking(move || {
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
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(300)).await;
            app.exit();
        });
    }
    #[cfg(not(windows))]
    {
        std::process::Command::new(&path)
            .spawn()
            .map_err(|e| AppError::msg(format!("не удалось запустить установщик: {e}")))?;
        // Give the installer a beat to appear, then leave through
        // RunEvent::Exit, which stops both engines and restores the proxy.
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(1)).await;
            app.exit(0);
        });
    }
    Ok(())
}

pub async fn relaunch_elevated(app: AppHandle) -> Result<()> {
    // Order matters against the single-instance guard: `runas` only creates the
    // process after the user accepts the UAC prompt, so this instance releases
    // its lock — and the virtual adapter — long before the new one boots.
    // Флаг говорит новому процессу, что он поднялся на смену этому: сторож
    // единственного экземпляра ещё занят, и ждать его освобождения — нормально.
    elevate::relaunch_elevated(Some(crate::shell::RELAUNCH_FLAG))?;
    shutdown(&app, "");
    app.exit();
    Ok(())
}

/// Windows: open the system snip overlay in response to a PrintScreen press.
///
/// This app usually runs elevated (TUN needs it), and UIPI hides keystrokes
/// from lower-integrity listeners — so while our window has focus, the
/// Snipping Tool never learns that PrtScn was pressed and the key appears
/// dead. The webview does receive it, though, so the frontend relays the
/// press here and the overlay is launched by hand.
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
            crate::sys::open::uri("ms-screenclip:")
                .map_err(|e| AppError::msg(format!("не удалось открыть «Ножницы»: {e}")))?;
        }
    }
    Ok(())
}

pub async fn open_config_dir(app: AppHandle) -> Result<()> {
    let dir = {
        let state = app.state();
        state.store.dir().to_path_buf()
    };
    crate::sys::open::path(&dir).map_err(|e| AppError::msg(format!("не удалось открыть папку: {e}")))
}

#[cfg(test)]
mod tests {
    use super::{
        installer_suffix, merge_subscription_nodes, move_sub_order, move_within_group,
        parse_version, pick_installer_url, pin_active, reflow_nodes_by_subs, split_import_text,
        ServerNode, Subscription,
    };
    use serde_json::json;

    #[tokio::test]
    async fn latency_batches_publish_once_and_limit_pending_work() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        let pending = Arc::new(AtomicUsize::new(0));
        let count = super::PROBE_PARALLEL * 3 + 1;
        let jobs = (0..count).map(|i| {
            let pending = pending.clone();
            assert!(pending.fetch_add(1, Ordering::SeqCst) < super::PROBE_PARALLEL);
            async move {
                tokio::task::yield_now().await;
                pending.fetch_sub(1, Ordering::SeqCst);
                (i.to_string(), (i % 2 == 0).then_some(i as u32))
            }
        });
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let mut results = super::collect_delays(jobs, &tx).await;
        assert_eq!(results.len(), count);
        while let Ok((id, value)) = rx.try_recv() {
            assert_eq!(results.remove(&id), Some(value));
        }
        assert!(results.is_empty());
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
            asset("AuroraVPN-1.0.0-macos-arm64.dmg"),
            asset("AuroraVPN-1.0.0-macos-x64.dmg"),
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

    // --------------------------------- порядок серверов и обновление подписки

    fn sub_node(name: &str, id: &str, address: &str, sub: Option<&str>) -> ServerNode {
        ServerNode {
            id: id.into(),
            name: name.into(),
            protocol: crate::model::Protocol::Vless,
            address: address.into(),
            port: 443,
            uuid: "b831381d-6324-4d53-ad4f-8cda48b30811".into(),
            subscription_id: sub.map(crate::model::intern_sub_id),
            ..Default::default()
        }
    }

    fn names(nodes: &[ServerNode]) -> Vec<&str> {
        nodes.iter().map(|n| n.name.as_str()).collect()
    }

    #[test]
    fn a_row_travels_only_over_the_places_its_own_section_occupies() {
        // Разделы в списке чередуются, и узел подписки должен переезжать по
        // местам своей подписки, перепрыгивая чужие строки, а не толкая их.
        let mut nodes = vec![
            sub_node("A", "a", "a.example", Some("s1")),
            sub_node("Чужой", "o", "other.example", Some("s2")),
            sub_node("B", "b", "b.example", Some("s1")),
            sub_node("C", "c", "c.example", Some("s1")),
        ];

        assert!(move_within_group(&mut nodes, "a", 2));
        assert_eq!(names(&nodes), vec!["B", "Чужой", "C", "A"]);
        // Чужая строка осталась на своём месте в общем списке.
        assert_eq!(nodes[1].id, "o");
    }

    #[test]
    fn a_row_dropped_where_it_started_changes_nothing() {
        let mut nodes = vec![
            sub_node("A", "a", "a.example", None),
            sub_node("B", "b", "b.example", None),
        ];
        assert!(!move_within_group(&mut nodes, "a", 0));
        assert_eq!(names(&nodes), vec!["A", "B"]);
    }

    #[test]
    fn a_number_past_the_end_lands_on_the_last_place() {
        // Тянуть можно и за край списка: там строка встаёт последней, а не
        // теряется.
        let mut nodes = vec![
            sub_node("A", "a", "a.example", None),
            sub_node("B", "b", "b.example", None),
        ];
        assert!(move_within_group(&mut nodes, "a", 99));
        assert_eq!(names(&nodes), vec!["B", "A"]);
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
        assert_eq!(names(&merged), vec!["B", "Свой", "A"]);
        // Идентификаторы переживают обновление: на них держатся закреплённый
        // сервер и измеренная задержка.
        assert_eq!(merged[0].id, "b");
        assert_eq!(merged[2].id, "a");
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
        assert_eq!(names(&merged), vec!["A", "Новый"]);
        assert_eq!(merged[0].id, "a");
    }

    #[test]
    fn a_provider_listing_the_same_node_twice_still_yields_two() {
        // Совпадение ищется по одному разу на входящий узел. Панели держат по
        // десятку строк с одним адресом и портом: раздача «по ключу» склеила бы
        // их в одну, и счётчик серверов разошёлся бы со списком.
        let existing = vec![sub_node("A", "a", "a.example", Some("s1"))];
        let incoming = vec![
            sub_node("A", "x", "a.example", None),
            sub_node("A-копия", "y", "a.example", None),
        ];

        let merged = merge_subscription_nodes(existing, incoming, "s1");
        assert_eq!(merged.len(), 2);
        assert_eq!(merged[0].id, "a");
    }

    // ------------------------------------------------- порядок самих разделов

    fn sub_entry(id: &str) -> Subscription {
        Subscription {
            id: id.into(),
            name: id.into(),
            url: format!("https://{id}.example/sub"),
            ..Default::default()
        }
    }

    #[test]
    fn a_section_moved_takes_its_servers_with_it() {
        // Список, который видно, и список, из которого собирается документ,
        // должны совпадать: иначе «по кругу» обходил бы серверы в одном
        // порядке, а на экране стоял бы другой.
        let mut subs = vec![sub_entry("s1"), sub_entry("s2")];
        let mut nodes = vec![
            sub_node("A", "a", "a.example", Some("s1")),
            sub_node("Свой", "m", "manual.example", None),
            sub_node("B", "b", "b.example", Some("s2")),
        ];

        let order = move_sub_order(&mut subs, "s2", 0).expect("раздел сдвинулся");
        assert_eq!(order, vec!["s2".to_string(), "s1".to_string()]);
        reflow_nodes_by_subs(&mut nodes, &order);

        // Свои серверы всегда в конце — там же, где их показывает список.
        assert_eq!(names(&nodes), vec!["B", "A", "Свой"]);
    }

    #[test]
    fn a_server_nobody_picked_stays_chosen_when_the_list_is_reordered() {
        // Без явного выбора выбран первый в списке: перетаскивание не должно
        // незаметно отправить следующее подключение на другой сервер.
        let dir = std::env::temp_dir().join("aurora-pin-active-slint");
        let _ = std::fs::remove_dir_all(&dir);
        let state = crate::state::AppState::new(dir.clone(), "sing-box".into(), None).unwrap();
        *state.edit_nodes() = vec![
            sub_node("A", "a", "a.example", Some("s1")),
            sub_node("B", "b", "b.example", Some("s2")),
        ];
        *state.active_id.write() = "исчезнувший".into();

        let previous = state.nodes.read().clone();
        pin_active(&state).unwrap();
        reflow_nodes_by_subs(&mut state.edit_nodes(), &["s2".to_string(), "s1".to_string()]);

        assert_eq!(names(&previous), vec!["A", "B"]);
        assert_eq!(names(&state.nodes.read()), vec!["B", "A"]);
        assert_eq!(state.resolve_active_id(), "a");
        // И после перезапуска: выбор лежит на диске.
        let saved = std::fs::read_to_string(dir.join("ui.json")).unwrap();
        assert!(saved.contains("\"a\""), "{saved}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_section_dropped_where_it_started_changes_nothing() {
        let mut subs = vec![sub_entry("s1"), sub_entry("s2")];
        assert!(move_sub_order(&mut subs, "s1", 0).is_none());
        // И номер за концом списка ставит раздел последним, а не теряет его.
        let order = move_sub_order(&mut subs, "s1", 99).expect("раздел сдвинулся");
        assert_eq!(order, vec!["s2".to_string(), "s1".to_string()]);
    }

    #[test]
    fn a_node_of_a_subscription_that_is_gone_joins_the_manual_ones() {
        // Подписку удалили, а её узел ещё лежит в списке: он должен попасть к
        // своим, а не исчезнуть при перекладке.
        let mut nodes = vec![
            sub_node("Осиротевший", "o", "orphan.example", Some("gone")),
            sub_node("A", "a", "a.example", Some("s1")),
        ];
        reflow_nodes_by_subs(&mut nodes, &["s1".to_string()]);
        assert_eq!(names(&nodes), vec!["A", "Осиротевший"]);
    }

    #[test]
    fn free_pool_5009_nodes_footprint_merge_and_cleanup() {
        use std::collections::HashSet;
        use std::fmt::Write as _;
        use std::sync::Arc;
        use std::time::Instant;
        use crate::core::geoip;
        use crate::link;

        // 19 пользовательских серверов + 4 990 FREE VLESS Reality (как на замерах).
        let mut body = String::with_capacity(5009 * 220);
        for i in 0..4990usize {
            let _ = writeln!(
                body,
                "vless://b831381d-6324-4d53-ad4f-{i:012}@198.51.{}.{}:443\
                 ?type=tcp&encryption=none&security=reality&pbk=jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0\
                 &fp=chrome&sni=www.microsoft.com&sid={:08x}&spx=%2F&flow=xtls-rprx-vision#DE-Free-{i}",
                (i / 250) + 1,
                (i % 250) + 1,
                i
            );
        }

        let base_mem = crate::sys::procs::memory(None)
            .and_then(|m| m.private)
            .unwrap_or(0);

        let own: Vec<ServerNode> = (0..19)
            .map(|i| sub_node(&format!("Own-{i}"), &format!("own-{i}"), &format!("10.0.0.{i}"), None))
            .collect();
        let started = Instant::now();
        let report = link::parse_subscription(&body);
        assert_eq!(report.nodes.len(), 4990);
        assert!(report.errors.is_empty());
        drop(body);

        let merged = merge_subscription_nodes(own, report.nodes, "free");
        assert_eq!(merged.len(), 5009);
        // Повторный refresh (5 009 vs 4 990) должен быть O(N) и укладываться в доли секунды.
        let second_incoming = merged[19..].to_vec();
        let merged = merge_subscription_nodes(merged, second_incoming, "free");
        let elapsed_ms = started.elapsed().as_millis();
        assert_eq!(merged.len(), 5009);
        assert!(elapsed_ms < 5_000, "5009-node parse+merge took {elapsed_ms}ms");

        // Интернирование стран на 5 009 адресах.
        let mut countries = geoip::CountryMap::with_capacity(merged.len());
        let templates = [
            ("DE", "Германия", "Germany"),
            ("NL", "Нидерланды", "Netherlands"),
            ("FI", "Финляндия", "Finland"),
            ("US", "США", "United States"),
        ];
        for (i, n) in merged.iter().enumerate() {
            let (code, ru, en) = templates[i % templates.len()];
            countries.insert(
                n.address.clone(),
                geoip::intern_country(geoip::Country {
                    code: code.into(),
                    ru: ru.into(),
                    en: en.into(),
                }),
            );
        }
        assert!(Arc::ptr_eq(&countries[&merged[0].address], &countries[&merged[4].address]));

        // Проверяем компактную запись/чтение Store для 5 009 узлов.
        let dir = std::env::temp_dir().join(format!("aurora-mem-bench-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = crate::store::Store::new(dir.clone()).unwrap();
        store.save_compact("servers", &merged).unwrap();
        let json_bytes = std::fs::metadata(dir.join("servers.json")).unwrap().len();
        let reloaded: Vec<ServerNode> = store.load("servers");
        assert_eq!(reloaded.len(), 5009);
        assert!(reloaded[19].extra.is_none());
        drop(reloaded);
        let _ = std::fs::remove_dir_all(&dir);

        let with_free_mem = crate::sys::procs::memory(None)
            .and_then(|m| m.private)
            .unwrap_or(0);

        // Удаление FREE и очистка кэшей + возврат памяти ОС.
        let mut kept: Vec<ServerNode> = merged
            .into_iter()
            .filter(|n| n.subscription_id.as_deref() != Some("free"))
            .collect();
        kept.shrink_to_fit();
        assert_eq!(kept.len(), 19);
        let valid_addrs: HashSet<&str> = kept.iter().map(|n| n.address.as_str()).collect();
        countries.retain(|addr, _| valid_addrs.contains(addr.as_str()));
        countries.shrink_to_fit();
        assert_eq!(countries.len(), 19);
        crate::sys::procs::trim_memory();

        let after_del_mem = crate::sys::procs::memory(None)
            .and_then(|m| m.private)
            .unwrap_or(0);

        eprintln!(
            "BENCH size_of::<ServerNode>={} B | servers.json={} KB | parse+2xmerge={} ms | \
             private_ws: base={:.2} MB, with_5009={:.2} MB (+{:.2} MB), after_delete_trim={:.2} MB",
            std::mem::size_of::<ServerNode>(),
            json_bytes / 1024,
            elapsed_ms,
            base_mem as f64 / (1024.0 * 1024.0),
            with_free_mem as f64 / (1024.0 * 1024.0),
            with_free_mem.saturating_sub(base_mem) as f64 / (1024.0 * 1024.0),
            after_del_mem as f64 / (1024.0 * 1024.0),
        );
    }
}
