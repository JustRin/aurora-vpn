//! aura-engine — сетевой движок Aurora VPN.
//!
//! Живёт внутри процесса приложения: [`start`] поднимает его, [`Engine::stop`]
//! останавливает, и то и другое можно повторять сколько угодно раз за сеанс. Управление
//! — как у sing-box, через Clash API, поэтому балансировщику всё равно, какое ядро
//! работает. Бинарник `aura-engine` — та же библиотека с командной строкой: для стенда
//! и ручной проверки, приложению он не нужен.

#[macro_use]
mod log;

mod api;
mod common;
mod config;
mod dns;
mod engine;
mod inbound;
mod metrics;
mod outbound;
mod probe;
mod procinfo;
mod router;
mod ruleset;
mod sniff;
mod tls;
mod tracker;
mod transport;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Once};
use std::time::Duration;

pub use log::LogSink;
pub use outbound::shadowsocks::legacy_shadowsocks_method;
#[cfg(unix)]
pub use common::{set_socket_protector, Protector};

pub const VERSION_LINE: &str = concat!("aura-engine version ", env!("CARGO_PKG_VERSION"));

/// Рабочих потоков столько, сколько реально нужно перекачке и шифрованию, а не
/// по числу всех ядер: на 24-ядерной машине sing-box держит три с лишним десятка
/// потоков впустую. Четырёх хватает и на гигабитный трафик, и на пинг-замеры.
const MAX_WORKERS: usize = 4;
const SHUTDOWN_WAIT: Duration = Duration::from_secs(2);

/// Движок один на процесс: адаптер, порты и DNS у него общесистемные.
static ACTIVE: AtomicBool = AtomicBool::new(false);

pub struct Options {
    pub config: PathBuf,
    /// Где лежит wintun.dll; `None` — рядом с исполняемым файлом.
    pub wintun: Option<PathBuf>,
    /// Android: файловый дескриптор TUN, выданный `VpnService.Builder.establish()`.
    pub tun_fd: Option<i32>,
    /// Куда писать журнал; `None` — в stdout.
    pub log: Option<LogSink>,
}

/// Уведомить движок о смене физической сети (Wi-Fi ↔ мобильная, новый роутер):
/// пулы DNS, Hysteria2, Veil, кэш DNS и подвисшие соединения мгновенно сбрасываются.
pub fn notify_network_change() {
    engine::on_network_change();
}

/// Суммарный трафик и число живых соединений работающего движка (для виджетов Android).
pub fn stats_snapshot() -> (u64, u64, usize) {
    engine::try_global()
        .map(|ctx| ctx.tracker.counters())
        .unwrap_or((0, 0, 0))
}

/// Зарегистрировать один исходящий узел в работающем движке из JSON-объекта
/// sing-box/aura и (если передан `selector_tag`) добавить его в группу-селектор.
pub fn upsert_outbound_json(raw: &[u8], selector_tag: Option<&str>) -> Result<(), String> {
    let opts: config::OutboundOpts =
        serde_json::from_slice(raw).map_err(|e| format!("разбор исходящего: {e}"))?;
    let ctx = engine::try_global().ok_or_else(|| "ядро не запущено".to_string())?;
    ctx.outbounds.upsert(&opts, selector_tag)
}

/// Измерить задержку одного исходящего без его постоянной регистрации в движке:
/// обработчик создаётся на время замера и сразу освобождается.
pub async fn probe_outbound_json(raw: &[u8], url: &str, timeout_ms: u32) -> Result<u32, String> {
    let opts: config::OutboundOpts =
        serde_json::from_slice(raw).map_err(|e| format!("разбор исходящего: {e}"))?;
    let leaf = outbound::build_one(&opts)?;
    probe::measure_outbound(leaf, url, timeout_ms, true)
        .await
        .map_err(|e| e.to_string())
}

pub struct Engine {
    runtime: Option<tokio::runtime::Runtime>,
    tun: Option<inbound::tun::TunHandle>,
}

/// Проверенные исходящие и остальные параметры одного запуска. Пока приложение
/// выбирает движок, не открываем порты, не поднимаем TUN и не читаем геобазы.
pub struct Prepared {
    cfg: config::Config,
    outbounds: outbound::Outbounds,
    skipped: Vec<(String, String)>,
    legacy: std::collections::BTreeMap<&'static str, usize>,
    exempt: Vec<String>,
}

impl Prepared {
    pub fn skipped(&self) -> &[(String, String)] {
        &self.skipped
    }

    fn new(mut cfg: config::Config) -> Self {
        let exempt = cfg.direct_process_paths();
        let (outbounds, skipped) = outbound::Outbounds::build(&cfg.outbounds, &cfg.endpoints);
        let mut legacy = std::collections::BTreeMap::new();
        for o in cfg.outbounds.iter().filter(|o| o.kind == "shadowsocks") {
            if let Some(method) = legacy_shadowsocks_method(&o.method) {
                *legacy.entry(method).or_default() += 1;
            }
        }
        // Параметры каждого сервера уже перенесены в его обработчик.
        cfg.outbounds = Vec::new();
        cfg.endpoints = Vec::new();
        Self { cfg, outbounds, skipped, legacy, exempt }
    }
}

pub fn prepare(path: &Path) -> Result<Prepared, String> {
    config::load(path).map(Prepared::new)
}

/// Проверить конфиг без запуска. `Ok` несёт узлы, ставшие заглушками: документ из-за
/// них не отвергается, но знать о них стоит.
pub fn check(path: &Path) -> Result<Vec<(String, String)>, String> {
    let Prepared { cfg, outbounds, skipped, .. } = prepare(path)?;
    engine::build(&cfg, outbounds)?;
    Ok(skipped)
}

/// Проверить совместимость исходящих без загрузки DNS и наборов правил.
pub fn check_outbounds(path: &Path) -> Result<Vec<(String, String)>, String> {
    Ok(prepare(path)?.skipped)
}

/// Паника в разборе чужих байтов остаётся внутри задачи соединения — но в журнал
/// попасть обязана, иначе соединение просто молча исчезнет.
fn log_panics() {
    static HOOK: Once = Once::new();
    HOOK.call_once(|| {
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            error!("panic", "{info}");
            previous(info);
        }));
    });
}

pub fn start(options: Options) -> Result<Engine, String> {
    start_with(options, None)
}

/// Запустить именно те исходящие, по которым приложение проверило совместимость.
/// Файл конфигурации повторно не читается.
pub fn start_prepared(options: Options, prepared: Prepared) -> Result<Engine, String> {
    start_with(options, Some(prepared))
}

fn start_with(options: Options, prepared: Option<Prepared>) -> Result<Engine, String> {
    if ACTIVE.swap(true, Ordering::AcqRel) {
        return Err("ядро уже запущено".to_string());
    }
    let result = start_inner(options, prepared);
    if result.is_err() {
        cleanup();
    }
    result
}

fn start_inner(options: Options, prepared: Option<Prepared>) -> Result<Engine, String> {
    log::set_sink(options.log.clone());
    log_panics();

    let prepared = match prepared {
        Some(prepared) => prepared,
        None => prepare(&options.config)?,
    };
    let cfg = &prepared.cfg;
    if !cfg.log.level.is_empty() {
        log::set_level(&cfg.log.level);
    }

    let workers = std::thread::available_parallelism().map_or(2, |n| n.get()).clamp(2, MAX_WORKERS);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(workers)
        .max_blocking_threads(8)
        .thread_name("aura-worker")
        .thread_keep_alive(Duration::from_secs(10))
        .enable_all()
        .build()
        .map_err(|e| format!("рантайм: {e}"))?;

    // Отдельный поток: приложение зовёт нас из своего рантайма, а block_on внутри
    // чужого рантайма запрещён.
    let wintun = options.wintun.clone();
    let tun_fd = options.tun_fd;
    let booted = std::thread::scope(|scope| {
        scope
            .spawn(|| runtime.block_on(boot(prepared, wintun, tun_fd)))
            .join()
            .unwrap_or_else(|_| Err("паника при запуске ядра".to_string()))
    });
    match booted {
        Ok(tun) => {
            info!("main", "{VERSION_LINE} запущен");
            Ok(Engine { runtime: Some(runtime), tun })
        }
        Err(e) => {
            shutdown_runtime(runtime);
            Err(e)
        }
    }
}

/// Проверка и выбор ядра сохраняют полный список. В журнале достаточно
/// одного предупреждения на причину, а все теги доступны на уровне debug.
fn skipped_groups(skipped: &[(String, String)]) -> std::collections::BTreeMap<&str, Vec<&str>> {
    let mut groups = std::collections::BTreeMap::<&str, Vec<&str>>::new();
    for (tag, reason) in skipped {
        groups.entry(reason).or_default().push(tag);
    }
    groups
}

async fn boot(
    prepared: Prepared,
    wintun: Option<PathBuf>,
    tun_fd: Option<i32>,
) -> Result<Option<inbound::tun::TunHandle>, String> {
    let Prepared { cfg, outbounds, skipped, legacy, exempt } = prepared;
    let ctx = engine::build(&cfg, outbounds)?;
    for (method, count) in legacy {
        warn!("outbound", "Shadowsocks {method} — устаревшее шифрование без проверки целостности. Узлов: {count}. Рекомендуется AEAD.");
    }
    for (reason, tags) in skipped_groups(&skipped) {
        if let [tag] = tags.as_slice() {
            warn!("outbound", "{tag}: {reason}");
        } else {
            warn!("outbound", "{reason}. Пропущено узлов: {} (например, {})", tags.len(), tags[0]);
            for tag in tags {
                debug!("outbound", "{tag}: {reason}");
            }
        }
    }
    engine::install(ctx.clone());

    if !cfg.experimental.clash_api.external_controller.is_empty() {
        let api = &cfg.experimental.clash_api;
        api::serve(api.external_controller.clone(), api.secret.clone(), ctx.clone())
            .await
            .map_err(|e| format!("clash-api {}: {e}", api.external_controller))?;
    }

    let mut tun = None;
    for inbound in &cfg.inbounds {
        match inbound.kind.as_str() {
            "mixed" | "socks" | "http" => {
                inbound::mixed::serve(inbound, ctx.clone())
                    .await
                    .map_err(|e| format!("{} :{}: {e}", inbound.kind, inbound.listen_port))?;
            }
            "tun" => {
                let handle = inbound::tun::start(
                    inbound,
                    ctx.clone(),
                    cfg.route.auto_detect_interface,
                    wintun.as_deref(),
                    tun_fd,
                    &exempt,
                )
                .await
                .map_err(|e| format!("tun: {e}"))?;
                tun = Some(handle);
            }
            other => warn!("inbound", "вход {other} не поддержан, пропускаю"),
        }
    }
    Ok(tun)
}

fn shutdown_runtime(runtime: tokio::runtime::Runtime) {
    // Опять отдельный поток: останавливать рантайм из async-кода тоже запрещено.
    let _ = std::thread::spawn(move || runtime.shutdown_timeout(SHUTDOWN_WAIT)).join();
}

fn cleanup() {
    engine::clear();
    common::set_bypass_active(false);
    common::set_bypass_interface(0, 0);
    #[cfg(target_os = "linux")]
    common::set_bypass_device(None, None);
    log::set_sink(None);
    ACTIVE.store(false, Ordering::Release);
}

impl Engine {
    /// Жив ли движок. Панику рабочих задач рантайм переживает сам, а вот поток чтения
    /// TUN один: без него туннель мёртв, хотя процесс цел.
    pub fn is_alive(&self) -> bool {
        self.tun.as_ref().is_none_or(inbound::tun::TunHandle::is_alive)
    }

    /// Остановить и дождаться: на выходе порты свободны, а адаптера нет в системе.
    pub fn stop(self) {}

    fn shutdown(&mut self) {
        // Порядок важен: разбудить поток чтения, снять задачи, и только потом отдать
        // адаптер — пока на него есть ссылки, система его не удалит.
        let mut tun = self.tun.take();
        if let Some(tun) = tun.as_mut() {
            tun.shutdown();
        }
        if let Some(runtime) = self.runtime.take() {
            shutdown_runtime(runtime);
            drop(tun);
            cleanup();
        }
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Для командной строки и тестов: совпадает ли запрос с набором правил.
pub fn rule_set_matches(file: &Path, queries: &[String]) -> Result<Vec<bool>, String> {
    let set = ruleset::RuleSet::load(file).map_err(|e| format!("{}: {e}", file.display()))?;
    Ok(queries
        .iter()
        .map(|query| match query.parse::<std::net::IpAddr>() {
            Ok(ip) => set.matches(None, Some(ip)),
            Err(_) => set.matches(Some(query), None),
        })
        .collect())
}

/// Журнал в виде функции `(уровень, текст)`.
pub fn log_sink(f: impl Fn(&str, &str) + Send + Sync + 'static) -> LogSink {
    Arc::new(f)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repeated_skips_keep_all_tags_per_reason() {
        let skipped = vec![
            ("a".into(), "cipher".into()),
            ("b".into(), "transport".into()),
            ("c".into(), "cipher".into()),
        ];
        let groups = skipped_groups(&skipped);
        assert_eq!(groups.len(), 2);
        assert_eq!(groups["cipher"], ["a", "c"]);
        assert_eq!(groups["transport"], ["b"]);
    }

    /// Движок один на процесс, а тесты идут параллельно.
    static SERIAL: parking_lot::Mutex<()> = parking_lot::const_mutex(());

    fn config_file(dir: &Path, api_port: u16, mixed_port: u16) -> PathBuf {
        let path = dir.join(format!("cfg-{api_port}.json"));
        let body = serde_json::json!({
            "log": {"level": "info"},
            "dns": {"servers": [{"type": "udp", "tag": "d", "server": "127.0.0.1"}], "final": "d"},
            "inbounds": [{"type": "mixed", "tag": "m", "listen": "127.0.0.1", "listen_port": mixed_port}],
            "outbounds": [{"type": "direct", "tag": "direct"}],
            "route": {"final": "direct"},
            "experimental": {"clash_api": {"external_controller": format!("127.0.0.1:{api_port}"), "secret": "s"}},
        });
        std::fs::write(&path, body.to_string()).unwrap();
        path
    }

    /// В одном процессе: ядро запускается, не пускает второе, отпускает порты при
    /// остановке и запускается снова — ровно то, что делает переподключение.
    #[test]
    fn restarts_in_one_process_and_frees_its_ports() {
        let _serial = SERIAL.lock();
        let dir = std::env::temp_dir().join(format!("aura-lib-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg = config_file(&dir, 39191, 39192);
        let options = || Options { config: cfg.clone(), wintun: None, tun_fd: None, log: Some(log_sink(|_, _| {})) };

        for _ in 0..3 {
            let engine = start(options()).expect("запуск");
            assert!(engine.is_alive());
            std::net::TcpStream::connect("127.0.0.1:39191").expect("Clash API слушает");
            std::net::TcpStream::connect("127.0.0.1:39192").expect("mixed слушает");
            assert!(start(options()).is_err(), "второе ядро в процессе");
            // Переподключение ждёт этой остановки, пока пользователь смотрит на экран.
            let stopping = std::time::Instant::now();
            engine.stop();
            assert!(stopping.elapsed() < Duration::from_secs(1), "{:?}", stopping.elapsed());
            assert!(std::net::TcpStream::connect("127.0.0.1:39192").is_err(), "порт освобождён");
        }

        // Неудачный запуск не оставляет процесс в состоянии «уже запущено».
        let missing = Options { config: dir.join("нет.json"), wintun: None, tun_fd: None, log: None };
        assert!(start(missing).is_err());
        let engine = start(options()).expect("запуск после ошибки");
        engine.stop();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Запуск из async-кода: так его зовёт приложение.
    #[test]
    fn starts_and_stops_from_inside_another_runtime() {
        let _serial = SERIAL.lock();
        let dir = std::env::temp_dir().join(format!("aura-lib-test2-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg = config_file(&dir, 39193, 39194);
        let host = tokio::runtime::Builder::new_multi_thread().worker_threads(1).build().unwrap();
        host.block_on(async {
            let options = Options { config: cfg.clone(), wintun: None, tun_fd: None, log: Some(log_sink(|_, _| {})) };
            let prepared = prepare(&cfg).unwrap();
            assert!(prepared.skipped().is_empty());
            std::fs::remove_file(&cfg).unwrap();
            let engine = start_prepared(options, prepared).expect("запуск без повторного чтения файла");
            std::net::TcpStream::connect("127.0.0.1:39193").expect("Clash API слушает");
            engine.stop();
        });
        let _ = std::fs::remove_dir_all(&dir);
    }
}
