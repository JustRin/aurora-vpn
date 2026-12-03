//! Supervises the sing-box child process: config validation, spawn, log capture
//! and teardown. Desktop-only — on Android the engine runs in-process (libbox)
//! and is driven by `core::android` instead.

use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;

use parking_lot::Mutex;

use crate::core::log::{classify, strip_ansi, LogBuffer, LogLine};
use crate::error::{AppError, Result};

#[cfg(windows)]
use std::os::windows::process::CommandExt;

/// Keep the core headless. CREATE_NO_WINDOW would do too, but it still
/// materialises a hidden conhost.exe next to every engine; with all output
/// captured through pipes there is no reason to have a console at all.
#[cfg(windows)]
const DETACHED_PROCESS: u32 = 0x0000_0008;

/// Сколько ждать, пока Windows уберёт виртуальный адаптер прошлого ядра.
/// Обычный снос укладывается в секунду-две; больше — значит адаптер завис, и
/// ожиданием это уже не лечится.
#[cfg(windows)]
const ADAPTER_RELEASE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(8);

/// The engines differ only in their command line and in how they report a
/// bad configuration, so one supervisor drives them all.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Engine {
    SingBox,
    /// Свой движок на Rust (`engine/`): работает в этом же процессе, а на macOS
    /// без root-прав у GUI — как setuid-бинарник `aura-engine` рядом с `sing-box`.
    Aura,
    Xray,
}

impl Engine {
    fn run_args(self, config: &Path, workdir: &Path) -> Vec<std::ffi::OsString> {
        match self {
            Engine::SingBox | Engine::Aura => vec![
                "run".into(),
                "-c".into(),
                config.into(),
                "-D".into(),
                workdir.into(),
            ],
            Engine::Xray => vec!["run".into(), "-c".into(), config.into()],
        }
    }

    fn check_args(self, config: &Path) -> Vec<std::ffi::OsString> {
        match self {
            Engine::SingBox | Engine::Aura => vec!["check".into(), "-c".into(), config.into()],
            Engine::Xray => vec!["run".into(), "-test".into(), "-c".into(), config.into()],
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Engine::SingBox => "sing-box",
            Engine::Aura => "aura-engine",
            Engine::Xray => "Xray",
        }
    }
}

pub struct CoreSupervisor {
    engine: Engine,
    exe: PathBuf,
    aura_exe: Option<PathBuf>,
    workdir: PathBuf,
    child: Option<Child>,
    embedded: Option<aura_engine::Engine>,
    wintun: Option<PathBuf>,
    pub logs: Arc<Mutex<LogBuffer>>,
}

impl CoreSupervisor {
    pub fn new(engine: Engine, exe: PathBuf, workdir: PathBuf) -> Self {
        Self {
            engine,
            exe,
            aura_exe: None,
            workdir,
            child: None,
            embedded: None,
            wintun: None,
            logs: Arc::new(Mutex::new(LogBuffer::default())),
        }
    }

    /// Указать внешний setuid-бинарник `aura-engine` (используется на macOS,
    /// когда GUI запущен от обычного пользователя и TUN требует setuid root).
    pub fn set_aura_exe(&mut self, aura_exe: Option<PathBuf>) {
        self.aura_exe = aura_exe;
    }

    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    pub fn aura_exe(&self) -> Option<&Path> {
        self.aura_exe.as_deref()
    }

    /// Сменить ядро для следующего запуска. Работающее не трогает: его снимет `stop`.
    pub fn use_engine(&mut self, engine: Engine, wintun: Option<PathBuf>) {
        self.engine = engine;
        self.wintun = wintun;
    }

    pub fn engine(&self) -> Engine {
        self.engine
    }

    /// The binary actually spawned — sing-box has to name it in a routing rule
    /// to keep the second engine's own traffic out of the tunnel.
    pub fn exe(&self) -> &Path {
        &self.exe
    }

    /// На macOS GUI работает без root, поэтому для TUN `aura-engine` запускается
    /// отдельным setuid-процессом, как и `sing-box`. В остальных случаях (Linux,
    /// Windows, macOS под sudo, режим SystemProxy) движок работает в этом процессе.
    fn spawn_aura_as_child(&self, config: &Path) -> bool {
        #[cfg(target_os = "macos")]
        {
            self.engine == Engine::Aura
                && !crate::sys::elevate::is_elevated()
                && wants_tun(config)
                && self.aura_exe.is_some()
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = config;
            false
        }
    }

    fn base_command(&self) -> Command {
        let bin = if self.engine == Engine::Aura {
            self.aura_exe.as_deref().unwrap_or(&self.exe)
        } else {
            &self.exe
        };
        let mut cmd = Command::new(bin);
        cmd.current_dir(&self.workdir);
        #[cfg(windows)]
        cmd.creation_flags(DETACHED_PROCESS);
        if self.engine != Engine::Aura {
            // Both sing-box and Xray are Go binaries, and Go's default GC lets
            // the heap double between collections (GOGC=100). A core that mostly
            // shuffles packet buffers does not need that headroom: collect
            // earlier, and keep a soft ceiling as the backstop against runaway growth.
            cmd.env("GOGC", "40");
            cmd.env("GOMEMLIMIT", "128MiB");
        }
        cmd
    }

    pub fn version(&self) -> Result<String> {
        if self.engine == Engine::Aura {
            return Ok(aura_engine::VERSION_LINE.to_string());
        }
        let out = self
            .base_command()
            .arg("version")
            .output()
            .map_err(|e| AppError::msg(format!("не удалось запустить ядро: {e}")))?;
        let text = String::from_utf8_lossy(&out.stdout);
        Ok(text.lines().next().unwrap_or("").trim().to_string())
    }

    /// Validate before spawning so configuration mistakes surface as a readable
    /// message instead of a core that dies half a second after connect.
    pub fn check_config(&self, config: &Path) -> Result<()> {
        if self.engine == Engine::Aura {
            return aura_engine::check(config)
                .map(|_| ())
                .map_err(|e| AppError::msg(format!("aura-engine отклонил конфигурацию: {e}")));
        }
        let out = self
            .base_command()
            .args(self.engine.check_args(config))
            .output()
            .map_err(|e| AppError::msg(format!("не удалось запустить проверку конфига: {e}")))?;

        if out.status.success() {
            return Ok(());
        }
        let mut detail = String::from_utf8_lossy(&out.stderr).trim().to_string();
        if detail.is_empty() {
            detail = String::from_utf8_lossy(&out.stdout).trim().to_string();
        }
        Err(AppError::msg(format!(
            "{} отклонил конфигурацию: {}",
            self.engine.label(),
            strip_ansi(&detail)
        )))
    }

    pub fn is_running(&mut self) -> bool {
        if let Some(engine) = &self.embedded {
            return engine.is_alive();
        }
        match self.child.as_mut() {
            Some(child) => matches!(child.try_wait(), Ok(None)),
            None => false,
        }
    }

    /// Spawn the core. `on_log` is invoked for every captured line, from a
    /// dedicated reader thread.
    pub fn start<F>(&mut self, config: &Path, on_log: F) -> Result<u32>
    where
        F: Fn(LogLine) + Send + Sync + 'static,
    {
        if self.is_running() {
            return Err(AppError::msg("ядро уже запущено"));
        }
        if self.engine == Engine::Aura && !self.spawn_aura_as_child(config) {
            return self.start_embedded(config, on_log);
        }
        self.check_config(config)?;

        // Адаптер прошлого ядра мог ещё не исчезнуть — новое споткнётся об него
        // и умрёт (см. `wait_for_tun_release`). Xray этой очереди не ждёт:
        // своего адаптера у него нет.
        #[cfg(windows)]
        if self.engine == Engine::SingBox && wants_tun(config) && !wait_for_tun_release() {
            let entry = self.logs.lock().push(
                "warn".to_string(),
                "виртуальный адаптер прошлого запуска всё ещё в системе — \
                 пробую стартовать, но ядро может его не получить"
                    .to_string(),
            );
            on_log(entry);
        }

        let mut child = self
            .base_command()
            .args(self.engine.run_args(config, &self.workdir))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| {
                AppError::msg(format!("не удалось запустить {}: {e}", self.engine.label()))
            })?;

        let pid = child.id();
        let on_log = Arc::new(on_log);

        // sing-box splits its output across both streams depending on the level.
        for stream in [
            child.stdout.take().map(Streams::Out),
            child.stderr.take().map(Streams::Err),
        ]
        .into_iter()
        .flatten()
        {
            let logs = Arc::clone(&self.logs);
            let sink = Arc::clone(&on_log);
            std::thread::spawn(move || {
                let reader: Box<dyn BufRead> = match stream {
                    Streams::Out(s) => Box::new(BufReader::new(s)),
                    Streams::Err(s) => Box::new(BufReader::new(s)),
                };
                for line in reader.lines() {
                    let Ok(raw) = line else { break };
                    if raw.trim().is_empty() {
                        continue;
                    }
                    let (level, text) = classify(&raw);
                    let entry = logs.lock().push(level, text);
                    sink(entry);
                }
            });
        }

        self.child = Some(child);
        Ok(pid)
    }

    /// Движок в этом процессе.
    fn start_embedded<F>(&mut self, config: &Path, on_log: F) -> Result<u32>
    where
        F: Fn(LogLine) + Send + Sync + 'static,
    {
        if let Some(dead) = self.embedded.take() {
            dead.stop();
        }
        let logs = Arc::clone(&self.logs);
        let sink = aura_engine::log_sink(move |level, text| {
            let entry = logs.lock().push(level.to_string(), text.to_string());
            on_log(entry);
        });
        let engine = aura_engine::start(aura_engine::Options {
            config: config.to_path_buf(),
            wintun: self.wintun.clone(),
            tun_fd: None,
            log: Some(sink),
        })
        .map_err(|e| AppError::msg(format!("aura-engine: {e}")))?;
        self.embedded = Some(engine);
        Ok(std::process::id())
    }

    pub fn stop(&mut self) {
        if let Some(engine) = self.embedded.take() {
            engine.stop();
        }
        if let Some(mut child) = self.child.take() {
            // На macOS/Linux шлём SIGTERM дочернему aura-engine, чтобы он успел
            // убрать scutil DNS и маршруты в Cleanup::drop перед выходом.
            #[cfg(unix)]
            if self.engine == Engine::Aura {
                let pid = child.id() as libc::pid_t;
                unsafe {
                    libc::kill(pid, libc::SIGTERM);
                }
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
                while std::time::Instant::now() < deadline {
                    if matches!(child.try_wait(), Ok(Some(_))) {
                        return;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
            }
            let _ = child.kill();
            // Reap it so the TUN adapter handle is released before we return.
            let _ = child.wait();
        }
    }
}

enum Streams {
    Out(std::process::ChildStdout),
    Err(std::process::ChildStderr),
}

impl Drop for CoreSupervisor {
    fn drop(&mut self) {
        self.stop();
    }
}

/// The same file? Comparing paths outright is not enough: `current_exe()` and
/// the process table can report one directory in different case, or in the
/// short 8.3 form, and a strict compare would call our own core a stranger.
fn same_exe(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    if let (Ok(a), Ok(b)) = (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        if a == b {
            return true;
        }
    }
    cfg!(windows)
        && a.as_os_str().to_string_lossy().to_lowercase()
            == b.as_os_str().to_string_lossy().to_lowercase()
}

/// Просит ли документ виртуальный адаптер.
///
/// В режиме системного прокси ядро обходится без TUN, и чужой туннель — хоть
/// соседнего клиента на sing-box, хоть свой в тестах — ему не мешает: ждать
/// там нечего. Нечитаемый документ считаем требующим адаптера: лишняя доля
/// секунды дешевле старта, который упрётся в занятый адаптер.
#[cfg(any(windows, target_os = "macos"))]
fn wants_tun(config: &Path) -> bool {
    let Ok(text) = std::fs::read_to_string(config) else {
        return true;
    };
    let Ok(json) = serde_json::from_str::<serde_json::Value>(&text) else {
        return true;
    };
    match json["inbounds"].as_array() {
        Some(inbounds) => inbounds.iter().any(|inbound| inbound["type"] == "tun"),
        None => true,
    }
}

/// Есть ли сейчас в системе виртуальный адаптер, созданный sing-box.
///
/// Смотрим на описание, а не на имя интерфейса: `sing-tun` штампует им свой
/// wintun-адаптер, а имя (`tun0`) слишком общее — под ним может оказаться
/// чужой туннель, ждать которого нам незачем.
#[cfg(windows)]
fn tun_adapter_present() -> bool {
    use windows::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, ERROR_SUCCESS};
    use windows::Win32::NetworkManagement::IpHelper::{GetIfTable, MIB_IFTABLE};

    const MARKER: &str = "sing-tun";

    // Таблица интерфейсов, а не список адресов: адаптер в разгар сноса уже мог
    // потерять свой IP, но пока он есть у стека — новый его и встретит.
    // (`GetIfTable` к тому же обходится без фич Ndis и WinSock.)
    //
    // Буфер из u32: таблица выравнена по четыре байта, Vec<u8> такой гарантии
    // не даёт. Между замером и чтением список может вырасти — отсюда попытки.
    let mut size: u32 = 8 * 1024;
    let mut buffer: Vec<u32> = Vec::new();
    for _ in 0..4 {
        buffer.clear();
        buffer.resize(size.div_ceil(4).max(1) as usize, 0);
        let table = buffer.as_mut_ptr() as *mut MIB_IFTABLE;
        let code = unsafe { GetIfTable(Some(table), &mut size, false) };
        if code == ERROR_INSUFFICIENT_BUFFER.0 {
            // `size` теперь хранит нужный объём — пробуем ещё раз.
            continue;
        }
        if code != ERROR_SUCCESS.0 {
            // Таблица не прочитана — считаем, что мешать некому: задержать
            // старт из-за сбоя опроса хуже, чем один раз наткнуться на адаптер.
            return false;
        }

        let table = unsafe { &*table };
        let rows = table.table.as_ptr();
        for index in 0..table.dwNumEntries as usize {
            let row = unsafe { &*rows.add(index) };
            let len = (row.dwDescrLen as usize).min(row.bDescr.len());
            if String::from_utf8_lossy(&row.bDescr[..len])
                .to_lowercase()
                .contains(MARKER)
            {
                return true;
            }
        }
        return false;
    }
    false
}

/// Дождаться, пока адаптер прошлого ядра исчезнет. `false` — не дождались.
///
/// Windows сносит wintun-адаптер асинхронно, уже после того, как процесс
/// пожат: между `stop()` и следующим `start()` проходят миллисекунды, а снос
/// занимает секунды. Новое ядро в этот момент получает от драйвера «файл уже
/// существует», а на попытке подхватить существующий адаптер — «элемент не
/// найден», и умирает, хотя виноват только порядок событий.
#[cfg(windows)]
fn wait_for_tun_release() -> bool {
    if !tun_adapter_present() {
        return true;
    }
    let deadline = std::time::Instant::now() + ADAPTER_RELEASE_TIMEOUT;
    while std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(250));
        if !tun_adapter_present() {
            return true;
        }
    }
    false
}

/// Kill a core left behind by a crash, so its virtual adapter does not block a
/// fresh start. Only processes whose executable matches ours are touched.
///
/// The pid file survives a kill that did not take. It is the only record of
/// that process, and dropping it strands the core for good: nothing afterwards
/// knows what to look for, every connect fails on the cache-file lock the core
/// still holds, and the user is left killing it by hand.
pub fn kill_orphan(pid_file: &Path, expected_exe: &Path) {
    let Ok(text) = std::fs::read_to_string(pid_file) else {
        return;
    };
    let Ok(pid) = text.trim().parse::<u32>() else {
        let _ = std::fs::remove_file(pid_file);
        return;
    };

    use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System};
    let target = Pid::from_u32(pid);
    let look = |sys: &mut System| {
        sys.refresh_processes_specifics(
            ProcessesToUpdate::Some(&[target]),
            true,
            ProcessRefreshKind::nothing().with_exe(sysinfo::UpdateKind::Always),
        );
    };

    let mut sys = System::new();
    look(&mut sys);
    let alive = match sys.process(target) {
        Some(proc) if proc.exe().map(|p| same_exe(p, expected_exe)).unwrap_or(false) => {
            proc.kill();
            true
        }
        _ => false,
    };
    if !alive {
        let _ = std::fs::remove_file(pid_file);
        return;
    }

    // `kill` returns before the process is torn down, and the cache-file lock
    // goes with the teardown — a core started in the same breath would run
    // straight into it.
    for _ in 0..30 {
        std::thread::sleep(std::time::Duration::from_millis(100));
        let mut sys = System::new();
        look(&mut sys);
        if sys.process(target).is_none() {
            let _ = std::fs::remove_file(pid_file);
            return;
        }
    }
}

