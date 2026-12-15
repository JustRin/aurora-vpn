//! Enumerates running applications so the split-tunnelling picker can offer real
//! choices instead of asking the user to type executable names from memory.

#[cfg(not(target_os = "android"))]
use std::collections::HashMap;

use serde::Serialize;
#[cfg(not(target_os = "android"))]
use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

/// Память в байтах. Без дочернего процесса измеряем само приложение.
pub struct Memory {
    pub private: Option<u64>,
    pub working_set: u64,
}

#[cfg(windows)]
pub fn memory(child: Option<&std::process::Child>) -> Option<Memory> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::System::ProcessStatus::{
        K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS, PROCESS_MEMORY_COUNTERS_EX2,
    };
    use windows_sys::Win32::System::Threading::GetCurrentProcess;

    // У процесса уже есть открытый дескриптор. Оба счётчика получаем за
    // один вызов, без снимка всех процессов системы и поиска по имени.
    unsafe {
        let handle = child.map_or_else(|| GetCurrentProcess(), |c| c.as_raw_handle());
        let mut counters: PROCESS_MEMORY_COUNTERS_EX2 = std::mem::zeroed();
        counters.cb = std::mem::size_of_val(&counters) as u32;
        let ptr = &mut counters as *mut _ as *mut PROCESS_MEMORY_COUNTERS;
        if K32GetProcessMemoryInfo(handle, ptr, counters.cb) == 0 {
            return None;
        }
        Some(Memory {
            private: Some(counters.PrivateWorkingSetSize as u64),
            working_set: counters.WorkingSetSize as u64,
        })
    }
}

/// Return freed heap and clean working-set pages to Windows after large drops
/// (deleting FREE pool, stopping Aura, hiding the window to tray).
#[cfg(windows)]
pub fn trim_memory() {
    use windows::Win32::System::Memory::{GetProcessHeap, HeapCompact, HEAP_FLAGS};
    use windows_sys::Win32::System::ProcessStatus::K32EmptyWorkingSet;
    use windows_sys::Win32::System::Threading::GetCurrentProcess;

    unsafe {
        if let Ok(heap) = GetProcessHeap() {
            let _ = HeapCompact(heap, HEAP_FLAGS(0));
        }
        let _ = K32EmptyWorkingSet(GetCurrentProcess());
    }
}

#[cfg(not(windows))]
pub fn trim_memory() {}

#[cfg(not(windows))]
pub fn memory(child: Option<&std::process::Child>) -> Option<Memory> {
    let pid = sysinfo::Pid::from_u32(child.map_or_else(std::process::id, std::process::Child::id));
    let mut system = System::new();
    system.refresh_processes_specifics(
        ProcessesToUpdate::Some(&[pid]),
        true,
        ProcessRefreshKind::nothing().with_memory(),
    );
    Some(Memory { private: None, working_set: system.process(pid)?.memory() })
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RunningApp {
    /// Executable file name, which is what sing-box matches on.
    pub name: String,
    pub path: String,
    /// How many live processes share this executable (Chrome-style multi-process
    /// apps would otherwise fill the list with duplicates).
    pub instances: usize,
    pub system: bool,
}

/// Heuristic: binaries living under the Windows directory are OS plumbing rather
/// than something a user would knowingly route.
#[cfg(not(target_os = "android"))]
fn looks_like_system(path: &str) -> bool {
    let lower = path.to_lowercase();
    lower.starts_with("c:\\windows\\")
        || lower.starts_with("/usr/lib")
        || lower.starts_with("/system/")
}

// On Android the split-tunnel picker asks the Kotlin side for installed
// packages instead (`commands::list_running_apps`) — only the payload struct
// above is shared.

#[cfg(not(target_os = "android"))]
pub fn running_apps(include_system: bool) -> Vec<RunningApp> {
    let mut sys = System::new();
    sys.refresh_processes_specifics(
        ProcessesToUpdate::All,
        true,
        ProcessRefreshKind::nothing().with_exe(UpdateKind::Always),
    );

    let mut merged: HashMap<String, RunningApp> = HashMap::new();

    for process in sys.processes().values() {
        let Some(exe) = process.exe() else { continue };
        let path = exe.to_string_lossy().to_string();
        if path.is_empty() {
            continue;
        }
        let name = exe
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        if name.is_empty() {
            continue;
        }

        let system = looks_like_system(&path);
        if system && !include_system {
            continue;
        }

        merged
            .entry(path.to_lowercase())
            .and_modify(|a| a.instances += 1)
            .or_insert(RunningApp {
                name,
                path,
                instances: 1,
                system,
            });
    }

    let mut apps: Vec<RunningApp> = merged.into_values().collect();
    apps.sort_by(|a, b| {
        a.name
            .to_lowercase()
            .cmp(&b.name.to_lowercase())
            .then(a.path.cmp(&b.path))
    });
    apps
}

#[cfg(all(test, windows))]
#[test]
fn current_process_reports_both_working_sets() {
    let sample = memory(None).expect("GetProcessMemoryInfo");
    let private = sample.private.unwrap();
    assert!(private > 0 && private <= sample.working_set);
}
