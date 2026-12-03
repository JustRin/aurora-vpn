//! Прямой JNI-мост между Kotlin `AuroraVpnService` (`AuraNative`) и встроенным
//! `aura-engine`. Позволяет поднимать и останавливать туннель на Android даже
//! без запущенного UI/Tauri (из виджетов, плитки быстрых настроек и при
//! `START_STICKY` перезапуске сервиса).

use std::fs::OpenOptions;
use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;

use jni::objects::{JClass, JObject, JString, JValue};
use jni::sys::{jboolean, jint, jlong, jlongArray, jstring};
use jni::JNIEnv;
use parking_lot::Mutex;

static AURA_SERVICE: Mutex<Option<aura_engine::Engine>> = Mutex::new(None);

fn to_jstring(env: &mut JNIEnv, text: &str) -> jstring {
    env.new_string(text)
        .map(|s| s.into_raw())
        .unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "system" fn Java_com_aurora_vpn_AuraNative_start<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    config_path: JString<'local>,
    tun_fd: jint,
    log_path: JString<'local>,
    service: JObject<'local>,
) -> jstring {
    let config: String = match env.get_string(&config_path) {
        Ok(s) => s.into(),
        Err(e) => return to_jstring(&mut env, &format!("config_path: {e}")),
    };
    let log_file_path: String = env
        .get_string(&log_path)
        .map(Into::into)
        .unwrap_or_default();

    // Прежний экземпляр (если был) останавливаем до установки нового протектора.
    if let Some(old) = AURA_SERVICE.lock().take() {
        old.stop();
    }

    let vm = match env.get_java_vm() {
        Ok(vm) => vm,
        Err(e) => return to_jstring(&mut env, &format!("JavaVM: {e}")),
    };
    let service_ref = match env.new_global_ref(&service) {
        Ok(r) => r,
        Err(e) => return to_jstring(&mut env, &format!("GlobalRef: {e}")),
    };

    // Прямой вызов `VpnService.protect(fd)` через JNI: быстрее IPC-плагина Tauri
    // и работает без запущенного WebView/Tauri (виджеты, плитка, START_STICKY).
    aura_engine::set_socket_protector(Some(Arc::new(move |fd| {
        let mut guard = vm
            .attach_current_thread()
            .map_err(|e| std::io::Error::other(format!("JNI attach: {e}")))?;
        let ok = guard
            .call_method(&service_ref, "protect", "(I)Z", &[JValue::Int(fd)])
            .and_then(|v| v.z())
            .map_err(|e| std::io::Error::other(format!("VpnService.protect: {e}")))?;
        if ok {
            Ok(())
        } else {
            Err(std::io::Error::other(
                "VpnService.protect отказал — дозвон ушёл бы в собственный туннель",
            ))
        }
    })));

    let file_writer = if !log_file_path.is_empty() {
        OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log_file_path)
            .ok()
            .map(|f| Arc::new(Mutex::new(f)))
    } else {
        None
    };

    let log_sink = file_writer.clone().map(|writer| {
        aura_engine::log_sink(move |level, text| {
            let mut f = writer.lock();
            let _ = writeln!(f, "{} {text}", level.to_ascii_uppercase());
            let _ = f.flush();
        })
    });

    let opts = aura_engine::Options {
        config: PathBuf::from(config),
        wintun: None,
        tun_fd: Some(tun_fd),
        log: log_sink,
    };

    match aura_engine::start(opts) {
        Ok(engine) => {
            *AURA_SERVICE.lock() = Some(engine);
            std::ptr::null_mut()
        }
        Err(err) => {
            aura_engine::set_socket_protector(None);
            if let Some(writer) = file_writer {
                let mut f = writer.lock();
                let _ = writeln!(f, "FATAL start: {err}");
                let _ = f.flush();
            }
            to_jstring(&mut env, &err)
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_com_aurora_vpn_AuraNative_stop<'local>(
    _env: JNIEnv<'local>,
    _class: JClass<'local>,
) {
    if let Some(engine) = AURA_SERVICE.lock().take() {
        engine.stop();
    }
    aura_engine::set_socket_protector(None);
}

#[no_mangle]
pub extern "system" fn Java_com_aurora_vpn_AuraNative_isAlive<'local>(
    _env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> jboolean {
    let alive = AURA_SERVICE
        .lock()
        .as_ref()
        .is_some_and(|e| e.is_alive());
    u8::from(alive)
}

#[no_mangle]
pub extern "system" fn Java_com_aurora_vpn_AuraNative_version<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> jstring {
    to_jstring(&mut env, aura_engine::VERSION_LINE)
}

#[no_mangle]
pub extern "system" fn Java_com_aurora_vpn_AuraNative_notifyNetworkChange<'local>(
    _env: JNIEnv<'local>,
    _class: JClass<'local>,
) {
    aura_engine::notify_network_change();
}

#[no_mangle]
#[allow(unused_mut)]
pub extern "system" fn Java_com_aurora_vpn_AuraNative_stats<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> jlongArray {
    let (up, down, conns) = aura_engine::stats_snapshot();
    let Ok(arr) = env.new_long_array(3) else {
        return std::ptr::null_mut();
    };
    let values: [jlong; 3] = [up as jlong, down as jlong, conns as jlong];
    let _ = env.set_long_array_region(&arr, 0, &values);
    arr.into_raw()
}
