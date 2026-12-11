fn main() {
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") {
        // UserNotifications is available starting with macOS 10.14.
        println!("cargo:rustc-link-arg=-Wl,-weak_framework,UserNotifications");
    }
    // Needed at runtime to locate the sidecar during `tauri dev`, where the core
    // still carries its target-triple suffix.
    println!(
        "cargo:rustc-env=TARGET_TRIPLE={}",
        std::env::var("TARGET").unwrap_or_default()
    );
    tauri_build::build()
}
