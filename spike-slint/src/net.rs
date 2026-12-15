//! One place to construct HTTP clients, because the TLS story differs per
//! platform. Desktop uses reqwest's default backend (rustls with the platform
//! certificate verifier). Android cannot: the platform verifier needs a Java
//! companion class plus an initialized android context, neither of which the
//! Tauri runtime provides — so the client carries its own webpki root store
//! over the `ring` provider instead.

use std::sync::OnceLock;
use std::time::Duration;

/// Shared default HTTP client (reuses one TLS/root-store context and pool).
pub fn http_client() -> reqwest::Client {
    static CLIENT: OnceLock<reqwest::Client> = OnceLock::new();
    CLIENT
        .get_or_init(|| {
            http_builder()
                .pool_max_idle_per_host(4)
                .pool_idle_timeout(Duration::from_secs(30))
                .build()
                .expect("HTTP-клиент не собрался — это ошибка сборки, а не окружения")
        })
        .clone()
}

/// Shared direct (no-proxy) HTTP client for subscriptions, FREE lists, GeoIP,
/// rule-sets and loopback Clash API. Callers pass per-request `.timeout(...)`
/// and headers instead of building a fresh TLS stack every time.
pub fn direct_client() -> reqwest::Client {
    static DIRECT: OnceLock<reqwest::Client> = OnceLock::new();
    DIRECT
        .get_or_init(|| {
            http_builder()
                .no_proxy()
                .connect_timeout(Duration::from_secs(8))
                .pool_max_idle_per_host(4)
                .pool_idle_timeout(Duration::from_secs(30))
                .build()
                .expect("прямой HTTP-клиент не собрался — это ошибка сборки")
        })
        .clone()
}

// Движок тянет rustls с ring, reqwest — с aws-lc-rs. С двумя провайдерами rustls не
// может выбрать сам и паникует там, где полагается на выбор по умолчанию.
#[cfg(test)]
mod tests {
    #[test]
    fn the_client_builds_next_to_the_engines_tls_provider() {
        let _ = super::http_client();
    }
}

#[cfg(not(target_os = "android"))]
pub fn http_builder() -> reqwest::ClientBuilder {
    reqwest::Client::builder()
}

#[cfg(target_os = "android")]
pub fn http_builder() -> reqwest::ClientBuilder {
    use std::sync::Arc;

    let roots = rustls::RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.into(),
    };
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("ring поддерживает все протоколы по умолчанию")
    .with_root_certificates(roots)
    .with_no_client_auth();

    reqwest::Client::builder().use_preconfigured_tls(config)
}
