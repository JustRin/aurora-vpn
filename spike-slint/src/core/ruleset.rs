//! Geo rule-set files, fetched and cached by us rather than by the core.
//!
//! sing-box treats a `type: remote` rule-set as a hard start-up dependency: if
//! the download fails, the whole service refuses to start. On a network where
//! GitHub is unreachable — precisely the network this app exists to escape —
//! enabling "block ads" or "bypass RU" would therefore make the tunnel
//! unstartable. So the files are downloaded here, cached on disk, and handed to
//! the core as local paths; a set we cannot obtain is dropped from the config
//! with a warning instead of taking the tunnel down with it.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

const GEOSITE: &str = "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set";
const GEOIP: &str = "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set";

/// Refresh cadence. Geo data moves slowly; a week-old copy is fine and beats
/// blocking every connect on a network round-trip.
const MAX_AGE: Duration = Duration::from_secs(7 * 24 * 60 * 60);
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(20);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Spec {
    pub tag: String,
    pub url: String,
}

pub fn spec(tag: &str) -> Option<Spec> {
    let url = match tag {
        "geosite-ads" => format!("{GEOSITE}/geosite-category-ads-all.srs"),
        "geosite-ru" => format!("{GEOSITE}/geosite-category-ru.srs"),
        "geosite-cn" => format!("{GEOSITE}/geosite-cn.srs"),
        "geoip-ru" => format!("{GEOIP}/geoip-ru.srs"),
        "geoip-cn" => format!("{GEOIP}/geoip-cn.srs"),
        _ => return None,
    };
    Some(Spec {
        tag: tag.to_string(),
        url,
    })
}

pub fn path_for(dir: &Path, tag: &str) -> PathBuf {
    dir.join(format!("{tag}.srs"))
}

pub fn is_fresh(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() || meta.len() == 0 {
        return false;
    }
    meta.modified()
        .ok()
        .and_then(|t| SystemTime::now().duration_since(t).ok())
        .map(|age| age < MAX_AGE)
        .unwrap_or(false)
}

pub fn cached(path: &Path) -> bool {
    std::fs::metadata(path).is_ok_and(|m| m.is_file() && m.len() > 0)
}

pub struct Outcome {
    /// Tags the core may reference; everything else must be omitted.
    pub available: HashSet<String>,
    /// Human-readable reasons for the sets that could not be obtained.
    pub failures: Vec<String>,
}

/// Make sure every requested set exists on disk, downloading what is missing.
///
/// A stale copy is preferred over no copy: out-of-date geo data still routes
/// correctly for the overwhelming majority of addresses, whereas a missing set
/// silently disables the user's rule.
pub async fn ensure(specs: &[Spec], dir: &Path) -> Outcome {
    ensure_via(specs, dir, None).await
}

/// [`ensure`], optionally through an HTTP proxy — the tunnel's own mixed port,
/// for a second try once it is up: GitHub is exactly the kind of host that is
/// unreachable directly and fine through the tunnel.
pub async fn ensure_via(specs: &[Spec], dir: &Path, proxy: Option<&str>) -> Outcome {
    let mut available = HashSet::new();
    let mut failures = Vec::new();

    // Подключение использует и старую копию. Недельное обновление идёт
    // через уже работающий туннель, без ожидания GitHub перед каждым стартом.
    let mut pending = Vec::new();
    for spec in specs {
        let path = path_for(dir, &spec.tag);
        let usable = if proxy.is_none() { cached(&path) } else { is_fresh(&path) };
        if usable {
            available.insert(spec.tag.clone());
        } else {
            pending.push((spec, path));
        }
    }
    if pending.is_empty() {
        return Outcome { available, failures };
    }
    if let Err(e) = std::fs::create_dir_all(dir) {
        failures.push(format!("не удалось создать папку для гео-наборов: {e}"));
        return Outcome { available, failures };
    }

    // Without an explicit proxy the tunnel is not up yet, and a half-configured
    // system proxy would deadlock this fetch.
    let client = match proxy {
        None => Some(crate::net::direct_client()),
        Some(url) => match reqwest::Proxy::all(url) {
            Ok(proxy) => crate::net::http_builder()
                .timeout(DOWNLOAD_TIMEOUT)
                .no_proxy()
                .proxy(proxy)
                .user_agent("Aurora-VPN/0.1")
                .build()
                .ok(),
            Err(_) => Some(crate::net::direct_client()),
        },
    };

    // Всего до пяти наборов. При первой установке таймауты источников
    // не должны складываться по числу включённых фильтров.
    let mut downloads = tokio::task::JoinSet::new();
    for (spec, path) in pending {
        let spec = spec.clone();
        let client = client.clone();
        downloads.spawn(async move {
            let result = match client {
                Some(client) => download_any(&client, &spec.url, &path).await,
                None => Err("HTTP-клиент недоступен".to_string()),
            };
            (spec, path, result)
        });
    }
    while let Some(result) = downloads.join_next().await {
        let (spec, path, downloaded) = match result {
            Ok(result) => result,
            Err(error) => {
                failures.push(error.to_string());
                continue;
            }
        };
        match downloaded {
            Ok(()) => {
                available.insert(spec.tag.clone());
            }
            Err(reason) if cached(&path) => {
                // Stale but usable.
                available.insert(spec.tag.clone());
                failures.push(format!(
                    "{}: обновить не удалось ({reason}), используется сохранённая копия",
                    spec.tag
                ));
            }
            Err(reason) => failures.push(format!("{}: {reason}", spec.tag)),
        }
    }

    Outcome { available, failures }
}

/// The upstream address first, then its jsDelivr mirror: raw.githubusercontent.com
/// is throttled or blocked on many networks where the CDN still answers.
async fn download_any(client: &reqwest::Client, url: &str, path: &Path) -> Result<(), String> {
    let mut errors = Vec::new();
    for url in std::iter::once(url.to_string()).chain(mirror(url)) {
        match download(client, &url, path).await {
            Ok(()) => return Ok(()),
            Err(e) => errors.push(e),
        }
    }
    Err(errors.join("; "))
}

/// `raw.githubusercontent.com/{owner}/{repo}/{branch}/{file}` →
/// `cdn.jsdelivr.net/gh/{owner}/{repo}@{branch}/{file}`.
fn mirror(url: &str) -> Option<String> {
    let rest = url.strip_prefix("https://raw.githubusercontent.com/")?;
    let mut parts = rest.splitn(4, '/');
    let (owner, repo, branch, file) = (parts.next()?, parts.next()?, parts.next()?, parts.next()?);
    Some(format!("https://cdn.jsdelivr.net/gh/{owner}/{repo}@{branch}/{file}"))
}

async fn download(client: &reqwest::Client, url: &str, path: &Path) -> Result<(), String> {
    let response = client
        .get(url)
        .header(reqwest::header::USER_AGENT, "Aurora-VPN/0.1")
        .timeout(DOWNLOAD_TIMEOUT)
        .send()
        .await
        .map_err(|e| e.to_string())?
        .error_for_status()
        .map_err(|e| e.to_string())?;
    let bytes = response.bytes().await.map_err(|e| e.to_string())?;
    if bytes.is_empty() {
        return Err("сервер вернул пустой файл".into());
    }

    // Write via a temporary file: a partially written .srs would be accepted as
    // "present" on the next run and then rejected by the core.
    // Обновление от предыдущего сеанса может ещё завершаться при переподключении.
    let tmp = path.with_extension(format!("{}.part", uuid::Uuid::new_v4()));
    if let Err(e) = std::fs::write(&tmp, &bytes).and_then(|_| std::fs::rename(&tmp, path)) {
        let _ = std::fs::remove_file(tmp);
        return Err(e.to_string());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_tags_resolve_to_upstream_urls() {
        assert!(spec("geosite-ru").unwrap().url.ends_with("geosite-category-ru.srs"));
        assert!(spec("geoip-cn").unwrap().url.ends_with("geoip-cn.srs"));
        assert!(spec("nonsense").is_none());
    }

    #[test]
    fn github_files_have_a_cdn_mirror() {
        let url = spec("geosite-ads").unwrap().url;
        assert_eq!(
            mirror(&url).as_deref(),
            Some("https://cdn.jsdelivr.net/gh/SagerNet/sing-geosite@rule-set/geosite-category-ads-all.srs")
        );
        assert_eq!(mirror("http://192.0.2.1/never.srs"), None);
    }

    #[tokio::test]
    async fn an_unreachable_source_degrades_instead_of_failing_hard() {
        let dir = std::env::temp_dir().join("aurora-ruleset-offline");
        let _ = std::fs::remove_dir_all(&dir);

        let specs = vec![Spec {
            tag: "geosite-ads".into(),
            // Reserved TEST-NET address: guaranteed not to answer.
            url: "http://192.0.2.1/never.srs".into(),
        }];
        let outcome = ensure(&specs, &dir).await;

        assert!(outcome.available.is_empty(), "nothing should be usable");
        assert_eq!(outcome.failures.len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn stale_cache_starts_offline_but_is_marked_for_refresh() {
        let dir = std::env::temp_dir().join(format!("aurora-ruleset-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let spec = Spec { tag: "geoip-ru".into(), url: "invalid:offline".into() };
        let path = path_for(&dir, &spec.tag);
        let file = std::fs::File::create(&path).unwrap();
        assert!(!cached(&path));
        file.set_len(10).unwrap();
        file.set_modified(SystemTime::now() - MAX_AGE - Duration::from_secs(5)).unwrap();
        drop(file);
        let outcome = ensure(std::slice::from_ref(&spec), &dir).await;
        assert!(outcome.available.contains(&spec.tag));
        assert!(outcome.failures.is_empty());
        assert!(!is_fresh(&path));
        let refresh = ensure_via(&[spec], &dir, Some("http://127.0.0.1:1")).await;
        assert!(refresh.available.contains("geoip-ru"));
        assert_eq!(refresh.failures.len(), 1);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn a_cached_copy_is_reused_without_touching_the_network() {
        let dir = std::env::temp_dir().join("aurora-ruleset-cached");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(path_for(&dir, "geosite-ru"), b"cached").unwrap();

        let specs = vec![Spec {
            tag: "geosite-ru".into(),
            url: "http://192.0.2.1/never.srs".into(),
        }];
        let outcome = ensure(&specs, &dir).await;

        // Fresh on disk, so the dead URL is never contacted.
        assert!(outcome.available.contains("geosite-ru"));
        assert!(outcome.failures.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
