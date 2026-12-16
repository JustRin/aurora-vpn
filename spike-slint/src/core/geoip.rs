//! Страна сервера по его адресу.
//!
//! Панели редко пишут страну в имя узла — там оказывается что-нибудь вроде
//! `vless-Me`, — а подпись «Нидерланды · VLESS · vless-Me» читается сразу.
//!
//! База — DB-IP IP-to-Country Lite: она свободна, обновляется помесячно и
//! знает не только код страны, но и её название на нужном языке, поэтому своей
//! таблицы названий держать не приходится. Скачивается один раз и лежит в
//! папке данных; наружу при этом не уходит ничего, кроме самой загрузки.
//!
//! Сперва здесь стоял `geoip.db` от SagerNet — он идёт с sing-box и умеет
//! читаться его же командой `geoip lookup`. Отказались: та база наследует
//! MaxMind GeoLite2 и для арендованных подсетей показывает страну владельца,
//! а не машины. Живой пример — сервер в Нидерландах на американской подсети:
//! SagerNet отвечал `us`, DB-IP отвечает `nl`, и прав второй.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock, Weak};
use std::time::Duration;

use chrono::Datelike;
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;

use crate::error::{AppError, Result};
use crate::state::AppState;

/// Кэш стран: адрес сервера → интернированная запись страны.
/// Тысячи адресов из FREE делят ~60 общих `Arc<Country>` вместо тысяч копий названий.
pub type CountryMap = HashMap<String, Arc<Country>>;

/// Файл базы в папке данных.
const DB_FILE: &str = "dbip-country.mmdb";
/// Документ хранилища: адрес → страна.
const CACHE: &str = "countries";
/// Таймаут скачивания базы (~8 МБ gzip).
const DB_TIMEOUT: Duration = Duration::from_secs(30);
/// Таймаут одного DNS/DoH-запроса при определении IP сервера.
const RESOLVE_TIMEOUT: Duration = Duration::from_secs(4);
/// Сколько адресов резолвим параллельно, чтобы пул FREE не тормозил на минутах
/// и не открывал сотни сокетов разом.
const RESOLVE_CONCURRENCY: usize = 16;

/// Одновременные стартовые и событийные вызовы не должны качать базу в один и
/// тот же `.part`-файл наперегонки.
static DB_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

/// Страна с названием на обоих языках интерфейса: перевод берётся из самой
/// базы, чтобы не заводить таблицу на две с половиной сотни стран.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Country {
    /// Двухбуквенный код в верхнем регистре: «NL».
    pub code: String,
    pub ru: String,
    pub en: String,
}

/// Повторно использовать один и тот же `Arc<Country>` для всех адресов одной страны.
pub fn intern_country(country: Country) -> Arc<Country> {
    static INTERN: OnceLock<std::sync::Mutex<Vec<Weak<Country>>>> = OnceLock::new();
    let mut table = INTERN
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let mut found: Option<Arc<Country>> = None;
    table.retain(|weak| match weak.upgrade() {
        Some(arc) => {
            if found.is_none() && *arc == country {
                found = Some(arc);
            }
            true
        }
        None => false,
    });
    if let Some(arc) = found {
        return arc;
    }
    let arc = Arc::new(country);
    table.push(Arc::downgrade(&arc));
    arc
}

/// Убрать из кэша стран адреса, которых больше нет ни у одного сервера,
/// сжать таблицу и сохранить обновлённый файл на диск.
pub fn prune_to_nodes(state: &AppState) -> Option<Arc<CountryMap>> {
    let valid: HashSet<String> = state
        .nodes
        .read()
        .iter()
        .map(|n| n.address.clone())
        .collect();
    let mut cache = state.countries.write();
    if cache.keys().all(|addr| valid.contains(addr)) {
        return None;
    }
    let mut kept: CountryMap = cache
        .iter()
        .filter(|(addr, _)| valid.contains(addr.as_str()))
        .map(|(addr, country)| (addr.clone(), Arc::clone(country)))
        .collect();
    kept.shrink_to_fit();
    let next = Arc::new(kept);
    *cache = next.clone();
    let _ = state.store.save_compact(CACHE, &*next);
    Some(next)
}

pub fn db_path(state: &AppState) -> PathBuf {
    state.paths.config_dir.join(DB_FILE)
}

/// Есть ли в списке серверы, чья страна ещё не известна.
pub fn has_unknown_nodes(state: &AppState) -> bool {
    let known = state.countries.read();
    state
        .nodes
        .read()
        .iter()
        .any(|node| !node.address.trim().is_empty() && !known.contains_key(&node.address))
}

/// Календарный месяц выпуска и предыдущий — без сдвига на 28 дней, который
/// 29–31 числа давал один и тот же месяц дважды.
fn candidate_months(now: chrono::DateTime<chrono::Utc>) -> [(i32, u32); 2] {
    let (year, month) = (now.year(), now.month());
    let prev = if month == 1 {
        (year - 1, 12)
    } else {
        (year, month - 1)
    };
    [(year, month), prev]
}

fn build_client(proxy: Option<&str>, timeout: Duration) -> Result<reqwest::Client> {
    match proxy {
        None => Ok(crate::net::direct_client()),
        Some(url) => Ok(crate::net::http_builder()
            .timeout(timeout)
            .no_proxy()
            .proxy(reqwest::Proxy::all(url)?)
            .user_agent("Aurora-VPN/0.1")
            .build()?),
    }
}

fn has_non_empty_file(path: &Path) -> bool {
    std::fs::metadata(path).map(|m| m.len() > 0).unwrap_or(false)
}

/// Скачать базу, если её ещё нет.
///
/// Файл именован месяцем выпуска; в первых числах свежего может ещё не быть,
/// поэтому при неудаче берётся прошлый. Повторных загрузок нет: страна у
/// адреса меняется примерно никогда, а мегабайты на старте ни к чему.
/// Если передан локальный прокси поднятого туннеля, сперва пробуем через него
/// (на случай, если DB-IP режет провайдер), а при сбое — напрямую.
pub async fn ensure_db_via(state: &AppState, proxy: Option<&str>) -> Result<PathBuf> {
    let path = db_path(state);
    if has_non_empty_file(&path) {
        return Ok(path);
    }

    let _guard = DB_LOCK.get_or_init(|| Mutex::new(())).lock().await;
    if has_non_empty_file(&path) {
        return Ok(path);
    }

    let months = candidate_months(chrono::Utc::now());
    let routes: Vec<Option<&str>> = match proxy {
        Some(p) => vec![Some(p), None],
        None => vec![None],
    };

    let mut last: Option<String> = None;
    for route in routes {
        let client = match build_client(route, DB_TIMEOUT) {
            Ok(client) => client,
            Err(err) => {
                last = Some(err.to_string());
                continue;
            }
        };
        for (year, month) in months {
            let url = format!(
                "https://download.db-ip.com/free/dbip-country-lite-{year:04}-{month:02}.mmdb.gz"
            );
            match fetch(&client, &url, &path).await {
                Ok(()) => return Ok(path),
                Err(err) => last = Some(err.to_string()),
            }
        }
    }
    Err(AppError::msg(format!(
        "не удалось скачать базу стран: {}",
        last.unwrap_or_default()
    )))
}

async fn fetch(client: &reqwest::Client, url: &str, path: &Path) -> Result<()> {
    let packed = client
        .get(url)
        .header(reqwest::header::USER_AGENT, "Aurora-VPN/0.1")
        .timeout(DB_TIMEOUT)
        .send()
        .await?
        .error_for_status()?
        .bytes()
        .await?;

    // Распаковка — работа для отдельного потока: восемь мегабайт gzip заметно
    // дольше, чем стоит держать чужую задачу рантайма. Потоково на диск без
    // промежуточного 30 МБ буфера в куче.
    let target = path.to_path_buf();
    tokio::task::spawn_blocking(move || -> Result<()> {
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent)?;
        }
        // Через временный файл с проверкой формата: оборванная или битая
        // загрузка не должна подменить готовую базу.
        let temp = target.with_extension("part");
        {
            let mut decoder = flate2::read::GzDecoder::new(&packed[..]);
            let mut out = std::io::BufWriter::new(std::fs::File::create(&temp)?);
            std::io::copy(&mut decoder, &mut out)?;
            std::io::Write::flush(&mut out)?;
        }
        drop(packed);
        let check = maxminddb::Reader::open_readfile(&temp);
        if let Err(err) = check {
            let _ = std::fs::remove_file(&temp);
            return Err(AppError::msg(format!("база стран повреждена: {err}")));
        }
        drop(check);
        // На Windows `rename` падает, если целевой файл уже существует.
        let _ = std::fs::remove_file(&target);
        std::fs::rename(&temp, &target)?;
        Ok(())
    })
    .await
    .map_err(|e| AppError::msg(format!("распаковка базы стран не удалась: {e}")))?
}

/// Убрать квадратные скобки вокруг IPv6-литерала и лишние пробелы.
fn clean_host(address: &str) -> &str {
    let trimmed = address.trim();
    trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed)
}

/// Развернуть IPv4-mapped IPv6 (`::ffff:1.2.3.4`) в обычный IPv4.
fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        IpAddr::V4(_) => ip,
    }
}

/// Является ли адрес публичным: исключаем FakeIP sing-box (`198.18.0.0/15`,
/// `fc00::/18`), локальные, приватные, CGNAT и документационные диапазоны.
fn is_public_ip(ip: IpAddr) -> bool {
    match normalize_ip(ip) {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            let is_cgnat = a == 100 && (64..=127).contains(&b);
            let is_fakeip = a == 198 && (b == 18 || b == 19);
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.is_unspecified()
                || v4.is_multicast()
                || is_cgnat
                || is_fakeip)
        }
        IpAddr::V6(v6) => {
            let seg = v6.segments();
            // fc00::/7 — ULA и FakeIP sing-box (fc00::/18).
            let is_ula_or_fakeip = (seg[0] & 0xfe00) == 0xfc00;
            // fe80::/10 — link-local unicast.
            let is_link_local = (seg[0] & 0xffc0) == 0xfe80;
            // 2001:db8::/32 — документационный диапазон.
            let is_doc = seg[0] == 0x2001 && seg[1] == 0x0db8;
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || is_ula_or_fakeip
                || is_link_local
                || is_doc)
        }
    }
}

#[derive(Deserialize)]
struct DohResponse {
    #[serde(rename = "Answer", default)]
    answer: Vec<DohAnswer>,
}

#[derive(Deserialize)]
struct DohAnswer {
    #[serde(rename = "type", default)]
    kind: u16,
    #[serde(default)]
    data: String,
}

fn parse_doh_ip(body: &str) -> Option<IpAddr> {
    let parsed: DohResponse = serde_json::from_str(body).ok()?;
    for entry in parsed.answer {
        // 1 = A, 28 = AAAA; CNAME и прочее пропускаем.
        if entry.kind != 1 && entry.kind != 28 {
            continue;
        }
        if let Ok(ip) = entry.data.trim().parse::<IpAddr>() {
            let ip = normalize_ip(ip);
            if is_public_ip(ip) {
                return Some(ip);
            }
        }
    }
    None
}

async fn query_doh_endpoint(
    client: &reqwest::Client,
    endpoint: &str,
    host: &str,
    rr_type: &str,
) -> Option<IpAddr> {
    let url = reqwest::Url::parse_with_params(endpoint, &[("name", host), ("type", rr_type)]).ok()?;
    let resp = client
        .get(url)
        .header(reqwest::header::USER_AGENT, "Aurora-VPN/0.1")
        .header(reqwest::header::ACCEPT, "application/dns-json")
        .timeout(RESOLVE_TIMEOUT)
        .send()
        .await
        .ok()?
        .error_for_status()
        .ok()?;
    let body = resp.text().await.ok()?;
    parse_doh_ip(&body)
}

/// Запасной резолв через DoH JSON на случай, когда системный DNS вернул FakeIP
/// (`198.18.x.x` / `fc00::x` при активном TUN) или оказался недоступен.
async fn resolve_doh(clients: &[reqwest::Client], host: &str) -> Option<IpAddr> {
    const ENDPOINTS: [&str; 2] = [
        "https://cloudflare-dns.com/dns-query",
        "https://dns.google/resolve",
    ];
    for rr_type in ["A", "AAAA"] {
        for client in clients {
            for endpoint in ENDPOINTS {
                if let Some(ip) = query_doh_endpoint(client, endpoint, host, rr_type).await {
                    return Some(ip);
                }
            }
        }
    }
    None
}

/// Адрес узла в публичный IP: литерал берётся как есть, имя резолвится системой,
/// а если активен FakeIP или системный DNS не ответил — через DoH.
async fn resolve(address: &str, doh_clients: &[reqwest::Client]) -> Option<IpAddr> {
    let host = clean_host(address);
    if host.is_empty() {
        return None;
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        let ip = normalize_ip(ip);
        return is_public_ip(ip).then_some(ip);
    }
    if let Ok(Ok(addrs)) =
        tokio::time::timeout(RESOLVE_TIMEOUT, tokio::net::lookup_host((host, 0))).await
    {
        for addr in addrs {
            let ip = normalize_ip(addr.ip());
            if is_public_ip(ip) {
                return Some(ip);
            }
        }
    }
    resolve_doh(doh_clients, host).await
}

/// Возвращаем новый снимок только если нашли хотя бы одну новую страну.
pub async fn resolve_nodes_via(
    state: &AppState,
    proxy: Option<&str>,
) -> Result<Option<Arc<CountryMap>>> {
    let unknown: HashSet<String> = {
        let known = state.countries.read();
        let nodes = state.nodes.read();
        nodes.iter()
            .map(|node| &node.address)
            .filter(|addr| !addr.trim().is_empty() && !known.contains_key(*addr))
            .cloned()
            .collect()
    };
    if unknown.is_empty() {
        return Ok(None);
    }

    let db = ensure_db_via(state, proxy).await?;
    let mut doh_clients: Vec<reqwest::Client> = Vec::new();
    if let Some(p) = proxy {
        if let Ok(client) = build_client(Some(p), RESOLVE_TIMEOUT) {
            doh_clients.push(client);
        }
    }
    if let Ok(client) = build_client(None, RESOLVE_TIMEOUT) {
        doh_clients.push(client);
    }
    let doh_clients = Arc::new(doh_clients);
    // Ограничиваем число самих задач, включая ожидающие своей очереди.
    let mut tasks = tokio::task::JoinSet::new();
    let mut resolved = Vec::new();
    let mut addresses = unknown.into_iter();
    loop {
        while tasks.len() < RESOLVE_CONCURRENCY {
            let Some(address) = addresses.next() else { break };
            let clients = doh_clients.clone();
            tasks.spawn(async move {
                let ip = resolve(&address, &clients).await?;
                Some((address, ip))
            });
        }
        let Some(result) = tasks.join_next().await else { break };
        if let Ok(Some(pair)) = result {
            resolved.push(pair);
        }
    }
    if resolved.is_empty() {
        return Ok(None);
    }

    let found = tokio::task::spawn_blocking(move || lookup_all(&db, &resolved))
        .await
        .unwrap_or_default();
    if found.is_empty() {
        return Ok(None);
    }
    // Пока шёл DNS, другая подписка тоже могла дополнить кэш.
    let mut cache = state.countries.write();
    if found.keys().all(|addr| cache.contains_key(addr)) {
        return Ok(None);
    }
    Arc::make_mut(&mut cache).extend(found);
    let _ = state.store.save_compact(CACHE, &*cache);
    Ok(Some(cache.clone()))
}

/// Разобрать базу один раз на всю пачку адресов через отображение файла (mmap),
/// не вычитывая 25–30 МБ базы в приватную кучу процесса.
fn lookup_all(db: &Path, addresses: &[(String, IpAddr)]) -> CountryMap {
    // SAFETY: Обновление заменяет готовую базу через rename. Уже открытый
    // файл не перезаписывается и не обрезается до завершения чтения.
    let reader = match unsafe { maxminddb::Reader::open_mmap(db) } {
        Ok(reader) => reader,
        Err(_) => {
            // Повреждённый файл на диске не должен навсегда блокировать загрузку.
            let _ = std::fs::remove_file(db);
            return HashMap::new();
        }
    };
    let mut out = HashMap::with_capacity(addresses.len());
    for (address, ip) in addresses {
        let Ok(Some(record)) = reader
            .lookup(*ip)
            .and_then(|result| result.decode::<maxminddb::geoip2::Country>())
        else {
            continue;
        };
        let country = record.country;
        let Some(iso) = country.iso_code else {
            continue;
        };
        let entry = intern_country(Country {
            ru: country.names.russian.unwrap_or_default().to_owned(),
            en: country.names.english.unwrap_or_default().to_owned(),
            code: iso.to_uppercase(),
        });
        out.insert(address.clone(), entry);
    }
    out
}

/// Убрать то, что осталось от прежней базы SagerNet. Файлы наши, лежат в нашей
/// же папке данных и после смены источника не значат ничего — а четыре
/// мегабайта занимают.
pub fn drop_legacy(state: &AppState) {
    let dir = &state.paths.config_dir;
    for stale in ["geoip.db", "geoip.json"] {
        let _ = std::fs::remove_file(dir.join(stale));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    #[test]
    fn candidate_months_handles_january_and_month_end() {
        let jan = chrono::Utc.with_ymd_and_hms(2026, 1, 2, 0, 0, 0).unwrap();
        assert_eq!(candidate_months(jan), [(2026, 1), (2025, 12)]);

        let mar_end = chrono::Utc.with_ymd_and_hms(2026, 3, 31, 0, 0, 0).unwrap();
        assert_eq!(candidate_months(mar_end), [(2026, 3), (2026, 2)]);

        let dec = chrono::Utc.with_ymd_and_hms(2026, 12, 3, 0, 0, 0).unwrap();
        assert_eq!(candidate_months(dec), [(2026, 12), (2026, 11)]);
    }

    #[test]
    fn public_ip_filters_fakeip_and_private_ranges() {
        assert!(!is_public_ip("198.18.0.1".parse().unwrap()));
        assert!(!is_public_ip("198.19.255.254".parse().unwrap()));
        assert!(!is_public_ip("fc00::1".parse().unwrap()));
        assert!(!is_public_ip("fd12:3456::1".parse().unwrap()));
        assert!(!is_public_ip("127.0.0.1".parse().unwrap()));
        assert!(!is_public_ip("10.0.0.1".parse().unwrap()));
        assert!(!is_public_ip("192.168.1.1".parse().unwrap()));
        assert!(!is_public_ip("100.64.0.1".parse().unwrap()));
        assert!(!is_public_ip("::ffff:198.18.0.5".parse().unwrap()));

        assert!(is_public_ip("1.1.1.1".parse().unwrap()));
        assert!(is_public_ip("95.164.10.20".parse().unwrap()));
        assert!(is_public_ip("2606:4700:4700::1111".parse().unwrap()));
        assert!(is_public_ip("::ffff:1.1.1.1".parse().unwrap()));
    }

    #[test]
    fn doh_parser_skips_cname_and_fakeip_records() {
        let body = r#"{
            "Status": 0,
            "Answer": [
                {"name": "a.example.", "type": 5, "data": "b.example."},
                {"name": "b.example.", "type": 1, "data": "198.18.0.4"},
                {"name": "b.example.", "type": 1, "data": "95.164.10.20"}
            ]
        }"#;
        assert_eq!(parse_doh_ip(body), Some("95.164.10.20".parse().unwrap()));
    }

    #[test]
    fn clean_host_unwraps_ipv6_brackets() {
        assert_eq!(clean_host(" [2001:4860:4860::8888] "), "2001:4860:4860::8888");
        assert_eq!(clean_host("nl.example.net"), "nl.example.net");
    }
}
