//! FREE: один пул публичных серверов, собранный из открытых списков.
//!
//! Серверы чужие и бесплатные — их выкладывают репозитории
//! igareck/vpn-configs-for-russia и Hidashimora/free-vpn-anti-rkn, и живут они
//! часами: одни умирают, другие появляются. Поэтому пул — это подписка особого
//! рода: вместо одного адреса у неё три десятка списков, и обновляется она не
//! по общему расписанию подписок, а ровно в начале каждого часа.
//!
//! Отказаться можно в любой момент — пул удаляется как обычная подписка и
//! уносит свои серверы с собой.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Local, TimeZone, Timelike};
use tokio::sync::Semaphore;

use crate::error::{AppError, Result};
use crate::link::{self, ParseReport};
use crate::model::ServerNode;

/// Сколько списков скачивать одновременно: ограничиваем пик памяти и
/// фрагментацию кучи вместо 34 одновременных HTTP-ответов и разборов.
const FETCH_CONCURRENCY: usize = 6;

/// Имя пула в списке — одинаковое на всех языках, как и у WARP.
pub const NAME: &str = "FREE";

/// Адрес подписки пула — главный из источников. Подписка с ним никогда не
/// скачивается: признак пула — флаг `free`, а списки перечислены в [`SOURCES`].
pub const SOURCE: &str = "https://github.com/igareck/vpn-configs-for-russia";

/// Один репозиторий со списками.
struct Source {
    /// Как подписывать список в ошибках.
    label: &'static str,
    /// Те же файлы на разных хостах. GitHub первый — обновляется раньше всех;
    /// остальные — для сетей, где его притормаживают.
    mirrors: &'static [&'static str],
    lists: &'static [&'static str],
}

/// Все источники пула. Порядок значим: из повторов остаётся экземпляр из
/// источника, что стоит выше, и в этом же порядке узлы ложатся в список, а
/// балансировщик их обходит.
const SOURCES: [Source; 2] = [
    Source {
        label: "igareck",
        mirrors: &[
            "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main",
            "https://gitlab.com/igareck/vpn-configs-for-russia/-/raw/main",
            "https://raw.githack.com/igareck/vpn-configs-for-russia/main",
        ],
        // Все списки репозитория, в которых лежат ссылки на прокси. Мосты TOR
        // там же есть, но это не серверы.
        lists: &[
            "BLACK_VLESS_RUS.txt",
            "BLACK_VLESS_RUS_mobile.txt",
            "BLACK_SS%2BAll_RUS.txt",
            "BLACK_SS_WEAK_DPI_RUS.txt",
            "Vless-Reality-White-Lists-Rus-Mobile.txt",
            "WHITE-CIDR-RU-all.txt",
            "WHITE-CIDR-RU-checked.txt",
            "WHITE-SNI-RU-all.txt",
        ],
    },
    // Укороченные (до 300 строк) выборки из 26 списков AvenCores/goida-vpn-configs,
    // пересобираются раз в минуту. Списки 27–34 там же — выборки из igareck,
    // которого пул и так берёт целиком, а N.2 — полные списки на тысячи строк.
    // Первым — 26.1 «Обход SNI/CIDR»: единственный, собранный под РФ;
    // остальные сборщики общемировые.
    Source {
        label: "Hidashimora",
        mirrors: &[
            "https://raw.githubusercontent.com/Hidashimora/free-vpn-anti-rkn/main/configs",
            "https://hidashimora.github.io/free-vpn-anti-rkn/configs",
            "https://raw.githack.com/Hidashimora/free-vpn-anti-rkn/main/configs",
        ],
        lists: &[
            "26.1.txt", "1.1.txt", "2.1.txt", "3.1.txt", "4.1.txt", "5.1.txt", "6.1.txt",
            "7.1.txt", "8.1.txt", "9.1.txt", "10.1.txt", "11.1.txt", "12.1.txt", "13.1.txt",
            "14.1.txt", "15.1.txt", "16.1.txt", "17.1.txt", "18.1.txt", "19.1.txt", "20.1.txt",
            "21.1.txt", "22.1.txt", "23.1.txt", "24.1.txt", "25.1.txt",
        ],
    },
];

/// Как часто часовой круг смотрит на часы. Полминуты — и «ровно в 13:00»
/// остаётся правдой, и спящий ноутбук, проснувшись, догоняет пропущенный час.
pub const TICK: Duration = Duration::from_secs(30);

/// Пауза перед новой попыткой, если обновление в этот час не удалось: сеть
/// могла ещё не подняться, но и долбить хосты каждые полминуты незачем.
pub const RETRY: Duration = Duration::from_secs(5 * 60);

/// Что собралось со всех списков.
pub struct Pool {
    pub nodes: Vec<ServerNode>,
    /// Сколько повторов отсеяно: списки сильно пересекаются.
    pub duplicates: usize,
    /// `(список, причина)` для каждого списка, который не скачался.
    pub errors: Vec<(String, String)>,
}

/// Скачать все списки разом и свести их в один пул без повторов.
///
/// Списки независимы: недоступный пропускается, лишь бы хоть один пришёл.
/// Ошибка — только когда не пришло ничего.
pub async fn fetch() -> Result<Pool> {
    let client = crate::net::direct_client();
    let sem = Arc::new(Semaphore::new(FETCH_CONCURRENCY));

    let items: Vec<(&'static Source, &'static str, String)> = SOURCES
        .iter()
        .flat_map(|source| source.lists.iter().map(move |&name| (source, name)))
        .map(|(source, name)| {
            let label = format!("{}/{}", source.label, name.replace("%2B", "+"));
            (source, name, label)
        })
        .collect();
    let total = items.len();

    let mut set = tokio::task::JoinSet::new();
    for (idx, (source, name, label)) in items.into_iter().enumerate() {
        let client = client.clone();
        let sem = sem.clone();
        set.spawn(async move {
            let _permit = sem.acquire_owned().await.ok();
            let res = fetch_list(client, source.mirrors, name).await;
            (idx, label, res)
        });
    }

    // Принимаем готовые списки и сразу сливаем непрерывный префикс 0, 1, 2…
    // в общий дедуплицированный вектор: порядок и приоритет источников 100%
    // детерминированы, но все 34 не-дедуплицированных списка не лежат в RAM разом.
    let mut ready: Vec<Option<Vec<ServerNode>>> = (0..total).map(|_| None).collect();
    let mut next_idx = 0usize;
    let mut seen: HashSet<String> = HashSet::new();
    let mut nodes: Vec<ServerNode> = Vec::new();
    let mut fetched = 0usize;
    let mut errors: Vec<(usize, String, String)> = Vec::new();

    while let Some(joined) = set.join_next().await {
        match joined {
            Ok((idx, _label, Ok(report))) => {
                ready[idx] = Some(report.nodes);
            }
            Ok((idx, label, Err(e))) => {
                ready[idx] = Some(Vec::new());
                errors.push((idx, label, e.to_string()));
            }
            Err(e) => {
                errors.push((usize::MAX, "task".into(), e.to_string()));
            }
        }
        while next_idx < total {
            let Some(batch) = ready[next_idx].take() else {
                break;
            };
            next_idx += 1;
            fetched += batch.len();
            for mut node in batch {
                node.address.make_ascii_lowercase();
                if seen.insert(node.fingerprint_key()) {
                    nodes.push(node);
                }
            }
        }
    }
    drop(seen);
    drop(ready);
    errors.sort_by_key(|(idx, _, _)| *idx);
    let errors: Vec<(String, String)> = errors.into_iter().map(|(_, l, e)| (l, e)).collect();

    if nodes.is_empty() {
        let why = errors
            .first()
            .map(|(_, why)| why.clone())
            .unwrap_or_else(|| "списки пусты".into());
        return Err(AppError::msg(format!(
            "не удалось скачать ни одного списка бесплатных серверов: {why}"
        )));
    }

    nodes.shrink_to_fit();
    Ok(Pool {
        duplicates: fetched.saturating_sub(nodes.len()),
        nodes,
        errors,
    })
}

/// Один список: зеркала по очереди, пока какое-нибудь не отдаст серверы.
///
/// Строки, которые не разобрались, не считаются ошибкой: это забота
/// публичного списка, и сделать с ними пользователь ничего не может. А вот
/// ответ без единого сервера — считается: так выглядит страница-заглушка
/// провайдера, вернувшая «200 OK».
async fn fetch_list(
    client: reqwest::Client,
    mirrors: &'static [&'static str],
    name: &'static str,
) -> Result<ParseReport> {
    let mut first_error = None;
    for base in mirrors {
        let attempt = async {
            let body = client
                .get(format!("{base}/{name}"))
                .header(reqwest::header::USER_AGENT, "Aurora-VPN/0.1 (sing-box)")
                .timeout(Duration::from_secs(20))
                .send()
                .await?
                .error_for_status()?
                .text()
                .await?;
            let report = link::parse_subscription(&body);
            if report.nodes.is_empty() {
                return Err(AppError::msg("в ответе нет ни одного сервера"));
            }
            Ok(report)
        };
        match attempt.await {
            Ok(report) => return Ok(report),
            Err(e) => {
                first_error.get_or_insert(e);
            }
        }
    }
    Err(first_error.expect("зеркал больше нуля"))
}

/// Оставить по одному экземпляру каждого сервера — тот, что встретился первым.
///
/// Списки пересекаются сильно: мобильный — срез полного, а один и тот же сервер
/// ходит по ним с разным отпечатком TLS, ALPN или порядком параметров. Из ~5800
/// строк серверов набирается ~4200. Тот же ли это сервер, решает тот же ключ,
/// которым список серверов узнаёт их при импорте и обновлении подписок, — с
/// адресом в нижнем регистре: имена хостов от регистра не зависят, а списки
/// пишут их кто как.
pub fn dedup(mut nodes: Vec<ServerNode>) -> Vec<ServerNode> {
    for node in &mut nodes {
        node.address.make_ascii_lowercase();
    }
    let mut seen = HashSet::with_capacity(nodes.len());
    nodes.retain(|node| seen.insert(node.fingerprint_key()));
    nodes.shrink_to_fit();
    nodes
}

/// Пора ли освежить пул: последнее обновление было раньше, чем начался
/// текущий час по часам компьютера. Так обновление приходится ровно на 12:00,
/// 13:00 и дальше, а после выключенного компьютера или сна — сразу же.
pub fn due<Tz: TimeZone>(last_updated: &str, now: DateTime<Tz>) -> bool {
    let Ok(last) = DateTime::parse_from_rfc3339(last_updated) else {
        // Ни разу не обновлялся или время не читается — обновить.
        return true;
    };
    let hour_start = now
        .with_minute(0)
        .and_then(|t| t.with_second(0))
        .and_then(|t| t.with_nanosecond(0));
    match hour_start {
        Some(start) => last < start,
        // Начала часа нет на часах (перевод времени) — дождаться следующего.
        None => false,
    }
}

/// [`due`] по местным часам.
pub fn due_now(last_updated: &str) -> bool {
    due(last_updated, Local::now())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Protocol;
    use chrono::{FixedOffset, Utc};

    fn node(name: &str, address: &str, uuid: &str, fingerprint: &str) -> ServerNode {
        ServerNode {
            name: name.into(),
            protocol: Protocol::Vless,
            address: address.into(),
            port: 443,
            uuid: uuid.into(),
            fingerprint: crate::model::intern_fingerprint(fingerprint),
            ..Default::default()
        }
    }

    #[test]
    fn the_same_server_from_two_lists_is_kept_once() {
        let pooled = dedup(vec![
            node("из полного", "1.2.3.4", "u1", "chrome"),
            node("другой", "5.6.7.8", "u1", "chrome"),
            // Тот же сервер с другим отпечатком и в другом регистре.
            node("из мобильного", "1.2.3.4", "u1", "ios"),
            node("хост", "Edge.Example.com", "u2", ""),
            node("хост ещё раз", "edge.example.com", "u2", ""),
        ]);
        let names: Vec<_> = pooled.iter().map(|n| n.name.as_str()).collect();
        assert_eq!(names, ["из полного", "другой", "хост"]);
    }

    #[test]
    fn a_different_credential_is_a_different_server() {
        let pooled = dedup(vec![
            node("a", "1.2.3.4", "u1", ""),
            node("b", "1.2.3.4", "u2", ""),
        ]);
        assert_eq!(pooled.len(), 2);
    }

    #[test]
    fn the_pool_is_due_once_the_hour_turns() {
        let msk = FixedOffset::east_opt(3 * 3600).unwrap();
        let at = |h, m| msk.with_ymd_and_hms(2026, 10, 29, h, m, 0).unwrap();
        // Обновлён в 12:00:05 по Москве — то есть в 09:00:05 UTC.
        let updated = "2026-10-29T09:00:05+00:00";
        assert!(!due(updated, at(12, 0)));
        assert!(!due(updated, at(12, 59)));
        assert!(due(updated, at(13, 0)));
        assert!(due(updated, at(15, 30)));
    }

    #[test]
    fn a_pool_never_fetched_is_due() {
        assert!(due("", Utc::now()));
        assert!(due("вчера", Utc::now()));
    }

    #[test]
    fn no_list_is_fetched_twice() {
        for source in &SOURCES {
            let unique: HashSet<_> = source.lists.iter().collect();
            assert_eq!(unique.len(), source.lists.len(), "{}", source.label);
            assert!(!source.mirrors.is_empty(), "{}", source.label);
        }
    }

    /// Собрать настоящий пул из сети и проверить, что жив каждый источник:
    /// `cargo test free::tests::live_pool -- --ignored --nocapture`.
    ///
    /// Отдельный пустой список — не поломка: igareck временами выкладывает
    /// файлы с «Количество: 0». Поломка — источник, от которого не пришло
    /// ничего: сменились адреса или имена файлов.
    #[tokio::test]
    #[ignore = "ходит в сеть"]
    async fn live_pool() {
        let pool = fetch().await.expect("пул не собрался");
        println!(
            "узлов {}, повторов отсеяно {}, ошибок {}",
            pool.nodes.len(),
            pool.duplicates,
            pool.errors.len()
        );
        for (list, why) in &pool.errors {
            println!("  {list}: {why}");
        }
        for source in &SOURCES {
            let failed = pool
                .errors
                .iter()
                .filter(|(list, _)| list.starts_with(&format!("{}/", source.label)))
                .count();
            assert!(
                failed < source.lists.len(),
                "{}: не скачался ни один список",
                source.label
            );
        }
    }
}
