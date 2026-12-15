//! Перекладывает состояние ядра в модели разметки.
//!
//! Роль та же, что у store.ts плюс format.ts в веб-версии: события приходят
//! кусками (статус отдельно, узлы отдельно, задержка отдельно), а строкам на
//! экране нужны сразу несколько из них. Поэтому здесь лежит зеркало состояния,
//! события правят его, а перерисовывается только то, что от них зависит.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;
use std::sync::Arc;

use slint::{ComponentHandle, Model, ModelRc, SharedString, VecModel};

use crate::app::Event;
use crate::core::log::LogLine;
use crate::core::geoip::{Country, CountryMap};
use crate::model::{Network, Protocol, Security, ServerNode};
use crate::settings::Subscription;
use crate::state::{ConnState, Link, Status, Traffic};
use crate::{tr, AppWindow, Data, Hero, Ui};

/// Зеркало того, что показано на экране. Живёт в потоке цикла — трогать его
/// можно только оттуда, и туда же приходят все события (см. AppHandle::emit).
#[derive(Default)]
pub struct View {
    pub nodes: Arc<Vec<ServerNode>>,
    pub latency: HashMap<String, Option<u32>>,
    /// Узлы, у которых замер ещё идёт: точка в строке дышит, а вместо
    /// цифры стоит многоточие. Без этого сотня строк на шесть секунд
    /// замирает, и выглядит это как зависшая программа.
    pub measuring: std::collections::HashSet<String>,
    /// Адрес узла → страна. Ключ по адресу, а не по узлу: у нескольких узлов
    /// одной панели адрес обычно общий, и страна у них одна.
    pub countries: Arc<CountryMap>,
    pub subs: Vec<Subscription>,
    pub status: Status,
    pub traffic: Traffic,
    pub active_id: String,
    warned_legacy: Option<(String, &'static str)>,
    /// Раскрытые разделы «Серверов»: id подписки, у своих серверов — пустая
    /// строка. None — пользователь разделов ещё не трогал, и открыт тот, где
    /// лежит выбранный сервер: на сотне узлов страница иначе начинается с
    /// простыни. Живёт до перезапуска — это состояние экрана, не настройка.
    pub expanded: Option<std::collections::HashSet<String>>,
    /// История скоростей для графика: те же отсчёты, что рисует TrafficGraph.
    pub graph: crate::Graph,
    /// id узла → его номер в общем списке для точечных обновлений задержки.
    index: HashMap<String, usize>,
    nodes_model: Option<Rc<NodeRows>>,
    groups_model: Option<Rc<VecModel<crate::NodeGroup>>>,
    group_models: HashMap<String, Rc<NodeRows>>,
}

/// Разметка запрашивает только видимые строки. В модели раздела достаточно
/// номеров узлов, а текст и локализацию собираем в момент показа.
#[derive(Default)]
struct NodeRows {
    members: Vec<usize>,
    notify: slint::ModelNotify,
}

impl Model for NodeRows {
    type Data = crate::ServerNode;

    fn row_count(&self) -> usize {
        self.members.len()
    }

    fn row_data(&self, row: usize) -> Option<Self::Data> {
        let at = *self.members.get(row)?;
        VIEW.with(|cell| {
            let view = cell.borrow();
            let node = view.nodes.get(at)?;
            Some(node_row(
                node,
                view.latency.get(&node.id).copied().flatten(),
                view.countries.get(&node.address).map(Arc::as_ref),
                view.measuring.contains(&node.id),
            ))
        })
    }

    fn model_tracker(&self) -> &dyn slint::ModelTracker {
        &self.notify
    }
}

thread_local! {
    static VIEW: RefCell<View> = RefCell::new(View::default());
}

/// Поработать с зеркалом. Вложенные вызовы недопустимы — RefCell поймает.
pub fn with<R>(f: impl FnOnce(&mut View) -> R) -> R {
    VIEW.with(|view| f(&mut view.borrow_mut()))
}

/// Разложить событие ядра по глобалам разметки.
pub fn apply(ui: &AppWindow, event: Event) {
    match event {
        Event::Status(status) => {
            let (was, now) = with(|view| {
                let was = hero(&view.status);
                view.status = status;
                (was, hero(&view.status))
            });
            render_status(ui);
            announce(ui, was, now);
        }
        Event::Traffic(traffic) => {
            with(|view| {
                view.graph.push(&traffic);
                view.traffic = traffic;
            });
            render_traffic(ui);
        }
        Event::Log(line) => push_log(ui, line),
        Event::Nodes(nodes) => {
            with(|view| {
                let valid: HashSet<&str> = nodes.iter().map(|n| n.id.as_str()).collect();
                if view.latency.len() > valid.len() {
                    view.latency.retain(|id, _| valid.contains(id.as_str()));
                    view.latency.shrink_to_fit();
                } else {
                    view.latency.retain(|id, _| valid.contains(id.as_str()));
                }
                view.measuring.retain(|id| valid.contains(id.as_str()));
                view.nodes = nodes;
            });
            render_nodes(ui);
        }
        Event::Subscriptions(subs) => {
            with(|view| view.subs = subs);
            render_subs(ui);
        }
        Event::Latency(latency) => {
            let ids: Vec<String> = latency.keys().cloned().collect();
            let big = with(|view| {
                // Пришло значение — узел домерян, что бы в нём ни было.
                for id in latency.keys() {
                    view.measuring.remove(id);
                }
                view.latency.extend(latency);
                ids.len() * 4 >= view.nodes.len() || view.nodes_model.is_none()
            });
            // Обход приносит значения пачками по несколько десятков: трогать
            // надо только эти строки. Целиком список пересобирается, когда
            // обновилась заметная его часть.
            if big {
                render_nodes(ui);
            } else {
                patch_rows(ui, &ids);
            }
        }
        Event::Measuring(ids) => {
            with(|view| view.measuring = ids);
            render_nodes(ui);
        }
        Event::Countries(countries) => {
            with(|view| view.countries = countries);
            render_nodes(ui);
        }
        Event::Orphan(orphan) => {
            // Подключение остановлено вопросом, а не ошибкой, и состояние на
            // экране не менялось — announce сюда не дойдёт. Позвать всё равно
            // надо: с включённым автоподключением окно в этот момент вполне
            // может лежать в трее, и вопрос никто не увидит.
            crate::sys::flash::alert(ui);
            if ui.global::<crate::Conf>().get_notifications() {
                crate::sys::notify::show(
                    &tr(|l| l.notify_orphan_title.clone()),
                    &tr(|l| l.notify_orphan_body.clone()),
                );
            }
            let ui_global = ui.global::<Ui>();
            ui_global.set_orphan_pid(orphan.pid.to_string().into());
            ui_global.set_orphan_path(orphan.exe.to_string_lossy().as_ref().into());
            ui_global.set_orphan_uptime(clock(orphan.run_secs).into());
            ui_global.set_modal(6);
        }
        Event::UpdateProgress(progress) => {
            let data = ui.global::<Data>();
            let share = progress
                .total
                .filter(|total| *total > 0)
                .map(|total| progress.downloaded as f32 / total as f32)
                .unwrap_or(0.0);
            data.set_update_progress(share);
        }
    }
}

// ------------------------------------------------------------------ статус

pub fn render_status(ui: &AppWindow) {
    let data = ui.global::<Data>();
    with(|view| {
        let status = &view.status;
        let connected = matches!(status.state, ConnState::Connected);
        data.set_connected(connected);
        data.set_elevated(status.elevated);
        let state = hero(status);
        data.set_hero(state);
        data.set_state_text(state_text(state).into());
        // Причина срыва живёт рядом с состоянием: «Ошибка» без объяснения
        // одинаково похожа на нехватку прав, мёртвый сервер и занятый порт.
        data.set_state_detail(status.message.as_str().into());
        // На экране — узел, через который трафик идёт прямо сейчас:
        // балансировщик мог увести его с выбранного. Без подключения
        // показывать нечего, кроме выбранного.
        let shown = if connected && !status.routed_id.is_empty() {
            status.routed_id.as_str()
        } else {
            status.active_id.as_str()
        };
        data.set_active_id(shown.into());
        data.set_on_backup(connected && shown != status.active_id);
        view.active_id = shown.to_string();
    });
    render_active(ui);
}

/// Состояние на экране: туннель и связь через сервер вместе. Поднятый туннель
/// с непроверенным сервером — всё ещё «Подключение…», после смены сервера —
/// «Переподключение…», с молчащим — «Сервер не отвечает»: поднятый туннель
/// сам по себе для пользователя не подключение, а его видимость.
fn hero(status: &Status) -> Hero {
    match status.state {
        ConnState::Disconnected => Hero::Disconnected,
        ConnState::Connecting => Hero::Connecting,
        ConnState::Error => Hero::Error,
        ConnState::Connected => match status.link {
            Link::Connecting => Hero::Connecting,
            Link::Switching => Hero::Reconnecting,
            Link::Up => Hero::Connected,
            Link::Down => Hero::Down,
        },
    }
}

/// Сообщить системе о смене состояния — если пользователь просил.
///
/// Только о переходах, и только о новостях: «Подключено» — когда сервер
/// впервые ответил или ожил, а не после каждой смены сервера; «Подключение» и
/// «Переподключение» — ещё не новость, а обещание.
fn announce(ui: &AppWindow, was: Hero, now: Hero) {
    if was == now {
        return;
    }
    // Мигание — отдельный канал от уведомлений, и галочка в настройках его не
    // касается: она гасит болтовню про «подключено» и «отключено», а не сигнал
    // о том, что интернет пропал. Окно на переднем плане система не мигает —
    // там пользователь и так всё видит.
    if matches!(now, Hero::Error | Hero::Down) {
        crate::sys::flash::alert(ui);
    }
    if !ui.global::<crate::Conf>().get_notifications() {
        return;
    }
    // В теле — подпись выбранного сервера: она уже собрана для шапки и
    // отвечает ровно на вопрос «куда подключились».
    let label = ui.global::<Data>().get_active_label().to_string();
    let (title, body) = match (was, now) {
        (Hero::Down, Hero::Connected) => (tr(|l| l.notify_reachable_title.clone()), label),
        (Hero::Connecting, Hero::Connected) => (tr(|l| l.notify_connected.clone()), label),
        (_, Hero::Down) => (
            tr(|l| l.notify_unreachable_title.clone()),
            tr(|l| l.notify_unreachable_body.clone()),
        ),
        (_, Hero::Disconnected) => (tr(|l| l.notify_disconnected.clone()), String::new()),
        (_, Hero::Error) => (
            tr(|l| l.notify_error.clone()),
            with(|view| view.status.message.clone()),
        ),
        _ => return,
    };
    crate::sys::notify::show(&title, &body);
}

fn state_text(state: Hero) -> String {
    tr(|l| {
        match state {
            Hero::Disconnected => &l.state_disconnected,
            Hero::Connecting => &l.state_connecting,
            Hero::Reconnecting => &l.state_reconnecting,
            Hero::Connected => &l.state_connected,
            Hero::Down => &l.state_unreachable,
            Hero::Error => &l.state_error,
        }
        .clone()
    })
}

/// Часы аптайма. Зовётся раз в секунду отдельным таймером: время идёт само,
/// без событий от ядра.
pub fn render_uptime(ui: &AppWindow) {
    let since = with(|view| view.status.since_ms);
    let text = match since {
        Some(ms) if ms > 0 => {
            clock(((chrono::Utc::now().timestamp_millis() - ms).max(0) / 1000) as u64)
        }
        _ => "—".into(),
    };
    ui.global::<Data>().set_uptime(text.into());
}

/// Секунды часами: «12:34» до часа и «3:12:34» дальше. Одна форма и для
/// аптайма туннеля, и для того, сколько живёт чужое ядро.
fn clock(total: u64) -> String {
    let (h, m, s) = (total / 3600, (total % 3600) / 60, total % 60);
    if h > 0 {
        format!("{h}:{m:02}:{s:02}")
    } else {
        format!("{m:02}:{s:02}")
    }
}

// ------------------------------------------------------------------ трафик

pub fn render_traffic(ui: &AppWindow) {
    let data = ui.global::<Data>();
    let width = data.get_graph_w() as f64;
    with(|view| {
        let traffic = &view.traffic;
        let per_sec = tr(|l| l.per_second.clone());
        data.set_down_rate(format!("{}{per_sec}", crate::fmt_bytes(traffic.down_speed as f64)).into());
        data.set_up_rate(format!("{}{per_sec}", crate::fmt_bytes(traffic.up_speed as f64)).into());
        data.set_conns(traffic.connections.to_string().into());
        data.set_session_total(
            crate::fmt_bytes((traffic.download + traffic.upload) as f64).into(),
        );
        data.set_session_foot(
            format!(
                "↓ {} · ↑ {}",
                crate::fmt_bytes(traffic.download as f64),
                crate::fmt_bytes(traffic.upload as f64)
            )
            .into(),
        );
        view.graph.render(&data, width);
    });
}

// ------------------------------------------------------------------- узлы

/// Привести модель к списку, меняя только отличающиеся строки. Подмена модели
/// целиком выбрасывает все строки на экране; здесь разметка получает
/// уведомления лишь о тех, что действительно изменились.
fn sync_model<T: Clone + PartialEq + 'static>(model: &VecModel<T>, rows: Vec<T>) {
    if model.row_count() != rows.len() {
        model.set_vec(rows);
        return;
    }
    for (at, row) in rows.into_iter().enumerate() {
        if model.row_data(at).as_ref() != Some(&row) {
            model.set_row_data(at, row);
        }
    }
}

/// «37 / 111» на кнопке: видно, что обход идёт, и сколько осталось.
fn progress_text(view: &View) -> String {
    let left = view.measuring.len();
    if left == 0 {
        return String::new();
    }
    let total = view.nodes.len();
    format!("{} / {}", total.saturating_sub(left), total)
}

pub fn render_nodes(ui: &AppWindow) {
    let (model, fresh, progress) = with(|view| {
        view.index = view.nodes.iter().enumerate()
            .map(|(at, node)| (node.id.clone(), at))
            .collect();
        let count = view.nodes.len();
        let fresh = view.nodes_model.as_ref().is_none_or(|m| m.row_count() != count);
        if fresh {
            view.nodes_model = Some(Rc::new(NodeRows {
                members: (0..count).collect(),
                ..Default::default()
            }));
        }
        (view.nodes_model.clone().unwrap(), fresh, progress_text(view))
    });
    let data = ui.global::<Data>();
    if fresh {
        data.set_nodes(ModelRc::from(model));
    } else {
        model.notify.reset();
    }
    data.set_test_progress(progress.into());
    render_groups(ui);
    render_active(ui);
}

/// Не держим заимствование VIEW во время уведомления: Slint может тут же
/// запросить новую строку. Номера внутри раздела идут в порядке общего списка.
fn patch_rows(ui: &AppWindow, ids: &[String]) {
    let (patches, progress) = with(|view| {
        let mut patches = Vec::with_capacity(ids.len() * 2);
        for id in ids {
            let Some(&at) = view.index.get(id) else { continue };
            if let Some(model) = &view.nodes_model {
                patches.push((model.clone(), at));
            }
            let key = view.nodes[at].subscription_id.as_deref().unwrap_or("");
            if let Some(group) = view.group_models.get(key).or_else(|| view.group_models.get("")) {
                if let Ok(row) = group.members.binary_search(&at) {
                    patches.push((group.clone(), row));
                }
            }
        }
        (patches, progress_text(view))
    });
    for (model, row) in patches {
        model.notify.row_changed(row);
    }
    ui.global::<Data>().set_test_progress(progress.into());
    render_active(ui);
}

/// Один раздел списка серверов, как его видит экран.
struct Section {
    key: String,
    sub: crate::SubInfo,
    expanded: bool,
    /// Узлы раздела: номера в `nodes`. Строки в модель попадают только у
    /// раскрытого — свёрнутому они не нужны, а на четырёх тысячах это сотни
    /// тысяч живых элементов впустую.
    members: Vec<usize>,
}

/// Серверы, разложенные по подпискам.
///
/// Порядок — как у подписок, свои серверы в конец: их обычно единицы, и
/// отодвигать ими подписки незачем. Узел, чья подписка уже удалена, тоже
/// считается своим — иначе он пропал бы с экрана, оставшись в списке.
pub fn render_groups(ui: &AppWindow) {
    let (groups_model, fresh, groups, refresh) = with(|view| {
        let known: std::collections::HashSet<&str> =
            view.subs.iter().map(|sub| sub.id.as_str()).collect();
        // Функцией, а не замыканием: время жизни ответа привязано к узлу, а
        // замыкание такую связь выразить не умеет.
        fn sub_of<'a>(node: &'a ServerNode, known: &std::collections::HashSet<&str>) -> &'a str {
            match node.subscription_id.as_deref() {
                Some(id) if known.contains(id) => id,
                _ => "",
            }
        }
        // Пока разделы не трогали, открыт тот, где лежит выбранный сервер.
        let active_group = view
            .nodes
            .iter()
            .find(|node| node.id == view.active_id)
            .map(|node| sub_of(node, &known))
            .unwrap_or("");
        let is_open = |id: &str| match &view.expanded {
            Some(open) => open.contains(id),
            None => id == active_group,
        };
        let mut members: HashMap<&str, Vec<usize>> = HashMap::new();
        for (at, node) in view.nodes.iter().enumerate() {
            members.entry(sub_of(node, &known)).or_default().push(at);
        }

        let mut sections: Vec<Section> = view
            .subs
            .iter()
            .map(|sub| Section {
                key: sub.id.clone(),
                sub: sub_row(sub),
                expanded: is_open(&sub.id),
                members: members.remove(sub.id.as_str()).unwrap_or_default(),
            })
            .collect();

        let own = members.remove("").unwrap_or_default();
        if !own.is_empty() {
            sections.push(Section {
                key: String::new(),
                sub: crate::SubInfo {
                    name: tr(|l| l.own_group.clone()).into(),
                    foot: own_foot(own.len()).into(),
                    ..Default::default()
                },
                expanded: is_open(""),
                members: own,
            });
        }

        view.group_models
            .retain(|key, _| sections.iter().any(|section| &section.key == key));

        let mut refresh = Vec::new();
        let groups = sections.into_iter().map(|section| {
            let members = if section.expanded { section.members } else { Vec::new() };
            let model = view.group_models.entry(section.key).or_default();
            if model.members != members {
                *model = Rc::new(NodeRows { members, ..Default::default() });
            } else if !members.is_empty() {
                refresh.push(model.clone());
            }
            crate::NodeGroup {
                sub: section.sub,
                expanded: section.expanded,
                nodes: ModelRc::from(model.clone()),
            }
        }).collect();

        let fresh = view.groups_model.is_none();
        let groups_model = view.groups_model.get_or_insert_with(Default::default).clone();
        (groups_model, fresh, groups, refresh)
    });

    for model in refresh {
        model.notify.reset();
    }
    if fresh {
        ui.global::<Data>().set_groups(ModelRc::from(groups_model.clone()));
    }
    sync_model(&groups_model, groups);
}

/// «3 сервера» — подпись раздела своих серверов: срока и трафика у них нет.
fn own_foot(count: usize) -> String {
    let servers =
        tr(|l| plural(count as i64, &l.server_one, &l.server_few, &l.server_many).to_string());
    format!("{count} {servers}")
}

/// Раздел свернули или раскрыли. Первый же щелчок отменяет автоматику: дальше
/// список открыт ровно так, как его оставил пользователь.
pub fn toggle_group(ui: &AppWindow, id: &str) {
    with(|view| {
        let open = view.expanded.get_or_insert_with(|| {
            let mut open = std::collections::HashSet::new();
            // Отправная точка — то, что человек видит на экране прямо сейчас.
            if let Some(node) = view.nodes.iter().find(|node| node.id == view.active_id) {
                let sub = node.subscription_id.as_deref().unwrap_or_default().to_string();
                open.insert(sub);
            }
            open
        });
        if !open.remove(id) {
            open.insert(id.to_string());
        }
    });
    render_groups(ui);
}

/// Шапка «Обзора» показывает выбранный узел: искать строку в модели средствами
/// разметки нечем, поэтому имя и задержка кладутся отдельными свойствами.
fn render_active(ui: &AppWindow) {
    let data = ui.global::<Data>();
    let warning = with(|view| {
        // Выбранный пользователем узел — для строки «основной: …» у пункта
        // «С резервом», пока трафик идёт через другой.
        let pinned = view
            .nodes
            .iter()
            .find(|node| node.id == view.status.active_id)
            .map(|node| node.name.as_str())
            .unwrap_or_default();
        data.set_pinned_name(pinned.into());
        let active = view
            .nodes
            .iter()
            .find(|node| node.id == view.active_id)
            .or_else(|| view.nodes.first());
        match active {
            Some(node) => {
                let ms = view.latency.get(&node.id).copied().flatten();
                let country = view.countries.get(&node.address).map(Arc::as_ref);
                data.set_active_name(node.name.as_str().into());
                data.set_active_label(active_label(node, country).into());
                data.set_active_latency(latency_text(ms).into());
                data.set_active_tier(latency_tier(ms).into());
            }
            None => {
                data.set_active_name("".into());
                data.set_active_label("".into());
                data.set_active_latency("".into());
                data.set_active_tier("none".into());
            }
        }
        let method = active.and_then(legacy_method);
        data.set_active_legacy(method.unwrap_or_default().into());
        // Смена задержки или статистики не должна повторять предупреждение.
        let current = method.map(|m| (view.active_id.clone(), m));
        if view.warned_legacy == current {
            return None;
        }
        view.warned_legacy = current;
        method
    });
    if let Some(method) = warning {
        let strings = ui.global::<crate::Str>();
        let title = format!("{} · {method}", strings.get_legacy_cipher());
        toast(ui, "warn", &title, strings.get_legacy_cipher_detail().as_str());
    }
}

fn legacy_method(node: &ServerNode) -> Option<&'static str> {
    if node.protocol != Protocol::Shadowsocks {
        return None;
    }
    aura_engine::legacy_shadowsocks_method(node.method())
}

/// Подпись выбранного сервера: «Нидерланды · VLESS · vless-Me». Здесь страна
/// называется полностью — места хватает, а в строках списка остаётся код.
/// Пока страна не определена, кусок отпадает вместе со своим разделителем.
fn active_label(node: &ServerNode, country: Option<&Country>) -> String {
    let mut parts: Vec<&str> = Vec::with_capacity(3);
    if let Some(country) = country {
        parts.push(country_name(country));
    }
    parts.push(protocol_label(node.protocol));
    parts.push(node.name.as_str());
    parts.join(" · ")
}

/// Название страны на языке интерфейса; без перевода — код.
fn country_name(country: &Country) -> &str {
    let name = if tr(|l| l.country_en) { &country.en } else { &country.ru };
    if name.is_empty() {
        &country.code
    } else {
        name
    }
}

pub fn node_row(
    node: &ServerNode,
    latency: Option<u32>,
    country: Option<&Country>,
    measuring: bool,
) -> crate::ServerNode {
    if measuring {
        return crate::ServerNode {
            id: node.id.as_str().into(),
            name: node.name.as_str().into(),
            proto: protocol_label(node.protocol).into(),
            legacy: legacy_method(node).is_some(),
            transport: transport_label(node).into(),
            address: format!("{}:{}", node.address, node.port).into(),
            country: country.map(|c| c.code.as_str()).unwrap_or_default().into(),
            latency: "…".into(),
            tier: "busy".into(),
        };
    }
    crate::ServerNode {
        id: node.id.as_str().into(),
        name: node.name.as_str().into(),
        proto: protocol_label(node.protocol).into(),
        legacy: legacy_method(node).is_some(),
        transport: transport_label(node).into(),
        address: format!("{}:{}", node.address, node.port).into(),
        country: country.map(|c| c.code.as_str()).unwrap_or_default().into(),
        latency: latency.map(|ms| latency_text(Some(ms))).unwrap_or_else(|| "—".into()).into(),
        tier: latency_tier(latency).into(),
    }
}

fn latency_text(ms: Option<u32>) -> String {
    match ms {
        Some(ms) => tr(|l| l.latency_ms.replace("{ms}", &ms.to_string())),
        None => "—".into(),
    }
}

/// Пороги те же, что у latencyTier из format.ts: они красят точку сигнала.
pub fn latency_tier(ms: Option<u32>) -> &'static str {
    match ms {
        None => "none",
        Some(ms) if ms < 200 => "good",
        Some(ms) if ms < 500 => "ok",
        Some(_) => "bad",
    }
}

fn protocol_label(protocol: Protocol) -> &'static str {
    match protocol {
        Protocol::Vless => "VLESS",
        Protocol::Vmess => "VMess",
        Protocol::Trojan => "Trojan",
        Protocol::Shadowsocks => "Shadowsocks",
        Protocol::Hysteria2 => "Hysteria2",
        Protocol::Tuic => "TUIC",
        Protocol::Wireguard => "WARP",
        Protocol::Amneziawg => "AmneziaWG",
        Protocol::Masque => "MASQUE",
        Protocol::Veil => "Veil",
    }
}

/// `REALITY · ws` — как transportLabel из format.ts.
fn transport_label(node: &ServerNode) -> String {
    if let Some(method) = legacy_method(node) {
        return method.into();
    }
    match node.protocol {
        // Ни TLS, ни транспорта у WireGuard нет — пара ниже описала бы то, чего нет.
        Protocol::Wireguard => return "WireGuard".into(),
        Protocol::Amneziawg => return "WireGuard · obfs".into(),
        // MASQUE всегда поверх TLS; различает серверы версия HTTP: HTTP/2
        // Xray берёт, только если в alpn есть h2 и нет h3.
        Protocol::Masque => {
            let has = |name: &str| node.alpn().iter().any(|a| a.eq_ignore_ascii_case(name));
            let http = if has("h2") && !has("h3") { "HTTP/2" } else { "HTTP/3" };
            return format!("TLS · {http}");
        }
        Protocol::Veil => return "TLS · HTTP/2".into(),
        _ => {}
    }
    let sec = match node.security {
        Security::Reality => "REALITY".to_string(),
        Security::Tls => "TLS".to_string(),
        Security::None => tr(|l| l.no_tls.clone()),
    };
    match node.network {
        Network::Tcp => sec,
        other => format!("{sec} · {}", other.as_xray()),
    }
}

// -------------------------------------------------------------- подписки

pub fn render_subs(ui: &AppWindow) {
    let rows: Vec<crate::SubInfo> = with(|view| view.subs.iter().map(sub_row).collect());
    // Кнопке FREE надо знать, включён ли пул: включённый она обновляет, а
    // невключённый сперва спрашивает согласия.
    let free_id = rows.iter().find(|row| row.free).map(|row| row.id.clone());
    ui.global::<Data>().set_free_id(free_id.unwrap_or_default());
    ui.global::<Data>().set_subs(ModelRc::new(VecModel::from(rows)));
    // Разделы списка — это те же подписки: сменилась одна, пересобрать надо оба.
    render_groups(ui);
}

fn sub_row(sub: &Subscription) -> crate::SubInfo {
    let days = days_left(sub.expire);
    let exhausted = sub.total > 0 && sub.upload + sub.download >= sub.total;
    let warning = if days.is_some_and(|d| d < 0) {
        tr(|l| l.expired_warning.clone())
    } else if exhausted {
        tr(|l| l.exhausted_warning.clone())
    } else {
        String::new()
    };

    crate::SubInfo {
        id: sub.id.as_str().into(),
        name: sub.name.as_str().into(),
        has_usage: sub.has_usage,
        expiry: expiry_label(days).into(),
        expiry_tier: expiry_tier(days).into(),
        traffic: quota_label(sub.upload + sub.download, sub.total).into(),
        used: quota_used(sub.upload + sub.download, sub.total),
        warning: warning.into(),
        foot: sub_foot(sub).into(),
        free: sub.free,
    }
}

/// «12 серверов · обновлено 5 мин назад» — подпись карточки подписки.
fn sub_foot(sub: &Subscription) -> String {
    let count = sub.node_count;
    let servers = tr(|l| plural(count as i64, &l.server_one, &l.server_few, &l.server_many).to_string());
    let when = relative_time(&sub.last_updated);
    let updated = tr(|l| l.updated_when.replace("{when}", &when));
    format!("{count} {servers} · {updated}")
}

/// Целых дней до конца тарифа; None — панель о сроке не сообщает.
fn days_left(expire_seconds: i64) -> Option<i64> {
    if expire_seconds == 0 {
        return None;
    }
    let ms = expire_seconds * 1000 - chrono::Utc::now().timestamp_millis();
    Some(ms.div_euclid(86_400_000))
}

fn expiry_label(days: Option<i64>) -> String {
    match days {
        None => tr(|l| l.no_expiry.clone()),
        Some(d) if d < 0 => tr(|l| l.expired.clone()),
        Some(0) => tr(|l| l.expires_today.clone()),
        Some(d) => {
            let forms = tr(|l| l.day_forms.clone());
            let parts: Vec<&str> = forms.split('|').collect();
            let form = |i: usize| parts.get(i).copied().unwrap_or_default();
            format!("{d} {}", plural(d, form(0), form(1), form(2)))
        }
    }
}

fn expiry_tier(days: Option<i64>) -> &'static str {
    match days {
        None => "none",
        Some(d) if d <= 3 => "bad",
        Some(d) if d <= 10 => "ok",
        Some(_) => "good",
    }
}

fn quota_used(used: u64, total: u64) -> f32 {
    if total == 0 {
        return 0.0;
    }
    (used as f32 / total as f32).clamp(0.0, 1.0)
}

/// `40.0 / 100 ГБ` — обе цифры в единице лимита, чтобы пара читалась одним
/// измерением и помещалась в строку.
fn quota_label(used: u64, total: u64) -> String {
    if total == 0 {
        return crate::fmt_bytes(used as f64);
    }
    let units = tr(|l| l.byte_units.clone());
    let i = ((total as f64).log2() / 10.0).floor().clamp(0.0, units.len() as f64 - 1.0) as usize;
    let scale = 1024f64.powi(i as i32);
    let show = |value: u64| {
        let scaled = value as f64 / scale;
        if scaled < 10.0 && i > 0 {
            format!("{scaled:.1}")
        } else {
            format!("{:.0}", scaled.round())
        }
    };
    format!("{} / {} {}", show(used), show(total), units[i])
}

/// «5 мин назад» по метке времени ISO-8601, как relativeTime из format.ts.
fn relative_time(iso: &str) -> String {
    let Ok(then) = chrono::DateTime::parse_from_rfc3339(iso) else {
        return tr(|l| l.never.clone());
    };
    let seconds = (chrono::Utc::now() - then.with_timezone(&chrono::Utc)).num_seconds();
    if seconds < 60 {
        tr(|l| l.just_now.clone())
    } else if seconds < 3600 {
        tr(|l| l.min_ago.replace("{n}", &(seconds / 60).to_string()))
    } else if seconds < 86400 {
        tr(|l| l.hours_ago.replace("{n}", &(seconds / 3600).to_string()))
    } else {
        tr(|l| l.days_ago.replace("{n}", &(seconds / 86400).to_string()))
    }
}

/// Русское согласование числительных: 1 сервер, 2 сервера, 5 серверов. В
/// английском форм две, и `few` работает за общее множественное.
fn plural<'a>(n: i64, one: &'a str, few: &'a str, many: &'a str) -> &'a str {
    let abs = n.abs() % 100;
    if (11..=19).contains(&abs) {
        return many;
    }
    match abs % 10 {
        1 => one,
        2..=4 => few,
        _ => many,
    }
}

// ------------------------------------------------------------------ журнал

/// Строки журнала копятся в модели, а не пересобираются целиком: их бывает
/// несколько сотен, и полная замена на каждую новую строку заметно дороже.
pub fn push_log(ui: &AppWindow, line: LogLine) {
    let data = ui.global::<Data>();
    if !passes_filter(ui, &line) {
        return;
    }
    let model = data.get_logs();
    let Some(rows) = model.as_any().downcast_ref::<VecModel<crate::LogLine>>() else {
        return;
    };
    // Тот же потолок, что у кольцевого буфера ядра: дальше журнал листают,
    // а не читают, и держать больше нечего.
    if rows.row_count() >= crate::core::log::LOG_CAPACITY {
        rows.remove(0);
    }
    rows.push(log_row(&line));
}

pub fn render_logs(ui: &AppWindow, lines: &[LogLine]) {
    let rows: Vec<crate::LogLine> = lines
        .iter()
        .filter(|line| passes_filter(ui, line))
        .map(log_row)
        .collect();
    ui.global::<Data>().set_logs(ModelRc::new(VecModel::from(rows)));
}

fn log_row(line: &LogLine) -> crate::LogLine {
    crate::LogLine {
        level: line.level.as_str().into(),
        text: line.text.as_str().into(),
    }
}

/// Фильтр журнала: 0 всё, 1 info и выше, 2 warn и выше, 3 только ошибки.
fn passes_filter(ui: &AppWindow, line: &LogLine) -> bool {
    let level = line.level.as_str();
    match ui.global::<crate::Ui>().get_log_filter() {
        1 => !matches!(level, "trace" | "debug"),
        2 => matches!(level, "warn" | "error" | "fatal" | "panic"),
        3 => matches!(level, "error" | "fatal" | "panic"),
        _ => true,
    }
}

/// Сколько живёт всплывающее сообщение. С подробностями — дольше: там есть что
/// прочитать.
const TOAST_LIFE: std::time::Duration = std::time::Duration::from_millis(4500);
const TOAST_LIFE_LONG: std::time::Duration = std::time::Duration::from_millis(8000);
/// Столько сообщение сворачивается перед тем, как уйти из модели. Должно
/// совпадать с длительностью анимации в разметке (Toast в widgets.slint).
const TOAST_FADE: std::time::Duration = std::time::Duration::from_millis(240);

/// Строка для тоста — сообщения появляются и из ядра, и из действий. Гаснет
/// сама: убирать её пользователю незачем.
pub fn toast(ui: &AppWindow, kind: &str, text: &str, detail: &str) {
    let data = ui.global::<Data>();
    let model = data.get_toasts();
    let Some(rows) = model.as_any().downcast_ref::<VecModel<crate::ToastMsg>>() else {
        return;
    };
    let id = rows.iter().map(|t| t.id).max().unwrap_or(0) + 1;
    rows.push(crate::ToastMsg {
        id,
        kind: kind.into(),
        text: SharedString::from(text),
        detail: SharedString::from(detail),
        leaving: false,
    });

    let life = if detail.is_empty() { TOAST_LIFE } else { TOAST_LIFE_LONG };
    let weak = ui.as_weak();
    slint::Timer::single_shot(life, move || {
        if let Some(ui) = weak.upgrade() {
            dismiss_toast(&ui, id);
        }
    });
}

/// Погасить сообщение: сперва взводится флаг ухода — по нему разметка
/// сворачивает карточку, — и только потом строка уходит из модели. Убрать её
/// сразу значит оборвать анимацию на первом кадре.
pub fn dismiss_toast(ui: &AppWindow, id: i32) {
    let model = ui.global::<Data>().get_toasts();
    let Some(rows) = model.as_any().downcast_ref::<VecModel<crate::ToastMsg>>() else {
        return;
    };
    // По идентификатору, а не по позиции: за это время список мог измениться.
    let Some(at) = rows.iter().position(|toast| toast.id == id) else {
        return;
    };
    let Some(row) = rows.row_data(at) else { return };
    if row.leaving {
        // Уже уходит — второй щелчок ничего не меняет.
        return;
    }
    rows.set_row_data(at, crate::ToastMsg { leaving: true, ..row });

    let weak = ui.as_weak();
    slint::Timer::single_shot(TOAST_FADE, move || {
        let Some(ui) = weak.upgrade() else { return };
        let model = ui.global::<Data>().get_toasts();
        let Some(rows) = model.as_any().downcast_ref::<VecModel<crate::ToastMsg>>() else {
            return;
        };
        if let Some(at) = rows.iter().position(|toast| toast.id == id) {
            rows.remove(at);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_legacy_shadowsocks_rows_are_marked() {
        let mut node = ServerNode {
            protocol: Protocol::Shadowsocks,
            ..Default::default()
        };
        node.set_method("AES-256-CFB");
        for measuring in [false, true] {
            let row = node_row(&node, None, None, measuring);
            assert!(row.legacy);
            assert_eq!(row.transport, "aes-256-cfb");
        }
        node.set_method("chacha20-ietf-poly1305");
        assert_eq!(legacy_method(&node), None);
        node.protocol = Protocol::Vless;
        node.set_method("rc4-md5");
        assert_eq!(legacy_method(&node), None);
    }

    #[test]
    fn virtual_rows_follow_group_indices_and_live_updates() {
        let rows = NodeRows { members: vec![1], ..Default::default() };
        with(|v| {
            v.nodes = Arc::new(vec![
                ServerNode::default(),
                ServerNode {
                    id: "b".into(),
                    address: "b.example".into(),
                    name: "B".into(),
                    ..Default::default()
                },
            ]);
            v.measuring.insert("b".into());
        });
        assert_eq!(rows.row_count(), 1);
        assert_eq!(rows.row_data(0).unwrap().tier, "busy");
        assert!(rows.row_data(1).is_none());
        with(|v| {
            v.measuring.clear();
            v.latency.insert("b".into(), Some(42));
            v.countries = Arc::new(HashMap::from([(
                "b.example".into(),
                Arc::new(Country { code: "NL".into(), ..Default::default() }),
            )]));
        });
        let row = rows.row_data(0).unwrap();
        assert_eq!(row.name, "B");
        assert_eq!(row.country, "NL");
        assert_eq!(row.tier, "good");
        with(|v| *v = View::default());
        assert!(rows.row_data(0).is_none());
    }
}
