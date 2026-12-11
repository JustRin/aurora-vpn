//! Local notifications belong to the app bundle and work without a WebView.

use std::cell::OnceCell;

use block2::{DynBlock, RcBlock};
use objc2::rc::{autoreleasepool, Retained};
use objc2::runtime::{Bool, ProtocolObject};
use objc2::{define_class, msg_send, ClassType};
use objc2_foundation::{NSBundle, NSError, NSObject, NSObjectProtocol, NSProcessInfo, NSString};
use objc2_user_notifications::{
    UNAuthorizationOptions, UNMutableNotificationContent, UNNotification,
    UNNotificationPresentationOptions, UNNotificationRequest, UNUserNotificationCenter,
    UNUserNotificationCenterDelegate,
};
use tauri::{AppHandle, Manager};

use crate::state::{AppState, ConnState, Link, Status};

#[derive(Debug, PartialEq, Eq)]
pub enum Notice {
    Connected(String),
    Disconnected,
    Unreachable(String),
    Recovered(String),
    Error(String),
    NoServers,
    NeedsTunPermission,
}

pub fn transition(previous: (ConnState, Link), status: &Status) -> Option<Notice> {
    use ConnState::{Connected, Disconnected, Error};

    match (previous.0, status.state, previous.1, status.link) {
        (before, Disconnected, _, _) if before != Disconnected => Some(Notice::Disconnected),
        (before, Error, _, _) if before != Error => Some(Notice::Error(status.message.clone())),
        (Connected, Connected, Link::Down, Link::Up) => Some(Notice::Recovered(server_id(status))),
        (Connected, Connected, Link::Connecting, Link::Up) => {
            Some(Notice::Connected(server_id(status)))
        }
        (Connected, Connected, before, Link::Down) if before != Link::Down => {
            Some(Notice::Unreachable(server_id(status)))
        }
        _ => None,
    }
}

fn server_id(status: &Status) -> String {
    if status.routed_id.is_empty() {
        status.active_id.clone()
    } else {
        status.routed_id.clone()
    }
}

impl Notice {
    fn message(self, state: &AppState, lang: &str) -> (&'static str, String) {
        let [connected, disconnected, unreachable, recovered, error, no_servers, tun_permission] =
            match lang {
                "ru" => [
                    "Подключено",
                    "Отключено",
                    "Сервер не отвечает",
                    "Сервер снова отвечает",
                    "Ошибка подключения",
                    "Добавьте сервер или подписку",
                    "Для режима TUN нужно выдать права ядру",
                ],
                "zh" => [
                    "已连接",
                    "已断开",
                    "服务器无响应",
                    "服务器已恢复",
                    "连接错误",
                    "请添加服务器或订阅",
                    "TUN 模式需要为内核授予权限",
                ],
                "ja" => [
                    "接続しました",
                    "切断しました",
                    "サーバーが応答しません",
                    "サーバーが復旧しました",
                    "接続エラー",
                    "サーバーまたはサブスクリプションを追加してください",
                    "TUN モードにはコアへの権限付与が必要です",
                ],
                "ko" => [
                    "연결됨",
                    "연결 끊김",
                    "서버 응답 없음",
                    "서버가 다시 응답합니다",
                    "연결 오류",
                    "서버 또는 구독을 추가하세요",
                    "TUN 모드를 사용하려면 코어에 권한을 부여해야 합니다",
                ],
                "ar" => [
                    "تم الاتصال",
                    "انقطع الاتصال",
                    "الخادم لا يستجيب",
                    "الخادم يستجيب مجددًا",
                    "خطأ في الاتصال",
                    "أضف خادمًا أو اشتراكًا",
                    "يتطلب وضع TUN منح النواة الصلاحيات",
                ],
                "pt" => [
                    "Conectado",
                    "Desconectado",
                    "Servidor não responde",
                    "O servidor voltou",
                    "Erro de conexão",
                    "Adicione um servidor ou uma assinatura",
                    "O modo TUN requer conceder permissões ao núcleo",
                ],
                _ => [
                    "Connected",
                    "Disconnected",
                    "Server not responding",
                    "Server is back",
                    "Connection error",
                    "Add a server or subscription",
                    "Grant the core permissions to use TUN mode",
                ],
            };
        let server_name = |id: &str| {
            state
                .nodes
                .read()
                .iter()
                .find(|node| node.id == id)
                .map(|node| node.name.clone())
                .unwrap_or_default()
        };
        match self {
            Self::Connected(id) => (connected, server_name(&id)),
            Self::Disconnected => (disconnected, String::new()),
            Self::Unreachable(id) => (unreachable, server_name(&id)),
            Self::Recovered(id) => (recovered, server_name(&id)),
            Self::Error(detail) => (error, detail),
            Self::NoServers => (error, no_servers.into()),
            Self::NeedsTunPermission => (error, tun_permission.into()),
        }
    }
}

define_class!(
    // SAFETY: NSObject permits subclassing and the delegate has no ivars.
    #[unsafe(super = NSObject)]
    struct NotificationDelegate;

    unsafe impl NSObjectProtocol for NotificationDelegate {}

    unsafe impl UNUserNotificationCenterDelegate for NotificationDelegate {
        #[unsafe(method(userNotificationCenter:willPresentNotification:withCompletionHandler:))]
        fn will_present(
            &self,
            _center: &UNUserNotificationCenter,
            _notification: &UNNotification,
            completion: &DynBlock<dyn Fn(UNNotificationPresentationOptions)>,
        ) {
            // Foreground notifications are quiet by default. Ask for the same
            // presentation as in the background, subject to system settings.
            let version = NSProcessInfo::processInfo().operatingSystemVersion();
            #[allow(deprecated)]
            let options = if version.majorVersion >= 11 {
                UNNotificationPresentationOptions::Banner | UNNotificationPresentationOptions::List
            } else {
                UNNotificationPresentationOptions::Alert
            };
            completion.call((options,));
        }
    }
);

thread_local! {
    // The notification center holds its delegate weakly.
    static DELEGATE: OnceCell<Retained<NotificationDelegate>> = const { OnceCell::new() };
}

pub fn install(app: &AppHandle) {
    let version = NSProcessInfo::processInfo().operatingSystemVersion();
    // The framework starts at 10.14. A bare binary from `tauri dev` has no
    // bundle identifier, and asking for its notification center would throw.
    if (version.majorVersion, version.minorVersion) < (10, 14)
        || NSBundle::mainBundle().bundleIdentifier().is_none()
    {
        return;
    }
    DELEGATE.with(|delegate| {
        let delegate = delegate.get_or_init(|| {
            // SAFETY: NSObject's new initializes the subclass with no ivars.
            unsafe { msg_send![NotificationDelegate::class(), new] }
        });
        UNUserNotificationCenter::currentNotificationCenter()
            .setDelegate(Some(ProtocolObject::from_ref(&**delegate)));
    });
    request_permission(app);
}

fn authorize(on_granted: impl Fn() + 'static) {
    DELEGATE.with(|delegate| {
        if delegate.get().is_none() {
            return;
        }
        let completion = RcBlock::new(move |granted: Bool, error: *mut NSError| {
            log_error(error);
            if granted.as_bool() {
                on_granted();
            }
        });
        UNUserNotificationCenter::currentNotificationCenter()
            .requestAuthorizationWithOptions_completionHandler(
                UNAuthorizationOptions::Alert,
                &completion,
            );
    });
}

pub fn request_permission(app: &AppHandle) {
    let handle = app.clone();
    let _ = app.run_on_main_thread(move || {
        if handle.state::<AppState>().settings.read().notifications {
            authorize(|| {});
        }
    });
}

pub fn show(app: &AppHandle, notice: Notice) {
    let handle = app.clone();
    let _ = app.run_on_main_thread(move || {
        let state = handle.state::<AppState>();
        let lang = {
            let settings = state.settings.read();
            if !settings.notifications {
                return;
            }
            crate::resolve_lang(&settings.language)
        };
        let (title, body) = notice.message(&state, lang);
        // The first event can arrive while the system permission dialog is
        // open. Wait for authorization before scheduling it.
        authorize(move || {
            if handle.state::<AppState>().settings.read().notifications {
                autoreleasepool(|_| post(title, &body));
            }
        });
    });
}

fn post(title: &str, body: &str) {
    let content = UNMutableNotificationContent::new();
    content.setTitle(&NSString::from_str(title));
    content.setBody(&NSString::from_str(body));
    let id = NSString::from_str(&uuid::Uuid::new_v4().to_string());
    let request = UNNotificationRequest::requestWithIdentifier_content_trigger(&id, &content, None);
    let completion = RcBlock::new(log_error);
    UNUserNotificationCenter::currentNotificationCenter()
        .addNotificationRequest_withCompletionHandler(&request, Some(&completion));
}

fn log_error(error: *mut NSError) {
    // SAFETY: UserNotifications keeps any non-null error alive for this callback.
    if let Some(error) = unsafe { error.as_ref() } {
        eprintln!("уведомление macOS: {}", error.localizedDescription());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registers_the_foreground_notification_callback() {
        let selector = objc2::sel!(userNotificationCenter:willPresentNotification:withCompletionHandler:);
        assert!(NotificationDelegate::class().instance_method(selector).is_some());
    }

    #[test]
    fn announces_verified_connection_loss_and_recovery() {
        let mut status = Status {
            state: ConnState::Connected,
            active_id: "selected".into(),
            routed_id: "routed".into(),
            ..Status::default()
        };
        assert_eq!(transition((ConnState::Connecting, Link::Connecting), &status), None);

        status.link = Link::Up;
        assert_eq!(
            transition((ConnState::Connected, Link::Connecting), &status),
            Some(Notice::Connected("routed".into()))
        );
        assert_eq!(transition((ConnState::Connected, Link::Up), &status), None);
        assert_eq!(transition((ConnState::Connected, Link::Switching), &status), None);

        status.link = Link::Down;
        assert_eq!(
            transition((ConnState::Connected, Link::Up), &status),
            Some(Notice::Unreachable("routed".into()))
        );
        assert_eq!(transition((ConnState::Connected, Link::Down), &status), None);

        status.link = Link::Up;
        assert_eq!(
            transition((ConnState::Connected, Link::Down), &status),
            Some(Notice::Recovered("routed".into()))
        );
    }

    #[test]
    fn announces_disconnect_and_error_only_on_transition() {
        let mut status = Status::default();
        assert_eq!(transition((ConnState::Disconnected, Link::Connecting), &status), None);
        assert_eq!(
            transition((ConnState::Connected, Link::Up), &status),
            Some(Notice::Disconnected)
        );

        status.state = ConnState::Error;
        status.message = "port in use".into();
        assert_eq!(
            transition((ConnState::Connecting, Link::Connecting), &status),
            Some(Notice::Error("port in use".into()))
        );
        assert_eq!(transition((ConnState::Error, Link::Connecting), &status), None);
    }
}
