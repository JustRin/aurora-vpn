//! Проверяем кадры кнопки на программном рендере. Часы управляются тестом,
//! чтобы не зависеть от частоты кадров и скорости машины.

use std::cell::Cell;
use std::rc::Rc;
use std::time::Duration;

use slint::platform::software_renderer::{MinimalSoftwareWindow, RepaintBufferType};
use slint::platform::{Platform, WindowAdapter};
use slint::Rgb8Pixel;

slint::slint! {
    import { PowerButton } from "ui/power.slint";
    import { Theme } from "ui/theme.slint";
    export { Data } from "ui/data.slint";

    export component PowerWindow inherits Window {
        width: 180px;
        height: 180px;
        background: Theme.bg;
        PowerButton { x: 24px; y: 24px; }
    }
}

struct TestPlatform(Rc<MinimalSoftwareWindow>, Rc<Cell<Duration>>);

impl Platform for TestPlatform {
    fn create_window_adapter(&self) -> Result<Rc<dyn WindowAdapter>, slint::PlatformError> {
        Ok(self.0.clone())
    }

    fn duration_since_start(&self) -> Duration {
        self.1.get()
    }
}

#[test]
fn power_button_reflects_server_verification() {
    let window = MinimalSoftwareWindow::new(RepaintBufferType::ReusedBuffer);
    let clock = Rc::new(Cell::new(Duration::ZERO));
    slint::platform::set_platform(Box::new(TestPlatform(window.clone(), clock.clone()))).unwrap();
    let ui = PowerWindow::new().unwrap();
    window.set_size(slint::PhysicalSize::new(180, 180));
    ui.show().unwrap();
    let data = ui.global::<Data>();
    let mut buffer = vec![Rgb8Pixel::new(0, 0, 0); 180 * 180];
    let mut frame = |ms| {
        clock.set(clock.get() + Duration::from_millis(ms));
        slint::platform::update_timers_and_animations();
        window.draw_if_needed(|renderer| {
            renderer.render(&mut buffer, 180);
        });
        buffer.clone()
    };

    let off = frame(0);
    assert!(off == frame(400));
    data.set_hero(Hero::Connecting);
    frame(0);
    assert!(
        frame(300) != frame(40),
        "при запуске туннеля дуга должна двигаться"
    );
    data.set_connected(true);
    let waiting = frame(40);
    assert!(
        waiting != frame(40),
        "дуга должна двигаться до ответа сервера"
    );

    data.set_hero(Hero::Connected);
    frame(0);
    let transition = frame(200);
    let on = frame(300);
    let center = || (68..112).flat_map(|y| (68..112).map(move |x| y * 180 + x));
    let changed = center()
        .filter(|&i| on[i].g.abs_diff(off[i].g) > 80)
        .count();
    assert!(changed > 200, "значок питания должен смениться щитом");
    assert!(transition != on && transition != waiting);
    for _ in 0..20 {
        frame(100);
    }
    let dim = frame(100);
    assert!(on != dim, "подсветка обода должна меняться");
    assert!(
        center().all(|i| on[i].g.abs_diff(dim[i].g) < 20),
        "щит должен оставаться стабильным"
    );

    data.set_hero(Hero::Reconnecting);
    frame(0);
    assert!(
        frame(300) != frame(40),
        "при смене сервера дуга снова движется"
    );
    data.set_hero(Hero::Down);
    frame(0);
    assert!(frame(300) == frame(400));
    data.set_connected(false);
    data.set_hero(Hero::Disconnected);
    frame(0);
    assert!(frame(300) == off);
}
