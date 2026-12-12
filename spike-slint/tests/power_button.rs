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
    let shield = frame(300);
    let center = || (68..112).flat_map(|y| (68..112).map(move |x| y * 180 + x));
    // У выключателя меняется цвет, но силуэт должен вернуться к исходному.
    let shape_diff = |pixels: &[Rgb8Pixel]| {
        center()
            .filter(|&i| (pixels[i].g > 120) != (off[i].g > 120))
            .count()
    };
    assert!(shape_diff(&shield) > 200, "после проверки появляется щит");
    assert!(transition != shield && transition != waiting);
    assert!(
        shape_diff(&frame(900)) > 200,
        "щит должен успеть задержаться"
    );
    frame(150);
    let fading = frame(130);
    let on = frame(180);
    assert!(
        shape_diff(&on) < 70,
        "щит должен уступить место выключателю"
    );
    assert!(fading != shield && fading != on);
    assert!(on != off, "подсветка остаётся включённой");
    for _ in 0..89 {
        let next = frame(100);
        assert!(shape_diff(&next) < 70, "пульсация не должна возвращать щит");
    }
    let dim = frame(100);
    assert!(on != dim, "подсветка обода должна меняться");
    assert!(
        center().all(|i| on[i].g.abs_diff(dim[i].g) < 20),
        "значок питания должен оставаться стабильным"
    );

    data.set_hero(Hero::Reconnecting);
    frame(0);
    assert!(
        frame(300) != frame(40),
        "при смене сервера дуга снова движется"
    );
    data.set_hero(Hero::Connected);
    frame(0);
    assert!(
        shape_diff(&frame(500)) > 200,
        "новое подключение подтверждается снова"
    );
    data.set_hero(Hero::Down);
    frame(0);
    assert!(frame(300) == frame(400));
    data.set_connected(false);
    data.set_hero(Hero::Disconnected);
    frame(0);
    assert!(frame(300) == off);
}
