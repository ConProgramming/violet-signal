// SPDX-License-Identifier: AGPL-3.0-only
use signal_live_messages::fixture;
use violet::{
    Canvas, Screen,
    faceplate::{self as fp, Typography, studio as st},
};
fn show(screen: &mut Screen, canvas: &mut Canvas, fonts: &Typography, title: &str, detail: &str) {
    st::page(canvas);
    st::name(canvas, fonts, "Signal store proof", st::NAME_TOP);
    st::tile(canvas, 12., 110., 336., 160., st::TILE);
    st::words(canvas, fonts, title, 30., 124., 300., st::INK);
    st::words(canvas, fonts, detail, 30., 167., 300., st::SOFT);
    fp::home_indicator(canvas);
    screen.show_all(canvas);
}
fn main() {
    let mut screen = Screen::open().expect("screen");
    let fonts = Typography::load();
    let mut canvas = screen.canvas();
    show(
        &mut screen,
        &mut canvas,
        &fonts,
        "Testing protected store",
        "Synthetic local messages only",
    );
    std::thread::sleep(std::time::Duration::from_millis(700));
    match futures_executor::block_on(fixture::exercise_guest()) {
        Ok(restored) => show(
            &mut screen,
            &mut canvas,
            &fonts,
            "PASS",
            if restored {
                "Reopened journals · replay denied"
            } else {
                "Encrypted send and reply · replay denied"
            },
        ),
        Err(error) => {
            eprintln!("Signal native synthetic fixture FAIL: {error}");
            show(&mut screen, &mut canvas, &fonts, "FAIL", "See app log");
        }
    }
    if let Ok(events) = violet::events() {
        while let Ok(event) = events.recv() {
            if event.kind == violet::device::LIFECYCLE && event.value == violet::device::QUIT {
                break;
            }
        }
    }
}
