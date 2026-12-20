use signal_runechat::{model::{ChatEngine, DemoEngine, Delivery}, view::{W,H}, runtime, snapshot, pump, render};
use std::error::Error;
use rune_runtime::TouchPhase;
const APP: &str = "signalchat";

#[cfg(not(target_os = "linux"))]
fn main() -> Result<(), Box<dyn Error>> {
    use std::{fs, path::Path};
    let directory = std::env::args().nth(1).unwrap_or_else(|| "preview".into());
    fs::create_dir_all(&directory)?;
    let mut engine = DemoEngine::new();
    let mut rt = runtime(&engine, Some(1));
    let mut target = vec![0; W as usize * H as usize * 4];
    let save = |name: &str, rt: &mut rune_runtime::Runtime<signal_runechat::view::ChatState>, target: &mut Vec<u8>| -> Result<(), Box<dyn Error>> {
        rt.settle_all();
        render(rt, target, 1.0 / 60.0)?;
        let mut image = format!("P6\n{W} {H}\n255\n").into_bytes();
        for px in target.chunks_exact(4) { image.extend_from_slice(&[px[2], px[1], px[0]]); }
        fs::write(Path::new(&directory).join(format!("{name}.ppm")), image)?;
        fs::write(Path::new(&directory).join(format!("{name}.json")), violet::faceplate::semantics::to_json(&snapshot(rt, APP)))?;
        Ok(())
    };
    let touch_clock = std::cell::Cell::new(0.0f64);
    let tap = |key: &str, rt: &mut rune_runtime::Runtime<signal_runechat::view::ChatState>, target: &mut Vec<u8>, engine: &mut DemoEngine| -> Result<(), Box<dyn Error>> {
        let (x, y) = rt.find(key).ok_or_else(|| format!("Missing control {key}"))?;
        let time = touch_clock.get() + 0.10; touch_clock.set(time + 0.02);
        rt.touch(1, TouchPhase::Started, x, y, time);
        rt.touch(1, TouchPhase::Ended, x, y, time + 0.02);
        render(rt, target, 0.02)?; pump(rt, engine); render(rt, target, 0.02)?;
        Ok(())
    };
    save("conversation", &mut rt, &mut target)?;
    tap("signal.control.composer", &mut rt, &mut target, &mut engine)?;
    save("keyboard", &mut rt, &mut target)?;
    let time = touch_clock.get() + 0.10; touch_clock.set(time + 0.30);
    rt.touch(2, TouchPhase::Started, 350.0, 355.0, time);
    rt.touch(2, TouchPhase::Moved, 350.0, 570.0, time + 0.10);
    rt.touch(2, TouchPhase::Moved, 350.0, 805.0, time + 0.20);
    rt.touch(2, TouchPhase::Ended, 350.0, 805.0, time + 0.30);
    save("scrolling", &mut rt, &mut target)?;
    // A compact viewport can fit this short fixture without scrolling.
    if rt.find("signal.control.latest").is_some() {
        tap("signal.control.latest", &mut rt, &mut target, &mut engine)?;
    }
    for key in ["signal.key.char-68", "signal.key.char-69", "signal.key.period"] {
        tap(key, &mut rt, &mut target, &mut engine)?;
    }
    assert_eq!(rt.state.draft, "hi.");
    save("typed", &mut rt, &mut target)?;
    assert!(!violet::faceplate::semantics::to_json(&snapshot(&rt, APP)).contains("hi."));
    tap("signal.control.send", &mut rt, &mut target, &mut engine)?;
    assert!(rt.state.draft.is_empty());
    assert_eq!(engine.snapshot().conversations[0].messages.last().unwrap().delivery, Delivery::Pending);
    save("pending", &mut rt, &mut target)?;
    tap("signal.control.pause", &mut rt, &mut target, &mut engine)?;
    assert_eq!(engine.snapshot().conversations[0].messages.last().unwrap().delivery, Delivery::Paused);
    save("paused", &mut rt, &mut target)?;
    tap("signal.control.retry", &mut rt, &mut target, &mut engine)?;
    for _ in 0..2 { std::thread::sleep(engine.next_wake().unwrap_or_default() + std::time::Duration::from_millis(5)); pump(&mut rt, &mut engine); }
    assert_eq!(engine.snapshot().conversations[0].messages.last().unwrap().delivery, Delivery::Delivered);
    tap("signal.control.hidekeyboard", &mut rt, &mut target, &mut engine)?;
    save("delivered", &mut rt, &mut target)?;
    let tree = snapshot(&rt, APP);
    let sent = tree.elements.iter().find(|e| e.id == "signal.message.1.7").ok_or("Missing delivery semantic row")?;
    assert_eq!(sent.value.as_deref(), Some("Delivered"));
    assert_eq!(sent.label, "Outgoing message");
    assert!(!sent.enabled);
    let serialized = violet::faceplate::semantics::to_json(&tree);
    assert!(!serialized.contains("hi.") && !serialized.contains("Mira") && !serialized.contains("coffee"));
    tap("signal.control.back", &mut rt, &mut target, &mut engine)?;
    save("inbox", &mut rt, &mut target)?;
    tap("signal.control.new", &mut rt, &mut target, &mut engine)?;
    save("new", &mut rt, &mut target)?;
    tap("signal.key.char-61", &mut rt, &mut target, &mut engine)?;
    tap("signal.control.start", &mut rt, &mut target, &mut engine)?;
    assert_eq!(engine.snapshot().conversations.len(), 3);
    save("new-thread", &mut rt, &mut target)?;
    println!("Rune chat fixture: keyboard, send, pause/resume, delivery, inbox, and new conversation verified; private text omitted from semantic snapshots");
    Ok(())
}

#[cfg(target_os = "linux")]
fn main() -> Result<(), Box<dyn Error>> {
    use std::{fs::{File, OpenOptions}, io::{Read,Write}, os::fd::AsRawFd, time::Instant};
    use violet::{device, keyboard};
    #[cfg(feature = "encrypted-lab")]
    let mut engine = signal_runechat::encrypted_lab::EncryptedLabEngine::open(std::path::Path::new("/data/signalchat"))?;
    #[cfg(not(feature = "encrypted-lab"))]
    let mut engine = DemoEngine::new();
    let mut rt = runtime(&engine, Some(1));
    let mut screen = OpenOptions::new().read(true).write(true).open("/dev/violet/screen")?;
    let mut info = [0u32;6];
    if unsafe { libc::ioctl(screen.as_raw_fd(), 0x5601, info.as_mut_ptr()) } != 0 { return Err(std::io::Error::last_os_error().into()); }
    let bytes = W as usize * H as usize * 4;
    if info[0]!=W || info[1]!=H || info[2]!=W*4 || info[3]!=1 || (info[5] as usize)<bytes { return Err("Invalid Violet screen geometry".into()); }
    let ptr = unsafe { libc::mmap(std::ptr::null_mut(), info[5] as usize, libc::PROT_READ|libc::PROT_WRITE, libc::MAP_SHARED, screen.as_raw_fd(),0) };
    if ptr == libc::MAP_FAILED { return Err(std::io::Error::last_os_error().into()); }
    let target = unsafe { std::slice::from_raw_parts_mut(ptr.cast::<u8>(), bytes) };
    let mut last_frame = Instant::now(); let mut last_tree = None;
    let mut present = |rt: &mut _, target: &mut [u8], screen: &mut File| -> Result<(),Box<dyn Error>> {
        let now = Instant::now(); let dt = now.duration_since(last_frame).as_secs_f64(); last_frame = now;
        render(rt,target,dt)?;
        let mut packet = [0u8;24]; packet[8..12].copy_from_slice(&W.to_le_bytes()); packet[12..16].copy_from_slice(&H.to_le_bytes()); screen.write_all(&packet)?;
        if last_tree.is_none() || !rt.animating() {
            let tree = snapshot(rt, APP);
            if last_tree.as_ref() != Some(&tree) {
                if let Err(e) = violet::faceplate::semantics::publish(&tree) { eprintln!("Signal chat semantic publication unavailable: {e}"); }
                last_tree = Some(tree);
            }
        }
        Ok(())
    };
    let mut events = File::open("/dev/violet/events")?;
    let mut focused = true; let mut raw = [0;24];
    let mut touch_id = 0u64; let mut touch_active = false; let mut last_touch = (0.0, 0.0, 0.0);
    present(&mut rt, target, &mut screen)?;
    loop {
        let timeout = if !focused { -1 } else if rt.animating() { 16 } else {
            rt.next_wake().into_iter().chain(engine.next_wake()).map(|d| d.as_millis().min(i32::MAX as u128) as i32).min().unwrap_or(-1)
        };
        let mut fd = libc::pollfd { fd: events.as_raw_fd(), events: libc::POLLIN, revents: 0 };
        let ready = unsafe { libc::poll(&mut fd, 1, timeout) };
        if ready < 0 { let e = std::io::Error::last_os_error(); if e.kind() == std::io::ErrorKind::Interrupted { continue; } return Err(e.into()); }
        if ready > 0 {
            if events.read_exact(&mut raw).is_err() { break; }
            let word = |at: usize| i32::from_le_bytes(raw[at..at+4].try_into().unwrap());
            let e = device::Event { t_us: u64::from_le_bytes(raw[..8].try_into().unwrap()), kind: u16::from_le_bytes(raw[8..10].try_into().unwrap()), code: u16::from_le_bytes(raw[10..12].try_into().unwrap()), x:word(12), y:word(16), value:word(20) };
            let (x,y) = (e.x as f32, e.y as f32);
            match e.kind {
                device::TOUCH_DOWN => {
                    let time = e.t_us as f64 / 1_000_000.0;
                    touch_id = touch_id.wrapping_add(1); touch_active = true; last_touch = (x,y,time);
                    rt.touch(touch_id, TouchPhase::Started, x, y, time);
                },
                device::TOUCH_MOVE if touch_active => {
                    let time = e.t_us as f64 / 1_000_000.0; last_touch = (x,y,time);
                    rt.touch(touch_id, TouchPhase::Moved, x, y, time);
                },
                device::TOUCH_UP if touch_active => {
                    touch_active = false;
                    rt.touch(touch_id, TouchPhase::Ended, x, y, e.t_us as f64 / 1_000_000.0);
                },
                device::LIFECYCLE => match e.value {
                    device::FOCUS_GAINED => focused = true,
                    device::FOCUS_LOST => {
                        focused = false;
                        if touch_active { touch_active = false; rt.touch(touch_id, TouchPhase::Cancelled, last_touch.0, last_touch.1, last_touch.2); }
                        rt.cancel_pointer(); rt.update(|s,_| s.blur());
                    },
                    device::QUIT => break,
                    _ => continue,
                },
                _ => if let Some(key) = keyboard::from_event(&e) {
                    rt.update(|s,tx| match key { keyboard::Key::Typed(c) => s.typed(c), keyboard::Key::Back => s.backspace(), keyboard::Key::Go => s.submit(tx), _ => {} });
                },
            }
        }
        if focused {
            rt.frame(0.0);
            pump(&mut rt, &mut engine);
            if rt.state.exit_requested { violet::sys("home"); break; }
            present(&mut rt,target,&mut screen)?;
        }
    }
    unsafe { libc::munmap(ptr, info[5] as usize); }
    Ok(())
}
