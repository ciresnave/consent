// SPDX-License-Identifier: MIT OR Apache-2.0
//! `hidden::read_hidden` under a real pseudo-terminal.
//!
//! The child is this test binary running `child`, which calls the reader and
//! nothing else. It is never `with-secret vault set`: with the entry
//! comparison broken, two different entries would go on to a real Windows
//! Hello dialog.

use std::io::{Read, Write};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use portable_pty::{native_pty_system, CommandBuilder, PtySize};
use with_secret::hidden::read_hidden;
use with_secret::vault_ops::read_twice;

const CHILD: &str = "HIDDEN_CONSOLE_CHILD";

#[cfg(windows)]
fn echo_is_on() -> bool {
    use windows_sys::Win32::System::Console::{
        GetConsoleMode, GetStdHandle, ENABLE_ECHO_INPUT, STD_INPUT_HANDLE,
    };
    let mut mode = 0;
    let ok = unsafe { GetConsoleMode(GetStdHandle(STD_INPUT_HANDLE), &mut mode) };
    ok != 0 && mode & ENABLE_ECHO_INPUT != 0
}

#[cfg(unix)]
fn echo_is_on() -> bool {
    let mut t: libc::termios = unsafe { std::mem::zeroed() };
    let ok = unsafe { libc::tcgetattr(libc::STDIN_FILENO, &mut t) };
    ok == 0 && t.c_lflag & libc::ECHO != 0
}

/// Does nothing unless the tests below started it.
#[test]
fn child() {
    if std::env::var_os(CHILD).is_none() {
        return;
    }
    match read_twice(read_hidden) {
        // reversed, so the value itself appears only if the terminal echoed it
        Ok(v) => println!("GOT<{}>", v.chars().rev().collect::<String>()),
        Err(e) => println!("ERR<{e}>"),
    }
    println!("ECHO<{}>", echo_is_on());
    println!("END<>");
}

/// Everything the terminal showed while `first` and `second` were typed.
fn typed(first: &str, second: &str) -> String {
    let pair = native_pty_system()
        .openpty(PtySize {
            rows: 50,
            cols: 200,
            pixel_width: 0,
            pixel_height: 0,
        })
        .unwrap();
    let mut cmd = CommandBuilder::new(std::env::current_exe().unwrap());
    cmd.args(["child", "--exact", "--nocapture", "--test-threads=1"]);
    cmd.env(CHILD, "1");
    let mut child = pair.slave.spawn_command(cmd).unwrap();
    let mut reader = pair.master.try_clone_reader().unwrap();
    let mut writer = pair.master.take_writer().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let sink = seen.clone();
    std::thread::spawn(move || {
        let mut buf = [0; 1024];
        while let Ok(n @ 1..) = reader.read(&mut buf) {
            sink.lock().unwrap().extend_from_slice(&buf[..n]);
        }
    });
    let text = || String::from_utf8_lossy(&seen.lock().unwrap()).into_owned();
    let mut answered = false;
    let mut wait_for = |what: &str, writer: &mut Box<dyn Write + Send>| {
        let deadline = Instant::now() + Duration::from_secs(20);
        while !text().contains(what) {
            // ConPTY asks where the cursor is and waits for the answer
            if !answered && text().contains("\x1b[6n") {
                writer.write_all(b"\x1b[1;1R").unwrap();
                answered = true;
            }
            if Instant::now() > deadline {
                let _ = child.kill();
                panic!("never saw {what:?} in {:?}", text());
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    };
    for (prompt, value) in [("Value (not echoed): ", first), ("Again: ", second)] {
        wait_for(prompt, &mut writer);
        // the prompt is printed just before echo is turned off
        std::thread::sleep(Duration::from_millis(500));
        writer.write_all(format!("{value}\r").as_bytes()).unwrap();
    }
    wait_for("END<>", &mut writer);
    child.wait().unwrap();
    text()
}

#[test]
fn a_value_typed_twice_is_read_and_never_shown() {
    let shown = typed("typed-value-123", "typed-value-123");
    assert!(shown.contains("GOT<321-eulav-depyt>"), "{shown:?}");
    assert!(!shown.contains("typed-value-123"), "echoed: {shown:?}");
    assert!(shown.contains("ECHO<true>"), "echo left off: {shown:?}");
}

#[test]
fn two_different_entries_are_refused_at_a_console() {
    let shown = typed("first-entry-abc", "second-entry-xyz");
    assert!(shown.contains("ERR<the two entries differ>"), "{shown:?}");
    assert!(!shown.contains("first-entry-abc"), "echoed: {shown:?}");
    assert!(!shown.contains("second-entry-xyz"), "echoed: {shown:?}");
}
