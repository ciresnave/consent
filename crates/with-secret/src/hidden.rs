// SPDX-License-Identifier: MIT OR Apache-2.0
//! Hidden console input for `vault set`. It reads a secret VALUE the person
//! types, never an approval. Tested under a pseudo-terminal in
//! `tests/hidden_console.rs`.

/// One line typed at the console, not echoed. `prompt` goes to stderr.
#[cfg(windows)]
pub fn read_hidden(prompt: &str) -> Result<String, String> {
    use windows_sys::Win32::System::Console::{
        GetConsoleMode, GetStdHandle, SetConsoleMode, ENABLE_ECHO_INPUT, STD_INPUT_HANDLE,
    };
    eprint!("{prompt}");
    let h = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
    let mut mode = 0;
    unsafe { GetConsoleMode(h, &mut mode) };
    unsafe { SetConsoleMode(h, mode & !ENABLE_ECHO_INPUT) };
    let mut line = String::new();
    let r = std::io::stdin().read_line(&mut line);
    unsafe { SetConsoleMode(h, mode) };
    eprintln!();
    r.map_err(|e| e.to_string())?;
    Ok(line.trim_end_matches(['\r', '\n']).to_string())
}

/// Unix: echo off on the controlling terminal, restored afterwards. The
/// person types a secret VALUE here; it is not an approval (see the stdin
/// allowlist in `user-request/tests/no_terminal_channel.rs`).
#[cfg(unix)]
pub fn read_hidden(prompt: &str) -> Result<String, String> {
    /// Puts the saved terminal mode back when dropped, so an error or a panic
    /// cannot leave echo off. (A fatal signal still can: no handler is set.)
    struct Restore(Option<libc::termios>);
    impl Drop for Restore {
        fn drop(&mut self) {
            if let Some(t) = &self.0 {
                unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, t) };
            }
        }
    }
    eprint!("{prompt}");
    let fd = libc::STDIN_FILENO;
    let mut saved: libc::termios = unsafe { std::mem::zeroed() };
    let have = unsafe { libc::tcgetattr(fd, &mut saved) } == 0;
    let _restore = Restore(have.then_some(saved));
    if have {
        let mut quiet = saved;
        quiet.c_lflag &= !libc::ECHO;
        unsafe { libc::tcsetattr(fd, libc::TCSANOW, &quiet) };
    }
    let mut line = String::new();
    let r = std::io::stdin().read_line(&mut line);
    drop(_restore);
    eprintln!();
    r.map_err(|e| e.to_string())?;
    Ok(line.trim_end_matches(['\r', '\n']).to_string())
}

#[cfg(not(any(windows, unix)))]
pub fn read_hidden(_: &str) -> Result<String, String> {
    Err("vault set is not supported on this platform".into())
}
