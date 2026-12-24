//! Child processes the app owns (Tor): is something already listening, the on/off switch, and a graceful stop.

/// How long the "is something already answering on the port" check waits.
pub const PROBE_TIMEOUT_MS: u64 = 300;

use std::net::{TcpStream, ToSocketAddrs};
use std::process::Child;
#[cfg(unix)]
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// How `stop` ended the process.
#[derive(Debug, PartialEq, Eq)]
pub enum Stopped {
    /// It exited by itself after being asked.
    Graceful,
    /// It did not exit in time (or could not be asked) and was killed.
    Killed,
}

/// Asks `child` to shut down like Ctrl+C, waits up to `grace`, then kills it.
pub fn stop(child: &mut Child, grace: Duration) -> Stopped {
    if child.try_wait().ok().flatten().is_some() {
        return Stopped::Graceful;
    }
    let asked = request_stop(child.id());
    if asked {
        let deadline = Instant::now() + grace;
        while Instant::now() < deadline {
            if child.try_wait().ok().flatten().is_some() {
                return Stopped::Graceful;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
    let _ = child.kill();
    let _ = child.wait();
    Stopped::Killed
}

/// Unix: SIGTERM, which Tor treats like Ctrl+C.
#[cfg(unix)]
fn request_stop(pid: u32) -> bool {
    Command::new("kill").args(["-TERM", &pid.to_string()]).stdout(Stdio::null()).stderr(Stdio::null()).status().is_ok_and(|s| s.success())
}

/// Windows: a console program is stopped with a Ctrl+Break event on its console. The child was started without a window,
/// so this process attaches to its hidden console for a moment, swallows the event itself, sends it, and detaches.
#[cfg(windows)]
fn request_stop(pid: u32) -> bool {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn FreeConsole() -> i32;
        fn AttachConsole(process_id: u32) -> i32;
        fn SetConsoleCtrlHandler(handler: Option<unsafe extern "system" fn(u32) -> i32>, add: i32) -> i32;
        fn GenerateConsoleCtrlEvent(event: u32, process_group: u32) -> i32;
    }
    // Ctrl+Break, not Ctrl+C: a parent can leave Ctrl+C disabled for its children, Ctrl+Break cannot be.
    const CTRL_BREAK_EVENT: u32 = 1;
    // Returning 1 marks every console event as handled, so the event sent below does not end this process too.
    unsafe extern "system" fn swallow(_event: u32) -> i32 {
        1
    }
    // SAFETY: plain kernel32 calls; `swallow` is a valid handler for the whole call.
    // The app is exiting, so losing its own console (if a debug build has one) does no harm.
    unsafe {
        FreeConsole();
        if AttachConsole(pid) == 0 {
            return false;
        }
        SetConsoleCtrlHandler(Some(swallow), 1);
        let sent = GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, 0) != 0;
        std::thread::sleep(Duration::from_millis(100)); // handlers run on another thread; let ours see the event
        SetConsoleCtrlHandler(Some(swallow), 0);
        FreeConsole();
        sent
    }
}

/// An environment switch that turns something off: "off", "0", "false" or "no" (any case, spaces ignored).
pub fn switched_off(value: Option<&str>) -> bool {
    matches!(value.map(|v| v.trim().to_ascii_lowercase()).as_deref(), Some("off" | "0" | "false" | "no"))
}

/// True when a TCP connection to `addr` succeeds, so a process already listens there.
pub fn answering(addr: &str) -> bool {
    let Some(target) = addr.to_socket_addrs().ok().and_then(|mut a| a.next()) else { return false };
    TcpStream::connect_timeout(&target, Duration::from_millis(PROBE_TIMEOUT_MS)).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::{Command, Stdio};

    #[test]
    fn switch_values() {
        assert!(switched_off(Some("off")) && switched_off(Some(" OFF ")) && switched_off(Some("0")) && switched_off(Some("false")));
        assert!(!switched_off(None) && !switched_off(Some("on")) && !switched_off(Some("")));
    }

    #[test]
    fn a_listening_port_is_detected() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        assert!(answering(&addr));
        drop(listener);
        assert!(!answering(&addr));
    }

    const SLEEPER_ENV: &str = "ICEBERG_TEST_SLEEPER";

    /// Not a test by itself: when started as a child with SLEEPER_ENV set it sleeps for a minute (default handling of a
    /// stop request ends it), otherwise it returns at once.
    #[test]
    fn sleeper() {
        if std::env::var_os(SLEEPER_ENV).is_some() {
            std::thread::sleep(Duration::from_secs(60));
        }
    }

    /// A child that would run for a minute unless it is stopped: this test binary running `sleeper`.
    fn long_running() -> Child {
        let mut cmd = Command::new(std::env::current_exe().unwrap());
        cmd.args(["--exact", "proc::tests::sleeper", "--nocapture"]).env(SLEEPER_ENV, "1");
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x0800_0000); // no window, as Tor is started
        }
        cmd.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("a test child")
    }

    #[test]
    fn a_running_process_is_asked_to_stop_and_exits_by_itself() {
        let mut child = long_running();
        std::thread::sleep(Duration::from_millis(500)); // let it start
        let started = Instant::now();
        assert_eq!(stop(&mut child, Duration::from_secs(8)), Stopped::Graceful);
        assert!(started.elapsed() < Duration::from_secs(7), "it waited for the whole grace period");
    }

    #[test]
    fn an_exited_process_counts_as_stopped() {
        let mut child = long_running();
        let _ = child.kill();
        let _ = child.wait();
        assert_eq!(stop(&mut child, Duration::from_secs(1)), Stopped::Graceful);
    }
}
