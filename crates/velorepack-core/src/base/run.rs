//! Running the official exe to read a collector's settings back.

use std::ffi::OsString;
use std::fs::File;
use std::io::{self, Read};
use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use crate::Error;
use crate::container::MAX_PLAIN;

const TIMEOUT: Duration = Duration::from_secs(60);
/// Win32 `CREATE_NO_WINDOW`.
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Has the official exe print the settings inside `collector`. The caller has
/// checked `exe` and keeps it locked. The collector is only read.
pub(super) fn show_config(exe: &Path, collector: &Path) -> Result<Vec<u8>, Error> {
    let collector = std::path::absolute(collector)?;
    // Gives a readable error for a file that is missing or locked.
    drop(File::open(&collector)?);
    let names = std::env::vars_os().map(|(name, _)| name);
    capture(
        show_config_command(exe, &collector, names),
        TIMEOUT,
        MAX_PLAIN,
    )
}

/// `environment` lists the names of the variables that the process would inherit.
fn show_config_command(
    exe: &Path,
    collector: &Path,
    environment: impl Iterator<Item = OsString>,
) -> Command {
    let mut command = Command::new(exe);
    command
        .args(["config", "show", "--embedded_config"])
        .arg(collector);
    // VELOCIRAPTOR_CONFIG and VELOCIRAPTOR_LITERAL_CONFIG are other sources of settings.
    for name in environment {
        let upper = name.to_string_lossy().to_ascii_uppercase();
        if upper.starts_with("VELOCIRAPTOR_") {
            command.env_remove(name);
        }
    }
    command
}

/// Ends the process on every way out, so that none is left behind.
struct KillOnDrop(Child);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        // Both fail only if the process has already ended.
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Runs the command to its end and returns its stdout. Neither output stream ever
/// becomes part of an error, because both may contain passwords.
fn capture(mut command: Command, timeout: Duration, max_len: usize) -> Result<Vec<u8>, Error> {
    let deadline = Instant::now() + timeout;
    let mut child = KillOnDrop(
        command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()?,
    );
    let stdout = child.0.stdout.take().expect("stdout is piped");
    let mut stderr = child.0.stderr.take().expect("stderr is piped");

    // Each stream has its own thread: a full pipe would otherwise block the process.
    thread::spawn(move || io::copy(&mut stderr, &mut io::sink()));
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        let mut out = Vec::new();
        // One byte past the limit, so that overflow is not mistaken for the end.
        let read = stdout.take(max_len as u64 + 1).read_to_end(&mut out);
        // Fails only if the caller has already given up.
        let _ = sender.send(read.map(|_| out));
    });

    let out = receiver
        .recv_timeout(timeout)
        .map_err(|_| Error::ShowConfigTimeout)??;
    if out.len() > max_len {
        return Err(Error::ConfigTooBig);
    }
    // The process has closed its stdout, so it is about to end.
    let status = loop {
        if let Some(status) = child.0.try_wait()? {
            break status;
        }
        if Instant::now() >= deadline {
            return Err(Error::ShowConfigTimeout);
        }
        thread::sleep(Duration::from_millis(10));
    };
    match status.code() {
        Some(0) => Ok(out),
        code => Err(Error::ShowConfigFailed(code.unwrap_or(-1))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cmd(script: &str) -> Command {
        let mut command = Command::new("cmd");
        command.args(["/d", "/c", script]);
        command
    }

    const LONG: Duration = Duration::from_secs(30);

    #[test]
    fn builds_exactly_the_documented_command() {
        let names = ["Path", "VELOCIRAPTOR_CONFIG", "Velociraptor_Literal_Config"];
        let command = show_config_command(
            Path::new(r"C:\base dir\velo.exe"),
            Path::new(r"D:\case 1\a & b.exe"),
            names.into_iter().map(OsString::from),
        );
        assert_eq!(command.get_program(), r"C:\base dir\velo.exe");
        assert_eq!(
            command.get_args().collect::<Vec<_>>(),
            [
                "config",
                "show",
                "--embedded_config",
                r"D:\case 1\a & b.exe"
            ]
        );
        let removed: Vec<_> = command.get_envs().collect();
        assert_eq!(removed.len(), 2);
        assert!(
            removed
                .iter()
                .all(|(name, value)| { value.is_none() && !name.eq_ignore_ascii_case("path") })
        );
    }

    #[test]
    fn returns_stdout_while_draining_a_full_stderr() {
        // About 160 KB of stderr, far more than a pipe holds.
        let line = "x".repeat(80);
        let script = format!("(for /L %i in (1,1,2000) do @echo {line} 1>&2) & echo done");
        let out = capture(cmd(&script), LONG, 1000).unwrap();
        assert_eq!(out.trim_ascii(), b"done");
    }

    #[test]
    fn failure_names_the_exit_code_and_no_output() {
        let script = "echo hunter2& echo hunter2 1>&2& exit 3";
        let error = capture(cmd(script), LONG, 1000).unwrap_err();
        assert!(matches!(error, Error::ShowConfigFailed(3)));
        let text = format!("{error} {error:?}");
        assert!(!text.contains("hunter2") && text.contains('3'));
    }

    #[test]
    fn stops_at_the_output_limit() {
        let out = capture(cmd("echo 12345678"), LONG, 10).unwrap();
        assert_eq!(out, b"12345678\r\n");
        let endless = "for /L %i in (0,0,1) do @echo 12345678";
        let result = capture(cmd(endless), LONG, 10);
        assert!(matches!(result, Err(Error::ConfigTooBig)));
    }

    #[test]
    fn kills_a_process_that_takes_too_long() {
        let started = Instant::now();
        let mut ping = Command::new("ping");
        ping.args(["-n", "30", "127.0.0.1"]);
        let result = capture(ping, Duration::from_millis(300), 100_000);
        assert!(matches!(result, Err(Error::ShowConfigTimeout)));
        assert!(started.elapsed() < Duration::from_secs(10));
    }
}
