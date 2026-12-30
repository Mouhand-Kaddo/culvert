//! The only part of Culvert that runs as root.
//!
//! It reads JSON lines from the app on standard input, runs OpenVPN or WireGuard, and writes JSON
//! lines back. When the app goes away for any reason, standard input closes, the VPN
//! stops and the computer's normal DNS returns. See `docs/helper-protocol.md`.

mod dns;
mod events;
mod hook;
mod input;
mod keeper;
mod netlink;
mod openvpn;
mod session;
mod wireguard;

use std::fs::{self, DirBuilder, File, Permissions, TryLockError};
use std::io;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::mpsc;

use serde_json::json;
use signal_hook::consts::{SIGHUP, SIGINT, SIGTERM};

use crate::events::send;
use crate::input::Input;

pub const RUN_DIRECTORY: &str = "/run/culvert";
pub const SAFE_PATH: &str = "/usr/sbin:/usr/bin:/sbin:/bin:/run/current-system/sw/bin";

/// The command that starts this helper. The Flatpak app starts it through a script that names itself.
pub fn own_program() -> io::Result<PathBuf> {
    match std::env::var_os("CULVERT_HELPER") {
        Some(script) => Ok(script.into()),
        None => std::env::current_exe(),
    }
}

fn hold_lock() -> io::Result<Option<File>> {
    let directory = Path::new(RUN_DIRECTORY);
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(directory)?;
    fs::set_permissions(directory, Permissions::from_mode(0o700))?;
    let lock = File::create(directory.join("lock"))?;
    match lock.try_lock() {
        Ok(()) => Ok(Some(lock)),
        Err(TryLockError::WouldBlock) => Ok(None),
        Err(TryLockError::Error(error)) => Err(error),
    }
}

fn serve() -> io::Result<()> {
    let Some(_lock) = hold_lock()? else {
        send(json!({"event": "problem", "code": "busy", "detail": ""}));
        return Ok(());
    };
    let _ = dns::Shortcut::system().restore();
    let _ = dns::ResolvConf::system().remove();
    wireguard::remove_device();
    let (sender, inputs) = mpsc::channel();
    input::forward_lines(io::stdin(), sender.clone(), Input::App, Input::AppClosed);
    input::forward_signals(&[SIGTERM, SIGINT, SIGHUP], sender.clone())?;
    let Ok(Input::App(request)) = inputs.recv() else {
        return Ok(());
    };
    session::run(&request, Path::new(RUN_DIRECTORY), sender, inputs);
    send(json!({"event": "ended"}));
    Ok(())
}

fn main() -> ExitCode {
    let runs_as_root = fs::metadata("/proc/self").is_ok_and(|process| process.uid() == 0);
    if !runs_as_root {
        eprintln!("culvert-helper must run as root");
        return ExitCode::FAILURE;
    }
    let outcome = match hook::call_from_openvpn() {
        Some(call) => hook::record(call),
        None => serve(),
    };
    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("culvert-helper: {error}");
            ExitCode::FAILURE
        }
    }
}
