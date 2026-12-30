//! OpenVPN runs the helper a second time to hand over the VPN's DNS settings.
//!
//! OpenVPN 2.7 cannot pass arguments to this hook, so the call is recognised by its
//! environment, and the settings are saved in the current directory: the session's.

use std::path::Path;
use std::{env, fs, io};

use culvert_core::names::Environment;

const FILE: &str = "dns.json";

pub enum Call {
    Up,
    Down,
}

pub fn call_from_openvpn() -> Option<Call> {
    match env::var("script_type").ok()?.as_str() {
        "up" | "dns-up" => Some(Call::Up),
        "dns-down" => Some(Call::Down),
        _ => None,
    }
}

fn is_about_dns(key: &str) -> bool {
    key.starts_with("dns_") || key.starts_with("foreign_option_")
}

pub fn record(call: Call) -> io::Result<()> {
    match call {
        Call::Up => {
            let settings: Environment = env::vars_os()
                .filter_map(|(key, value)| {
                    Some((key.into_string().ok()?, value.into_string().ok()?))
                })
                .filter(|(key, _)| is_about_dns(key))
                .collect();
            fs::write(FILE, serde_json::to_vec(&settings)?)
        }
        Call::Down => match fs::remove_file(FILE) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
            _ => Ok(()),
        },
    }
}

/// The settings from the last call, or none if the VPN sent nothing.
pub fn recorded(session_directory: &Path) -> Environment {
    fs::read(session_directory.join(FILE))
        .ok()
        .and_then(|contents| serde_json::from_slice(&contents).ok())
        .unwrap_or_default()
}
