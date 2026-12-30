//! Turns OpenVPN's technical output into sentences for people who don't know OpenVPN.

use culvert_core::names::Plan;

use crate::connection::InternetPath;

pub const GAVE_UP: &str = "The connection stopped. Open the log to see why.";
pub const NOT_INSTALLED: &str = "Culvert isn’t installed properly. Install it again.";
pub const NO_PERMISSION: &str = "Culvert didn’t get permission to change your network. Install it with the installer, or allow it when asked.";

const MAX_DETAIL: usize = 200;
const MAX_LISTED_DOMAINS: usize = 5;

const LOG_PROBLEMS: &[(&[&str], &str)] = &[
    (
        &["wireguard: the server isn't answering"],
        "The VPN server isn’t answering. It may be down, this network may block it, or your access has ended.",
    ),
    (
        &["unknown device type", "ip link: operation not supported"],
        "Your system can’t create a WireGuard connection. Restarting the computer often fixes this after an update.",
    ),
    (
        &["cannot resolve host address"],
        "The VPN server’s address can’t be found. Check your internet connection.",
    ),
    (
        &["tls key negotiation failed", "tls handshake failed"],
        "The VPN server isn’t answering. It may be down, or this network may block it.",
    ),
    (
        &["connection refused"],
        "The VPN server refused the connection. It may be down.",
    ),
    (
        &[
            "network is unreachable",
            "no route to host",
            "network unreachable",
        ],
        "You don’t seem to be connected to the internet.",
    ),
    (
        &["certificate has expired", "certificate is not yet valid"],
        "The certificate in this file has expired. Ask for a newer version of the file.",
    ),
    (
        &[
            "verify error",
            "verify ku error",
            "verify eku error",
            "verify x509name error",
            "certificate verify failed",
        ],
        "The server’s identity can’t be confirmed, so Culvert didn’t connect. Ask whoever gave you the file for a new version.",
    ),
    (
        &["private key password verification failed", "bad decrypt"],
        "That password doesn’t unlock the key in this file.",
    ),
    (
        &[
            "cannot load certificate",
            "cannot load inline certificate",
            "cannot load ca",
            "cannot load private key",
            "cannot load key",
            "pem_read",
        ],
        "A certificate or key in this file is damaged. Try downloading the file again.",
    ),
    (
        &[
            "ca md too weak",
            "ee key too small",
            "unsupported certificate purpose",
        ],
        "The certificate in this file is too old to be accepted. Ask for a newer version of the file.",
    ),
    (
        &["failed to negotiate cipher", "cipher negotiation failed"],
        "This file and the VPN server don’t agree on encryption. Ask for a newer version of the file.",
    ),
    (
        &[
            "cannot open tun/tap dev",
            "cannot allocate tun/tap",
            "cannot ioctl tunsetiff",
        ],
        "Your system can’t create the VPN connection. Restarting the computer often fixes this after an update.",
    ),
];

pub fn explain_log_line(line: &str) -> Option<String> {
    if let Some((_, detail)) = line.split_once("Options error: ") {
        return Some(format!(
            "OpenVPN doesn’t accept something in this file: {}",
            shorten(detail)
        ));
    }
    let line = line.to_lowercase();
    let known = LOG_PROBLEMS
        .iter()
        .find(|(patterns, _)| patterns.iter().any(|pattern| line.contains(pattern)));
    known.map(|(_, message)| message.to_string())
}

pub fn explain_step(state: &str) -> &'static str {
    match state {
        "SET_UP" => "Enter your password to finish setting up Culvert. You only do this once.",
        "RESOLVE" => "Looking for the server…",
        "TCP_CONNECT" | "WAIT" => "Reaching the server…",
        "AUTH" => "Signing in…",
        "GET_CONFIG" => "Getting settings…",
        "ASSIGN_IP" | "ADD_ROUTES" => "Almost there…",
        "RECONNECTING" => "Reconnecting…",
        _ => "Connecting…",
    }
}

pub fn explain_helper_problem(code: &str, detail: &str) -> String {
    match code {
        "openvpn-missing" => {
            "OpenVPN isn’t installed. Install the package named “openvpn” with your software app, then try again.".into()
        }
        "pkexec-missing" => {
            "Your system can’t ask for your password. Install the package named “pkexec” with your software app, then try again.".into()
        }
        "busy" => "Another person on this computer is already using Culvert.".into(),
        _ => detail.into(),
    }
}

fn shorten(text: &str) -> String {
    text.chars().take(MAX_DETAIL).collect()
}

/// A short verdict on DNS and the explanation under it.
pub fn explain_names(
    plan: Plan,
    servers: &[String],
    domains: &[String],
    detail: &str,
    all_traffic: bool,
) -> String {
    let (verdict, explanation) = match plan {
        Plan::Everything => ("Working", "This VPN’s DNS looks up every name."),
        Plan::Both => ("Working", "Websites and names inside this VPN both work."),
        Plan::OnlyDomains => ("Working", "This VPN’s DNS is used for its own names only."),
        Plan::NotAnswering => (
            "Using your normal DNS",
            "This VPN’s DNS isn’t answering. Culvert keeps checking and switches when it does.",
        ),
        Plan::InternalOnly => (
            "Partly working",
            "This VPN’s DNS only knows its own names, and this system can’t use two at once. Turn on systemd-resolved to use both.",
        ),
        Plan::NotProvided => (
            "Using your normal DNS",
            "This VPN didn’t send any DNS settings.",
        ),
        Plan::Untouched => (
            "Using your normal DNS",
            "You chose not to change DNS for this VPN.",
        ),
        Plan::Failed => ("Not working", "The DNS settings couldn’t be changed."),
    };
    let mut lines = vec![verdict.to_string(), explanation.to_string()];
    if plan == Plan::OnlyDomains && !domains.is_empty() {
        let listed: Vec<&str> = domains
            .iter()
            .take(MAX_LISTED_DOMAINS)
            .map(String::as_str)
            .collect();
        lines[1] = format!("This VPN’s DNS is used for {}.", listed.join(", "));
    }
    if plan == Plan::NotProvided && all_traffic {
        lines[1] = "This VPN didn’t send its DNS, so names are still looked up outside it. Type your company’s DNS servers below.".into();
    }
    if !detail.is_empty() {
        lines[1] += &format!(" ({})", shorten(detail));
    }
    if !servers.is_empty() {
        lines.push(format!("VPN DNS: {}", servers.join(", ")));
    }
    lines.join("\n")
}

/// Where websites go, and whether that breaks the user's wish to send everything through the VPN.
pub fn explain_internet(path: InternetPath, all_traffic: bool) -> &'static str {
    match (path, all_traffic) {
        (InternetPath::Vpn, _) => "Everything goes through this VPN.",
        (InternetPath::Partly, false) => {
            "Most traffic goes through this VPN. Some websites (IPv6) go around it."
        }
        (InternetPath::Outside, false) => {
            "Only what belongs to this VPN goes through it. Websites use your normal internet."
        }
        (_, true) => {
            "Not everything goes through this VPN, although you asked for it. Turn it off and on again, or open the log."
        }
    }
}

pub fn duration(seconds: u64) -> String {
    match (seconds / 3600, seconds / 60 % 60) {
        (0, 0) => "just now".into(),
        (0, minutes) => format!("{minutes} min"),
        (hours, minutes) => format!("{hours} h {minutes} min"),
    }
}

pub fn data_size(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut size = bytes as f64;
    let mut unit = 0;
    while size >= 1000.0 && unit < UNITS.len() - 1 {
        size /= 1000.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{size:.1} {}", UNITS[unit])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_problems_are_explained() {
        let explained = |line| explain_log_line(line).unwrap_or_default();
        assert!(
            explained("TLS Error: TLS key negotiation failed to occur within 60 seconds")
                .contains("isn’t answering")
        );
        assert!(explained("Options error: bad thing").contains("bad thing"));
        assert_eq!(explain_log_line("Initialization Sequence Completed"), None);
        assert_eq!(explain_log_line("VERIFY OK: depth=0"), None);
    }

    #[test]
    fn numbers_are_easy_to_read() {
        assert_eq!(
            (data_size(999), data_size(48_211_223)),
            ("999 B".into(), "48.2 MB".into())
        );
        assert_eq!(
            (duration(5), duration(760), duration(7260)),
            ("just now".into(), "12 min".into(), "2 h 1 min".into())
        );
    }
}
