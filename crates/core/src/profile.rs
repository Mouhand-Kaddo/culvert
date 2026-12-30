//! Reads .ovpn files and reduces them to settings that are safe to run as root.
//!
//! [`prepare`] runs as the user at import time: it pulls referenced certificate files
//! into the profile and drops settings that cannot work here. [`render_checked`] runs
//! again inside the root helper and refuses anything `prepare` would not produce.

use std::fmt;

use crate::wireguard;

pub const MAX_PROFILE_BYTES: usize = 1024 * 1024;
const MAX_LINE_BYTES: usize = 250;
const MAX_ARGUMENTS: usize = 15;
const MAX_LISTED_UNKNOWN: usize = 200;

const INLINE_FILES: &[&str] = &[
    "ca",
    "cert",
    "key",
    "extra-certs",
    "pkcs12",
    "tls-auth",
    "tls-crypt",
    "tls-crypt-v2",
    "crl-verify",
    "secret",
    "peer-fingerprint",
];
const BINARY_FILES: &[&str] = &["pkcs12"];
const FILES_WITH_KEY_DIRECTION: &[&str] = &["tls-auth", "secret"];

const CONNECTION_SETTINGS: &[&str] = &[
    "remote",
    "proto",
    "port",
    "rport",
    "lport",
    "nobind",
    "bind",
    "float",
    "local",
    "connect-retry",
    "connect-retry-max",
    "connect-timeout",
    "server-poll-timeout",
    "explicit-exit-notify",
    "fragment",
    "mssfix",
    "tun-mtu",
    "tun-mtu-extra",
    "tun-mtu-max",
    "link-mtu",
    "mtu-disc",
    "http-proxy",
    "http-proxy-option",
    "socks-proxy",
    "key-direction",
];
const GENERAL_SETTINGS: &[&str] = &[
    "client",
    "pull",
    "tls-client",
    "dev-type",
    "proto-force",
    "remote-random",
    "remote-random-hostname",
    "resolv-retry",
    "persist-key",
    "persist-tun",
    "persist-local-ip",
    "persist-remote-ip",
    "remote-cert-tls",
    "remote-cert-ku",
    "remote-cert-eku",
    "verify-x509-name",
    "verify-hash",
    "x509-username-field",
    "tls-version-min",
    "tls-version-max",
    "tls-cipher",
    "tls-ciphersuites",
    "tls-groups",
    "ecdh-curve",
    "tls-cert-profile",
    "cipher",
    "data-ciphers",
    "ncp-ciphers",
    "data-ciphers-fallback",
    "auth",
    "auth-nocache",
    "auth-user-pass",
    "static-challenge",
    "comp-lzo",
    "compress",
    "comp-noadapt",
    "allow-compression",
    "keepalive",
    "ping",
    "ping-restart",
    "ping-exit",
    "ping-timer-rem",
    "inactive",
    "mtu-test",
    "sndbuf",
    "rcvbuf",
    "txqueuelen",
    "socket-flags",
    "fast-io",
    "reneg-sec",
    "reneg-bytes",
    "reneg-pkts",
    "hand-window",
    "tran-window",
    "tls-timeout",
    "tls-exit",
    "replay-window",
    "mute-replay-warnings",
    "route",
    "route-ipv6",
    "route-gateway",
    "route-metric",
    "route-delay",
    "route-nopull",
    "redirect-gateway",
    "redirect-private",
    "block-ipv6",
    "allow-pull-fqdn",
    "pull-filter",
    "ifconfig",
    "ifconfig-ipv6",
    "ifconfig-nowarn",
    "topology",
    "dhcp-option",
    "dns",
    "block-outside-dns",
    "max-routes",
    "passtos",
    "compat-mode",
    "disable-dco",
    "providers",
    "setenv",
    "ignore-unknown-option",
    "peer-fingerprint",
];
const SAFE_PROVIDERS: &[&str] = &["legacy", "default"];

const QUIETLY_DROPPED: &[&str] = &[
    "dev",
    "dev-node",
    "verb",
    "mute",
    "user",
    "group",
    "daemon",
    "log",
    "log-append",
    "status",
    "status-version",
    "writepid",
    "syslog",
    "suppress-timestamps",
    "script-security",
    "management",
    "management-query-passwords",
    "management-hold",
    "management-client",
    "management-forget-disconnect",
    "management-signal",
    "management-log-cache",
    "auth-retry",
    "askpass",
    "nice",
    "mlock",
    "up-delay",
    "up-restart",
    "down-pre",
    "machine-readable-output",
    "route-method",
    "ip-win32",
    "dhcp-renew",
    "dhcp-release",
    "dhcp-pre-release",
    "tap-sleep",
    "windows-driver",
    "win-sys",
    "show-net-up",
    "register-dns",
    "pause-exit",
    "service",
    "allow-nonadmin",
    "ncp-disable",
    "no-replay",
    "dh",
];
const SCRIPT_SETTINGS: &[&str] = &[
    "up",
    "down",
    "route-up",
    "route-pre-down",
    "ipchange",
    "tls-verify",
    "plugin",
    "auth-user-pass-verify",
    "client-connect",
    "client-disconnect",
    "learn-address",
    "dns-updown",
    "iproute",
    "client-crresponse",
    "tls-crypt-v2-verify",
];

pub(crate) const SCRIPTS_NOTE: &str =
    "This file wanted to run its own scripts. Culvert left them out to keep your computer safe.";
const SMART_CARD: &str =
    "This VPN needs a smart card or security key, which Culvert can’t use yet.";

/// A problem with a profile, worded for the person importing it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileError(pub String);

impl ProfileError {
    pub fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

impl fmt::Display for ProfileError {
    fn fmt(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for ProfileError {}

type Result<T> = std::result::Result<T, ProfileError>;

/// A self-contained profile, ready to save.
#[derive(Debug, Clone, Default)]
pub struct Prepared {
    pub text: String,
    pub notes: Vec<String>,
    pub missing: Vec<String>,
    pub username: String,
    pub password: String,
}

#[derive(Debug, Clone)]
struct Setting {
    name: String,
    value: Value,
}

#[derive(Debug, Clone)]
enum Value {
    Arguments(Vec<String>),
    Block(String),
}

impl Setting {
    fn plain(name: &str, arguments: &[&str]) -> Self {
        let arguments = arguments.iter().map(|each| each.to_string()).collect();
        Self {
            name: name.into(),
            value: Value::Arguments(arguments),
        }
    }

    fn block(name: &str, contents: String) -> Self {
        Self {
            name: name.into(),
            value: Value::Block(contents),
        }
    }

    fn arguments(&self) -> &[String] {
        match &self.value {
            Value::Arguments(arguments) => arguments,
            Value::Block(_) => &[],
        }
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Scope {
    Profile,
    Connection,
}

impl Scope {
    fn allows(self, name: &str) -> bool {
        CONNECTION_SETTINGS.contains(&name)
            || self == Scope::Profile && GENERAL_SETTINGS.contains(&name)
    }
}

fn split_line(line: &str) -> Result<Vec<String>> {
    let mut words = Vec::new();
    let mut current: Option<String> = None;
    let mut quote = None;
    let mut characters = line.chars();
    while let Some(character) = characters.next() {
        match (character, quote) {
            ('\\', Some('"') | None) => {
                let escaped = characters.next();
                let escaped = escaped
                    .ok_or_else(|| ProfileError::new("A line in this file ends unexpectedly."))?;
                current.get_or_insert_default().push(escaped);
            }
            (_, Some(open)) if character == open => quote = None,
            (_, Some(_)) => current.get_or_insert_default().push(character),
            ('"' | '\'', None) => {
                quote = Some(character);
                current.get_or_insert_default();
            }
            ('#' | ';', None) if current.is_none() => break,
            (_, None) if character.is_whitespace() => words.extend(current.take()),
            (_, None) => current.get_or_insert_default().push(character),
        }
    }
    if quote.is_some() {
        return Err(ProfileError::new(
            "A line in this file is missing a closing quote.",
        ));
    }
    words.extend(current);
    Ok(words)
}

fn block_opening(line: &str) -> Option<&str> {
    let name = line.trim().strip_prefix('<')?.strip_suffix('>')?;
    let is_name = !name.is_empty()
        && name
            .chars()
            .all(|each| each.is_ascii_alphanumeric() || each == '-');
    is_name.then_some(name)
}

fn closes_block(line: &str, name: &str) -> bool {
    line.trim_start()
        .strip_prefix("</")
        .and_then(|rest| rest.strip_prefix(name))
        .is_some_and(|rest| rest.starts_with('>'))
}

fn parse(text: &str) -> Result<Vec<Setting>> {
    if text.len() > MAX_PROFILE_BYTES {
        return Err(ProfileError::new("This file is too big to be a VPN file."));
    }
    if text.contains('\0') {
        return Err(ProfileError::new("This doesn’t look like a VPN file."));
    }
    let text = text
        .trim_start_matches('\u{feff}')
        .replace("\r\n", "\n")
        .replace('\r', "\n");
    let mut lines = text.lines();
    let mut settings = Vec::new();
    while let Some(line) = lines.next() {
        if let Some(name) = block_opening(line) {
            settings.push(Setting::block(name, read_block(&mut lines, name)?));
            continue;
        }
        let mut words = split_line(line)?.into_iter();
        if let Some(name) = words.next() {
            let name = name.strip_prefix("--").unwrap_or(&name).to_string();
            settings.push(Setting {
                name,
                value: Value::Arguments(words.collect()),
            });
        }
    }
    Ok(settings)
}

fn read_block<'a>(lines: &mut impl Iterator<Item = &'a str>, name: &str) -> Result<String> {
    let mut body = String::new();
    for line in lines {
        if closes_block(line, name) {
            return Ok(body);
        }
        body.push_str(line);
        body.push('\n');
    }
    Err(ProfileError::new(format!(
        "The “{name}” part of this file is cut off. Try downloading it again."
    )))
}

fn quote(word: &str) -> String {
    format!("\"{}\"", word.replace('\\', "\\\\").replace('"', "\\\""))
}

fn render(settings: &[Setting]) -> Result<String> {
    let mut output = String::new();
    for Setting { name, value } in settings {
        match value {
            Value::Block(contents) => {
                output += &format!("<{name}>\n{}\n</{name}>\n", contents.trim_end_matches('\n'));
            }
            Value::Arguments(arguments) => {
                let line = arguments
                    .iter()
                    .fold(name.clone(), |line, each| line + " " + &quote(each));
                if line.len() > MAX_LINE_BYTES || arguments.len() > MAX_ARGUMENTS {
                    return Err(ProfileError::new(format!(
                        "The “{}” line in this file is too long.",
                        shorten(name)
                    )));
                }
                output += &line;
                output.push('\n');
            }
        }
    }
    Ok(output)
}

fn shorten(name: &str) -> String {
    name.chars().take(40).collect()
}

fn is_safe_variable(name: &str) -> bool {
    name.strip_prefix("UV_").is_some_and(|rest| {
        (1..=60).contains(&rest.len())
            && rest
                .chars()
                .all(|each| each.is_ascii_alphanumeric() || each == '_')
    })
}

fn problem_with(setting: &Setting, scope: Scope) -> Option<&'static str> {
    let name = setting.name.as_str();
    let arguments = match &setting.value {
        Value::Block(contents) if name == "connection" && scope == Scope::Profile => {
            return match parse(contents) {
                Ok(inner) => inner
                    .iter()
                    .find_map(|each| problem_with(each, Scope::Connection)),
                Err(_) => Some("unreadable block"),
            };
        }
        Value::Block(_) => {
            let is_allowed = scope == Scope::Profile && INLINE_FILES.contains(&name);
            return (!is_allowed).then_some("inline block");
        }
        Value::Arguments(arguments) => arguments,
    };
    let reads_a_file = match name {
        "auth-user-pass" => !arguments.is_empty(),
        "socks-proxy" => arguments.len() > 2,
        "http-proxy" => arguments
            .get(2)
            .is_some_and(|each| each != "auto" && each != "auto-nct"),
        _ => false,
    };
    if !scope.allows(name) {
        Some("not an allowed setting")
    } else if arguments
        .iter()
        .any(|each| each.contains(|character: char| character.is_ascii_control()))
    {
        Some("control characters")
    } else if reads_a_file {
        Some("reads a file")
    } else if name == "providers"
        && !arguments
            .iter()
            .all(|each| SAFE_PROVIDERS.contains(&each.as_str()))
    {
        Some("loads a library")
    } else if name == "setenv" && !(arguments.len() == 2 && is_safe_variable(&arguments[0])) {
        Some("sets an unsafe variable")
    } else {
        None
    }
}

/// Returns OpenVPN configuration rebuilt from `text`, or an error if any setting is not allowed.
pub fn render_checked(text: &str) -> Result<String> {
    let mut settings = parse(text)?;
    for setting in &mut settings {
        if let Some(problem) = problem_with(setting, Scope::Profile) {
            let name = shorten(&setting.name);
            return Err(ProfileError::new(format!(
                "The setting “{name}” is not allowed ({problem})."
            )));
        }
        if let ("connection", Value::Block(contents)) = (setting.name.as_str(), &setting.value) {
            setting.value = Value::Block(render(&parse(contents)?)?);
        }
    }
    render(&settings)
}

fn unsupported(name: &str) -> Option<&'static str> {
    Some(match name {
        "cryptoapicert" => {
            "This VPN uses a certificate stored inside Windows. Ask for a version that has the certificate in the file."
        }
        "pkcs11-id" | "pkcs11-providers" => SMART_CARD,
        "capath" => {
            "This VPN points to a folder of certificates. Ask for a version with everything in one file."
        }
        "config" => "This file only points to another file. Add that other file instead.",
        _ => return None,
    })
}

type ReadFile<'a> = &'a dyn Fn(&str) -> Option<Vec<u8>>;

struct Preparation<'a> {
    read_file: ReadFile<'a>,
    kept: Vec<Setting>,
    unknown: Vec<String>,
    result: Prepared,
}

fn push_new(list: &mut Vec<String>, item: &str) {
    if !list.iter().any(|each| each == item) {
        list.push(item.to_string());
    }
}

/// The last part of a path written in Windows or Linux style.
pub fn base_name(path: &str) -> &str {
    path.rsplit(['/', '\\']).next().unwrap_or(path)
}

impl<'a> Preparation<'a> {
    fn new(read_file: ReadFile<'a>) -> Self {
        Self {
            read_file,
            kept: Vec::new(),
            unknown: Vec::new(),
            result: Prepared::default(),
        }
    }

    fn add(&mut self, mut setting: Setting) -> Result<()> {
        if let ("setenv", [first, name, rest @ ..]) = (setting.name.as_str(), setting.arguments())
            && first == "opt"
        {
            setting = Setting {
                name: name.clone(),
                value: Value::Arguments(rest.to_vec()),
            };
        }
        let name = setting.name.clone();
        let name = name.as_str();
        if let Some(message) = unsupported(name) {
            return Err(ProfileError::new(message));
        }
        if name == "dev"
            && setting
                .arguments()
                .first()
                .is_some_and(|each| each.starts_with("tap"))
        {
            self.kept.push(Setting::plain("dev-type", &["tap"]));
        }
        if QUIETLY_DROPPED.contains(&name) {
            return Ok(());
        }
        let is_block = matches!(setting.value, Value::Block(_));
        let names_a_file = INLINE_FILES.contains(&name)
            && name != "peer-fingerprint"
            && !setting.arguments().is_empty();
        if SCRIPT_SETTINGS.contains(&name) {
            push_new(&mut self.result.notes, SCRIPTS_NOTE);
        } else if name == "connection" && is_block {
            self.add_connection(&setting)?;
        } else if name == "auth-user-pass" {
            self.add_login(&setting);
        } else if is_block && INLINE_FILES.contains(&name) {
            self.kept.push(setting);
        } else if is_block {
            self.unknown.push(name.to_string());
        } else if names_a_file {
            self.add_file(&setting)?;
        } else if name == "ns-cert-type" {
            self.kept
                .push(Setting::plain("remote-cert-tls", &["server"]));
        } else {
            self.add_plain(setting);
        }
        Ok(())
    }

    fn add_connection(&mut self, setting: &Setting) -> Result<()> {
        let Value::Block(contents) = &setting.value else {
            return Ok(());
        };
        let mut inner = Preparation::new(self.read_file);
        for each in parse(contents)? {
            inner.add(each)?;
        }
        for note in &inner.result.notes {
            push_new(&mut self.result.notes, note);
        }
        self.unknown.append(&mut inner.unknown);
        inner
            .kept
            .retain(|each| CONNECTION_SETTINGS.contains(&each.name.as_str()));
        self.kept
            .push(Setting::block("connection", render(&inner.kept)?));
        Ok(())
    }

    fn add_login(&mut self, setting: &Setting) {
        let login = match &setting.value {
            Value::Block(contents) => Some(contents.clone()),
            Value::Arguments(arguments) => arguments
                .first()
                .and_then(|path| (self.read_file)(path))
                .map(|contents| String::from_utf8_lossy(&contents).into_owned()),
        };
        if let Some(login) = login {
            let mut lines = login.lines();
            self.result.username = lines.next().unwrap_or_default().trim().to_string();
            self.result.password = lines.next().unwrap_or_default().to_string();
        }
        self.kept.push(Setting::plain("auth-user-pass", &[]));
    }

    fn add_file(&mut self, setting: &Setting) -> Result<()> {
        let name = setting.name.as_str();
        let path = &setting.arguments()[0];
        if path == "[inline]" {
            return Ok(());
        }
        let Some(contents) = (self.read_file)(path) else {
            push_new(&mut self.result.missing, base_name(path));
            return Ok(());
        };
        let block = if BINARY_FILES.contains(&name) {
            encode_base64_lines(&contents)
        } else {
            String::from_utf8_lossy(&contents)
                .replace("\r\n", "\n")
                .replace('\r', "\n")
        };
        if block.lines().any(|line| closes_block(line, name)) {
            return Err(ProfileError::new(
                "One of the certificate files is damaged.",
            ));
        }
        self.kept.push(Setting::block(name, block));
        if let (true, Some(direction)) = (
            FILES_WITH_KEY_DIRECTION.contains(&name),
            setting.arguments().get(1),
        ) {
            self.kept
                .push(Setting::plain("key-direction", &[direction]));
        }
        Ok(())
    }

    fn add_plain(&mut self, mut setting: Setting) {
        if let Value::Arguments(arguments) = &mut setting.value {
            match setting.name.as_str() {
                "http-proxy" if arguments.len() > 2 => arguments[2] = "auto".into(),
                "socks-proxy" => arguments.truncate(2),
                _ => {}
            }
        }
        match problem_with(&setting, Scope::Profile) {
            None => self.kept.push(setting),
            Some(_) if setting.name == "setenv" => {}
            Some(_) => self.unknown.push(setting.name),
        }
    }

    fn has_any(&self, names: &[&str]) -> bool {
        self.kept
            .iter()
            .any(|each| names.contains(&each.name.as_str()))
    }

    fn finish(mut self) -> Result<Prepared> {
        if !self.has_any(&["remote", "connection"]) {
            return Err(ProfileError::new(
                "This doesn’t look like a VPN file. It doesn’t say which server to connect to.",
            ));
        }
        if !self.has_any(&["data-ciphers", "ncp-ciphers", "data-ciphers-fallback"]) {
            let cipher = self
                .kept
                .iter()
                .find(|each| each.name == "cipher")
                .and_then(|each| each.arguments().first());
            if let Some(cipher) = cipher
                .filter(|each| each.to_ascii_uppercase().starts_with("AES-"))
                .cloned()
            {
                self.kept
                    .push(Setting::plain("data-ciphers-fallback", &[&cipher]));
            }
        }
        if !self.unknown.is_empty() {
            let mut names = Vec::new();
            for name in &self.unknown {
                push_new(&mut names, &shorten(name));
            }
            let names: String = names.join(", ").chars().take(MAX_LISTED_UNKNOWN).collect();
            self.result.notes.push(format!(
                "Some settings in this file don’t work here and were left out: {names}"
            ));
        }
        self.result.text = render(&self.kept)?;
        if self.result.missing.is_empty() {
            render_checked(&self.result.text)?;
        }
        Ok(self.result)
    }
}

/// Turns an .ovpn or WireGuard .conf file into a self-contained profile.
///
/// `read_file` receives a path as written in the profile and returns its contents, if available.
pub fn prepare(text: &str, read_file: ReadFile) -> Result<Prepared> {
    if text.len() <= MAX_PROFILE_BYTES && wireguard::is_wireguard(text) {
        return wireguard::prepare(text);
    }
    let mut preparation = Preparation::new(read_file);
    for setting in parse(text)? {
        preparation.add(setting)?;
    }
    preparation.finish()
}

fn encode_base64_lines(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut output = String::new();
    for line in bytes.chunks(48) {
        for group in line.chunks(3) {
            let bits = group
                .iter()
                .fold(0u32, |bits, byte| bits << 8 | u32::from(*byte))
                << (8 * (3 - group.len()));
            for position in 0..4 {
                let index = (bits >> (18 - 6 * position) & 63) as usize;
                output.push(if position <= group.len() {
                    ALPHABET[index] as char
                } else {
                    '='
                });
            }
        }
        output.push('\n');
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASIC: &str = "client\nremote vpn.example.com 1194 udp\n";

    fn with_files<'a>(files: &'a [(&'a str, &'a [u8])]) -> impl Fn(&str) -> Option<Vec<u8>> + 'a {
        move |path| {
            files
                .iter()
                .find(|(name, _)| *name == path)
                .map(|(_, contents)| contents.to_vec())
        }
    }

    fn prepared(extra: &str) -> Prepared {
        prepare(&format!("{BASIC}{extra}"), &|_| None).unwrap()
    }

    #[test]
    fn certificate_files_are_pulled_into_the_profile() {
        let files = with_files(&[("C:\\vpn\\ca.crt", b"CERT\r\n"), ("ta.key", b"KEY\n")]);
        let text = prepare(
            &format!("{BASIC}ca \"C:\\\\vpn\\\\ca.crt\"\ntls-auth ta.key 1\n"),
            &files,
        )
        .unwrap()
        .text;
        assert!(text.contains("<ca>\nCERT\n</ca>"));
        assert!(text.contains("<tls-auth>\nKEY\n</tls-auth>"));
        assert!(text.contains("key-direction \"1\""));
    }

    #[test]
    fn binary_files_are_encoded() {
        let files = with_files(&[("me.p12", b"\x00\xffab")]);
        assert!(
            prepare(&format!("{BASIC}pkcs12 me.p12\n"), &files)
                .unwrap()
                .text
                .contains("<pkcs12>\nAP9hYg==\n</pkcs12>")
        );
    }

    #[test]
    fn missing_files_are_named() {
        assert_eq!(
            prepared("ca certs/ca.crt\nkey me.key\n").missing,
            ["ca.crt", "me.key"]
        );
    }

    #[test]
    fn scripts_are_left_out_and_mentioned() {
        let prepared = prepared("script-security 2\nup /tmp/evil.sh\nplugin /tmp/evil.so\n");
        assert!(!prepared.text.contains("evil"));
        assert_eq!(prepared.notes.len(), 1);
    }

    #[test]
    fn windows_settings_disappear_without_a_note() {
        let prepared = prepared("register-dns\nroute-method exe\nblock-outside-dns\n");
        assert!(prepared.notes.is_empty());
        assert!(prepared.text.contains("block-outside-dns"));
    }

    #[test]
    fn saved_login_is_returned_separately() {
        let files = with_files(&[("login.txt", b"sam\r\nsecret\r\n")]);
        let prepared = prepare(&format!("{BASIC}auth-user-pass login.txt\n"), &files).unwrap();
        assert_eq!(
            (prepared.username.as_str(), prepared.password.as_str()),
            ("sam", "secret")
        );
        assert!(!prepared.text.contains("secret"));
    }

    #[test]
    fn old_servers_keep_their_cipher() {
        assert!(
            prepared("cipher AES-256-CBC\n")
                .text
                .contains("data-ciphers-fallback \"AES-256-CBC\"")
        );
    }

    #[test]
    fn tap_devices_are_remembered() {
        assert!(prepared("dev tap0\n").text.contains("dev-type \"tap\""));
    }

    #[test]
    fn connection_blocks_are_filtered() {
        let text = "client\n<connection>\nremote a.example 1194\nup /tmp/evil\n</connection>\n";
        let text = prepare(text, &|_| None).unwrap().text;
        assert!(text.contains("remote \"a.example\" \"1194\""));
        assert!(!text.contains("evil"));
    }

    #[test]
    fn files_that_are_not_profiles_are_refused() {
        let long = format!("remote {}", "a".repeat(400));
        for text in [
            "hello world",
            "",
            "client\n",
            "<ca>\nunfinished",
            "\0\0",
            "\"",
            "remote \\",
            &long,
        ] {
            assert!(prepare(text, &|_| None).is_err(), "{text:?}");
        }
    }

    #[test]
    fn everything_prepare_makes_is_accepted() {
        let text = prepared("setenv opt block-outside-dns\nsetenv UV_ID 12\nhttp-proxy proxy 80 secrets.txt basic\npeer-fingerprint AA:BB\n").text;
        assert_eq!(render_checked(&text).unwrap(), text);
    }

    #[test]
    fn root_refuses_dangerous_settings() {
        for line in [
            "up /tmp/x",
            "--up /tmp/x",
            "\tup /tmp/x",
            "\"up\" /tmp/x",
            "plugin x.so",
            "ca /etc/shadow",
            "auth-user-pass /etc/shadow",
            "setenv LD_PRELOAD /tmp/x.so",
            "setenv opt up /tmp/x",
            "providers /tmp/evil",
            "http-proxy h 1 /etc/shadow",
            "socks-proxy h 1 /etc/shadow",
            "iproute /tmp/x",
            "config /tmp/x",
            "log /etc/passwd",
            "management 0.0.0.0 1",
            "cd /tmp",
            "writepid /etc/x",
            "<connection>\nup /tmp/x\n</connection>",
            "<connection>\n<ca>\nx\n</ca>\n</connection>",
            "<up>\nx\n</up>",
            "tmp-dir /home",
            "engine x",
            "dev-node /tmp/x",
            "remote \"a\\\nup b\"",
            "client\rup /tmp/x",
            "<ca>\nx\n  </ca>junk\nup /tmp/x",
            "remote \"a\u{1}b\"",
        ] {
            assert!(
                render_checked(&format!("{BASIC}{line}\n")).is_err(),
                "{line:?}"
            );
        }
    }
}
