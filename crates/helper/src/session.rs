//! One VPN run, from the app's request until everything is cleaned up.

use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{self, Write};
use std::net::Shutdown;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{Receiver, Sender};
use std::thread;
use std::time::{Duration, Instant};

use culvert_core::names::{self, Offer, Plan, Server};
use culvert_core::profile::{ProfileError, render_checked};
use culvert_core::wireguard::{Tunnel, is_wireguard};
use serde::Deserialize;
use serde_json::json;

use crate::dns::{has_ipv6, internet_path};
use crate::events::{report_internet_path, report_names, send};
use crate::hook;
use crate::input::{Input, forward_lines};
use crate::keeper::NameKeeper;
use crate::openvpn::OpenVpn;
use crate::own_program;
use crate::wireguard;

pub const DEVICE: &str = "culvert0";
const START_TIMEOUT: Duration = Duration::from_secs(10);
const STOP_TIMEOUT: Duration = Duration::from_secs(8);
const POLL_EVERY: Duration = Duration::from_millis(25);
const MAX_LOG_LINE: usize = 2000;
const MAX_CUSTOM_SERVERS: usize = 8;
const MAX_CUSTOM_DOMAINS: usize = 50;

#[derive(Deserialize)]
pub struct Request {
    config: String,
    names: Option<NamesChoice>,
    #[serde(default)]
    pub all_traffic: bool,
}

impl Request {
    /// The DNS settings to use, or none if the user wants DNS left alone.
    pub fn offer(&self, offered: Offer) -> Option<Offer> {
        let automatic = NamesChoice::default();
        let choice = self.names.as_ref().unwrap_or(&automatic);
        let mut offer = match choice.mode {
            NamesMode::Automatic => offered,
            NamesMode::Leave => {
                report_names(Plan::Untouched, &Offer::default(), "");
                return None;
            }
            NamesMode::Custom => {
                let servers = choice.servers.iter().take(MAX_CUSTOM_SERVERS);
                let domains = choice.domains.iter().take(MAX_CUSTOM_DOMAINS);
                Offer {
                    servers: names::unique(servers.filter_map(|each| Server::parse(each))),
                    only_domains: names::unique(
                        domains.filter_map(|each| names::valid_domain(each)),
                    ),
                    ..Offer::default()
                }
            }
        };
        offer.vpn_only |= self.all_traffic;
        Some(offer)
    }
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct NamesChoice {
    mode: NamesMode,
    servers: Vec<String>,
    domains: Vec<String>,
}

#[derive(Deserialize, Default, Clone, Copy)]
#[serde(rename_all = "lowercase")]
enum NamesMode {
    #[default]
    Automatic,
    Custom,
    Leave,
}

#[derive(Deserialize)]
#[serde(tag = "command", rename_all = "lowercase")]
pub enum Instruction {
    Disconnect,
    Answer {
        realm: String,
        username: Option<String>,
        password: String,
    },
}

pub enum Failure {
    Profile(ProfileError),
    OpenVpnMissing,
    System(io::Error),
}

impl From<io::Error> for Failure {
    fn from(error: io::Error) -> Self {
        Failure::System(error)
    }
}

fn start(
    request: &str,
    run_directory: &Path,
    queue: Sender<Input>,
    inputs: &Receiver<Input>,
) -> Result<(), Failure> {
    let request: Request = serde_json::from_str(request).map_err(io::Error::from)?;
    if is_wireguard(&request.config) {
        let tunnel = Tunnel::parse(&request.config).map_err(Failure::Profile)?;
        return wireguard::run(request, tunnel, inputs);
    }
    Session::start(request, run_directory, queue)?.serve(inputs)
}

/// Runs the VPN until it ends or the app wants it to stop. Problems are reported to the app.
pub fn run(request: &str, run_directory: &Path, queue: Sender<Input>, inputs: Receiver<Input>) {
    let outcome = start(request, run_directory, queue, &inputs);
    match outcome {
        Ok(()) => {}
        Err(Failure::Profile(error)) => {
            send(json!({"event": "problem", "code": "profile", "detail": error.to_string()}))
        }
        Err(Failure::OpenVpnMissing) => {
            send(json!({"event": "problem", "code": "openvpn-missing", "detail": ""}))
        }
        Err(Failure::System(error)) => {
            for input in inputs.try_iter() {
                if let Input::Log(line) = input {
                    log(&line);
                }
            }
            send(json!({"event": "log", "line": format!("culvert-helper: {error}")}));
        }
    }
}

pub fn log(line: &str) {
    let line: String = line.chars().take(MAX_LOG_LINE).collect();
    send(json!({"event": "log", "line": line}));
}

fn management_quote(text: &str) -> Result<String, ProfileError> {
    if text.contains(['\r', '\n', '\0']) {
        return Err(ProfileError::new(
            "A username or password can’t contain line breaks.",
        ));
    }
    Ok(format!(
        "\"{}\"",
        text.replace('\\', "\\\\").replace('"', "\\\"")
    ))
}

fn is_realm(text: &str) -> bool {
    (1..=40).contains(&text.len())
        && text
            .bytes()
            .all(|each| each.is_ascii_alphanumeric() || each == b' ')
}

/// A private folder that is deleted with everything in it.
pub struct SessionDirectory(pub PathBuf);

impl SessionDirectory {
    pub fn create(parent: &Path) -> io::Result<Self> {
        let path = parent.join("session");
        match fs::remove_dir_all(&path) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
            _ => {}
        }
        DirBuilder::new().mode(0o700).create(&path)?;
        Ok(Self(path))
    }
}

impl Drop for SessionDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// OpenVPN itself, stopped politely when dropped.
struct Process(Child);

impl Process {
    fn has_ended(&mut self) -> bool {
        !matches!(self.0.try_wait(), Ok(None))
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        let deadline = Instant::now() + STOP_TIMEOUT;
        while !self.has_ended() && Instant::now() < deadline {
            thread::sleep(POLL_EVERY);
        }
        if !self.has_ended() {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

/// OpenVPN's control connection. OpenVPN stops by itself when this closes.
struct Management(UnixStream);

impl Management {
    fn tell(&mut self, line: &str) -> io::Result<()> {
        self.0.write_all(format!("{line}\n").as_bytes())
    }
}

impl Drop for Management {
    fn drop(&mut self) {
        let _ = self.tell("signal SIGTERM");
        let _ = self.0.shutdown(Shutdown::Write);
    }
}

struct Session {
    keeper: Option<NameKeeper>,
    management: Management,
    _process: Process,
    directory: SessionDirectory,
    config: String,
    request: Request,
}

impl Session {
    fn start(
        request: Request,
        run_directory: &Path,
        queue: Sender<Input>,
    ) -> Result<Self, Failure> {
        let config = render_checked(&request.config).map_err(Failure::Profile)?;
        let program = OpenVpn::find().ok_or(Failure::OpenVpnMissing)?;
        let directory = SessionDirectory::create(run_directory)?;
        let config_path = directory.0.join("profile.ovpn");
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&config_path)?
            .write_all(config.as_bytes())?;
        let socket_path = directory.0.join("control");
        let listener = UnixListener::bind(&socket_path)?;
        let mut command = openvpn_command(&program, &config, &config_path, &socket_path)?;
        if request.all_traffic {
            command.args(all_traffic_options(&config));
        }
        let mut child = command.current_dir(&directory.0).spawn()?;
        if let Some(output) = child.stdout.take() {
            forward_lines(output, queue.clone(), Input::Log, Input::LogClosed);
        }
        let mut process = Process(child);
        let stream = accept(&listener, &mut process)?;
        forward_lines(
            stream.try_clone()?,
            queue,
            Input::Management,
            Input::ManagementClosed,
        );
        let mut management = Management(stream);
        for command in ["state on", "bytecount 2", "hold release"] {
            management.tell(command)?;
        }
        Ok(Self {
            keeper: None,
            management,
            _process: process,
            directory,
            config,
            request,
        })
    }

    fn serve(&mut self, inputs: &Receiver<Input>) -> Result<(), Failure> {
        for input in inputs {
            match input {
                Input::AppClosed | Input::Signal | Input::LogClosed => return Ok(()),
                Input::ManagementClosed => self.keeper = None,
                Input::Log(line) => log(&line),
                Input::Management(line) => self.on_management(&line)?,
                Input::App(line) => match serde_json::from_str(&line) {
                    Ok(Instruction::Disconnect) => return Ok(()),
                    Ok(Instruction::Answer {
                        realm,
                        username,
                        password,
                    }) if is_realm(&realm) => {
                        self.answer(&realm, username.as_deref(), &password)?;
                    }
                    _ => {}
                },
            }
        }
        Ok(())
    }

    fn answer(
        &mut self,
        realm: &str,
        username: Option<&str>,
        password: &str,
    ) -> Result<(), Failure> {
        let password = management_quote(password).map_err(Failure::Profile)?;
        if let Some(username) = username {
            let username = management_quote(username).map_err(Failure::Profile)?;
            self.management
                .tell(&format!("username \"{realm}\" {username}"))?;
        }
        self.management
            .tell(&format!("password \"{realm}\" {password}"))?;
        Ok(())
    }

    fn on_management(&mut self, line: &str) -> io::Result<()> {
        let Some((kind, rest)) = line.split_once(':') else {
            return Ok(());
        };
        match kind {
            ">STATE" => self.on_state(rest),
            ">PASSWORD" => send(json!({"event": "password", "request": rest})),
            ">FATAL" => send(json!({"event": "fatal", "detail": rest})),
            ">HOLD" => self.management.tell("hold release")?,
            ">BYTECOUNT" => {
                if let Some((received, sent)) = rest.split_once(',') {
                    let count = |text: &str| text.parse::<u64>().unwrap_or_default();
                    send(
                        json!({"event": "traffic", "received": count(received), "sent": count(sent)}),
                    );
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn on_state(&mut self, fields: &str) {
        let fields: Vec<&str> = fields.split(',').collect();
        let field = |index: usize| fields.get(index).copied().unwrap_or_default();
        let address = if field(3).is_empty() {
            field(8)
        } else {
            field(3)
        };
        send(json!({"event": "state", "state": field(1), "detail": field(2), "address": address}));
        match field(1) {
            "CONNECTED" => self.look_after_names(),
            "RECONNECTING" | "EXITING" => self.keeper = None,
            _ => {}
        }
    }

    fn look_after_names(&mut self) {
        self.keeper = None;
        report_internet_path(internet_path(DEVICE));
        let offer = self.request.offer(self.offered_by_vpn());
        self.keeper = offer.map(|offer| NameKeeper::start(DEVICE, offer));
    }

    fn offered_by_vpn(&self) -> Offer {
        let mut offer = names::offer_from_environment(&hook::recorded(&self.directory.0));
        offer.vpn_only |= self.config.lines().any(|line| line == "block-outside-dns");
        offer
    }
}

/// Sends websites and IPv6 into the VPN, also while it reconnects.
///
/// A VPN without IPv6 gets a private address, so that IPv6 traffic cannot go around it.
fn all_traffic_options(config: &str) -> Vec<&'static str> {
    let mut options = vec!["--persist-tun", "--redirect-gateway", "def1"];
    if has_ipv6() {
        options.push("ipv6");
        if !config
            .lines()
            .any(|line| line.starts_with("ifconfig-ipv6 "))
        {
            options.extend([
                "--ifconfig-ipv6",
                "fdc5:1c5e:7a11::2/64",
                "fdc5:1c5e:7a11::1",
            ]);
        }
    }
    options
}

fn openvpn_command(
    program: &OpenVpn,
    config: &str,
    config_path: &Path,
    socket_path: &Path,
) -> io::Result<Command> {
    let hook = own_program()?;
    let mut command = program.command();
    command
        .arg("--config")
        .arg(config_path)
        .args(["--dev", DEVICE]);
    if !config.lines().any(|line| line.starts_with("dev-type ")) {
        command.args(["--dev-type", "tun"]);
    }
    command.args([
        "--verb",
        "3",
        "--suppress-timestamps",
        "--script-security",
        "2",
    ]);
    if program.has_dns_hook() {
        command.arg("--dns-updown").arg(hook);
    } else {
        command.arg("--up").arg(hook).arg("--up-restart");
    }
    command
        .args(["--auth-retry", "interact", "--management"])
        .arg(socket_path)
        .arg("unix");
    command.args([
        "--management-client",
        "--management-query-passwords",
        "--management-hold",
    ]);
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());
    Ok(command)
}

fn accept(listener: &UnixListener, process: &mut Process) -> io::Result<UnixStream> {
    listener.set_nonblocking(true)?;
    let deadline = Instant::now() + START_TIMEOUT;
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                stream.set_nonblocking(false)?;
                return Ok(stream);
            }
            Err(error) if error.kind() != io::ErrorKind::WouldBlock => return Err(error),
            Err(_) if process.has_ended() => {
                return Err(io::Error::other("OpenVPN refused to start"));
            }
            Err(_) if Instant::now() > deadline => {
                let _ = process.0.kill();
                return Err(io::ErrorKind::TimedOut.into());
            }
            Err(_) => thread::sleep(POLL_EVERY),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn answers_cannot_add_commands() {
        assert_eq!(management_quote(r#"p"a\ss"#).unwrap(), r#""p\"a\\ss""#);
        assert!(management_quote("a\nsignal SIGUSR1").is_err());
        assert!(!is_realm("Auth\" \"x"));
        assert!(is_realm("Private Key"));
    }
}
