//! One WireGuard run. The kernel does the work, so this only sets it up, watches it and cleans up.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::process::{Command, Stdio};
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use culvert_core::names::Offer;
use culvert_core::wireguard::{Network, Peer, Tunnel};
use serde_json::{Value, json};

use crate::dns::{has_ipv6, internet_path};
use crate::events::{report_internet_path, send};
use crate::input::Input;
use crate::keeper::NameKeeper;
use crate::netlink::{Device, Key, PeerSettings, decode_key};
use crate::session::{DEVICE, Failure, Instruction, Request, log};

const DEFAULT_MTU: u16 = 1420;
const KEEPALIVE_SECONDS: u16 = 25;
const CHECK_EVERY: Duration = Duration::from_secs(1);
const RETRY_EVERY: Duration = Duration::from_secs(15);
const HANDSHAKE_LIFETIME_SECONDS: u64 = 185;
const EVERYTHING: [Network; 2] = [
    Network {
        address: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        prefix: 0,
    },
    Network {
        address: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        prefix: 0,
    },
];
const HALVES_IPV4: [&str; 2] = ["0.0.0.0/1", "128.0.0.0/1"];
const HALVES_IPV6: [&str; 2] = ["::/1", "8000::/1"];

fn call(program: &str, arguments: &[&str]) -> io::Result<String> {
    let output = Command::new(program)
        .args(arguments)
        .stdin(Stdio::null())
        .output()?;
    if output.status.success() {
        return Ok(String::from_utf8_lossy(&output.stdout).into_owned());
    }
    let reason = String::from_utf8_lossy(&output.stderr).trim().to_string();
    Err(io::Error::other(format!(
        "{program} {}: {reason}",
        arguments.first().unwrap_or(&"")
    )))
}

fn routes(arguments: &[&str]) -> Vec<Value> {
    let found = call("ip", &[&["-json"], arguments].concat()).unwrap_or_default();
    serde_json::from_str(&found).unwrap_or_default()
}

fn family(address: &IpAddr) -> &'static str {
    if address.is_ipv4() { "-4" } else { "-6" }
}

fn decoded(key: &str) -> io::Result<Key> {
    decode_key(key).ok_or_else(|| io::Error::other("a key in this WireGuard file is damaged"))
}

/// Asks the system's own `getent`, because the Flatpak helper brings its own libraries and cannot load the system's.
fn resolve(endpoint: &str) -> io::Result<SocketAddr> {
    if let Ok(address) = endpoint.parse() {
        return Ok(address);
    }
    let unknown = || io::Error::other(format!("Cannot resolve host address: {endpoint}"));
    let (host, port) = endpoint.rsplit_once(':').ok_or_else(unknown)?;
    let port = port.parse().map_err(io::Error::other)?;
    let answer = call("getent", &["ahosts", host]).map_err(|_| unknown())?;
    let found: Vec<IpAddr> = answer
        .lines()
        .filter_map(|line| line.split_whitespace().next()?.parse().ok())
        .collect();
    let best = found.iter().find(|each| each.is_ipv4()).or(found.first());
    best.map(|address| SocketAddr::new(*address, port))
        .ok_or_else(unknown)
}

struct WireGuard {
    keeper: Option<NameKeeper>,
    tunnel: Tunnel,
    device: Option<Device>,
    choice: Request,
    kept_routes: Vec<Vec<String>>,
}

impl Drop for WireGuard {
    fn drop(&mut self) {
        self.keeper = None;
        remove_device();
        for route in &self.kept_routes {
            let _ = change_route("del", route);
        }
    }
}

/// Removes the network device, and its routes with it.
pub fn remove_device() {
    let _ = call("ip", &["link", "del", DEVICE]);
}

fn change_route(action: &str, route: &[String]) -> io::Result<String> {
    let mut arguments = vec![
        if route[0].contains(':') { "-6" } else { "-4" },
        "route",
        action,
    ];
    arguments.extend(route.iter().map(String::as_str));
    call("ip", &arguments)
}

pub fn run(request: Request, tunnel: Tunnel, inputs: &Receiver<Input>) -> Result<(), Failure> {
    let mut wireguard = WireGuard {
        keeper: None,
        tunnel,
        device: None,
        choice: request,
        kept_routes: Vec::new(),
    };
    wireguard.set_up()?;
    wireguard.serve(inputs)
}

fn report_state(state: &str, address: &str) {
    send(json!({"event": "state", "state": state, "detail": "", "address": address}));
}

impl WireGuard {
    fn allowed(&self, peer: &Peer) -> Vec<Network> {
        if self.choice.all_traffic && self.tunnel.peers.len() == 1 {
            return EVERYTHING.to_vec();
        }
        peer.allowed.clone()
    }

    fn set_up(&mut self) -> io::Result<()> {
        report_state("RESOLVE", "");
        let mut peers = Vec::new();
        for peer in &self.tunnel.peers {
            peers.push(PeerSettings {
                public_key: decoded(&peer.public_key)?,
                preshared_key: peer.preshared_key.as_deref().map(decoded).transpose()?,
                endpoint: peer.endpoint.as_deref().map(resolve).transpose()?,
                allowed: self.allowed(peer),
                keepalive: peer.keepalive.unwrap_or(KEEPALIVE_SECONDS),
            });
        }
        remove_device();
        call("ip", &["link", "add", DEVICE, "type", "wireguard"])?;
        let device = self.device.insert(Device::open(DEVICE)?);
        device.set_up(&decoded(&self.tunnel.private_key)?, self.tunnel.port)?;
        for peer in &peers {
            device.add_peer(peer)?;
        }
        for address in self
            .tunnel
            .addresses
            .iter()
            .filter(|each| each.address.is_ipv4() || has_ipv6())
        {
            call(
                "ip",
                &[
                    family(&address.address),
                    "address",
                    "add",
                    &address.to_string(),
                    "dev",
                    DEVICE,
                ],
            )?;
        }
        let mtu = self.tunnel.mtu.unwrap_or(DEFAULT_MTU).to_string();
        for server in peers.iter().filter_map(|peer| peer.endpoint) {
            self.keep_outside(server.ip());
        }
        call("ip", &["link", "set", DEVICE, "mtu", &mtu, "up"])?;
        report_state("WAIT", "");
        self.add_routes()
    }

    /// Lets the VPN's own packets reach its server without going through the VPN.
    fn keep_outside(&mut self, server: IpAddr) {
        let target = server.to_string();
        let direct = routes(&["route", "get", &target]);
        let is_usable = |route: &&Value| route["dev"].is_string() && route["dev"] != DEVICE;
        let fallback = routes(&[family(&server), "route", "show", "default"]);
        let Some(route) = direct.iter().chain(&fallback).find(is_usable) else {
            return;
        };
        let mut wanted = vec![target];
        if let Some(gateway) = route["gateway"].as_str() {
            wanted.extend(["via".into(), gateway.into()]);
        }
        wanted.extend([
            "dev".into(),
            route["dev"].as_str().unwrap_or_default().into(),
        ]);
        self.keep_route(wanted);
    }

    fn keep_route(&mut self, route: Vec<String>) {
        if !self.kept_routes.contains(&route) && change_route("add", &route).is_ok() {
            self.kept_routes.push(route);
        }
    }

    fn add_routes(&mut self) -> io::Result<()> {
        let mut inside: Vec<String> = Vec::new();
        let networks: Vec<Network> = self
            .tunnel
            .peers
            .iter()
            .flat_map(|peer| peer.allowed.clone())
            .collect();
        let takes = |is_ipv4: bool| {
            networks
                .iter()
                .any(|each| each.is_everything() && each.address.is_ipv4() == is_ipv4)
        };
        if self.choice.all_traffic || takes(true) {
            inside.extend(HALVES_IPV4.map(String::from));
        }
        if self.choice.all_traffic || takes(false) {
            inside.extend(HALVES_IPV6.map(String::from));
        }
        inside.extend(
            networks
                .iter()
                .filter(|each| !each.is_everything())
                .map(Network::to_string),
        );
        for network in inside
            .into_iter()
            .filter(|each| !each.contains(':') || has_ipv6())
        {
            change_route("replace", &[network, "dev".into(), DEVICE.into()])?;
        }
        Ok(())
    }

    fn serve(&mut self, inputs: &Receiver<Input>) -> Result<(), Failure> {
        let mut is_on = false;
        let mut last_try = Instant::now();
        loop {
            match inputs.recv_timeout(CHECK_EVERY) {
                Ok(Input::App(line))
                    if matches!(serde_json::from_str(&line), Ok(Instruction::Disconnect)) =>
                {
                    return Ok(());
                }
                Ok(Input::AppClosed | Input::Signal) | Err(RecvTimeoutError::Disconnected) => {
                    return Ok(());
                }
                Ok(_) => continue,
                Err(RecvTimeoutError::Timeout) => {}
            }
            let is_answering = self.report_traffic()?;
            match (is_on, is_answering) {
                (false, true) => self.on_connected(),
                (true, false) => {
                    self.keeper = None;
                    report_state("RECONNECTING", "");
                    last_try = Instant::now();
                }
                (false, false) if last_try.elapsed() > RETRY_EVERY => {
                    log("WireGuard: the server isn't answering");
                    self.find_servers_again();
                    last_try = Instant::now();
                }
                _ => {}
            }
            is_on = is_answering;
        }
    }

    /// Reports the bytes so far and returns whether any peer answered recently.
    fn report_traffic(&mut self) -> io::Result<bool> {
        let Some(device) = &mut self.device else {
            return Ok(false);
        };
        let traffic = device.traffic()?;
        send(json!({"event": "traffic", "received": traffic.received, "sent": traffic.sent}));
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let age = now.saturating_sub(traffic.newest_handshake);
        Ok(traffic.newest_handshake > 0 && age < HANDSHAKE_LIFETIME_SECONDS)
    }

    fn on_connected(&mut self) {
        log("WireGuard: connected");
        report_state("CONNECTED", &self.tunnel.addresses[0].address.to_string());
        report_internet_path(internet_path(DEVICE));
        let offered = Offer {
            servers: self.tunnel.servers.clone(),
            search: self.tunnel.search.clone(),
            ..Offer::default()
        };
        self.keeper = self
            .choice
            .offer(offered)
            .map(|offer| NameKeeper::start(DEVICE, offer));
    }

    /// The server may have moved, or the computer may have joined another network.
    fn find_servers_again(&mut self) {
        for peer in self.tunnel.peers.clone() {
            let Some(server) = peer
                .endpoint
                .as_deref()
                .and_then(|endpoint| resolve(endpoint).ok())
            else {
                continue;
            };
            self.keep_outside(server.ip());
            if let (Some(device), Some(key)) = (&mut self.device, decode_key(&peer.public_key)) {
                let _ = device.move_peer(&key, &server);
            }
        }
    }
}
