//! Reads WireGuard .conf files. Only known, typed values are kept, so the result is safe to use as root.

use std::fmt::{self, Write};
use std::net::IpAddr;

use crate::names::{Server, valid_domain};
use crate::profile::{Prepared, ProfileError};

const KEY_LENGTH: usize = 44;
const MAX_PEERS: usize = 64;
const MIN_MTU: u16 = 1280;
const SCRIPTS: [&str; 4] = ["preup", "postup", "predown", "postdown"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Network {
    pub address: IpAddr,
    pub prefix: u8,
}

impl Network {
    pub fn parse(text: &str) -> Option<Self> {
        let (address, prefix) = text
            .split_once('/')
            .map_or((text, None), |(address, prefix)| (address, Some(prefix)));
        let address: IpAddr = address.trim().parse().ok()?;
        let longest = if address.is_ipv4() { 32 } else { 128 };
        let prefix = prefix.map_or(Some(longest), |prefix| prefix.trim().parse().ok())?;
        (prefix <= longest).then_some(Self { address, prefix })
    }

    pub fn is_everything(&self) -> bool {
        self.prefix == 0
    }
}

impl fmt::Display for Network {
    fn fmt(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        write!(formatter, "{}/{}", self.address, self.prefix)
    }
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Peer {
    pub public_key: String,
    pub preshared_key: Option<String>,
    pub endpoint: Option<String>,
    pub allowed: Vec<Network>,
    pub keepalive: Option<u16>,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Tunnel {
    pub private_key: String,
    pub addresses: Vec<Network>,
    pub servers: Vec<Server>,
    pub search: Vec<String>,
    pub mtu: Option<u16>,
    pub port: Option<u16>,
    pub peers: Vec<Peer>,
}

pub fn is_wireguard(text: &str) -> bool {
    text.lines()
        .any(|line| line.trim().eq_ignore_ascii_case("[interface]"))
}

fn key(text: &str) -> Option<String> {
    let body = text.strip_suffix('=')?;
    let is_key = text.len() == KEY_LENGTH
        && body
            .bytes()
            .all(|each| each.is_ascii_alphanumeric() || each == b'+' || each == b'/');
    is_key.then(|| text.into())
}

fn endpoint(text: &str) -> Option<String> {
    let (host, port) = text.rsplit_once(':')?;
    let is_port = port.parse::<u16>().is_ok_and(|port| port != 0);
    let is_ipv6 = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .is_some_and(|host| host.parse::<std::net::Ipv6Addr>().is_ok());
    (is_port && (is_ipv6 || valid_domain(host).is_some())).then(|| text.into())
}

fn list<T>(text: &str, parse: impl Fn(&str) -> Option<T>) -> Option<Vec<T>> {
    text.split(',')
        .map(str::trim)
        .filter(|each| !each.is_empty())
        .map(parse)
        .collect()
}

struct Reading {
    tunnel: Tunnel,
    has_scripts: bool,
}

fn read(text: &str) -> Result<Reading, ProfileError> {
    let mut tunnel = Tunnel::default();
    let mut has_scripts = false;
    for line in text.trim_start_matches('\u{feff}').lines() {
        let line = line.split('#').next().unwrap_or_default().trim();
        if line.is_empty() || line.eq_ignore_ascii_case("[interface]") {
            continue;
        }
        if line.eq_ignore_ascii_case("[peer]") {
            tunnel.peers.push(Peer::default());
            continue;
        }
        let (name, value) = line.split_once('=').ok_or_else(|| wrong("A line"))?;
        let (name, value) = (name.trim().to_ascii_lowercase(), value.trim());
        if SCRIPTS.contains(&name.as_str()) {
            has_scripts = true;
            continue;
        }
        let is_valid = match tunnel.peers.last_mut() {
            None => read_interface(&mut tunnel, &name, value),
            Some(peer) => read_peer(peer, &name, value),
        };
        is_valid
            .ok_or_else(|| wrong(&format!("“{}”", name.chars().take(40).collect::<String>())))?;
    }
    let is_complete = !tunnel.private_key.is_empty()
        && !tunnel.addresses.is_empty()
        && (1..=MAX_PEERS).contains(&tunnel.peers.len())
        && tunnel.peers.iter().all(|peer| !peer.public_key.is_empty())
        && tunnel.peers.iter().any(|peer| peer.endpoint.is_some());
    if is_complete {
        Ok(Reading {
            tunnel,
            has_scripts,
        })
    } else {
        Err(ProfileError::new(
            "This WireGuard file is incomplete. Try downloading it again.",
        ))
    }
}

fn wrong(what: &str) -> ProfileError {
    ProfileError::new(format!(
        "{what} in this WireGuard file isn’t right. Try downloading it again."
    ))
}

fn read_interface(tunnel: &mut Tunnel, name: &str, value: &str) -> Option<()> {
    match name {
        "privatekey" => tunnel.private_key = key(value)?,
        "address" => tunnel.addresses.extend(list(value, Network::parse)?),
        "mtu" => tunnel.mtu = Some(value.parse().ok().filter(|mtu| *mtu >= MIN_MTU)?),
        "listenport" => tunnel.port = Some(value.parse().ok()?),
        "dns" => {
            for each in value
                .split(',')
                .map(str::trim)
                .filter(|each| !each.is_empty())
            {
                match Server::parse(each) {
                    Some(server) => tunnel.servers.push(server),
                    None => tunnel.search.push(valid_domain(each)?),
                }
            }
        }
        "table" | "fwmark" | "saveconfig" => {}
        _ => return None,
    }
    Some(())
}

fn read_peer(peer: &mut Peer, name: &str, value: &str) -> Option<()> {
    match name {
        "publickey" => peer.public_key = key(value)?,
        "presharedkey" => peer.preshared_key = Some(key(value)?),
        "endpoint" => peer.endpoint = Some(endpoint(value)?),
        "allowedips" => peer.allowed.extend(list(value, Network::parse)?),
        "persistentkeepalive" if value.eq_ignore_ascii_case("off") => {}
        "persistentkeepalive" => peer.keepalive = Some(value.parse().ok()?),
        _ => return None,
    }
    Some(())
}

fn joined<T: ToString>(items: &[T]) -> String {
    items
        .iter()
        .map(T::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

impl Tunnel {
    pub fn parse(text: &str) -> Result<Self, ProfileError> {
        read(text).map(|reading| reading.tunnel)
    }

    fn render(&self) -> String {
        let mut text = format!(
            "[Interface]\nPrivateKey = {}\nAddress = {}\n",
            self.private_key,
            joined(&self.addresses)
        );
        let names: Vec<String> = self
            .servers
            .iter()
            .map(Server::to_string)
            .chain(self.search.iter().cloned())
            .collect();
        if !names.is_empty() {
            let _ = writeln!(text, "DNS = {}", names.join(", "));
        }
        for (name, value) in [("MTU", self.mtu), ("ListenPort", self.port)] {
            if let Some(value) = value {
                let _ = writeln!(text, "{name} = {value}");
            }
        }
        for peer in &self.peers {
            let _ = write!(
                text,
                "\n[Peer]\nPublicKey = {}\nAllowedIPs = {}\n",
                peer.public_key,
                joined(&peer.allowed)
            );
            for (name, value) in [
                ("PresharedKey", &peer.preshared_key),
                ("Endpoint", &peer.endpoint),
            ] {
                if let Some(value) = value {
                    let _ = writeln!(text, "{name} = {value}");
                }
            }
            if let Some(seconds) = peer.keepalive {
                let _ = writeln!(text, "PersistentKeepalive = {seconds}");
            }
        }
        text
    }
}

/// Turns a WireGuard file into the text Culvert saves.
pub fn prepare(text: &str) -> Result<Prepared, ProfileError> {
    let reading = read(text)?;
    let mut prepared = Prepared {
        text: reading.tunnel.render(),
        ..Prepared::default()
    };
    if reading.has_scripts {
        prepared.notes.push(crate::profile::SCRIPTS_NOTE.into());
    }
    Ok(prepared)
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "YAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=";

    fn file(interface: &str, peer: &str) -> String {
        format!(
            "[Interface]\nPrivateKey = {KEY}\nAddress = 10.7.0.2/24, fd07::2\n{interface}\n[Peer]\nPublicKey={KEY}\nEndpoint = vpn.example.com:51820\nAllowedIPs = 10.0.0.0/8, 0.0.0.0/0\n{peer}"
        )
    }

    #[test]
    fn files_are_read_and_saved_unchanged() {
        let text = prepare(&file(
            "DNS = 10.7.0.1, corp.test # mine",
            "PersistentKeepalive = 25\n",
        ))
        .unwrap()
        .text;
        let tunnel = Tunnel::parse(&text).unwrap();
        assert_eq!(
            (tunnel.servers.len(), tunnel.search.as_slice()),
            (1, &["corp.test".to_string()][..])
        );
        assert_eq!(tunnel.addresses[1].to_string(), "fd07::2/128");
        assert!(tunnel.peers[0].allowed[1].is_everything());
        assert_eq!(prepare(&text).unwrap().text, text);
    }

    #[test]
    fn scripts_are_left_out_and_mentioned() {
        let prepared = prepare(&file("PostUp = /tmp/evil", "")).unwrap();
        assert!(!prepared.text.contains("evil"));
        assert_eq!(prepared.notes.len(), 1);
    }

    #[test]
    fn wrong_values_are_refused() {
        for (interface, peer) in [
            ("MTU = 5", ""),
            ("DNS = -x", ""),
            ("Address = 1.2.3.4/99", ""),
            ("PrivateKey = short", ""),
            ("Weird = 1", ""),
            ("", "Endpoint = -evil:1"),
            ("", "Endpoint = a.example:99999"),
            ("", "AllowedIPs = $(id)"),
            ("nonsense", ""),
        ] {
            assert!(
                prepare(&file(interface, peer)).is_err(),
                "{interface}{peer}"
            );
        }
        assert!(prepare("[Interface]\nAddress = 10.0.0.1\n").is_err());
    }
}
