//! Sets up and reads a WireGuard device by talking to the kernel, so no extra tool is needed.

use std::io::{self, Read};
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use culvert_core::wireguard::Network;
use socket2::{Domain, Protocol, Socket, Type};

const NETLINK: i32 = 16;
const NETLINK_GENERIC: i32 = 16;
const RECEIVE_BUFFER: usize = 1 << 16;
const PATIENCE: Duration = Duration::from_secs(5);
const HEADER_LENGTH: usize = 16;
const GENERIC_HEADER_LENGTH: usize = 4;

const REQUEST: u16 = 1;
const ACKNOWLEDGE: u16 = 4;
const DUMP: u16 = 0x300;
const MESSAGE_ERROR: u16 = 2;
const MESSAGE_DONE: u16 = 3;
const NESTED: u16 = 1 << 15;
const TYPE_MASK: u16 = 0x3fff;

const CONTROL_FAMILY: u16 = 16;
const CONTROL_GET_FAMILY: u8 = 3;
const CONTROL_FAMILY_ID: u16 = 1;
const CONTROL_FAMILY_NAME: u16 = 2;

const GET_DEVICE: u8 = 0;
const SET_DEVICE: u8 = 1;
const DEVICE_NAME: u16 = 2;
const DEVICE_PRIVATE_KEY: u16 = 3;
const DEVICE_LISTEN_PORT: u16 = 6;
const DEVICE_PEERS: u16 = 8;
const PEER_PUBLIC_KEY: u16 = 1;
const PEER_PRESHARED_KEY: u16 = 2;
const PEER_FLAGS: u16 = 3;
const PEER_ENDPOINT: u16 = 4;
const PEER_KEEPALIVE: u16 = 5;
const PEER_LAST_HANDSHAKE: u16 = 6;
const PEER_RECEIVED: u16 = 7;
const PEER_SENT: u16 = 8;
const PEER_ALLOWED: u16 = 9;
const PEER_REPLACE_ALLOWED: u32 = 2;
const PEER_UPDATE_ONLY: u32 = 4;
const ALLOWED_FAMILY: u16 = 1;
const ALLOWED_ADDRESS: u16 = 2;
const ALLOWED_PREFIX: u16 = 3;

const FAMILY_IPV4: u16 = 2;
const FAMILY_IPV6: u16 = 10;

pub type Key = [u8; 32];

pub struct PeerSettings {
    pub public_key: Key,
    pub preshared_key: Option<Key>,
    pub endpoint: Option<SocketAddr>,
    pub allowed: Vec<Network>,
    pub keepalive: u16,
}

#[derive(Debug, Default, PartialEq)]
pub struct Traffic {
    pub received: u64,
    pub sent: u64,
    /// Seconds since 1970, or zero if no peer has answered yet.
    pub newest_handshake: u64,
}

/// Decodes the base64 form that WireGuard files use.
pub fn decode_key(text: &str) -> Option<Key> {
    let mut bits = 0u32;
    let mut bit_count = 0;
    let mut bytes = Vec::with_capacity(33);
    for each in text.strip_suffix('=')?.bytes() {
        let value = match each {
            b'A'..=b'Z' => each - b'A',
            b'a'..=b'z' => each - b'a' + 26,
            b'0'..=b'9' => each - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        bits = bits << 6 | u32::from(value);
        bit_count += 6;
        if bit_count >= 8 {
            bit_count -= 8;
            bytes.push((bits >> bit_count) as u8);
        }
    }
    bytes.try_into().ok()
}

fn attribute(kind: u16, value: &[u8]) -> io::Result<Vec<u8>> {
    let length = u16::try_from(value.len() + 4)
        .map_err(|_| io::Error::other("This WireGuard file lists too many networks"))?;
    let mut bytes = Vec::with_capacity(value.len() + 8);
    bytes.extend(length.to_ne_bytes());
    bytes.extend(kind.to_ne_bytes());
    bytes.extend(value);
    bytes.resize(bytes.len().next_multiple_of(4), 0);
    Ok(bytes)
}

fn text_attribute(kind: u16, text: &str) -> io::Result<Vec<u8>> {
    attribute(kind, &[text.as_bytes(), &[0]].concat())
}

fn attributes(mut bytes: &[u8]) -> Vec<(u16, &[u8])> {
    let mut found = Vec::new();
    while let (Some(length), Some(kind)) = (read_u16(bytes, 0), read_u16(bytes, 2)) {
        let length = usize::from(length);
        let Some(value) = bytes.get(4..length) else {
            break;
        };
        found.push((kind & TYPE_MASK, value));
        bytes = bytes.get(length.next_multiple_of(4)..).unwrap_or_default();
    }
    found
}

fn read_u16(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_ne_bytes(bytes.get(at..at + 2)?.try_into().ok()?))
}

fn read_u32(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}

fn read_u64(bytes: &[u8]) -> u64 {
    let value = bytes.get(..8).and_then(|bytes| bytes.try_into().ok());
    value.map(u64::from_ne_bytes).unwrap_or_default()
}

fn socket_address(endpoint: &SocketAddr) -> Vec<u8> {
    let port = endpoint.port().to_be_bytes();
    match endpoint {
        SocketAddr::V4(endpoint) => [
            &FAMILY_IPV4.to_ne_bytes()[..],
            &port,
            &endpoint.ip().octets(),
            &[0; 8],
        ]
        .concat(),
        SocketAddr::V6(endpoint) => [
            &FAMILY_IPV6.to_ne_bytes()[..],
            &port,
            &endpoint.flowinfo().to_ne_bytes(),
            &endpoint.ip().octets(),
            &endpoint.scope_id().to_ne_bytes(),
        ]
        .concat(),
    }
}

fn allowed_network(network: &Network) -> io::Result<Vec<u8>> {
    let (family, address) = match network.address {
        IpAddr::V4(address) => (FAMILY_IPV4, address.octets().to_vec()),
        IpAddr::V6(address) => (FAMILY_IPV6, address.octets().to_vec()),
    };
    let fields = [
        attribute(ALLOWED_FAMILY, &family.to_ne_bytes())?,
        attribute(ALLOWED_ADDRESS, &address)?,
        attribute(ALLOWED_PREFIX, &[network.prefix])?,
    ];
    attribute(NESTED, &fields.concat())
}

fn peer_attributes(peer: &PeerSettings) -> io::Result<Vec<u8>> {
    let mut fields = vec![
        attribute(PEER_PUBLIC_KEY, &peer.public_key)?,
        attribute(PEER_FLAGS, &PEER_REPLACE_ALLOWED.to_ne_bytes())?,
        attribute(PEER_KEEPALIVE, &peer.keepalive.to_ne_bytes())?,
    ];
    if let Some(key) = &peer.preshared_key {
        fields.push(attribute(PEER_PRESHARED_KEY, key)?);
    }
    if let Some(endpoint) = &peer.endpoint {
        fields.push(attribute(PEER_ENDPOINT, &socket_address(endpoint))?);
    }
    let allowed: Vec<Vec<u8>> = peer
        .allowed
        .iter()
        .map(allowed_network)
        .collect::<io::Result<_>>()?;
    fields.push(attribute(PEER_ALLOWED | NESTED, &allowed.concat())?);
    Ok(fields.concat())
}

fn add_peer_traffic(total: &mut Traffic, peer: &[u8]) {
    for (kind, value) in attributes(peer) {
        match kind {
            PEER_LAST_HANDSHAKE => {
                total.newest_handshake = total.newest_handshake.max(read_u64(value))
            }
            PEER_RECEIVED => total.received += read_u64(value),
            PEER_SENT => total.sent += read_u64(value),
            _ => {}
        }
    }
}

/// The kernel's settings for one WireGuard device.
pub struct Device {
    socket: Socket,
    family: u16,
    name: &'static str,
}

impl Device {
    pub fn open(name: &'static str) -> io::Result<Self> {
        let socket = Socket::new(
            Domain::from(NETLINK),
            Type::RAW,
            Some(Protocol::from(NETLINK_GENERIC)),
        )?;
        socket.set_read_timeout(Some(PATIENCE))?;
        let mut device = Self {
            socket,
            family: CONTROL_FAMILY,
            name,
        };
        let question = text_attribute(CONTROL_FAMILY_NAME, "wireguard")?;
        let mut family = None;
        device.ask(CONTROL_GET_FAMILY, ACKNOWLEDGE, &question, |answer| {
            let found = attributes(answer)
                .into_iter()
                .find(|(kind, _)| *kind == CONTROL_FAMILY_ID);
            family = family.or(found.and_then(|(_, value)| read_u16(value, 0)));
        })?;
        device.family =
            family.ok_or_else(|| io::Error::other("this system has no WireGuard support"))?;
        Ok(device)
    }

    pub fn set_up(&mut self, private_key: &Key, port: Option<u16>) -> io::Result<()> {
        let mut fields = attribute(DEVICE_PRIVATE_KEY, private_key)?;
        if let Some(port) = port {
            fields.extend(attribute(DEVICE_LISTEN_PORT, &port.to_ne_bytes())?);
        }
        self.change(&fields)
    }

    pub fn add_peer(&mut self, peer: &PeerSettings) -> io::Result<()> {
        self.change_peer(&peer_attributes(peer)?)
    }

    pub fn move_peer(&mut self, public_key: &Key, endpoint: &SocketAddr) -> io::Result<()> {
        let fields = [
            attribute(PEER_PUBLIC_KEY, public_key)?,
            attribute(PEER_FLAGS, &PEER_UPDATE_ONLY.to_ne_bytes())?,
            attribute(PEER_ENDPOINT, &socket_address(endpoint))?,
        ];
        self.change_peer(&fields.concat())
    }

    pub fn traffic(&mut self) -> io::Result<Traffic> {
        let mut total = Traffic::default();
        let question = text_attribute(DEVICE_NAME, self.name)?;
        self.ask(GET_DEVICE, DUMP, &question, |answer| {
            for (kind, peers) in attributes(answer) {
                if kind == DEVICE_PEERS {
                    for (_, peer) in attributes(peers) {
                        add_peer_traffic(&mut total, peer);
                    }
                }
            }
        })?;
        Ok(total)
    }

    fn change_peer(&mut self, peer: &[u8]) -> io::Result<()> {
        let peers = attribute(DEVICE_PEERS | NESTED, &attribute(NESTED, peer)?)?;
        self.change(&peers)
    }

    fn change(&mut self, fields: &[u8]) -> io::Result<()> {
        let message = [&text_attribute(DEVICE_NAME, self.name)?, fields].concat();
        self.ask(SET_DEVICE, ACKNOWLEDGE, &message, |_| {})
    }

    /// Sends one message and handles every answer until the kernel says it is done.
    fn ask(
        &mut self,
        command: u8,
        flags: u16,
        body: &[u8],
        mut on_answer: impl FnMut(&[u8]),
    ) -> io::Result<()> {
        let length = HEADER_LENGTH + GENERIC_HEADER_LENGTH + body.len();
        let length = u32::try_from(length).map_err(io::Error::other)?;
        let message = [
            &length.to_ne_bytes()[..],
            &self.family.to_ne_bytes(),
            &(REQUEST | flags).to_ne_bytes(),
            &[0; 8],
            &[command, 1, 0, 0],
            body,
        ]
        .concat();
        self.socket.send(&message)?;
        let mut buffer = vec![0; RECEIVE_BUFFER];
        loop {
            let count = self.socket.read(&mut buffer)?;
            let mut rest = &buffer[..count];
            while let (Some(length), Some(kind)) = (read_u32(rest, 0), read_u16(rest, 4)) {
                let length = length as usize;
                let Some(payload) = rest.get(HEADER_LENGTH..length) else {
                    break;
                };
                match kind {
                    MESSAGE_ERROR | MESSAGE_DONE => {
                        return match read_u32(payload, 0).unwrap_or_default().cast_signed() {
                            0 => Ok(()),
                            code => Err(io::Error::from_raw_os_error(-code)),
                        };
                    }
                    _ => on_answer(payload.get(GENERIC_HEADER_LENGTH..).unwrap_or_default()),
                }
                rest = rest.get(length.next_multiple_of(4)..).unwrap_or_default();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_are_decoded() {
        let key = decode_key("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=").unwrap();
        assert_eq!(key.to_vec(), (0..32).collect::<Vec<u8>>());
        assert_eq!(decode_key("AAEC"), None);
        assert_eq!(decode_key("AAEC="), None);
    }

    #[test]
    fn attributes_survive_a_round_trip() {
        let bytes = [
            attribute(1, b"abc").unwrap(),
            attribute(2 | NESTED, b"").unwrap(),
            attribute(3, &[9; 8]).unwrap(),
        ]
        .concat();
        assert_eq!(
            attributes(&bytes),
            [(1, &b"abc"[..]), (2, &b""[..]), (3, &[9; 8][..])]
        );
    }

    #[test]
    fn damaged_answers_are_ignored() {
        for bytes in [&[][..], &[1], &[0, 0, 0, 0], &[200, 0, 1, 0, 5], &[4, 0]] {
            assert!(attributes(bytes).is_empty(), "{bytes:?}");
        }
    }

    #[test]
    fn too_many_networks_are_refused() {
        assert!(attribute(1, &[0; 70_000]).is_err());
    }
}
