//! The two ways to change DNS on Linux, and the test question that decides what to change.

use std::ffi::OsStr;
use std::fs::{self, Permissions};
use std::io::{self, ErrorKind};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::Duration;

use culvert_core::names::{Answers, Offer, Plan, Server, unique};
use socket2::SockRef;

use crate::RUN_DIRECTORY;

const RESOLV_CONF: &str = "/etc/resolv.conf";
const RESOLVED_DIRECTORY: &str = "/run/systemd/resolve/";
const RESOLVED_STUBS: &[&str] = &["127.0.0.53", "127.0.0.54"];
const BLOCK_BEGIN: &str = "# culvert begin";
const BLOCK_END: &str = "# culvert end";
const PAUSED: &str = "# culvert paused ";
const MAX_SERVERS: usize = 3;
const PUBLIC_NAME: &str = "example.com";
const PUBLIC_IPV4: &str = "1.1.1.1";
const PUBLIC_IPV6: &str = "2606:4700:4700::1111";
const PROBE_TIMEOUT: Duration = Duration::from_millis(1500);
const PROBE_ATTEMPTS: usize = 2;
const DNS_HEADER_BYTES: usize = 12;

fn run(program: &str, arguments: &[&str]) -> io::Result<Output> {
    Command::new(program)
        .args(arguments)
        .stdin(Stdio::null())
        .output()
}

fn output_of(program: &str, arguments: &[&str]) -> String {
    run(program, arguments)
        .map(|output| String::from_utf8_lossy(&output.stdout).into_owned())
        .unwrap_or_default()
}

pub trait Backend: Send {
    /// Whether this system can ask two DNS servers and merge their answers.
    fn can_merge(&self) -> bool;
    /// The network device test questions must use, if lookups are tied to one.
    fn probe_device(&self) -> Option<&str>;
    fn apply(&mut self, plan: Plan, offer: &Offer) -> io::Result<()>;
    fn is_in_place(&self, offer: &Offer) -> bool;
    fn remove(&mut self) -> io::Result<()>;
}

pub fn choose_backend(device: &str) -> Box<dyn Backend> {
    if Resolved::is_available() {
        Box::new(Resolved {
            device: device.into(),
            shortcut: Shortcut::system(),
        })
    } else {
        Box::new(ResolvConf::system())
    }
}

/// systemd-resolved, which keeps DNS servers per network device.
struct Resolved {
    device: String,
    shortcut: Shortcut,
}

/// On some systems, such as Debian 12, /etc/resolv.conf links to a plain list of every DNS server.
/// Programs then ask the first one only, so while a VPN is on the link leads to systemd-resolved instead.
pub struct Shortcut {
    link: PathBuf,
    plain_list: PathBuf,
    service: PathBuf,
    saved: PathBuf,
}

impl Shortcut {
    pub fn system() -> Self {
        let resolved = Path::new(RESOLVED_DIRECTORY);
        Self {
            link: RESOLV_CONF.into(),
            plain_list: resolved.join("resolv.conf"),
            service: resolved.join("stub-resolv.conf"),
            saved: Path::new(RUN_DIRECTORY).join("resolv-conf-link"),
        }
    }

    fn leads_to_plain_list(&self) -> bool {
        self.link.is_symlink()
            && fs::canonicalize(&self.link).is_ok_and(|path| path == self.plain_list)
    }

    fn replace(&self, target: &Path) -> io::Result<()> {
        let fresh = self.link.with_extension("culvert");
        let _ = fs::remove_file(&fresh);
        symlink(target, &fresh)?;
        fs::rename(&fresh, &self.link)
    }

    fn lead_to_service(&self) -> io::Result<()> {
        if !self.leads_to_plain_list() || !self.service.exists() {
            return Ok(());
        }
        let original = fs::read_link(&self.link)?;
        fs::write(&self.saved, original.as_os_str().as_bytes())?;
        self.replace(&self.service)
    }

    pub fn restore(&self) -> io::Result<()> {
        let Ok(original) = fs::read(&self.saved) else {
            return Ok(());
        };
        let is_ours = fs::read_link(&self.link).is_ok_and(|target| target == self.service);
        if is_ours {
            self.replace(Path::new(OsStr::from_bytes(&original)))?;
        }
        fs::remove_file(&self.saved)
    }
}

impl Resolved {
    fn is_available() -> bool {
        if !run("resolvectl", &["status"]).is_ok_and(|output| output.status.success()) {
            return false;
        }
        if fs::canonicalize(RESOLV_CONF).is_ok_and(|path| path.starts_with(RESOLVED_DIRECTORY)) {
            return true;
        }
        let contents = fs::read_to_string(RESOLV_CONF).unwrap_or_default();
        values_of(&contents, &["nameserver"])
            .next()
            .is_some_and(|first| RESOLVED_STUBS.contains(&first))
    }

    fn set(&self, property: &str, values: &[String]) -> io::Result<()> {
        let mut arguments = vec![property, &self.device];
        arguments.extend(values.iter().map(String::as_str));
        let output = run("resolvectl", &arguments)?;
        if output.status.success() {
            return Ok(());
        }
        Err(io::Error::other(
            String::from_utf8_lossy(&output.stderr).trim().to_string(),
        ))
    }

    fn another_network_claims_everything(&self) -> bool {
        let ours = format!("({})", self.device);
        output_of("resolvectl", &["domain"])
            .lines()
            .any(|line| !line.contains(&ours) && line.split_whitespace().any(|word| word == "~."))
    }
}

impl Backend for Resolved {
    fn can_merge(&self) -> bool {
        true
    }

    fn probe_device(&self) -> Option<&str> {
        Some(&self.device)
    }

    fn apply(&mut self, plan: Plan, offer: &Offer) -> io::Result<()> {
        let routed = offer
            .only_domains
            .iter()
            .filter(|each| !offer.search.contains(each))
            .map(|each| format!("~{each}"));
        let mut domains: Vec<String> = offer.search.iter().cloned().chain(routed).collect();
        if plan == Plan::Everything
            || plan == Plan::Both && self.another_network_claims_everything()
        {
            domains.push("~.".into());
        }
        if domains.is_empty() {
            domains.push(String::new());
        }
        let servers: Vec<String> = offer.servers.iter().map(Server::to_string).collect();
        let is_default = if plan == Plan::OnlyDomains {
            "no"
        } else {
            "yes"
        };
        self.set("dns", &servers)?;
        self.set("domain", &domains)?;
        self.set("default-route", &[is_default.into()])?;
        for optional in ["dnssec", "dnsovertls"] {
            let _ = self.set(optional, &["no".into()]);
        }
        self.shortcut.lead_to_service()?;
        run("resolvectl", &["flush-caches"]).map(drop)
    }

    fn is_in_place(&self, offer: &Offer) -> bool {
        let current = output_of("resolvectl", &["dns", &self.device]);
        let current: Vec<&str> = current.split_whitespace().collect();
        !self.shortcut.leads_to_plain_list()
            && offer
                .servers
                .iter()
                .all(|server| current.contains(&server.to_string().as_str()))
    }

    fn remove(&mut self) -> io::Result<()> {
        self.shortcut.restore()?;
        run("resolvectl", &["revert", &self.device])?;
        run("resolvectl", &["flush-caches"]).map(drop)
    }
}

/// Direct edits to /etc/resolv.conf, for systems without systemd-resolved.
pub struct ResolvConf {
    path: PathBuf,
}

fn values_of<'a>(contents: &'a str, keywords: &'a [&str]) -> impl Iterator<Item = &'a str> {
    contents.lines().filter_map(move |line| {
        let (keyword, value) = line.trim().split_once(char::is_whitespace)?;
        keywords.contains(&keyword).then_some(value.trim())
    })
}

fn without_our_lines(contents: &str) -> String {
    let mut is_ours = false;
    contents
        .split_inclusive('\n')
        .filter(|line| {
            let was_ours = is_ours;
            match line.trim_end() {
                BLOCK_BEGIN => is_ours = true,
                BLOCK_END => is_ours = false,
                _ => {}
            }
            !was_ours && !is_ours
        })
        .map(|line| line.strip_prefix(PAUSED).unwrap_or(line))
        .collect()
}

fn our_block(lines: &[String]) -> String {
    format!("{BLOCK_BEGIN}\n{}\n{BLOCK_END}\n", lines.join("\n"))
}

/// Comments out the normal servers, so that only the VPN's are asked.
fn with_paused_servers(contents: &str) -> String {
    let pause = |line: &str| match line.trim_start().starts_with("nameserver") {
        true => format!("{PAUSED}{line}"),
        false => line.to_string(),
    };
    contents.split_inclusive('\n').map(pause).collect()
}

impl ResolvConf {
    pub fn system() -> Self {
        Self::at(Path::new(RESOLV_CONF))
    }

    fn at(path: &Path) -> Self {
        Self { path: path.into() }
    }

    fn read(&self) -> io::Result<String> {
        match fs::read_to_string(&self.path) {
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(String::new()),
            other => other,
        }
    }

    fn write(&self, contents: &str) -> io::Result<()> {
        let is_new = !self.path.exists();
        fs::write(&self.path, contents)?;
        if is_new {
            fs::set_permissions(&self.path, Permissions::from_mode(0o644))?;
        }
        Ok(())
    }

    pub fn remove(&self) -> io::Result<()> {
        let contents = self.read()?;
        let cleaned = without_our_lines(&contents);
        if cleaned == contents {
            Ok(())
        } else {
            self.write(&cleaned)
        }
    }
}

impl Backend for ResolvConf {
    fn can_merge(&self) -> bool {
        false
    }

    fn probe_device(&self) -> Option<&str> {
        None
    }

    fn apply(&mut self, _: Plan, offer: &Offer) -> io::Result<()> {
        let mut original = without_our_lines(&self.read()?);
        if !original.is_empty() && !original.ends_with('\n') {
            original.push('\n');
        }
        let usable = offer
            .servers
            .iter()
            .filter(|each| each.has_standard_port())
            .take(MAX_SERVERS);
        let servers: Vec<String> = usable
            .map(|each| format!("nameserver {}", each.address))
            .collect();
        if servers.is_empty() {
            return Err(io::Error::other(
                "this system can only use DNS servers on port 53",
            ));
        }
        let kept = if offer.vpn_only {
            with_paused_servers(&original)
        } else {
            original.clone()
        };
        let mut contents = our_block(&servers) + &kept;
        if !offer.search.is_empty() {
            let existing = values_of(&original, &["search", "domain"])
                .last()
                .unwrap_or_default();
            let search = unique(
                offer
                    .search
                    .iter()
                    .map(String::as_str)
                    .chain(existing.split_whitespace()),
            );
            contents += &our_block(&[format!("search {}", search.join(" "))]);
        }
        self.write(&contents)
    }

    fn is_in_place(&self, _: &Offer) -> bool {
        self.read()
            .is_ok_and(|contents| contents.contains(BLOCK_BEGIN))
    }

    fn remove(&mut self) -> io::Result<()> {
        ResolvConf::remove(self)
    }
}

fn question(identifier: u16, name: &str) -> Vec<u8> {
    let mut packet = identifier.to_be_bytes().to_vec();
    packet.extend([1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in name.split('.') {
        packet.push(label.len() as u8);
        packet.extend(label.as_bytes());
    }
    packet.extend([0, 0, 1, 0, 1]);
    packet
}

/// Returns whether the reply holds an address, or nothing if it does not answer our question.
fn read_reply(identifier: u16, reply: &[u8]) -> Option<bool> {
    let is_ours = reply.len() >= DNS_HEADER_BYTES
        && reply[..2] == identifier.to_be_bytes()
        && reply[2] & 0x80 != 0;
    is_ours.then(|| reply[3] & 0x0f == 0 && reply[6..8] != [0, 0])
}

fn random_identifier() -> io::Result<u16> {
    let mut bytes = [0; 2];
    io::Read::read_exact(&mut fs::File::open("/dev/urandom")?, &mut bytes)?;
    Ok(u16::from_be_bytes(bytes))
}

fn ask(server: &Server, device: Option<&str>) -> io::Result<bool> {
    let any_address: SocketAddr = if server.address.is_ipv4() {
        (Ipv4Addr::UNSPECIFIED, 0).into()
    } else {
        (Ipv6Addr::UNSPECIFIED, 0).into()
    };
    let socket = UdpSocket::bind(any_address)?;
    SockRef::from(&socket).bind_device(device.map(str::as_bytes))?;
    socket.set_read_timeout(Some(PROBE_TIMEOUT))?;
    socket.connect((server.address, server.port))?;
    let identifier = random_identifier()?;
    socket.send(&question(identifier, PUBLIC_NAME))?;
    let mut reply = [0; 4096];
    let length = socket.recv(&mut reply)?;
    read_reply(identifier, &reply[..length]).ok_or_else(|| io::Error::from(ErrorKind::InvalidData))
}

/// Asks the servers a public question to learn what they can answer.
pub fn test_servers(
    servers: &[Server],
    device: Option<&str>,
    is_cancelled: impl Fn() -> bool,
) -> Answers {
    let mut answers = Answers::default();
    for server in servers.iter().take(MAX_SERVERS) {
        let mut attempts = (0..PROBE_ATTEMPTS).take_while(|_| !is_cancelled());
        if let Some(knows_public_names) = attempts.find_map(|_| ask(server, device).ok()) {
            answers.replied = true;
            answers.knows_public_names |= knows_public_names;
        }
    }
    answers
}

fn device_towards(address: &str) -> Option<String> {
    let route = output_of("ip", &["-json", "route", "get", address]);
    let route: serde_json::Value = serde_json::from_str(&route).ok()?;
    route[0]["dev"].as_str().map(String::from)
}

/// Whether ordinary internet traffic goes through the VPN.
pub fn sends_all_traffic(device: &str) -> bool {
    device_towards(PUBLIC_IPV4).as_deref() == Some(device)
}

pub fn has_ipv6() -> bool {
    fs::read_to_string("/proc/net/if_inet6").is_ok_and(|addresses| !addresses.is_empty())
        && fs::read_to_string("/proc/sys/net/ipv6/conf/default/disable_ipv6")
            .is_ok_and(|disabled| disabled.trim() == "0")
}

/// How much of the computer's internet traffic uses the VPN.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InternetPath {
    Vpn,
    Partly,
    Outside,
}

pub fn internet_path(device: &str) -> InternetPath {
    let ipv6_goes_elsewhere =
        device_towards(PUBLIC_IPV6).is_some_and(|found| found != device && found != "lo");
    match (sends_all_traffic(device), ipv6_goes_elsewhere) {
        (true, false) => InternetPath::Vpn,
        (true, true) => InternetPath::Partly,
        (false, _) => InternetPath::Outside,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_shortcut_is_put_back_exactly() {
        let folder = std::env::temp_dir().join(format!("culvert-shortcut-{}", std::process::id()));
        fs::create_dir_all(&folder).unwrap();
        let folder = fs::canonicalize(folder).unwrap();
        let shortcut = Shortcut {
            link: folder.join("link.conf"),
            plain_list: folder.join("plain.conf"),
            service: folder.join("service.conf"),
            saved: folder.join("saved"),
        };
        for file in [&shortcut.plain_list, &shortcut.service] {
            fs::write(file, "").unwrap();
        }
        symlink("./plain.conf", &shortcut.link).unwrap();
        shortcut.lead_to_service().unwrap();
        shortcut.lead_to_service().unwrap();
        assert_eq!(fs::read_link(&shortcut.link).unwrap(), shortcut.service);
        shortcut.restore().unwrap();
        shortcut.restore().unwrap();
        assert_eq!(
            fs::read_link(&shortcut.link).unwrap(),
            Path::new("./plain.conf")
        );
        fs::remove_dir_all(&folder).unwrap();
    }

    #[test]
    fn the_original_resolv_conf_comes_back() {
        let path = std::env::temp_dir().join(format!("culvert-resolv-{}", std::process::id()));
        let original = "# mine\nsearch lan\nnameserver 192.168.0.1\n";
        fs::write(&path, original).unwrap();
        let mut backend = ResolvConf::at(&path);
        let offer = Offer {
            servers: vec![Server::parse("10.8.0.1").unwrap()],
            search: vec!["corp.test".into()],
            ..Offer::default()
        };
        for _ in 0..2 {
            backend.apply(Plan::Both, &offer).unwrap();
        }
        let changed = fs::read_to_string(&path).unwrap();
        assert!(backend.is_in_place(&offer));
        assert!(changed.find("10.8.0.1") < changed.find("192.168.0.1"));
        assert_eq!(changed.matches("nameserver 10.8.0.1").count(), 1);
        assert!(changed.contains("search corp.test lan\n"));
        assert!(changed.contains("\nnameserver 192.168.0.1\n"));
        let vpn_only = Offer {
            vpn_only: true,
            ..offer
        };
        backend.apply(Plan::Everything, &vpn_only).unwrap();
        let changed = fs::read_to_string(&path).unwrap();
        assert!(!changed.contains("\nnameserver 192.168.0.1\n"));
        Backend::remove(&mut backend).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), original);
        fs::remove_file(&path).unwrap();
    }

    #[test]
    fn replies_are_understood() {
        let reply = |flags: u8, answers: u8| [0, 7, 0x81, flags, 0, 1, 0, answers, 0, 0, 0, 0];
        assert_eq!(read_reply(7, &reply(0, 1)), Some(true));
        assert_eq!(read_reply(7, &reply(0, 0)), Some(false));
        assert_eq!(read_reply(7, &reply(3, 0)), Some(false));
        assert_eq!(read_reply(8, &reply(0, 1)), None);
        assert_eq!(read_reply(7, &[0, 7]), None);
        assert_eq!(read_reply(7, &question(7, "a.test")), None);
    }
}
