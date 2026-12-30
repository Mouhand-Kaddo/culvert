//! Decides how the VPN's DNS and the computer's normal DNS should work side by side.
//!
//! Windows asks every network adapter's DNS server and takes the first useful answer.
//! Linux usually asks only one, so the setup has to match what the VPN's server can answer.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::{IpAddr, SocketAddr};

const DNS_PORT: u16 = 53;
const MAX_DOMAIN_LENGTH: usize = 253;
const MAX_LABEL_LENGTH: usize = 63;

pub type Environment = BTreeMap<String, String>;

/// How names are looked up while a VPN is on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Plan {
    Everything,
    Both,
    OnlyDomains,
    NotAnswering,
    InternalOnly,
    NotProvided,
    Untouched,
    Failed,
}

impl Plan {
    pub const ALL: [Plan; 8] = [
        Plan::Everything,
        Plan::Both,
        Plan::OnlyDomains,
        Plan::NotAnswering,
        Plan::InternalOnly,
        Plan::NotProvided,
        Plan::Untouched,
        Plan::Failed,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Plan::Everything => "everything",
            Plan::Both => "both",
            Plan::OnlyDomains => "only-domains",
            Plan::NotAnswering => "not-answering",
            Plan::InternalOnly => "internal-only",
            Plan::NotProvided => "not-provided",
            Plan::Untouched => "untouched",
            Plan::Failed => "failed",
        }
    }

    pub fn from_name(name: &str) -> Option<Plan> {
        Plan::ALL.into_iter().find(|each| each.as_str() == name)
    }

    pub fn changes_the_system(self) -> bool {
        matches!(self, Plan::Everything | Plan::Both | Plan::OnlyDomains)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Server {
    pub address: IpAddr,
    pub port: u16,
}

impl Server {
    pub fn parse(text: &str) -> Option<Server> {
        let text = text.trim();
        let unbracketed = text
            .strip_prefix('[')
            .and_then(|rest| rest.strip_suffix(']'))
            .unwrap_or(text);
        let server = match unbracketed.parse() {
            Ok(address) => Server {
                address,
                port: DNS_PORT,
            },
            Err(_) => {
                let socket: SocketAddr = text.parse().ok()?;
                Server {
                    address: socket.ip(),
                    port: socket.port(),
                }
            }
        };
        let is_usable =
            !server.address.is_unspecified() && !server.address.is_multicast() && server.port != 0;
        is_usable.then_some(server)
    }

    pub fn has_standard_port(&self) -> bool {
        self.port == DNS_PORT
    }
}

impl fmt::Display for Server {
    fn fmt(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        if self.has_standard_port() {
            self.address.fmt(formatter)
        } else {
            SocketAddr::new(self.address, self.port).fmt(formatter)
        }
    }
}

/// The DNS settings a VPN connection came with, or the ones the user typed.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Offer {
    pub servers: Vec<Server>,
    pub search: Vec<String>,
    pub only_domains: Vec<String>,
    pub vpn_only: bool,
}

/// What the VPN's DNS servers did with a test question.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Answers {
    pub replied: bool,
    pub knows_public_names: bool,
}

/// Returns a tidy domain name, or nothing if it is not one. International names must be in ASCII form.
pub fn valid_domain(text: &str) -> Option<String> {
    let name = text.trim().trim_matches('.');
    let name = name.strip_prefix("*.").unwrap_or(name).to_ascii_lowercase();
    let is_label = |label: &str| {
        (1..=MAX_LABEL_LENGTH).contains(&label.len())
            && !label.starts_with('-')
            && label
                .bytes()
                .all(|each| each.is_ascii_alphanumeric() || each == b'-' || each == b'_')
    };
    (name.len() <= MAX_DOMAIN_LENGTH && name.split('.').all(is_label)).then_some(name)
}

pub fn unique<T: PartialEq>(items: impl IntoIterator<Item = T>) -> Vec<T> {
    items.into_iter().fold(Vec::new(), |mut found, item| {
        if !found.contains(&item) {
            found.push(item);
        }
        found
    })
}

/// Reads the DNS settings OpenVPN hands to its hooks, in the 2.7 or the older format.
pub fn offer_from_environment(environment: &Environment) -> Offer {
    modern_offer(environment).unwrap_or_else(|| legacy_offer(environment))
}

fn numbered<'a>(environment: &'a Environment, prefix: &str) -> Vec<&'a str> {
    let mut found: Vec<(u32, &str)> = environment
        .iter()
        .filter_map(|(key, value)| {
            let number = key.strip_prefix(prefix)?;
            Some((
                number.strip_prefix('_').unwrap_or(number).parse().ok()?,
                value.as_str(),
            ))
        })
        .collect();
    found.sort();
    found.into_iter().map(|(_, value)| value).collect()
}

fn domains(values: Vec<&str>) -> Vec<String> {
    unique(values.into_iter().filter_map(valid_domain))
}

fn modern_offer(environment: &Environment) -> Option<Offer> {
    let server_ids: BTreeSet<u32> = environment
        .keys()
        .filter_map(|key| {
            key.strip_prefix("dns_server_")?
                .split_once("_address")?
                .0
                .parse()
                .ok()
        })
        .collect();
    let is_plain = |id: &u32| {
        environment
            .get(&format!("dns_server_{id}_transport"))
            .is_none_or(|each| each == "plain")
    };
    let id = server_ids.into_iter().find(is_plain)?;
    let addresses = numbered(environment, &format!("dns_server_{id}_address"));
    let servers = addresses
        .into_iter()
        .zip(1..)
        .filter_map(|(address, number)| {
            let mut server = Server::parse(address)?;
            if let Some(port) = environment.get(&format!("dns_server_{id}_port_{number}")) {
                server.port = port.parse().ok().filter(|port| *port != 0)?;
            }
            Some(server)
        });
    Some(Offer {
        servers: unique(servers),
        search: domains(numbered(environment, "dns_search_domain")),
        only_domains: domains(numbered(
            environment,
            &format!("dns_server_{id}_resolve_domain"),
        )),
        vpn_only: false,
    })
}

fn legacy_offer(environment: &Environment) -> Offer {
    let mut offer = Offer::default();
    let (mut search, mut only_domains) = (Vec::new(), Vec::new());
    for option in numbered(environment, "foreign_option") {
        let words: Vec<&str> = option.split_whitespace().collect();
        match words.as_slice() {
            ["block-outside-dns", ..] => offer.vpn_only = true,
            ["dhcp-option", kind, value, ..] => match kind.to_ascii_uppercase().as_str() {
                "DNS" | "DNS6" => offer.servers.extend(Server::parse(value)),
                "DOMAIN" | "ADAPTER_DOMAIN_SUFFIX" | "DOMAIN-SEARCH" => search.push(*value),
                "DOMAIN-ROUTE" if *value == "." => offer.vpn_only = true,
                "DOMAIN-ROUTE" => only_domains.push(*value),
                _ => {}
            },
            _ => {}
        }
    }
    offer.servers = unique(offer.servers);
    offer.search = domains(search);
    offer.only_domains = domains(only_domains);
    offer
}

/// Picks a setup. `can_merge` says whether this system can ask two DNS servers at once.
pub fn choose_plan(offer: &Offer, answers: Answers, all_traffic: bool, can_merge: bool) -> Plan {
    if offer.servers.is_empty() {
        Plan::NotProvided
    } else if offer.vpn_only {
        Plan::Everything
    } else if !answers.replied {
        Plan::NotAnswering
    } else if !offer.only_domains.is_empty() && can_merge {
        Plan::OnlyDomains
    } else if all_traffic && answers.knows_public_names {
        Plan::Everything
    } else if can_merge || answers.knows_public_names {
        Plan::Both
    } else {
        Plan::InternalOnly
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn environment(entries: &[(&str, &str)]) -> Environment {
        entries
            .iter()
            .map(|(key, value)| (key.to_string(), value.to_string()))
            .collect()
    }

    fn offer(server: &str) -> Offer {
        Offer {
            servers: vec![Server::parse(server).unwrap()],
            ..Offer::default()
        }
    }

    #[test]
    fn modern_format() {
        let offer = offer_from_environment(&environment(&[
            ("dns_server_2_address_1", "10.0.0.9"),
            ("dns_server_1_address_1", "10.0.0.1"),
            ("dns_server_1_address_2", "fd00::1"),
            ("dns_server_1_port_2", "5353"),
            ("dns_server_1_resolve_domain_1", "corp.test"),
            ("dns_search_domain_1", "eu.corp.test"),
        ]));
        let servers: Vec<String> = offer.servers.iter().map(Server::to_string).collect();
        assert_eq!(servers, ["10.0.0.1", "[fd00::1]:5353"]);
        assert_eq!(
            (offer.only_domains, offer.search),
            (vec!["corp.test".into()], vec!["eu.corp.test".into()])
        );
    }

    #[test]
    fn servers_that_need_encryption_are_skipped() {
        let offer = offer_from_environment(&environment(&[
            ("dns_server_0_address_1", "10.0.0.9"),
            ("dns_server_0_transport", "DoH"),
            ("dns_server_1_address_1", "10.0.0.1"),
        ]));
        assert_eq!(offer.servers, [Server::parse("10.0.0.1").unwrap()]);
    }

    #[test]
    fn older_format() {
        let offer = offer_from_environment(&environment(&[
            ("foreign_option_1", "dhcp-option DNS 10.0.0.1"),
            ("foreign_option_10", "dhcp-option DOMAIN b.test"),
            ("foreign_option_2", "dhcp-option DOMAIN a.test"),
            ("foreign_option_3", "dhcp-option WINS 10.0.0.3"),
            ("foreign_option_4", "dhcp-option DNS --evil"),
            ("foreign_option_5", "dhcp-option DOMAIN $(id)"),
        ]));
        assert_eq!(offer.servers, [Server::parse("10.0.0.1").unwrap()]);
        assert_eq!(offer.search, ["a.test", "b.test"]);
    }

    #[test]
    fn hostile_values_are_rejected() {
        let (long_server, long_domain) = ("a".repeat(9000), "x".repeat(300));
        for text in [
            "",
            "-x",
            "1.2.3",
            "1.2.3.4:99999",
            "1.2.3.4:0",
            "0.0.0.0",
            "1.2.3.4\nnameserver 6.6.6.6",
            "١.١.١.١",
            &long_server,
        ] {
            assert_eq!(Server::parse(text), None, "{text:.20}");
        }
        for text in [
            "",
            "--interface",
            "a b",
            "a..b",
            &long_domain,
            "\u{202e}moc",
            "<b>x</b>",
            "a\nb",
            ".",
        ] {
            assert_eq!(valid_domain(text), None, "{text:.20}");
        }
    }

    #[test]
    fn plans() {
        let public = Answers {
            replied: true,
            knows_public_names: true,
        };
        let private = Answers {
            replied: true,
            knows_public_names: false,
        };
        let silent = Answers::default();
        let plain = offer("10.8.0.1");
        let split = Offer {
            only_domains: vec!["corp.test".into()],
            ..plain.clone()
        };
        let vpn_only = Offer {
            vpn_only: true,
            ..plain.clone()
        };
        for (offer, answers, all_traffic, can_merge, expected) in [
            (&Offer::default(), silent, true, true, Plan::NotProvided),
            (&plain, silent, true, true, Plan::NotAnswering),
            (&plain, public, true, true, Plan::Everything),
            (&plain, private, true, true, Plan::Both),
            (&plain, public, false, true, Plan::Both),
            (&plain, private, false, false, Plan::InternalOnly),
            (&plain, public, false, false, Plan::Both),
            (&split, private, false, true, Plan::OnlyDomains),
            (&vpn_only, silent, true, true, Plan::Everything),
        ] {
            assert_eq!(
                choose_plan(offer, answers, all_traffic, can_merge),
                expected
            );
        }
    }
}
