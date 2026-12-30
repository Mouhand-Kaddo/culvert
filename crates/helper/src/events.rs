//! Messages to the app.

use std::io::Write;

use crate::dns::InternetPath;
use culvert_core::names::{Offer, Plan, Server};
use serde_json::{Value, json};

/// Writes one JSON line. A closed pipe is ignored because standard input reports the app's exit.
pub fn send(event: Value) {
    let mut output = std::io::stdout().lock();
    let _ = writeln!(output, "{event}");
    let _ = output.flush();
}

pub fn report_internet_path(path: InternetPath) {
    let path = match path {
        InternetPath::Vpn => "vpn",
        InternetPath::Partly => "partly",
        InternetPath::Outside => "outside",
    };
    send(json!({"event": "internet", "path": path}));
}

pub fn report_names(plan: Plan, offer: &Offer, detail: &str) {
    let servers: Vec<String> = offer.servers.iter().map(Server::to_string).collect();
    let domains = if offer.only_domains.is_empty() {
        &offer.search
    } else {
        &offer.only_domains
    };
    send(
        json!({"event": "names", "plan": plan.as_str(), "servers": servers, "domains": domains, "detail": detail}),
    );
}
