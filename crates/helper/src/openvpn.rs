//! Finds the OpenVPN program: the copy that came with the Flatpak app, or the system's own.

use std::path::{Path, PathBuf};
use std::process::Command;

use crate::{SAFE_PATH, own_program};

const FIRST_WITH_DNS_HOOK: (u32, u32) = (2, 7);
const BUNDLE: &str = "runtime";

pub enum OpenVpn {
    /// A folder with OpenVPN, every library it needs and the loader that joins them.
    Bundled(PathBuf),
    System(PathBuf),
}

fn bundle_beside_helper() -> Option<PathBuf> {
    let folder = own_program().ok()?.with_file_name(BUNDLE);
    folder.join("loader").is_file().then_some(folder)
}

fn system_program() -> Option<PathBuf> {
    SAFE_PATH
        .split(':')
        .map(|folder| Path::new(folder).join("openvpn"))
        .find(|path| path.is_file())
}

impl OpenVpn {
    pub fn find() -> Option<Self> {
        bundle_beside_helper()
            .map(Self::Bundled)
            .or_else(|| system_program().map(Self::System))
    }

    /// OpenVPN without arguments and with a clean environment.
    pub fn command(&self) -> Command {
        let mut command = match self {
            Self::System(program) => Command::new(program),
            Self::Bundled(folder) => {
                let mut command = Command::new(folder.join("loader"));
                command
                    .args(["--inhibit-cache", "--library-path"])
                    .arg(folder)
                    .arg(folder.join("openvpn"));
                command
            }
        };
        command
            .env_clear()
            .env("PATH", SAFE_PATH)
            .env("LANG", "C.UTF-8");
        if let Self::Bundled(folder) = self {
            command
                .env("OPENSSL_MODULES", folder)
                .env("OPENSSL_CONF", "/dev/null");
        }
        command
    }

    pub fn has_dns_hook(&self) -> bool {
        let output = self.command().arg("--version").output();
        let version = output
            .ok()
            .and_then(|output| parse_version(&String::from_utf8_lossy(&output.stdout)));
        version.is_some_and(|version| version >= FIRST_WITH_DNS_HOOK)
    }
}

fn parse_version(output: &str) -> Option<(u32, u32)> {
    let mut parts = output
        .strip_prefix("OpenVPN ")?
        .split_whitespace()
        .next()?
        .split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts
        .next()?
        .split(|each: char| !each.is_ascii_digit())
        .next()?
        .parse()
        .ok()?;
    Some((major, minor))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_are_read() {
        assert_eq!(
            parse_version("OpenVPN 2.7.10 [git:x] x86_64\n"),
            Some((2, 7))
        );
        assert_eq!(parse_version("OpenVPN 2.8_beta1 x86_64"), Some((2, 8)));
        assert_eq!(parse_version("something else"), None);
    }
}
