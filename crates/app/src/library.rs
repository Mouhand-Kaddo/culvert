//! Keeps the user's VPNs and every version of their files on disk.

use std::collections::HashMap;
use std::fs::{self, DirBuilder, File, OpenOptions, Permissions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use culvert_core::profile::{MAX_PROFILE_BYTES, Prepared, ProfileError, base_name, prepare};
use gtk::glib;
use serde::{Deserialize, Serialize};

const MAX_NAME_LENGTH: usize = 60;
const MAX_ARCHIVE_FILES: usize = 200;
const HIDDEN_CHARACTERS: &[char] = &['\u{61c}', '\u{200b}', '\u{200e}', '\u{200f}', '\u{feff}'];

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Version {
    pub id: String,
    pub number: u32,
    pub filename: String,
    pub added: f64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NamesMode {
    #[default]
    Automatic,
    Custom,
    Leave,
}

/// How the user wants DNS to work for one VPN.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct NamesChoice {
    pub mode: NamesMode,
    pub servers: Vec<String>,
    pub domains: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Vpn {
    pub id: String,
    pub name: String,
    pub versions: Vec<Version>,
    pub active: String,
    #[serde(default)]
    pub names: NamesChoice,
    /// Whether everything goes through this VPN, using only its DNS.
    #[serde(default = "all_traffic_by_default")]
    pub all_traffic: bool,
}

fn all_traffic_by_default() -> bool {
    true
}

impl Vpn {
    pub fn active_version(&self) -> Option<&Version> {
        self.versions
            .iter()
            .find(|each| each.id == self.active)
            .or_else(|| self.newest_version())
    }

    pub fn newest_version(&self) -> Option<&Version> {
        self.versions.iter().max_by_key(|each| each.number)
    }
}

/// A file that has been read and checked but not saved yet.
#[derive(Debug, Clone)]
pub struct Import {
    pub name: String,
    pub filename: String,
    pub prepared: Prepared,
}

/// Makes a name safe to show: no hidden or direction-changing characters, no line breaks, not too long.
pub fn clean_name(text: &str) -> String {
    let is_hidden = |each: char| {
        HIDDEN_CHARACTERS.contains(&each)
            || matches!(each, '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{206f}')
    };
    let is_break = |each: char| each.is_control() || matches!(each, '\u{2028}' | '\u{2029}');
    let visible: String = text
        .chars()
        .filter(|each| !is_hidden(*each))
        .map(|each| if is_break(each) { ' ' } else { each })
        .collect();
    let words: Vec<&str> = visible.split_whitespace().collect();
    let name: String = words.join(" ").chars().take(MAX_NAME_LENGTH).collect();
    if name.trim().is_empty() {
        "VPN".into()
    } else {
        name.trim().into()
    }
}

fn decode(contents: &[u8]) -> String {
    let utf16 = |bytes: &[u8], join: fn([u8; 2]) -> u16| {
        let units: Vec<u16> = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| join([pair[0], pair[1]]))
            .collect();
        String::from_utf16_lossy(&units)
    };
    match contents {
        [0xff, 0xfe, rest @ ..] => utf16(rest, u16::from_le_bytes),
        [0xfe, 0xff, rest @ ..] => utf16(rest, u16::from_be_bytes),
        _ => match std::str::from_utf8(contents) {
            Ok(text) => text.into(),
            Err(_) => contents.iter().map(|byte| char::from(*byte)).collect(),
        },
    }
}

fn has_suffix(name: &str, suffixes: &[&str]) -> bool {
    Path::new(name)
        .extension()
        .and_then(|each| each.to_str())
        .is_some_and(|found| suffixes.iter().any(|each| each.eq_ignore_ascii_case(found)))
}

fn is_profile(name: &str) -> bool {
    has_suffix(name, &["ovpn", "conf"])
}

fn read_limited(path: &Path) -> Option<Vec<u8>> {
    let is_file = fs::metadata(path).is_ok_and(|found| found.is_file());
    if !is_file {
        return None;
    }
    let mut contents = Vec::new();
    File::open(path)
        .ok()?
        .take(MAX_PROFILE_BYTES as u64 + 1)
        .read_to_end(&mut contents)
        .ok()?;
    Some(contents)
}

fn make_import(
    file: &str,
    contents: &[u8],
    read_companion: &dyn Fn(&str) -> Option<Vec<u8>>,
) -> Result<Import, ProfileError> {
    let prepared = prepare(&decode(contents), &|path| read_companion(base_name(path)))?;
    let stem = Path::new(file)
        .file_stem()
        .map(|each| each.to_string_lossy())
        .unwrap_or_default();
    Ok(Import {
        name: clean_name(&stem),
        filename: clean_name(file),
        prepared,
    })
}

fn read_archive(path: &Path) -> Result<Vec<Import>, ProfileError> {
    let unreadable = || {
        ProfileError::new(
            "This zip file can’t be opened. It may be damaged or protected by a password.",
        )
    };
    let too_big = || ProfileError::new("This zip file is too big to be a VPN download.");
    let mut archive = zip::ZipArchive::new(File::open(path).map_err(|_| unreadable())?)
        .map_err(|_| unreadable())?;
    if archive.len() > MAX_ARCHIVE_FILES {
        return Err(too_big());
    }
    let mut files = HashMap::new();
    for index in 0..archive.len() {
        let entry = archive.by_index(index).map_err(|_| unreadable())?;
        if entry.is_dir() {
            continue;
        }
        let name = base_name(&entry.name().map_err(|_| unreadable())?).to_string();
        let mut contents = Vec::new();
        entry
            .take(MAX_PROFILE_BYTES as u64 + 1)
            .read_to_end(&mut contents)
            .map_err(|_| unreadable())?;
        if contents.len() > MAX_PROFILE_BYTES {
            return Err(too_big());
        }
        files.insert(name, contents);
    }
    let mut profiles: Vec<&String> = files.keys().filter(|name| is_profile(name)).collect();
    profiles.sort();
    if profiles.is_empty() {
        return Err(ProfileError::new("There is no VPN file in this zip file."));
    }
    profiles
        .into_iter()
        .map(|name| {
            make_import(name, &files[name], &|companion| {
                files.get(companion).cloned()
            })
        })
        .collect()
}

/// Reads the chosen files together, so certificates picked alongside a profile are found.
pub fn read_files(paths: &[PathBuf]) -> Result<Vec<Import>, ProfileError> {
    let name_of = |path: &Path| {
        path.file_name()
            .map(|each| each.to_string_lossy().into_owned())
            .unwrap_or_default()
    };
    let chosen: HashMap<String, &PathBuf> =
        paths.iter().map(|path| (name_of(path), path)).collect();
    let mut imports = Vec::new();
    for path in paths {
        let name = name_of(path);
        if has_suffix(&name, &["zip"]) {
            imports.extend(read_archive(path)?);
        } else if is_profile(&name) {
            let contents = read_limited(path)
                .ok_or_else(|| ProfileError::new("This file can’t be opened."))?;
            let folder = path.parent().unwrap_or(Path::new("."));
            imports.push(make_import(
                &name,
                &contents,
                &|companion| match chosen.get(companion) {
                    Some(path) => read_limited(path),
                    None => read_limited(&folder.join(companion)),
                },
            )?);
        }
    }
    if imports.is_empty() {
        return Err(ProfileError::new(
            "Choose a VPN file. Its name usually ends in .ovpn or .conf.",
        ));
    }
    Ok(imports)
}

fn write_private(path: &Path, contents: &str) -> io::Result<()> {
    let temporary = path.with_extension("new");
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&temporary)?;
    file.write_all(contents.as_bytes())?;
    file.sync_all()?;
    fs::rename(temporary, path)
}

fn make_private_folder(path: &Path) -> io::Result<()> {
    DirBuilder::new().recursive(true).mode(0o700).create(path)?;
    fs::set_permissions(path, Permissions::from_mode(0o700))
}

fn seconds_now() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs_f64()
}

pub struct Library {
    directory: PathBuf,
    vpns: Vec<Vpn>,
}

impl Library {
    pub fn open_default() -> io::Result<Self> {
        Self::open(glib::user_data_dir().join("culvert"))
    }

    pub fn open(directory: PathBuf) -> io::Result<Self> {
        make_private_folder(&directory)?;
        let index = directory.join("vpns.json");
        let vpns = match fs::read_to_string(&index) {
            Ok(contents) => serde_json::from_str(&contents).or_else(|_| {
                let damaged = directory.join(format!("vpns.damaged-{}.json", seconds_now() as u64));
                fs::rename(&index, damaged).map(|()| Vec::new())
            })?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => Vec::new(),
            Err(error) => return Err(error),
        };
        Ok(Self { directory, vpns })
    }

    fn save(&self) -> io::Result<()> {
        write_private(
            &self.directory.join("vpns.json"),
            &serde_json::to_string_pretty(&self.vpns)?,
        )
    }

    pub fn vpns(&self) -> &[Vpn] {
        &self.vpns
    }

    pub fn find(&self, id: &str) -> Option<&Vpn> {
        self.vpns.iter().find(|each| each.id == id)
    }

    pub fn named(&self, name: &str) -> Option<&Vpn> {
        self.vpns
            .iter()
            .find(|each| each.name.to_lowercase() == name.to_lowercase())
    }

    fn change(&mut self, id: &str, change: impl FnOnce(&mut Vpn)) -> io::Result<()> {
        if let Some(vpn) = self.vpns.iter_mut().find(|each| each.id == id) {
            change(vpn);
        }
        self.save()
    }

    fn path_of(&self, vpn_id: &str, version_id: &str) -> PathBuf {
        self.directory
            .join(vpn_id)
            .join(format!("{version_id}.ovpn"))
    }

    /// The text of the version in use.
    pub fn text_of(&self, id: &str) -> io::Result<String> {
        let version = self
            .find(id)
            .and_then(Vpn::active_version)
            .ok_or(io::ErrorKind::NotFound)?;
        fs::read_to_string(self.path_of(id, &version.id))
    }

    pub fn version_with_text(&self, id: &str, text: &str) -> Option<&Version> {
        let is_same = |version: &&Version| {
            fs::read_to_string(self.path_of(id, &version.id)).is_ok_and(|saved| saved == text)
        };
        self.find(id)?.versions.iter().find(is_same)
    }

    fn store(&self, vpn: &mut Vpn, import: &Import) -> io::Result<()> {
        let version = Version {
            id: glib::uuid_string_random().replace('-', ""),
            number: vpn.newest_version().map_or(1, |each| each.number + 1),
            filename: import.filename.clone(),
            added: seconds_now(),
        };
        make_private_folder(&self.directory.join(&vpn.id))?;
        write_private(&self.path_of(&vpn.id, &version.id), &import.prepared.text)?;
        vpn.active = version.id.clone();
        vpn.versions.push(version);
        Ok(())
    }

    /// Saves a new VPN and returns its id.
    pub fn add_vpn(&mut self, import: &Import) -> io::Result<String> {
        let shortened: String = import.name.chars().take(MAX_NAME_LENGTH - 4).collect();
        let numbered = (2..).map(|number| format!("{shortened} {number}"));
        let name = std::iter::once(import.name.clone())
            .chain(numbered)
            .find(|name| self.named(name).is_none());
        let mut vpn = Vpn {
            id: glib::uuid_string_random().replace('-', ""),
            name: name.unwrap_or_default(),
            versions: Vec::new(),
            active: String::new(),
            names: NamesChoice::default(),
            all_traffic: all_traffic_by_default(),
        };
        self.store(&mut vpn, import)?;
        let id = vpn.id.clone();
        self.vpns.push(vpn);
        self.save()?;
        Ok(id)
    }

    /// Saves a newer file for a VPN. Returns the number of the version if this file was saved before.
    pub fn add_version(&mut self, id: &str, import: &Import) -> io::Result<Option<u32>> {
        if let Some(existing) = self.version_with_text(id, &import.prepared.text).cloned() {
            self.use_version(id, &existing.id)?;
            return Ok(Some(existing.number));
        }
        let Some(mut vpn) = self.find(id).cloned() else {
            return Ok(None);
        };
        self.store(&mut vpn, import)?;
        self.change(id, |saved| *saved = vpn)?;
        Ok(None)
    }

    pub fn use_version(&mut self, id: &str, version_id: &str) -> io::Result<()> {
        self.change(id, |vpn| vpn.active = version_id.into())
    }

    /// Deletes a version. The last one stays, because a VPN needs a file.
    pub fn remove_version(&mut self, id: &str, version_id: &str) -> io::Result<()> {
        if self.find(id).is_none_or(|vpn| vpn.versions.len() < 2) {
            return Ok(());
        }
        self.change(id, |vpn| {
            vpn.versions.retain(|each| each.id != version_id);
            if vpn.active == version_id {
                vpn.active = vpn
                    .newest_version()
                    .map(|each| each.id.clone())
                    .unwrap_or_default();
            }
        })?;
        fs::remove_file(self.path_of(id, version_id))
    }

    pub fn rename(&mut self, id: &str, name: &str) -> io::Result<()> {
        self.change(id, |vpn| vpn.name = clean_name(name))
    }

    pub fn set_names(&mut self, id: &str, names: NamesChoice) -> io::Result<()> {
        self.change(id, |vpn| vpn.names = names)
    }

    pub fn set_all_traffic(&mut self, id: &str, all_traffic: bool) -> io::Result<()> {
        self.change(id, |vpn| vpn.all_traffic = all_traffic)
    }

    pub fn remove(&mut self, id: &str) -> io::Result<()> {
        self.vpns.retain(|each| each.id != id);
        self.save()?;
        fs::remove_dir_all(self.directory.join(id))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Folder(PathBuf);

    impl Folder {
        fn new() -> Self {
            let path =
                std::env::temp_dir().join(format!("culvert-test-{}", glib::uuid_string_random()));
            fs::create_dir(&path).unwrap();
            Self(path)
        }

        fn write(&self, name: &str, contents: impl AsRef<[u8]>) -> PathBuf {
            let path = self.0.join(name);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, contents).unwrap();
            path
        }

        fn import(&self, server: &str) -> Import {
            read_files(&[self.write("Work.ovpn", format!("client\nremote {server} 1194\n"))])
                .unwrap()
                .remove(0)
        }

        fn library(&self) -> Library {
            Library::open(self.0.join("data")).unwrap()
        }
    }

    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn versions_are_kept_and_survive_a_restart() {
        let folder = Folder::new();
        let mut library = folder.library();
        let id = library.add_vpn(&folder.import("one.example")).unwrap();
        assert_eq!(
            library
                .add_version(&id, &folder.import("two.example"))
                .unwrap(),
            None
        );
        let first = library.vpns()[0].versions[0].id.clone();
        library.use_version(&id, &first).unwrap();
        let restarted = folder.library();
        let numbers: Vec<u32> = restarted.vpns()[0]
            .versions
            .iter()
            .map(|each| each.number)
            .collect();
        assert_eq!(numbers, [1, 2]);
        assert!(restarted.text_of(&id).unwrap().contains("one.example"));
    }

    #[test]
    fn adding_the_same_file_again_reuses_it() {
        let folder = Folder::new();
        let mut library = folder.library();
        let id = library.add_vpn(&folder.import("one.example")).unwrap();
        assert_eq!(
            library
                .add_version(&id, &folder.import("one.example"))
                .unwrap(),
            Some(1)
        );
        assert_eq!(library.vpns()[0].versions.len(), 1);
    }

    #[test]
    fn removing_the_version_in_use_falls_back_to_the_newest() {
        let folder = Folder::new();
        let mut library = folder.library();
        let id = library.add_vpn(&folder.import("one.example")).unwrap();
        library
            .add_version(&id, &folder.import("two.example"))
            .unwrap();
        for _ in 0..2 {
            let active = library.vpns()[0].active.clone();
            library.remove_version(&id, &active).unwrap();
        }
        assert_eq!(library.vpns()[0].versions.len(), 1);
        assert_eq!(library.vpns()[0].active_version().unwrap().number, 1);
    }

    #[test]
    fn saved_files_are_private() {
        let folder = Folder::new();
        let mut library = folder.library();
        let id = library.add_vpn(&folder.import("one.example")).unwrap();
        let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode(&library.path_of(&id, &library.vpns()[0].active)),
            0o600
        );
        assert_eq!(mode(&library.directory.join(&id)), 0o700);
        assert_eq!(mode(&library.directory.join("vpns.json")), 0o600);
    }

    #[test]
    fn a_second_vpn_with_the_same_name_gets_a_number() {
        let folder = Folder::new();
        let mut library = folder.library();
        library.add_vpn(&folder.import("one.example")).unwrap();
        library.add_vpn(&folder.import("two.example")).unwrap();
        assert_eq!(library.vpns()[1].name, "Work 2");
        assert!(library.vpns()[1].all_traffic);
    }

    #[test]
    fn a_damaged_list_does_not_stop_the_app() {
        let folder = Folder::new();
        folder.write("data/vpns.json", "{broken");
        assert!(folder.library().vpns().is_empty());
        assert_eq!(fs::read_dir(folder.0.join("data")).unwrap().count(), 1);
    }

    #[test]
    fn lists_saved_by_the_first_version_still_open() {
        let folder = Folder::new();
        folder.write(
            "data/vpns.json",
            r#"[{"id":"a","name":"Work","versions":[{"id":"b","number":1,"filename":"w.ovpn","added":1.5}],"active":"b","names":{"mode":"custom","servers":["10.0.0.1"],"domains":[]}}]"#,
        );
        assert_eq!(folder.library().vpns()[0].names.mode, NamesMode::Custom);
        assert!(folder.library().vpns()[0].all_traffic);
    }

    #[test]
    fn zip_files_with_separate_certificates() {
        let folder = Folder::new();
        let path = folder.0.join("office.zip");
        let mut archive = zip::ZipWriter::new(File::create(&path).unwrap());
        for (name, contents) in [
            ("office/office.ovpn", "client\nremote a 1\nca ca.crt\n"),
            ("office/ca.crt", "CERT\n"),
        ] {
            archive
                .start_file(name, zip::write::SimpleFileOptions::default())
                .unwrap();
            archive.write_all(contents.as_bytes()).unwrap();
        }
        archive.finish().unwrap();
        let import = read_files(&[path]).unwrap().remove(0);
        assert!(import.prepared.missing.is_empty() && import.prepared.text.contains("CERT"));
    }

    #[test]
    fn only_neighbouring_files_are_read() {
        let folder = Folder::new();
        folder.write("secret.txt", "user\npassword\n");
        let path = folder.write(
            "download/x.ovpn",
            "client\nremote a 1\nauth-user-pass ../secret.txt\n",
        );
        assert_eq!(read_files(&[path]).unwrap()[0].prepared.username, "");
    }

    #[test]
    fn wireguard_files_are_added() {
        let folder = Folder::new();
        let key = "YAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=";
        let text = format!(
            "[Interface]\nPrivateKey = {key}\nAddress = 10.7.0.2/24\n[Peer]\nPublicKey = {key}\nEndpoint = a.example:51820\nAllowedIPs = 10.7.0.0/24\n"
        );
        let import = read_files(&[folder.write("Office.conf", text)])
            .unwrap()
            .remove(0);
        assert_eq!(import.name, "Office");
        assert!(import.prepared.text.contains("Endpoint = a.example:51820"));
    }

    #[test]
    fn wrong_files_are_refused() {
        let folder = Folder::new();
        for (name, contents) in [
            ("a.txt", &b"x"[..]),
            ("a.zip", b"not a zip"),
            ("a.ovpn", b"\0\xff\xfe"),
            ("big.ovpn", &[b'#'; 2_000_000]),
        ] {
            assert!(
                read_files(&[folder.write(name, contents)]).is_err(),
                "{name}"
            );
        }
    }

    #[test]
    fn names_are_made_safe_to_show() {
        assert_eq!(clean_name("a\u{202e}gpj.\u{200b}\nb"), "agpj. b");
        assert_eq!(clean_name(" \u{202e}\n "), "VPN");
        assert_eq!(clean_name(&"x".repeat(5000)).len(), MAX_NAME_LENGTH);
        assert_eq!(clean_name("مكتب 👩‍💻"), "مكتب 👩‍💻");
    }
}
