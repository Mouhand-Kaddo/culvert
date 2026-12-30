//! Walks through the real window on a virtual display and saves a picture of every screen.
//!
//! Run it with `make tour`. With `CULVERT_TOUR_VPN` set to a folder made by `demo/start.sh`
//! and a helper command in `CULVERT_TOUR_HELPER`, it also turns a real VPN on and off.

use std::cell::RefCell;
use std::env;
use std::ffi::OsString;
use std::fs;
use std::path::PathBuf;
use std::rc::Rc;
use std::time::{Duration, Instant};

use adw::prelude::*;
use gtk::{gio, glib, graphene};

use crate::app::App;
use crate::connection::Phase;
use crate::library::{Library, NamesChoice, NamesMode};
use crate::window::Window;

const SETTLE: Duration = Duration::from_millis(600);
const HELPER: &str = r#"
    say() { echo "$1"; }
    read -r request
    case "$request" in *broken.example*)
        say '{"event":"log","line":"TLS Error: TLS key negotiation failed to occur within 60 seconds"}'; exit 1;;
    esac
    say '{"event":"password","request":"Need '"'Auth'"' username/password SC:1,Enter your 6-digit code"}'
    read -r answer
    case "$answer" in *disconnect*) say '{"event":"ended"}'; exit;; esac
    say '{"event":"password","request":"Verification Failed: '"'Auth'"'"}'
    say '{"event":"password","request":"Need '"'Auth'"' username/password"}'
    read -r answer
    say '{"event":"state","state":"CONNECTED","detail":"SUCCESS","address":"10.8.0.6"}'
    say '{"event":"internet","path":"vpn"}'
    say '{"event":"names","plan":"everything","servers":["10.8.0.1"],"domains":[],"detail":""}'
    say '{"event":"traffic","received":48211223,"sent":1200331}'
    read -r command
    say '{"event":"ended"}'
"#;

const TASKBAR: &str = r#"<node><interface name="org.kde.StatusNotifierWatcher">
    <method name="RegisterStatusNotifierItem"><arg type="s" direction="in"/></method>
</interface></node>"#;

struct Tour {
    app: Rc<App>,
    window: Rc<Window>,
    files: PathBuf,
    pictures: PathBuf,
}

fn descendants(widget: &gtk::Widget) -> Vec<gtk::Widget> {
    let mut found = vec![widget.clone()];
    let mut child = widget.first_child();
    while let Some(each) = child {
        found.extend(descendants(&each));
        child = each.next_sibling();
    }
    found
}

fn all_of<T: IsA<gtk::Widget>>(root: &impl IsA<gtk::Widget>) -> Vec<T> {
    descendants(root.upcast_ref())
        .into_iter()
        .filter(|each| each.is_mapped())
        .filter_map(|each| each.downcast().ok())
        .collect()
}

impl Tour {
    async fn picture(&self, name: &str) {
        glib::timeout_future(SETTLE).await;
        let widget = &self.window.widget;
        let (width, height) = (widget.width(), widget.height());
        let snapshot = gtk::Snapshot::new();
        gtk::WidgetPaintable::new(Some(widget)).snapshot(&snapshot, width.into(), height.into());
        let area = graphene::Rect::new(0.0, 0.0, width as f32, height as f32);
        let texture = widget
            .renderer()
            .unwrap()
            .render_texture(snapshot.to_node().unwrap(), Some(&area));
        texture
            .save_to_png(self.pictures.join(format!("{name}.png")))
            .unwrap();
    }

    fn file(&self, name: &str, server: &str, extra: &str) -> PathBuf {
        let path = self.files.join(name);
        fs::write(
            &path,
            format!("client\ndev tun\nremote {server} 1194\n{extra}"),
        )
        .unwrap();
        path
    }

    async fn add(&self, path: PathBuf) {
        self.window.import(vec![path], None);
        glib::timeout_future(SETTLE).await;
    }

    async fn resize(&self, width: i32, height: i32) {
        self.window.widget.set_default_size(width, height);
        glib::timeout_future(SETTLE).await;
    }

    fn respond(&self, label: &str) {
        let button = all_of::<gtk::Button>(&self.window.widget)
            .into_iter()
            .find(|each| each.label().as_deref() == Some(label));
        button
            .unwrap_or_else(|| panic!("no button called {label}"))
            .emit_clicked();
    }

    async fn sign_in(&self, password: &str) {
        self.until("the sign-in form", || {
            !all_of::<adw::PasswordEntryRow>(&self.window.widget).is_empty()
        })
        .await;
        for row in all_of::<adw::EntryRow>(&self.window.widget)
            .into_iter()
            .filter(|row| row.is_sensitive())
        {
            match row.title().as_str() {
                "Username" => row.set_text("demo"),
                "Password" => row.set_text(password),
                "Enter your 6-digit code" => row.set_text("123456"),
                _ => {}
            }
        }
        self.respond("Continue");
        glib::timeout_future(SETTLE).await;
    }

    async fn until(&self, what: &str, condition: impl Fn() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(25);
        while !condition() {
            assert!(
                Instant::now() < deadline,
                "waited too long for {what}\n{}",
                self.app.connection.log_text()
            );
            glib::timeout_future(Duration::from_millis(20)).await;
        }
    }

    async fn until_ready(&self) {
        self.until("the VPN to be on", || {
            self.app.connection.status().names.is_some()
        })
        .await;
    }

    fn click_power(&self) {
        assert!(
            all_of::<gtk::Switch>(&self.window.widget)
                .into_iter()
                .rfind(|each| each.ancestor(adw::SwitchRow::static_type()).is_none())
                .unwrap()
                .activate()
        );
    }

    fn vpn_id(&self, name: &str) -> String {
        self.app.library.borrow().named(name).unwrap().id.clone()
    }

    async fn everyday_use(&self) {
        self.picture("01-empty").await;
        self.add(self.file("Work.ovpn", "vpn.example.com", ""))
            .await;
        self.picture("02-added").await;
        self.add(self.file("Work.ovpn", "new.example.com", ""))
            .await;
        self.picture("03-same-name").await;
        self.respond("Add as new version");
        glib::timeout_future(SETTLE).await;
        assert_eq!(self.app.library.borrow().vpns()[0].versions.len(), 2);
        self.add(self.file(
            "Home.ovpn",
            "home.example.com",
            "up /tmp/x\nweird-thing 1\n",
        ))
        .await;
        self.picture("04-note").await;
        self.respond("OK");
        self.add(self.file(
            "School.ovpn",
            "school.example.com",
            "ca ca.crt\nkey my.key\n",
        ))
        .await;
        self.picture("05-missing-files").await;
        self.respond("OK");
        let work = self.vpn_id("Work");
        self.window.open_details(&work);
        glib::timeout_future(SETTLE).await;
        self.click_power();
        self.until("a question", || {
            self.app.connection.phase() == Phase::Waiting
        })
        .await;
        self.picture("06-sign-in").await;
        self.sign_in("wrong").await;
        self.picture("07-sign-in-rejected").await;
        self.sign_in("right").await;
        self.until_ready().await;
        self.picture("08-on").await;
        self.resize(460, 1250).await;
        self.picture("09-details").await;
        self.resize(360, 720).await;
        self.picture("10-details-phone").await;
        let rows = all_of::<adw::ButtonRow>(&self.window.widget);
        rows.iter()
            .find(|row| row.title() == "Show log")
            .unwrap()
            .emit_by_name::<()>("activated", &[]);
        self.picture("11-log-phone").await;
        all_of::<adw::Dialog>(&self.window.widget)
            .last()
            .unwrap()
            .force_close();
        glib::timeout_future(SETTLE).await;
        self.click_power();
        self.until("the VPN to be off", || {
            self.app.connection.phase() == Phase::Off
        })
        .await;
        assert!(self.app.connection.problem().is_none());
        self.window.close_details();
        glib::timeout_future(SETTLE).await;
    }

    async fn problems_and_hostile_names(&self) {
        self.add(self.file("Broken.ovpn", "broken.example", ""))
            .await;
        self.app.turn_on(&self.vpn_id("Broken"));
        self.until("a problem", || self.app.connection.problem().is_some())
            .await;
        let long = "A".repeat(150);
        for name in [
            &long,
            "<b>bold<⁄b><script>alert(1)<",
            "👩‍💻🎉🎉 VPN",
            "مكتب الشركة \u{202e}txt.exe",
            "& &amp; \"quotes\"",
        ] {
            self.add(self.file(&format!("{name}.ovpn"), "x.example", ""))
                .await;
        }
        self.resize(460, 720).await;
        self.picture("12-hostile-names").await;
        self.resize(360, 720).await;
        self.picture("13-hostile-names-phone").await;
        self.window.open_details(&self.vpn_id(&"A".repeat(60)));
        self.picture("14-hostile-details-phone").await;
        self.window.close_details();
        glib::timeout_future(SETTLE).await;
    }

    async fn tray(&self) {
        let bus = self.app.application.dbus_connection().unwrap();
        let taskbar = gio::DBusNodeInfo::for_xml(TASKBAR).unwrap();
        bus.register_object("/StatusNotifierWatcher", &taskbar.interfaces()[0])
            .method_call(|_, _, _, _, _, _, call| call.return_value(None))
            .build()
            .unwrap();
        let _name = gio::bus_own_name_on_connection(
            &bus,
            "org.kde.StatusNotifierWatcher",
            gio::BusNameOwnerFlags::NONE,
            |_, _| {},
            |_, _| {},
        );
        self.until("the tray icon", || self.app.is_in_tray()).await;
        self.window.widget.close();
        self.until("the window to hide", || !self.window.widget.is_visible())
            .await;
        let call = |path: &'static str, interface: &'static str, method: &'static str, values| {
            bus.call_future(
                bus.unique_name().as_deref(),
                path,
                interface,
                method,
                Some(&values),
                None,
                gio::DBusCallFlags::NONE,
                -1,
            )
        };
        let click = |id: i32| {
            call(
                "/StatusNotifierMenu",
                "com.canonical.dbusmenu",
                "Event",
                (id, "clicked", 0i32.to_variant(), 0u32).to_variant(),
            )
        };
        click(10).await.unwrap();
        self.until("the VPN to start from the tray", || {
            self.app.connection.phase() == Phase::Waiting && self.window.widget.is_visible()
        })
        .await;
        click(10).await.unwrap();
        self.until("the VPN to stop from the tray", || {
            self.app.connection.phase() == Phase::Off
        })
        .await;
        self.window.widget.close();
        self.until("the window to hide again", || {
            !self.window.widget.is_visible()
        })
        .await;
        call(
            "/StatusNotifierItem",
            "org.kde.StatusNotifierItem",
            "Activate",
            (0i32, 0i32).to_variant(),
        )
        .await
        .unwrap();
        self.until("the window to open from the tray", || {
            self.window.widget.is_visible()
        })
        .await;
    }

    async fn dark(&self) {
        adw::StyleManager::default().set_color_scheme(adw::ColorScheme::ForceDark);
        let work = self.vpn_id("Work");
        let names = NamesChoice {
            mode: NamesMode::Custom,
            servers: vec!["10.0.0.1".into()],
            domains: Vec::new(),
        };
        self.app
            .library
            .borrow_mut()
            .set_names(&work, names)
            .unwrap();
        self.resize(1100, 800).await;
        self.window.open_details(&work);
        glib::timeout_future(SETTLE).await;
        let rows = all_of::<adw::EntryRow>(&self.window.widget);
        let servers = rows
            .iter()
            .find(|row| row.title().starts_with("DNS servers"))
            .unwrap();
        servers.set_text("10.0.0.1, <x>");
        servers.emit_by_name::<()>("apply", &[]);
        assert!(servers.has_css_class("error"));
        assert_eq!(
            self.app.library.borrow().find(&work).unwrap().names.servers,
            ["10.0.0.1"]
        );
        self.picture("15-dark-wide").await;
    }

    async fn real_vpn(&self, folder: PathBuf) {
        self.add(folder.join("Demo office.ovpn")).await;
        let demo = self.vpn_id("Demo office");
        self.window.open_details(&demo);
        glib::timeout_future(SETTLE).await;
        self.click_power();
        self.sign_in("wrong").await;
        self.sign_in("demo").await;
        self.until_ready().await;
        self.picture("20-real-on").await;
        println!("version 1: {}", self.fetch_intranet().await);
        self.window
            .import(vec![folder.join("newer/Demo office.ovpn")], Some(demo));
        self.until("the switch to start", || {
            self.app.connection.phase() != Phase::On
        })
        .await;
        self.sign_in("demo").await;
        self.until_ready().await;
        self.picture("21-real-version-2").await;
        println!("version 2: {}", self.fetch_intranet().await);
        self.click_power();
        self.until("the VPN to be off", || {
            self.app.connection.phase() == Phase::Off
        })
        .await;
        println!("off: {}", self.fetch_intranet().await);
    }

    async fn fetch_intranet(&self) -> String {
        let report = "%{url} %{http_code}  ";
        let command = [
            "curl",
            "-s",
            "-m",
            "5",
            "-w",
            report,
            "-o",
            "/dev/null",
            "-o",
            "/dev/null",
        ];
        let pages = ["http://intranet.corp.test", "https://example.com"];
        let command: Vec<OsString> = command
            .into_iter()
            .chain(pages)
            .map(OsString::from)
            .collect();
        let command: Vec<_> = command.iter().map(OsString::as_os_str).collect();
        let flags = gio::SubprocessFlags::STDOUT_PIPE | gio::SubprocessFlags::STDERR_MERGE;
        let (output, _) = gio::Subprocess::newv(&command, flags)
            .unwrap()
            .communicate_utf8_future(None)
            .await
            .unwrap();
        output.unwrap_or_default().into()
    }
}

/// GTK keeps running after a panic in one of its callbacks, which would leave the tour waiting.
fn stop_at_first_panic() {
    let report = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |details| {
        report(details);
        std::process::exit(1);
    }));
}

#[test]
#[ignore = "needs a display; run it with `make tour`"]
fn tour() {
    stop_at_first_panic();
    let pictures = PathBuf::from(
        env::var_os("CULVERT_TOUR_PICTURES").expect("CULVERT_TOUR_PICTURES names a folder"),
    );
    let real_vpn = env::var_os("CULVERT_TOUR_VPN").map(PathBuf::from);
    let helper: Vec<OsString> = match env::var("CULVERT_TOUR_HELPER") {
        Ok(command) => command.split(' ').map(OsString::from).collect(),
        Err(_) => ["/bin/sh", "-c", HELPER].map(OsString::from).to_vec(),
    };
    let files = env::temp_dir().join(format!("culvert-tour-{}", std::process::id()));
    fs::create_dir_all(&files).unwrap();
    fs::create_dir_all(&pictures).unwrap();
    let application = adw::Application::builder()
        .application_id("test.culvert.Tour")
        .flags(gio::ApplicationFlags::NON_UNIQUE)
        .build();
    let has_finished = Rc::new(RefCell::new(false));
    application.connect_activate({
        let (files, has_finished) = (files.clone(), has_finished.clone());
        move |application| {
            let app = App::new(
                application,
                Library::open(files.join("data")).unwrap(),
                helper.clone(),
            );
            let tour = Tour {
                window: app.show_window(),
                app,
                files: files.clone(),
                pictures: pictures.clone(),
            };
            let (real_vpn, has_finished, application) =
                (real_vpn.clone(), has_finished.clone(), application.clone());
            glib::spawn_future_local(async move {
                match real_vpn {
                    Some(folder) => tour.real_vpn(folder).await,
                    None => {
                        tour.everyday_use().await;
                        tour.tray().await;
                        tour.problems_and_hostile_names().await;
                        tour.dark().await;
                    }
                }
                has_finished.replace(true);
                application.quit();
            });
        }
    });
    application.run_with_args::<&str>(&[]);
    fs::remove_dir_all(&files).unwrap();
    assert!(*has_finished.borrow());
}
