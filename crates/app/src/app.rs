//! Owns the saved VPNs and the connection, and shows the window.

use std::cell::{Cell, RefCell};
use std::ffi::OsString;
use std::path::PathBuf;
use std::rc::Rc;
use std::time::Duration;

use adw::prelude::*;
use gtk::{gio, glib};

use crate::connection::{Connection, Phase};
use crate::library::Library;
use crate::passwords;
use crate::question::Question;
use crate::tray::Tray;
use crate::window::Window;
use crate::{APP_ID, APP_NAME};

const INSTALLED_HELPER: &str = "/usr/lib/culvert/culvert-helper";
const FLATPAK_DETAILS: &str = "/.flatpak-info";
const CLOCK_SECONDS: u32 = 20;
const QUIT_CHECK: Duration = Duration::from_millis(50);

pub struct App {
    pub application: adw::Application,
    pub library: RefCell<Library>,
    pub connection: Rc<Connection>,
    window: RefCell<Option<Rc<Window>>>,
    last_phase: Cell<Phase>,
    stay_open: RefCell<Option<gio::ApplicationHoldGuard>>,
    tray: RefCell<Option<Rc<Tray>>>,
    activation: RefCell<Option<String>>,
}

/// A Flatpak app cannot change the network itself, so a script outside the sandbox starts the helper.
fn helper_command_from_flatpak() -> Option<Vec<OsString>> {
    let details = glib::KeyFile::new();
    details
        .load_from_file(FLATPAK_DETAILS, glib::KeyFileFlags::NONE)
        .ok()?;
    let app_folder = details.string("Instance", "app-path").ok()?;
    let script = format!("{app_folder}/libexec/culvert/start.sh");
    let command = [
        "flatpak-spawn",
        "--host",
        "--directory=/",
        "/bin/sh",
        &script,
    ];
    Some(command.map(OsString::from).to_vec())
}

fn helper_command() -> Vec<OsString> {
    if let Some(command) = helper_command_from_flatpak() {
        return command;
    }
    let beside_app = std::env::current_exe()
        .ok()
        .map(|path| path.with_file_name("culvert-helper"))
        .filter(|path| path.is_file());
    vec![
        "pkexec".into(),
        beside_app.unwrap_or_else(|| INSTALLED_HELPER.into()).into(),
    ]
}

pub fn run() -> glib::ExitCode {
    let application = adw::Application::builder()
        .application_id(APP_ID)
        .flags(gio::ApplicationFlags::HANDLES_OPEN)
        .build();
    let app: Rc<RefCell<Option<Rc<App>>>> = Rc::default();
    application.connect_startup({
        let app = app.clone();
        move |application| match Library::open_default() {
            Ok(library) => {
                app.replace(Some(App::new(application, library, helper_command())));
            }
            Err(error) => eprintln!("{APP_NAME} can’t open its saved files: {error}"),
        }
    });
    application.connect_activate({
        let app = app.clone();
        move |_| {
            if let Some(app) = app.borrow().as_ref() {
                app.show_window();
            }
        }
    });
    application.connect_open(move |_, files, _| {
        if let Some(app) = app.borrow().as_ref() {
            let paths: Vec<PathBuf> = files.iter().filter_map(|file| file.path()).collect();
            app.show_window().import(paths, None);
        }
    });
    application.run()
}

impl App {
    pub fn new(
        application: &adw::Application,
        library: Library,
        helper: Vec<OsString>,
    ) -> Rc<Self> {
        glib::set_application_name(APP_NAME);
        let app = Rc::new(Self {
            application: application.clone(),
            library: RefCell::new(library),
            connection: Connection::new(helper),
            window: RefCell::default(),
            last_phase: Cell::default(),
            stay_open: RefCell::default(),
            tray: RefCell::default(),
            activation: RefCell::default(),
        });
        app.add_action("quit", &["<Control>q"], Self::quit);
        app.add_action("about", &[], Self::show_about);
        app.add_action("add", &["<Control>o"], |app| {
            app.show_window().choose_files(None)
        });
        app.connection.when_changed({
            let app = Rc::downgrade(&app);
            move || {
                if let Some(app) = app.upgrade() {
                    app.on_connection_change();
                }
            }
        });
        app.connection.when_asked({
            let app = Rc::downgrade(&app);
            move |vpn_id, question| {
                if let Some(app) = app.upgrade() {
                    glib::spawn_future_local(async move { app.answer(&vpn_id, question).await });
                }
            }
        });
        glib::timeout_add_seconds_local(CLOCK_SECONDS, {
            let app = Rc::downgrade(&app);
            move || {
                let Some(app) = app.upgrade() else {
                    return glib::ControlFlow::Break;
                };
                app.refresh_window();
                glib::ControlFlow::Continue
            }
        });
        app.tray.replace(Tray::new(&app));
        app.refresh_tray();
        app
    }

    fn add_action(self: &Rc<Self>, name: &str, keys: &[&str], handler: fn(&Rc<Self>)) {
        let action = gio::SimpleAction::new(name, None);
        let app = Rc::downgrade(self);
        action.connect_activate(move |_, _| {
            if let Some(app) = app.upgrade() {
                handler(&app);
            }
        });
        self.application.add_action(&action);
        self.application
            .set_accels_for_action(&format!("app.{name}"), keys);
    }

    pub fn show_window(self: &Rc<Self>) -> Rc<Window> {
        let window = self
            .window
            .borrow_mut()
            .get_or_insert_with(|| Window::new(self))
            .clone();
        if let Some(token) = self.activation.take() {
            window.widget.set_startup_id(&token);
        }
        window.widget.present();
        window
    }

    /// Lets go of the window after the user closed it for good.
    pub fn forget_window(&self) {
        self.stay_open.replace(None);
        self.window.replace(None);
    }

    /// Keeps the desktop's permission to bring the window to the front, given with a tray click.
    pub fn remember_activation(&self, token: String) {
        self.activation.replace(Some(token));
    }

    pub fn is_in_tray(&self) -> bool {
        self.tray
            .borrow()
            .as_ref()
            .is_some_and(|tray| tray.is_shown())
    }

    pub fn refresh_tray(&self) {
        if let Some(tray) = self.tray.borrow().as_ref() {
            tray.refresh();
        }
    }

    /// Keeps the app running without a window.
    pub fn stay_in_background(&self) {
        let mut stay_open = self.stay_open.borrow_mut();
        if stay_open.is_none() {
            *stay_open = Some(self.application.hold());
        }
    }

    fn refresh_window(&self) {
        let window = self.window.borrow().clone();
        if let Some(window) = window {
            window.refresh();
        }
    }

    pub fn name_of(&self, vpn_id: &str) -> Option<String> {
        self.library
            .borrow()
            .find(vpn_id)
            .map(|vpn| vpn.name.clone())
    }

    pub fn turn_on(&self, vpn_id: &str) {
        let library = self.library.borrow();
        let Some(vpn) = library.find(vpn_id) else {
            return;
        };
        let text = library.text_of(vpn_id);
        let (names, all_traffic) = (vpn.names.clone(), vpn.all_traffic);
        drop(library);
        match text {
            Ok(text) => self.connection.turn_on(vpn_id, &text, &names, all_traffic),
            Err(_) => self.connection.fail(
                vpn_id,
                "The saved file for this VPN is missing. Add it again.",
            ),
        }
    }

    pub fn turn_off(&self, vpn_id: &str) {
        if self.connection.status().is_active(vpn_id) || self.connection.is_switching_to(vpn_id) {
            self.connection.turn_off();
        }
    }

    pub fn reconnect_if_active(&self, vpn_id: &str) {
        let is_active = self.connection.status().is_active(vpn_id);
        if is_active {
            self.turn_on(vpn_id);
        }
    }

    fn on_connection_change(&self) {
        let phase = self.connection.phase();
        if phase != Phase::Off {
            self.stay_in_background();
        } else if !self.is_in_tray() {
            self.stay_open.replace(None);
        }
        let last_phase = self.last_phase.replace(phase);
        if phase != last_phase {
            self.announce(last_phase, phase);
        }
        self.refresh_window();
        self.refresh_tray();
    }

    fn announce(&self, last_phase: Phase, phase: Phase) {
        if self
            .window
            .borrow()
            .as_ref()
            .is_some_and(|window| window.widget.is_active())
        {
            return;
        }
        let problem = self.connection.problem();
        let vpn_id = problem.as_ref().map_or_else(
            || self.connection.status().vpn_id.clone(),
            |found| found.vpn_id.clone(),
        );
        let Some(name) = self.name_of(&vpn_id) else {
            return;
        };
        match (last_phase, phase, problem) {
            (_, Phase::On, _) => self.notify(&format!("{name} is on"), ""),
            (Phase::On, Phase::Connecting, _) => {
                self.notify(&format!("{name} lost its connection"), "Reconnecting…")
            }
            (_, Phase::Off, Some(problem)) => self.notify(&format!("{name} is off"), &problem.text),
            _ => {}
        }
    }

    pub fn notify(&self, title: &str, body: &str) {
        let notification = gio::Notification::new(title);
        notification.set_body(Some(body).filter(|body| !body.is_empty()));
        self.application
            .send_notification(Some("connection"), &notification);
    }

    async fn answer(self: &Rc<Self>, vpn_id: &str, question: Question) {
        let saved = passwords::load(vpn_id, &question.realm).await;
        let is_usable = !question.was_rejected && !question.is_second_step();
        match saved {
            Some(saved) if is_usable && question.code.is_none() => {
                self.connection
                    .answer(&question, &saved.username, &saved.password, "");
            }
            saved => {
                self.show_window()
                    .ask_sign_in(vpn_id, &question, saved, is_usable)
                    .await
            }
        }
    }

    pub fn quit(self: &Rc<Self>) {
        self.connection.turn_off();
        if let Some(window) = self.window.borrow().as_ref() {
            window.widget.set_visible(false);
        }
        let app = self.clone();
        glib::spawn_future_local(async move {
            while app.connection.phase() != Phase::Off {
                glib::timeout_future(QUIT_CHECK).await;
            }
            app.application.quit();
        });
    }

    fn show_about(self: &Rc<Self>) {
        let about = adw::AboutDialog::builder()
            .application_name(APP_NAME)
            .application_icon(APP_ID)
            .version(env!("CARGO_PKG_VERSION"))
            .comments("Turn OpenVPN and WireGuard connections on and off, with DNS that sorts itself out.")
            .build();
        about.present(Some(&self.show_window().widget));
    }
}
