//! The main window: the list of saved VPNs.

use std::cell::RefCell;
use std::path::PathBuf;
use std::rc::{Rc, Weak};

use adw::prelude::*;
use culvert_core::profile::ProfileError;
use gtk::{gdk, gio, glib};

use crate::APP_NAME;
use crate::app::App;
use crate::connection::Phase;
use crate::details::Details;
use crate::dialogs::{self, SameName, SignInForm};
use crate::library::{Import, Vpn, clean_name, read_files};
use crate::passwords::{self, SignIn};
use crate::power::{PowerSwitch, Summary};
use crate::question::Question;

const MAX_LISTED_FILES: usize = 6;
const FILE_SUFFIXES: [&str; 9] = [
    "ovpn", "conf", "zip", "crt", "key", "pem", "p12", "pfx", "txt",
];
const FILE_LIST: &str = "text/uri-list";
const STYLE: &str = "
    row.culvert-problem .subtitle { color: var(--error-color); opacity: 1; }
    .culvert-drop toolbarview { background: alpha(var(--accent-bg-color), 0.12); }
";

fn is_readable(path: &PathBuf) -> bool {
    path.is_file() && std::fs::File::open(path).is_ok()
}

/// The dropped files' addresses, as plain text. File managers offer this most reliably.
async fn listed_files(drop: &gdk::Drop) -> Result<Vec<PathBuf>, glib::Error> {
    let (stream, _) = drop
        .read_future(&[FILE_LIST], glib::Priority::DEFAULT)
        .await?;
    let text = gio::MemoryOutputStream::new_resizable();
    let flags =
        gio::OutputStreamSpliceFlags::CLOSE_SOURCE | gio::OutputStreamSpliceFlags::CLOSE_TARGET;
    text.splice_future(&stream, flags, glib::Priority::DEFAULT)
        .await?;
    let text = text.steal_as_bytes();
    let files = String::from_utf8_lossy(&text)
        .lines()
        .filter(|line| !line.starts_with('#'))
        .filter_map(|line| gio::File::for_uri(line.trim()).path())
        .collect();
    Ok(files)
}

/// Inside Flatpak the listed addresses are out of reach, and the desktop hands the files over instead.
async fn dropped_files(drop: &gdk::Drop) -> Vec<PathBuf> {
    let mut files = listed_files(drop).await.unwrap_or_default();
    files.retain(is_readable);
    if !files.is_empty() {
        return files;
    }
    let handed_over = drop
        .read_value_future(gdk::FileList::static_type(), glib::Priority::DEFAULT)
        .await;
    let handed_over = handed_over
        .ok()
        .and_then(|value| value.get::<gdk::FileList>().ok());
    handed_over
        .map(|list| list.files().iter().filter_map(|file| file.path()).collect())
        .unwrap_or_default()
}

struct VpnRow {
    vpn_id: String,
    widget: adw::ActionRow,
    power: PowerSwitch,
}

pub struct Window {
    pub widget: adw::ApplicationWindow,
    app: Weak<App>,
    navigation: adw::NavigationView,
    toasts: adw::ToastOverlay,
    toast: RefCell<Option<adw::Toast>>,
    stack: gtk::Stack,
    group: adw::PreferencesGroup,
    add_button: gtk::Button,
    rows: RefCell<Vec<VpnRow>>,
    details: RefCell<Option<Rc<Details>>>,
    sign_in: RefCell<Option<adw::AlertDialog>>,
}

fn empty_page() -> adw::StatusPage {
    let button = gtk::Button::builder()
        .label("Choose file…")
        .halign(gtk::Align::Center)
        .action_name("app.add")
        .css_classes(["pill", "suggested-action"])
        .build();
    adw::StatusPage::builder()
        .icon_name("network-vpn-symbolic")
        .title("Add your first VPN")
        .description("Choose the OpenVPN or WireGuard file you were given, or drop it here. You only need to do this once.")
        .child(&button)
        .build()
}

fn menu_button() -> gtk::MenuButton {
    let menu = gio::Menu::new();
    menu.append(Some(&format!("About {APP_NAME}")), Some("app.about"));
    menu.append(Some("Quit and turn off"), Some("app.quit"));
    gtk::MenuButton::builder()
        .icon_name("open-menu-symbolic")
        .menu_model(&menu)
        .tooltip_text("Menu")
        .primary(true)
        .build()
}

fn load_style(widget: &impl IsA<gtk::Widget>) {
    let provider = gtk::CssProvider::new();
    provider.load_from_string(STYLE);
    gtk::style_context_add_provider_for_display(
        &widget.display(),
        &provider,
        gtk::STYLE_PROVIDER_PRIORITY_APPLICATION,
    );
}

impl Window {
    pub fn new(app: &Rc<App>) -> Rc<Self> {
        let widget = adw::ApplicationWindow::builder()
            .application(&app.application)
            .title(APP_NAME)
            .default_width(460)
            .default_height(640)
            .width_request(320)
            .height_request(360)
            .build();
        load_style(&widget);
        let navigation = adw::NavigationView::new();
        let toasts = adw::ToastOverlay::new();
        toasts.set_child(Some(&navigation));
        widget.set_content(Some(&toasts));
        let window = Rc::new(Self {
            widget,
            app: Rc::downgrade(app),
            navigation,
            toasts,
            toast: RefCell::default(),
            stack: gtk::Stack::builder()
                .transition_type(gtk::StackTransitionType::Crossfade)
                .build(),
            group: adw::PreferencesGroup::new(),
            add_button: gtk::Button::builder()
                .icon_name("list-add-symbolic")
                .tooltip_text("Add a VPN file")
                .action_name("app.add")
                .build(),
            rows: RefCell::default(),
            details: RefCell::default(),
            sign_in: RefCell::default(),
        });
        window.navigation.add(&window.build_home());
        window.accept_drops();
        window.navigation.connect_popped({
            let window = Rc::downgrade(&window);
            move |_, _| {
                if let Some(window) = window.upgrade() {
                    window.details.replace(None);
                }
            }
        });
        window.widget.connect_close_request({
            let window = Rc::downgrade(&window);
            move |_| {
                window
                    .upgrade()
                    .map_or(glib::Propagation::Proceed, |window| window.on_close())
            }
        });
        window.rebuild();
        window
    }

    fn app(&self) -> Rc<App> {
        self.app.upgrade().expect("the app outlives its window")
    }

    fn build_home(self: &Rc<Self>) -> adw::NavigationPage {
        let header = adw::HeaderBar::new();
        header.pack_start(&self.add_button);
        header.pack_end(&menu_button());
        let list = adw::PreferencesPage::new();
        list.add(&self.group);
        self.stack.add_named(&empty_page(), Some("empty"));
        self.stack.add_named(&list, Some("list"));
        let view = adw::ToolbarView::builder().content(&self.stack).build();
        view.add_top_bar(&header);
        adw::NavigationPage::builder()
            .title(APP_NAME)
            .tag("home")
            .child(&view)
            .build()
    }

    /// Accepts files anywhere in the window. On a VPN's own page they become its new version.
    fn accept_drops(self: &Rc<Self>) {
        let formats = gdk::ContentFormatsBuilder::new()
            .add_mime_type(FILE_LIST)
            .add_type(gdk::FileList::static_type())
            .build();
        let target = gtk::DropTargetAsync::new(Some(formats), gdk::DragAction::COPY);
        let window = Rc::downgrade(self);
        target.connect_drop(move |_, drop, _, _| {
            let Some(window) = window.upgrade() else {
                return false;
            };
            window.toasts.remove_css_class("culvert-drop");
            let drop = drop.clone();
            glib::spawn_future_local(async move { window.take_drop(drop).await });
            true
        });
        let toasts = self.toasts.clone();
        target.connect_drag_enter(move |_, _, _, _| {
            toasts.add_css_class("culvert-drop");
            gdk::DragAction::COPY
        });
        let toasts = self.toasts.clone();
        target.connect_drag_leave(move |_, _| toasts.remove_css_class("culvert-drop"));
        self.toasts.add_controller(target);
    }

    async fn take_drop(self: &Rc<Self>, drop: gdk::Drop) {
        let paths = dropped_files(&drop).await;
        drop.finish(gdk::DragAction::COPY);
        if paths.is_empty() {
            let advice =
                "Culvert couldn’t read what you dropped. Add the file with the button instead.";
            return dialogs::tell(&self.widget, "This file can’t be added", advice).await;
        }
        let vpn_id = self
            .details
            .borrow()
            .as_ref()
            .map(|details| details.vpn_id.clone());
        self.import_files(paths, vpn_id).await;
    }

    fn build_row(self: &Rc<Self>, vpn: &Vpn) -> VpnRow {
        let widget = adw::ActionRow::builder()
            .use_markup(false)
            .activatable(true)
            .title_lines(1)
            .subtitle_lines(3)
            .build();
        widget.set_title(&vpn.name);
        let power = PowerSwitch::new(&self.app(), &vpn.id, &vpn.name);
        widget.add_suffix(&power.widget);
        let arrow = gtk::Image::from_icon_name("go-next-symbolic");
        arrow.set_accessible_role(gtk::AccessibleRole::Presentation);
        widget.add_suffix(&arrow);
        let (window, vpn_id) = (Rc::downgrade(self), vpn.id.clone());
        widget.connect_activated(move |_| {
            if let Some(window) = window.upgrade() {
                window.open_details(&vpn_id);
            }
        });
        VpnRow {
            vpn_id: vpn.id.clone(),
            widget,
            power,
        }
    }

    /// Shows the saved VPNs again after one was added, renamed or removed.
    pub fn rebuild(self: &Rc<Self>) {
        self.app().refresh_tray();
        for row in self.rows.take() {
            self.group.remove(&row.widget);
        }
        let rows: Vec<VpnRow> = self
            .app()
            .library
            .borrow()
            .vpns()
            .iter()
            .map(|vpn| self.build_row(vpn))
            .collect();
        for row in &rows {
            self.group.add(&row.widget);
        }
        self.add_button.set_visible(!rows.is_empty());
        self.stack
            .set_visible_child_name(if rows.is_empty() { "empty" } else { "list" });
        self.rows.replace(rows);
        self.refresh();
    }

    pub fn refresh(&self) {
        let app = self.app();
        if app.connection.phase() != Phase::Waiting
            && let Some(dialog) = self.sign_in.take()
        {
            dialog.force_close();
        }
        for row in self.rows.borrow().iter() {
            Summary::of(&app.connection, &row.vpn_id).show_on(&row.widget);
            row.power.refresh(&app.connection);
        }
        let details = self.details.borrow().clone();
        if let Some(details) = details {
            details.refresh();
        }
    }

    pub fn open_details(self: &Rc<Self>, vpn_id: &str) {
        let Some(details) = Details::new(&self.app(), self, vpn_id) else {
            return;
        };
        self.navigation.push(&details.page);
        self.details.replace(Some(details));
    }

    pub fn close_details(&self) {
        self.navigation.pop_to_tag("home");
    }

    pub fn say(&self, text: &str) {
        let toast = adw::Toast::builder().title(text).use_markup(false).build();
        if let Some(previous) = self.toast.replace(Some(toast.clone())) {
            previous.dismiss();
        }
        self.toasts.add_toast(toast);
    }

    /// Tells the user when saving to disk failed.
    pub fn report<T>(&self, outcome: std::io::Result<T>) -> Option<T> {
        outcome
            .map_err(|error| self.say(&format!("Couldn’t save: {error}")))
            .ok()
    }

    fn on_close(&self) -> glib::Propagation {
        let app = self.app();
        if app.is_in_tray() {
            self.widget.set_visible(false);
            return glib::Propagation::Stop;
        }
        if app.connection.phase() == Phase::Off {
            app.forget_window();
            return glib::Propagation::Proceed;
        }
        let name = app
            .name_of(&app.connection.status().vpn_id)
            .unwrap_or_else(|| "Your VPN".into());
        app.notify(
            &format!("{name} stays on"),
            &format!("Open {APP_NAME} again to turn it off."),
        );
        self.widget.set_visible(false);
        glib::Propagation::Stop
    }

    /// Opens the file picker. With `vpn_id`, the file becomes a new version of that VPN.
    pub fn choose_files(self: &Rc<Self>, vpn_id: Option<String>) {
        let kinds = gtk::FileFilter::new();
        kinds.set_name(Some("VPN files"));
        for suffix in FILE_SUFFIXES {
            kinds.add_suffix(suffix);
        }
        let filters: gio::ListStore = [kinds].into_iter().collect();
        let picker = gtk::FileDialog::builder()
            .title("Choose your VPN file")
            .filters(&filters)
            .build();
        let window = self.clone();
        glib::spawn_future_local(async move {
            if let Ok(files) = picker.open_multiple_future(Some(&window.widget)).await {
                let paths = files
                    .iter::<gio::File>()
                    .flatten()
                    .filter_map(|file| file.path())
                    .collect();
                window.import_files(paths, vpn_id).await;
            }
        });
    }

    pub fn import(self: &Rc<Self>, paths: Vec<PathBuf>, vpn_id: Option<String>) {
        let window = self.clone();
        glib::spawn_future_local(async move { window.import_files(paths, vpn_id).await });
    }

    async fn import_files(self: &Rc<Self>, paths: Vec<PathBuf>, vpn_id: Option<String>) {
        if paths.is_empty() {
            return;
        }
        match read_files(&paths) {
            Err(ProfileError(reason)) => {
                dialogs::tell(&self.widget, "This file can’t be added", &reason).await
            }
            Ok(imports) => {
                for import in imports {
                    self.import_one(import, vpn_id.as_deref()).await;
                }
            }
        }
    }

    async fn import_one(self: &Rc<Self>, import: Import, vpn_id: Option<&str>) {
        if !import.prepared.missing.is_empty() {
            let missing = import.prepared.missing.iter().take(MAX_LISTED_FILES);
            let missing: Vec<String> = missing
                .map(|name| format!("• {}", clean_name(name)))
                .collect();
            let body = format!(
                "{} also needs:\n\n{}\n\nPut them in the same folder as the VPN file, or select them all together when you choose the file.",
                import.filename,
                missing.join("\n")
            );
            return dialogs::tell(&self.widget, "Some files are missing", &body).await;
        }
        let target = match vpn_id {
            Some(id) => Some(id.to_string()),
            None => match self.choose_target(&import).await {
                Ok(target) => target,
                Err(Cancelled) => return,
            },
        };
        self.save_import(import, target).await;
    }

    /// Decides whether a file belongs to a VPN that is already saved.
    async fn choose_target(&self, import: &Import) -> Result<Option<String>, Cancelled> {
        let app = self.app();
        let existing = app.library.borrow().named(&import.name).cloned();
        let Some(existing) = existing else {
            return Ok(None);
        };
        let is_saved = app
            .library
            .borrow()
            .version_with_text(&existing.id, &import.prepared.text)
            .is_some();
        if is_saved {
            return Ok(Some(existing.id));
        }
        match dialogs::ask_same_name(&self.widget, &existing.name).await {
            SameName::NewVersion => Ok(Some(existing.id)),
            SameName::SeparateVpn => Ok(None),
            SameName::Cancel => Err(Cancelled),
        }
    }

    async fn save_import(self: &Rc<Self>, import: Import, target: Option<String>) {
        let app = self.app();
        let (vpn_id, message) = match target {
            None => {
                let outcome = app.library.borrow_mut().add_vpn(&import);
                let Some(vpn_id) = self.report(outcome) else {
                    return;
                };
                (vpn_id, "VPN added".to_string())
            }
            Some(vpn_id) => {
                let active = || {
                    app.library
                        .borrow()
                        .find(&vpn_id)
                        .map(|vpn| vpn.active.clone())
                };
                let previous = active();
                let outcome = app.library.borrow_mut().add_version(&vpn_id, &import);
                let Some(already) = self.report(outcome) else {
                    return;
                };
                if active() != previous {
                    app.reconnect_if_active(&vpn_id);
                }
                let message = match already {
                    Some(number) => {
                        format!("You already have this file. Now using version {number}.")
                    }
                    None => "New version added".into(),
                };
                (vpn_id, message)
            }
        };
        self.rebuild();
        let details = self.details.borrow().clone();
        if let Some(details) = details {
            details.rebuild();
        }
        self.say(&message);
        let prepared = import.prepared;
        if !prepared.username.is_empty() && !prepared.password.is_empty() {
            let sign_in = SignIn {
                username: prepared.username,
                password: prepared.password,
            };
            self.remember(&vpn_id, "Auth", &sign_in).await;
        }
        if !prepared.notes.is_empty() {
            dialogs::tell(
                &self.widget,
                "Added, with a note",
                &prepared.notes.join("\n\n"),
            )
            .await;
        }
    }

    async fn remember(&self, vpn_id: &str, realm: &str, sign_in: &SignIn) {
        let label = self.app().name_of(vpn_id).unwrap_or_default();
        if passwords::save(vpn_id, realm, &label, sign_in)
            .await
            .is_err()
        {
            self.say("Couldn’t save your sign-in");
        }
    }

    /// Asks for whatever the VPN needs. A usable saved password is not asked for again.
    pub async fn ask_sign_in(
        &self,
        vpn_id: &str,
        question: &Question,
        saved: Option<SignIn>,
        is_saved_usable: bool,
    ) {
        let app = self.app();
        let Some(name) = app.name_of(vpn_id) else {
            return app.connection.turn_off();
        };
        let has_saved_password = saved.is_some() && is_saved_usable;
        let username = saved.as_ref().map(|saved| saved.username.as_str());
        let form = SignInForm::new(&name, question, username, has_saved_password);
        self.sign_in.replace(Some(form.dialog.clone()));
        let answer = form.ask(&self.widget, saved).await;
        let is_still_waiting =
            app.connection.phase() == Phase::Waiting && app.connection.status().is_active(vpn_id);
        if !is_still_waiting {
            return;
        }
        self.sign_in.replace(None);
        let Some(answer) = answer else {
            return app.connection.turn_off();
        };
        app.connection.answer(
            question,
            &answer.sign_in.username,
            &answer.sign_in.password,
            &answer.code,
        );
        if answer.should_remember {
            self.remember(vpn_id, &question.realm, &answer.sign_in)
                .await;
        }
    }
}

struct Cancelled;
