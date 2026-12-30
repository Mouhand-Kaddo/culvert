//! Everything about one VPN: status, versions, DNS and sign-in.

use std::cell::RefCell;
use std::rc::{Rc, Weak};

use adw::prelude::*;
use culvert_core::names::{Server, valid_domain};
use gtk::glib;

use crate::app::App;
use crate::connection::Phase;
use crate::library::{NamesChoice, NamesMode, Version, Vpn};
use crate::power::{PowerSwitch, Summary};
use crate::window::Window;
use crate::{dialogs, messages, passwords};

const MODES: [(NamesMode, &str); 3] = [
    (NamesMode::Automatic, "Automatic"),
    (NamesMode::Custom, "My own servers"),
    (NamesMode::Leave, "Don’t change"),
];

pub struct Details {
    pub page: adw::NavigationPage,
    app: Weak<App>,
    window: Weak<Window>,
    pub vpn_id: String,
    power: PowerSwitch,
    status: adw::ActionRow,
    names_status: adw::ActionRow,
    address: adw::ActionRow,
    internet: adw::ActionRow,
    traffic: adw::ActionRow,
    all_traffic: adw::SwitchRow,
    versions: adw::PreferencesGroup,
    version_rows: RefCell<Vec<adw::ActionRow>>,
    mode: adw::ComboRow,
    servers: adw::EntryRow,
    domains: adw::EntryRow,
    sign_in_group: adw::PreferencesGroup,
    sign_in: adw::ActionRow,
}

fn property_row(title: &str) -> adw::ActionRow {
    let row = adw::ActionRow::builder()
        .title(title)
        .use_markup(false)
        .subtitle_selectable(true)
        .build();
    row.add_css_class("property");
    row
}

fn applying_row(title: &str, text: &str) -> adw::EntryRow {
    let row = adw::EntryRow::builder()
        .title(title)
        .show_apply_button(false)
        .text(text)
        .build();
    row.set_show_apply_button(true);
    row
}

fn group_of(title: &str, rows: &[&gtk::Widget]) -> adw::PreferencesGroup {
    let group = adw::PreferencesGroup::builder().title(title).build();
    for row in rows {
        group.add(*row);
    }
    group
}

fn split_list(text: &str) -> Vec<String> {
    text.split(|each: char| each.is_whitespace() || each == ',' || each == ';')
        .filter(|each| !each.is_empty())
        .map(String::from)
        .collect()
}

fn tidy_domain(text: &str) -> Option<String> {
    let ascii = if text.is_ascii() {
        Some(text.into())
    } else {
        glib::hostname_to_ascii(text)
    };
    valid_domain(&ascii?)
}

fn when_added(version: &Version) -> String {
    let added = glib::DateTime::from_unix_local(version.added as i64)
        .and_then(|time| time.format("%-d %B %Y, %H:%M"));
    added
        .map(|time| format!("Added {time}"))
        .unwrap_or_default()
}

impl Details {
    pub fn new(app: &Rc<App>, window: &Rc<Window>, vpn_id: &str) -> Option<Rc<Self>> {
        let vpn = app.library.borrow().find(vpn_id)?.clone();
        let labels: Vec<&str> = MODES.iter().map(|(_, label)| *label).collect();
        let selected = MODES
            .iter()
            .position(|(mode, _)| *mode == vpn.names.mode)
            .unwrap_or_default();
        let add_version = gtk::Button::builder()
            .child(
                &adw::ButtonContent::builder()
                    .icon_name("list-add-symbolic")
                    .label("Add version")
                    .build(),
            )
            .css_classes(["flat"])
            .build();
        let details = Rc::new(Self {
            page: adw::NavigationPage::builder().title(&vpn.name).build(),
            app: Rc::downgrade(app),
            window: Rc::downgrade(window),
            vpn_id: vpn_id.into(),
            power: PowerSwitch::new(app, vpn_id, &vpn.name),
            status: adw::ActionRow::builder()
                .title("Connection")
                .use_markup(false)
                .build(),
            names_status: property_row("DNS"),
            address: property_row("Your address on this VPN"),
            internet: property_row("Internet"),
            traffic: property_row("Data used"),
            all_traffic: adw::SwitchRow::builder()
                .title("Send everything through this VPN")
                .active(vpn.all_traffic)
                .build(),
            versions: adw::PreferencesGroup::builder()
                .title("Versions")
                .header_suffix(&add_version)
                .build(),
            version_rows: RefCell::default(),
            mode: adw::ComboRow::builder()
                .title("DNS")
                .model(&gtk::StringList::new(&labels))
                .selected(selected as u32)
                .build(),
            servers: applying_row(
                "DNS servers, for example 10.0.0.1",
                &vpn.names.servers.join(", "),
            ),
            domains: applying_row(
                "Only for these domains (optional)",
                &vpn.names.domains.join(", "),
            ),
            sign_in_group: adw::PreferencesGroup::builder()
                .title("Sign-in")
                .visible(false)
                .build(),
            sign_in: adw::ActionRow::builder()
                .title("Saved sign-in")
                .use_markup(false)
                .subtitle_lines(1)
                .build(),
        });
        let this = details.clone();
        add_version.connect_clicked(
            this.handler(|this, window| window.choose_files(Some(this.vpn_id.clone()))),
        );
        details.lay_out(&vpn);
        details.rebuild();
        Some(details)
    }

    /// Wraps an action so that widgets do not keep the page alive.
    fn handler<W>(
        self: &Rc<Self>,
        action: fn(&Rc<Self>, &Rc<Window>),
    ) -> impl Fn(&W) + 'static + use<W> {
        let details = Rc::downgrade(self);
        move |_| {
            let Some(details) = details.upgrade() else {
                return;
            };
            if let Some(window) = details.window.upgrade() {
                action(&details, &window);
            }
        }
    }

    fn app(&self) -> Rc<App> {
        self.app.upgrade().expect("the app outlives its pages")
    }

    fn vpn(&self) -> Option<Vpn> {
        self.app().library.borrow().find(&self.vpn_id).cloned()
    }

    fn lay_out(self: &Rc<Self>, vpn: &Vpn) {
        self.status.add_suffix(&self.power.widget);
        self.status.set_activatable_widget(Some(&self.power.widget));
        let live: [&gtk::Widget; 5] = [
            self.status.upcast_ref(),
            self.names_status.upcast_ref(),
            self.internet.upcast_ref(),
            self.address.upcast_ref(),
            self.traffic.upcast_ref(),
        ];

        self.all_traffic
            .connect_active_notify(self.handler(|this, window| this.save_all_traffic(window)));
        self.mode
            .connect_selected_notify(self.handler(|this, window| this.save_names(window)));
        for row in [&self.servers, &self.domains] {
            row.connect_apply(self.handler(|this, window| this.save_names(window)));
            row.connect_changed(|row| row.remove_css_class("error"));
        }
        let names = group_of(
            "Finding websites and servers",
            &[
                self.mode.upcast_ref(),
                self.servers.upcast_ref(),
                self.domains.upcast_ref(),
            ],
        );
        self.show_name_fields();

        let forget = gtk::Button::builder()
            .label("Forget")
            .valign(gtk::Align::Center)
            .build();
        forget.connect_clicked(self.handler(|this, _| {
            let this = this.clone();
            glib::spawn_future_local(async move {
                passwords::forget(&this.vpn_id).await;
                this.load_sign_in().await;
            });
        }));
        self.sign_in.add_suffix(&forget);
        self.sign_in_group.add(&self.sign_in);

        let name = applying_row("Name", &vpn.name);
        let details = Rc::downgrade(self);
        name.connect_apply(move |row| {
            if let Some(details) = details.upgrade() {
                details.rename(row);
            }
        });
        let log = adw::ButtonRow::builder()
            .title("Show log")
            .end_icon_name("go-next-symbolic")
            .build();
        log.connect_activated(self.handler(|this, window| this.show_log(window)));
        let remove = adw::ButtonRow::builder().title("Remove this VPN").build();
        remove.add_css_class("destructive-action");
        remove.connect_activated(self.handler(|this, window| {
            let (this, window) = (this.clone(), window.clone());
            glib::spawn_future_local(async move { this.remove(&window).await });
        }));

        let content = adw::PreferencesPage::new();
        content.add(&group_of("", &live));
        content.add(&group_of("", &[self.all_traffic.upcast_ref()]));
        content.add(&self.versions);
        content.add(&names);
        content.add(&self.sign_in_group);
        content.add(&group_of(
            "More",
            &[name.upcast_ref(), log.upcast_ref(), remove.upcast_ref()],
        ));
        let view = adw::ToolbarView::builder().content(&content).build();
        view.add_top_bar(&adw::HeaderBar::new());
        self.page.set_child(Some(&view));
    }

    fn version_row(
        self: &Rc<Self>,
        vpn: &Vpn,
        version: &Version,
        group: Option<&gtk::CheckButton>,
    ) -> (adw::ActionRow, gtk::CheckButton) {
        let has_choice = vpn.versions.len() > 1;
        let is_newest = vpn
            .newest_version()
            .is_some_and(|newest| newest.id == version.id);
        let newest = if has_choice && is_newest {
            " · newest"
        } else {
            ""
        };
        let row = adw::ActionRow::builder()
            .use_markup(false)
            .subtitle_lines(3)
            .build();
        row.set_title(&format!("Version {}{newest}", version.number));
        row.set_subtitle(&format!("{}\n{}", version.filename, when_added(version)));
        let choice = gtk::CheckButton::builder()
            .valign(gtk::Align::Center)
            .active(version.id == vpn.active)
            .build();
        choice.set_group(group);
        if !has_choice {
            return (row, choice);
        }
        let (details, picked) = (Rc::downgrade(self), version.clone());
        choice.connect_toggled(move |choice| {
            if let (Some(details), true) = (details.upgrade(), choice.is_active()) {
                details.use_version(&picked);
            }
        });
        row.add_prefix(&choice);
        row.set_activatable_widget(Some(&choice));
        let delete = gtk::Button::builder()
            .icon_name("user-trash-symbolic")
            .tooltip_text(format!("Remove version {}", version.number))
            .valign(gtk::Align::Center)
            .css_classes(["flat"])
            .build();
        let (details, doomed) = (Rc::downgrade(self), version.clone());
        delete.connect_clicked(move |_| {
            if let Some(details) = details.upgrade() {
                let doomed = doomed.clone();
                glib::spawn_future_local(async move { details.remove_version(&doomed).await });
            }
        });
        row.add_suffix(&delete);
        (row, choice)
    }

    /// Shows the versions again after one was added or removed.
    pub fn rebuild(self: &Rc<Self>) {
        let Some(mut vpn) = self.vpn() else { return };
        vpn.versions
            .sort_by_key(|each| std::cmp::Reverse(each.number));
        let mut first_choice = None;
        let mut rows = Vec::new();
        for version in &vpn.versions {
            let (row, choice) = self.version_row(&vpn, version, first_choice.as_ref());
            first_choice.get_or_insert(choice);
            rows.push(row);
        }
        for row in self.version_rows.replace(rows) {
            self.versions.remove(&row);
        }
        for row in self.version_rows.borrow().iter() {
            self.versions.add(row);
        }
        self.refresh();
        let details = self.clone();
        glib::spawn_future_local(async move { details.load_sign_in().await });
    }

    pub fn refresh(&self) {
        let app = self.app();
        let connection = &app.connection;
        Summary::of(connection, &self.vpn_id).show_on(&self.status);
        self.power.refresh(connection);
        let status = connection.status();
        let is_on = status.is_active(&self.vpn_id) && status.phase == Phase::On;
        for row in [
            &self.names_status,
            &self.internet,
            &self.address,
            &self.traffic,
        ] {
            row.set_visible(is_on);
        }
        if is_on {
            let address = Some(status.address.as_str()).filter(|address| !address.is_empty());
            self.names_status
                .set_subtitle(status.names.as_deref().unwrap_or("Checking…"));
            let internet = status
                .internet
                .map(|path| messages::explain_internet(path, self.all_traffic.is_active()));
            self.internet.set_subtitle(internet.unwrap_or("Checking…"));
            self.address.set_subtitle(address.unwrap_or("Not given"));
            let (received, sent) = (
                messages::data_size(status.received),
                messages::data_size(status.sent),
            );
            self.traffic
                .set_subtitle(&format!("{received} down, {sent} up"));
        }
    }

    async fn load_sign_in(&self) {
        let saved = passwords::load(&self.vpn_id, "Auth").await;
        self.sign_in_group.set_visible(saved.is_some());
        self.sign_in
            .set_subtitle(&saved.map(|saved| saved.username).unwrap_or_default());
    }

    fn use_version(&self, version: &Version) {
        let (app, Some(window)) = (self.app(), self.window.upgrade()) else {
            return;
        };
        if self.vpn().is_some_and(|vpn| vpn.active == version.id) {
            return;
        }
        let outcome = app
            .library
            .borrow_mut()
            .use_version(&self.vpn_id, &version.id);
        if window.report(outcome).is_some() {
            app.reconnect_if_active(&self.vpn_id);
            window.say(&format!("Now using version {}", version.number));
        }
    }

    async fn remove_version(self: &Rc<Self>, version: &Version) {
        let Some(window) = self.window.upgrade() else {
            return;
        };
        let heading = format!("Remove version {}?", version.number);
        if !dialogs::confirm_removal(
            &window.widget,
            &heading,
            "The saved file is deleted. Your other versions stay.",
        )
        .await
        {
            return;
        }
        let app = self.app();
        let was_active = self.vpn().is_some_and(|vpn| vpn.active == version.id);
        let outcome = app
            .library
            .borrow_mut()
            .remove_version(&self.vpn_id, &version.id);
        window.report(outcome);
        if was_active {
            app.reconnect_if_active(&self.vpn_id);
        }
        self.rebuild();
    }

    fn selected_mode(&self) -> NamesMode {
        MODES
            .get(self.mode.selected() as usize)
            .map(|(mode, _)| *mode)
            .unwrap_or_default()
    }

    fn show_name_fields(&self) {
        let is_custom = self.selected_mode() == NamesMode::Custom;
        self.servers.set_visible(is_custom);
        self.domains.set_visible(is_custom);
    }

    fn save_names(&self, window: &Window) {
        self.show_name_fields();
        let mode = self.selected_mode();
        let (servers, domains) = (
            split_list(&self.servers.text()),
            split_list(&self.domains.text()),
        );
        let tidy_servers: Vec<String> = servers
            .iter()
            .filter_map(|each| Server::parse(each))
            .map(|each| each.to_string())
            .collect();
        let tidy_domains: Vec<String> = domains
            .iter()
            .filter_map(|each| tidy_domain(each))
            .collect();
        if mode == NamesMode::Custom {
            if tidy_servers.len() < servers.len() {
                self.servers.add_css_class("error");
                return window.say("A DNS server is a number like 10.0.0.1");
            }
            if tidy_domains.len() < domains.len() {
                self.domains.add_css_class("error");
                return window.say("A domain looks like example.com");
            }
            if servers.is_empty() {
                self.servers.grab_focus();
                return;
            }
        }
        let app = self.app();
        let names = NamesChoice {
            mode,
            servers: tidy_servers,
            domains: tidy_domains,
        };
        let outcome = app.library.borrow_mut().set_names(&self.vpn_id, names);
        if window.report(outcome).is_some() {
            app.reconnect_if_active(&self.vpn_id);
        }
    }

    fn save_all_traffic(&self, window: &Window) {
        let app = self.app();
        let outcome = app
            .library
            .borrow_mut()
            .set_all_traffic(&self.vpn_id, self.all_traffic.is_active());
        if window.report(outcome).is_some() {
            app.reconnect_if_active(&self.vpn_id);
        }
    }

    fn rename(&self, row: &adw::EntryRow) {
        let Some(window) = self.window.upgrade() else {
            return;
        };
        let outcome = self
            .app()
            .library
            .borrow_mut()
            .rename(&self.vpn_id, &row.text());
        window.report(outcome);
        if let Some(vpn) = self.vpn() {
            row.set_text(&vpn.name);
            self.page.set_title(&vpn.name);
        }
        window.rebuild();
    }

    fn show_log(&self, window: &Rc<Window>) {
        let app = self.app();
        let log = app.connection.log_text();
        let text = if log.is_empty() {
            "Nothing here yet. The log fills up when you turn a VPN on.".into()
        } else {
            log
        };
        let view = gtk::TextView::builder()
            .editable(false)
            .monospace(true)
            .wrap_mode(gtk::WrapMode::WordChar)
            .top_margin(12)
            .bottom_margin(12)
            .left_margin(12)
            .right_margin(12)
            .build();
        view.buffer().set_text(&text);
        let copy = gtk::Button::builder()
            .icon_name("edit-copy-symbolic")
            .tooltip_text("Copy log")
            .css_classes(["flat"])
            .build();
        copy.connect_clicked({
            let window = Rc::downgrade(window);
            move |button| {
                button.clipboard().set_text(&text);
                if let Some(window) = window.upgrade() {
                    window.say("Log copied");
                }
            }
        });
        let header = adw::HeaderBar::new();
        header.pack_start(&copy);
        let content = adw::ToolbarView::builder()
            .content(&gtk::ScrolledWindow::builder().child(&view).build())
            .build();
        content.add_top_bar(&header);
        let dialog = adw::Dialog::builder()
            .title("Log")
            .child(&content)
            .content_width(640)
            .content_height(520)
            .build();
        dialog.present(Some(&window.widget));
    }

    async fn remove(&self, window: &Rc<Window>) {
        let Some(vpn) = self.vpn() else { return };
        let files = match vpn.versions.len() {
            1 => "its saved file".to_string(),
            count => format!("all {count} saved versions"),
        };
        let body = format!(
            "This deletes {files} and any saved sign-in for “{}”.",
            vpn.name
        );
        if !dialogs::confirm_removal(&window.widget, "Remove this VPN?", &body).await {
            return;
        }
        let app = self.app();
        app.turn_off(&self.vpn_id);
        passwords::forget(&self.vpn_id).await;
        let outcome = app.library.borrow_mut().remove(&self.vpn_id);
        window.report(outcome);
        window.close_details();
        window.rebuild();
    }
}
