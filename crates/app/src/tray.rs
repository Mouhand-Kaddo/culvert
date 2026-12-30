//! The icon in the taskbar's tray, spoken over D-Bus as a StatusNotifierItem with a menu.

use std::cell::{Cell, OnceCell, RefCell};
use std::collections::HashMap;
use std::rc::{Rc, Weak};

use gtk::gio::prelude::*;
use gtk::glib::variant::ObjectPath;
use gtk::{gio, glib};

use crate::app::App;
use crate::connection::Phase;
use crate::power::Summary;
use crate::{APP_ID, APP_NAME};

const WATCHER: &str = "org.kde.StatusNotifierWatcher";
const WATCHER_PATH: &str = "/StatusNotifierWatcher";
const ITEM: &str = "org.kde.StatusNotifierItem";
const ITEM_PATH: &str = "/StatusNotifierItem";
const MENU: &str = "com.canonical.dbusmenu";
const MENU_PATH: &str = "/StatusNotifierMenu";
const OPEN: i32 = 1;
const QUIT: i32 = 2;
const FIRST_SEPARATOR: i32 = 3;
const SECOND_SEPARATOR: i32 = 4;
const FIRST_VPN: i32 = 10;

const INTERFACES: &str = r#"<node>
  <interface name="org.kde.StatusNotifierItem">
    <property name="Category" type="s" access="read"/>
    <property name="Id" type="s" access="read"/>
    <property name="Title" type="s" access="read"/>
    <property name="Status" type="s" access="read"/>
    <property name="WindowId" type="i" access="read"/>
    <property name="IconName" type="s" access="read"/>
    <property name="IconPixmap" type="a(iiay)" access="read"/>
    <property name="OverlayIconName" type="s" access="read"/>
    <property name="AttentionIconName" type="s" access="read"/>
    <property name="ToolTip" type="(sa(iiay)ss)" access="read"/>
    <property name="ItemIsMenu" type="b" access="read"/>
    <property name="Menu" type="o" access="read"/>
    <method name="Activate"><arg type="i" direction="in"/><arg type="i" direction="in"/></method>
    <method name="SecondaryActivate"><arg type="i" direction="in"/><arg type="i" direction="in"/></method>
    <method name="ContextMenu"><arg type="i" direction="in"/><arg type="i" direction="in"/></method>
    <method name="Scroll"><arg type="i" direction="in"/><arg type="s" direction="in"/></method>
    <method name="ProvideXdgActivationToken"><arg type="s" direction="in"/></method>
    <signal name="NewIcon"/>
    <signal name="NewToolTip"/>
  </interface>
  <interface name="com.canonical.dbusmenu">
    <property name="Version" type="u" access="read"/>
    <property name="TextDirection" type="s" access="read"/>
    <property name="Status" type="s" access="read"/>
    <property name="IconThemePath" type="as" access="read"/>
    <method name="GetLayout">
      <arg type="i" direction="in"/><arg type="i" direction="in"/><arg type="as" direction="in"/>
      <arg type="u" direction="out"/><arg type="(ia{sv}av)" direction="out"/>
    </method>
    <method name="GetGroupProperties">
      <arg type="ai" direction="in"/><arg type="as" direction="in"/><arg type="a(ia{sv})" direction="out"/>
    </method>
    <method name="GetProperty">
      <arg type="i" direction="in"/><arg type="s" direction="in"/><arg type="v" direction="out"/>
    </method>
    <method name="Event">
      <arg type="i" direction="in"/><arg type="s" direction="in"/><arg type="v" direction="in"/><arg type="u" direction="in"/>
    </method>
    <method name="EventGroup"><arg type="a(isvu)" direction="in"/><arg type="ai" direction="out"/></method>
    <method name="AboutToShow"><arg type="i" direction="in"/><arg type="b" direction="out"/></method>
    <method name="AboutToShowGroup">
      <arg type="ai" direction="in"/><arg type="ai" direction="out"/><arg type="ai" direction="out"/>
    </method>
    <signal name="LayoutUpdated"><arg type="u"/><arg type="i"/></signal>
  </interface>
</node>"#;

type Properties = HashMap<String, glib::Variant>;

#[derive(Clone, PartialEq)]
struct Entry {
    id: i32,
    kind: EntryKind,
}

#[derive(Clone, PartialEq)]
enum EntryKind {
    Separator,
    Action(&'static str),
    Vpn { name: String, is_on: bool },
}

impl Entry {
    fn new(id: i32, kind: EntryKind) -> Self {
        Self { id, kind }
    }

    fn properties(&self) -> Properties {
        let label = |text: &str| ("label", text.replace('_', "__").to_variant());
        let properties = match &self.kind {
            EntryKind::Separator => vec![("type", "separator".to_variant())],
            EntryKind::Action(text) => vec![label(text)],
            EntryKind::Vpn { name, is_on } => vec![
                label(name),
                ("toggle-type", "checkmark".to_variant()),
                ("toggle-state", i32::from(*is_on).to_variant()),
            ],
        };
        properties
            .into_iter()
            .map(|(name, value)| (name.to_string(), value))
            .collect()
    }
}

/// What the tray shows at one moment.
#[derive(Clone, PartialEq, Default)]
struct Picture {
    is_on: bool,
    summary: String,
    entries: Vec<Entry>,
}

impl Picture {
    fn of(app: &App) -> Self {
        let connection = &app.connection;
        let library = app.library.borrow();
        let vpns = library.vpns();
        let mut entries: Vec<Entry> = vpns
            .iter()
            .zip(FIRST_VPN..)
            .map(|(vpn, id)| {
                let is_on = connection.is_switching_to(&vpn.id)
                    || connection.status().is_active(&vpn.id)
                        && connection.phase() != Phase::Stopping;
                let name = vpn.name.clone();
                Entry::new(id, EntryKind::Vpn { name, is_on })
            })
            .collect();
        if !entries.is_empty() {
            entries.push(Entry::new(FIRST_SEPARATOR, EntryKind::Separator));
        }
        entries.extend([
            Entry::new(OPEN, EntryKind::Action("Open Culvert")),
            Entry::new(SECOND_SEPARATOR, EntryKind::Separator),
            Entry::new(QUIT, EntryKind::Action("Quit and turn off")),
        ]);
        let active = vpns
            .iter()
            .find(|vpn| connection.status().is_active(&vpn.id));
        let summary = active.map_or_else(
            || "Off".into(),
            |vpn| match connection.phase() {
                Phase::On => format!("{} is on", vpn.name),
                _ => format!("{}: {}", vpn.name, Summary::of(connection, &vpn.id).text),
            },
        );
        Self {
            is_on: connection.phase() == Phase::On,
            summary,
            entries,
        }
    }

    fn layout(&self) -> glib::Variant {
        let children: Vec<glib::Variant> = self
            .entries
            .iter()
            .map(|entry| (entry.id, entry.properties(), Vec::<glib::Variant>::new()).to_variant())
            .collect();
        let root = Properties::from([("children-display".into(), "submenu".to_variant())]);
        (0, root, children).to_variant()
    }

    fn icon(&self) -> String {
        if self.is_on {
            APP_ID.into()
        } else {
            format!("{APP_ID}-off")
        }
    }
}

pub struct Tray {
    app: Weak<App>,
    connection: gio::DBusConnection,
    is_shown: Cell<bool>,
    revision: Cell<u32>,
    last: RefCell<Picture>,
    watch: OnceCell<gio::WatcherId>,
}

impl Tray {
    /// Offers the icon to the desktop, now and whenever its taskbar restarts.
    pub fn new(app: &Rc<App>) -> Option<Rc<Self>> {
        let tray = Rc::new(Self {
            app: Rc::downgrade(app),
            connection: app.application.dbus_connection()?,
            is_shown: Cell::default(),
            revision: Cell::new(1),
            last: RefCell::default(),
            watch: OnceCell::new(),
        });
        tray.serve().ok()?;
        let (appeared, vanished) = (Rc::downgrade(&tray), Rc::downgrade(&tray));
        let watch = gio::bus_watch_name_on_connection(
            &tray.connection,
            WATCHER,
            gio::BusNameWatcherFlags::NONE,
            move |_, _, _| {
                if let Some(tray) = appeared.upgrade() {
                    glib::spawn_future_local(tray.register());
                }
            },
            move |_, _| {
                if let Some(tray) = vanished.upgrade() {
                    tray.is_shown.set(false);
                }
            },
        );
        let _ = tray.watch.set(watch);
        Some(tray)
    }

    pub fn is_shown(&self) -> bool {
        self.is_shown.get()
    }

    /// Tells the taskbar about anything that looks different now.
    pub fn refresh(&self) {
        let Some(app) = self.app.upgrade() else {
            return;
        };
        let picture = Picture::of(&app);
        let last = self.last.replace(picture.clone());
        if picture.is_on != last.is_on {
            self.signal(ITEM_PATH, ITEM, "NewIcon", None);
        }
        if picture.summary != last.summary {
            self.signal(ITEM_PATH, ITEM, "NewToolTip", None);
        }
        if picture.entries != last.entries {
            self.revision.set(self.revision.get().wrapping_add(1));
            let change = (self.revision.get(), 0).to_variant();
            self.signal(MENU_PATH, MENU, "LayoutUpdated", Some(&change));
        }
    }

    fn signal(&self, path: &str, interface: &str, name: &str, value: Option<&glib::Variant>) {
        let _ = self
            .connection
            .emit_signal(None, path, interface, name, value);
    }

    async fn register(self: Rc<Self>) {
        let answer = self
            .connection
            .call_future(
                Some(WATCHER),
                WATCHER_PATH,
                WATCHER,
                "RegisterStatusNotifierItem",
                Some(&(ITEM_PATH,).to_variant()),
                None,
                gio::DBusCallFlags::NONE,
                -1,
            )
            .await;
        self.is_shown.set(answer.is_ok());
        if let (Ok(_), Some(app)) = (answer, self.app.upgrade()) {
            app.stay_in_background();
        }
    }

    fn serve(self: &Rc<Self>) -> Result<(), glib::Error> {
        let interfaces = gio::DBusNodeInfo::for_xml(INTERFACES)?;
        for (path, name) in [(ITEM_PATH, ITEM), (MENU_PATH, MENU)] {
            let Some(interface) = interfaces.lookup_interface(name) else {
                continue;
            };
            let (caller, reader) = (Rc::downgrade(self), Rc::downgrade(self));
            self.connection
                .register_object(path, &interface)
                .method_call(move |_, _, _, _, method, values, call| {
                    let answer = caller
                        .upgrade()
                        .and_then(|tray| tray.on_call(method, &values));
                    call.return_value(answer.as_ref());
                })
                .property(move |_, _, _, interface, property| {
                    let picture = reader
                        .upgrade()
                        .map(|tray| tray.last.borrow().clone())
                        .unwrap_or_default();
                    if interface == ITEM {
                        item_property(&picture, property)
                    } else {
                        menu_property(property)
                    }
                })
                .build()?;
        }
        Ok(())
    }

    fn on_call(&self, method: &str, values: &glib::Variant) -> Option<glib::Variant> {
        let entries = self.last.borrow().entries.clone();
        match method {
            "Activate" | "SecondaryActivate" => self.choose(OPEN),
            "ProvideXdgActivationToken" => {
                if let (Some(app), Some((token,))) = (self.app.upgrade(), values.get::<(String,)>())
                {
                    app.remember_activation(token);
                }
            }
            "GetLayout" => {
                let layout = self.last.borrow().layout();
                return Some(glib::Variant::tuple_from_iter([
                    self.revision.get().to_variant(),
                    layout,
                ]));
            }
            "GetGroupProperties" => {
                let (wanted, _) = values.get::<(Vec<i32>, Vec<String>)>()?;
                let found: Vec<(i32, Properties)> = entries
                    .iter()
                    .filter(|entry| wanted.is_empty() || wanted.contains(&entry.id))
                    .map(|entry| (entry.id, entry.properties()))
                    .collect();
                return Some((found,).to_variant());
            }
            "GetProperty" => {
                let (id, name) = values.get::<(i32, String)>()?;
                let value = entries
                    .iter()
                    .find(|entry| entry.id == id)
                    .and_then(|entry| entry.properties().remove(&name));
                let value = value.unwrap_or_else(|| "".to_variant());
                return Some((value,).to_variant());
            }
            "Event" => {
                let (id, event, _, _) = values.get::<(i32, String, glib::Variant, u32)>()?;
                self.on_event(id, &event);
            }
            "EventGroup" => {
                let (events,) = values.get::<(Vec<(i32, String, glib::Variant, u32)>,)>()?;
                for (id, event, _, _) in events {
                    self.on_event(id, &event);
                }
                return Some((Vec::<i32>::new(),).to_variant());
            }
            "AboutToShow" => return Some((false,).to_variant()),
            "AboutToShowGroup" => {
                return Some((Vec::<i32>::new(), Vec::<i32>::new()).to_variant());
            }
            _ => {}
        }
        None
    }

    fn on_event(&self, id: i32, event: &str) {
        if event == "clicked" {
            self.choose(id);
        }
    }

    fn choose(&self, id: i32) {
        let Some(app) = self.app.upgrade() else {
            return;
        };
        let chosen = self
            .last
            .borrow()
            .entries
            .iter()
            .find(|entry| entry.id == id)
            .cloned();
        match chosen.map(|entry| entry.kind) {
            Some(EntryKind::Vpn { is_on, .. }) => {
                let vpn_id = usize::try_from(id - FIRST_VPN)
                    .ok()
                    .and_then(|index| Some(app.library.borrow().vpns().get(index)?.id.clone()));
                match vpn_id {
                    Some(vpn_id) if is_on => app.turn_off(&vpn_id),
                    Some(vpn_id) => app.turn_on(&vpn_id),
                    None => {}
                }
            }
            Some(EntryKind::Action(_)) if id == QUIT => app.quit(),
            _ if id == OPEN => {
                app.show_window();
            }
            _ => {}
        }
    }
}

fn item_property(picture: &Picture, name: &str) -> glib::Variant {
    let no_pictures = Vec::<(i32, i32, Vec<u8>)>::new();
    match name {
        "Category" => "SystemServices".to_variant(),
        "Id" => "culvert".to_variant(),
        "Title" => APP_NAME.to_variant(),
        "Status" => "Active".to_variant(),
        "WindowId" => 0i32.to_variant(),
        "IconName" => picture.icon().to_variant(),
        "IconPixmap" => no_pictures.to_variant(),
        "ToolTip" => (
            picture.icon(),
            no_pictures,
            APP_NAME.to_string(),
            glib::markup_escape_text(&picture.summary).to_string(),
        )
            .to_variant(),
        "ItemIsMenu" => false.to_variant(),
        "Menu" => ObjectPath::try_from(MENU_PATH.to_string())
            .expect("the menu path is valid")
            .to_variant(),
        _ => "".to_variant(),
    }
}

fn menu_property(name: &str) -> glib::Variant {
    match name {
        "Version" => 3u32.to_variant(),
        "TextDirection" => "ltr".to_variant(),
        "Status" => "normal".to_variant(),
        _ => Vec::<String>::new().to_variant(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn answers_have_the_promised_types() {
        let interfaces = gio::DBusNodeInfo::for_xml(INTERFACES).unwrap();
        let picture = Picture {
            is_on: true,
            summary: "<b>Work</b> is on".into(),
            entries: vec![Entry::new(
                FIRST_VPN,
                EntryKind::Vpn {
                    name: "my_work".into(),
                    is_on: true,
                },
            )],
        };
        assert!(interfaces.lookup_interface(ITEM).is_some());
        assert!(interfaces.lookup_interface(MENU).is_some());
        for (interface, value) in [
            (ITEM, item_property as fn(&Picture, &str) -> glib::Variant),
            (MENU, |_, name| menu_property(name)),
        ] {
            let block = INTERFACES
                .split("<interface ")
                .find(|each| each.contains(interface))
                .unwrap();
            for line in block.lines().filter(|line| line.contains("<property")) {
                let parts: Vec<&str> = line.split('"').collect();
                let (name, promised) = (parts[1], parts[3]);
                assert_eq!(value(&picture, name).type_().as_str(), promised, "{name}");
            }
        }
        assert_eq!(picture.layout().type_().as_str(), "(ia{sv}av)");
        let label = picture.entries[0].properties()["label"].get::<String>();
        assert_eq!(label.unwrap(), "my__work");
    }
}
