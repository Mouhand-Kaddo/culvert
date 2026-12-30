//! The on/off switch and the status sentence, shared by the list and the details page.

use std::cell::Cell;
use std::rc::Rc;

use gtk::prelude::*;
use gtk::{accessible, glib};

use crate::app::App;
use crate::connection::{Connection, Phase};
use crate::messages;

/// A switch that shows what was asked for at once and fills in when it is true.
pub struct PowerSwitch {
    pub widget: gtk::Switch,
    vpn_id: String,
    is_refreshing: Rc<Cell<bool>>,
}

impl PowerSwitch {
    pub fn new(app: &Rc<App>, vpn_id: &str, name: &str) -> Self {
        let widget = gtk::Switch::builder().valign(gtk::Align::Center).build();
        widget.update_property(&[accessible::Property::Label(&format!(
            "Turn {name} on or off"
        ))]);
        let is_refreshing = Rc::new(Cell::new(false));
        widget.connect_state_set({
            let (app, vpn_id, is_refreshing) = (
                Rc::downgrade(app),
                vpn_id.to_string(),
                is_refreshing.clone(),
            );
            move |_, wanted| {
                if let (Some(app), false) = (app.upgrade(), is_refreshing.get()) {
                    if wanted {
                        app.turn_on(&vpn_id);
                    } else {
                        app.turn_off(&vpn_id);
                    }
                }
                glib::Propagation::Stop
            }
        });
        Self {
            widget,
            vpn_id: vpn_id.into(),
            is_refreshing,
        }
    }

    /// Shows the current state. Setting an unchanged value would cancel a click in progress.
    pub fn refresh(&self, connection: &Connection) {
        let phase = connection.phase();
        let is_active = connection.status().is_active(&self.vpn_id);
        let wanted =
            connection.is_switching_to(&self.vpn_id) || is_active && phase != Phase::Stopping;
        let is_on = is_active && phase == Phase::On;
        self.is_refreshing.set(true);
        if self.widget.is_active() != wanted {
            self.widget.set_active(wanted);
        }
        if self.widget.state() != is_on {
            self.widget.set_state(is_on);
        }
        self.is_refreshing.set(false);
    }
}

/// A status sentence, and whether it describes a problem.
pub struct Summary {
    pub text: String,
    pub is_problem: bool,
}

impl Summary {
    pub fn of(connection: &Connection, vpn_id: &str) -> Self {
        let fine = |text: &str| Self {
            text: text.into(),
            is_problem: false,
        };
        let problem = |text: String| Self {
            text,
            is_problem: true,
        };
        if connection.is_switching_to(vpn_id) {
            return fine("Switching…");
        }
        let status = connection.status();
        if status.is_active(vpn_id) {
            return match (status.phase, &status.hint) {
                (Phase::On, _) => {
                    fine(&format!("On · {}", messages::duration(status.seconds_on())))
                }
                (Phase::Stopping, _) => fine("Turning off…"),
                (Phase::Waiting, _) => fine("Waiting for you to sign in"),
                (_, Some(hint)) => problem(format!("{hint} Still trying…")),
                (_, None) => fine(&status.step),
            };
        }
        match connection.problem() {
            Some(found) if found.vpn_id == vpn_id => problem(found.text),
            _ => fine("Off"),
        }
    }

    pub fn show_on(&self, row: &adw::ActionRow) {
        use adw::prelude::*;
        row.set_subtitle(&self.text);
        if self.is_problem {
            row.add_css_class("culvert-problem");
        } else {
            row.remove_css_class("culvert-problem");
        }
    }
}
