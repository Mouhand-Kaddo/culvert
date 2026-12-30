//! Small questions the app asks.

use std::rc::Rc;

use adw::prelude::*;

use crate::passwords::SignIn;
use crate::question::Question;

const MAX_PROMPT_LENGTH: usize = 120;

pub async fn tell(parent: &impl IsA<gtk::Widget>, heading: &str, body: &str) {
    let dialog = adw::AlertDialog::new(Some(heading), Some(body));
    dialog.add_response("ok", "OK");
    dialog.choose_future(Some(parent)).await;
}

/// Asks before something is deleted. Returns whether to go ahead.
pub async fn confirm_removal(parent: &impl IsA<gtk::Widget>, heading: &str, body: &str) -> bool {
    let dialog = adw::AlertDialog::new(Some(heading), Some(body));
    dialog.add_responses(&[("cancel", "Cancel"), ("remove", "Remove")]);
    dialog.set_response_appearance("remove", adw::ResponseAppearance::Destructive);
    dialog.set_close_response("cancel");
    dialog.choose_future(Some(parent)).await == "remove"
}

pub enum SameName {
    NewVersion,
    SeparateVpn,
    Cancel,
}

pub async fn ask_same_name(parent: &impl IsA<gtk::Widget>, name: &str) -> SameName {
    let body = format!(
        "You already have a VPN called “{name}”, but this file is different. Older versions are kept, so you can switch back."
    );
    let dialog = adw::AlertDialog::new(Some("Is this a newer version?"), Some(&body));
    dialog.add_responses(&[
        ("cancel", "Cancel"),
        ("separate", "Keep as separate VPN"),
        ("version", "Add as new version"),
    ]);
    dialog.set_response_appearance("version", adw::ResponseAppearance::Suggested);
    dialog.set_default_response(Some("version"));
    dialog.set_close_response("cancel");
    match dialog.choose_future(Some(parent)).await.as_str() {
        "version" => SameName::NewVersion,
        "separate" => SameName::SeparateVpn,
        _ => SameName::Cancel,
    }
}

/// The sign-in form, showing only the fields this question needs.
pub struct SignInForm {
    pub dialog: adw::AlertDialog,
    username: adw::EntryRow,
    password: adw::PasswordEntryRow,
    code: adw::EntryRow,
    remember: adw::SwitchRow,
    asks_password: bool,
}

pub struct SignInAnswer {
    pub sign_in: SignIn,
    pub code: String,
    pub should_remember: bool,
}

fn sign_in_text(question: &Question, asks_password: bool) -> (&'static str, &'static str) {
    let (heading, body) = match question.realm.as_str() {
        "Private Key" => (
            "Unlock this VPN",
            "The key in this VPN file is protected by a password.",
        ),
        "HTTP Proxy" => (
            "Sign in to the proxy",
            "This VPN connects through a proxy that needs a sign-in.",
        ),
        _ => ("Sign in", "Use the username and password for this VPN."),
    };
    if question.was_rejected {
        (
            heading,
            "That didn’t work. Check the details and try again.",
        )
    } else if !asks_password {
        (heading, "This VPN needs one more step.")
    } else {
        (heading, body)
    }
}

impl SignInForm {
    /// `has_saved_password` leaves out the username and password, because they are already known.
    pub fn new(
        vpn_name: &str,
        question: &Question,
        saved_username: Option<&str>,
        has_saved_password: bool,
    ) -> Self {
        let asks_password = question.needs_password && !has_saved_password;
        let (heading, body) = sign_in_text(question, asks_password);
        let dialog = adw::AlertDialog::new(Some(heading), Some(&format!("{vpn_name}\n{body}")));
        dialog.add_responses(&[("cancel", "Cancel"), ("go", "Continue")]);
        dialog.set_response_appearance("go", adw::ResponseAppearance::Suggested);
        dialog.set_default_response(Some("go"));
        dialog.set_close_response("cancel");

        let username = adw::EntryRow::builder()
            .title("Username")
            .text(saved_username.unwrap_or_default())
            .activates_default(true);
        let password = adw::PasswordEntryRow::builder()
            .title("Password")
            .activates_default(true)
            .build();
        let prompt: String = question
            .code
            .iter()
            .flat_map(|code| code.text.chars())
            .take(MAX_PROMPT_LENGTH)
            .collect();
        let is_code_visible = question.code.as_ref().is_none_or(|code| code.is_visible);
        let code: adw::EntryRow = if is_code_visible {
            adw::EntryRow::new()
        } else {
            adw::PasswordEntryRow::new().upcast()
        };
        code.set_use_markup(false);
        code.set_title(&prompt);
        code.set_activates_default(true);
        let remembers = saved_username.is_some() || !question.was_rejected;
        let remember = adw::SwitchRow::builder()
            .title("Remember me")
            .active(remembers)
            .build();
        let form = Self {
            dialog,
            username: username.build(),
            password,
            code,
            remember,
            asks_password,
        };
        form.show_fields(question);
        form
    }

    fn show_fields(&self, question: &Question) {
        let fields = gtk::ListBox::builder()
            .selection_mode(gtk::SelectionMode::None)
            .css_classes(["boxed-list"])
            .build();
        let mut entries: Vec<adw::EntryRow> = Vec::new();
        if question.needs_username && self.asks_password {
            entries.push(self.username.clone());
        }
        if self.asks_password {
            entries.push(self.password.clone().upcast());
        }
        if question.code.is_some() {
            entries.push(self.code.clone());
        }
        for entry in &entries {
            fields.append(entry);
        }
        if self.asks_password {
            fields.append(&self.remember);
        }
        self.dialog.set_extra_child(Some(&fields));
        let first_empty = entries
            .iter()
            .find(|entry| entry.text().is_empty())
            .or(entries.first());
        self.dialog.set_focus(first_empty);
        let entries = Rc::new(entries);
        let update = {
            let (dialog, entries) = (self.dialog.downgrade(), entries.clone());
            move || {
                if let Some(dialog) = dialog.upgrade() {
                    dialog.set_response_enabled(
                        "go",
                        entries.iter().all(|entry| !entry.text().is_empty()),
                    );
                }
            }
        };
        update();
        for entry in entries.iter() {
            let update = update.clone();
            entry.connect_changed(move |_| update());
        }
    }

    /// Returns what the user entered, or nothing if they cancelled.
    pub async fn ask(
        &self,
        parent: &impl IsA<gtk::Widget>,
        saved: Option<SignIn>,
    ) -> Option<SignInAnswer> {
        if self.dialog.clone().choose_future(Some(parent)).await != "go" {
            return None;
        }
        let typed = SignIn {
            username: self.username.text().into(),
            password: self.password.text().into(),
        };
        Some(SignInAnswer {
            sign_in: if self.asks_password {
                typed
            } else {
                saved.unwrap_or_default()
            },
            code: self.code.text().into(),
            should_remember: self.asks_password && self.remember.is_active(),
        })
    }
}
