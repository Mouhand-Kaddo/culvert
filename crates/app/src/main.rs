//! Culvert: turn OpenVPN and WireGuard connections on and off, with DNS that sorts itself out.

mod app;
mod connection;
mod details;
mod dialogs;
mod library;
mod messages;
mod passwords;
mod power;
mod question;
#[cfg(test)]
mod tour;
mod tray;
mod window;

const APP_ID: &str = "io.github.mouhand_kaddo.Culvert";
const APP_NAME: &str = "Culvert";

fn main() -> gtk::glib::ExitCode {
    app::run()
}
