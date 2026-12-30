//! Drives the root helper from the app and tracks what the VPN is doing.

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::ffi::{OsStr, OsString};
use std::rc::Rc;
use std::time::Instant;

use culvert_core::names::Plan;
use gtk::gio::prelude::*;
use gtk::{gio, glib};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::library::NamesChoice;
use crate::messages;
use crate::question::{Challenge, Question};

const MAX_LOG_LINES: usize = 1000;
const FIRST_SET_UP: &str = "SET_UP";
const PERMISSION_REFUSED_EXITS: [i32; 2] = [126, 127];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Phase {
    #[default]
    Off,
    Connecting,
    Waiting,
    On,
    Stopping,
}

/// How much of the computer's internet traffic uses the VPN.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum InternetPath {
    Vpn,
    Partly,
    Outside,
}

/// What the user sees about the current connection.
#[derive(Default)]
pub struct Status {
    pub phase: Phase,
    pub vpn_id: String,
    pub step: String,
    pub hint: Option<String>,
    pub address: String,
    pub names: Option<String>,
    pub internet: Option<InternetPath>,
    all_traffic: bool,
    pub received: u64,
    pub sent: u64,
    since: Option<Instant>,
    challenge: Option<Challenge>,
    was_rejected: bool,
    has_helper_reported: bool,
}

impl Status {
    pub fn is_active(&self, vpn_id: &str) -> bool {
        self.phase != Phase::Off && self.vpn_id == vpn_id
    }

    pub fn seconds_on(&self) -> u64 {
        self.since
            .map(|since| since.elapsed().as_secs())
            .unwrap_or_default()
    }
}

/// Why a VPN is off when the user did not turn it off.
#[derive(Clone)]
pub struct Problem {
    pub vpn_id: String,
    pub text: String,
}

struct Request {
    vpn_id: String,
    all_traffic: bool,
    message: Value,
}

#[derive(Deserialize)]
#[serde(tag = "event", rename_all = "lowercase")]
enum Event {
    State {
        state: String,
        address: String,
    },
    Password {
        request: String,
    },
    Names {
        plan: String,
        servers: Vec<String>,
        domains: Vec<String>,
        detail: String,
    },
    Traffic {
        received: u64,
        sent: u64,
    },
    Internet {
        path: InternetPath,
    },
    Log {
        line: String,
    },
    Problem {
        code: String,
        detail: String,
    },
    Fatal {
        detail: String,
    },
    Ended,
}

type OnQuestion = Box<dyn Fn(String, Question)>;

/// One VPN at a time. Turning on another VPN switches over to it.
pub struct Connection {
    command: Vec<OsString>,
    status: RefCell<Status>,
    problem: RefCell<Option<Problem>>,
    log: RefCell<VecDeque<String>>,
    next: RefCell<Option<Request>>,
    process: RefCell<Option<gio::Subprocess>>,
    unsent: RefCell<VecDeque<Vec<u8>>>,
    is_writing: Cell<bool>,
    on_change: RefCell<Option<Box<dyn Fn()>>>,
    on_question: RefCell<Option<OnQuestion>>,
}

impl Connection {
    /// `command` starts the root helper.
    pub fn new(command: Vec<OsString>) -> Rc<Self> {
        Rc::new(Self {
            command,
            status: RefCell::default(),
            problem: RefCell::default(),
            log: RefCell::default(),
            next: RefCell::default(),
            process: RefCell::default(),
            unsent: RefCell::default(),
            is_writing: Cell::default(),
            on_change: RefCell::default(),
            on_question: RefCell::default(),
        })
    }

    pub fn when_changed(&self, handler: impl Fn() + 'static) {
        self.on_change.replace(Some(Box::new(handler)));
    }

    pub fn when_asked(&self, handler: impl Fn(String, Question) + 'static) {
        self.on_question.replace(Some(Box::new(handler)));
    }

    fn changed(&self) {
        if let Some(handler) = self.on_change.borrow().as_ref() {
            handler();
        }
    }

    pub fn status(&self) -> std::cell::Ref<'_, Status> {
        self.status.borrow()
    }

    pub fn phase(&self) -> Phase {
        self.status.borrow().phase
    }

    pub fn problem(&self) -> Option<Problem> {
        self.problem.borrow().clone()
    }

    pub fn is_switching_to(&self, vpn_id: &str) -> bool {
        self.next
            .borrow()
            .as_ref()
            .is_some_and(|next| next.vpn_id == vpn_id)
    }

    pub fn log_text(&self) -> String {
        self.log
            .borrow()
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>()
            .join("\n")
    }

    pub fn turn_on(
        self: &Rc<Self>,
        vpn_id: &str,
        config: &str,
        names: &NamesChoice,
        all_traffic: bool,
    ) {
        self.problem.replace(None);
        self.next.replace(Some(Request {
            vpn_id: vpn_id.into(),
            all_traffic,
            message: json!({"config": config, "names": names, "all_traffic": all_traffic}),
        }));
        if self.process.borrow().is_some() {
            self.stop();
        } else {
            glib::spawn_future_local(self.clone().run_requests());
        }
    }

    pub fn turn_off(self: &Rc<Self>) {
        self.next.replace(None);
        self.stop();
    }

    fn stop(self: &Rc<Self>) {
        let is_running = self.process.borrow().is_some() && self.phase() != Phase::Stopping;
        if is_running {
            self.status.borrow_mut().phase = Phase::Stopping;
            self.send(&json!({"command": "disconnect"}));
        }
        self.changed();
    }

    pub fn fail(&self, vpn_id: &str, text: &str) {
        self.problem.replace(Some(Problem {
            vpn_id: vpn_id.into(),
            text: text.into(),
        }));
        self.changed();
    }

    async fn run_requests(self: Rc<Self>) {
        while let Some(request) = self.next.take() {
            self.run(request).await;
            self.process.replace(None);
            self.status.replace(Status::default());
            self.changed();
        }
    }

    async fn run(self: &Rc<Self>, request: Request) {
        self.log.borrow_mut().clear();
        self.unsent.borrow_mut().clear();
        let command: Vec<&OsStr> = self.command.iter().map(OsString::as_os_str).collect();
        let flags = gio::SubprocessFlags::STDIN_PIPE
            | gio::SubprocessFlags::STDOUT_PIPE
            | gio::SubprocessFlags::STDERR_PIPE;
        let process = match gio::Subprocess::newv(&command, flags) {
            Ok(process) => process,
            Err(error) => {
                self.add_to_log(error.message());
                return self.fail(&request.vpn_id, messages::NOT_INSTALLED);
            }
        };
        self.status.replace(Status {
            phase: Phase::Connecting,
            vpn_id: request.vpn_id.clone(),
            all_traffic: request.all_traffic,
            step: "Starting…".into(),
            ..Status::default()
        });
        self.process.replace(Some(process.clone()));
        self.send(&request.message);
        self.changed();
        let errors = glib::spawn_future_local({
            let (connection, pipe) = (self.clone(), process.stderr_pipe());
            async move {
                connection
                    .read_lines(pipe, |connection, line| connection.add_to_log(line))
                    .await
            }
        });
        self.read_lines(process.stdout_pipe(), Self::on_line).await;
        let _ = errors.await;
        let _ = process.wait_future().await;
        self.explain_end(&process, &request.vpn_id);
    }

    fn explain_end(&self, process: &gio::Subprocess, vpn_id: &str) {
        let status = self.status.borrow();
        if status.phase == Phase::Stopping {
            return;
        }
        let was_refused = !status.has_helper_reported
            && process.has_exited()
            && PERMISSION_REFUSED_EXITS.contains(&process.exit_status());
        let text = if was_refused {
            messages::NO_PERMISSION
        } else {
            status.hint.as_deref().unwrap_or(messages::GAVE_UP)
        };
        self.problem.replace(Some(Problem {
            vpn_id: vpn_id.into(),
            text: text.into(),
        }));
    }

    async fn read_lines(
        self: &Rc<Self>,
        pipe: Option<gio::InputStream>,
        handle: fn(&Rc<Self>, &str),
    ) {
        let Some(pipe) = pipe else { return };
        let stream = gio::DataInputStream::new(&pipe);
        while let Ok(Some(line)) = stream.read_line_utf8_future(glib::Priority::DEFAULT).await {
            handle(self, &line);
        }
    }

    fn send(self: &Rc<Self>, message: &Value) {
        self.unsent
            .borrow_mut()
            .push_back(format!("{message}\n").into_bytes());
        if !self.is_writing.replace(true) {
            glib::spawn_future_local(self.clone().write_unsent());
        }
    }

    async fn write_unsent(self: Rc<Self>) {
        loop {
            let Some(message) = self.unsent.borrow_mut().pop_front() else {
                break;
            };
            let pipe = self
                .process
                .borrow()
                .as_ref()
                .and_then(|process| process.stdin_pipe());
            let Some(pipe) = pipe else { break };
            if pipe
                .write_all_future(message, glib::Priority::DEFAULT)
                .await
                .is_err()
            {
                break;
            }
        }
        self.is_writing.set(false);
    }

    fn add_to_log(&self, line: &str) {
        let mut log = self.log.borrow_mut();
        if log.len() == MAX_LOG_LINES {
            log.pop_front();
        }
        log.push_back(line.into());
    }

    fn on_line(self: &Rc<Self>, line: &str) {
        let Ok(event) = serde_json::from_str(line) else {
            return;
        };
        if let Event::Log { line } = &event {
            self.add_to_log(line);
        }
        if self.phase() == Phase::Stopping {
            return;
        }
        let question = self.apply(event);
        self.changed();
        if let (Some(question), Some(handler)) = (question, self.on_question.borrow().as_ref()) {
            let vpn_id = self.status.borrow().vpn_id.clone();
            handler(vpn_id, question);
        }
    }

    /// Updates the status and returns a question for the user, if there is one.
    fn apply(&self, event: Event) -> Option<Question> {
        let mut status = self.status.borrow_mut();
        status.has_helper_reported |=
            !matches!(&event, Event::State { state, .. } if state == FIRST_SET_UP);
        match event {
            Event::State { state, address } if state == "CONNECTED" => {
                status.phase = Phase::On;
                status.hint = None;
                status.address = address;
                status.since = Some(Instant::now());
                status.was_rejected = false;
            }
            Event::State { state, .. } if state != "EXITING" => {
                status.phase = Phase::Connecting;
                status.step = messages::explain_step(&state).into();
                status.names = None;
            }
            Event::Names {
                plan,
                servers,
                domains,
                detail,
            } => {
                self.add_to_log(&format!(
                    "Culvert: DNS plan is {plan}, servers {}",
                    servers.join(", ")
                ));
                let plan = Plan::from_name(&plan).unwrap_or(Plan::Failed);
                status.names = Some(messages::explain_names(
                    plan,
                    &servers,
                    &domains,
                    &detail,
                    status.all_traffic,
                ));
            }
            Event::Internet { path } => {
                status.internet = Some(path);
                if status.all_traffic && path != InternetPath::Vpn {
                    self.add_to_log("Culvert: some traffic does not go through the VPN");
                }
            }
            Event::Traffic { received, sent } => (status.received, status.sent) = (received, sent),
            Event::Log { line } if status.phase != Phase::On => {
                status.hint = messages::explain_log_line(&line).or(status.hint.take());
            }
            Event::Problem { code, detail } => {
                status.hint = Some(messages::explain_helper_problem(&code, &detail))
            }
            Event::Fatal { detail } => {
                status.hint = messages::explain_log_line(&detail).or(status.hint.take())
            }
            Event::Password { request } if request.starts_with("Verification Failed") => {
                status.challenge = Challenge::parse(&request);
                status.was_rejected = status.challenge.is_none();
            }
            Event::Password { request } => {
                let mut question = Question::parse(&request, status.challenge.take())?;
                question.was_rejected = std::mem::take(&mut status.was_rejected);
                status.phase = Phase::Waiting;
                return Some(question);
            }
            Event::State { .. } | Event::Log { .. } | Event::Ended => {}
        }
        None
    }

    pub fn answer(
        self: &Rc<Self>,
        question: &Question,
        username: &str,
        password: &str,
        code: &str,
    ) {
        if self.phase() != Phase::Waiting {
            return;
        }
        {
            let mut status = self.status.borrow_mut();
            status.phase = Phase::Connecting;
            status.step = messages::explain_step("AUTH").into();
        }
        let (username, password) = question.answer(username, password, code);
        self.send(&json!({"command": "answer", "realm": question.realm, "username": username, "password": password}));
        self.changed();
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    const HELPER: &str = r#"
        read -r request
        echo '{"event": "password", "request": "Need '"'Auth'"' username/password"}'
        read -r answer
        echo "$answer" >&2
        echo '{"event": "state", "state": "CONNECTED", "detail": "", "address": "10.0.0.2"}'
        read -r command
        echo '{"event": "ended"}'
    "#;

    fn shell(script: &str) -> Rc<Connection> {
        Connection::new(["/bin/sh", "-c", script].map(OsString::from).to_vec())
    }

    async fn until(condition: impl Fn() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while !condition() {
            assert!(Instant::now() < deadline, "timed out");
            glib::timeout_future(Duration::from_millis(5)).await;
        }
    }

    fn run(test: impl Future<Output = ()> + 'static) {
        let context = glib::MainContext::new();
        context
            .with_thread_default(|| context.block_on(test))
            .unwrap();
    }

    fn answering(script: &str) -> Rc<Connection> {
        let connection = shell(script);
        let answerer = Rc::downgrade(&connection);
        connection.when_asked(move |_, question| {
            answerer
                .upgrade()
                .unwrap()
                .answer(&question, "sam", "pw", "")
        });
        connection
    }

    #[test]
    fn signing_in_and_turning_off() {
        run(async {
            let connection = answering(HELPER);
            connection.turn_on("work", "", &NamesChoice::default(), false);
            until(|| connection.phase() == Phase::On).await;
            assert_eq!(connection.status().address, "10.0.0.2");
            connection.turn_off();
            until(|| connection.phase() == Phase::Off).await;
            assert!(connection.problem().is_none());
            assert!(connection.log_text().contains(r#""username":"sam""#));
        });
    }

    #[test]
    fn turning_on_another_vpn_switches_to_it() {
        run(async {
            let connection = answering(HELPER);
            connection.turn_on("work", "", &NamesChoice::default(), false);
            until(|| connection.phase() == Phase::On).await;
            connection.turn_on("home", "", &NamesChoice::default(), false);
            assert!(connection.is_switching_to("home"));
            until(|| connection.phase() == Phase::On && connection.status().is_active("home"))
                .await;
        });
    }

    #[test]
    fn a_helper_that_stops_early_is_explained() {
        run(async {
            for (script, expected) in [
                ("exit 127", messages::NO_PERMISSION),
                (
                    r#"echo '{"event": "state", "state": "SET_UP", "address": ""}'; exit 126"#,
                    messages::NO_PERMISSION,
                ),
                ("exit 1", messages::GAVE_UP),
                (
                    r#"echo '{"event": "problem", "code": "busy", "detail": ""}'"#,
                    "Another person on this computer is already using Culvert.",
                ),
            ] {
                let connection = shell(script);
                connection.turn_on("work", "", &NamesChoice::default(), false);
                until(|| connection.problem().is_some() && connection.phase() == Phase::Off).await;
                assert_eq!(connection.problem().unwrap().text, expected);
            }
        });
    }
}
