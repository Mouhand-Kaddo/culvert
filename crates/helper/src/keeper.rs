//! Applies the right DNS setup and keeps checking it until dropped.

use std::io;
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use culvert_core::names::{Offer, Plan, choose_plan};

use crate::dns::{Backend, choose_backend, sends_all_traffic, test_servers};
use crate::events::report_names;

const CHECK_EVERY: Duration = Duration::from_secs(20);

#[derive(Default)]
struct StopSignal {
    is_set: Mutex<bool>,
    changed: Condvar,
}

impl StopSignal {
    fn set(&self) {
        *self.is_set.lock().unwrap() = true;
        self.changed.notify_all();
    }

    fn is_set(&self) -> bool {
        *self.is_set.lock().unwrap()
    }

    fn wait(&self, time: Duration) {
        let guard = self.is_set.lock().unwrap();
        drop(
            self.changed
                .wait_timeout_while(guard, time, |is_set| !*is_set)
                .unwrap(),
        );
    }
}

pub struct NameKeeper {
    stop: Arc<StopSignal>,
    thread: Option<JoinHandle<()>>,
}

impl NameKeeper {
    pub fn start(device: &'static str, offer: Offer) -> Self {
        let stop = Arc::new(StopSignal::default());
        let worker = Worker {
            device,
            offer,
            stop: stop.clone(),
            backend: choose_backend(device),
            plan: None,
            pending: None,
        };
        Self {
            stop,
            thread: Some(thread::spawn(move || worker.keep())),
        }
    }
}

impl Drop for NameKeeper {
    fn drop(&mut self) {
        self.stop.set();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

struct Worker {
    device: &'static str,
    offer: Offer,
    stop: Arc<StopSignal>,
    backend: Box<dyn Backend>,
    plan: Option<Plan>,
    pending: Option<Plan>,
}

impl Worker {
    fn keep(mut self) {
        while !self.stop.is_set() {
            if let Err(error) = self.check() {
                self.settle(Plan::Failed, &error.to_string());
            }
            if self.offer.servers.is_empty() {
                return;
            }
            self.stop.wait(CHECK_EVERY);
        }
        if self.has_changed_the_system() {
            let _ = self.backend.remove();
        }
    }

    fn has_changed_the_system(&self) -> bool {
        self.plan.is_some_and(Plan::changes_the_system)
    }

    fn check(&mut self) -> io::Result<()> {
        let answers = test_servers(&self.offer.servers, self.backend.probe_device(), || {
            self.stop.is_set()
        });
        let found = choose_plan(
            &self.offer,
            answers,
            sends_all_traffic(self.device),
            self.backend.can_merge(),
        );
        if self.stop.is_set() {
            return Ok(());
        }
        let plan = self.confirmed(found);
        if plan.changes_the_system() {
            if self.plan != Some(plan) || !self.backend.is_in_place(&self.offer) {
                self.backend.apply(plan, &self.offer)?;
            }
        } else if self.has_changed_the_system() {
            self.backend.remove()?;
        }
        self.settle(plan, "");
        Ok(())
    }

    /// Changes an existing plan only when two checks in a row agree, so one lost reply changes nothing.
    fn confirmed(&mut self, found: Plan) -> Plan {
        match self.plan {
            Some(current) if current != found && self.pending != Some(found) => {
                self.pending = Some(found);
                current
            }
            _ => {
                self.pending = None;
                found
            }
        }
    }

    fn settle(&mut self, plan: Plan, detail: &str) {
        if self.plan != Some(plan) {
            self.plan = Some(plan);
            report_names(plan, &self.offer, detail);
        }
    }
}
