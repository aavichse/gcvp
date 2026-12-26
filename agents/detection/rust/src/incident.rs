//! Shared VP incident reporting boundary. The PoC retains the outgoing records locally.
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};

const HISTORY: usize = 100;

// Snapshot identity when subscribing. A reused handle must never relabel old incidents.
#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct Target {
    pub instance_id: String,
    pub patch_id: String,
    pub package_id: String,
    pub version: String,
    pub worker: String,
    #[serde(skip)]
    pub monitoring: bool,
}

pub type Targets = BTreeMap<String, Target>;

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    Monitor,
    Kill,
    Override,
    Signal,
}

#[derive(Serialize)]
pub struct ProcessInfo {
    pub pid: Option<u32>,
    pub uid: Option<u32>,
    pub binary: String,
}

#[derive(Serialize)]
pub struct Enforcement {
    pub timestamp_unix_ms: u64,
    pub action: Action,
    pub process: Option<ProcessInfo>,
    pub parent: Option<ProcessInfo>,
    pub extended_info: Value,
}

#[derive(Serialize)]
struct Incident<'a> {
    incident_id: &'a str,
    #[serde(flatten)]
    target: &'a Target,
    #[serde(flatten)]
    enforcement: Enforcement,
}

#[derive(Clone, Default)]
pub struct Reporter(Arc<Mutex<VecDeque<Value>>>);

impl Reporter {
    /// All handlers submit the same normalized fields, with source-specific diagnostics.
    pub fn report(&self, target: &Target, enforcement: Enforcement) {
        let uuid = match std::fs::read_to_string("/proc/sys/kernel/random/uuid") {
            Ok(id) => id,
            Err(err) => {
                log::warn!("cannot allocate VP incident ID: {err}");
                return;
            }
        };
        let data = Incident {
            incident_id: uuid.trim(),
            target,
            enforcement,
        };
        let event = json!({"event": "vp-incident", "data": data});
        let mut history = self.0.lock().unwrap();
        if history.len() == HISTORY {
            history.pop_back();
        }
        history.push_front(event);
    }

    pub fn dump(&self) -> Value {
        json!({"incidents": &*self.0.lock().unwrap()})
    }
}

#[cfg(test)]
#[path = "../tests/unit/incident.rs"]
mod tests;
