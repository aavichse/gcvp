//! Reports: what each instance did. Its counters and its incidents, kept per patch.
//!
//! ```text
//! PatchReport                 one per patch in the policy
//! ├── records                 one per instance: snapshot, since, until, counters
//! └── incidents               the most recent hits of the patch
//! Ring                        the most recent hits of all patches, in sequence order
//! ```
//!
//! A worker reports by instance name. The name changes with the mode, the package version and
//! the file, so every record carries a snapshot of its instance and stays complete after the
//! instance is removed.

use crate::assignment::Instance;
use crate::patch::WorkerKind;
use crate::policy::Mode;
use crate::worker::{Counters, Incident, InstanceState, ProcessInfo};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::time::SystemTime;

/// How many instance records a patch keeps.
pub const MAX_RECORDS: usize = 8;

/// How many incidents a patch keeps.
pub const MAX_INCIDENTS: usize = 100;

/// How many incidents the ring keeps, of all patches.
pub const RING: usize = 4096;

/// How many incidents one reading of the ring returns.
pub const BATCH: usize = 500;

/// How many distinct binaries an instance record remembers.
pub const MAX_BINARIES: usize = 1000;

/// The counter the patch manager adds: distinct binaries in the instance's incidents.
pub const BINARIES: &str = "binaries";

/// What an instance was when a record was made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snapshot {
    /// Its name in the worker.
    pub name: String,
    pub package_version: String,
    pub variant: String,
    pub mode: Mode,
}

impl From<&Instance> for Snapshot {
    fn from(instance: &Instance) -> Self {
        Self {
            name: instance.name.clone(),
            package_version: instance.package_version.clone(),
            variant: instance.variant.clone(),
            mode: instance.mode,
        }
    }
}

/// One instance, from the check that first saw it in effect to its removal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstanceRecord {
    pub instance: Snapshot,
    /// When the instance was loaded.
    pub since: SystemTime,
    /// When it was removed. None while it is loaded.
    pub until: Option<SystemTime>,
    /// What its worker counted, as last read.
    worker_counters: Counters,
    /// The binaries of its incidents, up to `MAX_BINARIES`.
    binaries: BTreeSet<String>,
}

impl InstanceRecord {
    /// Its counters: the worker's, and `binaries`.
    pub fn counters(&self) -> Counters {
        let mut counters = self.worker_counters.clone();
        counters.insert(BINARIES.to_owned(), self.binaries.len() as u64);
        counters
    }
}

/// One hit, completed by the patch manager: it stays readable after its instance is removed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IncidentRecord {
    /// The agent's run: its start time, in milliseconds since the Unix epoch.
    pub run: u64,
    /// Counts from 1 within a run, in the order incidents were filed.
    pub sequence: u64,
    /// The patch ID, `<package>/<patch>`.
    pub patch: String,
    /// The kind of the worker that raised it.
    pub worker: WorkerKind,
    pub time: SystemTime,
    pub instance: Snapshot,
    pub action: String,
    pub process: Option<ProcessInfo>,
    pub parent: Option<ProcessInfo>,
    pub detail: BTreeMap<String, String>,
}

/// What the instances of one patch did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PatchReport {
    /// One per instance, oldest first. At most `MAX_RECORDS`.
    pub records: Vec<InstanceRecord>,
    /// Oldest first. At most `MAX_INCIDENTS`.
    pub incidents: VecDeque<IncidentRecord>,
}

impl PatchReport {
    /// The worker holds `instance`: read its counters. Its record starts when the instance is
    /// first seen in effect, so an instance that never took effect leaves no record.
    pub fn observe(&mut self, instance: &Instance, state: &InstanceState, now: SystemTime) {
        if let Some(record) = self.open(&instance.name) {
            // The variant can change while the file, and so the name, stays the same.
            record.instance = instance.into();
            record.worker_counters = state.counters.clone();
        } else if state.status.in_effect() {
            self.start(instance, now);
            if let Some(record) = self.records.last_mut() {
                record.worker_counters = state.counters.clone();
            }
        }
    }

    /// Start the record of `instance`, unless it has one that is open. An incident does this
    /// when it arrives before a check has seen its instance in effect.
    pub fn start(&mut self, instance: &Instance, now: SystemTime) {
        if self.open(&instance.name).is_some() {
            return;
        }
        self.records.push(InstanceRecord {
            instance: instance.into(),
            since: now,
            until: None,
            worker_counters: Counters::new(),
            binaries: BTreeSet::new(),
        });
        if self.records.len() > MAX_RECORDS {
            // Drop the oldest record of an instance that is gone.
            let oldest = self.records.iter().position(|r| r.until.is_some());
            self.records.remove(oldest.unwrap_or(0));
        }
    }

    /// Whether a record, open or not, is of the instance called `name`.
    pub fn knows(&self, name: &str) -> bool {
        self.records.iter().any(|record| record.instance.name == name)
    }

    /// The instance called `name` is no longer loaded: its record ends.
    pub fn close(&mut self, name: &str, now: SystemTime) {
        if let Some(record) = self.open(name) {
            record.until = Some(now);
        }
    }

    /// File `incident` under the record of its instance: the one that is loaded, or else the
    /// last one that was. `patch` is this report's patch ID. Returns the completed incident,
    /// or None when no record has that name.
    pub fn file(
        &mut self,
        patch: &str,
        worker: WorkerKind,
        run: u64,
        sequence: u64,
        incident: Incident,
    ) -> Option<IncidentRecord> {
        let named = |record: &&mut InstanceRecord| record.instance.name == incident.instance;
        let record = self
            .records
            .iter_mut()
            .rev()
            .filter(named)
            .min_by_key(|record| record.until.is_some())?;
        if let Some(process) = &incident.process {
            if !process.binary.is_empty() && record.binaries.len() < MAX_BINARIES {
                record.binaries.insert(process.binary.clone());
            }
        }
        let filed = IncidentRecord {
            run,
            sequence,
            patch: patch.to_owned(),
            worker,
            time: incident.time,
            instance: record.instance.clone(),
            action: incident.action,
            process: incident.process,
            parent: incident.parent,
            detail: incident.detail,
        };
        self.incidents.push_back(filed.clone());
        if self.incidents.len() > MAX_INCIDENTS {
            self.incidents.pop_front();
        }
        Some(filed)
    }

    /// The counters of the records, added up per mode. `binaries` is the number of distinct
    /// binaries across the records of the mode. A mode with no record is left out.
    pub fn totals(&self) -> Vec<(Mode, Counters)> {
        let mut totals = Vec::new();
        for mode in [Mode::Monitor, Mode::Enforce] {
            let mut records = self.records.iter().filter(|r| r.instance.mode == mode).peekable();
            if records.peek().is_none() {
                continue;
            }
            let mut counters = Counters::new();
            let mut binaries = BTreeSet::new();
            for record in records {
                for (name, value) in &record.worker_counters {
                    *counters.entry(name.clone()).or_default() += value;
                }
                binaries.extend(&record.binaries);
            }
            counters.insert(BINARIES.to_owned(), binaries.len() as u64);
            totals.push((mode, counters));
        }
        totals
    }

    /// The record of the loaded instance called `name`.
    fn open(&mut self, name: &str) -> Option<&mut InstanceRecord> {
        self.records
            .iter_mut()
            .rev()
            .find(|record| record.until.is_none() && record.instance.name == name)
    }
}

/// The most recent incidents of all patches, in sequence order. A consumer reads it at its own
/// pace, from the sequence it last saw, and is told what the ring let go in between.
#[derive(Debug, Default)]
pub struct Ring {
    incidents: VecDeque<IncidentRecord>,
    /// The sequence of the last incident filed. 0 before the first.
    latest: u64,
}

/// One reading of the ring.
#[derive(Debug, PartialEq, Eq)]
pub struct Batch<'a> {
    /// Oldest first. At most `BATCH`.
    pub incidents: Vec<&'a IncidentRecord>,
    /// How many incidents after the asked sequence the ring no longer holds.
    pub lost: u64,
    /// The sequence to ask after next time: everything up to it was returned or did not match.
    pub next: u64,
}

impl Ring {
    /// The sequence of the last incident filed. 0 before the first.
    pub fn latest(&self) -> u64 {
        self.latest
    }

    pub fn push(&mut self, incident: IncidentRecord) {
        self.latest = incident.sequence;
        self.incidents.push_back(incident);
        if self.incidents.len() > RING {
            self.incidents.pop_front();
        }
    }

    /// The incidents after the sequence `after`, of the patch `patch` when one is given.
    /// A sequence the ring never gave is one of another run: everything is returned.
    pub fn after(&self, after: u64, patch: Option<&str>) -> Batch<'_> {
        let after = if after > self.latest { 0 } else { after };
        let oldest = self.incidents.front().map_or(self.latest + 1, |i| i.sequence);
        let lost = oldest.saturating_sub(after + 1);
        let mut incidents = Vec::new();
        let mut next = self.latest;
        for incident in self.incidents.iter().filter(|i| i.sequence > after) {
            if incidents.len() == BATCH {
                // The rest is for the next reading.
                next = incident.sequence - 1;
                break;
            }
            if patch.is_none_or(|patch| patch == incident.patch) {
                incidents.push(incident);
            }
        }
        Batch {
            incidents,
            lost,
            next,
        }
    }
}
