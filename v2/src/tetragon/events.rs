//! The incidents of the Tetragon worker: one `GetEvents` stream, filtered to the names of the
//! tracing policies the agent loaded.
//!
//! A task reads the stream and sends each event to the incident channel as an incident. The
//! stream is opened again when the set of names changes or when it breaks. Incidents raised in
//! between are lost; the counters, which Tetragon keeps in the kernel, are not.

use super::api::{get_events_response::Event, GetEventsResponse, KprobeAction, Process};
use super::TetragonClient;
use crate::worker::{Incident, IncidentSender, ProcessInfo};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::watch;
use tokio::task::JoinHandle;

/// How long to wait before opening a stream that ended.
const RETRY: Duration = Duration::from_secs(2);

pub(super) struct Events {
    /// The names the stream is filtered to.
    names: watch::Sender<BTreeSet<String>>,
    task: JoinHandle<()>,
}

impl Events {
    /// Start the task that reads the stream and sends to `incidents`. It must be called from
    /// the runtime.
    pub(super) fn start(socket: PathBuf, host_root: PathBuf, incidents: IncidentSender) -> Self {
        let (names, updates) = watch::channel(BTreeSet::new());
        let task = tokio::spawn(run(socket, host_root, updates, incidents));
        Self { names, task }
    }

    /// Read the events of exactly these tracing policies from now on.
    pub(super) fn watch(&self, names: BTreeSet<String>) {
        self.names.send_if_modified(|current| {
            let changed = *current != names;
            if changed {
                *current = names;
            }
            changed
        });
    }
}

impl Drop for Events {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn run(
    socket: PathBuf,
    host_root: PathBuf,
    mut updates: watch::Receiver<BTreeSet<String>>,
    incidents: IncidentSender,
) {
    // The reason last logged, so that a Tetragon that stays down is reported once.
    let mut logged: Option<String> = None;
    loop {
        let names = updates.borrow_and_update().clone();
        tokio::select! {
            biased;
            changed = updates.changed() => if changed.is_err() { return },
            reason = consume(&socket, &host_root, &names, &incidents, &mut logged), if !names.is_empty() => {
                if logged.as_ref() != Some(&reason) {
                    log::warn!("the Tetragon event stream ended: {reason}. Incidents are lost until it is open again");
                    logged = Some(reason);
                }
                tokio::select! {
                    changed = updates.changed() => if changed.is_err() { return },
                    _ = tokio::time::sleep(RETRY) => {}
                }
            }
        }
    }
}

/// Read the events of the tracing policies called `names` until the stream ends. Returns why
/// it ended.
async fn consume(
    socket: &Path,
    host_root: &Path,
    names: &BTreeSet<String>,
    incidents: &IncidentSender,
    logged: &mut Option<String>,
) -> String {
    let mut client = match TetragonClient::connect(socket).await {
        Ok(client) => client,
        Err(status) => return status.message().to_owned(),
    };
    // Tetragon answers: the next failure is a new one.
    *logged = None;
    let mut stream = match client.events(names.iter().cloned().collect()).await {
        Ok(stream) => stream,
        Err(status) => return format!("GetEvents: {}", status.message()),
    };
    loop {
        match stream.message().await {
            Ok(Some(event)) => {
                if let Some(incident) = decode(event, host_root) {
                    incidents.send(incident);
                }
            }
            Ok(None) => return "Tetragon closed it".to_owned(),
            Err(status) => return format!("GetEvents: {}", status.message()),
        }
    }
}

fn process(process: Process) -> ProcessInfo {
    ProcessInfo {
        pid: process.pid.map(|pid| pid.value),
        uid: process.uid.map(|uid| uid.value),
        binary: process.binary,
    }
}

/// What the tracing policy did on the hit: `post`, `override` or `signal`. Kill is a signal.
fn action(action: KprobeAction) -> &'static str {
    match action {
        KprobeAction::Override => "override",
        KprobeAction::Sigkill | KprobeAction::Signal => "signal",
        _ => "post",
    }
}

/// The incident of one Tetragon event. None for an event that no tracing policy raised.
fn decode(response: GetEventsResponse, host_root: &Path) -> Option<Incident> {
    let detail = |fields: &[(&str, &str)]| -> BTreeMap<String, String> {
        fields
            .iter()
            .filter(|(_, value)| !value.is_empty())
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect()
    };
    // Tetragon in a container sees the host's files under its own root. Report the host's path.
    let host_path = |path: &str| -> String {
        match Path::new(path).strip_prefix(host_root) {
            Ok(rest) if !host_root.as_os_str().is_empty() => {
                Path::new("/").join(rest).display().to_string()
            }
            _ => path.to_owned(),
        }
    };
    let (did, name, source, parent, detail) = match response.event? {
        Event::ProcessKprobe(e) => {
            // An action taken on return, as an override can be, is in `return_action`.
            let did = match action(e.action()) {
                "post" => action(e.return_action()),
                did => did,
            };
            let detail = detail(&[("function", &e.function_name)]);
            (did, e.policy_name, e.process, e.parent, detail)
        }
        Event::ProcessUprobe(e) => {
            let detail = detail(&[("library", &host_path(&e.path)), ("symbol", &e.symbol)]);
            (action(e.action()), e.policy_name, e.process, e.parent, detail)
        }
        Event::ProcessTracepoint(e) => {
            let detail = detail(&[("subsystem", &e.subsys), ("event", &e.event)]);
            (action(e.action()), e.policy_name, e.process, e.parent, detail)
        }
        Event::ProcessLsm(e) => {
            let detail = detail(&[("function", &e.function_name)]);
            (action(e.action()), e.policy_name, e.process, e.parent, detail)
        }
        Event::ProcessUsdt(e) => {
            let detail = detail(&[
                ("library", &host_path(&e.path)),
                ("provider", &e.provider),
                ("probe", &e.name),
            ]);
            (action(e.action()), e.policy_name, e.process, e.parent, detail)
        }
    };
    if name.is_empty() {
        return None;
    }
    let time = response
        .time
        .and_then(|time| {
            let seconds = u64::try_from(time.seconds).ok()?;
            let nanos = u32::try_from(time.nanos).ok()?;
            UNIX_EPOCH.checked_add(Duration::new(seconds, nanos))
        })
        .unwrap_or_else(SystemTime::now);
    Some(Incident {
        instance: name,
        time,
        action: did.to_owned(),
        process: source.map(process),
        parent: parent.map(process),
        detail,
    })
}
