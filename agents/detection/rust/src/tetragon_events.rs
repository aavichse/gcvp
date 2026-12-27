//! One exact-name filtered stream per daemon. A new target snapshot replaces the stream.
use crate::incident::{Action, Enforcement, ProcessInfo, Reporter, Targets};
use crate::tetragon::{
    api::{get_events_response::Event, GetEventsResponse, KprobeAction, Process},
    TetragonClient,
};
use anyhow::Result;
use serde_json::json;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::sync::watch;

pub async fn run(socket: PathBuf, mut updates: watch::Receiver<Targets>, reporter: Reporter) {
    loop {
        let targets = updates.borrow_and_update().clone();
        tokio::select! {
            biased;
            changed = updates.changed() => if changed.is_err() { break; },
            result = consume(&socket, &targets, &reporter), if !targets.is_empty() => {
                log::warn!("VP event stream ended ({result:?}); events may be lost until reconnect");
                tokio::select! {
                    changed = updates.changed() => if changed.is_err() { break; },
                    _ = tokio::time::sleep(Duration::from_secs(2)) => {}
                }
            }
        }
    }
}

async fn consume(socket: &Path, targets: &Targets, reporter: &Reporter) -> Result<()> {
    let mut client = TetragonClient::connect(socket).await?;
    log::debug!("Requesting VP event stream for {} policies", targets.len());
    let mut stream = client.events(targets.keys().cloned().collect()).await?;
    log::info!("VP event stream subscribed to {} policies", targets.len());
    while let Some(response) = stream.message().await? {
        if let Some((handle, enforcement)) = decode(response) {
            if let Some(target) = targets.get(&handle) {
                if target.monitoring == matches!(enforcement.action, Action::Monitor) {
                    reporter.report(target, enforcement);
                }
            }
        }
    }
    Ok(())
}

fn process(p: Process) -> ProcessInfo {
    ProcessInfo {
        pid: p.pid.map(|v| v.value),
        uid: p.uid.map(|v| v.value),
        binary: p.binary,
    }
}

fn action(native: KprobeAction) -> Option<Action> {
    match native {
        KprobeAction::Sigkill => Some(Action::Kill),
        KprobeAction::Override => Some(Action::Override),
        KprobeAction::Signal => Some(Action::Signal),
        _ => None,
    }
}

fn decode(response: GetEventsResponse) -> Option<(String, Enforcement)> {
    let time = response.time?;
    let timestamp_unix_ms = u64::try_from(time.seconds)
        .ok()?
        .checked_mul(1000)?
        .checked_add(u64::try_from(time.nanos).ok()? / 1_000_000)?;
    let (handle, native, source, parent, mut info) = match response.event? {
        Event::ProcessKprobe(e) => {
            let native = if action(e.return_action()).is_some() && action(e.action()).is_none() {
                e.return_action()
            } else {
                e.action()
            };
            (
                e.policy_name,
                native,
                e.process,
                e.parent,
                json!({
                    "event_type": "process_kprobe", "function": e.function_name
                }),
            )
        }
        Event::ProcessUprobe(e) => {
            let native = e.action();
            (
                e.policy_name,
                native,
                e.process,
                e.parent,
                json!({
                    "event_type": "process_uprobe", "library": e.path, "symbol": e.symbol
                }),
            )
        }
    };
    let action = match native {
        KprobeAction::Post => Action::Monitor,
        _ => action(native)?,
    };
    info["policy_name"] = json!(handle);
    info["native_action"] = json!(native.as_str_name());
    if let Some(p) = &source {
        info["exec_id"] = json!(p.exec_id);
        if !p.docker.is_empty() {
            info["container_id"] = json!(p.docker);
        }
    }
    Some((
        handle,
        Enforcement {
            timestamp_unix_ms,
            action,
            process: source.map(process),
            parent: parent.map(process),
            extended_info: info,
        },
    ))
}
