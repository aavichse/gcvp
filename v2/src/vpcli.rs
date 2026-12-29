//! Minimal VP Control client: one command per invocation.

use anyhow::{anyhow, bail, Context, Result};
use darust::grpc::api::{
    vp_control_client::VpControlClient, GetIncidentsRequest, GetIncidentsResponse, GetInfoRequest,
    GetPolicyStatusRequest, GetPolicyStatusResponse, GetReportRequest, GetReportResponse,
    GetStatusRequest, GetStatusResponse, HostStatus, Incident, Instance, ProcessInfo, SetPolicyRequest,
};
use std::collections::BTreeMap;
use std::env;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use tonic::transport::Channel;

const USAGE: &str = "usage: vp-cli [-s|--socket PATH] COMMAND\n\n\
Commands:\n  \
get-info            Check that the agent answers\n  \
set-policy FILE     Replace the agent's policy with the JSON policy in FILE\n  \
get-policy-status   Show every patch in the current policy, with its assignment\n  \
get-status          Show the host and the health of every worker\n  \
get-report [PATCH]  Show what each patch's instances did: counters and recent incidents.\n                      \
PATCH is a patch ID, <package>/<patch>; without it, every patch\n  \
get-incidents [PATCH] [--after N] [--follow]\n                      \
Show the incidents the agent keeps, oldest first, of every patch or\n                      \
of PATCH. --after N: only those after sequence N. --follow: then\n                      \
show every new incident as it happens, until interrupted\n\n\
Default socket: storage/vp.grpc.sock under $WORK, then $GC_ROOT, then the current directory.";

enum Command {
    GetInfo,
    SetPolicy(PathBuf),
    GetPolicyStatus,
    GetStatus,
    GetReport(Option<String>),
    GetIncidents(Option<String>),
}

/// How `get-incidents` reads.
#[derive(Default)]
struct IncidentOptions {
    /// Only the incidents after this sequence.
    after: Option<u64>,
    /// Keep showing new incidents as they happen.
    follow: bool,
}

/// `unix`, in seconds since the Unix epoch, as a UTC date and time.
fn utc(unix: u64) -> String {
    let (days, second) = ((unix / 86400) as i64, unix % 86400);
    // Days since 1970-01-01 to a date of the Gregorian calendar, in 400-year eras that
    // start on 1 March.
    let shifted = days + 719_468;
    let era = shifted.div_euclid(146_097);
    let day_of_era = shifted.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted_month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted_month + 2) / 5 + 1;
    let month = if shifted_month < 10 { shifted_month + 3 } else { shifted_month - 9 };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02}Z",
        second / 3600,
        second % 3600 / 60,
        second % 60
    )
}

/// `hits` first and always; the other counters when they are not zero.
fn counters(counters: &BTreeMap<String, u64>) -> String {
    let hits = counters.get("hits").copied().unwrap_or(0);
    let mut text = format!("hits {hits}");
    for (name, value) in counters {
        if name != "hits" && *value != 0 {
            text += &format!(", {name} {value}");
        }
    }
    text
}

fn process(process: &ProcessInfo) -> String {
    let id = |label: &str, value: Option<u32>| value.map(|value| format!("{label} {value}"));
    let ids: Vec<String> = [id("pid", process.pid), id("uid", process.uid)]
        .into_iter()
        .flatten()
        .collect();
    match ids.is_empty() {
        true => process.binary.clone(),
        false => format!("{} ({})", process.binary, ids.join(", ")),
    }
}

/// One block per patch: its counters per mode, its instance records, then its incidents.
fn report_text(report: &GetReportResponse) -> String {
    let mut lines: Vec<String> = Vec::new();
    if report.patches.is_empty() {
        lines.push("no patch is in the current policy".into());
    }
    for (index, patch) in report.patches.iter().enumerate() {
        if index > 0 {
            lines.push(String::new());
        }
        lines.push(format!("{}/{}", patch.package, patch.patch));
        if patch.instances.is_empty() {
            lines.push("  no instance took effect yet".into());
            continue;
        }
        for total in &patch.totals {
            lines.push(format!("  {}: {}", total.mode, counters(&total.counters)));
        }
        lines.push("  instances:".into());
        for record in &patch.instances {
            let Some(instance) = &record.instance else {
                continue;
            };
            let until = record.until_unix.map_or("now".to_owned(), utc);
            lines.push(format!("    {}", instance.name));
            lines.push(format!(
                "      {}, variant {}, package version {}",
                instance.mode, instance.variant, instance.package_version
            ));
            lines.push(format!("      {} to {until}", utc(record.since_unix)));
            lines.push(format!("      {}", counters(&record.counters)));
        }
        if patch.incidents.is_empty() {
            continue;
        }
        lines.push("  incidents, newest first:".into());
        for incident in &patch.incidents {
            incident_lines(&mut lines, "    ", "", incident);
        }
    }
    lines.join("\n")
}

/// The lines of one incident: when, in which mode, what the instance did and to whom; then
/// where it was hit and the parent process. `prefix` starts the first line, and the others
/// are indented past it. `subject` comes between the time and the mode.
fn incident_lines(lines: &mut Vec<String>, prefix: &str, subject: &str, incident: &Incident) {
    let indent = " ".repeat(prefix.chars().count());
    let mode = incident.instance.as_ref().map_or("", |i| i.mode.as_str());
    let by = incident.process.as_ref().map_or("unknown process".to_owned(), process);
    let detail: Vec<String> = incident
        .detail
        .iter()
        .map(|(name, value)| format!("{name} {value}"))
        .collect();
    let millis = incident.time_unix_ms % 1000;
    let time = utc(incident.time_unix_ms / 1000).replace('Z', &format!(".{millis:03}Z"));
    lines.push(format!("{prefix}{time}  {subject}{mode}  {}  {by}", incident.action));
    if !detail.is_empty() {
        lines.push(format!("{indent}  {}", detail.join(", ")));
    }
    if let Some(parent) = &incident.parent {
        lines.push(format!("{indent}  parent {}", process(parent)));
    }
}

/// One reading of the incident ring: what was lost before it, then each incident under its
/// sequence and patch ID.
fn incidents_text(batch: &GetIncidentsResponse) -> String {
    let mut lines: Vec<String> = Vec::new();
    if batch.lost > 0 {
        lines.push(format!(
            "{} incident(s) before these are no longer kept",
            batch.lost
        ));
    }
    for incident in &batch.incidents {
        let subject = format!("{}/{}  ", incident.package, incident.patch);
        incident_lines(&mut lines, &format!("#{}  ", incident.sequence), &subject, incident);
    }
    lines.join("\n")
}

/// How long ago `unix` was, in the largest two units.
fn ago(unix: u64) -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since_epoch| since_epoch.as_secs());
    let seconds = now.saturating_sub(unix);
    match seconds {
        0..=59 => format!("{seconds}s ago"),
        60..=3599 => format!("{}m {}s ago", seconds / 60, seconds % 60),
        _ => format!("{}h {}m ago", seconds / 3600, seconds % 3600 / 60),
    }
}

/// The host as the agent last read it: what the host facts of a variant are compared with.
fn print_host(host: &HostStatus) {
    if let Some(error) = &host.error {
        println!("host: cannot be read: {error}");
        return;
    }
    println!("host: kernel {}, {}", host.kernel, host.arch);
    if let Some((id, like)) = host.distro.split_first() {
        let like = match like {
            [] => String::new(),
            like => format!(" (like {})", like.join(", ")),
        };
        println!("  distro:      {id}{like}");
    }
    if let Some(version) = &host.distro_version {
        println!("  version:     {version}");
    }
}

/// The host, then one block per worker: its health, then what it says about itself.
fn print_worker_status(status: &GetStatusResponse) {
    if let Some(host) = &status.host {
        print_host(host);
    }
    if status.workers.is_empty() {
        println!("no worker is registered");
    }
    for worker in &status.workers {
        let since = worker.since_unix.map_or(String::new(), |t| format!(" since {}", ago(t)));
        let checked = worker
            .checked_unix
            .map_or(String::new(), |t| format!(" (checked {})", ago(t)));
        println!("{}: {}{since}{checked}", worker.worker, worker.health);
        if let Some(reason) = &worker.reason {
            println!("  reason:      {reason}");
        }
        if let Some(description) = &worker.description {
            println!("  description: {description}");
        }
        if let Some(instances) = worker.instances {
            println!("  instances:   {instances}");
        }
        // Incidents that found the incident channel full. Not shown while there are none.
        if worker.incidents_dropped > 0 {
            println!("  dropped:     {} incident(s)", worker.incidents_dropped);
        }
    }
}

fn describe(i: &Instance) -> String {
    format!(
        "{}\n               variant {}, {}, package version {}, worker {}\n               {}",
        i.name, i.variant, i.mode, i.package_version, i.worker, i.file
    )
}

/// One block per patch: what the policy requested, then its assignment.
fn print_status(status: &GetPolicyStatusResponse) {
    match status.revision {
        Some(revision) => println!("policy revision {revision}: {} patch(es)", status.patches.len()),
        None => println!("no policy is set"),
    }
    for patch in &status.patches {
        let version = patch.package_version.as_deref().unwrap_or("unknown");
        println!("\n{}/{}  (package version {version})", patch.package, patch.patch);
        let Some(assignment) = &patch.assignment else {
            continue;
        };
        let variant = match &assignment.variant {
            Some(name) => format!("variant {name} named by the policy"),
            None => "variant selected by the agent".to_owned(),
        };
        println!("  requested:   {}, {variant}", assignment.mode);
        println!("  phase:       {} (reason {})", assignment.phase, assignment.reason);
        if let Some(error) = &assignment.error {
            println!("  error:       {error}");
        }
        // An instance that does not exist is left out.
        if let Some(active) = &assignment.active {
            println!("  active:      {}", describe(active));
        }
        if let Some(candidate) = &assignment.candidate {
            println!("  candidate:   {}", describe(candidate));
        }
    }
    if !status.retiring.is_empty() {
        println!("\nawaiting removal:");
        for instance in &status.retiring {
            println!("  {} (worker {})", instance.name, instance.worker);
        }
    }
}

/// Same default storage as the agent (see main.c).
fn default_socket() -> PathBuf {
    let root = ["WORK", "GC_ROOT"]
        .into_iter()
        .filter_map(env::var_os)
        .find(|value| !value.is_empty())
        .unwrap_or_else(|| ".".into());
    PathBuf::from(root)
        .join("storage")
        .join(darust::vp::GRPC_SOCKET)
}

async fn connect(socket: &Path) -> Result<VpControlClient<Channel>> {
    // tonic resolves a relative unix:// path against the filesystem root.
    let socket = std::path::absolute(socket)?;
    let address = format!(
        "unix://{}",
        socket.to_str().context("non-UTF-8 socket path")?
    );
    VpControlClient::connect(address)
        .await
        .with_context(|| format!("connect to {}", socket.display()))
}

async fn run(socket: PathBuf, command: Command, options: IncidentOptions) -> Result<()> {
    match command {
        Command::GetInfo => {
            let reply = connect(&socket)
                .await?
                .get_info(GetInfoRequest {})
                .await?
                .into_inner();
            println!("ok: {}", reply.ok);
        }
        Command::SetPolicy(file) => {
            // Read the file before connecting, so a bad path never reaches the agent.
            let policy_json = std::fs::read_to_string(&file)
                .with_context(|| format!("read {}", file.display()))?;
            connect(&socket)
                .await?
                .set_policy(SetPolicyRequest { policy_json })
                .await
                // The agent's message says what is wrong with the policy.
                .map_err(|status| anyhow!("policy rejected: {}", status.message()))?;
            println!("policy accepted");
        }
        Command::GetPolicyStatus => {
            let status = connect(&socket)
                .await?
                .get_policy_status(GetPolicyStatusRequest {})
                .await
                .map_err(|status| anyhow!("{}", status.message()))?
                .into_inner();
            print_status(&status);
        }
        Command::GetStatus => {
            let status = connect(&socket)
                .await?
                .get_status(GetStatusRequest {})
                .await
                .map_err(|status| anyhow!("{}", status.message()))?
                .into_inner();
            print_worker_status(&status);
        }
        Command::GetReport(patch) => {
            let report = connect(&socket)
                .await?
                .get_report(GetReportRequest { patch })
                .await
                .map_err(|status| anyhow!("{}", status.message()))?
                .into_inner();
            println!("{}", report_text(&report));
        }
        Command::GetIncidents(patch) => {
            let mut client = connect(&socket).await?;
            // No run: the sequence is one of the agent's current run.
            let mut request = GetIncidentsRequest {
                run: None,
                after: options.after,
                patch,
            };
            let show = |batch: &GetIncidentsResponse| {
                let text = incidents_text(batch);
                if !text.is_empty() {
                    println!("{text}");
                }
            };
            if options.follow {
                let mut batches = client
                    .watch_incidents(request)
                    .await
                    .map_err(|status| anyhow!("{}", status.message()))?
                    .into_inner();
                // Until interrupted, or until the agent stops.
                while let Some(batch) = batches
                    .message()
                    .await
                    .map_err(|status| anyhow!("{}", status.message()))?
                {
                    show(&batch);
                }
                return Ok(());
            }
            // A reading returns a limited number of incidents: read until there are no more.
            let mut shown = 0;
            loop {
                let batch = client
                    .get_incidents(request.clone())
                    .await
                    .map_err(|status| anyhow!("{}", status.message()))?
                    .into_inner();
                show(&batch);
                shown += batch.incidents.len();
                let caught_up = request.after == Some(batch.next);
                request.run = Some(batch.run);
                request.after = Some(batch.next);
                if batch.incidents.is_empty() || caught_up {
                    println!("{shown} incident(s), up to sequence {}", batch.next);
                    break;
                }
            }
        }
    }
    Ok(())
}

fn main() -> Result<()> {
    let mut socket = None;
    let mut command = None;
    let mut options = IncidentOptions::default();
    let mut args = env::args().skip(1).peekable();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                println!("{USAGE}");
                return Ok(());
            }
            "-s" | "--socket" => {
                socket = Some(PathBuf::from(
                    args.next().context("--socket requires a path")?,
                ));
            }
            "get-info" if command.is_none() => command = Some(Command::GetInfo),
            "get-policy-status" if command.is_none() => command = Some(Command::GetPolicyStatus),
            "get-status" if command.is_none() => command = Some(Command::GetStatus),
            "get-incidents" if command.is_none() => {
                let patch = args.next_if(|next| !next.starts_with('-'));
                command = Some(Command::GetIncidents(patch));
            }
            "--after" => {
                let sequence = args.next().context("--after requires a sequence")?;
                options.after = Some(sequence.parse().context("--after requires a number")?);
            }
            "--follow" => options.follow = true,
            "get-report" if command.is_none() => {
                // The patch ID is optional. An option is not one.
                let patch = args.next_if(|next| !next.starts_with('-'));
                command = Some(Command::GetReport(patch));
            }
            "set-policy" if command.is_none() => {
                command = Some(Command::SetPolicy(PathBuf::from(
                    args.next().context("set-policy requires a file")?,
                )));
            }
            _ => bail!("{USAGE}"),
        }
    }
    let Some(command) = command else {
        bail!("{USAGE}");
    };
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(run(socket.unwrap_or_else(default_socket), command, options))
}

#[cfg(test)]
mod tests {
    use super::{incidents_text, report_text, utc};
    use darust::grpc::api::{
        GetIncidentsResponse, GetReportResponse, Incident, InstanceRecord, InstanceSnapshot,
        ModeCounters, PatchReport, ProcessInfo,
    };
    use std::collections::BTreeMap;

    #[test]
    fn a_unix_time_is_shown_as_a_utc_date_and_time() {
        for (unix, expected) in [
            (0, "1970-01-01 00:00:00Z"),
            (951_782_400, "2000-02-29 00:00:00Z"),
            (1_709_251_199, "2024-02-29 23:59:59Z"),
            (1_709_251_200, "2024-03-01 00:00:00Z"),
            (1_830_160_060, "2027-12-30 09:47:40Z"),
            (4_102_444_799, "2099-12-31 23:59:59Z"),
        ] {
            assert_eq!(utc(unix), expected);
        }
    }

    #[test]
    fn a_report_shows_counters_per_mode_then_instances_then_incidents() {
        let counted = |counters: &[(&str, u64)]| -> BTreeMap<String, u64> {
            counters.iter().map(|(name, value)| ((*name).to_owned(), *value)).collect()
        };
        let snapshot = |digest: &str, mode: &str| {
            Some(InstanceSnapshot {
                name: format!("vp-cve-2024-2961-block-gconv-module-{digest}"),
                package_version: "2.0.0".into(),
                variant: "override".into(),
                mode: mode.into(),
            })
        };
        let process = |pid: u32, binary: &str| {
            Some(ProcessInfo {
                pid: Some(pid),
                uid: Some(1000),
                binary: binary.into(),
            })
        };
        // 2026-12-29 10:00:00 UTC.
        let start = 1_798_538_400;
        let incident = Incident {
            time_unix_ms: (start + 460) * 1000 + 25,
            instance: snapshot("9d04e1a6c5f8", "enforce"),
            action: "override".into(),
            process: process(4377, "/usr/bin/iconv"),
            parent: process(4301, "/bin/bash"),
            detail: BTreeMap::from([
                ("library".to_owned(), "/usr/lib/gconv/ISO-2022-CN-EXT.so".to_owned()),
                ("symbol".to_owned(), "gconv".to_owned()),
            ]),
            run: start * 1000,
            sequence: 42,
            package: "CVE-2024-2961".into(),
            patch: "block-gconv-module".into(),
            worker: "tetragon".into(),
        };
        let report = GetReportResponse {
            patches: vec![
                PatchReport {
                    package: "CVE-2024-2961".into(),
                    patch: "block-gconv-module".into(),
                    totals: vec![
                        ModeCounters {
                            mode: "monitor".into(),
                            counters: counted(&[("binaries", 2), ("hits", 214), ("override", 0)]),
                        },
                        ModeCounters {
                            mode: "enforce".into(),
                            counters: counted(&[("binaries", 1), ("hits", 3), ("override", 3)]),
                        },
                    ],
                    instances: vec![
                        InstanceRecord {
                            instance: snapshot("3fa91c0e7b42", "monitor"),
                            since_unix: start,
                            until_unix: Some(start + 300),
                            counters: counted(&[("binaries", 2), ("hits", 214), ("override", 0)]),
                        },
                        InstanceRecord {
                            instance: snapshot("9d04e1a6c5f8", "enforce"),
                            since_unix: start + 300,
                            until_unix: None,
                            counters: counted(&[("binaries", 1), ("hits", 3), ("override", 3)]),
                        },
                    ],
                    incidents: vec![incident.clone()],
                },
                PatchReport {
                    package: "CVE-2024-0582".into(),
                    patch: "block-pbuf-ring".into(),
                    ..Default::default()
                },
            ],
        };
        let expected = "\
CVE-2024-2961/block-gconv-module
  monitor: hits 214, binaries 2
  enforce: hits 3, binaries 1, override 3
  instances:
    vp-cve-2024-2961-block-gconv-module-3fa91c0e7b42
      monitor, variant override, package version 2.0.0
      2026-12-29 10:00:00Z to 2026-12-29 10:05:00Z
      hits 214, binaries 2
    vp-cve-2024-2961-block-gconv-module-9d04e1a6c5f8
      enforce, variant override, package version 2.0.0
      2026-12-29 10:05:00Z to now
      hits 3, binaries 1, override 3
  incidents, newest first:
    2026-12-29 10:07:40.025Z  enforce  override  /usr/bin/iconv (pid 4377, uid 1000)
      library /usr/lib/gconv/ISO-2022-CN-EXT.so, symbol gconv
      parent /bin/bash (pid 4301, uid 1000)

CVE-2024-0582/block-pbuf-ring
  no instance took effect yet";
        assert_eq!(report_text(&report), expected);
        assert_eq!(
            report_text(&GetReportResponse::default()),
            "no patch is in the current policy"
        );

        // The same incident read from the ring: under its sequence and patch ID, after what
        // was lost.
        let batch = GetIncidentsResponse {
            run: start * 1000,
            incidents: vec![
                incident.clone(),
                Incident {
                    sequence: 43,
                    parent: None,
                    detail: BTreeMap::new(),
                    process: None,
                    ..incident
                },
            ],
            lost: 7,
            next: 43,
        };
        let expected = "\
7 incident(s) before these are no longer kept
#42  2026-12-29 10:07:40.025Z  CVE-2024-2961/block-gconv-module  enforce  override  /usr/bin/iconv (pid 4377, uid 1000)
       library /usr/lib/gconv/ISO-2022-CN-EXT.so, symbol gconv
       parent /bin/bash (pid 4301, uid 1000)
#43  2026-12-29 10:07:40.025Z  CVE-2024-2961/block-gconv-module  enforce  override  unknown process";
        assert_eq!(incidents_text(&batch), expected);
        assert_eq!(incidents_text(&GetIncidentsResponse::default()), "");
    }
}
