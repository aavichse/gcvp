//! Minimal VP Control client: one command per invocation.

use anyhow::{anyhow, bail, Context, Result};
use darust::grpc::api::{
    vp_control_client::VpControlClient, GetInfoRequest, GetPolicyStatusRequest,
    GetPolicyStatusResponse, GetStatusRequest, GetStatusResponse, Instance, SetPolicyRequest,
};
use std::env;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use tonic::transport::Channel;

const USAGE: &str = "usage: vp-cli [-s|--socket PATH] COMMAND\n\n\
Commands:\n  \
get-info            Check that the agent answers\n  \
set-policy FILE     Replace the agent's policy with the JSON policy in FILE\n  \
get-policy-status   Show every patch in the current policy, with its assignment\n  \
get-status          Show the health of every worker\n\n\
Default socket: storage/vp.grpc.sock under $WORK, then $GC_ROOT, then the current directory.";

enum Command {
    GetInfo,
    SetPolicy(PathBuf),
    GetPolicyStatus,
    GetStatus,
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

/// One block per worker: its health, then what it says about itself.
fn print_worker_status(status: &GetStatusResponse) {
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

async fn run(socket: PathBuf, command: Command) -> Result<()> {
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
    }
    Ok(())
}

fn main() -> Result<()> {
    let mut socket = None;
    let mut command = None;
    let mut args = env::args().skip(1);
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
        .block_on(run(socket.unwrap_or_else(default_socket), command))
}
