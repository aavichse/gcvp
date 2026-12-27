//! VP diagnostics and policy submission.
mod control;
mod inventory;
mod terminal;
mod view;

use anyhow::{bail, Context, Result};
use api::vp_control_client::VpControlClient;
use darust::grpc::api;
use serde_json::Value;
use std::env;
use std::fs::File;
use std::io::{self, IsTerminal};
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::time::timeout;
use tonic::transport::{Channel, Endpoint};

// One RPC result. The renderer never needs a second tab to resolve a row.
enum Page {
    Policy(api::GetPolicyResponse),
    Packages(Vec<api::PackageStatus>),
    Patches(Vec<api::PackageStatus>),
    Instances(Vec<Value>),
    Incidents(Vec<Value>),
    Handlers(Vec<api::HandlerHealth>),
}

type Client = VpControlClient<Channel>;
fn connect(path: &Path) -> Result<(Client, Option<File>)> {
    // Installed build artifacts can exceed the Linux Unix socket pathname limit.
    let mut directory = None;
    let short;
    let path = if path.as_os_str().len() >= 108 {
        let dir = File::open(path.parent().context("missing socket directory")?)?;
        short = PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd()))
            .join(path.file_name().context("missing socket name")?);
        directory = Some(dir);
        &short
    } else {
        path
    };
    let address = format!("unix://{}", path.to_str().context("non-UTF-8 gRPC socket")?);
    let channel = Endpoint::from_shared(address)?.connect_lazy();
    Ok((
        Client::new(channel).max_decoding_message_size(16 * 1024 * 1024),
        directory,
    ))
}

async fn fetch(client: &mut Client, tab: usize) -> Result<Page> {
    Ok(match tab {
        0 => Page::Policy(
            client
                .get_policy(api::GetPolicyRequest {})
                .await?
                .into_inner(),
        ),
        1 => Page::Packages(
            client
                .list_packages(api::ListPackagesRequest {})
                .await?
                .into_inner()
                .packages,
        ),
        2 => Page::Patches(
            client
                .list_patches(api::ListPatchesRequest {})
                .await?
                .into_inner()
                .patches,
        ),
        3 | 5 => {
            let worker = (tab == 5).then(|| "ebpf".to_owned());
            let instances = client
                .list_instances(api::ListInstancesRequest { worker })
                .await?
                .into_inner()
                .instances;
            Page::Instances(
                instances
                    .into_iter()
                    .map(serde_json::to_value)
                    .collect::<Result<_, _>>()?,
            )
        }
        4 => Page::Incidents(
            client
                .list_incidents(api::ListIncidentsRequest {})
                .await?
                .into_inner()
                .incidents
                .into_iter()
                .map(serde_json::to_value)
                .collect::<Result<_, _>>()?,
        ),
        6 => Page::Handlers(
            client
                .list_handlers(api::ListHandlersRequest {})
                .await?
                .into_inner()
                .handlers,
        ),
        _ => bail!("unknown tab"),
    })
}

fn default_socket() -> Result<PathBuf> {
    for key in ["WORK", "GC_ROOT"] {
        if let Some(root) = env::var_os(key).filter(|v| !v.is_empty()) {
            return Ok(PathBuf::from(root).join("storage/vp.grpc.sock"));
        }
    }
    Ok(socket_for_executable(&env::current_exe()?))
}

fn socket_for_executable(exe: &Path) -> PathBuf {
    // Installed agents use <root>/sbin. The standalone daemon defaults to ./storage.
    let root = exe
        .parent()
        .filter(|dir| dir.ends_with("sbin"))
        .and_then(Path::parent)
        .unwrap_or_else(|| Path::new("."));
    root.join("storage/vp.grpc.sock")
}

enum Job {
    Refresh(usize, u64),
    Load,
    Apply(control::VpPolicy),
}

enum Update {
    Page(usize, u64, Result<Page>),
    Preview(Result<control::VpPolicy>),
    Applied(Result<()>),
}

fn main() -> Result<()> {
    let mut args = env::args_os().skip(1);
    let mut socket = None;
    let mut policy = PathBuf::from("policy.json");
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("-h" | "--help") => {
                println!("vp-cli [--socket PATH] [--policy FILE]\n\nDefault socket: $WORK/storage/vp.grpc.sock, then $GC_ROOT/storage/vp.grpc.sock, then ./storage/vp.grpc.sock (installed sbin uses its parent).\n1-7 or Tab: views   Up/Down: select   Enter: details   r: refresh   q: quit\n1: p previews policy.json (or --policy FILE), y sends via gRPC\n6: eBPF inventory by patch   i: open inventory for the selected patch\n7: handler health");
                return Ok(());
            }
            Some("--socket") => {
                socket = Some(PathBuf::from(
                    args.next().context("--socket requires a path")?,
                ))
            }
            Some("--policy") => {
                policy = PathBuf::from(args.next().context("--policy requires a file")?)
            }
            _ => bail!("usage: vp-cli [--socket PATH] [--policy FILE]"),
        }
    }
    let path = match socket {
        Some(path) => path,
        None => default_socket()?,
    };

    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        bail!("vpcli needs an interactive terminal");
    }

    // Keep the keyboard responsive while the agent is busy or unavailable.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let (refresh, mut requests) = tokio::sync::mpsc::unbounded_channel();
    let (results, updates) = std::sync::mpsc::channel();
    let mut app = view::App::new(path.display().to_string());
    app.policy_file = policy.display().to_string();
    // Keep the directory descriptor alive for reconnects through /proc/self/fd.
    let (mut client, directory) = {
        let _guard = runtime.enter();
        connect(&path)?
    };
    std::thread::spawn(move || {
        let _directory = directory;
        let deadline = Duration::from_secs(5);
        runtime.block_on(async {
            let mut next = requests.recv().await;
            while let Some(job) = next {
                let result = match job {
                    Job::Refresh(tab, generation) => {
                        // A new tab or policy operation supersedes a slow read.
                        tokio::select! {
                            job = requests.recv() => {
                                next = job;
                                continue;
                            }
                            result = timeout(deadline, fetch(&mut client,tab)) => {
                                Update::Page(tab,generation,result.context("gRPC timeout").and_then(|page|page))
                            }
                        }
                    }
                    Job::Load => Update::Preview(control::load(&policy)
                        .with_context(|| format!("Cannot load {}", policy.display()))),
                    Job::Apply(draft) => Update::Applied(
                        timeout(deadline,client.apply_policy(draft)).await
                            .context("Apply timed out. Check policy before retrying")
                            .and_then(|response| response.map(|_|()).map_err(Into::into))
                    ),
                };
                if results.send(result).is_err(){break;}
                next=requests.recv().await;
            }
        });
    });
    terminal::run(&mut app, refresh, updates)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn socket_defaults_match_standalone_and_installed_layouts() {
        assert_eq!(
            socket_for_executable(Path::new("/repo/agents/detection/vp-cli")),
            Path::new("./storage/vp.grpc.sock")
        );
        assert_eq!(
            socket_for_executable(Path::new("/opt/agent/sbin/vpcli")),
            Path::new("/opt/agent/storage/vp.grpc.sock")
        );
    }

    #[test]
    fn handler_view_shows_registration_errors_and_check_time() {
        let mut app = view::App::new("vp.grpc.sock".into());
        app.key(b'7');
        app.set_page(
            6,
            Ok(Page::Handlers(vec![api::HandlerHealth {
                worker: "tetragon".into(),
                status: "init_failed".into(),
                checked_at_unix: 3661,
                error: Some("socket unavailable".into()),
            }])),
        );
        let screen = app.render(100, 20);
        for value in [
            "Handlers",
            "tetragon",
            "init_failed",
            "01:01:01",
            "socket unavailable",
        ] {
            assert!(screen.contains(value), "{screen}");
        }
    }

    #[test]
    fn views_distinguish_desired_and_observed_state() {
        let mut app = view::App::new("vp.grpc.sock".into());
        app.set_page(
            0,
            Ok(Page::Policy(api::GetPolicyResponse {
                policy: Some(api::VpPolicy {
                    packages: vec!["A".into(), "A".into(), "B".into(), "C".into()],
                    modes: [("A".to_string(), api::Mode::Enforce as i32)].into(),
                }),
                resolution: [
                    ("A".into(), "resolved".into()),
                    ("B".into(), "failed".into()),
                ]
                .into(),
            })),
        );
        let packages: Vec<api::PackageStatus>=serde_json::from_value(json!([
                {"package_id":"A","patch_id":"A-demo","instance_id":"v2","version":"2","variant":"demo","worker":"tetragon"},
                {"package_id":"B","error":"bad manifest\u{1b}[2J"}
            ])).unwrap();
        app.set_page(2, Ok(Page::Patches(vec![packages[0].clone()])));
        app.set_page(1, Ok(Page::Packages(packages)));
        app.set_page(3,Ok(Page::Instances(vec![
                json!({"selection":"other","package_id":"A","patch_id":"A-demo","instance_id":"v1","report":{"status":"monitoring"}}),
                json!({"selection":"selected","package_id":"A","patch_id":"A-demo","instance_id":"v2","report":{"status":"enabled","worker_internal_id":"42"}}),
                json!({"selection":"unresolved","package_id":"B","patch_id":"B-demo","instance_id":"old","report":null}),
                json!({"selection":"withdrawn","package_id":"D","patch_id":"D-demo","instance_id":"waiting","removal_error":"offline","report":null})
            ])));
        let policy = app.render(100, 24);
        assert_eq!(policy.matches("resolved").count(), 2);
        assert!(policy.contains("pending"));
        assert!(policy.contains("enforce") && policy.contains("default"));
        app.key(b'2');
        assert!(app.render(100, 24).contains("bad manifest?[2J"));
        app.key(b'3');
        let patches = app.render(100, 24);
        assert!(patches.contains("A-demo") && patches.contains("v2") && !patches.contains("v1"));
        app.key(b'4');
        let instances = app.render(100, 24);
        for s in [
            "A-demo",
            "v1",
            "v2",
            "other",
            "selected",
            "unresolved",
            "withdrawn",
            "monitoring",
            "enabled",
            "pending",
        ] {
            assert!(instances.contains(s));
        }
        app.key(b'j');
        app.key(b'\r');
        app.set_page(3, Err(anyhow::anyhow!("disconnected")));
        let detail = app.render(100, 24);
        assert!(detail.contains("STALE") && detail.contains("worker_internal_id"));
        app.set_page(3, Ok(Page::Instances(vec![])));
        assert!(app.render(100, 24).contains("No tracked instances"));
        assert!(app.render(0, 0).contains("resize"));
    }

    #[test]
    fn fifth_tab_shows_the_incident_payload_even_after_withdrawal() {
        let mut app = view::App::new("vp.grpc.sock".into());
        app.set_page(0, Ok(Page::Policy(Default::default())));
        app.set_page(5, Ok(Page::Instances(vec![])));
        app.set_page(6, Ok(Page::Handlers(vec![])));
        app.set_page(
            4,
            Ok(Page::Incidents(vec![json!({"event":"vp-incident","data":{
                "incident_id":"event1", "instance_id":"instance1", "patch_id":"A-demo",
                "timestamp_unix_ms":123456, "action":"kill", "process":{"pid":23,"binary":"iconv"}
            }})])),
        );
        app.key(b'5');
        let rows = app.render(110, 24);
        for field in ["00:02:03", "kill", "A-demo", "instance1", "23", "iconv"] {
            assert!(rows.contains(field));
        }
        app.key(b'\r');
        assert!(app.render(110, 24).contains("vp-incident"));
        app.key(b'\t');
        assert!(app.render(110, 24).contains("No eBPF patches"));
        app.key(b'\t');
        assert!(app.render(110, 24).contains("No handlers reported"));
        app.key(b'\t');
        assert!(app.render(110, 24).contains("No assigned packages"));
    }

    #[test]
    fn ebpf_inventory_groups_revisions_by_patch() {
        let mut app = view::App::new("vp.grpc.sock".into());
        app.set_page(
            2,
            Ok(Page::Patches(
                serde_json::from_value(json!([
                    {"package_id":"A","patch_id":"A-native","instance_id":"current","worker":"ebpf"}
                ]))
                .unwrap(),
            )),
        );
        app.set_page(5,Ok(Page::Instances(vec![
                json!({"package_id":"A","patch_id":"A-native","selection":"other","instance_id":"retained","worker":"ebpf",
                       "removal_error":"cleanup pending", "report":{"status":"enabled","extended_info":{"deployments":[]}}}),
                json!({"package_id":"A","patch_id":"A-native","selection":"selected","instance_id":"current","worker":"ebpf",
                       "version":"1.2.0","mode":"monitor","report":{"status":"monitoring","extended_info":{"deployments":[
                           {"layout":[],"programs":[{"name":"observe_header","id":142,"type":"Kprobe"}],
                            "attachments":[{"link_id":351,"program_id":142,"hook":{"type":"uprobe","library":"libz.so.1","symbol":"inflateGetHeader"},
                                            "device_inode":[2049,184521], "file_offset":67616}],
                            "maps":[{"id":87,"name":"would_block","type":"PercpuArray","max_entries":1}],
                            "tail_calls":[{"map":"stages","map_id":88,"index":0,"program":"count_call","program_id":143}],
                            "counters":{"would_block":0},"counter_errors":{"hits":"read failed\u{1b}[2J"}},
                           {"layout":[4,16],"counters":{"would_block":28}}
                       ]}}}),
                json!({"package_id":"B","patch_id":"B-native","instance_id":"pending","worker":"ebpf","report":null}),
                json!({"package_id":"C","patch_id":"C-tetragon","instance_id":"external","worker":"tetragon","report":null}),
            ])));

        app.key(b'6');
        let list = app.render(110, 24);
        assert_eq!(list.matches("A-native").count(), 1);
        let patch_row = list.lines().find(|line| line.contains("A-native")).unwrap();
        let counts: Vec<_> = patch_row
            .split_once("A-native")
            .unwrap()
            .1
            .split_whitespace()
            .take(2)
            .collect();
        assert_eq!(counts, ["2", "2"]);
        assert!(patch_row.contains("mixed"));
        assert!(list.contains("B-native") && !list.contains("C-tetragon"));
        app.key(b'j');
        app.key(b'\r');
        assert!(app.render(110, 24).contains("Inventory unavailable"));

        app.key(b'3');
        app.key(b'i');
        let detail = app.render(110, 24);
        for text in [
            "A-native",
            "current  [selected]",
            "Mode monitor",
            "Layout default",
            "Program #142",
            "Link #351",
            "uprobe libz.so.1:inflateGetHeader",
            "File offset 0x10820",
            "Device 2049  Inode 184521",
            "Map #87",
            "stages[0]",
            "would_block  0",
            "Counter error hits  read failed?[2J",
        ] {
            assert!(detail.contains(text), "missing {text} in {detail}");
        }
        assert!(!detail.contains("B-native"));
        for _ in 0..24 {
            app.key(b'j');
        }
        let scrolled = app.render(110, 24);
        for text in [
            "Layout [4,16]",
            "would_block  28",
            "retained  [other]",
            "cleanup pending",
            "No deployments reported",
        ] {
            assert!(scrolled.contains(text), "missing {text} in {scrolled}");
        }
    }

    #[test]
    fn discard_old_responses_after_navigation() {
        let mut app = view::App::new("vp.grpc.sock".into());
        app.key(b'2');
        app.key(b'1');
        app.receive(Update::Page(0, 0, Err(anyhow::anyhow!("obsolete"))));
        assert!(!app.render(100, 24).contains("obsolete"));
    }
}
