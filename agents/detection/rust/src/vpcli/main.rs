//! Read-only monitor for the detection agent's VP diagnostics socket.
mod inventory;
mod terminal;
mod view;

use anyhow::{bail, Context, Result};
use serde::Deserialize;
use serde_json::Value;
use std::env;
use std::fs::File;
use std::io::{self, IsTerminal};
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::time::timeout;

#[derive(Deserialize)]
struct Policy {
    packages: Vec<String>,
    #[serde(default)]
    modes: std::collections::HashMap<String, String>,
}

#[derive(Deserialize, serde::Serialize)]
struct Package {
    package_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    patch_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    instance_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    #[serde(flatten)]
    fields: serde_json::Map<String, Value>,
}

struct Snapshot {
    policy: Policy,
    packages: Vec<Package>,
    instances: Vec<Value>,
    incidents: Vec<Value>,
}

async fn request(path: &Path, command: &str) -> Result<Value> {
    let mut stream = UnixStream::connect(path).await?;
    stream
        .write_all(format!("dump {command}\n").as_bytes())
        .await?;
    let mut line = Vec::new();
    BufReader::new(stream.take(16 * 1024 * 1024))
        .read_until(b'\n', &mut line)
        .await?;
    if line.last() != Some(&b'\n') {
        bail!("incomplete reply or reply over 16 MiB");
    }
    let mut reply: Value = serde_json::from_slice(&line)?;
    if let Some(error) = reply["error"].as_str() {
        bail!("{error}");
    }
    reply
        .get_mut(command)
        .map(Value::take)
        .context("missing response field")
}

async fn snapshot(path: &Path) -> Result<Snapshot> {
    // Installed build artifacts can exceed the Linux Unix socket pathname limit.
    let directory;
    let short;
    let path = if path.as_os_str().len() >= 108 {
        directory = File::open(path.parent().context("missing socket directory")?)?;
        short = PathBuf::from(format!("/proc/self/fd/{}", directory.as_raw_fd()))
            .join(path.file_name().context("missing socket name")?);
        &short
    } else {
        path
    };
    let (policy, packages, patches, incidents) = tokio::try_join!(
        request(path, "policy"),
        request(path, "packages"),
        request(path, "patches"),
        request(path, "incidents")
    )?;
    let instances: Vec<Value> = serde_json::from_value(patches)?;
    for item in &instances {
        if !["package_id", "patch_id", "instance_id"]
            .iter()
            .all(|key| item[*key].is_string())
        {
            bail!("invalid patch instance");
        }
    }
    Ok(Snapshot {
        policy: serde_json::from_value(policy)?,
        packages: serde_json::from_value(packages)?,
        instances,
        incidents: serde_json::from_value(incidents)?,
    })
}

fn default_socket() -> Result<PathBuf> {
    for key in ["WORK", "GC_ROOT"] {
        if let Some(root) = env::var_os(key).filter(|v| !v.is_empty()) {
            return Ok(PathBuf::from(root).join("storage/vp.sock"));
        }
    }
    let exe = env::current_exe()?;
    Ok(exe
        .parent()
        .and_then(Path::parent)
        .context("missing agent root")?
        .join("storage/vp.sock"))
}

fn main() -> Result<()> {
    let mut args = env::args_os().skip(1);
    let path = match args.next().as_deref().and_then(|s| s.to_str()) {
        Some("-h" | "--help") => {
            println!("vpcli [--socket PATH]\n\nRead-only virtual patch monitor. Default: WORK, GC_ROOT, or parent of sbin, then storage/vp.sock.\n1-6 or Tab: views   Up/Down: select   Enter: details   r: refresh   q: quit\n6: eBPF inventory by patch   i: open inventory for the selected patch");
            return Ok(());
        }
        Some("--socket") => PathBuf::from(args.next().context("--socket requires a path")?),
        None => default_socket()?,
        _ => bail!("usage: vpcli [--socket PATH]"),
    };
    if args.next().is_some() {
        bail!("usage: vpcli [--socket PATH]");
    }
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        bail!("vpcli needs an interactive terminal");
    }

    // Keep the keyboard responsive while the agent is busy or unavailable.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let (refresh, requests) = std::sync::mpsc::sync_channel(1);
    let (results, updates) = std::sync::mpsc::channel();
    let mut app = view::App::new(path.display().to_string());
    std::thread::spawn(move || {
        while requests.recv().is_ok() {
            let result = runtime.block_on(async {
                timeout(Duration::from_secs(5), snapshot(&path))
                    .await
                    .context("IPC timeout")?
            });
            if results.send(result).is_err() {
                break;
            }
        }
    });
    terminal::run(&mut app, refresh, updates)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn views_distinguish_desired_and_observed_state() {
        let mut app = view::App::new("vp.sock".into());
        app.update(Ok(Snapshot {
            policy: Policy { packages: vec!["A".into(),"A".into(),"B".into(),"C".into()],
            modes: [("A".to_string(),"enforce".to_string())].into() },
            packages: serde_json::from_value(json!([
                {"package_id":"A","patch_id":"A-demo","instance_id":"v2","version":"2","variant":"demo","worker":"tetragon"},
                {"package_id":"B","error":"bad manifest\u{1b}[2J"}
            ])).unwrap(),
            incidents: vec![],
            instances: vec![
                json!({"package_id":"A","patch_id":"A-demo","instance_id":"v1","report":{"status":"monitoring"}}),
                json!({"package_id":"A","patch_id":"A-demo","instance_id":"v2","report":{"status":"enabled","worker_internal_id":"42"}}),
                json!({"package_id":"B","patch_id":"B-demo","instance_id":"old","report":null}),
                json!({"package_id":"D","patch_id":"D-demo","instance_id":"waiting","removal_error":"offline","report":null})
            ],
        }));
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
        app.update(Err(anyhow::anyhow!("disconnected")));
        let detail = app.render(100, 24);
        assert!(detail.contains("STALE") && detail.contains("worker_internal_id"));
        app.update(Ok(Snapshot {
            policy: Policy {
                packages: vec![],
                modes: Default::default(),
            },
            packages: vec![],
            incidents: vec![],
            instances: vec![],
        }));
        assert!(app.render(100, 24).contains("No tracked instances"));
        assert!(app.render(0, 0).contains("resize"));
    }

    #[test]
    fn fifth_tab_shows_the_incident_payload_even_after_withdrawal() {
        let mut app = view::App::new("vp.sock".into());
        app.update(Ok(Snapshot {
            policy: Policy {
                packages: vec![],
                modes: Default::default(),
            },
            packages: vec![],
            instances: vec![],
            incidents: vec![json!({"event":"vp-incident","data":{
                "incident_id":"event1", "instance_id":"instance1", "patch_id":"A-demo",
                "timestamp_unix_ms":123456, "action":"kill", "process":{"pid":23,"binary":"iconv"}
            }})],
        }));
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
        assert!(app.render(110, 24).contains("No assigned packages"));
    }

    #[test]
    fn ebpf_inventory_groups_revisions_by_patch() {
        let mut app = view::App::new("vp.sock".into());
        app.update(Ok(Snapshot {
            policy: Policy {
                packages: vec!["A".into(), "B".into()],
                modes: Default::default(),
            },
            packages: serde_json::from_value(json!([
                {"package_id":"A","patch_id":"A-native","instance_id":"current","worker":"ebpf"}
            ])).unwrap(),
            incidents: vec![],
            instances: vec![
                json!({"package_id":"A","patch_id":"A-native","instance_id":"retained","worker":"ebpf",
                       "removal_error":"cleanup pending", "report":{"status":"enabled","extended_info":{"deployments":[]}}}),
                json!({"package_id":"A","patch_id":"A-native","instance_id":"current","worker":"ebpf",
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
            ],
        }));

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

    #[tokio::test]
    async fn reads_one_command_per_connection() {
        use tokio::net::UnixListener;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vp.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let server = async {
            for _ in 0..4 {
                let (mut client, _) = listener.accept().await.unwrap();
                let mut command = String::new();
                BufReader::new(&mut client)
                    .read_line(&mut command)
                    .await
                    .unwrap();
                let reply = match command.as_str() {
                    "dump policy\n" => json!({"policy":{"packages":["A"]}}),
                    "dump packages\n" => {
                        json!({"packages":[{"package_id":"A","patch_id":"A-demo","instance_id":"X"}]})
                    }
                    "dump incidents\n" => json!({"incidents":[]}),
                    "dump patches\n" => {
                        json!({"patches":[{"package_id":"A","patch_id":"A-demo","instance_id":"X","report":null}]})
                    }
                    _ => panic!("unexpected command"),
                };
                client
                    .write_all(format!("{reply}\n").as_bytes())
                    .await
                    .unwrap();
            }
        };
        let (result, ()) = tokio::join!(snapshot(&path), server);
        let data = result.unwrap();
        assert_eq!(data.policy.packages, ["A"]);
        assert_eq!(data.packages[0].instance_id.as_deref(), Some("X"));
        assert_eq!(data.instances[0]["instance_id"], "X");
    }
}
