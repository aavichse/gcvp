//! Load one complete policy for review and send exactly that snapshot on confirmation.
use anyhow::{bail, ensure, Result};
use darust::grpc::api::Mode;
pub use darust::grpc::api::VpPolicy;
use serde::Deserialize;
use std::{collections::HashMap, fs, path::Path};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FilePolicy {
    packages: Vec<String>,
    #[serde(default)]
    modes: HashMap<String, String>,
}

pub fn load(path: &Path) -> Result<VpPolicy> {
    ensure!(fs::metadata(path)?.is_file(), "expected a regular file");
    let FilePolicy {
        packages,
        mut modes,
    } = serde_json::from_slice(&fs::read(path)?)?;
    let mut policy = VpPolicy {
        packages,
        ..Default::default()
    };
    for id in &policy.packages {
        ensure!(!id.trim().is_empty(), "empty package ID");
        if let Some(value) = modes.remove(id) {
            let mode = match value.as_str() {
                "monitor" | "MODE_MONITOR" => Mode::Monitor,
                "enforce" | "MODE_ENFORCE" => Mode::Enforce,
                "default" | "MODE_DEFAULT" => Mode::Default,
                _ => bail!("unknown mode {value:?} for {id}"),
            };
            policy.modes.insert(id.clone(), mode as i32);
        }
    }
    ensure!(modes.is_empty(), "mode for an unassigned package");
    Ok(policy)
}

pub fn mode(policy: &VpPolicy, id: &str) -> &'static str {
    match policy.modes.get(id).and_then(|v| Mode::try_from(*v).ok()) {
        Some(Mode::Monitor) => "monitor",
        Some(Mode::Enforce) => "enforce",
        _ => "default",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{view::App, Job, Update};

    #[test]
    fn only_submit_the_confirmed_snapshot() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("policy.json");
        fs::write(
            &path,
            r#"{"packages":["A","B","C"],"modes":{"A":"monitor","B":"MODE_ENFORCE"}}"#,
        )
        .unwrap();
        let mut app = App::new("vp.grpc.sock".into());
        app.key(b'p');
        assert!(matches!(app.pending.take(), Some(Job::Load)));
        app.receive(Update::Preview(load(&path)));
        let text = app.render(100, 20);
        for label in ["Replace entire policy", "monitor", "enforce", "default"] {
            assert!(text.contains(label));
        }
        assert!(app.pending.is_none());
        fs::write(&path, r#"{"packages":[]}"#).unwrap();
        app.key(b'y');
        let Some(Job::Apply(sent)) = app.pending.take() else {
            panic!("missing submission")
        };
        assert_eq!(sent.packages, ["A", "B", "C"]);
        assert_eq!(sent.modes["B"], Mode::Enforce as i32);
        app.receive(Update::Applied(Ok(())));
        assert!(app.render(100, 20).contains("Policy accepted"));
        app.key(b'p');
        assert!(matches!(app.pending.take(), Some(Job::Load)));
        app.receive(Update::Preview(load(&path)));
        assert!(app.render(100, 20).contains("withdraw all"));
        app.key(27);
        app.key(b'y');
        assert!(app.pending.is_none());
    }

    #[test]
    fn invalid_files_never_create_a_submission() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("policy.json");
        assert!(load(&path).is_err());
        for input in [
            "{",
            "{}",
            r#"{"packages":[],"mode":{}}"#,
            r#"{"packages":[""]}"#,
            r#"{"packages":["A"],"modes":{"A":"invalid"}}"#,
            r#"{"packages":[],"modes":{"A":"monitor"}}"#,
        ] {
            fs::write(&path, input).unwrap();
            assert!(load(&path).is_err(), "{input}");
        }
    }
}
