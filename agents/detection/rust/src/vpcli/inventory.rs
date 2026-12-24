use serde_json::Value;
use std::{borrow::Cow, rc::Rc};

pub(super) struct Instance {
    pub data: Rc<Value>,
    pub selection: &'static str,
}

impl Instance {
    pub fn status(&self) -> &str {
        self.data["report"]["status"].as_str().unwrap_or("pending")
    }

    pub fn deployments(&self) -> Option<&[Value]> {
        self.data["report"]["extended_info"]["deployments"]
            .as_array()
            .map(Vec::as_slice)
    }
}

fn value(item: &Value) -> Cow<'_, str> {
    match item {
        Value::String(text) => text.as_str().into(),
        Value::Null => "-".into(),
        _ => item.to_string().into(),
    }
}

fn hook_target(hook: &Value) -> String {
    let kind = value(&hook["type"]);
    match kind.as_ref() {
        "uprobe" | "kprobe" => {
            let kind = match (kind.as_ref(), hook["retprobe"].as_bool()) {
                ("uprobe", Some(true)) => "uretprobe",
                ("kprobe", Some(true)) => "kretprobe",
                _ => kind.as_ref(),
            };
            let symbol = value(&hook["symbol"]);
            if let Some(library) = hook["library"].as_str() {
                format!("{kind} {library}:{symbol}")
            } else {
                format!("{kind} {symbol}")
            }
        }
        "tracepoint" => format!(
            "{kind} {}/{}",
            value(&hook["category"]),
            value(&hook["event"])
        ),
        "raw_tracepoint" => format!("{kind} {}", value(&hook["event"])),
        "tc" | "tcx" => format!(
            "{kind} {} {}",
            value(&hook["interface"]),
            value(&hook["direction"])
        ),
        "xdp" => format!("{kind} {}", value(&hook["interface"])),
        "cgroup" => format!("{kind} {}", value(&hook["path"])),
        _ => format!("{kind} {}", value(&hook["program"])),
    }
}

fn deployment_lines(lines: &mut Vec<String>, deployment: &Value) {
    let layout = &deployment["layout"];
    let layout = if layout.as_array().is_some_and(Vec::is_empty) {
        "default".into()
    } else {
        value(layout)
    };
    lines.push(format!("   Layout {layout}"));

    for program in entries(&deployment["programs"]) {
        lines.push(format!(
            "     Program #{}  {}  {}",
            value(&program["id"]),
            value(&program["name"]),
            value(&program["type"])
        ));
    }
    for link in entries(&deployment["attachments"]) {
        lines.push(format!(
            "     Link #{} -> program #{}  {}",
            value(&link["link_id"]),
            value(&link["program_id"]),
            hook_target(&link["hook"])
        ));
        if let Some(offset) = link["file_offset"].as_u64() {
            lines.push(format!("       File offset 0x{offset:x}"));
        }
        if let Some([device, inode]) = link["device_inode"].as_array().map(Vec::as_slice) {
            lines.push(format!(
                "       Device {}  Inode {}",
                value(device),
                value(inode)
            ));
        }
        if let Some(ifindex) = link["ifindex"].as_i64() {
            lines.push(format!("       Interface index {ifindex}"));
        }
    }
    for map in entries(&deployment["maps"]) {
        lines.push(format!(
            "     Map #{}  {}  {}  capacity {}",
            value(&map["id"]),
            value(&map["name"]),
            value(&map["type"]),
            value(&map["max_entries"])
        ));
    }
    for slot in entries(&deployment["tail_calls"]) {
        lines.push(format!(
            "     Tail call {}[{}] (map #{})  expects {}  bound ID {}",
            value(&slot["map"]),
            value(&slot["index"]),
            value(&slot["map_id"]),
            value(&slot["program"]),
            value(&slot["program_id"])
        ));
    }
    for (key, label) in [("counters", "Counter"), ("counter_errors", "Counter error")] {
        if let Some(map) = deployment[key].as_object() {
            for (name, item) in map {
                lines.push(format!("     {label} {name}  {}", value(item)));
            }
        }
    }
}

fn entries(items: &Value) -> &[Value] {
    items.as_array().map(Vec::as_slice).unwrap_or_default()
}

pub(super) fn lines(patch: &str, instances: &[Instance]) -> Vec<String> {
    let mut lines = vec![format!(" {patch}")];
    for instance in instances {
        let item = &instance.data;
        let report = &item["report"];
        lines.push(String::new());
        lines.push(format!(
            " Instance {}  [{}]",
            value(&item["instance_id"]),
            instance.selection
        ));
        lines.push(format!(
            "   Version {}  Mode {}  State {}",
            value(&item["version"]),
            value(&item["mode"]),
            instance.status()
        ));
        if let Some(id) = report["worker_internal_id"].as_str() {
            lines.push(format!("   Worker ID {id}"));
        }
        for (error, label) in [
            (&report["error"], "Error"),
            (&item["removal_error"], "Removal error"),
        ] {
            if let Some(error) = error.as_str() {
                lines.push(format!("   {label}  {error}"));
            }
        }
        match instance.deployments() {
            None => lines.push("   Inventory unavailable".into()),
            Some([]) => lines.push("   No deployments reported".into()),
            Some(deployments) => {
                for deployment in deployments {
                    deployment_lines(&mut lines, deployment);
                }
            }
        }
    }
    lines
}
