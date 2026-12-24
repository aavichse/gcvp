use super::{inventory, Snapshot};
use anyhow::Result;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::rc::Rc;
use std::time::{SystemTime, UNIX_EPOCH};

const TABS: [&str; 6] = [
    "Policy",
    "Packages",
    "Patches",
    "Instances",
    "Incidents",
    "eBPF",
];
const EBPF_TAB: usize = TABS.len() - 1;
const HEADINGS: [&str; TABS.len()] = [
    "     #    ASSIGNED PACKAGE     REQUESTED   RESOLUTION",
    " PACKAGE ID          RESULT     VERSION     PATCH ID / ERROR",
    " PATCH ID                           VERSION     WORKER       INSTANCE ID",
    " INSTANCE ID   PATCH ID                           STATUS      SELECTION    WORKER ID   WORKER       CHECKED",
    " TIME UTC  ACTION     PATCH ID                           INSTANCE ID   PID      BINARY",
    " PATCH ID                               INSTANCES  LAYOUTS  STATE",
];

enum Detail {
    Json(Rc<Value>),
    Inventory(Vec<inventory::Instance>),
}

struct Row {
    key: String,
    text: String,
    detail: Detail,
}

impl Row {
    fn json(key: String, text: String, detail: impl Into<Rc<Value>>) -> Self {
        Self {
            key,
            text,
            detail: Detail::Json(detail.into()),
        }
    }

    fn color(&self) -> &'static str {
        let Detail::Json(detail) = &self.detail else {
            return "0";
        };
        if detail["error"].is_string() || detail["removal_error"].is_string() {
            return "31";
        }
        match field(&detail["report"]["status"]) {
            "enabled" => "32",
            "error" | "missing" => "31",
            "unknown" | "degraded" | "monitoring" | "skipped" => "33",
            _ => "0",
        }
    }
}

#[derive(Default)]
struct Tab {
    rows: Vec<Row>,
    selected: usize,
}

fn field(value: &Value) -> &str {
    value.as_str().unwrap_or("-")
}

fn rows(snapshot: Snapshot) -> [Vec<Row>; TABS.len()] {
    let mut policy = vec![];
    let mut packages = vec![];
    let mut patches = vec![];
    let mut instances = vec![];
    let mut ebpf_patches = BTreeMap::<String, Vec<inventory::Instance>>::new();
    let mut selected = HashMap::new();
    for package in &snapshot.packages {
        let name = &package.package_id;
        selected.insert(name.as_str(), package.instance_id.as_deref());
        let version = package.fields.get("version").map(field).unwrap_or("-");
        let detail = json!(package);
        let label = if let Some(id) = &package.patch_id {
            let worker = field(&detail["worker"]);
            let instance = field(&detail["instance_id"]);
            patches.push(Row::json(
                id.clone(),
                format!(" {id:<34.33} {version:<11.10} {worker:<12.11} {instance:.12}"),
                detail.clone(),
            ));
            format!("resolved   {version:<11.10} {id}")
        } else {
            format!(
                "failed     -           {}",
                package.error.as_deref().unwrap_or("unresolved")
            )
        };
        packages.push(Row::json(
            name.clone(),
            format!(" {name:<19.18} {label}"),
            detail,
        ));
    }
    for (i, name) in snapshot.policy.packages.iter().enumerate() {
        let state = match selected.get(name.as_str()) {
            Some(Some(_)) => "resolved",
            Some(None) => "failed",
            None => "pending",
        };
        let number = i + 1;
        let mode = snapshot
            .policy
            .modes
            .get(name)
            .map(String::as_str)
            .unwrap_or("default");
        policy.push(Row::json(
            format!("{number}:{name}"),
            format!(" {number:>5}    {name:<20.19} {mode:<11.10} {state}"),
            json!({"position":number,"package_id":name,"requested_mode":mode,"resolution":state}),
        ));
    }
    for item in snapshot.instances {
        let item = Rc::new(item);
        let name = field(&item["package_id"]);
        let id = field(&item["instance_id"]);
        let patch = field(&item["patch_id"]);
        let selection = match selected.get(name) {
            Some(Some(current)) if *current == id => "selected",
            Some(Some(_)) => "other",
            _ if item["removal_error"].is_string() => "withdrawn",
            _ => "unresolved",
        };
        let report = &item["report"];
        let status = report["status"].as_str().unwrap_or("pending");
        let worker_id = field(&report["worker_internal_id"]);
        let worker = field(&item["worker"]);
        let checked = report["checked_at_unix"]
            .as_u64()
            .map(clock)
            .unwrap_or_else(|| "-".into());
        if worker == "ebpf" {
            ebpf_patches
                .entry(patch.to_owned())
                .or_default()
                .push(inventory::Instance {
                    data: Rc::clone(&item),
                    selection,
                });
        }
        instances.push(Row::json(
            id.to_owned(),
            format!(
                " {id:<13.12} {patch:<34.33} {status:<11} {selection:<12} {worker_id:<11.10} {worker:<12.12} {checked}"
            ),
            item,
        ));
    }
    let incidents = snapshot
        .incidents
        .into_iter()
        .map(|item| {
            let data = &item["data"];
            let time = data["timestamp_unix_ms"]
                .as_u64()
                .map(|ms| clock(ms / 1000))
                .unwrap_or_default();
            let action = field(&data["action"]);
            let patch = field(&data["patch_id"]);
            let id = field(&data["instance_id"]);
            let pid = data["process"]["pid"]
                .as_u64()
                .map(|n| n.to_string())
                .unwrap_or_else(|| "-".into());
            let binary = field(&data["process"]["binary"]);
            Row::json(
                field(&data["incident_id"]).to_owned(),
                format!(" {time:<9} {action:<10} {patch:<34.33} {id:<13.12} {pid:<8} {binary}"),
                item,
            )
        })
        .collect();
    let ebpf = ebpf_patches
        .into_iter()
        .map(|(patch, mut group)| {
            group.sort_by_key(|instance| instance.selection != "selected");
            let count = group.len();
            let deployments: usize = group
                .iter()
                .filter_map(inventory::Instance::deployments)
                .map(<[Value]>::len)
                .sum();
            let state = group[0].status();
            let state = if group.iter().any(|instance| instance.status() != state) {
                "mixed"
            } else {
                state
            };
            Row {
                text: format!(" {patch:<38.38} {count:>9}  {deployments:>7}  {state}"),
                key: patch,
                detail: Detail::Inventory(group),
            }
        })
        .collect();
    [policy, packages, patches, instances, incidents, ebpf]
}

fn clock(time: u64) -> String {
    format!(
        "{:02}:{:02}:{:02}",
        time / 3600 % 24,
        time / 60 % 60,
        time % 60
    )
}

// Keep IPC text inert and column widths predictable even for malformed package IDs.
fn clean(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii_graphic() || c == ' ' {
                c
            } else {
                '?'
            }
        })
        .collect()
}

pub struct App {
    path: String,
    tabs: [Tab; TABS.len()],
    active: usize,
    scroll: Option<usize>,
    error: Option<String>,
    last: Option<String>,
}

impl App {
    pub fn new(path: String) -> Self {
        Self {
            path,
            tabs: Default::default(),
            active: 0,
            scroll: None,
            error: None,
            last: None,
        }
    }

    pub fn update(&mut self, result: Result<Snapshot>) {
        match result {
            Err(e) => self.error = Some(format!("{e:#}")),
            Ok(snapshot) => {
                self.error = None;
                self.last = Some(clock(
                    SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_secs(),
                ));
                for (i, (tab, items)) in self.tabs.iter_mut().zip(rows(snapshot)).enumerate() {
                    let keep = tab
                        .rows
                        .get(tab.selected)
                        .and_then(|old| items.iter().position(|r| r.key == old.key));
                    if keep.is_none() && i == self.active {
                        self.scroll = None;
                    }
                    tab.selected = keep.unwrap_or_default();
                    tab.rows = items;
                }
            }
        }
    }

    fn inventory_selection(&self) -> Option<usize> {
        let tab = &self.tabs[self.active];
        let Detail::Json(detail) = &tab.rows.get(tab.selected)?.detail else {
            return None;
        };
        let patch = detail["patch_id"].as_str()?;
        self.tabs[EBPF_TAB]
            .rows
            .iter()
            .position(|row| row.key == patch)
    }

    pub fn key(&mut self, key: u8) {
        if key == b'i' {
            if let Some(index) = self.inventory_selection() {
                self.active = EBPF_TAB;
                self.tabs[EBPF_TAB].selected = index;
                self.scroll = Some(0);
            }
            return;
        }
        let tab = &mut self.tabs[self.active];
        match key {
            b'1'..=b'6' | b'\t' | b'h' => {
                self.active = match key {
                    b'\t' => (self.active + 1) % TABS.len(),
                    b'h' => (self.active + TABS.len() - 1) % TABS.len(),
                    _ => (key - b'1') as usize,
                };
                self.scroll = None;
            }
            b'\r' | b'\n' if !tab.rows.is_empty() => {
                self.scroll = if self.scroll.is_some() { None } else { Some(0) }
            }
            27 => self.scroll = None,
            b'j' | b'k' => {
                let index = self.scroll.as_mut().unwrap_or(&mut tab.selected);
                *index = if key == b'j' {
                    index.saturating_add(1)
                } else {
                    index.saturating_sub(1)
                };
                tab.selected = tab.selected.min(tab.rows.len().saturating_sub(1));
            }
            _ => {}
        }
    }

    pub fn render(&mut self, width: usize, height: usize) -> String {
        let mut out = String::from("\x1b[H");
        let w = width.saturating_sub(1);
        let mut line = |style: &str, s: &str| {
            let safe = clean(s);
            let visible = &safe[..w.min(safe.len())];
            out.push_str(&format!("\x1b[{style}m{visible}\x1b[0m\x1b[K\r\n"));
        };
        if width < 60 || height < 10 {
            return "\x1b[H\x1b[2Jvpcli: resize to 60x10 or larger (q quits)".into();
        }
        let last = self.last.as_deref().unwrap_or("--:--:--");
        let state = match (&self.error, &self.last) {
            (Some(_), Some(_)) => "STALE",
            (Some(_), None) => "OFFLINE",
            (None, None) => "CONNECTING",
            _ => "LIVE",
        };
        line(
            if self.error.is_some() { "1;33" } else { "1;36" },
            &format!(" vpcli   /   Virtual patching     {state}   {last} UTC   2s"),
        );
        line("90", &format!(" {}", self.path));
        let mut nav = String::new();
        for (i, tab) in self.tabs.iter().enumerate() {
            let label = format!("{} {} {}", i + 1, TABS[i], tab.rows.len());
            if i == self.active {
                nav.push_str(&format!("[{label}]"));
            } else {
                nav.push_str(&format!(" {label} "));
            }
        }
        if nav.len() > w {
            nav = format!(
                " {}/{}  {}   ({} rows)   Tab to switch views",
                self.active + 1,
                TABS.len(),
                TABS[self.active],
                self.tabs[self.active].rows.len()
            );
        }
        line("1", &nav);
        if let Some(e) = &self.error {
            line("33", &format!(" Retrying: {e}"));
        }
        let tab = &self.tabs[self.active];
        let available = height - 6 - usize::from(self.error.is_some());
        if let Some(scroll) = &mut self.scroll {
            let row = &tab.rows[tab.selected];
            let (label, detail) = match &row.detail {
                Detail::Json(value) => (
                    "JSON",
                    wrap_lines(
                        serde_json::to_string_pretty(value.as_ref())
                            .unwrap_or_default()
                            .lines(),
                        w,
                    ),
                ),
                Detail::Inventory(group) => (
                    "INVENTORY",
                    wrap_lines(inventory::lines(&row.key, group), w),
                ),
            };
            line(
                "36",
                &format!(
                    " {} / {} of {}    {label}",
                    TABS[self.active],
                    tab.selected + 1,
                    tab.rows.len()
                ),
            );
            *scroll = (*scroll).min(detail.len().saturating_sub(available));
            for s in detail.iter().skip(*scroll).take(available) {
                line("0", s);
            }
        } else {
            line("36", HEADINGS[self.active]);
            if self.last.is_some() && tab.rows.is_empty() {
                line(
                    "90",
                    [
                        " No assigned packages",
                        " No processed packages",
                        " No resolved patches",
                        " No tracked instances",
                        " No enforcement incidents",
                        " No eBPF patches",
                    ][self.active],
                );
            }
            let start = tab
                .selected
                .saturating_sub(available / 2)
                .min(tab.rows.len().saturating_sub(available));
            for (i, row) in tab.rows.iter().enumerate().skip(start).take(available) {
                let color = if i == tab.selected {
                    "30;46"
                } else {
                    row.color()
                };
                line(color, &row.text);
            }
        }
        let help = if self.scroll.is_some() {
            " j/k scroll   Esc back   r refresh   q quit"
        } else if self.active == EBPF_TAB {
            " 1-6 views  j/k move  Enter inventory  r refresh  q quit"
        } else if self.inventory_selection().is_some() {
            " 1-6 views  j/k move  Enter JSON  i eBPF  r reload  q quit"
        } else {
            " 1-6 views   j/k move   Enter JSON   r refresh   q quit"
        };
        out.push_str(&format!("\x1b[J\x1b[{};1H\x1b[1;36m{help}\x1b[0m", height));
        out
    }
}

fn wrap_lines(lines: impl IntoIterator<Item = impl AsRef<str>>, width: usize) -> Vec<String> {
    let mut wrapped = Vec::new();
    for line in lines {
        let line = clean(line.as_ref());
        if line.is_empty() {
            wrapped.push(line);
        } else {
            wrapped.extend(
                line.as_bytes()
                    .chunks(width)
                    .map(|part| String::from_utf8_lossy(part).into_owned()),
            );
        }
    }
    wrapped
}
