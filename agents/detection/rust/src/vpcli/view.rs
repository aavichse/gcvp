use super::{control, inventory, Job, Page, Update};
use anyhow::Result;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::rc::Rc;
use std::time::{SystemTime, UNIX_EPOCH};

const TABS: [&str; 7] = [
    "Policy",
    "Packages",
    "Patches",
    "Instances",
    "Incidents",
    "eBPF",
    "Handlers",
];
const EBPF_TAB: usize = 5;
const HEADINGS: [&str; TABS.len()] = [
    "     #    ASSIGNED PACKAGE     REQUESTED   RESOLUTION",
    " PACKAGE ID          RESULT     VERSION     PATCH ID / ERROR",
    " PATCH ID                           VERSION     WORKER       INSTANCE ID",
    " INSTANCE ID   PATCH ID                           STATUS      SELECTION    WORKER ID   WORKER       CHECKED",
    " TIME UTC  ACTION     PATCH ID                           INSTANCE ID   PID      BINARY",
    " PATCH ID                               INSTANCES  LAYOUTS  STATE",
    " WORKER          STATUS        CHECKED UTC  ERROR",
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
    error: Option<String>,
    last: Option<String>,
}

fn field(value: &Value) -> &str {
    value.as_str().unwrap_or("-")
}

fn rows(page: Page, tab: usize) -> Vec<Row> {
    let items = match page {
        Page::Policy(reply) => {
            let policy = reply.policy.unwrap_or_default();
            return policy.packages.iter().enumerate().map(|(i,name)| {
                let number=i+1;
                let state=reply.resolution.get(name).map(String::as_str).unwrap_or("pending");
                let mode=control::mode(&policy,name);
                Row::json(format!("{number}:{name}"),format!(" {number:>5}    {name:<20.19} {mode:<11.10} {state}"),
                   json!({"position":number,"package_id":name,"requested_mode":mode,"resolution":state}))
            }).collect();
        }
        Page::Packages(packages) => {
            return packages
                .into_iter()
                .map(|package| {
                    let name = &package.package_id;
                    let version = package.version.as_deref().unwrap_or("-");
                    let label = if let Some(id) = &package.patch_id {
                        format!("resolved   {version:<11.10} {id}")
                    } else {
                        format!(
                            "failed     -           {}",
                            package.error.as_deref().unwrap_or("unresolved")
                        )
                    };
                    Row::json(
                        name.clone(),
                        format!(" {name:<19.18} {label}"),
                        json!(package),
                    )
                })
                .collect()
        }
        Page::Patches(patches) => {
            return patches
                .into_iter()
                .map(|p| {
                    let id = p.patch_id.as_deref().unwrap_or("-");
                    let version = p.version.as_deref().unwrap_or("-");
                    let worker = p.worker.as_deref().unwrap_or("-");
                    let instance = p.instance_id.as_deref().unwrap_or("-");
                    Row::json(
                        id.into(),
                        format!(" {id:<34.33} {version:<11.10} {worker:<12.11} {instance:.12}"),
                        json!(p),
                    )
                })
                .collect()
        }
        Page::Handlers(handlers) => {
            return handlers
                .into_iter()
                .map(|health| {
                    let text = format!(
                        " {:<15} {:<13} {:<12} {}",
                        health.worker,
                        health.status,
                        clock(health.checked_at_unix),
                        health.error.as_deref().unwrap_or("-")
                    );
                    Row::json(health.worker.clone(), text, json!(health))
                })
                .collect();
        }
        Page::Incidents(items) => return incident_rows(items),
        Page::Instances(items) => items,
    };
    let mut instances = vec![];
    let mut ebpf_patches = BTreeMap::<String, Vec<inventory::Instance>>::new();
    for item in items {
        let item = Rc::new(item);

        let id = field(&item["instance_id"]);
        let patch = field(&item["patch_id"]);
        let selection = field(&item["selection"]);
        let report = &item["report"];
        let status = report["status"].as_str().unwrap_or("pending");
        let worker_id = field(&report["worker_internal_id"]);
        let worker = field(&item["worker"]);
        let checked = report["checked_at_unix"]
            .as_u64()
            .map(clock)
            .unwrap_or_else(|| "-".into());
        if tab == EBPF_TAB && worker == "ebpf" {
            ebpf_patches
                .entry(patch.to_owned())
                .or_default()
                .push(inventory::Instance {
                    data: Rc::clone(&item),
                    selection: selection.into(),
                });
            continue;
        }
        instances.push(Row::json(
            id.to_owned(),
            format!(
                " {id:<13.12} {patch:<34.33} {status:<11} {selection:<12} {worker_id:<11.10} {worker:<12.12} {checked}"
            ),
            item,
        ));
    }
    if tab != EBPF_TAB {
        return instances;
    }
    ebpf_patches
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
        .collect()
}

fn incident_rows(items: Vec<Value>) -> Vec<Row> {
    items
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
        .collect()
}

fn clock(time: u64) -> String {
    format!(
        "{:02}:{:02}:{:02}",
        time / 3600 % 24,
        time / 60 % 60,
        time % 60
    )
}

// Keep agent text inert and column widths predictable even for malformed package IDs.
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
    pub policy_file: String,
    pub pending: Option<Job>,
    preview: Option<(control::VpPolicy, usize)>,
    submitting: bool,
    notice: Option<String>,
    path: String,
    tabs: [Tab; TABS.len()],
    pub active: usize,
    pub generation: u64,
    inventory_target: Option<String>,
    scroll: Option<usize>,
}

impl App {
    pub fn new(path: String) -> Self {
        Self {
            path,
            policy_file: "policy.json".into(),
            pending: None,
            preview: None,
            submitting: false,
            notice: None,
            tabs: Default::default(),
            active: 0,
            scroll: None,
            generation: 0,
            inventory_target: None,
        }
    }

    pub fn receive(&mut self, update: Update) {
        match update {
            Update::Page(tab, generation, result) => {
                if self.generation == generation && self.active == tab {
                    self.set_page(tab, result);
                }
            }
            Update::Preview(result) => {
                self.submitting = false;
                self.notice = None;
                match result {
                    Ok(policy) => self.preview = Some((policy, 0)),
                    Err(err) => self.notice = Some(format!("{err:#}")),
                }
            }
            Update::Applied(result) => {
                self.submitting = false;
                self.notice = Some(match result {
                    Ok(()) => "Policy accepted. Check Packages and Instances.".into(),
                    Err(err) => format!("ApplyPolicy: {err:#}"),
                });
            }
        }
    }

    pub(super) fn set_page(&mut self, index: usize, result: Result<Page>) {
        let tab = &mut self.tabs[index];
        let items = match result {
            Err(e) => {
                tab.error = Some(format!("{e:#}"));
                return;
            }
            Ok(page) => rows(page, index),
        };
        tab.error = None;
        tab.last = Some(clock(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
        ));
        let keep = tab
            .rows
            .get(tab.selected)
            .and_then(|old| items.iter().position(|r| r.key == old.key));
        if keep.is_none() && index == self.active {
            self.scroll = None;
        }
        tab.selected = keep.unwrap_or_default();
        tab.rows = items;
        if index == EBPF_TAB {
            if let Some(id) = self.inventory_target.take() {
                if let Some(i) = tab.rows.iter().position(|r| r.key == id) {
                    tab.selected = i;
                    self.scroll = Some(0);
                } else {
                    self.notice = Some("Patch no longer in eBPF inventory".into());
                }
            }
        }
    }

    fn inventory_selection(&self) -> Option<String> {
        let tab = &self.tabs[self.active];
        let Detail::Json(detail) = &tab.rows.get(tab.selected)?.detail else {
            return None;
        };
        let data = detail.get("data").unwrap_or(detail);
        if data["worker"] != "ebpf" {
            return None;
        }
        Some(data["patch_id"].as_str()?.into())
    }

    fn show(&mut self, index: usize) {
        self.generation += 1;
        self.active = index;
        self.scroll = None;
        self.inventory_target = None;
    }

    pub fn key(&mut self, key: u8) {
        if self.submitting {
            return;
        }
        if let Some((draft, selected)) = &mut self.preview {
            match key {
                b'j' => *selected = (*selected + 1).min(draft.packages.len().saturating_sub(1)),
                b'k' => *selected = selected.saturating_sub(1),
                27 | b'n' => self.preview = None,
                b'y' => {
                    let (draft, _) = self.preview.take().unwrap();
                    self.pending = Some(Job::Apply(draft));
                    self.submitting = true;
                    self.notice = Some("Submitting policy...".into());
                }
                _ => {}
            }
            return;
        }
        self.notice = None;
        if key == b'p' && self.active == 0 && self.scroll.is_none() {
            self.pending = Some(Job::Load);
            self.submitting = true;
            self.notice = Some(format!("Reading {}", self.policy_file));
            return;
        }
        if key == b'i' {
            if let Some(id) = self.inventory_selection() {
                self.show(EBPF_TAB);
                if let Some(index) = self.tabs[EBPF_TAB].rows.iter().position(|r| r.key == id) {
                    self.tabs[EBPF_TAB].selected = index;
                    self.scroll = Some(0);
                }
                self.inventory_target = Some(id);
            }
            return;
        }
        let tab = &mut self.tabs[self.active];
        match key {
            b'1'..=b'7' | b'\t' | b'h' => {
                let index = match key {
                    b'\t' => (self.active + 1) % TABS.len(),
                    b'h' => (self.active + TABS.len() - 1) % TABS.len(),
                    _ => (key - b'1') as usize,
                };
                self.show(index);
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
        let active = &self.tabs[self.active];
        let last = active.last.as_deref().unwrap_or("--:--:--");
        let state = match (&active.error, &active.last) {
            (Some(_), Some(_)) => "STALE",
            (Some(_), None) => "OFFLINE",
            (None, None) => "CONNECTING",
            _ => "LIVE",
        };
        line(
            if active.error.is_some() {
                "1;33"
            } else {
                "1;36"
            },
            &format!(" vpcli   /   Virtual patching     {state}   {last} UTC   2s"),
        );
        line("90", &format!(" {}", self.path));
        let mut nav = String::new();
        for (i, tab) in self.tabs.iter().enumerate() {
            let count = tab
                .last
                .as_ref()
                .map(|_| tab.rows.len().to_string())
                .unwrap_or_else(|| "-".into());
            let label = format!("{} {} {}", i + 1, TABS[i], count);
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
        if let Some(e) = &active.error {
            line("33", &format!(" Retrying: {e}"));
        }
        let tab = &self.tabs[self.active];
        let available = height - 6 - usize::from(active.error.is_some());
        if let Some((draft, selected)) = &self.preview {
            let count = draft.packages.len();
            line("36", &format!(" Preview  {}", self.policy_file));
            if count == 0 {
                line("1;31", " Clear the policy and withdraw all packages?");
            } else {
                line(
                    "1;33",
                    &format!(" Replace entire policy with {count} assignments?"),
                );
            }
            let space = available - 1;
            let start = selected
                .saturating_sub(space / 2)
                .min(count.saturating_sub(space));
            for (i, id) in draft.packages.iter().enumerate().skip(start).take(space) {
                let mode = control::mode(draft, id);
                line(
                    if i == *selected { "30;46" } else { "0" },
                    &format!(" {:>4}  {mode:<10}  {id}", i + 1),
                );
            }
            out.push_str(&format!(
                "\x1b[J\x1b[{};1H\x1b[1;36m y apply   Esc cancel   j/k scroll\x1b[0m",
                height
            ));
            return out;
        }
        if let Some(message) = &self.notice {
            line("1;33", &format!(" {message}"));
        }
        let available = available - usize::from(self.notice.is_some());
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
            if active.last.is_some() && tab.rows.is_empty() {
                line(
                    "90",
                    [
                        " No assigned packages",
                        " No processed packages",
                        " No resolved patches",
                        " No tracked instances",
                        " No incidents",
                        " No eBPF patches",
                        " No handlers reported",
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
        } else if self.active == 0 {
            " p load policy   j/k move   Enter JSON   r refresh   q quit"
        } else if self.active == EBPF_TAB {
            " 1-7 views  j/k move  Enter inventory  r refresh  q quit"
        } else if self.inventory_selection().is_some() {
            " 1-7 views  j/k move  Enter JSON  i eBPF  r reload  q quit"
        } else {
            " 1-7 views   j/k move   Enter JSON   r refresh   q quit"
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
