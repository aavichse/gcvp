//! Local VP Control server. The VP thread's runtime owns the listener and connections.

use crate::assignment::Instance;
use crate::manager::PatchManager;
use crate::report::{IncidentRecord, PatchReport, Snapshot, BATCH};
use crate::worker::ProcessInfo;
use std::fs;
use std::io::{self, ErrorKind};
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{mpsc, oneshot, watch};
use tokio_stream::wrappers::{ReceiverStream, UnixListenerStream};
use tokio_stream::{Stream, StreamExt};
use tonic::transport::Server;
use tonic::{Request, Response, Status};

pub mod api {
    tonic::include_proto!("vp.v2");
}

use api::vp_control_server::{VpControl, VpControlServer};

/// How long a query waits for the VP thread, which may be busy with a check.
const QUERY_TIMEOUT: Duration = Duration::from_secs(5);

/// A question only the VP thread can answer, because it owns the patch manager.
pub(crate) enum Query {
    PolicyStatus(oneshot::Sender<api::GetPolicyStatusResponse>),
    Status(oneshot::Sender<api::GetStatusResponse>),
    /// The report of one patch, by patch ID, or of every patch.
    Report(Option<String>, oneshot::Sender<Option<api::GetReportResponse>>),
    /// One reading of the incident ring.
    Incidents(api::GetIncidentsRequest, oneshot::Sender<api::GetIncidentsResponse>),
}

impl Query {
    /// Answer from the patch manager. A caller that gave up is ignored.
    pub(crate) fn respond(self, manager: &PatchManager) {
        match self {
            Query::PolicyStatus(reply) => {
                let _ = reply.send(policy_status(manager));
            }
            Query::Status(reply) => {
                let _ = reply.send(status(manager));
            }
            Query::Report(patch, reply) => {
                let _ = reply.send(report(manager, patch.as_deref()));
            }
            Query::Incidents(request, reply) => {
                let _ = reply.send(incidents(manager, &request));
            }
        }
    }
}

/// The host, and the health of every worker, as of the patch manager's last check.
pub fn status(manager: &PatchManager) -> api::GetStatusResponse {
    let unix = |time: SystemTime| unix(time).as_secs();
    let workers = manager
        .worker_health()
        .into_iter()
        .map(|(kind, record)| match record {
            Some(record) => api::WorkerStatus {
                worker: kind.name().to_owned(),
                health: record.health.name().to_owned(),
                reason: record.health.reason().map(str::to_owned),
                since_unix: Some(unix(record.since)),
                checked_unix: Some(unix(record.checked)),
                description: Some(record.description.clone()),
                instances: record.instances.map(|count| count as u32),
                incidents_dropped: manager.incidents_dropped(kind),
            },
            // Registered, and not asked yet.
            None => api::WorkerStatus {
                worker: kind.name().to_owned(),
                health: "Unknown".to_owned(),
                incidents_dropped: manager.incidents_dropped(kind),
                ..Default::default()
            },
        })
        .collect();
    let host = manager.host().map(|host| match host {
        Ok(host) => api::HostStatus {
            kernel: host.kernel.clone(),
            arch: host.arch.clone(),
            distro: host.distro.clone(),
            distro_version: host.distro_version.clone(),
            error: None,
        },
        Err(err) => api::HostStatus {
            error: Some(err.clone()),
            ..Default::default()
        },
    });
    api::GetStatusResponse { workers, host }
}

fn unix(time: SystemTime) -> Duration {
    time.duration_since(UNIX_EPOCH).unwrap_or_default()
}

fn snapshot(instance: &Snapshot) -> api::InstanceSnapshot {
    api::InstanceSnapshot {
        name: instance.name.clone(),
        package_version: instance.package_version.clone(),
        variant: instance.variant.clone(),
        mode: instance.mode.name().to_owned(),
    }
}

/// One incident, as every RPC gives it.
fn incident(incident: &IncidentRecord) -> api::Incident {
    let process = |process: &ProcessInfo| api::ProcessInfo {
        pid: process.pid,
        uid: process.uid,
        binary: process.binary.clone(),
    };
    // A patch ID is `<package>/<patch>`, and a package ID has no slash.
    let (package, patch) = incident.patch.split_once('/').unwrap_or((&incident.patch, ""));
    api::Incident {
        time_unix_ms: unix(incident.time).as_millis() as u64,
        instance: Some(snapshot(&incident.instance)),
        action: incident.action.clone(),
        process: incident.process.as_ref().map(process),
        parent: incident.parent.as_ref().map(process),
        detail: incident.detail.clone(),
        run: incident.run,
        sequence: incident.sequence,
        package: package.to_owned(),
        patch: patch.to_owned(),
        worker: incident.worker.name().to_owned(),
    }
}

/// One reading of the incident ring: the incidents after the sequence the caller last saw, of
/// one patch when it names one. A caller from another run of the agent gets everything.
pub fn incidents(
    manager: &PatchManager,
    request: &api::GetIncidentsRequest,
) -> api::GetIncidentsResponse {
    let after = match request.run {
        Some(run) if run != manager.run => 0,
        _ => request.after.unwrap_or(0),
    };
    let batch = manager.ring.after(after, request.patch.as_deref());
    api::GetIncidentsResponse {
        run: manager.run,
        incidents: batch.incidents.into_iter().map(incident).collect(),
        lost: batch.lost,
        next: batch.next,
    }
}

/// What the instances of each patch in the current policy did. The counters are those of the
/// patch manager's last check. With `only`, a patch ID, the report of that patch: None when
/// it is not in the policy.
pub fn report(manager: &PatchManager, only: Option<&str>) -> Option<api::GetReportResponse> {
    // A patch whose instances did nothing yet has an empty report.
    let empty = PatchReport::default();
    let mut patches = Vec::new();
    for (id, package) in &manager.packages {
        for patch in package.assignments.keys() {
            let patch_id = format!("{id}/{patch}");
            if only.is_some_and(|only| only != patch_id) {
                continue;
            }
            let report = manager.reports.get(&patch_id).unwrap_or(&empty);
            patches.push(api::PatchReport {
                package: id.clone(),
                patch: patch.clone(),
                totals: report
                    .totals()
                    .into_iter()
                    .map(|(mode, counters)| api::ModeCounters {
                        mode: mode.name().to_owned(),
                        counters,
                    })
                    .collect(),
                instances: report
                    .records
                    .iter()
                    .map(|record| api::InstanceRecord {
                        instance: Some(snapshot(&record.instance)),
                        since_unix: unix(record.since).as_secs(),
                        until_unix: record.until.map(|until| unix(until).as_secs()),
                        counters: record.counters(),
                    })
                    .collect(),
                // Newest first.
                incidents: report.incidents.iter().rev().map(incident).collect(),
            });
        }
    }
    if only.is_some() && patches.is_empty() {
        return None;
    }
    Some(api::GetReportResponse { patches })
}

/// The status of every patch in the current policy, with its assignment.
pub fn policy_status(manager: &PatchManager) -> api::GetPolicyStatusResponse {
    let instance = |instance: &Instance| api::Instance {
        name: instance.name.clone(),
        worker: instance.worker.name().to_owned(),
        package_version: instance.package_version.clone(),
        variant: instance.variant.clone(),
        mode: instance.mode.name().to_owned(),
        file: instance.file.display().to_string(),
        patch: instance.patch.clone(),
        // Left out when the variant has no options.
        options: Some(instance.options.to_string()).filter(|_| !instance.options.is_null()),
    };
    let mut patches = Vec::new();
    for (id, package) in &manager.packages {
        for (patch, assignment) in &package.assignments {
            patches.push(api::PatchStatus {
                package: id.clone(),
                patch: patch.clone(),
                // A package that was never read has no version.
                package_version: Some(package.version.clone()).filter(|v| !v.is_empty()),
                assignment: Some(api::Assignment {
                    mode: assignment.requested.mode.name().to_owned(),
                    variant: assignment.requested.variant.clone(),
                    phase: assignment.phase.name().to_owned(),
                    reason: assignment.reason.name().to_owned(),
                    error: assignment.error.clone(),
                    active: assignment.active.as_ref().map(instance),
                    candidate: assignment.candidate.as_ref().map(instance),
                }),
            });
        }
    }
    api::GetPolicyStatusResponse {
        revision: manager.policy.as_ref().map(|policy| policy.revision),
        patches,
        retiring: manager.retiring.iter().map(instance).collect(),
    }
}

/// Serve the VP Control RPCs at `path`. `filed` is the sequence of the last incident filed:
/// a live incident stream waits on it for the next one.
pub(crate) fn start(path: PathBuf, queries: mpsc::Sender<Query>, filed: watch::Receiver<u64>) {
    tokio::spawn(async move {
        if let Err(err) = serve(&path, queries, filed).await {
            log::warn!("VP gRPC unavailable at {}: {err:#}", path.display());
        }
    });
}

async fn serve(
    path: &Path,
    queries: mpsc::Sender<Query>,
    filed: watch::Receiver<u64>,
) -> anyhow::Result<()> {
    let incoming = incoming(path).await?;
    log::info!("VP gRPC listening at {}", path.display());
    Server::builder()
        .add_service(VpControlServer::new(Control { queries, filed }))
        .serve_with_incoming(incoming)
        .await?;
    Ok(())
}

struct Control {
    queries: mpsc::Sender<Query>,
    /// The sequence of the last incident filed.
    filed: watch::Receiver<u64>,
}

/// Feed one live incident stream: read the ring from where the caller is, send what there
/// is, wait for the next incident, and read again. The caller sets the pace: the agent keeps
/// nothing for it but its place, and a caller that falls behind the ring is told what it lost.
async fn watch_incidents(
    queries: mpsc::Sender<Query>,
    mut filed: watch::Receiver<u64>,
    mut request: api::GetIncidentsRequest,
    stream: mpsc::Sender<Result<api::GetIncidentsResponse, Status>>,
) {
    loop {
        // Seen before reading, so an incident filed during the reading is not waited for.
        filed.borrow_and_update();
        let (reply, answer) = oneshot::channel();
        // The VP thread stopped: the stream ends with the agent.
        if queries.send(Query::Incidents(request.clone(), reply)).await.is_err() {
            return;
        }
        let batch = match tokio::time::timeout(QUERY_TIMEOUT, answer).await {
            Ok(Ok(batch)) => batch,
            Ok(Err(_)) => return,
            // The VP thread is busy with a check: ask again.
            Err(_) => continue,
        };
        let caught_up = batch.incidents.len() < BATCH;
        request.run = Some(batch.run);
        request.after = Some(batch.next);
        if (!batch.incidents.is_empty() || batch.lost > 0) && stream.send(Ok(batch)).await.is_err()
        {
            // The caller left.
            return;
        }
        if caught_up {
            tokio::select! {
                changed = filed.changed() => if changed.is_err() { return },
                _ = stream.closed() => return,
            }
        }
    }
}

impl Control {
    /// Ask the VP thread and wait for its answer.
    async fn query<T>(
        &self,
        make: impl FnOnce(oneshot::Sender<T>) -> Query,
    ) -> Result<Response<T>, Status> {
        let (reply, answer) = oneshot::channel();
        self.queries.try_send(make(reply)).map_err(|err| match err {
            mpsc::error::TrySendError::Full(_) => {
                Status::resource_exhausted("too many queries are waiting")
            }
            mpsc::error::TrySendError::Closed(_) => Status::unavailable("the VP thread stopped"),
        })?;
        tokio::time::timeout(QUERY_TIMEOUT, answer)
            .await
            .map_err(|_| Status::deadline_exceeded("the VP thread is busy"))?
            .map(Response::new)
            .map_err(|_| Status::unavailable("the VP thread stopped"))
    }
}

#[tonic::async_trait]
impl VpControl for Control {
    async fn get_info(
        &self,
        _: Request<api::GetInfoRequest>,
    ) -> Result<Response<api::GetInfoResponse>, Status> {
        Ok(Response::new(api::GetInfoResponse { ok: true }))
    }

    async fn set_policy(
        &self,
        request: Request<api::SetPolicyRequest>,
    ) -> Result<Response<api::SetPolicyResponse>, Status> {
        let policy = crate::policy::parse(&request.into_inner().policy_json)
            .map_err(|err| Status::invalid_argument(format!("{err:#}")))?;
        crate::policy::apply(policy).map_err(|err| Status::internal(format!("{err:#}")))?;
        Ok(Response::new(api::SetPolicyResponse {}))
    }

    async fn get_policy_status(
        &self,
        _: Request<api::GetPolicyStatusRequest>,
    ) -> Result<Response<api::GetPolicyStatusResponse>, Status> {
        self.query(Query::PolicyStatus).await
    }

    async fn get_status(
        &self,
        _: Request<api::GetStatusRequest>,
    ) -> Result<Response<api::GetStatusResponse>, Status> {
        self.query(Query::Status).await
    }

    async fn get_report(
        &self,
        request: Request<api::GetReportRequest>,
    ) -> Result<Response<api::GetReportResponse>, Status> {
        let patch = request.into_inner().patch;
        let asked = patch.clone();
        let report = self.query(|reply| Query::Report(patch, reply)).await?;
        match (report.into_inner(), asked) {
            (Some(report), _) => Ok(Response::new(report)),
            (None, asked) => Err(Status::not_found(format!(
                "patch {} is not in the current policy",
                asked.unwrap_or_default()
            ))),
        }
    }

    async fn get_incidents(
        &self,
        request: Request<api::GetIncidentsRequest>,
    ) -> Result<Response<api::GetIncidentsResponse>, Status> {
        let request = request.into_inner();
        self.query(|reply| Query::Incidents(request, reply)).await
    }

    type WatchIncidentsStream = ReceiverStream<Result<api::GetIncidentsResponse, Status>>;

    async fn watch_incidents(
        &self,
        request: Request<api::GetIncidentsRequest>,
    ) -> Result<Response<Self::WatchIncidentsStream>, Status> {
        // One batch waits for the caller; the next is read only after it was taken.
        let (stream, batches) = mpsc::channel(1);
        tokio::spawn(watch_incidents(
            self.queries.clone(),
            self.filed.clone(),
            request.into_inner(),
            stream,
        ));
        Ok(Response::new(ReceiverStream::new(batches)))
    }
}

// Leave any replacement at the same path alone on shutdown.
struct SocketFile(PathBuf, fs::Metadata);

impl Drop for SocketFile {
    fn drop(&mut self) {
        if let Ok(meta) = fs::symlink_metadata(&self.0) {
            if (meta.dev(), meta.ino()) == (self.1.dev(), self.1.ino()) {
                let _ = fs::remove_file(&self.0);
            }
        }
    }
}

/// Accept only peers with the socket owner's UID.
async fn incoming(path: &Path) -> io::Result<impl Stream<Item = io::Result<UnixStream>> + Unpin> {
    // Recover a socket left by a crashed agent, never a regular file or live listener.
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_socket()
            && matches!(UnixStream::connect(path).await, Err(e) if e.kind() == ErrorKind::ConnectionRefused)
        {
            fs::remove_file(path)?;
        }
    }
    let listener = UnixListener::bind(path)?;
    let socket = SocketFile(path.to_owned(), fs::symlink_metadata(path)?);
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(
        UnixListenerStream::new(listener).filter(move |result| match result {
            Ok(stream) => stream
                .peer_cred()
                .is_ok_and(|cred| cred.uid() == socket.1.uid()),
            Err(_) => true,
        }),
    )
}
