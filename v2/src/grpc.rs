//! Local VP Control server. The VP thread's runtime owns the listener and connections.

use crate::assignment::Instance;
use crate::manager::PatchManager;
use std::fs;
use std::io::{self, ErrorKind};
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{mpsc, oneshot};
use tokio_stream::{wrappers::UnixListenerStream, Stream, StreamExt};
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
        }
    }
}

/// The health of every worker, as of the patch manager's last check.
pub fn status(manager: &PatchManager) -> api::GetStatusResponse {
    let unix = |time: SystemTime| {
        time.duration_since(UNIX_EPOCH)
            .map_or(0, |since_epoch| since_epoch.as_secs())
    };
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
            },
            // Registered, and not asked yet.
            None => api::WorkerStatus {
                worker: kind.name().to_owned(),
                health: "Unknown".to_owned(),
                ..Default::default()
            },
        })
        .collect();
    api::GetStatusResponse { workers }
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

pub(crate) fn start(path: PathBuf, queries: mpsc::Sender<Query>) {
    tokio::spawn(async move {
        if let Err(err) = serve(&path, queries).await {
            log::warn!("VP gRPC unavailable at {}: {err:#}", path.display());
        }
    });
}

async fn serve(path: &Path, queries: mpsc::Sender<Query>) -> anyhow::Result<()> {
    let incoming = incoming(path).await?;
    log::info!("VP gRPC listening at {}", path.display());
    Server::builder()
        .add_service(VpControlServer::new(Control(queries)))
        .serve_with_incoming(incoming)
        .await?;
    Ok(())
}

struct Control(mpsc::Sender<Query>);

impl Control {
    /// Ask the VP thread and wait for its answer.
    async fn query<T>(
        &self,
        make: impl FnOnce(oneshot::Sender<T>) -> Query,
    ) -> Result<Response<T>, Status> {
        let (reply, answer) = oneshot::channel();
        self.0.try_send(make(reply)).map_err(|err| match err {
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
