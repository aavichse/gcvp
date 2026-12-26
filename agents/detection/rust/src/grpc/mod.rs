//! Local VP Control server. The worker runtime owns the listener and connections.

use self::query::Query;
use std::fs;
use std::io::{self, ErrorKind};
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::mpsc;
use tokio_stream::{wrappers::UnixListenerStream, Stream, StreamExt};
use tonic::transport::Server;

pub mod api {
    tonic::include_proto!("vp.v1");
}

mod query;
mod service;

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
        .add_service(api::vp_control_server::VpControlServer::new(
            service::Control(queries),
        ))
        .serve_with_incoming(incoming)
        .await?;
    Ok(())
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

// Preserve the nested JSON shape in diagnostic details, while using a
// string on the wire so worker-specific integer values remain lossless.
mod extended_info {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    use serde_json::Value;
    pub fn serialize<S: Serializer>(s: &str, serializer: S) -> Result<S::Ok, S::Error> {
        serde_json::from_str::<Value>(s)
            .map_err(serde::ser::Error::custom)?
            .serialize(serializer)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<String, D::Error> {
        Ok(Value::deserialize(d)?.to_string())
    }
}
