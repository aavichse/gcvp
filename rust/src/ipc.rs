//! Read-only VP diagnostics. One newline-terminated request and JSON reply per connection.
use crate::{command, patch::PatchManager};
use serde_json::json;
use std::fs;
use std::io::{self, ErrorKind};
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::PathBuf;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;

pub(crate) struct Request {
    command: String,
    reply: oneshot::Sender<serde_json::Value>,
}

impl Request {
    pub fn respond(self, manager: &PatchManager) {
        if self.reply.is_closed() {
            return;
        }
        let value = match self.command.trim() {
            "dump policy" => json!({"policy": command::current_policy()}),
            "dump packages" => manager.dump_packages(),
            "dump incidents" => manager.incidents.dump(),
            "dump patches" => manager.dump_patches(),
            _ => {
                json!({"error": "expected dump policy, dump packages, dump patches or dump incidents"})
            }
        };
        let _ = self.reply.send(value);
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

pub(crate) fn start(path: PathBuf) -> mpsc::Receiver<Request> {
    let (tx, rx) = mpsc::channel(8);
    tokio::spawn(async move {
        if let Err(err) = serve(path.clone(), tx).await {
            log::warn!("VP diagnostics unavailable at {}: {err}", path.display());
        }
    });
    rx
}

async fn serve(path: PathBuf, tx: mpsc::Sender<Request>) -> io::Result<()> {
    // Recover a socket left by a crashed agent, never a regular file or live listener.
    if let Ok(meta) = fs::symlink_metadata(&path) {
        if meta.file_type().is_socket()
            && matches!(UnixStream::connect(&path).await, Err(e) if e.kind() == ErrorKind::ConnectionRefused)
        {
            fs::remove_file(&path)?;
        }
    }
    let listener = UnixListener::bind(&path)?;
    let meta = fs::symlink_metadata(&path)?;
    let owner = meta.uid();
    let _guard = SocketFile(path.clone(), meta);
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
    log::info!("VP diagnostics listening at {}", path.display());

    // Slow clients must never block policy processing or status polling.
    let mut clients = JoinSet::new();
    loop {
        tokio::select! {
            Some(_) = clients.join_next(), if !clients.is_empty() => {}
            result = listener.accept(), if clients.len() < 8 => {
                let (stream, _) = result?;
                if stream.peer_cred().is_ok_and(|cred| cred.uid() == owner) {
                    clients.spawn(tokio::time::timeout(Duration::from_secs(5), handle(stream, tx.clone())));
                }
            }
        }
    }
}

async fn handle(mut stream: UnixStream, tx: mpsc::Sender<Request>) -> io::Result<()> {
    let mut line = Vec::new();
    BufReader::new((&mut stream).take(129))
        .read_until(b'\n', &mut line)
        .await?;
    let value = match String::from_utf8(line) {
        Ok(command) if command.len() <= 128 => {
            let (reply, rx) = oneshot::channel();
            tx.send(Request { command, reply })
                .await
                .map_err(|_| ErrorKind::BrokenPipe)?;
            rx.await.map_err(|_| ErrorKind::BrokenPipe)?
        }
        _ => json!({"error": "expected a UTF-8 command of at most 128 bytes including newline"}),
    };
    let mut bytes = serde_json::to_vec(&value)?;
    bytes.push(b'\n');
    stream.write_all(&bytes).await
}
