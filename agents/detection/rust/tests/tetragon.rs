mod common;

use darust::tetragon::api::fine_guidance_sensors_server::{
    FineGuidanceSensors, FineGuidanceSensorsServer,
};
use darust::tetragon::api::*;
use darust::tetragon::TetragonClient;
use tokio::net::UnixListener;
use tokio_stream::wrappers::UnixListenerStream;
use tonic::{Code, Request, Response, Status};

struct Mock(Result<Vec<TracingPolicyStatus>, Status>);

#[tonic::async_trait]
impl FineGuidanceSensors for Mock {
    type GetEventsStream = tokio_stream::Empty<Result<GetEventsResponse, Status>>;

    async fn get_events(
        &self,
        _: Request<GetEventsRequest>,
    ) -> Result<Response<Self::GetEventsStream>, Status> {
        Err(Status::unimplemented("no events"))
    }

    async fn add_tracing_policy(
        &self,
        _: Request<AddTracingPolicyRequest>,
    ) -> Result<Response<AddTracingPolicyResponse>, Status> {
        Err(Status::unimplemented("read-only mock"))
    }

    async fn delete_tracing_policy(
        &self,
        _: Request<DeleteTracingPolicyRequest>,
    ) -> Result<Response<DeleteTracingPolicyResponse>, Status> {
        Err(Status::unimplemented("read-only mock"))
    }

    async fn get_version(
        &self,
        _: Request<GetVersionRequest>,
    ) -> Result<Response<GetVersionResponse>, Status> {
        Ok(Response::new(GetVersionResponse {
            version: "v1.8.0".into(),
        }))
    }

    async fn list_tracing_policies(
        &self,
        _: Request<ListTracingPoliciesRequest>,
    ) -> Result<Response<ListTracingPoliciesResponse>, Status> {
        Ok(Response::new(ListTracingPoliciesResponse {
            policies: self.0.clone()?,
        }))
    }

    async fn get_info(
        &self,
        _: Request<GetInfoRequest>,
    ) -> Result<Response<GetInfoResponse>, Status> {
        Err(Status::unimplemented("no capability probes"))
    }
}

async fn connect(mock: Mock) -> TetragonClient {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("daemon.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    tokio::spawn(async move {
        tonic::transport::Server::builder()
            .add_service(FineGuidanceSensorsServer::new(mock))
            .serve_with_incoming(UnixListenerStream::new(listener))
            .await
            .unwrap();
    });
    TetragonClient::connect(&socket).await.unwrap()
}

#[tokio::test]
async fn reads_version_and_policies_over_unix_socket() {
    for policies in [
        vec![],
        vec![TracingPolicyStatus {
            name: "demo".into(),
            state: 1,
            ..Default::default()
        }],
    ] {
        let mut client = connect(Mock(Ok(policies.clone()))).await;
        assert_eq!(client.get_version().await.unwrap(), "v1.8.0");
        assert_eq!(client.list_tracing_policies().await.unwrap(), policies);
    }
}

#[tokio::test]
async fn propagates_rpc_failure() {
    let mut client = connect(Mock(Err(Status::permission_denied("denied")))).await;
    let err = client.list_tracing_policies().await.unwrap_err();
    assert_eq!(err.code(), Code::PermissionDenied);
}

#[tokio::test]
async fn missing_socket_is_unavailable() {
    let dir = tempfile::tempdir().unwrap();
    let result = TetragonClient::connect(&dir.path().join("missing.sock")).await;
    assert!(matches!(result, Err(e) if e.code() == Code::Unavailable));
}

#[tokio::test]
async fn stalled_peer_hits_deadline() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("stalled.sock");
    // Leave the listener open without serving HTTP/2.
    let _listener = UnixListener::bind(&socket).unwrap();
    let err = match TetragonClient::connect(&socket).await {
        Ok(mut client) => client.get_version().await.unwrap_err(),
        Err(err) => err,
    };
    assert_eq!(err.code(), Code::DeadlineExceeded);
}
