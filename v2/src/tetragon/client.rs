//! The RPCs of the local Tetragon daemon that the worker uses.
use std::path::Path;
use std::time::Duration;
use tokio::time::timeout;
use tonic::transport::{Channel, Endpoint};
use tonic::Status;

pub mod api {
    tonic::include_proto!("tetragon");
}

use api::fine_guidance_sensors_client::FineGuidanceSensorsClient;
use api::{GetVersionRequest, ListTracingPoliciesRequest, TracingPolicyStatus};

const DEADLINE: Duration = Duration::from_secs(5);

pub struct TetragonClient(FineGuidanceSensorsClient<Channel>);

/// An error with the errors that caused it, so "transport error" also says why.
fn causes(error: &dyn std::error::Error) -> String {
    let mut text = error.to_string();
    let mut last = text.clone();
    let mut source = error.source();
    while let Some(cause) = source {
        // Wrappers often repeat the message of what they wrap.
        let message = cause.to_string();
        if message != last {
            text = format!("{text}: {message}");
            last = message;
        }
        source = cause.source();
    }
    text
}

impl TetragonClient {
    pub async fn connect(socket: &Path) -> Result<Self, Status> {
        let path = socket
            .to_str()
            .ok_or_else(|| Status::invalid_argument("socket path is not UTF-8"))?;
        let endpoint = Endpoint::from_shared(format!("unix://{path}"))
            .map_err(|e| Status::invalid_argument(e.to_string()))?;
        let channel = timeout(DEADLINE, endpoint.connect())
            .await
            .map_err(|_| Status::deadline_exceeded("connect timed out"))?
            .map_err(|e| Status::unavailable(format!("connect failed: {}", causes(&e))))?;
        Ok(Self(FineGuidanceSensorsClient::new(channel)))
    }

    pub async fn get_version(&mut self) -> Result<String, Status> {
        let response = timeout(DEADLINE, self.0.get_version(GetVersionRequest {}))
            .await
            .map_err(|_| Status::deadline_exceeded("GetVersion timed out"))??;
        Ok(response.into_inner().version)
    }

    /// Whether the capability probe `name` is enabled. A probe that is missing, listed twice
    /// or without a value is an error: its state is unknown, not false.
    pub async fn probe_enabled(&mut self, name: &str) -> Result<bool, Status> {
        let response = timeout(DEADLINE, self.0.get_info(api::GetInfoRequest {}))
            .await
            .map_err(|_| Status::deadline_exceeded("GetInfo timed out"))??;
        let mut probes = response
            .into_inner()
            .probes
            .into_iter()
            .filter(|probe| probe.name == name);
        let probe = probes
            .next()
            .ok_or_else(|| Status::not_found(format!("GetInfo did not report probe {name}")))?;
        if probes.next().is_some() {
            return Err(Status::data_loss(format!(
                "GetInfo reported duplicate probes for {name}"
            )));
        }
        probe.enabled.map(|enabled| enabled.value).ok_or_else(|| {
            Status::not_found(format!("GetInfo did not report a value for probe {name}"))
        })
    }

    pub async fn add_tracing_policy(&mut self, yaml: String, domain: &str) -> Result<(), Status> {
        timeout(
            DEADLINE,
            self.0.add_tracing_policy(api::AddTracingPolicyRequest {
                yaml,
                domain: domain.to_owned(),
            }),
        )
        .await
        .map_err(|_| Status::deadline_exceeded("AddTracingPolicy timed out"))??;
        Ok(())
    }

    pub async fn delete_tracing_policy(&mut self, name: &str, domain: &str) -> Result<(), Status> {
        timeout(
            DEADLINE,
            self.0
                .delete_tracing_policy(api::DeleteTracingPolicyRequest {
                    name: name.to_owned(),
                    namespace: String::new(),
                    domain: domain.to_owned(),
                }),
        )
        .await
        .map_err(|_| Status::deadline_exceeded("DeleteTracingPolicy timed out"))??;
        Ok(())
    }

    /// The events of the tracing policies called `policy_names`, as a stream.
    pub async fn events(
        &mut self,
        policy_names: Vec<String>,
    ) -> Result<tonic::Streaming<api::GetEventsResponse>, Status> {
        // An empty filter would let through every event of the host.
        if policy_names.is_empty() {
            return Err(Status::invalid_argument("no tracing policy to read the events of"));
        }
        let request = api::GetEventsRequest {
            allow_list: vec![api::Filter { policy_names }],
        };
        // No deadline: Tetragon may answer only with the first event, so a deadline would
        // cancel a healthy stream that is quiet.
        Ok(self.0.get_events(request).await?.into_inner())
    }

    pub async fn list_tracing_policies(&mut self) -> Result<Vec<TracingPolicyStatus>, Status> {
        let response = timeout(
            DEADLINE,
            self.0.list_tracing_policies(ListTracingPoliciesRequest {}),
        )
        .await
        .map_err(|_| Status::deadline_exceeded("ListTracingPolicies timed out"))??;
        Ok(response.into_inner().policies)
    }
}
