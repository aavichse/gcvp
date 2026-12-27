use super::api::{self, vp_control_server::VpControl, ApplyPolicyResponse};
use super::query::{Query, Reply};
use crate::policy::{self, Mode, VpPolicy};
use tonic::{Request, Response, Status};

use tokio::sync::{mpsc, oneshot};
pub(super) struct Control(pub mpsc::Sender<Query>);
impl Control {
    async fn query<T>(&self, make: impl FnOnce(Reply<T>) -> Query) -> Result<Response<T>, Status> {
        let (tx, rx) = oneshot::channel();
        self.0.try_send(make(tx)).map_err(|err| match err {
            mpsc::error::TrySendError::Full(_) => {
                Status::resource_exhausted("diagnostics queue full")
            }
            mpsc::error::TrySendError::Closed(_) => Status::unavailable("worker stopped"),
        })?;
        tokio::time::timeout(std::time::Duration::from_secs(5), rx)
            .await
            .map_err(|_| Status::deadline_exceeded("worker busy"))?
            .map_err(|_| Status::unavailable("worker stopped"))?
            .map(Response::new)
            .map_err(|e| Status::internal(e.to_string()))
    }
}

#[tonic::async_trait]
impl VpControl for Control {
    async fn apply_policy(
        &self,
        request: Request<api::VpPolicy>,
    ) -> Result<Response<ApplyPolicyResponse>, Status> {
        let api::VpPolicy {
            packages,
            mut modes,
        } = request.into_inner();
        let mut policy = VpPolicy {
            packages,
            ..Default::default()
        };
        for package in &policy.packages {
            let Some((id, value)) = modes.remove_entry(package) else {
                continue;
            };
            let mode = match api::Mode::try_from(value) {
                Ok(api::Mode::Default) => continue,
                Ok(api::Mode::Monitor) => Mode::Monitor,
                Ok(api::Mode::Enforce) => Mode::Enforce,
                Err(_) => return Err(Status::invalid_argument("unknown package mode")),
            };
            policy.modes.insert(id, mode);
        }
        if !modes.is_empty() {
            return Err(Status::invalid_argument("mode for an unassigned package"));
        }
        policy::apply_policy(policy).map_err(|err| Status::invalid_argument(err.to_string()))?;
        Ok(Response::new(ApplyPolicyResponse {}))
    }
    async fn get_policy(
        &self,
        _: Request<api::GetPolicyRequest>,
    ) -> Result<Response<api::GetPolicyResponse>, Status> {
        self.query(Query::GetPolicy).await
    }
    async fn list_packages(
        &self,
        _: Request<api::ListPackagesRequest>,
    ) -> Result<Response<api::ListPackagesResponse>, Status> {
        self.query(Query::ListPackages).await
    }
    async fn list_patches(
        &self,
        _: Request<api::ListPatchesRequest>,
    ) -> Result<Response<api::ListPatchesResponse>, Status> {
        self.query(Query::ListPatches).await
    }
    async fn list_instances(
        &self,
        request: Request<api::ListInstancesRequest>,
    ) -> Result<Response<api::ListInstancesResponse>, Status> {
        self.query(|tx| Query::ListInstances(request.into_inner().worker, tx))
            .await
    }
    async fn list_incidents(
        &self,
        _: Request<api::ListIncidentsRequest>,
    ) -> Result<Response<api::ListIncidentsResponse>, Status> {
        self.query(Query::ListIncidents).await
    }
    async fn list_handlers(
        &self,
        _: Request<api::ListHandlersRequest>,
    ) -> Result<Response<api::ListHandlersResponse>, Status> {
        self.query(Query::ListHandlers).await
    }
}
