//! Read requests handled by the single owner of PatchManager.
use super::api::*;
use crate::{
    patch::{HandlerState, PatchManager},
    policy,
};
use tokio::sync::oneshot;

pub(crate) type Reply<T> = oneshot::Sender<serde_json::Result<T>>;
pub(crate) enum Query {
    GetPolicy(Reply<GetPolicyResponse>),
    ListPackages(Reply<ListPackagesResponse>),
    ListPatches(Reply<ListPatchesResponse>),
    ListInstances(Option<String>, Reply<ListInstancesResponse>),
    ListIncidents(Reply<ListIncidentsResponse>),
    ListHandlers(Reply<ListHandlersResponse>),
}

fn answer<T>(reply: Reply<T>, read: impl FnOnce() -> serde_json::Result<T>) {
    if !reply.is_closed() {
        let _ = reply.send(read());
    }
}

impl Query {
    pub fn respond(self, manager: &PatchManager) {
        match self {
            Self::GetPolicy(tx) => answer(tx, || {
                let current = policy::current_policy();
                let resolution = current
                    .packages
                    .iter()
                    .map(|id| (id.clone(), manager.resolution(id).into()))
                    .collect();
                let modes = current
                    .modes
                    .into_iter()
                    .map(|(id, mode)| {
                        let wire = match mode {
                            policy::Mode::Monitor => Mode::Monitor,
                            policy::Mode::Enforce => Mode::Enforce,
                        };
                        (id, wire as i32)
                    })
                    .collect();
                Ok(GetPolicyResponse {
                    policy: Some(VpPolicy {
                        packages: current.packages,
                        modes,
                    }),
                    resolution,
                })
            }),
            Self::ListPackages(tx) => answer(tx, || {
                Ok(ListPackagesResponse {
                    packages: manager
                        .package_rows(false)
                        .into_iter()
                        .map(serde_json::from_value)
                        .collect::<Result<_, _>>()?,
                })
            }),
            Self::ListPatches(tx) => answer(tx, || {
                Ok(ListPatchesResponse {
                    patches: manager
                        .package_rows(true)
                        .into_iter()
                        .map(serde_json::from_value)
                        .collect::<Result<_, _>>()?,
                })
            }),
            Self::ListInstances(worker, tx) => answer(tx, || {
                Ok(ListInstancesResponse {
                    instances: manager
                        .instance_rows(worker.as_deref())
                        .into_iter()
                        .map(serde_json::from_value)
                        .collect::<Result<_, _>>()?,
                })
            }),
            Self::ListIncidents(tx) => {
                answer(tx, || serde_json::from_value(manager.incidents.dump()))
            }
            Self::ListHandlers(tx) => answer(tx, || {
                let handlers = manager
                    .handler_health()
                    .iter()
                    .map(|(&worker, health)| {
                        let (status, error) = match &health.state {
                            HandlerState::Healthy => ("healthy", None),
                            HandlerState::Unhealthy { error } => ("unhealthy", Some(error.clone())),
                            HandlerState::InitFailed { error } => {
                                ("init_failed", Some(error.clone()))
                            }
                        };
                        HandlerHealth {
                            worker: worker.into(),
                            status: status.into(),
                            checked_at_unix: health.checked_at_unix,
                            error,
                        }
                    })
                    .collect();
                Ok(ListHandlersResponse { handlers })
            }),
        }
    }
}
