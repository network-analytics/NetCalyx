// Copyright (C) 2026-present The NetCalyx Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//    http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or
// implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use crate::admin_api::{AdminApiError, AdminApiState, LogDetail};
use axum::extract::{Path, State};
use axum::routing::get;
use axum::{Extension, Json, Router};
use netcalyx_yang_push::validation::{ClearCacheReport, YangPushCacheSnapshot};
use std::net::IpAddr;

pub(super) fn yang_push_routes() -> Router<AdminApiState> {
    Router::new().nest("/validation", yang_push_validation_routes())
}

fn yang_push_validation_routes() -> Router<AdminApiState> {
    Router::new()
        .route(
            "/cache",
            get(get_yang_push_cache).delete(clear_yang_push_cache),
        )
        .route(
            "/cache/{peer_ip}",
            get(get_yang_push_cache).delete(clear_yang_push_cache),
        )
}

async fn get_yang_push_cache(
    peer_ip: Option<Path<IpAddr>>,
    State(state): State<AdminApiState>,
) -> Result<Json<YangPushCacheSnapshot>, AdminApiError> {
    let peer_ip = peer_ip.map(|Path(peer_ip)| peer_ip);
    match state
        .handles
        .udp_notif_pipelines
        .validation
        .get()
        .and_then(Option::as_ref)
    {
        Some(handle) => tokio::time::timeout(state.timeout, handle.get_yang_push_cache(peer_ip))
            .await
            .map_err(|_| AdminApiError::Timeout)?
            .map(Json)
            .map_err(AdminApiError::GetCache),
        None => Err(AdminApiError::ValidationActorNotAvailable),
    }
}

async fn clear_yang_push_cache(
    peer_ip: Option<Path<IpAddr>>,
    State(state): State<AdminApiState>,
) -> Result<(Extension<LogDetail>, Json<ClearCacheReport>), AdminApiError> {
    let peer_ip = peer_ip.map(|Path(peer_ip)| peer_ip);
    match state
        .handles
        .udp_notif_pipelines
        .validation
        .get()
        .and_then(Option::as_ref)
    {
        Some(handle) => {
            let report = tokio::time::timeout(state.timeout, handle.clear_yang_push_cache(peer_ip))
                .await
                .map_err(|_| AdminApiError::Timeout)?
                .map_err(AdminApiError::ClearCache)?;
            let detail = format!(
                "cleared_peers={:?} skipped_peers={:?}",
                report.cleared_peers, report.skipped_peers,
            );
            Ok((Extension(LogDetail(detail)), Json(report)))
        }
        None => Err(AdminApiError::ValidationActorNotAvailable),
    }
}
