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

mod yang_push;

use crate::config::AdminApiConfig;
use anyhow::anyhow;
use axum::extract::{ConnectInfo, MatchedPath, Request, State};
use axum::http::{Extensions, Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use axum_server::tls_rustls::RustlsConfig;
use netcalyx_yang_push::validation::{
    ValidationActorError, ValidationActorHandle, ValidationActorHandleError,
};
use opentelemetry::KeyValue;
use serde::Serialize;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use tracing::{error, info, warn};

/// Actor handles across all UDP-Notif pipelines, grouped by actor type. Set
/// once after pipeline setup; `None` if no actor is configured.
#[derive(Debug, Clone, Default)]
pub struct UdpNotifHandles {
    pub validation: Arc<OnceLock<Option<ValidationActorHandle>>>,
}

/// Actor handles the admin API operates on, grouped by pipeline types.
#[derive(Debug, Clone, Default)]
pub struct AdminApiHandles {
    pub udp_notif_pipelines: UdpNotifHandles,
}

/// Shared state of the admin API handlers.
#[derive(Debug, Clone)]
struct AdminApiState {
    handles: AdminApiHandles,
    stats: AdminApiStats,
    access_token: String,
    timeout: Duration,
}

/// OpenTelemetry metrics of the admin API.
#[derive(Debug, Clone)]
struct AdminApiStats {
    received: opentelemetry::metrics::Counter<u64>,
    replied: opentelemetry::metrics::Counter<u64>,
    request_duration: opentelemetry::metrics::Histogram<f64>,
}

impl AdminApiStats {
    fn new(meter: opentelemetry::metrics::Meter) -> Self {
        let received = meter
            .u64_counter("netcalyx.admin_api.received")
            .with_description("Number of HTTP requests received by the admin API")
            .build();
        let replied = meter
            .u64_counter("netcalyx.admin_api.replied")
            .with_description("Number of HTTP responses sent by the admin API")
            .build();
        let request_duration = meter
            .f64_histogram("netcalyx.admin_api.duration")
            .with_description("Processing duration of admin API requests")
            .with_unit("s")
            .with_boundaries(vec![
                0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0,
            ])
            .build();
        Self {
            received,
            replied,
            request_duration,
        }
    }
}

/// Errors returned by the admin API handlers.
#[derive(Debug, strum_macros::Display)]
enum AdminApiError {
    #[strum(to_string = "Failed to fetch YANG-Push cache")]
    GetCache(ValidationActorHandleError),

    #[strum(to_string = "Failed to clear YANG-Push cache")]
    ClearCache(ValidationActorHandleError),

    #[strum(to_string = "Validation actor not available")]
    ValidationActorNotAvailable,

    #[strum(to_string = "Admin API request timed out")]
    Timeout,
}

/// JSON body returned for failed admin API requests.
#[derive(Debug, Serialize)]
struct ErrorResponse {
    error: String,
}

/// Extra context for the per-request log line, set on the response by whoever
/// knows it (rejection reason, error cause, cache clear result).
#[derive(Debug, Clone)]
struct LogDetail(String);

impl IntoResponse for AdminApiError {
    fn into_response(self) -> Response {
        let (status, message) = match &self {
            AdminApiError::GetCache(err) | AdminApiError::ClearCache(err) => match err {
                ValidationActorHandleError::ActorErr(ValidationActorError::PeerNotFound(_)) => {
                    (StatusCode::NOT_FOUND, err.to_string())
                }

                ValidationActorHandleError::ActorErr(ValidationActorError::SchemaFetchPending(
                    _,
                )) => (StatusCode::CONFLICT, err.to_string()),

                _ => (StatusCode::INTERNAL_SERVER_ERROR, format!("{self}: {err}")),
            },

            AdminApiError::ValidationActorNotAvailable => {
                (StatusCode::SERVICE_UNAVAILABLE, self.to_string())
            }

            AdminApiError::Timeout => (StatusCode::GATEWAY_TIMEOUT, self.to_string()),
        };
        let mut response = (
            status,
            Json(ErrorResponse {
                error: message.clone(),
            }),
        )
            .into_response();

        response.extensions_mut().insert(LogDetail(message));
        response
    }
}

/// Runs the HTTPS admin REST API.
pub async fn serve(
    config: AdminApiConfig,
    handles: AdminApiHandles,
    meter: opentelemetry::metrics::Meter,
) -> anyhow::Result<()> {
    info!("Starting HTTPS admin API");

    let address = config.address;
    let stats = AdminApiStats::new(meter);
    let state = AdminApiState {
        handles,
        stats,
        access_token: config.access_token,
        timeout: config.timeout,
    };

    let app = router(state);

    let tls_config = RustlsConfig::from_pem_file(&config.tls_cert_path, &config.tls_key_path)
        .await
        .map_err(|err| anyhow!("Error loading Admin API TLS certificate and key: {err}"))?;
    let listener = tokio::net::TcpListener::bind(address)
        .await
        .and_then(tokio::net::TcpListener::into_std)
        .map_err(|err| anyhow!("Error binding Admin API to {address}: {err}"))?;
    info!(%address, "HTTPS admin API listening");
    axum_server::from_tcp_rustls(listener, tls_config)?
        .serve(app.into_make_service_with_connect_info::<SocketAddr>())
        .await?;

    Ok(())
}

fn router(state: AdminApiState) -> Router {
    Router::new()
        .nest("/v1", v1_routes())
        .layer(middleware::from_fn_with_state(
            state.clone(),
            authorize_admin_api_request,
        ))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            record_request_metrics,
        ))
        .layer(middleware::from_fn(log_request))
        .with_state(state)
}

fn v1_routes() -> Router<AdminApiState> {
    Router::new()
        .route("/health", get(health))
        .nest("/yang-push", yang_push::yang_push_routes())
}

async fn health() -> StatusCode {
    StatusCode::OK
}

fn client_ip(extensions: &Extensions) -> Option<IpAddr> {
    extensions
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ConnectInfo(addr)| addr.ip().to_canonical())
}

/// Matched route template of the request (e.g.
/// `/v1/yang-push/validation/cache/{peer_ip}`), if available.
fn route(extensions: &Extensions) -> Option<String> {
    extensions
        .get::<MatchedPath>()
        .map(|path| path.as_str().to_owned())
}

/// Maps methods not recognized by the HTTP semantic conventions to `_OTHER`.
fn http_request_method(method: &Method) -> &str {
    match method.as_str() {
        "CONNECT" | "DELETE" | "GET" | "HEAD" | "OPTIONS" | "PATCH" | "POST" | "PUT" | "QUERY"
        | "TRACE" => method.as_str(),
        _ => "_OTHER",
    }
}

/// Counts requests and replies and measures processing duration per route and
/// method using HTTP semantic-convention attribute names. Uses route templates
/// (e.g. `/v1/yang-push/validation/cache/{peer_ip}`) instead of raw URIs to
/// keep label cardinality bounded.
async fn record_request_metrics(
    State(state): State<AdminApiState>,
    req: Request,
    next: Next,
) -> Response {
    let stats = &state.stats;
    let route_attr = route(req.extensions()).map(|route| KeyValue::new("http.route", route));
    let method_attr = KeyValue::new(
        "http.request.method",
        http_request_method(req.method()).to_owned(),
    );
    let mut request_attrs = vec![method_attr];
    if let Some(route_attr) = &route_attr {
        request_attrs.push(route_attr.clone());
    }
    stats.received.add(1, &request_attrs);

    let start = Instant::now();
    let response = next.run(req).await;
    let elapsed = start.elapsed().as_secs_f64();

    let status_attr = KeyValue::new(
        "http.response.status_code",
        i64::from(response.status().as_u16()),
    );
    let mut response_attrs = request_attrs;
    response_attrs.push(status_attr);
    stats.request_duration.record(elapsed, &response_attrs);
    stats.replied.add(1, &response_attrs);

    response
}

/// Logs each request once, after it has been handled, with its client IP, path
/// and an optional [`LogDetail`] set by the handler. The level follows the
/// outcome: `error` for 5xx, `warn` for 401, else `info`.
async fn log_request(req: Request, next: Next) -> Response {
    let client_ip = client_ip(req.extensions()).map(|ip| ip.to_string());
    let method = req.method().clone();
    let path = req.uri().path().to_owned();

    let response = next.run(req).await;

    let status = response.status();
    let detail = response
        .extensions()
        .get::<LogDetail>()
        .map(|detail| detail.0.as_str());
    macro_rules! log_request {
        ($level:ident) => {
            $level!(
                client_ip,
                %method,
                path,
                status = status.as_u16(),
                detail,
                "Handled admin API request"
            )
        };
    }
    if status.is_server_error() {
        log_request!(error);
    } else if status == StatusCode::UNAUTHORIZED {
        log_request!(warn);
    } else {
        log_request!(info);
    }

    response
}

/// Rejects requests without a valid `Authorization: Bearer <token>` header.
async fn authorize_admin_api_request(
    State(state): State<AdminApiState>,
    req: Request,
    next: Next,
) -> Response {
    let reason = match req.headers().get(header::AUTHORIZATION) {
        None => "missing_authorization_header",
        Some(value) => match value.to_str().ok().and_then(|v| v.strip_prefix("Bearer ")) {
            None => "malformed_authorization_header",

            Some(token)
                if constant_time_eq::constant_time_eq(
                    token.as_bytes(),
                    state.access_token.as_bytes(),
                ) =>
            {
                return next.run(req).await;
            }

            Some(_) => "invalid_token",
        },
    };

    let mut response = (
        StatusCode::UNAUTHORIZED,
        [(header::WWW_AUTHENTICATE, "Bearer")],
        Json(ErrorResponse {
            error: "Unauthorized".to_string(),
        }),
    )
        .into_response();
    response
        .extensions_mut()
        .insert(LogDetail(reason.to_string()));
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::{Body, to_bytes};
    use axum::http::Method;
    use netcalyx_udp_notif_service::UdpNotifRequest;
    use tower::ServiceExt;

    const TOKEN: &str = "secret";

    /// Router without a configured validation actor.
    fn app() -> Router {
        app_with(None)
    }

    /// Router backed by a real validation actor with an empty cache. Get/clear
    /// behaviour is tested in the validation actor, the route tests only
    /// check that the right actor method is called.
    fn app_with_actor() -> (Router, async_channel::Sender<Arc<UdpNotifRequest>>) {
        let (udp_notif_tx, udp_notif_rx) = async_channel::bounded(1);
        let (validated_tx, _validated_rx) = async_channel::bounded(1);
        let (yang_schema_cmd_tx, _yang_schema_cmd_rx) = async_channel::bounded(1);
        let (_join_handle, handle) = ValidationActorHandle::new(
            1,
            1,
            1,
            true,
            udp_notif_rx,
            validated_tx,
            yang_schema_cmd_tx,
            either::Left(opentelemetry::global::meter("test")),
        )
        .unwrap();
        (app_with(Some(handle)), udp_notif_tx)
    }

    fn app_with(validation: Option<ValidationActorHandle>) -> Router {
        let handles = AdminApiHandles::default();
        handles
            .udp_notif_pipelines
            .validation
            .set(validation)
            .unwrap();
        router(AdminApiState {
            handles,
            stats: AdminApiStats::new(opentelemetry::global::meter("test")),
            access_token: TOKEN.to_string(),
            timeout: Duration::from_secs(5),
        })
    }

    fn request(method: Method, uri: &str, authorization: Option<&str>) -> Request {
        let mut builder = Request::builder().method(method).uri(uri);
        if let Some(value) = authorization {
            builder = builder.header(header::AUTHORIZATION, value);
        }
        builder.body(Body::empty()).unwrap()
    }

    fn bearer() -> String {
        format!("Bearer {TOKEN}")
    }

    async fn body_json(response: Response) -> serde_json::Value {
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        serde_json::from_slice(&body).unwrap()
    }

    async fn error_message(response: Response) -> String {
        body_json(response).await["error"]
            .as_str()
            .unwrap()
            .to_string()
    }

    #[tokio::test]
    async fn test_admin_api_health_with_valid_token() {
        let response = app()
            .oneshot(request(Method::GET, "/v1/health", Some(&bearer())))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn test_admin_api_missing_token_unauthorized() {
        let response = app()
            .oneshot(request(Method::GET, "/v1/health", None))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(response.headers()[header::WWW_AUTHENTICATE], "Bearer");
        assert_eq!(error_message(response).await, "Unauthorized");
    }

    #[tokio::test]
    async fn test_admin_api_wrong_token_unauthorized() {
        let response = app()
            .oneshot(request(Method::GET, "/v1/health", Some("Bearer wrong")))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn test_admin_api_cache_without_validation_actor_unavailable() {
        let response = app()
            .oneshot(request(
                Method::GET,
                "/v1/yang-push/validation/cache",
                Some(&bearer()),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            error_message(response).await,
            "Validation actor not available"
        );
    }

    #[tokio::test]
    async fn test_admin_api_invalid_ip_format_bad_request() {
        let response = app()
            .oneshot(request(
                Method::GET,
                "/v1/yang-push/validation/cache/not-an-ip",
                Some(&bearer()),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn test_admin_api_error_mapping() {
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        let cases = [
            (
                AdminApiError::ClearCache(ValidationActorHandleError::ActorErr(
                    ValidationActorError::SchemaFetchPending(ip),
                )),
                StatusCode::CONFLICT,
                "Cannot clear cache for peer 192.0.2.1: schema fetch pending",
            ),
            (
                AdminApiError::GetCache(ValidationActorHandleError::SendErr),
                StatusCode::INTERNAL_SERVER_ERROR,
                "Failed to fetch YANG-Push cache: Failed to send command to actor",
            ),
            (
                AdminApiError::ClearCache(ValidationActorHandleError::ReceiveErr),
                StatusCode::INTERNAL_SERVER_ERROR,
                "Failed to clear YANG-Push cache: Failed to receive response from actor",
            ),
            (
                AdminApiError::Timeout,
                StatusCode::GATEWAY_TIMEOUT,
                "Admin API request timed out",
            ),
        ];
        for (error, status, message) in cases {
            let response = error.into_response();
            assert_eq!(response.status(), status);
            assert_eq!(error_message(response).await, message);
        }
    }

    #[tokio::test]
    async fn test_admin_api_get_cache_routes() {
        let (app, _udp_notif_tx) = app_with_actor();

        let response = app
            .clone()
            .oneshot(request(
                Method::GET,
                "/v1/yang-push/validation/cache",
                Some(&bearer()),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(body_json(response).await, serde_json::json!({}));

        let response = app
            .oneshot(request(
                Method::GET,
                "/v1/yang-push/validation/cache/192.0.2.1",
                Some(&bearer()),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        assert_eq!(
            error_message(response).await,
            "Peer 192.0.2.1 not found in YANG-Push cache"
        );
    }

    #[tokio::test]
    async fn test_admin_api_clear_cache_routes() {
        let (app, _udp_notif_tx) = app_with_actor();

        let response = app
            .clone()
            .oneshot(request(
                Method::DELETE,
                "/v1/yang-push/validation/cache",
                Some(&bearer()),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            body_json(response).await,
            serde_json::json!({"cleared_peers": [], "skipped_peers": []})
        );

        let response = app
            .oneshot(request(
                Method::DELETE,
                "/v1/yang-push/validation/cache/192.0.2.1",
                Some(&bearer()),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        assert_eq!(
            error_message(response).await,
            "Peer 192.0.2.1 not found in YANG-Push cache"
        );
    }
}
