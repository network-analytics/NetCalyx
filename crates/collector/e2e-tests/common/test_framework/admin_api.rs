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

use crate::Endpoints;
use anyhow::{Context as _, Result, anyhow, ensure};
use serde::Deserialize;
use serde_json::Value;
use std::path::PathBuf;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ApiCheck {
    request: ApiRequest,
    response: ApiResponse,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ApiRequest {
    method: String,
    path: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ApiResponse {
    status: u16,
    body: Value,
}

/// Credentials for scenarios that set `admin_api: true`; exported by
/// `run_scenario.sh`.
#[derive(clap::Args)]
pub(crate) struct AdminCredentials {
    #[arg(long, env = "E2E_ADMIN_TOKEN", hide_env_values = true)]
    admin_token: Option<String>,
    #[arg(long, env = "E2E_ADMIN_CA_CERT")]
    admin_ca_cert: Option<PathBuf>,
}

impl AdminCredentials {
    fn client(&self) -> Result<(reqwest::Client, &str)> {
        let (Some(token), Some(cert_path)) = (&self.admin_token, &self.admin_ca_cert) else {
            return Err(anyhow!("API checks require `admin_api: true` in setup.yml"));
        };
        let pem = std::fs::read(cert_path).with_context(|| {
            format!("cannot read admin API certificate {}", cert_path.display())
        })?;
        let cert =
            reqwest::Certificate::from_pem(&pem).context("cannot parse admin API certificate")?;
        let client = reqwest::Client::builder()
            .add_root_certificate(cert)
            .build()
            .context("cannot build admin API client")?;
        Ok((client, token))
    }
}

pub(crate) async fn verify(
    check: &ApiCheck,
    endpoints: &Endpoints,
    credentials: &AdminCredentials,
) -> Result<()> {
    let ApiRequest { method, path } = &check.request;
    ensure!(
        path.starts_with('/'),
        "admin API path must start with a single /"
    );
    let method = method
        .parse::<reqwest::Method>()
        .context("invalid admin API method")?;
    let (client, token) = credentials.client()?;
    let url = format!("{}{path}", endpoints.admin_api_url());
    let response = client
        .request(method, &url)
        .bearer_auth(token)
        .send()
        .await
        .with_context(|| format!("admin API request to {path} failed"))?;
    let status = response.status().as_u16();
    let body = response
        .text()
        .await
        .context("cannot read admin API response")?;
    compare_response(&check.response, status, &body)
}

fn compare_response(expected: &ApiResponse, status: u16, body: &str) -> Result<()> {
    ensure!(
        status == expected.status,
        "admin API status differs: expected {}, received {status}\nActual body:\n{body}",
        expected.status
    );
    let actual: Value = serde_json::from_str(body)
        .with_context(|| format!("admin API response is not valid JSON\nActual body:\n{body}"))?;
    ensure!(
        actual == expected.body,
        "admin API body differs\nExpected:\n{:#}\nActual:\n{actual:#}",
        expected.body
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn expected() -> ApiResponse {
        ApiResponse {
            status: 200,
            body: json!({"a": [1, 2], "b": "x"}),
        }
    }

    #[test]
    fn test_status_mismatch_is_reported_with_body() {
        let err = compare_response(&expected(), 404, "not found").unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("expected 200, received 404"), "{msg}");
        assert!(msg.contains("not found"), "{msg}");
    }

    #[test]
    fn test_body_mismatch_is_rejected() {
        assert!(compare_response(&expected(), 200, r#"{"a": [2, 1], "b": "x"}"#).is_err());
        assert!(compare_response(&expected(), 200, r#"{"a": [1, 2]}"#).is_err());
    }
}
