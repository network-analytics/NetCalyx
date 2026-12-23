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

use super::config::Action;
use anyhow::Result;
use serde_json::json;
use std::net::Ipv4Addr;

pub(super) async fn perform_action(
    api_url: &str,
    action: &Action,
    router_ip: Ipv4Addr,
) -> Result<()> {
    let (path, body) = action_request(action, router_ip);
    let response = reqwest::Client::new()
        .post(format!("{api_url}{path}"))
        .json(&body)
        .send()
        .await?
        .error_for_status()?;
    let status = response.status();
    let body = response.text().await?;
    eprintln!("Action returned {status}: {body}");
    Ok(())
}

fn action_request(action: &Action, router_ip: Ipv4Addr) -> (String, serde_json::Value) {
    match action {
        Action::InterfaceOperStatus { interface, status } => (
            format!("/devices/{router_ip}/interfaces/{interface}/oper-status"),
            json!({ "status": status }),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::super::config::OperStatus;
    use super::*;

    #[test]
    fn test_interface_oper_status_request() {
        let action = Action::InterfaceOperStatus {
            interface: 3,
            status: OperStatus::Down,
        };
        let (path, body) = action_request(&action, Ipv4Addr::new(10, 0, 0, 1));
        assert_eq!(path, "/devices/10.0.0.1/interfaces/3/oper-status");
        assert_eq!(body, json!({"status": "DOWN"}));
    }
}
