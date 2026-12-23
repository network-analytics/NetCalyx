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

use crate::admin_api::ApiCheck;
use anyhow::{Context as _, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use serde_with::serde_as;
use std::path::Path;
use std::time::Duration;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct YangPushTest {
    pub(super) action: Option<Action>,
    pub(super) admin_api: Option<ApiCheck>,
    pub(super) expect: Expect,
    pub(super) validate: Validation,
}

impl YangPushTest {
    pub(super) fn load(path: &Path) -> Result<Self> {
        let file =
            std::fs::File::open(path).with_context(|| format!("cannot open {}", path.display()))?;
        serde_yaml::from_reader(file).with_context(|| format!("cannot parse {}", path.display()))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Validation {
    pub(super) anydata_strict_validation: bool,
    pub(super) registry_response: Value,
}

/// An action performed on the simulated stack once the test is listening.
#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
pub(super) enum Action {
    InterfaceOperStatus { interface: u32, status: OperStatus },
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "UPPERCASE")]
pub(super) enum OperStatus {
    Up,
    Down,
}

#[serde_as]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Expect {
    pub(super) subscription_id: u64,
    pub(super) update: UpdateKind,
    pub(super) contents_pointer: String,
    #[serde_as(as = "serde_with::DurationSeconds<u64>")]
    pub(super) timeout: Duration,
    /// How long to keep checking for additional matching messages once the
    /// first one has been validated.
    #[serde_as(as = "Option<serde_with::DurationSeconds<u64>>")]
    pub(super) no_extra_match_window: Option<Duration>,
}

impl Expect {
    /// JSON pointer to the `ietf-yang-push` update member the test waits for.
    pub(super) fn update_pointer(&self) -> String {
        let member = match self.update {
            UpdateKind::PushUpdate => "push-update",
            UpdateKind::PushChangeUpdate => "push-change-update",
        };
        format!("{}/ietf-yang-push:{member}", self.contents_pointer)
    }

    /// Whether `json` is an update of the expected kind for the expected
    /// subscription.
    pub(super) fn matches(&self, json: &Value) -> bool {
        json.pointer(&self.update_pointer())
            .and_then(|update| update.get("id"))
            .and_then(Value::as_u64)
            == Some(self.subscription_id)
    }
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(super) enum UpdateKind {
    PushUpdate,
    PushChangeUpdate,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const CONTENTS: &str = "/message/contents";

    fn expect(update: &str) -> Expect {
        serde_yaml::from_str(&format!(
            "subscription_id: 8\nupdate: {update}\ncontents_pointer: {CONTENTS}\ntimeout: 5\n"
        ))
        .unwrap()
    }

    #[test]
    fn test_yang_push_scenarios_parse() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("scenarios");
        let mut checked = 0;
        for entry in std::fs::read_dir(&root).unwrap() {
            let dir = entry.unwrap().path();
            if !dir.is_dir() {
                continue;
            }
            let setup: Value = serde_yaml::from_slice(
                &std::fs::read(dir.join("setup.yml"))
                    .unwrap_or_else(|e| panic!("{}: cannot read setup.yml: {e}", dir.display())),
            )
            .unwrap_or_else(|e| panic!("{}: invalid setup.yml: {e}", dir.display()));
            if setup["type"] != "yang-push" {
                continue;
            }
            let test = YangPushTest::load(&dir.join("verification.yml")).unwrap();
            assert!(
                test.admin_api.is_none() || setup["admin_api"] == true,
                "{}: verification.yml checks the admin API but setup.yml lacks `admin_api: true`",
                dir.display()
            );
            checked += 1;
        }
        assert!(checked > 0, "no yang-push scenarios found");
    }

    #[test]
    fn test_matches_requires_kind_and_subscription_id() {
        let msg = |member: &str, id: Value| json!({"message": {"contents": {format!("ietf-yang-push:{member}"): {"id": id}}}});
        for (expected_kind, other_kind) in [
            ("push-update", "push-change-update"),
            ("push-change-update", "push-update"),
        ] {
            let expected = expect(expected_kind);
            assert!(expected.matches(&msg(expected_kind, json!(8))));
            assert!(!expected.matches(&msg(expected_kind, json!(9))));
            assert!(!expected.matches(&msg(expected_kind, json!("8"))));
            assert!(!expected.matches(&msg(other_kind, json!(8))));
            assert!(!expected.matches(&json!({})));
        }
    }
}
