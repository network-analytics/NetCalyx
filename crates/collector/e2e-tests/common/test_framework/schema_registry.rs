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

use anyhow::{Context as _, Result, ensure};
use serde_json::Value;

pub(super) async fn verify_registered_schema(
    registry_url: &str,
    schema_id: &[u8],
    expected: &Value,
) -> Result<()> {
    let schema_id = std::str::from_utf8(schema_id).context("schema-id header is not UTF-8")?;
    let url = format!("{registry_url}/schemas/ids/{schema_id}");
    let response: Value = reqwest::get(url).await?.error_for_status()?.json().await?;
    compare_schema(response, expected)
}

fn compare_schema(mut response: Value, expected: &Value) -> Result<()> {
    // `ts` varies between runs, so the fixture can't contain it.
    response
        .as_object_mut()
        .context("registry response must be an object")?
        .remove("ts");
    ensure!(
        &response == expected,
        "Registered telemetry schema differs from the fixture\n\
         Expected:\n{expected:#}\nActual:\n{response:#}"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn test_ts_is_ignored_but_other_fields_are_compared() {
        let expected = json!({"subject": "s", "version": 4});
        compare_schema(json!({"subject": "s", "version": 4, "ts": 123}), &expected).unwrap();
        assert!(
            compare_schema(json!({"subject": "s", "version": 5, "ts": 123}), &expected).is_err()
        );
        assert!(compare_schema(json!({"subject": "s"}), &expected).is_err());
    }
}
