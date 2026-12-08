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

//! Black-box tests of the YANG schema actor together with the NETCONF
//! stack it fetches with: from the lookups it receives to the SSH + NETCONF
//! traffic it causes on fake devices.
//!
//! The YANG schema actor is only driven through its lookup API and only
//! observed through its answers and what reached the devices (SSH connections
//! and NETCONF RPCs recorded by [`fake_device`]). Nothing behind the lookup API
//! is called or inspected directly, and nothing that uses the YANG schema actor
//! is involved, so the tests stay valid when either side is restructured: only
//! [`harness`], which assembles the YANG schema actor, sends it lookups and
//! receives the answers, needs to follow. Every lookup asserts it is answered
//! exactly once.
//!
//! - `lookups`: lookup semantics (coalescing, hits, failures, timeouts,
//!   persistence across restarts, shutdown).
//! - `device_fetch`: what a miss fetches from the device and how a failing
//!   device is handled.
//!
//! Tests whose name starts with `characterization_` pin down current
//! behaviour that is questionable, or details of the current implementation
//! (redundant RPCs, unsupported filters); if a refactor changes it on purpose,
//! update the test. Those pinning an actual bug carry a `TODO(bug):` comment
//! saying why it is a bug and what to assert once it is fixed
//! (`grep -rn 'TODO(bug)' crates/yang-push/tests/yang_schema`).
//!
//! Tests with two devices (`spawn_fleet`) or an unreachable second peer
//! (`lookups::by_id_is_scoped_to_the_peer`) need `::1` on the loopback
//! interface.

mod common;
mod device_fetch;
mod fake_device;
mod harness;
mod lookups;
