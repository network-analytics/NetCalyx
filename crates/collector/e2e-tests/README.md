# Collector end-to-end tests

Each scenario starts the collector together with its dependencies in Docker
Compose, triggers some input, and lets a Rust test check what the collector
produced. CI builds the collector image once and runs every directory under
`scenarios/` as its own job.

Scenarios have a `type` that decides which stack and checks they use. Today
there is one: [`yang-push`](#yang-push).

## Run locally

Requirements: Docker Compose, Docker Buildx, Cargo, curl, jq, OpenSSL, `envsubst`
(GNU gettext), the jq-wrapper version of `yq`, and `ssh-keygen`. The ports in
[common/endpoints.env](common/endpoints.env) must be free.

From the repository root:

```sh
docker build -f crates/collector/Dockerfile -t netcalyx-collector .

# Run all scenarios under crates/collector/e2e-tests/scenarios sequentially
bash crates/collector/e2e-tests/common/run_scenario.sh

# Run one scenario directory
bash crates/collector/e2e-tests/common/run_scenario.sh crates/collector/e2e-tests/scenarios/scenario1
```

The runner removes the stack when it exits. On failure it saves the Compose
logs to `crates/collector/e2e-tests/logs/` (or `$E2E_LOG_DIR`).

## How a scenario is built

```text
scenarios/<name>/
├── setup.yml             # type, description and how to start the stack
├── netcalyx_config.yaml  # collector config
└── verification.yml      # what to trigger, which message to expect and what to check
common/
├── run_scenario.sh       # starts the stack, runs the test, cleans up
├── endpoints.env         # all hosts, ports and topic names, in one place
├── compose/              # Compose file per scenario type
└── test_framework/       # Rust checker; code specific to a type lives in its own folder
```

`run_scenario.sh` reads `setup.yml`, renders `netcalyx_config.yaml` (`${E2E_*}`
placeholders come from `endpoints.env`), starts the stack for the scenario's
`type`, and runs the test framework against `verification.yml`.

## YANG-Push

Checks that NetCalyx turns YANG-Push notifications from simulated routers
([NL6](https://github.com/labmonkeys-space/nl6)) into valid Kafka records.
The stack is Kafka, a schema registry, NL6 and NetCalyx.

| Scenario    | What it covers                                   |
|-------------|--------------------------------------------------|
| `scenario1` | periodic updates, collector starts first         |
| `scenario2` | periodic updates, routers start first            |
| `scenario3` | interface-down on-change update, collector first |

**`setup.yml`**: `startup` (`collector-first` or `routers-first`), the NL6
`router` request, and `admin_api: true` if the scenario also checks the
collector's admin API.

**`verification.yml`** (checked in this order):
- `action` (optional): triggers something on the router, for example taking an
  interface down. Without it, the test waits for the periodic updates.
- `expect`: which Kafka record must arrive, identified by `subscription_id` and
  update kind, within `timeout` (seconds). With `no_extra_match_window`
  (seconds), no second matching record may arrive within that window after the
  first one has been validated.
- `validate`: the record must be valid against its YANG schema, and the registry
  response must match `registry_response`. Only the top-level registry
  timestamp `ts` is ignored because it varies between runs.
- `admin_api` (optional): sends a request to the collector's admin API and
  compares the response status and body.
