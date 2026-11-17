# Admin API architecture

The collector can run an optional HTTPS admin API for inspecting and managing
pipeline state. It currently exposes the YANG-Push validation actor's peer
cache, which contains per-peer and per-subscription state.

## Actor handles

The API holds handles to configured actors and routes each request to the
appropriate actor. The handles are:

- **Grouped** by pipeline type, then actor type.
- **Optional**, because actors depend on the configured pipelines and
  publishers.
- **Currently limited** to one UDP-Notif validation actor. If multiple
  validation actors exist, only the first created actor is exposed, and
  requests operate only on its peer cache.

Pipeline setup publishes the handle after creating the actors. If no handle is
available, including while setup is still in progress, cache requests return
`503 Service Unavailable`.

The API sends commands through the handle and waits for the actor's response.
The validation actor owns and modifies the peer cache; clearing it does not
clear the schema cache.

```text
HTTPS request -> authentication -> API handler -> UDP-Notif validation handle
                                               -> validation actor -> peer cache
```

## Configuration and authentication

Configure the optional top-level `admin_api` section in the collector
configuration:

```yaml
admin_api:
  address: "127.0.0.1:3000"
  tls_cert_path: "/path/to/certificate-chain.pem"
  tls_key_path: "/path/to/private-key.pem"
  access_token: "<non-empty-secret>"
  timeout: 5 # optional, in seconds
```

Omitting the section disables the API. If the API terminates after starting
(for example, it fails to bind or load the TLS files), the collector shuts
down. The certificate chain and private key
must be PEM encoded. The access token must not be empty or whitespace-only.
`timeout` is the maximum time in seconds to wait for the validation actor and
defaults to 5.
Every request, including the health check, must include
`Authorization: Bearer <token>`. Missing, malformed, or invalid credentials
receive `401 Unauthorized`.

## Endpoints

| Method | Path | Description |
| --- | --- | --- |
| GET | `/v1/health` | Returns `200 OK` when the API responds. |
| GET | `/v1/yang-push/validation/cache` | Returns a snapshot of all cached peers. |
| GET | `/v1/yang-push/validation/cache/{peer_ip}` | Returns a snapshot of the specified peer. |
| DELETE | `/v1/yang-push/validation/cache` | Clears all eligible peers. |
| DELETE | `/v1/yang-push/validation/cache/{peer_ip}` | Clears the specified peer. |

`peer_ip` is an IPv4 or IPv6 address. GET returns JSON keyed by peer IP. Each
peer contains its total `buffered_packet_count` and its `subscriptions`, keyed
by subscription ID. Each
subscription snapshot contains its cached content ID, subscription
information, buffered packet count, schema-fetch status (`schema_fetch_pending`)
and whether the schema is loaded (`schema_loaded`); it does not include the
YANG context or buffered packets.

DELETE returns JSON with `cleared_peers` and `skipped_peers` arrays. When
clearing all peers, peers with a schema fetch in progress are retained and
reported as skipped. Clearing a specific peer with a pending fetch returns
`409 Conflict` without clearing it.

A specific peer that is not in the cache returns `404 Not Found`; an invalid IP
address returns `400 Bad Request`. Actor communication failures return
`500 Internal Server Error` with the failure cause in the error message. If
the validation actor does not respond within `timeout`, the API returns
`504 Gateway Timeout`. A GET or DELETE still queued at that point is skipped
by the actor. If the timeout hits while the actor is clearing, the cache is still
cleared despite the 504. If unsure, GET the cache or retry the DELETE.

## Metrics and logs

The API records the following OpenTelemetry metrics:

| Metric | Attributes | Description |
| --- | --- | --- |
| `netcalyx.admin_api.received` | `http.request.method`, `http.route` (when matched) | Requests received, including health checks and unauthorized requests. |
| `netcalyx.admin_api.replied` | `http.request.method`, `http.route` (when matched), `http.response.status_code` | Responses sent. Errors are the 4xx/5xx status codes. |
| `netcalyx.admin_api.duration` | `http.request.method`, `http.route` (when matched), `http.response.status_code` | Request processing duration in seconds. |

`http.route` is the matched route template (for example
`/v1/yang-push/validation/cache/{peer_ip}`), not the raw URI. It is omitted for
requests that do not match a route. Unrecognized HTTP methods are recorded as
`_OTHER`.

Every request is also logged once, after it has been handled, with the client
IP, method, full path (without query string), response status and a `detail`
with the context of the outcome: the rejection reason for unauthorized
requests, the error for failed requests, or the targeted, cleared and skipped
peers for a cache clear. The log level follows the outcome: `error` for 5xx
responses, `warn` for `401 Unauthorized` and `info` otherwise.