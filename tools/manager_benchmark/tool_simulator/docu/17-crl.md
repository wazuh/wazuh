# 17 — The revocation-list request (`GET /crl`)

`/crl` is the public route through which the manager hands out the certificate revocation lists of its
TLS leaf certificates. Like `/cacerts` ([15](15-cacerts.md)) it needs **no authentication and carries no
body**: the caller may not hold any credential yet.

| | `GET /crl` |
|---|---|
| What it carries | Nothing (a body or an `Authorization` header, if sent, is ignored) |
| What it returns | `200` with PEM made of `X509 CRL` blocks, `Content-Type: application/x-pem-file` and a `Wazuh-CRL-Digest` header (the sender ignores the header) |
| Before anything is revoked | `404` |
| Rate limit | `429`, from the option `remote.https.cacerts_rate_limit` (the same value as `/cacerts`, with a bucket of its own) |
| `503` | The route has none, unlike `/cacerts` |
| Sender step | `kind: "crl"` |

Source of truth: [remoted's https-events-api.md](../../../../docs/ref/modules/remoted/https-events-api.md#crl-endpoint-get-crl)
and the OpenAPI `agent-api.yaml` (`/crl`).

## Request

```http
GET /wazuh-manager/crl HTTP/1.1
```

Nothing else. The global prefix applies like on every route (`--global-prefix`). **agent mode only**:
the module's Unix socket has no such route, so a `uds` scenario carrying a `crl` step is refused at
load time (message: `crl is agent-mode only (GET /crl is a remoted route)`). The step takes **only**
the timing fields (`repeat_count`, `repeat_delay`, `initial_delay`); anything describing a payload is
a load-time error (`crl only takes the timing fields (it sends a body-less GET /crl, nothing else)`).

## Precondition of the scenario

`scenarios/crl.json` needs a manager that serves a CRL, that is, one on which
`wazuh-manager-certs revoke <certificate>` has been run. Without it all 200 requests are answered
`404` and the verdict fails on purpose (exit `3`). The scenario is not part of `run_matrix.sh`.

## Responses

| Outcome | Status | Recorded as | Fails the run? |
|---|---|---|---|
| CRLs served | `200`, `application/x-pem-file`, body with a `-----BEGIN X509 CRL-----` block | `crl_200` | no |
| The manager serves no CRL (nothing revoked yet) | `404` | `crl_404` | no |
| The route's rate limit refused it (`remote.https.cacerts_rate_limit`) | `429` | `crl_429` | no |
| A `200` without the PEM media type or without an `X509 CRL` block | `200` | `crl_200` | **yes** |
| Any other status, `503` included | — | `crl_other` | **yes** |

`404` and `429` are **ordinary results**, and a scenario's `expected` block decides whether they are
acceptable for the run (`scenarios/crl.json` pins `sent` and `s200` at 200 and `other` at 0, which
rules both out). A `503`, or any other status, is a protocol error for this route
([10](10-error-handling-and-shutdown.md)). The `429`'s latency is deliberately **not** in
`crl_latency_ms_p50/p99`: a refusal never reached the handler. The step never retries, so requests
and attempts are the same number.

The sender checks the shape of the answer (media type and block), not the digest nor the signature of
the lists. The `POST /control` notify also carries `crl_generation`, the hexadecimal fingerprint of
the served CRLs (equal to `Wazuh-CRL-Digest`) or `null`; the sender does not read it
([03](03-control-protocol.md)).

## Metrics

`crl_sent`, `crl_200`, `crl_404`, `crl_429`, `crl_other` and `crl_latency_ms_p50/p99` in `bench.csv`;
the `crl` block of `totals`/`by_fleet`/`by_lane` and the `crl` histogram in `latency_ms` in
`sender_summary.json`; the `crl` group of `expected` (`sent`, `s200`, `s404`, `s429`, `other`) — see
[09](09-metrics-and-output.md) and [07](07-scenario-schema.md).

On the manager side, the matching families are `remoted.http.crl.responses.*` (what it answered) and
`remoted.crl.*` (why), in remoted's admin `GET /metrics` and scraped by `monitor.py`
([remoted metrics](../../../../docs/ref/modules/remoted/metrics.md#leaf-revocation--remotedcrl)).
