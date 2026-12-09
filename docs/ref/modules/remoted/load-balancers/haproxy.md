# HAProxy in front of remoted

Working HAProxy configuration for remoted's HTTPS events API (port `1517`), what it does
differently from NGINX, and the three things that surprise people coming from an `nginx.conf`.

Read [Getting started with load balancers](README.md) first: it explains the two deployment models
and the rules that apply to any proxy. This page is the HAProxy-specific part.

---

## 1. How a `haproxy.cfg` maps to the two models

A `haproxy.cfg` has **no nested blocks**. It is a flat list of sections, each introduced by a
keyword in column 1:

| Section | What it is |
|---|---|
| `global` | process-wide settings. One per file. |
| `defaults` | values inherited by every section declared **after** it |
| `frontend` | what HAProxy offers: which port it listens on, with which certificate |
| `backend` | where it forwards: the group of destination managers |

A frontend and a backend are separate objects joined by `default_backend`:

```mermaid
flowchart LR
    F["frontend<br/>bind :8443 ssl crt ..."] -->|"default_backend"| B["backend<br/>server node1 ... ssl ..."]
    B --> R["remoted :1517"]
```

And the keyword that decides everything:

```mermaid
flowchart TB
    M{"mode"}
    M -->|"mode tcp"| T["moves bytes without understanding them<br/>→ TLS PASSTHROUGH"]
    M -->|"mode http"| H["parses methods, paths, headers<br/>→ TLS TERMINATION"]
```

Where NGINX uses two different top-level blocks, HAProxy uses one word. That makes it compact, but
also means a mistyped `mode` silently changes the whole deployment model — **set it explicitly in
every section** rather than relying on inheritance.

TLS lives on two lines: `bind` (the agent-facing side) and `server` (the manager-facing side).
There is no separate directive per option the way NGINX has `ssl_*` and `proxy_ssl_*`.

## 2. Complete configuration

Serves both models at once so you can compare them: `:8444` is passthrough, `:8443` is termination.
In production you would keep only the one you chose.

Lines marked `[!]` are the ones that break things if changed — section 3 explains each.

```haproxy
global
    log stdout format raw local0

    # No 'user'/'group' when running from the official container image: it already runs as
    # the unprivileged 'haproxy' user, so the lines achieve nothing (HAProxy 3.2 starts anyway
    # and only warns 'Failed to drop supplementary groups'). Keep them on a host install
    # started as root.

defaults
    log     global
    option  dontlognull

    timeout connect 5s

    # [!] Idle timeout on the connection FROM THE AGENT. A 5.x agent opens a new
    # connection per request and closes it after the answer, so this rarely fires;
    # when it does, the agent reconnects and resends.
    timeout client  60s

    # [!] How long to wait for the manager's answer. remoted gives itself 30 s per
    # request (remoted.http_request_timeout), so this must be above it: anything lower
    # cuts off work that was still in progress -- and a retry of it could reach a second
    # manager. See README.md#45-align-the-timeouts (Getting started, 4.5).
    timeout server  60s

# =====================================================================
#  TLS PASSTHROUGH (:8444) -- layer 4
#
#  'mode tcp' and no 'ssl' anywhere: HAProxy never sees the HTTP, so it
#  cannot touch the request. The agent validates REMOTED's certificate
#  and its own client certificate reaches remoted intact.
# =====================================================================
frontend passthrough_in
    mode tcp
    bind :8444
    option tcplog
    default_backend remoted_nodes_tcp

backend remoted_nodes_tcp
    mode tcp

    # The default is round-robin over connections. A 5.x agent opens one connection per
    # request, so its requests alternate between managers just as under termination.
    # 'balance source' pins each agent address to one manager instead (optional).
    #
    # Health check: an HTTPS probe, not a bare TCP connect. A plain 'check' only proves the kernel accepts
    # connections, which a frozen (SIGSTOP, deadlocked) remoted still does: its share of the agents would time
    # out. 'check-ssl' makes the probe speak TLS to the backend and 'option httpchk' asks the unauthenticated
    # health route. Agent traffic stays layer 4; only the probe is HTTP. 'verify none' is limited to the
    # probe, which carries no secret.
    #
    # [!] With <remote><https><verification_mode> 'certificate' or 'full', remoted requires a client
    # certificate on EVERY TLS connection, the probe's included. These lines send none, so every
    # server is marked DOWN and agents get TLS errors. Append 'crt <client pem>' to each server
    # line -- see 3.6.
    option httpchk
    http-check send meth GET uri /wazuh-manager/
    http-check expect status 200
    server node1 10.0.0.11:1517 check check-ssl verify none
    server node2 10.0.0.12:1517 check check-ssl verify none

    # [!] DO NOT add 'send-proxy' or 'send-proxy-v2' to those server lines -- see 3.3.

# =====================================================================
#  TLS TERMINATION + RE-ENCRYPTION (:8443) -- layer 7
#
#  HAProxy decrypts, balances per request, and opens a NEW TLS connection
#  to remoted. The agent validates HAProxy's certificate.
# =====================================================================
frontend termination_in
    mode http
    option httplog

    # [!] 'crt' takes ONE file with the certificate AND its key concatenated -- see 3.1.
    # The SAN of that certificate must contain the name agents connect to.
    #
    # HAProxy 3.x already offers HTTP/2 here without 'alpn' (observed with 3.4: requests logged as
    # HTTP/2.0); the bearer token survives the conversion to HTTP/1.1 towards the manager (it lives
    # in a header). Add 'alpn http/1.1' to keep agents on HTTP/1.1, or 'alpn h2,http/1.1' to be explicit.
    bind :8443 ssl crt /etc/haproxy/certs/load_balancer.pem ssl-min-ver TLSv1.2

    default_backend remoted_nodes_http

backend remoted_nodes_http
    mode http

    # Health check: remoted answers GET on its global prefix (/wazuh-manager/ by default)
    # with 200, unauthenticated. A bare 'uri /' gets 404 and marks every server DOWN.
    option httpchk
    http-check send meth GET uri /wazuh-manager/
    http-check expect status 200

    # Informational. Safe to add: headers are not covered by the bearer token.
    http-request set-header X-Real-IP %[src]
    option forwardfor

    # [!] Never send a request over a pooled idle connection: remoted closes one after
    # 10 s idle (remoted.http_read_timeout), and HAProxy's pool does not close idle
    # connections at a fixed age below that. See 3.7.
    http-reuse never

    # [!] Retries. The default 'retry-on conn-failure' only retries what was never
    # delivered, which cannot duplicate anything. See 3.5 before widening it.
    retries 3
    option redispatch

    # [!] ONE physical line per server -- HAProxy has no line continuation, see 3.2.
    #   ssl                  speak TLS (remoted has no plaintext port)
    #   ssl-min-ver TLSv1.3  remoted requires TLS 1.3 as a minimum
    #   verify required      validate the manager's certificate (HAProxy's default, but say it
    #                        explicitly -- see 3.4)
    #   verifyhost           which name that certificate is checked against
    #   sni                  send that name during the handshake
    #   crt                  the client certificate HAProxy presents if remoted requires mTLS
    #                        -- this is the PROXY's identity, not the agent's
    #   check                enable the health check configured above
    server node1 10.0.0.11:1517 ssl ssl-min-ver TLSv1.3 verify required ca-file /etc/haproxy/certs/ca.crt verifyhost wazuh-manager-node1 sni str(wazuh-manager-node1) crt /etc/haproxy/certs/proxy_client.pem check
    server node2 10.0.0.12:1517 ssl ssl-min-ver TLSv1.3 verify required ca-file /etc/haproxy/certs/ca.crt verifyhost wazuh-manager-node2 sni str(wazuh-manager-node2) crt /etc/haproxy/certs/proxy_client.pem check
```

Note what the configuration does **not** contain: there is no body-size limit (HAProxy has none by
default, so remoted's own caps apply: its JSON `413` above `remoted.auth_max_body_size`, 5 MiB by
default, and a dropped connection — logged by HAProxy as `502` — above
`remote.https.max_body_size`, 10 MiB by default) and no path handling, because HAProxy forwards
the request target unchanged unless you explicitly tell it not to.

## 3. HAProxy specifics

### 3.1. Certificate and key go in ONE file

Unlike NGINX, which takes `ssl_certificate` and `ssl_certificate_key` separately, HAProxy's `crt`
expects a single file containing both, concatenated:

```bash
cat load_balancer.crt load_balancer.key > load_balancer.pem
chmod 640 load_balancer.pem     # it contains a private key
```

The same applies to the client certificate HAProxy presents to the managers
(`crt /etc/haproxy/certs/proxy_client.pem`).

If the file named by `crt` holds only the certificate, HAProxy looks for the key in a file beside it
named after the whole file name plus `.key` — `crt /etc/haproxy/certs/load_balancer.crt` reads
`/etc/haproxy/certs/load_balancer.crt.key` — and refuses to start when neither has it:

```
No Private Key found in '/etc/haproxy/certs/load_balancer.crt.key'.
```

A single concatenated file avoids depending on that naming rule.

### 3.2. There is no line continuation

A trailing `\` is **not** "continues below" — HAProxy parses it as an unknown keyword and refuses to
start:

```
[ALERT] config : 'server remoted_nodes_http/node1' : unknown keyword '\'.
```

The `server` line with TLS, verification, SNI and a client certificate is long, and it has to stay
on one physical line. Validate before restarting:

```bash
haproxy -c -f /etc/haproxy/haproxy.cfg
```

### 3.3. `send-proxy` breaks every agent at once

PROXY protocol prepends the client address to the start of the connection, before any application
byte. remoted does not parse it, so those bytes land where the TLS handshake should begin and every
agent's connection fails — with no HTTP status code, only TLS errors. `send-proxy-v2` (the binary
variant, and what an AWS NLB target group would enable) fails the same way.

### 3.4. Backend TLS verification needs a CA file

HAProxy verifies a TLS backend's certificate by default (`ssl-server-verify required`), so an `ssl`
server line with neither `verify` nor `ca-file` does not connect unverified — HAProxy 3.2 refuses to
start:

```
verify is enabled by default but no CA file specified.
```

Do not silence that with `verify none` on the line or `ssl-server-verify none` in `global`: anything
that can impersonate the manager's address would then be accepted. Write `verify required`
explicitly, together with `ca-file` (the CA that signed the managers' certificates) and `verifyhost`.

`verifyhost` is HAProxy's equivalent of NGINX's `proxy_ssl_name`: the name checked against the
manager certificate's SAN.

### 3.5. Retries only cover undelivered requests — keep it that way

HAProxy's default `retry-on conn-failure` retries a request only when the connection could not be
established, i.e. before anything was delivered. `option redispatch` lets that retry go to a
different manager. Together they mean a manager that dies costs nothing and duplicates nothing.

Widening it makes the same request reach two managers:

```haproxy
# Only if duplicate delivery is acceptable in your pipeline:
retry-on conn-failure 503
```

### 3.6. Active health checks (and their limitation)

With `check` on the server lines plus `option httpchk` pointed at the global prefix, HAProxy probes
every manager on its own
(every 2 s by default) and takes a failed one out of rotation **before** agent traffic reaches it —
no client request is spent discovering the failure, unlike NGINX Open Source.

```mermaid
flowchart LR
    H["HAProxy<br/>GET /wazuh-manager/ every 2 s"] -->|"200 → in rotation"| N1["manager 1"]
    H -.->|"no answer → out of rotation"| N2["manager 2"]
```

Under passthrough, a plain `check` (TCP connect) is **not** enough: a frozen remoted keeps its listener socket, so the
connect succeeds and the balancer keeps sending it agent connections that time out. Use the `check-ssl` HTTPS probe shown
in the passthrough backend of [§2](#2-complete-configuration).

**When remoted requires client certificates, the passthrough probe must present one.** With
[`remote.https.verification_mode`](../configuration.md#httpsverification_mode) `certificate` or `full`
(or a `remote.https.ca` set without a mode, which infers `certificate`), remoted demands a client certificate in every
TLS handshake — it cannot tell HAProxy's probe from an agent. `check check-ssl verify none` alone sends
none: the handshake fails, HAProxy logs an SSL error for the check, **every server is marked DOWN**, and
the agents, whose connections now have nowhere to go, fail with TLS errors. Add `crt` to the
passthrough server lines:

```haproxy
    server node1 10.0.0.11:1517 check check-ssl verify none crt /etc/haproxy/certs/probe_client.pem
    server node2 10.0.0.12:1517 check check-ssl verify none crt /etc/haproxy/certs/probe_client.pem
```

- The certificate must be issued by a CA remoted trusts for client certificates: one in
  [`remote.https.ca`](../configuration.md#httpsca), or in `/etc/wazuh-manager/certs/root-ca.pem`
  when a mode is set without a `remote.https.ca`. The file must hold the certificate and its key (see
  [3.1](#31-certificate-and-key-go-in-one-file)).
- Under passthrough, `crt` serves only the probe: without `ssl` on the line, agent connections are
  still relayed untouched and remoted still verifies each **agent's** certificate.
- Under `full`, the probe connects from the balancer's own address, so that certificate must also
  carry that address as an `IP:` SAN, or remoted answers the probe `403` and the server stays DOWN.

The limitation is remoted's, not HAProxy's: the health probe reports that the process is alive, not that the
pipeline works. A manager whose analysis engine is down still answers `200` and stays in rotation.

### 3.7. Backend connection reuse: `http-reuse never`

remoted closes a backend connection left idle for 10 s (`remoted.http_read_timeout`). A request HAProxy sends
over a pooled connection remoted is closing at that moment can fail with `502` (a race, not reproduced in testing: the
proxy usually notices the close). HAProxy purges its pool of idle
backend connections gradually (`pool-purge-delay`, 5 s by default, closes half of them at each pass), not at a
fixed idle age, so a pooled connection can outlive remoted's 10 s. Set `http-reuse never` in the termination
backend: every request opens its own
TLS connection to remoted. It costs nothing with 5.x agents: under the default `http-reuse safe` only a client's
second request on the same connection may reuse a pooled one, and a 5.x agent sends one request per connection.
It does not apply to passthrough (`mode tcp`), where HAProxy keeps no pool.

## 4. Coming from NGINX

| Concept | NGINX | HAProxy |
|---|---|---|
| Layer 4 / layer 7 | `stream{}` / `http{}` block | `mode tcp` / `mode http` |
| Server certificate | `ssl_certificate` + `ssl_certificate_key` | `bind ... ssl crt <combined pem>` |
| Destination group | `upstream` + `proxy_pass` | `backend` + `server` |
| TLS to the backend | `proxy_ssl_protocols TLSv1.3` | `ssl-min-ver TLSv1.3` on the `server` line |
| Verify the backend | `proxy_ssl_verify on` + `proxy_ssl_trusted_certificate` | `verify required` + `ca-file` |
| Name to verify against | `proxy_ssl_name` | `verifyhost` |
| SNI | `proxy_ssl_server_name on` | `sni str(<name>)` |
| Client certificate to the backend | `proxy_ssl_certificate` (+ `_key`) | `crt <combined pem>` on the `server` line |
| Body size limit | `client_max_body_size` | none needed (no default limit) |
| Client idle timeout | `keepalive_timeout` | `timeout client` |
| Wait for the backend | `proxy_read_timeout` | `timeout server` |
| Retry on another node | `proxy_next_upstream` | `retry-on` + `retries` + `option redispatch` |
| Active health checks | NGINX Plus only | `check` + `option httpchk` |
| Real client IP header | `proxy_set_header X-Forwarded-For` | `option forwardfor` |
| PROXY protocol (⚠️ never enable) | `proxy_protocol on` | `send-proxy` / `send-proxy-v2` |
| Offer HTTP/2 | `http2 on` (off by default) | on by default in HAProxy 3.x; `alpn h2,http/1.1` on `bind` makes it explicit |
| Validate the configuration | `nginx -t` | `haproxy -c -f <file>` |

Two differences worth knowing when choosing: HAProxy will not rewrite the request target by
accident (in NGINX one stray slash on `proxy_pass` does it), and it has no 1 MB body limit to
remember. Neither is a reason to migrate an existing NGINX deployment — the rules in
[the NGINX page](nginx.md) cover both — but they are two fewer things to get wrong.

## 5. Verifying the deployment

```bash
# 1. The configuration parses (do this before every restart)
haproxy -c -f /etc/haproxy/haproxy.cfg

# 2. Which certificate each entry point presents
openssl s_client -connect wazuh-manager.example.com:8443 </dev/null 2>/dev/null | openssl x509 -noout -subject
openssl s_client -connect wazuh-manager.example.com:8444 </dev/null 2>/dev/null | openssl x509 -noout -subject
#    :8443 must show the BALANCER's certificate, :8444 the MANAGER's

# 3. The health probe answers, unauthenticated (under remote.https.global_prefix,
#    /wazuh-manager/ by default)
curl -k https://wazuh-manager.example.com:8443/wazuh-manager/
#    -> {"status":"ok","module":"remoted"}
```

In the access log, the connection counters `actconn/feconn/beconn/srvconn/retries` come after the
termination state (`----`) — a `+` on `retries` means the request was retried and redispatched to
another manager:

```
... termination_in~ remoted_nodes_http/node1 0/0/2/40/42 202 115 - - ---- 1/1/0/0/+1 ...
                                                                          ^^ retried
```

What each status code tells you:

| Code | Meaning |
|---|---|
| `202` | token valid **and** the engine accepted the batch |
| `401` | token rejected — unknown agent, wrong key, clock drift, or an agent registered with a fixed address (the manager sees HAProxy's) |
| `404` | no such route — if it is *every* request, something is rewriting the target |
| `413` | body too large — remoted's JSON `413` above `remoted.auth_max_body_size` (5 MiB) |
| `502` / `503` | HAProxy could not get an answer — suspect TLS 1.3, certificate verification, every manager being down, or a body above `max_body_size`, which remoted drops without answering |

## 6. Reference configurations

The load-balancer lab in the source tree runs one working configuration,
`src/remoted/remoted_module/tools/load_balancer/base/haproxy/haproxy.cfg` (passthrough on 1517,
termination on 1518, termination with a leaf from another CA on 1519, legacy 1514 and 1515 to every node, statistics
on 8404).
