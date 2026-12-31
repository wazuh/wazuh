# Integrations

The cloud and third-party integrations collect logs from external services and forward them to the
manager as events. They are **agent modules**: they run inside the agent's `wazuh-modulesd` (inside
the `wazuh-agent` service on Windows) and are configured in the agent's `ossec.conf`. The manager has
no integration modules: `wazuh-manager-modulesd` reads only its own sections of
`/etc/wazuh-manager/wazuh-manager.conf`, and the manager schema has no section for any integration, so an
integration block in `wazuh-manager.conf` fails validation (a `(1244): Invalid configuration` error)
and the manager does not start. To monitor a service, install an agent on a host that can reach it.

- [GCP (Google Cloud Platform)](gcp.md) – Pull Google Cloud logs from Pub/Sub and Cloud Storage access-log buckets.
- [AWS CloudTrail](aws-cloudtrail.md) – Collect CloudTrail logs from an S3 bucket.
- [AWS CloudWatch Logs](aws-cloudwatch-logs.md) – Collect events from CloudWatch log groups.
- [AWS Security Hub](aws-security-hub.md) – Collect Security Hub findings delivered to S3 through an SQS queue.
- [Amazon Security Lake](amazon-security-lake.md) – Collect OCSF data from Amazon Security Lake through an SQS queue.
- [Office 365](office365.md) – Collect audit logs from the Office 365 Management Activity API.
- [GitHub](github.md) – Collect GitHub organization audit logs.
- [Azure](azure.md) – Collect Azure Log Analytics, Microsoft Graph and Azure Storage logs.
- [Microsoft Graph Security API](microsoft-graph.md) – Collect Microsoft Graph resources such as security alerts and incidents.
- [Docker Listener](docker.md) – Forward Docker daemon events.

## Enable the integration's ruleset first

Collecting the logs is only half of an integration: the manager's engine (`wazuh-manager-analysisd`) must
also have the decoders that classify them. Those decoders come in the **standard** space's content, which
the engine pulls from `wazuh-indexer`, grouped into one **integration** per log source, and each
integration carries an `enabled` flag. When the engine builds the policy it skips every disabled
integration and its decoders (see [Integrations](../engine/README.md#integrations) in the engine
reference).

Most standard integrations **ship disabled**, among them `docker`, `aws`, `gcp`, `github`, `azure` and
`aws-amazon-security-lake`. Until the matching integration is enabled, the
agent module runs and reports success, the events reach the manager and are counted, but they stay
**unclassified** and no document reaches the integration's indices. With the default settings these events
are **discarded**:

- the policy indexes unclassified events (into `wazuh-events-v5-unclassified`) only when its
  `index_unclassified_events` setting is enabled, and it is disabled by default (see
  [Unclassified events](../engine/README.md#unclassified-events));
- raw events are indexed only when `index_raw_events` is enabled, also disabled by default.

These drops are not logged. The engine counts every unclassified event of a space's production traffic in the
[`space.<space>.events.unclassified`](../engine/README.md#spacespaceeventsunclassified) metric and, when the manager
publishes its metrics to the indexer (see [Unclassified events](../engine/README.md#unclassified-events)), the Wazuh
dashboard shows it in the **Unclassified events** panel of **Server statistics → Normalization** and
**Server statistics → Per-Space Metrics**. A growing count means that events of that space reach the engine and no
enabled integration decodes them; it does not say which source they come from. If an integration's dashboard stays
empty, check that the integration is enabled and that its decoders match the source. A custom log format with no
integration can only be kept with `index_unclassified_events`, `index_raw_events` or a decoder of your own.

Without either setting, those events are gone: enabling the integration later does not recover them, and
modules that track what they already collected (such as `aws-s3`, which records each processed S3 file) do not
send them again.

So before configuring an agent module:

1. In the Wazuh dashboard, enable the integration for that log source in the standard ruleset. Content is
   managed in `wazuh-indexer`, never on the manager (see
   [Content Management](../engine/README.md#content-management-managing-the-engines-processing)).
2. Wait for the engine's next content synchronization (CMSync), which pulls the change and rebuilds the
   policy; no manager restart is needed.
3. Then configure the agent module as its page describes, and check that its events are indexed.

## Where each integration runs

| Integration | Configuration block | Implementation | Agent platforms |
|-------------|---------------------|----------------|-----------------|
| AWS | `<wodle name="aws-s3">` | Python script `wodles/aws/aws-s3` | Linux and other Unix agents (ignored with a warning on Windows) |
| Azure | `<wodle name="azure-logs">` | Python script `wodles/azure/azure-logs` | Linux and other Unix agents (ignored with an `Unknown module` warning on Windows) |
| Docker | `<wodle name="docker-listener">` | Python script `wodles/docker/DockerListener` | Linux and other Unix agents (ignored with a warning on Windows) |
| GCP | `<gcp-pubsub>`, `<gcp-bucket>` | Python script `wodles/gcloud/gcloud` | Linux and other Unix agents (ignored with a warning on Windows) |
| GitHub | `<github>` | Built into `wazuh-modulesd` | Linux, macOS and Windows agents |
| Office 365 | `<office365>` | Built into `wazuh-modulesd` | Linux, macOS and Windows agents |
| Microsoft Graph | `<ms-graph>` | Built into `wazuh-modulesd` | Linux, macOS and Windows agents |

The Python scripts are installed under `/var/ossec/wodles/` by the agent installer only, and run with
the agent host's `python3` (`/usr/bin/env python3`), so the Python libraries each page lists must be
installed for that interpreter.

The built-in modules (GitHub, Office 365 and Microsoft Graph) send at most `wazuh_modules.max_eps` events per
second (default `100`, see [Common Internal Options](../../configuration/agent/README.md#common-internal-options)).
The Python scripts write their events straight to the agent's local queue socket, without that limit.

The blocks go inside `<ossec_config>` in `/var/ossec/etc/ossec.conf`. They can also be pushed from
the manager through [centralized configuration](../agent-management/centralized-configuration.md)
(`agent.conf`): the agent reads the same blocks from its shared `agent.conf`.

## Scheduling

The AWS, Azure, GCP, Docker and Microsoft Graph modules share one scheduler. `interval` takes a
decimal number (no octal or hexadecimal prefix) with an optional unit: `s` (or no unit) for
seconds, `m` minutes, `h` hours, `d` days, `w` weeks, `M` months. They also accept `day` (day of
the month, 1–31), `wday` (day of the week) and `time` (`hh:mm`) to run at a fixed moment instead of
every interval; `day` and `wday` cannot be combined. GitHub and Office 365 have their own
`interval` parser (units `s`, `m`, `h`, `d`, `w`; no `day`/`wday`/`time`).

## Logs and debugging

Every integration logs to the agent log (`/var/ossec/logs/ossec.log`; `ossec.log` in the agent
installation directory on Windows) with the tag `wazuh-modulesd:<module>`, on Windows too, where `<module>` is
`aws-s3`, `azure-logs`, `docker-listener`, `gcp-pubsub`, `gcp-bucket`, `github`, `office365` or
`ms-graph`. To see the scripts' and modules' debug output, set `wazuh_modules.debug` (`1` or `2`) in
the agent's `local_internal_options.conf` and restart the agent — see
[Common Internal Options](../../configuration/agent/README.md#common-internal-options).

## Other AWS sources

The `aws-s3` module accepts more sources than the four that have their own page. They are configured
with the same options as the closest page:

| Element | Accepted `type` values | Options as in |
|---------|------------------------|---------------|
| `<bucket>` | `cloudtrail`, `config`, `vpcflow`, `guardduty`, `waf`, `alb`, `clb`, `nlb`, `server_access`, `cisco_umbrella`, `custom` | [AWS CloudTrail](aws-cloudtrail.md) |
| `<service>` | `cloudwatchlogs`, `inspector` | [AWS CloudWatch Logs](aws-cloudwatch-logs.md) |
| `<subscriber>` | `security_hub`, `security_lake`, `buckets` | [AWS Security Hub](aws-security-hub.md), [Amazon Security Lake](amazon-security-lake.md) |

Any other `type` makes the configuration fail to load. A `<wodle name="aws-s3">` with no `<bucket>`,
`<service>` or `<subscriber>` also fails to load. The old module name `aws-cloudtrail` is still
accepted, with a deprecation warning, and so is the old `<bucket>` form without a `type` attribute,
whose text is the bucket name: it is read as a `cloudtrail` bucket and logs `Deprecated config defined;
please use current config definition at module 'aws-s3'.` For that form only, `remove_from_bucket`, `access_key` and `secret_key`
set directly under `<wodle name="aws-s3">` apply to that bucket; without a legacy `<bucket>` they are
accepted and ignored.
