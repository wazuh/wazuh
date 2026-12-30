# Logcollector

## Introduction

Log data collection involves gathering and consolidating logs from different log sources within a network. Log data collection helps security teams to meet regulatory compliance, detect and remediate threats, and identify application errors and other security issues.

Wazuh collects, analyzes, and stores logs from endpoints, network devices, and applications. The Wazuh agent, running on a monitored endpoint, collects and forwards system and application logs to the Wazuh manager for analysis.

## Table of content

- [Log collectors](collectors.md)
- [Configuration](configuration.md)

## How it works

Logcollector runs on the agent as the `wazuh-logcollector` daemon; the manager does not run it. It reads the
sources configured with `<localfile>` in the agent's `/var/ossec/etc/ossec.conf` or in a group's centralized
`agent.conf`, and hands each event to `wazuh-agentd`, which sends it to the manager. A `<localfile>` can instead send
its events to a local Unix socket (`<socket>`).

The manager's engine decodes each collected log with the decoders of its content, maps the extracted information
to the fields of the Wazuh Common Schema, and indexes the event in the `wazuh-events-v5-<category>` data stream of
the integration that decoded it. The manager has no rules and generates no alerts: the Wazuh indexer evaluates the
indexed events against its detection rules and stores each match as a finding in `wazuh-findings-v5-*`.

A log line that no integration's decoder matches is left `unclassified`. With the default policy it is not indexed
anywhere: it reaches `wazuh-events-v5-unclassified` only when the policy enables `index_unclassified_events` (see
[Unclassified events](../engine/README.md#unclassified-events)).
