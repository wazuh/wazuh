# Copyright (C) Wazuh Inc.
# Created by Wazuh, Inc. <info@wazuh.com>.
# This program is a free software; you can redistribute it and/or modify it under the terms of GPLv2

import asyncio
import json
import logging
import os
from datetime import datetime, timezone

from jsonschema.exceptions import best_match
from jsonschema.validators import validator_for

from wazuh.core import common
from wazuh.core.cluster.control import get_system_nodes
from wazuh.core.cluster.dapi.dapi import DistributedAPI
from wazuh.core.indexer.indexer import get_indexer_client
from wazuh.core.wdb_http import get_wdb_http_client
from wazuh.stats import get_daemons_stats, get_engine_metrics

# Data stream names, as declared by the wazuh-indexer-plugins templates.
AGENTS_INDEX = "wazuh-metrics-agents"
COMMS_INDEX = "wazuh-metrics-comms-v4"
NORMALIZATION_INDEX = "wazuh-metrics-normalization"

# Mapping from OpenSearch field types to JSON Schema type definitions.
_OPENSEARCH_TO_JSONSCHEMA_TYPE: dict[str, dict] = {
    "keyword": {"type": "string"},
    "text": {"type": "string"},
    "match_only_text": {"type": "string"},
    "integer": {"type": "integer"},
    "long": {"type": "integer"},
    "short": {"type": "integer"},
    "unsigned_long": {"type": "integer"},
    "float": {"type": "number"},
    "double": {"type": "number"},
    "scaled_float": {"type": "number"},
    "boolean": {"type": "boolean"},
    # date and ip types: accept strings (no further format enforcement).
    "date": {"type": "string"},
    "ip": {"type": "string"},
}


def _build_jsonschema_properties(properties: dict) -> dict:
    """Recursively convert OpenSearch properties to nested JSON Schema properties.

    Parameters
    ----------
    properties : dict
        The ``properties`` section of an OpenSearch index mapping.

    Returns
    -------
    dict
        A nested mapping of fields to their JSON Schema field definitions.
    """
    json_schema_props: dict = {}
    for field, mapping in properties.items():
        if "properties" in mapping:
            nested_schema = {
                "type": "object",
                "properties": _build_jsonschema_properties(mapping["properties"]),
            }
            if mapping.get("dynamic") == "strict":
                nested_schema["additionalProperties"] = False
            json_schema_props[field] = nested_schema
        else:
            os_type = mapping.get("type", "")
            base_type = _OPENSEARCH_TO_JSONSCHEMA_TYPE.get(os_type)
            if base_type:
                json_schema_props[field] = {
                    "anyOf": [base_type, {"type": "array", "items": base_type}, {"type": "null"}]
                }
            else:
                json_schema_props[field] = {}
    return json_schema_props


def _opensearch_template_to_jsonschema(template: dict) -> dict:
    """Convert an OpenSearch index template to a nested JSON Schema.

    This function parses the nested OpenSearch mapping properties to produce a JSON
    Schema that can validate nested document objects directly.

    Parameters
    ----------
    template : dict
        Parsed content of an OpenSearch index template JSON file as
        downloaded from ``wazuh-indexer-plugins``.

    Returns
    -------
    dict
        A JSON Schema ``object`` that can be passed to
        a :mod:`jsonschema` validator.  Returns an empty dict if the
        template does not contain a ``template.mappings.properties``
        section.
    """
    try:
        mappings = template["template"]["mappings"]
        properties = mappings.get("properties", {})
    except (KeyError, TypeError):
        return {}

    if not properties:
        return {}

    schema: dict = {
        "type": "object",
        "properties": _build_jsonschema_properties(properties),
    }

    # OpenSearch "strict" dynamic mode disallows unknown fields.
    if mappings.get("dynamic") == "strict":
        schema["additionalProperties"] = False

    return schema


class MetricsSnapshotTasks:
    DEFAULT_METRICS_FREQUENCY = 600
    DEFAULT_METRICS_BULK_SIZE = 100
    SCHEMA_VERSION = "1"

    def __init__(self, server, cluster_items: dict):
        self.server = server
        if server is not None and hasattr(server, "setup_task_logger"):
            self.logger = server.setup_task_logger("metrics_snapshot")
        else:
            self.logger = logging.getLogger("wazuh")

        master_interval = cluster_items.get("intervals", {}).get("master", {})
        if "metrics_frequency" not in master_interval:
            self.logger.warning(
                f"metrics_frequency not found in cluster configuration. Using default: {self.DEFAULT_METRICS_FREQUENCY}"
            )

        if "metrics_bulk_size" not in master_interval:
            self.logger.warning(
                f"metrics_bulk_size not found in cluster configuration. Using default: {self.DEFAULT_METRICS_BULK_SIZE}"
            )

        self.frequency = master_interval.get(
            "metrics_frequency", self.DEFAULT_METRICS_FREQUENCY
        )
        if 0 < self.frequency < self.DEFAULT_METRICS_FREQUENCY:
            self.logger.warning(
                f"Configured metrics_frequency ({self.frequency}s) is below the minimum allowed "
                f"({self.DEFAULT_METRICS_FREQUENCY}s). The value will be clamped to "
                f"{self.DEFAULT_METRICS_FREQUENCY}s (10m)."
            )
        self.bulk_size = master_interval.get(
            "metrics_bulk_size", self.DEFAULT_METRICS_BULK_SIZE
        )
        self._schema_cache: dict[str, dict | None] = {}

    async def run_metrics_snapshot(self):
        if self.frequency == 0:
            self.logger.info("Metrics snapshot is disabled (metrics_frequency=0).")
            return

        # Run the first cycle immediately: without this, a manager restart means no
        # metrics documents for a full interval (at least 10 minutes) even though the
        # data to snapshot (agents, comms stats, engine metrics) is available right away.
        first_cycle = True
        while True:
            if not first_cycle:
                await asyncio.sleep(max(self.frequency, self.DEFAULT_METRICS_FREQUENCY))
            first_cycle = False
            try:
                await self._collect_and_index()
            except Exception:
                self.logger.exception("Metrics snapshot failed - skipping cycle")

    async def _collect_agents(self, timestamp: str) -> list:
        # Failures stay local, as in the comms/normalization collectors: left unguarded,
        # a wazuh-db outage propagates through the outer asyncio.gather() and skips comms
        # and normalization collection too. A malformed row costs that row, not the index.
        try:
            async with get_wdb_http_client() as wdb_client:
                agents_data = await wdb_client.get_all_agents()
        except Exception:
            self.logger.exception("Failed to collect agents from wazuh-db")
            return []

        node_name = self.server.configuration.get("node_name", "unknown")
        cluster_name = self.server.configuration.get("name", None)

        normalized = []
        for agent in agents_data:
            agent["@timestamp"] = timestamp
            agent["wazuh.cluster.node"] = node_name
            agent["wazuh.cluster.name"] = cluster_name
            try:
                normalized.append(self._normalize_agent_doc(agent))
            except Exception:
                self.logger.exception("Failed to normalize agent %s", agent.get("id"))

        return normalized

    async def _collect_comms_all_nodes(self, timestamp: str) -> list:
        """Collect wazuh-remoted stats from all cluster nodes via DAPI fan-out.

        Parameters
        ----------
        timestamp : str
            ISO 8601 timestamp to inject into each document as ``@timestamp``.

        Returns
        -------
        list of dict
            Documents ready for bulk indexing into ``wazuh-metrics-comms-v4``.
            Each document contains the remoted stats fields plus the metadata
            fields ``@timestamp``, ``wazuh.cluster.node``, and
            ``wazuh.cluster.name``.
        """
        local_node_name = self.server.configuration.get("node_name", "unknown")
        cluster_name = self.server.configuration.get("name", None)

        all_node_names = [local_node_name]
        for worker_name in self.server.clients:
            all_node_names.append(worker_name)

        comms_data = []
        system_nodes = None
        for node_name in all_node_names:
            try:
                if node_name == local_node_name:
                    result = get_daemons_stats(daemons_list=["wazuh-manager-remoted"])
                else:
                    # Resolved inside the try, once per cycle: get_system_nodes() opens a
                    # LocalClient, and a failure there must cost this fan-out, not the gather.
                    if system_nodes is None:
                        system_nodes = await get_system_nodes()
                    result = await DistributedAPI(
                        f=get_daemons_stats,
                        f_kwargs={
                            "daemons_list": ["wazuh-manager-remoted"],
                            "node_list": [node_name],
                        },
                        logger=self.logger,
                        request_type="distributed_master",
                        is_async=False,
                        wait_for_complete=True,
                        nodes=system_nodes,
                    ).distribute_function()

                # distribute_function() returns its WazuhException instead of raising, and an
                # exception has no affected_items: the getattr below would read [] and drop the node.
                if isinstance(result, Exception):
                    raise result

                # A rejected node arrives as failed_items, which that loop cannot see either.
                if getattr(result, "failed_items", None):
                    self.logger.warning(
                        "Node '%s' returned no comms stats: %s",
                        node_name,
                        result.failed_items,
                    )

                for item in getattr(result, "affected_items", []):
                    doc = dict(item)
                    doc["@timestamp"] = timestamp
                    doc["wazuh.cluster.node"] = node_name
                    doc["wazuh.cluster.name"] = cluster_name
                    comms_data.append(self._normalize_comms_doc(doc))
            except Exception:
                self.logger.exception(
                    "Failed to collect comms stats from node '%s'", node_name
                )

        return comms_data

    async def _collect_normalization_all_nodes(self, timestamp: str) -> list:
        """Collect Engine metrics from all cluster nodes via DAPI fan-out."""
        local_node_name = self.server.configuration.get("node_name", "unknown")
        cluster_name = self.server.configuration.get("name", None)

        all_node_names = [local_node_name] + list(self.server.clients)

        docs = []
        loop = asyncio.get_running_loop()
        system_nodes = None
        for node_name in all_node_names:
            try:
                if node_name == local_node_name:
                    result = await loop.run_in_executor(None, get_engine_metrics)
                else:
                    if system_nodes is None:
                        system_nodes = await get_system_nodes()
                    result = await DistributedAPI(
                        f=get_engine_metrics,
                        f_kwargs={"node_list": [node_name]},
                        logger=self.logger,
                        request_type="distributed_master",
                        is_async=False,
                        wait_for_complete=True,
                        nodes=system_nodes,
                    ).distribute_function()

                # Same two blind spots as in _collect_comms_all_nodes.
                if isinstance(result, Exception):
                    raise result

                if getattr(result, "failed_items", None):
                    self.logger.warning(
                        "Node '%s' returned no Engine metrics: %s",
                        node_name,
                        result.failed_items,
                    )

                for item in getattr(result, "affected_items", []):
                    node_ts = item.get("timestamp", timestamp)
                    for metric_entry in item.get("global", []):
                        docs.append(self._normalize_normalization_doc(
                            metric_entry, None, node_ts, cluster_name, node_name
                        ))
                    for space in item.get("spaces", []):
                        space_name = space.get("name", None)
                        for metric_entry in space.get("metrics", []):
                            docs.append(self._normalize_normalization_doc(
                                metric_entry, space_name, node_ts, cluster_name, node_name
                            ))
            except Exception:
                self.logger.exception(
                    "Failed to collect Engine metrics from node '%s'", node_name
                )

        return docs

    @staticmethod
    def _drop_none(doc: dict) -> dict:
        """Recursively drop None values and empty dicts from a dictionary.

        Empty dicts can arise when all child values were None and got removed
        during recursion (e.g. ``{"os": {"name": None}}`` -> ``{"os": {}}``).
        Keeping those empty objects would produce spurious empty fields in the
        indexed document (e.g. ``wazuh.agent.host.os = {}``).
        """
        cleaned = {}
        for k, v in doc.items():
            if isinstance(v, dict):
                v = MetricsSnapshotTasks._drop_none(v)
            if v is not None and v != {}:
                cleaned[k] = v
        return cleaned

    @staticmethod
    def _to_iso(value) -> str | None:
        """Convert a value to an ISO 8601 string.

        Handles ``datetime`` objects returned by ``WazuhDBQueryAgents``, the
        epoch seconds the ``/agents/all`` endpoint returns as digit strings
        (``dateAdd``, ``lastKeepAlive``, ``disconnection_time``) and strings
        that are already formatted. Returns *None* for absent values and for
        an epoch of 0, which is how wazuh-db stores "never", so that
        ``_drop_none`` can remove the field. The index maps these leaves as
        ``date`` with no format, so a raw digit string would be parsed as
        epoch milliseconds and land in 1970.
        """
        if value is None:
            return None
        if isinstance(value, datetime):
            return value.strftime("%Y-%m-%dT%H:%M:%SZ")
        if isinstance(value, bool):
            return None
        if isinstance(value, (int, float)) or (isinstance(value, str) and value.isdigit()):
            epoch = int(value)
            if epoch <= 0:
                return None
            return datetime.fromtimestamp(epoch, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        return str(value) if value else None

    @staticmethod
    def _normalize_agent_doc(doc: dict) -> dict:
        """Transform raw agent fields into the definitive index field names.

        Parameters
        ----------
        doc : dict
            Raw agent document from HTTP endpoint or WazuhDBQueryAgents.
            Supports both flat fields (os.name, os.version) and nested (os: {name: ...}).

        Returns
        -------
        dict
            Normalized document ready for indexing into ``wazuh-metrics-agents``.
        """
        # Support both nested os dict and flat os.* fields
        os_fields = doc.get("os", {})
        if not os_fields:
            # Extract from flat os.* fields (HTTP endpoint format)
            os_fields = {
                "name": doc.get("os.name"),
                "version": doc.get("os.version"),
                "platform": doc.get("os.platform"),
                "type": doc.get("os.type"),
                "arch": doc.get("os.arch"),
                "major": doc.get("os.major"),
                "minor": doc.get("os.minor"),
            }

        ip = doc.get("ip")
        raw_register_ip = doc.get("registerIP", "")

        register_ip = "0.0.0.0" if raw_register_ip == "any" else (raw_register_ip or None)  # nosec B104

        # Agent ids are conventionally zero-padded to 3 digits everywhere else in the
        # framework (see wazuh.core.agent). The /agents/all HTTP endpoint returns a raw
        # int64, so pad it here to keep this index's `wazuh.agent.id` correlatable with
        # every other Wazuh index (alerts, vulnerabilities, agent API).
        raw_id = doc.get("id")
        agent_id = str(raw_id).zfill(3) if raw_id is not None else None

        # Groups come from the agent table's comma-separated `group` column, the same source
        # the /agents API reads. The /agents/all HTTP endpoint returns it raw; a caller that
        # already split it (the WazuhDBQueryAgents shape this function also accepts) goes
        # through the same filter. An agent with no groups leaves the field out instead of
        # asserting an empty group list.
        raw_groups = doc.get("group")
        if isinstance(raw_groups, str):
            raw_groups = raw_groups.split(",")
        if raw_groups is not None:
            raw_groups = [group for group in raw_groups if group]

        return MetricsSnapshotTasks._drop_none(
            {
                "@timestamp": MetricsSnapshotTasks._to_iso(doc.get("@timestamp")),
                "wazuh": {
                    "agent": {
                        "id": agent_id,
                        "name": doc.get("name"),
                        "version": doc.get("version"),
                        "groups": raw_groups or None,
                        "status": doc.get("status"),
                        "status_code": doc.get("status_code"),
                        "registered_at": MetricsSnapshotTasks._to_iso(
                            doc.get("dateAdd")
                        ),
                        "last_seen": MetricsSnapshotTasks._to_iso(
                            doc.get("lastKeepAlive")
                        ),
                        "disconnected_at": MetricsSnapshotTasks._to_iso(
                            doc.get("disconnection_time")
                        ),
                        "register": {"ip": register_ip},
                        "host": {
                            "ip": [ip] if ip else None,
                            "architecture": os_fields.get("arch"),
                            "os": {
                                "name": os_fields.get("name"),
                                "version": os_fields.get("version"),
                                "platform": os_fields.get("platform"),
                            },
                        },
                    },
                    "cluster": {
                        "name": doc.get("wazuh.cluster.name"),
                        "node": doc.get("wazuh.cluster.node"),
                    },
                    "schema": {"version": MetricsSnapshotTasks.SCHEMA_VERSION},
                },
            }
        )

    @staticmethod
    def _normalize_comms_doc(doc: dict) -> dict:
        """Transform raw remoted stats fields into the definitive index field names.

        Parameters
        ----------
        doc : dict
            Raw comms document from DAPI fan-out.  Supports the v5.0 stats
            format where metrics are nested under a ``metrics`` key.

        Returns
        -------
        dict
            Normalized document ready for indexing into ``wazuh-metrics-comms-v4``.
        """
        # v5.0 nests stats under "metrics"; fall back to flat keys for compat
        m = doc.get("metrics", {})
        bytes_info = m.get("bytes", {})
        queues = m.get("queues", {}).get("received", {})
        msgs_recv = m.get("messages", {}).get("received_breakdown", {})
        ctrl_bkdn = m.get("control_messages_queue_breakdown", {})

        # Pre-extract v5.0 values so each .get() is called only once.
        # Use `x if x is not None else y` instead of `x or y` to correctly
        # preserve zero values (Python's `or` treats 0 as falsy, which would
        # cause valid zero counters to fall through to the legacy flat key and
        # ultimately be dropped by _drop_none when that key is also absent).
        raw_queue_usage = queues.get("usage")
        raw_queue_capacity = queues.get("size")
        raw_tcp_sessions = m.get("tcp_sessions")
        raw_evt_total = msgs_recv.get("events")
        raw_evt_failed = msgs_recv.get("events_failed")
        raw_upgrade_ack = msgs_recv.get("upgrade_ack")
        raw_discarded = msgs_recv.get("discarded")
        raw_sent_bytes = bytes_info.get("sent")
        raw_recv_bytes = bytes_info.get("received")
        raw_ctrl_total = (
            m.get("messages", {}).get("received_breakdown", {}).get("control")
        )
        raw_ctrl_usage = m.get("control_messages_queue_usage")
        raw_dequeued_after = msgs_recv.get("dequeued_after")
        raw_ctrl_inserted = ctrl_bkdn.get("inserted")
        raw_ctrl_replaced = ctrl_bkdn.get("replaced")
        raw_ctrl_processed = ctrl_bkdn.get("processed")

        return MetricsSnapshotTasks._drop_none(
            {
                "@timestamp": MetricsSnapshotTasks._to_iso(doc.get("@timestamp")),
                "wazuh": {
                    "cluster": {
                        "name": doc.get("wazuh.cluster.name"),
                        "node": doc.get("wazuh.cluster.node"),
                    },
                    "schema": {"version": MetricsSnapshotTasks.SCHEMA_VERSION},
                },
                "event": {"module": "remoted"},
                "events": {
                    "total": raw_evt_total
                    if raw_evt_total is not None
                    else doc.get("evt_count"),
                    "failed": {"total": raw_evt_failed},
                },
                "queue": {
                    "size": raw_queue_usage
                    if raw_queue_usage is not None
                    else doc.get("queue_size"),
                    "capacity": raw_queue_capacity
                    if raw_queue_capacity is not None
                    else doc.get("total_queue_size"),
                },
                "tcp": {
                    "sessions": raw_tcp_sessions
                    if raw_tcp_sessions is not None
                    else doc.get("tcp_sessions")
                },
                "discarded": {
                    "total": raw_discarded
                    if raw_discarded is not None
                    else doc.get("discarded_count")
                },
                "network": {
                    "egress": {
                        "bytes": raw_sent_bytes
                        if raw_sent_bytes is not None
                        else doc.get("sent_bytes")
                    },
                    "ingress": {
                        "bytes": raw_recv_bytes
                        if raw_recv_bytes is not None
                        else doc.get("recv_bytes")
                    },
                },
                "messages": {
                    "total": raw_ctrl_total
                    if raw_ctrl_total is not None
                    else doc.get("ctrl_msg_count"),
                    "control": {
                        "dropped_on_close": {
                            "total": raw_dequeued_after
                            if raw_dequeued_after is not None
                            else doc.get("dequeued_after_close")
                        },
                        "usage": raw_ctrl_usage
                        if raw_ctrl_usage is not None
                        else doc.get("ctrl_msg_queue_usage"),
                        "received": {
                            "total": raw_ctrl_inserted
                            if raw_ctrl_inserted is not None
                            else doc.get("ctrl_msg_queue_inserted")
                        },
                        "replaced": {
                            "total": raw_ctrl_replaced
                            if raw_ctrl_replaced is not None
                            else doc.get("ctrl_msg_queue_replaced")
                        },
                        "processed": {
                            "total": raw_ctrl_processed
                            if raw_ctrl_processed is not None
                            else doc.get("ctrl_msg_processed")
                        },
                    },
                    "upgrades": {"total": raw_upgrade_ack},
                },
            }
        )

    @staticmethod
    def _normalize_normalization_doc(
        metric_entry: dict,
        space_name: str,
        timestamp: str,
        cluster_name: str,
        node_name: str,
    ) -> dict:
        """Transform a single Engine metric entry into an indexable document.

        One call = one document. Called once per entry in global[] and once
        per entry in each space's metrics[].
        """
        return {
            "@timestamp": timestamp,
            "event": {
                "module": "wazuh-manager-analysisd",
                "kind": "metrics",
            },
            "metric": {
                "name": metric_entry["name"],
                "type": metric_entry["type"],
                "enabled": metric_entry["enabled"],
                "value": metric_entry["value"],
            },
            "wazuh": {
                "cluster": {
                    "name": cluster_name,
                    "node": node_name,
                },
                "space": {
                    "name": space_name,
                },
            },
        }

    def _load_schema(self, schema_filename: str) -> dict | None:
        """Load and cache an OpenSearch index template schema.

        Looks for the schema file in :data:`wazuh.core.common.INDEXER_PLUGINS_PATH`.
        If the file is absent or cannot be parsed, a warning is logged and
        ``None`` is returned so that callers can skip validation gracefully.

        Parameters
        ----------
        schema_filename : str
            Basename of the JSON schema file (e.g.
            ``"metrics-agents.json"``).

        Returns
        -------
        dict or None
            Parsed JSON Schema ready for a :mod:`jsonschema` validator, or
            ``None`` when the file is unavailable.
        """
        if schema_filename in self._schema_cache:
            return self._schema_cache[schema_filename]

        schema_path = os.path.join(common.INDEXER_PLUGINS_PATH, schema_filename)
        if not os.path.isfile(schema_path):
            self.logger.warning(
                "Metrics schema '%s' not found at '%s'. "
                "Schema validation will be skipped. "
                "Run 'make deps' to download the required schema files.",
                schema_filename,
                schema_path,
            )
            self._schema_cache[schema_filename] = None
            return None

        try:
            with open(schema_path) as f:
                template = json.load(f)
            schema = _opensearch_template_to_jsonschema(template)
            if not schema:
                self.logger.warning(
                    "Could not extract a valid JSON Schema from '%s'. "
                    "Schema validation will be skipped.",
                    schema_filename,
                )
                self._schema_cache[schema_filename] = None
                return None
            self._schema_cache[schema_filename] = schema
            return schema
        except Exception:
            self.logger.exception(
                "Failed to load metrics schema '%s'.", schema_filename
            )
            self._schema_cache[schema_filename] = None
            return None

    def _validate_documents(self, docs: list, schema: dict, index_name: str) -> list:
        """Validate a list of documents against a JSON Schema, filtering invalid ones.

        Each document is validated independently.  Documents that fail
        validation are dropped and a detailed error is logged; valid
        documents are returned unchanged.

        Parameters
        ----------
        docs : list of dict
            Documents to validate before indexing.
        schema : dict
            JSON Schema to validate against (as returned by
            :func:`_opensearch_template_to_jsonschema`).
        index_name : str
            Target index name, used only for log messages.

        Returns
        -------
        list of dict
            Subset of ``docs`` that passed validation.

        Notes
        -----
        The validator is built once per call. ``jsonschema.validate()`` checks the schema
        against its metaschema and builds a new validator on every call, which made one
        document cost about 250 times more: with thousands of agents a cycle spent minutes
        on validation alone.
        """
        validator_class = validator_for(schema)
        validator_class.check_schema(schema)
        validator = validator_class(schema)

        valid_docs = []
        for doc in docs:
            # best_match() picks the error jsonschema.validate() would have raised.
            error = best_match(validator.iter_errors(doc))
            if error is None:
                valid_docs.append(doc)
            else:
                self.logger.error(
                    "Document failed schema validation for index '%s': %s",
                    index_name,
                    error.message,
                )
        return valid_docs

    async def _collect_and_index(self):
        self.logger.info("Starting metrics snapshot cycle.")
        timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

        agent_docs, comms_docs, normalization_docs = await asyncio.gather(
            self._collect_agents(timestamp),
            self._collect_comms_all_nodes(timestamp),
            self._collect_normalization_all_nodes(timestamp),
        )
        collected = {
            AGENTS_INDEX: len(agent_docs),
            COMMS_INDEX: len(comms_docs),
            NORMALIZATION_INDEX: len(normalization_docs),
        }

        agents_schema = self._load_schema("metrics-agents.json")
        comms_schema = self._load_schema("metrics-comms.json")
        normalization_schema = self._load_schema("metrics-normalization.json")

        # Validation is CPU-bound and grows with the number of agents, connected or not: run on
        # the event loop it stalls the cluster (workers, local clients, timers) until it ends.
        def validate_all() -> tuple:
            return tuple(
                self._validate_documents(docs, schema, index) if schema else docs
                for docs, schema, index in (
                    (agent_docs, agents_schema, AGENTS_INDEX),
                    (comms_docs, comms_schema, COMMS_INDEX),
                    (normalization_docs, normalization_schema, NORMALIZATION_INDEX),
                )
            )

        agent_docs, comms_docs, normalization_docs = await asyncio.to_thread(validate_all)
        # "-" marks an index whose schema could not be loaded: its documents went to the
        # indexer unvalidated, and _load_schema() only warns about that once per process.
        validated = {
            AGENTS_INDEX: len(agent_docs) if agents_schema else "-",
            COMMS_INDEX: len(comms_docs) if comms_schema else "-",
            NORMALIZATION_INDEX: len(normalization_docs) if normalization_schema else "-",
        }

        async with get_indexer_client() as indexer:
            indexed_agents, indexed_comms, indexed_normalization = await asyncio.gather(
                indexer.metrics.bulk_index(AGENTS_INDEX, agent_docs, self.bulk_size),
                indexer.metrics.bulk_index(COMMS_INDEX, comms_docs, self.bulk_size),
                indexer.metrics.bulk_index(
                    NORMALIZATION_INDEX, normalization_docs, self.bulk_size
                ),
            )
        indexed = {
            AGENTS_INDEX: indexed_agents,
            COMMS_INDEX: indexed_comms,
            NORMALIZATION_INDEX: indexed_normalization,
        }

        self.logger.info(
            "Metrics snapshot cycle completed. Collected/validated/indexed per index: %s",
            {index: f"{collected[index]}/{validated[index]}/{indexed[index]}" for index in collected},
        )
