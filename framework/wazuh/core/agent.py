# Copyright (C) Wazuh Inc.
# Created by Wazuh, Inc. <info@wazuh.com>.
# This program is free software; you can redistribute it and/or modify it under the terms of GP

import contextvars
import inspect
import ipaddress
import json
import logging
import re
import threading
from base64 import b64encode
from contextlib import contextmanager
from functools import wraps
from json import loads
from os import listdir, path
from shutil import rmtree

from wazuh.core import common
from wazuh.core.InputValidator import InputValidator
from wazuh.core.cluster.utils import get_manager_status
from wazuh.core.common import DATE_FORMAT
from wazuh.core.engine_http import REMOTED_PUBLISH_TIMEOUT, AsyncRemotedHTTPClient, RemotedHTTPClient
from wazuh.core.exception import (
    WazuhException,
    WazuhError,
    WazuhInternalError,
    WazuhResourceNotFound,
)
from wazuh.core.utils import (
    WazuhVersion,
    plain_dict_to_nested_dict,
    get_fields_to_nest,
    WazuhDBQuery,
    WazuhDBQueryGroupBy,
    WazuhDBBackend,
    escape_like,
    validate_query,
    get_utc_now,
    get_date_from_timestamp,
)
from wazuh.core.task_http import TaskManagerHTTPClient
from wazuh.core.wazuh_socket import WazuhSocketJSON
from wazuh.core.wdb import WazuhDBConnection
from wazuh.core.wdb_http import get_wdb_http_client
from wazuh.rbac.utils import resource_cache
from wazuh.core.decorators import dapi_allower


detect_wrong_lines = re.compile(r"(.+ .+ (?:any|\d+\.\d+\.\d+\.\d+) \w+)")
detect_valid_lines = re.compile(
    r"^(\d{3,}) (.+) (any|\d+\.\d+\.\d+\.\d+) (\w+)", re.MULTILINE
)

logger = logging.getLogger('wazuh')

mutex = threading.Lock()
lock_file = None
lock_acquired = False

agent_regex = re.compile(r"^(\d{3,}) [^!].* .* .*$", re.MULTILINE)

GROUP_FIELDS = ["name", "mergedSum", "configSum", "count"]
GROUP_REQUIRED_FIELDS = ["name"]
GROUP_FILES_FIELDS = ["filename", "hash"]
GROUP_FILES_REQUIRED_FIELDS = ["filename"]

# How long to wait for an upgrade request, in seconds.
#
# Three deadlines have to stay ordered, shortest first:
#
#     wazuh_modules.upgrade_batch_deadline  <  this  <  the route's response backstop
#                    180 s                     240 s              300 s
#
# The module answering first is the point. A cold request fetches a repository index and a
# 50-100 MB WPK before the first task is written, and the module's own deadline is what turns that
# into a per-agent envelope this side can act on. Timing out here first would abandon a request the
# manager was still correctly working on -- and leave its tasks created but unreported.
UPGRADE_TIMEOUT = 240

# An agent version as a `q` ordering operand: 'v5.0.0', '5.0.0' or 4.x's 'Wazuh v4.14.5', optionally
# shortened to major or major.minor and with a pre-release suffix, which is ignored.
_VERSION_OPERAND_REGEX = re.compile(r"^(?:wazuh\s*)?v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:-[\w.]*)?$", re.IGNORECASE)
# Weights that turn major.minor.patch into one integer ordered like the version.
_VERSION_KEY_WEIGHTS = (1000000000000, 1000000, 1)


def version_order_key(version: str) -> int:
    """Turn a version given as a `q` ordering operand into the integer `version_order_sql` compares it with.

    Parameters
    ----------
    version : str
        Version, e.g. 'v5.0.0', '4.14.5' or 'Wazuh v4.14.5'.

    Raises
    ------
    WazuhError(1407)
        The value is not a version.

    Returns
    -------
    int
        Ordering key of the version.
    """
    match = _VERSION_OPERAND_REGEX.match(str(version).strip())
    if not match:
        raise WazuhError(
            1407,
            extra_message=f"'{version}' is not a version: use 'vX.Y.Z' to compare agent versions",
        )
    return sum(int(part or 0) * weight for part, weight in zip(match.groups(), _VERSION_KEY_WEIGHTS))


def version_order_sql(column: str) -> tuple:
    """Build the SQL that orders the agent versions stored in `column` as versions, not as text.

    Agents store their version as 'v5.0.0' (5.x) or 'Wazuh v4.14.5' (4.x), so the text order puts every 4.x
    agent after every 5.x one and 'v5.10.0' before 'v5.9.0'.

    Parameters
    ----------
    column : str
        Column holding the version.

    Returns
    -------
    tuple
        A condition true only for a stored 'X.Y.Z' version (a never-connected agent has none), and the
        integer expression `version_order_key` returns for the same version.
    """
    bare = f"LTRIM(LOWER({column}), 'wazuh v')"
    after_major = f"SUBSTR({bare}, INSTR({bare}, '.') + 1)"
    after_minor = f"SUBSTR({after_major}, INSTR({after_major}, '.') + 1)"
    weights = _VERSION_KEY_WEIGHTS
    key = (
        f"(CAST({bare} AS INTEGER) * {weights[0]} + CAST({after_major} AS INTEGER) * {weights[1]} + "
        f"CAST({after_minor} AS INTEGER) * {weights[2]})"
    )
    return f"{bare} GLOB '[0-9]*.[0-9]*.[0-9]*'", key


class WazuhDBQueryAgents(WazuhDBQuery):
    """Class used to query Wazuh agents."""

    oversized_rbac_field = "id"
    oversized_rbac_zfill = True

    def __init__(
        self,
        offset: int = 0,
        limit: int = common.DATABASE_LIMIT,
        sort: dict = None,
        search: dict = None,
        select: list = None,
        count: bool = True,
        get_data: bool = True,
        query: str = "",
        filters: dict = None,
        default_sort_field: str = "id",
        min_select_fields: set = None,
        remove_extra_fields: bool = True,
        distinct: bool = False,
        rbac_negate: bool = True,
        normalize_versions: bool = True,
    ):
        """Class constructor.

        Parameters
        ----------
        offset : int
            First item to return.
        limit : int
            Maximum number of items to return.
        sort : dict
            Sorts the items. Format: {"fields":["field1","field2"],"order":"asc|desc"}.
        select : list
            Select fields to return. Format: ["field1","field2"].
        filters : dict
            Defines field filters required by the user. Format: {"field1":"value1", "field2":["value2","value3"]}
        query : str
            Query to filter in database. Format: field operator value.
        search : dict
            Looks for items with the specified string. Format: {"fields": ["field1","field2"]}
        default_sort_field : str
            By default, return elements sorted by this field
        min_select_fields : set
            Fields that must be always be selected because they're necessary to compute other fields.
        count : bool
            Whether to compute totalItems or not.
        get_data : bool
            Whether to return data or not.
        distinct : bool
            Look for distinct values.
        rbac_negate : bool
            Whether to use IN or NOT IN on RBAC resources.
        normalize_versions : bool
            Whether to return the agents' versions in the 'vX.Y.Z' form or as stored.
        """
        if filters is None:
            filters = {}
        unify_wazuh_version_format(filters)
        expand_ipv6_filters(filters)
        if min_select_fields is None:
            min_select_fields = {"id"}
        backend = WazuhDBBackend(query_format="global")
        WazuhDBQuery.__init__(
            self,
            offset=offset,
            limit=limit,
            table="agent",
            sort=sort,
            search=search,
            select=select,
            filters=filters,
            fields=Agent.fields,
            default_sort_field=default_sort_field,
            default_sort_order="ASC",
            query=query,
            backend=backend,
            min_select_fields=min_select_fields,
            count=count,
            get_data=get_data,
            date_fields={"lastKeepAlive", "dateAdd"},
            extra_fields={"internal_key"},
            distinct=distinct,
            rbac_negate=rbac_negate,
        )
        self.remove_extra_fields = remove_extra_fields
        self.normalize_versions = normalize_versions

    def run(self) -> dict:
        """Execute the query and format the result.

        Returns
        -------
        dict
            Query result.
        """
        result = super().run()
        if "version" in self.fields and getattr(self, "normalize_versions", True):
            self._normalize_retrieved_versions(result)

        return result

    def _normalize_retrieved_versions(self, query_results: dict):
        """Normalize the agents' versions retrieved from the database.

        Parameters
        ----------
        query_results : dict
            Query results.

        """

        for item in query_results["items"]:
            if "version" in item:
                try:
                    item["version"] = str(
                        WazuhVersion(item["version"], treat_as_empty=[None, "N/A"])
                    )
                except ValueError:
                    # An agent can end up with an unparseable version stored in wdb (e.g. remoted
                    # persists it verbatim when rejecting a malformed startup version). Don't let
                    # that one row break listing every other agent.
                    logger.warning("Agent '%s' has an unparseable version '%s', showing it as 'N/A'",
                                    item.get("id"), item["version"])
                    item["version"] = "N/A"

    def _filter_date(self, date_filter: dict, filter_db_name: str):
        """Add date filter to the Wazuh query."""
        WazuhDBQuery._filter_date(self, date_filter, filter_db_name)
        self.query += " AND id != 0"

    def _sort_query(self, field: str) -> str:
        """Generate sort string with specific casts to sort correctly.

        Returns
        -------
        str
            String corresponding to the sort part of the query.
        """
        if field == "os.version":
            # Order by os major version and os minor version
            return (
                "CAST(os_major AS INTEGER) {0}, CAST(os_minor AS INTEGER) {0}".format(
                    self.sort["order"]
                )
            )
        return WazuhDBQuery._sort_query(self, field)

    def _add_search_to_query(self):
        """Add search to the Wazuh query with the specific implications.

        Since IDs are stored in the database as integers, id searches must be turned into integers to work as expected.
        """
        if self.search:
            del self.fields["id"]
            WazuhDBQuery._add_search_to_query(self)
            self.fields["id"] = "id"
            self.query = self.query[:-1] + " OR id LIKE :search_id ESCAPE '\\')"
            self.request["search_id"] = (
                int(self.search["value"])
                if self.search["value"].isdigit()
                else escape_like(self.search["value"])
            )

    def _format_data_into_dictionary(self) -> dict:
        """Compute 'status' field, format id with zero padding and remove non-user-requested fields. Also, remove extra
        fields (internal key and registration IP).

        Returns
        -------
        dict
            Formatted data.
        """
        fields_to_nest, non_nested = get_fields_to_nest(self.fields.keys(), ["os"], ".")

        selected_fields = (
            self.select - self.extra_fields if self.remove_extra_fields else self.select
        )
        selected_fields |= self.min_select_fields
        aux = list()
        for item in self._data:
            # As this is a timestamp, we remove it when its value is 0
            if item.get("disconnection_time") == 0:
                del item["disconnection_time"]
            aux_dict = dict()
            for key, value in item.items():
                if key in selected_fields:
                    aux_dict[key] = format_fields(key, value)

            aux.append(aux_dict)

        self._data = aux

        self._data = [
            plain_dict_to_nested_dict(d, fields_to_nest, non_nested, ["os"], ".")
            for d in self._data
        ]

        return super()._format_data_into_dictionary()

    def _parse_legacy_filters(self):
        """Parse legacy filters."""
        if (
            "older_than" in self.legacy_filters
            and self.legacy_filters["older_than"] != "0s"
        ):
            if self.legacy_filters["older_than"]:
                if self.q:
                    # A ')' in q closing a group it never opened would escape the older_than condition
                    validate_query(self.q)
                self.q = (
                    (f"({self.q});" if self.q else "")
                    + "(lastKeepAlive>{0};status!=never_connected,dateAdd>{0};status=never_connected)".format(
                        self.legacy_filters["older_than"]
                    )
                )
            del self.legacy_filters["older_than"]

        # some legacy filters can contain multiple values to filter separated by commas. That must split in a list.
        self.legacy_filters.get("older_than", None) == "0s" and self.legacy_filters.pop(
            "older_than"
        )
        legacy_filters_as_list = {
            name: value if isinstance(value, list) else [value]
            for name, value in self.legacy_filters.items()
        }
        # each filter is represented using a dictionary containing the following fields:
        #   * Value     -> Value to filter by
        #   * Field     -> Field to filter by. Since there can be multiple filters over the same field, a numeric ID
        #                  must be added to the field name.
        #   * Operator  -> Operator to use in the database query. In legacy filters the only available one is =.
        #   * Separator -> Logical operator used to join queries. In legacy filters, the AND operator is used when
        #                  different fields are filtered and the OR operator is used when filtering by the same field
        #                  multiple times.
        #   * Level     -> The level defines the number of parenthesis the query has. In legacy filters, no
        #                  parenthesis are used except when filtering over the same field.

        # Add RBAC filters and remove them from query_filters
        if "rbac_ids" in legacy_filters_as_list:
            rbac_value = [
                int(i) if isinstance(i, str) and i.isascii() and i.isdigit() else i
                for i in legacy_filters_as_list.pop("rbac_ids")
            ]
            operator = "NOT IN" if self.rbac_negate else "IN"
        else:
            rbac_value = None

        if rbac_value is not None and (rbac_value or not self.rbac_negate):
            self.query_filters += [
                {
                    "value": rbac_value,
                    "field": "rbac_id",
                    "operator": operator,
                    "separator": "AND",
                    "level": 0,
                }
            ]

        legacy_filters_as_list = self._drop_passed_values(legacy_filters_as_list)
        self.query_filters += [
            {
                "value": None if subvalue == "null" else subvalue,
                "field": "{}${}".format(name, i),
                "operator": "=",
                "separator": "AND" if len(value) <= 1 or len(value) == i + 1 else "OR",
                "level": 0 if i == len(value) - 1 else 1,
            }
            for name, value in legacy_filters_as_list.items()
            for i, subvalue in enumerate(value)
        ]
        if self.query_filters:
            # if only traditional filters have been defined, remove last AND from the query.
            self.query_filters[-1]["separator"] = "" if not self.q else "AND"

    def _process_filter(self, field_name: str, field_filter: str, q_filter: dict):
        """Process filters for specific fields.

        Raises
        ------
        WazuhError(1409)
            If the operator of the filter is not valid.
        """
        if field_name == "version" and q_filter["operator"] in ("<", ">") and q_filter["value"] is not None:
            # Compared as versions: the stored text ('Wazuh v4.14.5', 'v5.0.0') does not order like one.
            is_version, key = version_order_sql(self.fields[field_name])
            self.query += f"{is_version} AND {key} {q_filter['operator']} :{field_filter}"
            self.request[field_filter] = version_order_key(q_filter["value"])
        elif field_name == "group" and q_filter["value"] is not None:
            valid_group_operators = {"=", "!=", "~"}

            # Group names are case-sensitive (two names that differ only in case are two groups), so '=' and '!='
            # match the name exactly: instr() is case-sensitive and, unlike LIKE, has no wildcard characters.
            if q_filter["operator"] == "=":
                self.query += (
                    f"instr(',' || {self.fields[field_name]} || ',', :{field_filter}) > 0"
                )
                self.request[field_filter] = f",{q_filter['value']},"
            elif q_filter["operator"] == "!=":
                self.query += f"NOT instr(',' || {self.fields[field_name]} || ',', :{field_filter}) > 0"
                self.request[field_filter] = f",{q_filter['value']},"
            elif q_filter["operator"] == "LIKE":
                self.query += f"{self.fields[field_name]} LIKE :{field_filter} ESCAPE '\\'"
                self.request[field_filter] = f"%{escape_like(q_filter['value'])}%"
            else:
                raise WazuhError(
                    1409,
                    f"Valid operators for 'group' field: {', '.join(valid_group_operators)}. "
                    f"Used operator: {q_filter['operator']}",
                )
        else:
            WazuhDBQuery._process_filter(self, field_name, field_filter, q_filter)


class WazuhDBQueryAgentList(WazuhDBQueryAgents):
    """Sort GET /agents and group members before pagination, without changing aggregate queries."""

    def _sort_query(self, field: str) -> str:
        if field != "version":
            return super()._sort_query(field)

        # At this point the query includes all filters but no ORDER BY or LIMIT.
        # Reuse those filters for selective lookups. A long RBAC list may already
        # fill the WDB request, so avoid sending it twice. The outer query always
        # enforces permissions, and unused ranks cannot change the relative order.
        source = self.query.format("version")
        source_size = len(self.backend._substitute_params(source, self.request).encode())
        if source_size * 2 > common.MAX_QUERY_FILTERS_RESERVED_SIZE:
            source = "SELECT version FROM agent"

        # Rank distinct stored strings once. Equal versions share a rank so the
        # remaining ORDER BY fields still decide ties. Keep the lookup inside
        # ORDER BY so the WDB count query does not have to build the ranks.
        # Materialize before parsing so SQLite cannot push string operations
        # below DISTINCT and repeat them for every matching agent.
        # Match WazuhVersion's case-sensitive prefix and three numeric components.
        # LTRIM removes a run of digits, leaving the next separator or suffix.
        sql = """
            WITH versions AS MATERIALIZED (SELECT DISTINCT version AS raw FROM ({source})),
            prefixes AS (
                SELECT raw, CASE WHEN raw GLOB 'Wazuh *' THEN SUBSTR(raw, 7) ELSE raw END AS label
                FROM versions
            ),
            majors AS (
                SELECT raw, CASE WHEN label GLOB 'v*' THEN SUBSTR(label, 2) ELSE label END AS major
                FROM prefixes
            ),
            minors AS (
                SELECT raw, major, SUBSTR(LTRIM(major, '0123456789'), 2) AS minor
                FROM majors WHERE major GLOB '[0-9]*' AND LTRIM(major, '0123456789') GLOB '.*'
            ),
            patches AS (
                SELECT raw, major, minor, SUBSTR(LTRIM(minor, '0123456789'), 2) AS patch
                FROM minors WHERE minor GLOB '[0-9]*' AND LTRIM(minor, '0123456789') GLOB '.*'
            ),
            releases AS (
                SELECT raw, CAST(major AS INTEGER) AS x, CAST(minor AS INTEGER) AS y,
                       CAST(patch AS INTEGER) AS z, LTRIM(patch, '0123456789') AS tail
                FROM patches WHERE patch GLOB '[0-9]*'
            ),
            tags AS MATERIALIZED (
                SELECT raw, x, y, z, CASE WHEN tail GLOB '-*' THEN SUBSTR(tail, 2) ELSE tail END AS tag
                FROM releases WHERE (x, y, z) != (0, 0, 0)
            ),
            prereleases AS (
                SELECT raw, x, y, z,
                       CASE WHEN tag GLOB 'alpha*' THEN 'alpha' WHEN tag GLOB 'beta*' THEN 'beta'
                            WHEN tag GLOB 'rc*' THEN 'rc' ELSE 'stable' END AS stage, tag
                FROM tags
            ),
            numbers AS MATERIALIZED (
                SELECT raw, x, y, z, stage, SUBSTR(tag, LENGTH(stage) + 1) AS number FROM prereleases
            ),
            ranks AS (
                SELECT raw, DENSE_RANK() OVER (ORDER BY x, y, z, stage,
                    CASE WHEN stage != 'stable' THEN
                        SUBSTR(number, 1, LENGTH(number) - LENGTH(LTRIM(number, '0123456789')))
                    END
                ) AS position FROM numbers
            )
            SELECT position FROM ranks WHERE raw = agent.version
        """
        lookup = " ".join(sql.split()).format(source=source)
        return f"({lookup}) {self.sort['order']}"


class WazuhDBQueryGroup(WazuhDBQuery):
    """Class used to query Wazuh groups."""

    oversized_rbac_field = "name"

    def __init__(
        self,
        offset: int = 0,
        limit: int = common.DATABASE_LIMIT,
        sort: dict = None,
        search: dict = None,
        select: list = None,
        get_data: bool = True,
        query: str = "",
        filters: dict = None,
        count: bool = True,
        default_sort_field: str = "name",
        min_select_fields: set = None,
        remove_extra_fields: bool = True,
        rbac_negate: bool = True,
        distinct: bool = False,
    ):
        """Class constructor.

        Parameters
        ----------
        offset : int
            First item to return.
        limit : int
            Maximum number of items to return.
        sort : dict
            Sorts the items. Format: {"fields":["field1","field2"],"order":"asc|desc"}.
        select : list
            Select fields to return. Format: ["field1","field2"].
        filters : dict
            Defines field filters required by the user. Format: {"field1":"value1", "field2":["value2","value3"]}
        query : str
            Query to filter in database. Format: field operator value.
        search : dict
            Looks for items with the specified string. Format: {"fields": ["field1","field2"]}
        default_sort_field : str
            By default, return elements sorted by this field
        min_select_fields : set
            Fields that must be always be selected because they're necessary to compute other fields.
        count : bool
            Whether to compute totalItems or not.
        get_data : bool
            Whether to return data or not.
        rbac_negate : bool
            Whether to use IN or NOT IN on RBAC resources.
        distinct : bool
            Look for distinct values.
        """
        if filters is None:
            filters = {}
        if min_select_fields is None:
            min_select_fields = {"name"}
        backend = WazuhDBBackend(query_format="global")
        WazuhDBQuery.__init__(
            self,
            offset=offset,
            limit=limit,
            table="`group`",
            sort=sort,
            search=search,
            select=select,
            filters=filters,
            fields={"name": "name"},
            default_sort_field=default_sort_field,
            default_sort_order="ASC",
            query=query,
            backend=backend,
            min_select_fields=min_select_fields,
            count=count,
            get_data=get_data,
            rbac_negate=rbac_negate,
            distinct=distinct,
        )
        self.remove_extra_fields = remove_extra_fields

    def _add_sort_to_query(self):
        """Consider the option to sort by count."""
        self.fields["count"] = "count(id_group)"
        super()._add_sort_to_query()

    def _add_search_to_query(self):
        """Add search to the Wazuh query with the specific implications."""
        super()._add_search_to_query()
        self.query = self.query.replace("WHERE  AND", "WHERE")
        if "search" not in self.query:
            self.query = self.query.rstrip("WHERE ")
        self.query += " GROUP BY name"

    def _default_query(self) -> str:
        """Get default query.

        Returns
        -------
        str
            Default query.
        """
        return "SELECT name, count(id_group) AS count from `group` LEFT JOIN `belongs` on id=id_group WHERE "

    def _get_total_items(self):
        """Get total items."""
        total_items_query = "SELECT COUNT(*) FROM ({}) AS total_groups".format(
            self.query
        )
        self.total_items = self.backend.execute(total_items_query, self.request, True)

    def _execute_data_query(self):
        """Execute the query in the backend."""
        self._data = self.backend.execute(self.query, self.request)

    def _parse_legacy_filters(self):
        """Parses legacy filters."""
        if (
            "older_than" in self.legacy_filters
            and self.legacy_filters["older_than"] != "0s"
        ):
            if self.legacy_filters["older_than"]:
                if self.q:
                    # A ')' in q closing a group it never opened would escape the older_than condition
                    validate_query(self.q)
                self.q = (
                    (f"({self.q});" if self.q else "")
                    + "(lastKeepAlive>{0};status!=never_connected,dateAdd>{0};status=never_connected)".format(
                        self.legacy_filters["older_than"]
                    )
                )
            del self.legacy_filters["older_than"]

        # some legacy filters can contain multiple values to filter separated by commas. That must split in a list.
        self.legacy_filters.get("older_than", None) == "0s" and self.legacy_filters.pop(
            "older_than"
        )
        legacy_filters_as_list = {
            name: value if isinstance(value, list) else [value]
            for name, value in self.legacy_filters.items()
        }
        # each filter is represented using a dictionary containing the following fields:
        #   * Value     -> Value to filter by
        #   * Field     -> Field to filter by. Since there can be multiple filters over the same field, a numeric ID
        #                  must be added to the field name.
        #   * Operator  -> Operator to use in the database query. In legacy filters the only available one is =.
        #   * Separator -> Logical operator used to join queries. In legacy filters, the AND operator is used when
        #                  different fields are filtered and the OR operator is used when filtering by the same field
        #                  multiple times.
        #   * Level     -> The level defines the number of parenthesis the query has. In legacy filters, no
        #                  parenthesis are used except when filtering over the same field.

        # Add RBAC filters and remove them from query_filters
        if "rbac_ids" in legacy_filters_as_list:
            rbac_value = legacy_filters_as_list.pop("rbac_ids")
            operator = "NOT IN" if self.rbac_negate else "IN"
        else:
            rbac_value = None

        if rbac_value is not None:
            self.query_filters += [
                {
                    "value": rbac_value,
                    "field": "rbac_name",
                    "operator": operator,
                    "separator": "AND",
                    "level": 0,
                }
            ]

        legacy_filters_as_list = self._drop_passed_values(legacy_filters_as_list)
        self.query_filters += [
            {
                "value": None if subvalue == "null" else subvalue,
                "field": "{}${}".format(name, i),
                "operator": "=",
                "separator": "AND" if len(value) <= 1 or len(value) == i + 1 else "OR",
                "level": 0 if i == len(value) - 1 else 1,
            }
            for name, value in legacy_filters_as_list.items()
            for i, subvalue in enumerate(value)
        ]

        if self.query_filters:
            # if only traditional filters have been defined, remove last AND from the query.
            self.query_filters[-1]["separator"] = "" if not self.q else "AND"


class WazuhDBQueryGroupByAgents(WazuhDBQueryGroupBy, WazuhDBQueryAgents):
    """Class used to query grouping by agents."""

    # The GROUP BY select cannot be narrowed to the RBAC field, so oversized_run is not supported here.
    oversized_rbac_field = None

    def __init__(self, filter_fields: dict, *args: dict, **kwargs: dict):
        """Class constructor.

        Parameters
        ----------
        filter_fields : dict
            Fields to filter by.
        """
        WazuhDBQueryAgents.__init__(self, *args, **kwargs)
        WazuhDBQueryGroupBy.__init__(
            self,
            *args,
            table=self.table,
            fields=self.fields,
            filter_fields=filter_fields,
            default_sort_field=self.default_sort_field,
            backend=self.backend,
            date_fields=self.date_fields,
            extra_fields=self.extra_fields,
            **kwargs,
        )
        self.remove_extra_fields = True

    def _format_data_into_dictionary(self) -> str:
        """Add <field>: 'N/A' when filter field is not within the response. Compute 'status' field, format id with
        zero padding and remove non-user-requested fields. Also remove, extra fields (internal key and registration IP).

        Returns
        -------
        str
            Formatted data.
        """
        for result in self._data:
            for field in self.filter_fields["fields"]:
                if field not in result.keys():
                    result[field] = "N/A"

        fields_to_nest, non_nested = get_fields_to_nest(self.fields.keys(), ["os"], ".")

        selected_fields = (
            self.select - self.extra_fields if self.remove_extra_fields else self.select
        )

        aux = list()
        for item in self._data:
            aux_dict = dict()
            for key, value in item.items():
                if key in selected_fields:
                    aux_dict[key] = format_fields(key, value)

            aux.append(aux_dict)

        self._data = aux
        self._data = [
            plain_dict_to_nested_dict(d, fields_to_nest, non_nested, ["os"], ".")
            for d in self._data
        ]

        return WazuhDBQuery._format_data_into_dictionary(self)

    def run(self) -> dict:
        """Execute the query, merging the groups that only differed in how the agent version was stored.

        Agents report their version with or without the leading 'v' ('5.0.0', 'v5.0.0'), and the GROUP BY
        runs on the stored text, so one version can come back as two groups once normalized. They are
        merged here, adding up their counts.

        Returns
        -------
        dict
            Query result.
        """
        result = super().run()
        if "version" not in self.filter_fields["fields"] or not self.normalize_versions:
            return result

        merged = {}
        for item in result["items"]:
            key = json.dumps({k: v for k, v in item.items() if k != "count"}, sort_keys=True, default=str)
            if key in merged:
                merged[key]["count"] = merged[key].get("count", 0) + item.get("count", 0)
            else:
                merged[key] = item
        # totalItems counts the rows, so it loses the ones merged away.
        result["totalItems"] -= len(result["items"]) - len(merged)
        result["items"] = list(merged.values())

        return result


class Agent:
    """Wazuh Agent object."""

    fields = {
        "id": "id",
        "name": "name",
        "ip": "coalesce(ip,register_ip)",
        "status": "connection_status",
        "os.name": "os_name",
        "os.version": "os_version",
        "os.type": "os_type",
        "os.platform": "os_platform",
        "version": "version",
        "dateAdd": "date_add",
        "group": "`group`",
        "os.major": "os_major",
        "os.minor": "os_minor",
        "os.arch": "os_arch",
        "lastKeepAlive": "last_keepalive",
        "internal_key": "internal_key",
        "registerIP": "register_ip",
        "disconnection_time": "disconnection_time",
        "status_code": "status_code",
    }

    def __init__(
        self,
        id: str = None,
        name: str = None,
        ip: str = None,
        key: str = None,
        force: dict = None,
    ):
        """Initialize an agent.

        `id` when the agent exists.
        `name` and `ip`: generate ID and key automatically.
        `name`, `ip` and `force`: generate ID and key automatically, removing old agent with same name or IP if `force`
            configuration is met.
        `name`, `ip`, `id`, `key` and `force`: insert an agent with an existent ID and key, removing old agent with
            the same name or IP if `force` configuration is met.

        Parameters
        ----------
        id : str
            ID of the agent, if it exists.
        name : str
            Name of the agent.
        ip : str
            IP of the agent.
        key : str
            Key of the agent.
        force : dict
            Authd force parameters.
        """
        self.id = id
        self.name = name
        self.ip = ip
        self.internal_key = key
        self.os = {}
        self.version = None
        self.dateAdd = None
        self.lastKeepAlive = None
        self.status = None
        self.key = None
        self.mergedSum = None
        self.group = None
        self.registerIP = ip
        self.disconnection_time = None
        self.status_code = None

        # If the method has only been called with an ID parameter, no new agent should be added.
        # Otherwise, a new agent must be added
        if name is not None and ip is not None:
            self._add(name=name, ip=ip, id=id, key=key, force=force)

    def __str__(self) -> str:
        return str(self.to_dict())

    def to_dict(self) -> dict:
        dictionary = {
            "id": self.id,
            "name": self.name,
            "ip": self.ip,
            "internal_key": self.internal_key,
            "os": self.os,
            "version": self.version,
            "dateAdd": self.dateAdd,
            "lastKeepAlive": self.lastKeepAlive,
            "status": self.status,
            "key": self.key,
            "mergedSum": self.mergedSum,
            "group": self.group,
            "disconnection_time": self.disconnection_time,
            "status_code": self.status_code,
        }

        return dictionary

    def load_info_from_db(self, select: list = None):
        """Gets attributes of existing agent.

        Parameters
        ----------
        select : list
            Select fields to return. Format: ["field1","field2"].

        Raises
        ------
        WazuhResourceNotFound(1701)
            Agent does not exist.
        """
        with WazuhDBQueryAgents(
            offset=0,
            limit=None,
            sort=None,
            search=None,
            select=select,
            query="id={}".format(self.id),
            count=False,
            get_data=True,
            remove_extra_fields=False,
        ) as db_query:
            try:
                data = db_query.run()["items"][0]
            except IndexError:
                raise WazuhResourceNotFound(1701)

        list(map(lambda x: setattr(self, x[0], x[1]), data.items()))

    def get_basic_information(self, select: list = None):
        """Gets public attributes of existing agent.

        Parameters
        ----------
        select : list
            Select fields to return. Format: ["field1","field2"].
        """
        self.load_info_from_db(select)
        fields = (
            set(self.fields.keys()) & set(select)
            if select is not None
            else set(self.fields.keys()) - {"internal_key"}
        )
        return {
            field: getattr(self, field)
            for field in map(lambda x: x.split(".")[0], fields)
            if getattr(self, field)
        }

    def compute_key(self) -> str:
        """Compute agent key.

        Returns
        -------
        str
            Agent key.
        """
        str_key = "{0} {1} {2} {3}".format(
            self.id, self.name, self.registerIP, self.internal_key
        )
        return b64encode(str_key.encode()).decode()

    def get_key(self) -> str:
        """Get agent key.

        Returns
        -------
        str
            Agent key.
        """
        self.load_info_from_db()
        self.key = self.compute_key()

        return self.key

    def remove(self, purge: bool = False) -> str:
        """Delete the agent.

        Parameters
        ----------
        purge : boolean
            Remove key from store.

        Raises
        ------
        WazuhError(1726)
            Authd is not running.
        WazuhInternalError(1757)
            Unhandled exception.

        Returns
        -------
        str
            Message generated by Wazuh.
        """
        # Check that wazuh-manager-authd is running
        try:
            manager_status = get_manager_status(cache=True)
        except WazuhInternalError as e:
            # wazuh-manager-authd is not running due to a problem with /proc availability
            raise WazuhError(1726, extra_message=str(e))

        if manager_status.get("wazuh-manager-authd") != "running":
            # wazuh-manager-authd is not running
            raise WazuhError(1726)

        # Delete agent
        try:
            data = self._remove_authd(purge)

            return data
        except WazuhException as e:
            raise e
        except Exception as e:
            raise WazuhInternalError(1757, extra_message=str(e))

    def _remove_authd(self, purge: bool = False) -> dict:
        """Delete the agent.

        Parameters
        ----------
        purge : bool
            Delete definitely from key store.

        Returns
        -------
        dict
            Message.
        """
        msg = {
            "function": "remove",
            "arguments": {"id": str(self.id).zfill(3), "purge": purge},
        }

        authd_socket = WazuhSocketJSON(common.AUTHD_SOCKET)
        authd_socket.send(msg)
        try:
            data = authd_socket.receive()
        except WazuhException as e:
            if e.code == 9021:
                # The manager is still applying earlier deletions to the indexer. Refused BEFORE the
                # agent left the keystore, so it is untouched and the caller can simply retry --
                # unlike the previous behaviour, which accepted the deletion and then dropped the
                # indexer half of it, leaving documents nothing would ever overwrite.
                raise WazuhError(1766, extra_message=str(self.id).zfill(3))
            raise e
        finally:
            authd_socket.close()

        return data

    def _add(
        self, name: str, ip: str, id: str = None, key: str = None, force: bool = None
    ):
        """Add an agent to Wazuh.
        2 uses:
            - name and ip [force]: Add an agent like manage_agents (generate id and key).
            - name, ip, id, key [force]: Insert an agent with an existing id and key.

        Parameters
        ----------
        name : str
            Name of the new agent.
        ip : str
            IP of the new agent. It can be an IP, IP/NET or ANY.
        id : str
            ID of the new agent.
        key : str
            Key of the new agent.
        force : dict
            Remove old agents with same name or IP if conditions are met.

        Raises
        ------
        WazuhError(1706)
            If there is an agent with the same IP or the IP is invalid.
        WazuhInternalError(1725)
            If there was an error registering a new agent.
        WazuhError(1726)
            If authd is not running.

        Returns
        -------
        Agent ID.
        """
        # Check IP is available and valid
        ip = ip.lower()
        if ip != "any":
            if ip.find("/") > 0:
                try:
                    ipaddress.ip_network(ip)
                except Exception:
                    raise WazuhError(1706, extra_message=ip)
            else:
                try:
                    ipaddress.ip_address(ip)
                except Exception:
                    raise WazuhError(1706, extra_message=ip)

        # Check that wazuh-manager-authd is running
        try:
            manager_status = get_manager_status()
        except WazuhInternalError as e:
            # wazuh-manager-authd is not running due to a problem with /proc availability
            raise WazuhError(1726, extra_message=str(e))

        if manager_status.get("wazuh-manager-authd") != "running":
            # wazuh-manager-authd is not running
            raise WazuhError(1726)

        # Add agent
        try:
            self._add_authd(name, ip, id, key, force)
        except WazuhException as e:
            raise e
        except Exception as e:
            raise WazuhInternalError(1725, extra_message=str(e))

    def _add_authd(
        self, name: str, ip: str, id: str = None, key: str = None, force: bool = None
    ):
        """Add an agent to Wazuh using authd.
        2 uses:
            - name and ip [force]: Add an agent like manage_agents (generate id and key).
            - name, ip, id, key [force]: Insert an agent with an existing id and key.

        Parameters
        ----------
        name : str
            Name of the new agent.
        ip : str
            IP of the new agent. It can be an IP, IP/NET or ANY.
        id : str
            ID of the new agent.
        key : str
            Key of the new agent.
        force : dict
            Remove old agents with same name or IP if conditions are met.

        Raises
        ------
        WazuhError(1705)
            If there is an agent with the same name
        WazuhError(1706)
            If there is an agent with the same IP or the IP is invalid.
        WazuhError(1708)
            If there is an agent with the same ID.
        WazuhError(1709)
            If the key size is too short.
        WazuhError(1763)
            If the ID's previous owner still has documents pending deletion in the indexer.
        WazuhError(1765)
            If the ID is not a positive integer no greater than 9999999, or is 0.
        WazuhError(1766)
            If too many agent deletions are still pending in the indexer.
        WazuhInternalError(1772)
            If the manager could not record the credentials it was about to hand out.
        WazuhError(1777)
            If the manager already holds `authd.max_agents` agents.
        WazuhError(1778)
            If no automatic agent ID is left to assign.

        Returns
        -------
        Agent ID.
        """
        # Check arguments
        if id:
            id = id.zfill(3)

        if key and len(key) < 64:
            raise WazuhError(1709)

        msg = ""
        if name and ip:
            msg = {"function": "add", "arguments": {"name": name, "ip": ip}}

            if force is not None:
                # This force field must always be present
                force.update({"key_mismatch": True})
                msg["arguments"]["force"] = force

            if id:
                msg["arguments"].update({"id": id})

            if key:
                msg["arguments"].update({"key": key})

        try:
            authd_socket = WazuhSocketJSON(common.AUTHD_SOCKET)
            authd_socket.send(msg)
            data = authd_socket.receive()
            authd_socket.close()
        except WazuhException as e:
            if e.code == 9008:
                raise WazuhError(1705, extra_message=name)
            elif e.code == 9007:
                raise WazuhError(1706, extra_message=ip)
            elif e.code == 9012:
                raise WazuhError(1708, extra_message=id)
            elif e.code == 9013:
                raise WazuhError(1777)
            elif e.code == 9033:
                raise WazuhError(1778)
            elif e.code == 9018:
                # The ID is free but its previous owner's documents are still queued for deletion in
                # the indexer. Reusing it now would let that purge delete the new agent's documents,
                # so authd refuses until the deletion has been handed over.
                raise WazuhError(1763, extra_message=id)
            elif e.code == 9020:
                raise WazuhError(1765, extra_message=id)
            elif e.code == 9021:
                raise WazuhError(1766, extra_message=id)
            elif e.code == 9031:
                # authd refused the enrollment instead of handing out credentials it could not
                # journal (issue #39078, H03): nothing was created, and retrying is the remedy.
                raise WazuhInternalError(1772)
            raise e

        self.id = data["id"]
        # authd answers with the address in the form it registered (a full-length mask dropped, a
        # dotted mask as a prefix length, IPv6 expanded), which is what the agent list will show.
        if isinstance(data.get("ip"), str):
            self.ip = data["ip"]
        self.internal_key = data["key"]
        self.key = self.compute_key()

    @staticmethod
    def delete_single_group(group_id: str) -> dict:
        """Delete a group.

        Parameters
        ----------
        group_id : str
            Group ID.

        Returns
        -------
        dict
            Confirmation message.

        Notes
        -----
        Deleting the directory is what deletes the group: wazuh-manager-modulesd notices it and runs `global
        delete-group`, which takes the group out of its agents' memberships in wazuh-manager-db. That happens on
        its own schedule, and the local remoted may only be told about those agents once their memberships have
        changed -- told earlier, it would read the old membership again and keep it. So this runs the same
        `global delete-group` itself, right after the directory is gone (the command is idempotent: whichever of
        the two lands first does the work), and then tells remoted about the agents the group had.
        """
        try:
            agent_ids = get_group_agent_ids(group_id)
        except WazuhException as exc:
            logger.warning(f"Could not read the agents of group '{group_id}' before deleting it: {exc}. The local "
                           f"remoted keeps their cached memberships until they expire.")
            agent_ids = []

        # Delete group directory
        group_path = path.join(common.SHARED_PATH, group_id)
        if path.exists(group_path):
            rmtree(group_path)

        try:
            wdb = WazuhDBConnection()
            try:
                wdb.send(f"global delete-group {group_id}", raw=True)
            finally:
                wdb.close()
        except WazuhException as exc:
            logger.warning(f"Could not remove group '{group_id}' from wazuh-manager-db: {exc}. "
                           f"wazuh-manager-modulesd removes it once it notices the directory is gone.")
        note_registry_memberships_written(agent_ids)

        msg = "Group '{0}' deleted.".format(group_id)

        return {"message": msg}

    @staticmethod
    @dapi_allower()
    def get_agents_overview(
        offset: int = 0,
        limit: int = common.DATABASE_LIMIT,
        sort: dict = None,
        search: str = None,
        select: set = None,
        filters: dict = None,
        q: str = "",
        count: bool = True,
        get_data: bool = True,
    ) -> dict:
        """Gets a list of available agents with basic attributes.

        Parameters
        ----------
        offset : int
            First item to return.
        limit : int
            Maximum number of items to return.
        sort : dict
            Sorts the items. Format: {"fields":["field1","field2"],"order":"asc|desc"}.
        search : str
            Looks for items with the specified string. Format: {"fields": ["field1","field2"]}.
        select : set
            Select fields to return. Format: {"fields":["field1","field2"]}.
        filters : dict
            Defines required field filters.
        q : str
            Defines query to filter in DB.
        count : bool
            Whether to compute totalItems.
        get_data : bool
            Whether to return data.

        Returns
        -------
        dict
            Information gathered from the database query.
        """
        pfilters = (
            get_rbac_filters(
                system_resources=get_agents_info(),
                permitted_resources=filters.pop("id"),
                filters=filters,
            )
            if filters and "id" in filters
            else {"filters": filters}
        )
        db_query = WazuhDBQueryAgents(
            offset=offset,
            limit=limit,
            sort=sort,
            search=search,
            select=select,
            query=q,
            count=count,
            get_data=get_data,
            **pfilters,
        )
        data = db_query.run()

        return data

    @staticmethod
    async def add_group_to_agent(
        group_id: str, agent_id: str, replace: bool = False, replace_list: list = None
    ) -> str:
        """Add an existing group to an agent.

        Parameters
        ----------
        group_id: str
            Name of the group.
        agent_id: str
            ID of the agent.
        replace: bool
            Whether to append new group to current agent's group or replace it.
        replace_list: list
            List of group names that can be replaced.

        Raises
        ------
        WazuhInternalError(2007)
            Body is empty.
        WazuhError(1752)
            Could not force single group for the agent.
        WazuhError(1737)
            Maximum number of groups reached.

        Returns
        -------
        str
            Confirmation message with agent and group IDs.
        """
        if replace_list is None:
            replace_list = []

        # Get agent's group
        try:
            agent_groups = set(await Agent.get_agent_groups(agent_id))
        except Exception as e:
            raise WazuhInternalError(2007, extra_message=str(e))

        if replace:
            if not agent_groups.issubset(set(replace_list)):
                # replace_list holds the groups the caller may modify assignments of. The ones it may not are
                # not named: group names and the agent's membership in them are resources the caller may
                # hold no `group:read` or `agent:read` over.
                raise WazuhError(1752, extra_message="the caller lacks 'group:modify_assignments' over one or "
                                                     "more of the agent's current groups")
        else:
            # Check if the group already belongs to the agent
            if group_id in agent_groups:
                raise WazuhError(1751)

        # Check multigroup limit
        if len(agent_groups) >= common.MAX_GROUPS_PER_MULTIGROUP:
            raise WazuhError(1737)

        # Update group
        Agent.set_agent_group_relationship(agent_id, group_id, override=replace)

        return f"Agent {agent_id} assigned to {group_id}"

    @staticmethod
    def group_exists(group_id: str) -> bool:
        """Check if the group exists

        Parameters
        ----------
        group_id : str
            Group ID.

        Raises
        ------
        WazuhError(1722)
            Incorrect format for group_id.

        Returns
        -------
        bool
            True if group exists, False otherwise.
        """
        # Input Validation of group_id
        if not InputValidator().group(group_id):
            raise WazuhError(1722)

        if path.isdir(path.join(common.SHARED_PATH, group_id)):
            return True
        else:
            return False

    @staticmethod
    async def get_agent_groups(agent_id: str) -> list[str]:
        """Return all agent's groups.

        Parameters
        ----------
        agent_id : str
            Agent ID.

        Returns
        -------
        list[str]
            List of group IDs.
        """
        async with get_wdb_http_client() as wdb_client:
            return await wdb_client.get_agent_groups(agent_id)

    @staticmethod
    def set_agent_group_relationship(
        agent_id: str, group_id: str, remove: bool = False, override: bool = False
    ):
        """Set a relationship between an agent and a group.

        Parameters
        ----------
        agent_id : str
            ID of the agent.
        group_id : str
            ID of the group.
        remove : bool
            Set the relationship with the remove mode.
        override : bool
            Set the relationship with the override mode. This option only works if remove is False. If both override and
            remove are False, the mode used is append.

        Notes
        -----
        This is the framework's one writer of agent-group memberships, so it is also where the local remoted learns
        about them: once wazuh-manager-db has the write, remoted is told to stop trusting the agent's cached
        membership (see `note_registry_memberships_written`). A cluster worker's remoted learns it from its own
        cluster daemon instead, when the change reaches it.
        """
        if remove:
            mode = "remove"
        else:
            mode = "append" if not override else "override"

        command = (
            f'global set-agent-groups {{"mode":"{mode}","sync_status":"syncreq","data":[{{"id":{agent_id},'
            f'"groups":["{group_id}"]}}]}}'
        )

        wdb = WazuhDBConnection()
        try:
            wdb.send(command, raw=True)
        finally:
            wdb.close()
            # Also after a failed write: it may still have reached the database, and an extra withdrawal costs
            # remoted one read.
            note_registry_memberships_written([agent_id])

    @staticmethod
    async def unset_single_group_agent(
        agent_id: str, group_id: str, force: bool = False
    ) -> str:
        """Unset the agent group. If agent has multigroups, it will preserve all previous groups except the last one.

        Parameters
        ----------
        agent_id : str
            Agent ID.
        group_id : str
            Group ID.
        force : bool
            Do not check if agent or group exists.

        Raises
        ------
        WazuhResourceNotFound(1710)
            The group was not found.
        WazuhError(1734)
            Error removing agent from group.
        WazuhError(1745)
            Agent only belongs to 'default' and it cannot be unassigned from this group.

        Returns
        -------
        str
            Confirmation message.
        """
        if not force:
            # Check if agent exists and the group exists
            Agent(agent_id).get_basic_information()

            if not Agent.group_exists(group_id):
                raise WazuhResourceNotFound(1710)

        # Get agent's group
        group_list = set(await Agent.get_agent_groups(agent_id))
        set_default = False

        # Check agent belongs to group group_id
        if group_id not in group_list:
            raise WazuhError(1734)
        elif len(group_list) == 1:
            if group_id == "default":
                raise WazuhError(1745)
            else:
                set_default = True

        # Update group file
        Agent.set_agent_group_relationship(agent_id, group_id, remove=True)

        return f"Agent '{agent_id}' removed from '{group_id}'." + (
            " Agent reassigned to group default." if set_default else ""
        )

def unify_wazuh_upgrade_version_format(upgrade_version: str) -> str:
    """Format the specified upgrade version into the 'vX.Y.Z' standard.

    Parameters
    ----------
    upgrade_version : str
        String with the specified upgrade version.

    Returns
    -------
    str
        Formatted upgrade version.
    """
    if upgrade_version:
        upgrade_version = re.findall(r"\d+\.\d+\.\d+$", upgrade_version, re.IGNORECASE)[
            0
        ]
        return f"v{upgrade_version}"


def unify_wazuh_version_format(filters: dict):
    """Verify and format the specified wazuh version into the 'wazuh vX.Y.Z' standard.

    Parameters
    ----------
    filters : dict
        Dictionary field filters required by the user.
    """
    wv = filters.get("version")
    if wv is not None:
        if re.match(r"^v?\d+\.\d+\.\d+$", wv, re.IGNORECASE):
            filters["version"] = f"wazuh {'v' if 'v' not in wv else ''}{wv}"
        elif re.match(r"^wazuh \d+\.\d+\.\d+$", wv, re.IGNORECASE):
            filters["version"] = f"{wv.replace(' ', ' v')}"


def expand_ipv6(value: str) -> str:
    """Write an IPv6 address, or IPv6 network, in the form the agent registry stores it.

    The manager stores IPv6 addresses expanded and in upper case (`OS_ExpandIPv6`), with the prefix length kept
    unless it is 0. Anything that is not an IPv6 address is returned unchanged.

    Parameters
    ----------
    value : str
        Address, optionally with a `/prefix`.

    Returns
    -------
    str
        The stored form of an IPv6 value, or `value` itself.
    """
    if not isinstance(value, str) or ':' not in value:
        return value
    address, separator, prefix = value.partition('/')
    try:
        expanded = ipaddress.IPv6Address(address).exploded.upper()
        if separator:
            prefix_length = int(prefix)
            if not 0 <= prefix_length <= 128:
                return value
            if prefix_length:
                expanded = f'{expanded}/{prefix_length}'
    except ValueError:
        return value
    return expanded


def expand_ipv6_filters(filters: dict):
    """Write the IPv6 values of the `ip` and `registerIP` filters in the form the agent registry stores them.

    Parameters
    ----------
    filters : dict
        Dictionary field filters required by the user.
    """
    for name in ('ip', 'registerIP'):
        value = filters.get(name)
        if isinstance(value, list):
            filters[name] = [expand_ipv6(item) for item in value]
        elif value is not None:
            filters[name] = expand_ipv6(value)


def format_fields(field_name: str, value: str) -> str:
    """Give format to values of specific fields.

    Parameters
    ----------
    field_name : str
        Name of the field to be formatted.
    value : str
        Value of the field.
    """
    if field_name == "id":
        return str(value).zfill(3)
    elif field_name == "group":
        return value.split(",")
    elif field_name in ["dateAdd", "lastKeepAlive", "disconnection_time"]:
        return get_date_from_timestamp(value) if not isinstance(value, str) else value
    else:
        return value


@common.context_cached("system_agents")
def get_agents_info() -> set:
    """Get all agent IDs in the system.

    Returns
    -------
    set
        IDs of all agents in the system.
    """
    with open(common.CLIENT_KEYS, "r") as f:
        file_content = f.read()

    result = set(agent_regex.findall(file_content))

    return result


@common.context_cached("system_groups")
def get_groups() -> set:
    """Get all groups in the system.

    Returns
    -------
    set
        Names of all groups in the system.
    """
    groups = set()
    for shared_file in listdir(common.SHARED_PATH):
        path.isdir(path.join(common.SHARED_PATH, shared_file)) and groups.add(
            shared_file
        )

    return groups


# Agents per membership publication to remoted: its admin route caps a body at 256 KiB, and one agent id takes
# at most 7 bytes of `{"invalidate":[...]}`.
REGISTRY_INVALIDATION_CHUNK = 5000

# The agents whose memberships the current call has written while it batches them into one publication
# (`batch_registry_invalidations`); None outside a batch, when every write publishes its own agents at once.
_pending_registry_invalidations = contextvars.ContextVar('pending_registry_invalidations', default=None)


def _registry_invalidation_chunks(agent_ids) -> list:
    """The publications that tell remoted about these agents: each agent once, as an integer, in chunks."""
    ids = sorted({int(agent_id) for agent_id in agent_ids})
    return [ids[start:start + REGISTRY_INVALIDATION_CHUNK] for start in range(0, len(ids), REGISTRY_INVALIDATION_CHUNK)]


def _warn_registry_invalidation_failed(untold_chunks: list, exc: Exception) -> None:
    logger.warning(f"Could not tell the local remoted that the group memberships of "
                   f"{sum(len(chunk) for chunk in untold_chunks)} agent(s) changed: {exc}. Their cached memberships "
                   f"expire within remoted.control_groups_refresh_interval.")


def invalidate_registry_memberships(agent_ids) -> None:
    """Tell the local remoted that the group memberships of these agents were just written to wazuh-manager-db.

    remoted withdraws the cached memberships of the agents it tracks (`POST /_internal/agents/groups`,
    `{"invalidate": [...]}`), so their next `/control` or configuration download reads the database again
    instead of trusting what it cached for up to `remoted.control_groups_refresh_interval`. A publication only
    withdraws, never carries groups: it may reach remoted after a newer read, which it must not overwrite.

    Best effort, and it never raises: a remoted that is down, stopping or not answering leaves those
    memberships to expire on their own, which is logged, and never fails the caller's write. The first failure
    stops the remaining chunks.

    Parameters
    ----------
    agent_ids : Iterable
        IDs of the agents, as strings (`"001"`) or integers.
    """
    chunks = _registry_invalidation_chunks(agent_ids)
    if not chunks:
        return

    client = None
    try:
        client = RemotedHTTPClient(timeout=REMOTED_PUBLISH_TIMEOUT)
        while chunks:
            client.post_agent_groups({'invalidate': chunks[0]})
            chunks.pop(0)
    except Exception as exc:
        _warn_registry_invalidation_failed(chunks, exc)
    finally:
        if client is not None:
            client.close()


async def async_invalidate_registry_memberships(agent_ids) -> None:
    """`invalidate_registry_memberships` for a coroutine.

    The server API runs its asynchronous group writers on its event loop, which a synchronous request to remoted
    would block for as long as remoted takes to answer.

    Parameters
    ----------
    agent_ids : Iterable
        IDs of the agents, as strings (`"001"`) or integers.
    """
    chunks = _registry_invalidation_chunks(agent_ids)
    if not chunks:
        return

    client = None
    try:
        client = AsyncRemotedHTTPClient(timeout=REMOTED_PUBLISH_TIMEOUT)
        while chunks:
            await client.post_agent_groups({'invalidate': chunks[0]})
            chunks.pop(0)
    except Exception as exc:
        _warn_registry_invalidation_failed(chunks, exc)
    finally:
        if client is not None:
            await client.close()


def note_registry_memberships_written(agent_ids) -> None:
    """Record that the group memberships of these agents were just written to wazuh-manager-db.

    Inside `batch_registry_invalidations` the agents are collected and remoted is told once, when the batch
    ends; outside one, it is told right away.

    Parameters
    ----------
    agent_ids : Iterable
        IDs of the agents, as strings (`"001"`) or integers.
    """
    pending = _pending_registry_invalidations.get()
    if pending is None:
        invalidate_registry_memberships(agent_ids)
    else:
        pending.update(int(agent_id) for agent_id in agent_ids)


@contextmanager
def batch_registry_invalidations():
    """Collect the memberships written inside this block and tell the local remoted about them once, at its end.

    One publication per call instead of one per agent. A nested batch leaves the work to the outermost one.
    remoted is told even when the block raises: some writes may have landed before the error.
    """
    if _pending_registry_invalidations.get() is not None:
        yield
        return

    pending = set()
    token = _pending_registry_invalidations.set(pending)
    try:
        yield
    finally:
        _pending_registry_invalidations.reset(token)
        invalidate_registry_memberships(pending)


def batches_registry_invalidations(func):
    """Decorator: run `func` inside one batch of membership publications, told to remoted when it returns.

    For the framework functions that write the memberships of many agents in one call. A coroutine function is
    told through the asynchronous client, so the batch never blocks the event loop it runs on.
    """
    if inspect.iscoroutinefunction(func):
        @wraps(func)
        async def async_wrapper(*args, **kwargs):
            if _pending_registry_invalidations.get() is not None:
                return await func(*args, **kwargs)

            pending = set()
            token = _pending_registry_invalidations.set(pending)
            try:
                return await func(*args, **kwargs)
            finally:
                _pending_registry_invalidations.reset(token)
                await async_invalidate_registry_memberships(pending)

        return async_wrapper

    @wraps(func)
    def wrapper(*args, **kwargs):
        with batch_registry_invalidations():
            return func(*args, **kwargs)

    return wrapper


def get_group_agent_ids(group_name: str) -> list:
    """IDs of the agents wazuh-manager-db lists in a group, read now (unlike the cached `expand_group`).

    Parameters
    ----------
    group_name : str
        Name of the group.

    Returns
    -------
    list
        Agent IDs, as integers.
    """
    agent_ids = []
    wdb_conn = WazuhDBConnection()
    try:
        last_id = 0
        while True:
            status, payload = wdb_conn.send(f"global get-group-agents {group_name} last_id {last_id}", raw=True)
            page = json.loads(payload)
            agent_ids.extend(int(agent_id) for agent_id in page)
            if status == "ok" or not page:
                break
            last_id = agent_ids[-1]
    finally:
        wdb_conn.close()

    return agent_ids


@resource_cache()
def expand_group(group_name: str) -> set:
    """Expand a certain group.

    Parameters
    ----------
    group_name : str
        Name of the group to be expanded.

    Returns
    -------
    set
        Set of agent IDs.
    """
    agents_ids = []
    wdb_conn = WazuhDBConnection()
    try:
        last_id = 0
        while True:
            command = f"global get-group-agents {group_name} last_id {last_id}"

            status, payload = wdb_conn.send(command, raw=True)
            agents = json.loads(payload)

            for agent_id in agents:
                agent_id_str = str(agent_id).zfill(3)
                agents_ids.append(agent_id_str)

            if status == "ok":
                break
            else:
                last_id = int(agents_ids[-1])

    finally:
        wdb_conn.close()

    system_agents = get_agents_info()
    return set(agents_ids) & system_agents


def get_rbac_filters(
    system_resources: set = None, permitted_resources: list = None, filters: dict = None
) -> dict:
    """This function calculate the list of allowed or denied depending on the list size.

    Parameters
    ----------
    system_resources : set
        System resources for the current request.
    permitted_resources : list
        Resources granted by RBAC.
    filters : dict
        Dictionary with additional filters for the current request.

    Returns
    -------
    dict
        Dictionary with the original filters plus those added by RBAC.
    """
    if not filters:
        filters = dict()
    non_permitted_resources = system_resources - set(permitted_resources)

    if len(permitted_resources) < len(non_permitted_resources):
        filters["rbac_ids"] = permitted_resources
        negate = False
    else:
        filters["rbac_ids"] = list(non_permitted_resources)
        negate = True

    return {"filters": filters, "rbac_negate": negate}


def create_upgrade_tasks(
    eligible_agents: list, chunk_size: int, command: str, request_time: int, **kwargs
) -> list:
    """Recursive function used to create the agents upgrade tasks.

    If a task manager communication error is in the response (error with code 4), the chunk size used is split in half.

    Parameters
    ----------
    eligible_agents : list
        List of eligible agents.
    chunk_size : int
        Number of agents to be sent to the upgrade socket at the same time.
    command : str
        Upgrade command. Values: 'upgrade', 'upgrade_custom'.
    request_time : int
        Unix timestamp from API request for deterministic task ID generation across cluster nodes.
    **kwargs
        Upgrade procedure extra parameters.

    Returns
    -------
    list
        Upgrade tasks results.
    """
    result = []
    agents_chunks = [
        eligible_agents[x : x + chunk_size]
        for x in range(0, len(eligible_agents), chunk_size)
    ]
    for chunk in agents_chunks:
        response = core_upgrade_agents(
            command=command,
            agents_chunk=chunk,
            wpk_repo=kwargs.get("wpk_repo"),
            version=kwargs.get("version"),
            force=kwargs.get("force"),
            use_http=kwargs.get("use_http"),
            package_type=kwargs.get("package_type"),
            file_path=kwargs.get("file_path"),
            installer=kwargs.get("installer"),
            request_time=request_time,
        )

        # In case of task manager communication error, try to create the upgrade tasks again with a smaller chunk size
        # If the used chunk size is 1, return the response with the task manager communication error
        if any(item["error"] == 4 for item in response["data"]) and chunk_size != 1:
            return create_upgrade_tasks(
                eligible_agents, chunk_size // 2, command, request_time, **kwargs
            )

        result.append(response)

    return result


def core_upgrade_agents(
    agents_chunk: list,
    command: str = "upgrade",
    wpk_repo: str = None,
    version: str = None,
    force: bool = False,
    use_http: bool = False,
    package_type: str = None,
    file_path: str = None,
    installer: str = None,
    request_time: int = None,
) -> dict:
    """Send command to task module to create upgrade tasks.

    Parameters
    ----------
    agents_chunk : list
        List of agents ID's.
    command : str
        Command sent to the socket. Values: 'upgrade', 'upgrade_custom'. Default: 'upgrade'
    wpk_repo : str
        URL for WPK download.
    version : str
        Version to upgrade to.
    force : bool
        Forces the agents to upgrade, ignoring version validations.
    use_http : bool
        False for HTTPS protocol, True for HTTP protocol.
    package_type : str
        Default package type (rpm, deb).
    file_path : str
        Path to the installation file.
    installer : str
        Selected installer.
    request_time : int
        Unix timestamp from API request for deterministic task ID generation across cluster nodes.

    Returns
    -------
    dict
        The per-agent envelope from the Task Manager.
    """
    parameters = _upgrade_parameters(
        agents_chunk=agents_chunk,
        wpk_repo=wpk_repo,
        version=version,
        force=force,
        use_http=use_http,
        package_type=package_type,
        file_path=file_path,
        installer=installer,
        request_time=request_time,
    )

    # UPGRADE_TIMEOUT, not the client's 10 s default. A cold cache means fetching a repository index
    # and a 50-100 MB WPK before the first task is written, and the module's own batch deadline is
    # what is meant to expire first -- so the caller has to wait longer than that, or every cold
    # upgrade would time out here while the manager was still doing exactly what it was asked to.
    with TaskManagerHTTPClient(timeout=UPGRADE_TIMEOUT) as client:
        if command == "upgrade_custom":
            return client.upgrade_agents_custom(parameters)
        return client.upgrade_agents(parameters)


def _upgrade_parameters(
    agents_chunk: list,
    wpk_repo: str = None,
    version: str = None,
    force: bool = False,
    use_http: bool = False,
    package_type: str = None,
    file_path: str = None,
    installer: str = None,
    request_time: int = None,
) -> dict:
    """Build the request body, dropping every parameter the caller did not set.

    Unset parameters are omitted rather than sent as null: the module reads a present key of the
    wrong type as a parse error, so sending ``"version": null`` would fail the whole request.

    A ``file_path`` with no directory part names a file in ``var/upgrade/``, the only directory custom
    WPKs are delivered from: it is sent as that path, as the ``agent_upgrade`` CLI does. Any other
    spelling is sent as given, for the module to judge.
    """
    if file_path and not path.dirname(file_path):
        file_path = path.join(common.WAZUH_PATH, 'var', 'upgrade', file_path)

    parameters = {
        "agents": agents_chunk,
        "version": unify_wazuh_upgrade_version_format(version),
        "force_upgrade": force,
        "use_http": use_http,
        "package_type": package_type,
        "wpk_repo": wpk_repo,
        "file_path": file_path,
        "installer": installer,
        "request_time": request_time,
    }

    return {k: v for k, v in parameters.items() if v is not None}
