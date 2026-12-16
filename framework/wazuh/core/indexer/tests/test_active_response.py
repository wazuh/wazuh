# Copyright (C) Wazuh Inc.
# Created by Wazuh, Inc. <info@wazuh.com>.
# This program is free software; you can redistribute it and/or modify it under the terms of GPLv2

import asyncio
import jsonschema
import pytest
import re
import threading

from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from unittest.mock import call, mock_open, AsyncMock, MagicMock, patch

from wazuh.core.exception import WazuhError, WazuhInternalError

from wazuh.core.indexer.active_response import (
    AR_SCHEMA,
    CURSOR_LOOKBACK_SECONDS,
    DEFAULT_PAGE_SIZE,
    EVENT_VISIBILITY_GRACE_SECONDS,
    ActiveResponse,
    ActiveResponseFetchTask,
    ActiveResponseBookmark,
    ActiveResponseBookmarkFile,
    ActiveResponseBuilder,
    ActiveResponseHelpers,
    validate_ar_document,
)

#: `event.index` values outside the allow-list: other indices the manager's credentials can read,
#: and every expression the indexer would expand into more than the one index named.
FORBIDDEN_EVENT_INDICES = [
    "wazuh-states-vulnerabilities-node",
    ".opendistro-security",
    "wazuh-active-responses",
    "*",
    "wazuh-events-v5-*",
    "wazuh-events-v5-a,.opendistro-security",
    "wazuh-events-v5-a,*",
    "wazuh-events-v5-?",
    "<wazuh-events-v5-{now/d}>",
    "remote:wazuh-events-v5-a",
    "WAZUH-EVENTS-V5-A",
    "wazuh-events-v5-",
    "wazuh-events-v5-a\n",
    ".ds-wazuh-active-responses-000001",
    "xwazuh-events-v5-a",
]

#: Concrete names the producer can write: an index, a rolled-over index, a backing index.
ALLOWED_EVENT_INDICES = [
    "wazuh-events-v5-system-activity",
    "wazuh-events-v5-system-activity-000001",
    "wazuh-findings-v5-security",
    ".ds-wazuh-findings-v5-security-2026.10.06-000001",
]

GOOD_EVENT_DOC = {"event": {"index": "wazuh-events-v5-idx", "doc_id": "1"}}
ONE_FOUND_DOC = {"docs": [{"_index": "wazuh-events-v5-idx", "_id": "1", "_source": {"k": "v"}, "found": True}]}

# Every `event` a caller that skips AR_SCHEMA could hand over, forbidden indices included.
# The unhashable doc_id sits on its own index on purpose: on `idx` the good AR would refill the
# set setdefault() had already inserted, and the empty-ids query would never happen.
UNUSABLE_EVENT_DOCS = [
    {"wazuh": {"active_response": {"location": "local"}}},
    {"event": None},
    {"event": "abc"},
    {"event": 5},
    {"event": ["x"]},
    {"event": {"index": {}, "doc_id": "1"}},
    {"event": {"index": None, "doc_id": "1"}},
    {"event": {"index": "", "doc_id": "1"}},
    {"event": {"index": "wazuh-events-v5-idx", "doc_id": None}},
    {"event": {"index": "wazuh-events-v5-other", "doc_id": {}}},
] + [{"event": {"index": index, "doc_id": "1"}} for index in FORBIDDEN_EVENT_INDICES]


def _ar(doc_source):
    return ActiveResponse(doc_source=doc_source, bookmark=ActiveResponseBookmark())


def _stamp(seconds_ago=0):
    """An ISO8601 `@timestamp` that many seconds in the past."""
    return (datetime.now(timezone.utc) - timedelta(seconds=seconds_ago)).isoformat().replace("+00:00", "Z")


def _common(**overrides):
    """cluster_items with every intervals.common key at its default, some overridden."""
    return {
        "intervals": {
            "common": {
                "active_response_polling": 30,
                "active_response_page_size": 1000,
                "active_response_event_grace": 120,
                "active_response_lookback": 120,
                **overrides,
            }
        }
    }


def _missing_event_doc(seconds_ago):
    """An active response whose referenced event is not in the mget result, stamped in the past."""
    return {
        "@timestamp": _stamp(seconds_ago),
        "event": {"index": "wazuh-events-v5-idx", "doc_id": "missing"},
    }


class TestActiveResponseBookmark:
    """Tests for ActiveResponseBookmark."""

    def test_build_sort_default_fields(self):
        bookmark = ActiveResponseBookmark()

        result = bookmark.build_sort()

        assert result == [{"@timestamp": "asc"}, {"_id": "asc"}]

    def test_build_sort_custom_fields(self):
        bookmark = ActiveResponseBookmark(sort_fields=["a", "b"])

        result = bookmark.build_sort()

        assert result == [{"a": "asc"}, {"b": "asc"}]

    @pytest.mark.parametrize(
        "sort,expected",
        [
            ([1, 2], [1, 2]),
            ([], None),
        ],
    )
    def test_to_search_after(self, sort, expected):
        bookmark = ActiveResponseBookmark(sort=sort)

        assert bookmark.to_search_after() == expected

    def test_update_overwrites_sort(self):
        bookmark = ActiveResponseBookmark(sort=[1])

        bookmark.update([2, 3])

        assert bookmark.sort == [2, 3]


class TestActiveResponseBookmarkFile:
    """Tests for ActiveResponseBookmarkFile."""

    @patch("wazuh.core.indexer.active_response.os.path.exists", return_value=False)
    def test_load_no_file(self, _):
        bf = ActiveResponseBookmarkFile(path="dummy")

        assert bf.sort == []
        assert bf.only_events_after is None

    @patch("wazuh.core.indexer.active_response.os.path.exists", return_value=True)
    @patch(
        "builtins.open",
        new_callable=mock_open,
        read_data='{"sort":[1],"sort_fields":["a"],"only_events_after":123}',
    )
    def test_load_valid_file(self, *_):
        bf = ActiveResponseBookmarkFile(path="dummy")

        assert bf.sort == [1]
        assert bf.sort_fields == ["a"]
        assert bf.only_events_after == 123

    @patch("wazuh.core.indexer.active_response.os.path.exists", return_value=True)
    @patch("builtins.open", new_callable=mock_open, read_data="invalid json")
    def test_load_invalid_json(self, *_):
        bf = ActiveResponseBookmarkFile(path="dummy")

        assert bf.sort == []
        assert bf.only_events_after is None

    @patch("builtins.open", new_callable=mock_open)
    @patch("wazuh.core.indexer.active_response.os.fsync")
    def test_save_writes_file(self, mock_fsync, mock_file):
        bf = ActiveResponseBookmarkFile(path="dummy")

        bf.sort = [1]
        bf.sort_fields = ["a"]
        bf.only_events_after = 123

        bf._save()

        handle = mock_file()
        handle.write.assert_called()
        mock_fsync.assert_called_once()

    @patch.object(ActiveResponseBookmarkFile, "_save")
    def test_ensure_only_events_after_sets_value(self, mock_save):
        bf = ActiveResponseBookmarkFile(path="dummy")

        result = bf.ensure_only_events_after()

        assert isinstance(result, int)
        mock_save.assert_called_once()

    @patch.object(ActiveResponseBookmarkFile, "_save")
    def test_ensure_only_events_after_keeps_existing(self, mock_save):
        bf = ActiveResponseBookmarkFile(path="dummy")
        bf.only_events_after = 123

        result = bf.ensure_only_events_after()

        assert result == 123
        mock_save.assert_not_called()

    @patch.object(ActiveResponseBookmarkFile, "_save")
    def test_update_triggers_save_when_changed(self, mock_save):
        bf = ActiveResponseBookmarkFile(path="dummy")

        bf.update([1])

        assert bf.sort == [1]
        mock_save.assert_called_once()

    @patch.object(ActiveResponseBookmarkFile, "_save")
    def test_update_does_not_save_if_same(self, mock_save):
        bf = ActiveResponseBookmarkFile(path="dummy")
        bf.sort = [1]

        bf.update([1])

        mock_save.assert_not_called()

    @patch.object(ActiveResponseBookmarkFile, "_save")
    @patch("wazuh.core.indexer.active_response.os.path.exists", return_value=True)
    def test_load_caps_a_future_dated_cursor(self, _, mock_save):
        """A cursor written by the code that advanced it once per delivered response can hold a
        future `@timestamp`. Left as read, search_after asks for documents sorting after an instant
        the query's own `lte: now` ceiling excludes, so every cycle reads zero hits until
        wall-clock time catches up and the only recovery is deleting the file."""
        future_ms = int(datetime.now(timezone.utc).timestamp() * 1000) + 3_600_000

        with patch("builtins.open", new_callable=mock_open, read_data=f'{{"sort":[{future_ms},"doc-1"]}}'):
            bf = ActiveResponseBookmarkFile(path="dummy")

        assert bf.sort[0] < future_ms
        assert bf.sort[1] == "doc-1"
        # Persisted, or a cycle that reads no hits writes no cursor and leaves the bad value on
        # disk for the next restart to load again.
        mock_save.assert_called_once()

    @patch.object(ActiveResponseBookmarkFile, "_save")
    @patch("wazuh.core.indexer.active_response.os.path.exists", return_value=True)
    def test_load_leaves_a_past_cursor_alone(self, _, mock_save):
        """The cap must not touch a healthy cursor: rewriting it would move the stream."""
        past_ms = int(datetime.now(timezone.utc).timestamp() * 1000) - 3_600_000

        with patch("builtins.open", new_callable=mock_open, read_data=f'{{"sort":[{past_ms},"doc-1"]}}'):
            bf = ActiveResponseBookmarkFile(path="dummy")

        assert bf.sort == [past_ms, "doc-1"]
        mock_save.assert_not_called()

    @patch.object(ActiveResponseBookmarkFile, "_save")
    @patch("wazuh.core.indexer.active_response.os.path.exists", return_value=True)
    def test_load_leaves_a_cursor_that_does_not_lead_with_a_timestamp(self, _, mock_save):
        """Nothing validates the file, so the comparison has to survive whatever is in it."""
        with patch("builtins.open", new_callable=mock_open, read_data='{"sort":["nope","doc-1"]}'):
            bf = ActiveResponseBookmarkFile(path="dummy")

        assert bf.sort == ["nope", "doc-1"]
        mock_save.assert_not_called()


class TestActiveResponse:
    """Tests for ActiveResponse.target_agents."""

    @pytest.mark.parametrize(
        "location,agent_id,available_agents,expected",
        [
            ("all", "1", ["1", "2"], ["1", "2"]),
            ("local", "1", ["1", "2"], ["1"]),
            ("local", "3", ["1", "2"], ["3"]),  # HTTPS: Create task regardless of connection status
            ("defined-agent", "2", ["1", "2"], ["2"]),
            ("defined-agent", "3", ["1", "2"], ["3"]),  # HTTPS: Create task regardless of connection status
            ("unknown", "1", ["1", "2"], []),
        ],
    )
    def test_target_agents(self, location, agent_id, available_agents, expected):
        ar = ActiveResponse(
            doc_source={
                "wazuh": {
                    "active_response": {
                        "location": location,
                        "agent_id": agent_id,
                    },
                    "agent": {
                        "id": agent_id,
                    },
                }
            },
            bookmark=ActiveResponseBookmark(),
        )

        result = ar.target_agents(available_agents)

        assert result == expected


class TestActiveResponseHelpers:
    """Tests for ActiveResponseHelpers."""

    class TestGetAllAgents:
        """Tests for get_all_agents."""

        @patch("wazuh.core.indexer.active_response.WazuhDBQueryAgents")
        def test_success(self, mock_db):
            mock_ctx = MagicMock()
            mock_ctx.run.return_value = {"items": [{"id": "1"}, {"id": "2"}]}
            mock_db.return_value.__enter__.return_value = mock_ctx

            result = ActiveResponseHelpers.get_all_agents()

            assert result == ["1", "2"]

        @pytest.mark.parametrize("error", [WazuhError(2003), WazuhInternalError(2005)])
        @patch("wazuh.core.indexer.active_response.WazuhDBQueryAgents")
        def test_a_failed_query_is_raised_not_read_as_no_agents(self, mock_db, error):
            mock_db.side_effect = error

            with pytest.raises(type(error)):
                ActiveResponseHelpers.get_all_agents()

    class TestFetchActiveResponseDocs:
        """Tests for fetch_active_response_docs."""

        @pytest.mark.asyncio
        @patch("wazuh.core.indexer.active_response.get_indexer_client")
        async def test_with_search_after(self, mock_client):
            client = AsyncMock()
            client.search.return_value = {"hits": {"hits": []}}
            mock_client.return_value.__aenter__.return_value = client

            bookmark = MagicMock()
            bookmark.build_sort.return_value = [{"a": "asc"}]
            bookmark.to_search_after.return_value = [1]

            await ActiveResponseHelpers.fetch_active_response_docs(bookmark)

            body = client.search.call_args.kwargs["body"]

            assert body["search_after"] == [1]

        @pytest.mark.asyncio
        @patch("wazuh.core.indexer.active_response.get_indexer_client")
        async def test_without_search_after_uses_timestamp(self, mock_client):
            client = AsyncMock()
            client.search.return_value = {"hits": {"hits": []}}
            mock_client.return_value.__aenter__.return_value = client

            bookmark = MagicMock()
            bookmark.build_sort.return_value = []
            bookmark.to_search_after.return_value = None
            bookmark.ensure_only_events_after.return_value = 123

            await ActiveResponseHelpers.fetch_active_response_docs(bookmark)

            body = client.search.call_args.kwargs["body"]

            assert (
                body["query"]["bool"]["filter"][0]["range"]["@timestamp"]["gte"] == 123
            )
            # Bounded above as well, so a future-stamped document cannot enter the page and
            # move the cursor past everything created before it.
            assert (
                body["query"]["bool"]["filter"][0]["range"]["@timestamp"]["lte"]
                <= int(datetime.now(timezone.utc).timestamp() * 1000)
            )

        @pytest.mark.asyncio
        @patch("wazuh.core.indexer.active_response.get_indexer_client")
        async def test_search_after_is_still_bounded_above(self, mock_client):
            """The cursor branch carries no gte, so the upper bound is the only thing keeping a
            future-stamped document out of the page it would otherwise skip past."""
            client = AsyncMock()
            client.search.return_value = {"hits": {"hits": []}}
            mock_client.return_value.__aenter__.return_value = client

            bookmark = MagicMock()
            bookmark.build_sort.return_value = [{"@timestamp": "asc"}]
            bookmark.to_search_after.return_value = [1, "a"]

            await ActiveResponseHelpers.fetch_active_response_docs(bookmark)

            timestamp_range = client.search.call_args.kwargs["body"]["query"]["bool"]["filter"][0][
                "range"
            ]["@timestamp"]

            assert "gte" not in timestamp_range
            assert timestamp_range["lte"] <= int(datetime.now(timezone.utc).timestamp() * 1000)
            bookmark.ensure_only_events_after.assert_not_called()

        @pytest.mark.asyncio
        @patch("wazuh.core.indexer.active_response.get_indexer_client")
        async def test_the_page_extent_is_recorded_before_filtering(self, mock_client):
            """What the cursor follows is how far the page reached, so it is taken from the last hit
            and not from the documents that survive validation below."""
            client = AsyncMock()
            client.search.return_value = {
                "hits": {
                    "hits": [
                        {"_source": {"k": "v"}, "_id": "1", "_index": "wazuh-events-v5-idx", "sort": [1, "1"]},
                        {"_source": {"k": "v"}, "_id": "2", "_index": "wazuh-events-v5-idx", "sort": [2, "2"]},
                    ]
                }
            }
            mock_client.return_value.__aenter__.return_value = client

            # Seeded with a cursor so the read takes the search_after branch: the initial branch
            # resolves only_events_after, which only the file-backed bookmark implements.
            bookmark = ActiveResponseBookmark(sort=[0, "0"])

            await ActiveResponseHelpers.fetch_active_response_docs(bookmark)

            assert bookmark.page_end_sort == [2, "2"]

        @pytest.mark.asyncio
        @patch("wazuh.core.indexer.active_response.get_indexer_client")
        async def test_an_empty_page_leaves_the_cursor_alone(self, mock_client):
            client = AsyncMock()
            client.search.return_value = {"hits": {"hits": []}}
            mock_client.return_value.__aenter__.return_value = client

            bookmark = ActiveResponseBookmark(sort=[0, "0"])

            await ActiveResponseHelpers.fetch_active_response_docs(bookmark)

            assert bookmark.page_end_sort is None

        @pytest.mark.asyncio
        @patch("wazuh.core.indexer.active_response.get_indexer_client")
        async def test_validation_filters_invalid_docs(self, mock_client):
            client = AsyncMock()
            client.search.return_value = {
                "hits": {
                    "hits": [
                        {"_source": {"valid": True}, "_id": "1", "_index": "wazuh-events-v5-idx", "sort": [1, "1"]},
                        {"_source": {"invalid": True}, "_id": "2", "_index": "wazuh-events-v5-idx", "sort": [2, "2"]},
                    ]
                }
            }
            mock_client.return_value.__aenter__.return_value = client

            bookmark = MagicMock()
            bookmark.build_sort.return_value = []
            bookmark.to_search_after.return_value = [1]

            with patch(
                "wazuh.core.indexer.active_response.validate_ar_document"
            ) as mock_validate:
                from jsonschema import ValidationError

                mock_validate.side_effect = [None, ValidationError("fail")]

                result = await ActiveResponseHelpers.fetch_active_response_docs(
                    bookmark, validate=True
                )

            assert len(result) == 1
            assert result[0]["_id"] == "1"

    class TestGetEventsByAr:
        """Tests for get_events_by_ar."""

        @pytest.mark.asyncio
        @patch("wazuh.core.indexer.active_response.get_indexer_client")
        async def test_groups_and_fetches_events(self, mock_client):
            client = AsyncMock()
            client.mget.return_value = {
                "docs": [
                    {
                        "_index": "wazuh-events-v5-idx",
                        "_id": "1",
                        "_source": {"k": "v"},
                        "found": True,
                    }
                ]
            }
            mock_client.return_value.__aenter__.return_value = client

            ar = ActiveResponse(
                doc_source={"event": {"index": "wazuh-events-v5-idx", "doc_id": "1"}},
                bookmark=ActiveResponseBookmark(),
            )

            result = await ActiveResponseHelpers.get_events_by_ar([ar])

            assert result == {"wazuh-events-v5-idx": {"1": {"k": "v"}}}

        @pytest.mark.asyncio
        @patch("wazuh.core.indexer.active_response.get_indexer_client")
        async def test_data_stream_name_is_resolved_by_search(self, mock_client):
            """mget cannot read a data stream by id: the reference is looked up with an ids query and
            returned under the name the response carries."""
            client = AsyncMock()
            client.mget.return_value = {"docs": [{"_index": "wazuh-events-v5-security", "_id": "1", "found": False}]}
            client.search.return_value = {
                "hits": {"hits": [{"_index": ".ds-wazuh-events-v5-security-000001", "_id": "1", "_source": {"k": "v"}}]}
            }
            mock_client.return_value.__aenter__.return_value = client

            ar = ActiveResponse(
                doc_source={"event": {"index": "wazuh-events-v5-security", "doc_id": "1"}},
                bookmark=ActiveResponseBookmark(),
            )

            result = await ActiveResponseHelpers.get_events_by_ar([ar])

            assert result == {"wazuh-events-v5-security": {"1": {"k": "v"}}}
            client.search.assert_awaited_once_with(
                index="wazuh-events-v5-security", body={"query": {"ids": {"values": ["1"]}}, "size": 1}
            )

        @pytest.mark.asyncio
        @patch("wazuh.core.indexer.active_response.get_indexer_client")
        async def test_backing_index_is_not_searched(self, mock_client):
            """A backing index is read by id only: a miss there is a miss."""
            client = AsyncMock()
            client.mget.return_value = {"docs": [{"found": False}]}
            mock_client.return_value.__aenter__.return_value = client

            ar = ActiveResponse(
                doc_source={"event": {"index": ".ds-wazuh-events-v5-security-000001", "doc_id": "1"}},
                bookmark=ActiveResponseBookmark(),
            )

            assert await ActiveResponseHelpers.get_events_by_ar([ar]) == {}
            client.search.assert_not_awaited()

        @pytest.mark.asyncio
        @patch("wazuh.core.indexer.active_response.get_indexer_client")
        async def test_failed_search_reads_as_not_found(self, mock_client):
            client = AsyncMock()
            client.mget.return_value = {"docs": [{"found": False}]}
            client.search.side_effect = RuntimeError("index_not_found_exception")
            mock_client.return_value.__aenter__.return_value = client

            ar = ActiveResponse(
                doc_source={"event": {"index": "wazuh-events-v5-idx", "doc_id": "1"}},
                bookmark=ActiveResponseBookmark(),
            )

            assert await ActiveResponseHelpers.get_events_by_ar([ar]) == {}

        @pytest.mark.asyncio
        @patch("wazuh.core.indexer.active_response.get_indexer_client")
        async def test_ignores_not_found(self, mock_client):
            client = AsyncMock()
            client.mget.return_value = {"docs": [{"found": False}]}
            mock_client.return_value.__aenter__.return_value = client

            ar = ActiveResponse(
                doc_source={"event": {"index": "wazuh-events-v5-idx", "doc_id": "1"}},
                bookmark=ActiveResponseBookmark(),
            )

            result = await ActiveResponseHelpers.get_events_by_ar([ar])

            assert result == {}

        @pytest.mark.parametrize("doc_source", UNUSABLE_EVENT_DOCS)
        @pytest.mark.asyncio
        @patch("wazuh.core.indexer.active_response.get_indexer_client")
        async def test_unusable_event_does_not_discard_the_page(self, mock_client, doc_source):
            # `event` is optional and unconstrained. Some of these raise on the lookup; the rest
            # are hashable and would reach mget as a poisoned index or id and come back a 400.
            # Either way the loop runs before any I/O, so one of them took down the whole page.
            client = AsyncMock()
            client.mget.return_value = ONE_FOUND_DOC
            mock_client.return_value.__aenter__.return_value = client

            result = await ActiveResponseHelpers.get_events_by_ar([_ar(doc_source), _ar(GOOD_EVENT_DOC)])

            assert result == {"wazuh-events-v5-idx": {"1": {"k": "v"}}}
            # The query actually issued: a mocked mget hides a poisoned index or an empty id list,
            # so the call itself is what has to be asserted, not just the absence of an exception.
            client.mget.assert_awaited_once_with(index="wazuh-events-v5-idx", body={"ids": ["1"]})

        @pytest.mark.parametrize("index", ALLOWED_EVENT_INDICES)
        @pytest.mark.asyncio
        @patch("wazuh.core.indexer.active_response.get_indexer_client")
        async def test_allowed_index_reaches_mget(self, mock_client, index):
            client = AsyncMock()
            client.mget.return_value = {"docs": []}
            mock_client.return_value.__aenter__.return_value = client

            await ActiveResponseHelpers.get_events_by_ar([_ar({"event": {"index": index, "doc_id": "1"}})])

            client.mget.assert_awaited_once_with(index=index, body={"ids": ["1"]})

        @pytest.mark.asyncio
        @patch("wazuh.core.indexer.active_response.get_indexer_client")
        async def test_found_without_source_is_not_an_event(self, mock_client):
            """An index that does not store `_source` answers `found` with nothing to merge."""
            client = AsyncMock()
            client.mget.return_value = {"docs": [{"_index": "wazuh-events-v5-idx", "_id": "1", "found": True}]}
            mock_client.return_value.__aenter__.return_value = client

            result = await ActiveResponseHelpers.get_events_by_ar([_ar(GOOD_EVENT_DOC)])

            assert result == {}


class TestActiveResponseBuilder:
    """Tests for ActiveResponseBuilder."""

    class TestInit:
        """Tests for __init__."""

        def test_init(self):
            logger = MagicMock()
            bookmark = MagicMock()

            builder = ActiveResponseBuilder(
                logger=logger,
                all_agents=["1"],
                bookmark_file=bookmark,
            )

            assert builder.logger == logger
            assert builder._all_agents == ["1"]
            assert builder._ars == []
            assert builder._bookmark_file is bookmark

    class TestFetchArs:
        """Tests for fetch_ars."""

        @pytest.mark.asyncio
        @patch(
            "wazuh.core.indexer.active_response.ActiveResponseHelpers.fetch_active_response_docs"
        )
        async def test_fetch_ars(self, mock_fetch):
            mock_fetch.return_value = [
                {"_source": {"a": 1}, "sort": [1]},
            ]

            builder = ActiveResponseBuilder(
                logger=MagicMock(),
                all_agents=[],
                bookmark_file=MagicMock(),
            )

            result = await builder.fetch_ars()

            assert isinstance(result, ActiveResponseBuilder)
            assert len(builder._ars) == 1
            assert isinstance(builder._ars[0], ActiveResponse)
            assert builder._ars[0].doc_source == {"a": 1}
            assert builder._ars[0].bookmark.sort == [1]

    class TestEnrich:
        """Tests for enrich_ar_with_events_info."""

        @pytest.mark.asyncio
        @patch(
            "wazuh.core.indexer.active_response.ActiveResponseHelpers.get_events_by_ar"
        )
        async def test_enrich_success(self, mock_events):
            mock_events.return_value = {"wazuh-events-v5-idx": {"1": {"k": "v"}}}

            ar = ActiveResponse(
                doc_source={"event": {"index": "wazuh-events-v5-idx", "doc_id": "1"}},
                bookmark=ActiveResponseBookmark(),
            )

            builder = ActiveResponseBuilder(
                logger=MagicMock(),
                all_agents=[],
                bookmark_file=MagicMock(),
            )
            builder._ars = [ar]

            await builder.enrich_ar_with_events_info()

            assert builder._ars[0].event == {"k": "v"}

        @pytest.mark.asyncio
        @patch(
            "wazuh.core.indexer.active_response.ActiveResponseHelpers.get_events_by_ar"
        )
        async def test_enrich_missing_event_discard(self, mock_events):
            mock_events.return_value = {}

            logger = MagicMock()

            ar = ActiveResponse(
                doc_source={"event": {"index": "wazuh-events-v5-idx", "doc_id": "1"}},
                bookmark=ActiveResponseBookmark(),
            )

            builder = ActiveResponseBuilder(
                logger=logger,
                all_agents=[],
                bookmark_file=MagicMock(),
            )
            builder._ars = [ar]

            await builder.enrich_ar_with_events_info(allow_empty_event=False)

            assert builder._ars == []
            logger.warning.assert_called()

        @pytest.mark.asyncio
        @patch(
            "wazuh.core.indexer.active_response.ActiveResponseHelpers.get_events_by_ar"
        )
        async def test_enrich_missing_event_keep(self, mock_events):
            mock_events.return_value = {}

            ar = ActiveResponse(
                doc_source={"event": {"index": "wazuh-events-v5-idx", "doc_id": "1"}},
                bookmark=ActiveResponseBookmark(),
            )

            builder = ActiveResponseBuilder(
                logger=MagicMock(),
                all_agents=[],
                bookmark_file=MagicMock(),
            )
            builder._ars = [ar]

            await builder.enrich_ar_with_events_info(allow_empty_event=True)

            assert builder._ars == [ar]
            assert builder._ars[0].event is None

        @pytest.mark.parametrize("doc_source", UNUSABLE_EVENT_DOCS)
        @pytest.mark.asyncio
        @patch("wazuh.core.indexer.active_response.ActiveResponseHelpers.get_events_by_ar")
        async def test_enrich_unusable_event_is_discarded(self, mock_events, doc_source):
            # Reachable only once get_events_by_ar() stops raising: the handler's log line reads
            # both names, and a truthy non-mapping reached .get() on a str/int/list outside the try.
            #
            # Stamped now on purpose. An unusable reference is terminal at any age, so it must not
            # take the event-visibility hold: get_events_by_ar() already refused to look it up, and
            # a reference it would not query can never become visible. Without the `usable` check
            # this document holds the whole page for the length of the grace window.
            mock_events.return_value = {"wazuh-events-v5-idx": {"1": {"k": "v"}}}

            logger = MagicMock()
            good = _ar(GOOD_EVENT_DOC)

            bookmark_file = ActiveResponseBookmark(page_end_sort=[9, "z"])
            builder = ActiveResponseBuilder(
                logger=logger,
                all_agents=[],
                bookmark_file=bookmark_file,
            )
            builder._ars = [_ar({**doc_source, "@timestamp": _stamp()}), good]

            await builder.enrich_ar_with_events_info(allow_empty_event=False)

            assert builder._ars == [good]
            assert builder._ars[0].event == {"k": "v"}
            assert bookmark_file.page_end_sort == [9, "z"], "a terminal discard must not hold the page"

        @pytest.mark.asyncio
        @patch("wazuh.core.indexer.active_response.ActiveResponseHelpers.get_events_by_ar")
        async def test_an_event_not_visible_yet_holds_the_page(self, mock_events):
            # The page carried two responses and only the first resolved. The cursor has to stop
            # between them, so the second is read again once its event is visible.
            mock_events.return_value = {"wazuh-events-v5-idx": {"1": {"k": "v"}}}

            good = ActiveResponse(
                doc_source=GOOD_EVENT_DOC, bookmark=ActiveResponseBookmark([1, "1"])
            )
            pending = ActiveResponse(
                doc_source=_missing_event_doc(5), bookmark=ActiveResponseBookmark([2, "2"])
            )

            bookmark_file = ActiveResponseBookmark(page_end_sort=[2, "2"])
            builder = ActiveResponseBuilder(
                logger=MagicMock(), all_agents=[], bookmark_file=bookmark_file
            )
            builder._ars = [good, pending]

            await builder.enrich_ar_with_events_info()

            assert builder._ars == [good]
            assert bookmark_file.page_end_sort == [1, "1"]

        @pytest.mark.asyncio
        @patch("wazuh.core.indexer.active_response.ActiveResponseHelpers.get_events_by_ar")
        async def test_holding_on_the_first_response_leaves_the_cursor_alone(self, mock_events):
            mock_events.return_value = {}

            pending = ActiveResponse(
                doc_source=_missing_event_doc(5), bookmark=ActiveResponseBookmark([1, "1"])
            )

            bookmark_file = ActiveResponseBookmark(page_end_sort=[1, "1"])
            builder = ActiveResponseBuilder(
                logger=MagicMock(), all_agents=[], bookmark_file=bookmark_file
            )
            builder._ars = [pending]

            await builder.enrich_ar_with_events_info()

            assert builder._ars == []
            assert bookmark_file.page_end_sort is None

        @pytest.mark.asyncio
        @patch("wazuh.core.indexer.active_response.ActiveResponseHelpers.get_events_by_ar")
        async def test_an_event_missing_past_the_grace_window_is_discarded(self, mock_events):
            # The counterpart of the hold: an event that never appears cannot keep the cursor,
            # or one broken reference would stop delivery for the whole fleet.
            mock_events.return_value = {}
            logger = MagicMock()

            stale = ActiveResponse(
                doc_source=_missing_event_doc(EVENT_VISIBILITY_GRACE_SECONDS + 60),
                bookmark=ActiveResponseBookmark([1, "1"]),
            )

            bookmark_file = ActiveResponseBookmark(page_end_sort=[1, "1"])
            builder = ActiveResponseBuilder(
                logger=logger, all_agents=[], bookmark_file=bookmark_file
            )
            builder._ars = [stale]

            await builder.enrich_ar_with_events_info()

            assert builder._ars == []
            assert bookmark_file.page_end_sort == [1, "1"]
            logger.warning.assert_called_once()

    class TestDispatch:
        """Tests for dispatch."""

        @staticmethod
        def _patched_client(mock_client, response=None, side_effect=None):
            """Wire a patched TaskManagerHTTPClient and return the client the code will use.

            dispatch() opens the client once for the whole pass and uses it as a context manager,
            so the mock has to answer __enter__ rather than being the client itself.
            """
            client = MagicMock()
            if side_effect is not None:
                client.create_task.side_effect = side_effect
            else:
                client.create_task.return_value = response or {"task_id": "task-123"}

            mock_client.return_value.__enter__.return_value = client
            return client

        @patch("wazuh.core.indexer.active_response.TaskManagerHTTPClient")
        def test_dispatch_success(self, mock_client):
            """Test successful task creation via the Task Manager."""
            client = self._patched_client(mock_client)

            # Create AR with proper structure
            ar = ActiveResponse(
                doc_source={
                    "@timestamp": "2024-01-01T00:00:00Z",
                    "wazuh": {
                        "active_response": {
                            "location": "defined-agent",
                            "agent_id": "001",
                            "name": "test-ar",
                            "executable": "test.sh",
                            "extra_arguments": None,
                            "type": "stateless",
                        }
                    },
                },
                doc_id="ar-doc-123",
                bookmark=ActiveResponseBookmark([1, "ar-doc-123"])
            )

            bookmark_file = MagicMock()
            # The page's extent is what the cursor follows now, not each response's own
            # sort: these tests drive dispatch() with _ars set directly, so it is set here.
            bookmark_file.page_end_sort = [1, "ar-doc-123"]

            builder = ActiveResponseBuilder(
                logger=MagicMock(),
                all_agents=["001"],
                bookmark_file=bookmark_file,
            )
            builder._ars = [ar]

            result = builder.dispatch()

            assert result is builder

            # Verify the task was created with the right fields
            client.create_task.assert_called_once()
            sent = client.create_task.call_args.kwargs
            assert sent["task_type"] == "active_response"
            assert sent["agent_id"] == "001"
            # The AR document id, mixed into the deterministic task id so the same alert produces
            # the same task on any cluster node.
            assert sent["source_id"] == "ar-doc-123"
            assert sent["create_time"] == 1704067200  # 2024-01-01T00:00:00Z
            assert "payload" in sent

            # Verify bookmark was updated
            bookmark_file.update.assert_called_once_with([1, "ar-doc-123"])

        def test_dispatch_no_ars(self):
            """Test dispatch with no active responses."""
            builder = ActiveResponseBuilder(
                logger=MagicMock(),
                all_agents=["1"],
                bookmark_file=MagicMock(),
            )
            builder._ars = []

            result = builder.dispatch()

            assert result is builder

        @patch("wazuh.core.indexer.active_response.TaskManagerHTTPClient")
        def test_dispatch_holds_the_page_when_task_manager_is_unreachable(self, mock_client):
            """A Task Manager that cannot be reached says nothing about this response, so the page
            must be HELD rather than cleared: clearing it would drop every response on it over a
            transient outage, turning at-least-once delivery into at-most-once."""
            from wazuh.core.exception import WazuhInternalError

            # 2021 is "cannot connect": the module is not listening. A WazuhInternalError is a
            # sibling of WazuhError under WazuhException rather than a subclass, so catching only
            # WazuhError would let it escape the loop and abort the cycle from here on.
            self._patched_client(mock_client, side_effect=WazuhInternalError(2021))

            ar = ActiveResponse(
                doc_source={
                    "@timestamp": "2024-01-01T00:00:00Z",
                    "wazuh": {
                        "active_response": {
                            "location": "defined-agent",
                            "agent_id": "001",
                            "name": "test-ar",
                            "executable": "test.sh",
                            "extra_arguments": None,
                            "type": "stateless",
                        }
                    },
                },
                doc_id="ar-doc-123",
                bookmark=ActiveResponseBookmark([1])
            )

            logger = MagicMock()
            bookmark_file = MagicMock()
            # The page's extent is what the cursor follows now, not each response's own
            # sort: these tests drive dispatch() with _ars set directly, so it is set here.
            bookmark_file.page_end_sort = [1]

            builder = ActiveResponseBuilder(
                logger=logger,
                all_agents=["001"],
                bookmark_file=bookmark_file,
            )
            builder._ars = [ar]

            builder.dispatch()

            logger.error.assert_called_once()
            bookmark_file.update.assert_not_called()

        def test_dispatch_advances_the_cursor_on_a_page_that_dispatched_nothing(self):
            """Every document of the page was discarded before dispatch (invalid schema, unusable
            event reference, unparseable @timestamp), so nothing reaches _ars. The cursor still has
            to clear the page, or it is re-read every polling cycle for as long as the document
            exists."""
            bookmark_file = MagicMock()
            bookmark_file.page_end_sort = [9, "z"]

            builder = ActiveResponseBuilder(
                logger=MagicMock(), all_agents=[], bookmark_file=bookmark_file
            )
            builder._ars = []

            builder.dispatch()

            bookmark_file.update.assert_called_once_with([9, "z"])

        @patch("wazuh.core.indexer.active_response.TaskManagerHTTPClient")
        def test_dispatch_follows_the_page_not_the_last_dispatched_response(self, mock_client):
            """The cursor clears the whole page, including documents that came after the last one
            dispatched. Following the last dispatched response instead would leave them to be
            re-read."""
            self._patched_client(mock_client, response={"task_id": "t1"})

            ar = ActiveResponse(
                doc_source={
                    "@timestamp": "2024-01-01T00:00:00Z",
                    "wazuh": {
                        "active_response": {
                            "location": "defined-agent",
                            "agent_id": "001",
                            "name": "test-ar",
                            "executable": "test.sh",
                            "extra_arguments": None,
                            "type": "stateless",
                        }
                    },
                },
                doc_id="ar-doc-123",
                bookmark=ActiveResponseBookmark([1, "ar-doc-123"]),
            )

            bookmark_file = MagicMock()
            bookmark_file.page_end_sort = [7, "later-doc"]

            builder = ActiveResponseBuilder(
                logger=MagicMock(), all_agents=["001"], bookmark_file=bookmark_file
            )
            builder._ars = [ar, ar]

            builder.dispatch()

            # Once for the page, not once per response, which also means one fsync per cycle.
            bookmark_file.update.assert_called_once_with([7, "later-doc"])

        @patch("wazuh.core.indexer.active_response.TaskManagerHTTPClient")
        def test_dispatch_clears_the_page_when_task_manager_refuses(self, mock_client):
            """A refusal is a decision ABOUT THIS TASK, not a transport failure, so the page still
            clears -- the contrast with the hold case above.

            It reaches the handler differently now: the framed socket returned a refusal in the
            body (`status != "ok"`) and never raised, while TaskManagerHTTPClient raises WazuhError
            2019 on any non-2xx. dispatch() therefore has to tell that one code apart from every
            transport failure, or a permanently invalid document would freeze the cursor on its
            page for as long as it existed.
            """
            from wazuh.core.exception import WazuhError

            self._patched_client(
                mock_client,
                side_effect=WazuhError(2019, extra_message="invalid_agent"),
            )

            ar = ActiveResponse(
                doc_source={
                    "@timestamp": "2024-01-01T00:00:00Z",
                    "wazuh": {
                        "active_response": {
                            "location": "defined-agent",
                            "agent_id": "001",
                            "name": "test-ar",
                            "executable": "test.sh",
                            "extra_arguments": None,
                            "type": "stateless",
                        }
                    },
                },
                doc_id="ar-doc-123",
                bookmark=ActiveResponseBookmark([1])
            )

            logger = MagicMock()
            bookmark_file = MagicMock()
            # The page's extent is what the cursor follows now, not each response's own
            # sort: these tests drive dispatch() with _ars set directly, so it is set here.
            bookmark_file.page_end_sort = [1]

            builder = ActiveResponseBuilder(
                logger=logger,
                all_agents=["001"],
                bookmark_file=bookmark_file,
            )
            builder._ars = [ar]

            builder.dispatch()

            # Error should be logged, carrying the reason the Task Manager gave
            logger.error.assert_called_once()
            assert "invalid_agent" in str(logger.error.call_args)
            # Bookmark should still be updated
            bookmark_file.update.assert_called_once_with([1])

        @patch("wazuh.core.indexer.active_response.TaskManagerHTTPClient")
        def test_dispatch_missing_timestamp(self, mock_client):
            """Test dispatch skips ARs without @timestamp."""
            client = self._patched_client(mock_client)

            ar = ActiveResponse(
                doc_source={
                    # Missing @timestamp
                    "wazuh": {
                        "active_response": {
                            "location": "defined-agent",
                            "agent_id": "001",
                            "name": "test-ar",
                            "executable": "test.sh",
                            "extra_arguments": None,
                            "type": "stateless",
                        }
                    },
                },
                doc_id="ar-doc-123",
                bookmark=ActiveResponseBookmark([1])
            )

            logger = MagicMock()

            builder = ActiveResponseBuilder(
                logger=logger,
                all_agents=["001"],
                bookmark_file=MagicMock(),
            )
            builder._ars = [ar]

            builder.dispatch()

            # Should log warning and skip
            logger.warning.assert_called_once()
            assert "missing @timestamp" in str(logger.warning.call_args)
            # No task should be created. The client itself IS built -- it is opened once for the
            # whole pass, before any AR is examined -- so this asserts on the request, not the
            # connection.
            client.create_task.assert_not_called()

        @patch("wazuh.core.indexer.active_response.TaskManagerHTTPClient")
        def test_dispatch_with_event_enrichment(self, mock_client):
            """Test dispatch includes enriched event data in payload."""
            client = self._patched_client(mock_client)

            ar = ActiveResponse(
                doc_source={
                    "@timestamp": "2024-01-01T00:00:00Z",
                    "wazuh": {
                        "active_response": {
                            "location": "defined-agent",
                            "agent_id": "001",
                            "name": "test-ar",
                            "executable": "test.sh",
                            "extra_arguments": None,
                            "type": "stateless",
                        }
                    },
                    "ar_field": "ar_value",
                },
                doc_id="ar-doc-123",
                bookmark=ActiveResponseBookmark([1]),
                event={
                    "wazuh": {"rule": {"id": "100002"}},
                    "event_field": "event_value"
                }
            )

            builder = ActiveResponseBuilder(
                logger=MagicMock(),
                all_agents=["001"],
                bookmark_file=MagicMock(),
            )
            builder._ars = [ar]

            builder.dispatch()

            # Verify payload includes both AR and event data
            payload = client.create_task.call_args.kwargs["payload"]

            # AR data should be present
            assert payload["ar_field"] == "ar_value"
            # Event data should be merged
            assert payload["event_field"] == "event_value"
            # Wazuh sections should be merged
            assert payload["wazuh"]["active_response"]["name"] == "test-ar"
            assert payload["wazuh"]["rule"]["id"] == "100002"


class TestActiveResponseFetchTask:
    """Tests for ActiveResponseFetchTask."""

    class TestInit:
        """Tests for __init__."""

        def test_with_custom_interval(self):
            server = MagicMock()
            server.cluster_items = {
                "intervals": {"common": {"active_response_polling": 10}}
            }

            task = ActiveResponseFetchTask(server)

            assert task.polling_interval == 10

        def test_with_default_interval(self):
            server = MagicMock()
            server.cluster_items = {}

            task = ActiveResponseFetchTask(server)

            assert task.polling_interval == task.DEFAULT_POLLING_INTERVAL

        def test_page_size_and_grace_come_from_cluster_items(self):
            server = MagicMock()
            server.cluster_items = {
                "intervals": {
                    "common": {
                        "active_response_polling": 10,
                        "active_response_page_size": 2,
                        "active_response_event_grace": 5,
                        "active_response_lookback": 7,
                    }
                }
            }

            task = ActiveResponseFetchTask(server)

            assert (task.polling_interval, task.page_size, task.event_grace, task.lookback) == (10, 2, 5, 7)
            task.logger.warning.assert_not_called()

        def test_missing_keys_fall_back_to_defaults(self):
            server = MagicMock()
            server.cluster_items = {}

            task = ActiveResponseFetchTask(server)

            assert (task.polling_interval, task.page_size, task.event_grace, task.lookback) == (
                task.DEFAULT_POLLING_INTERVAL,
                DEFAULT_PAGE_SIZE,
                EVENT_VISIBILITY_GRACE_SECONDS,
                CURSOR_LOOKBACK_SECONDS,
            )
            task.logger.warning.assert_called_once()
            message = str(task.logger.warning.call_args)
            assert "active_response_polling" in message
            assert "active_response_page_size" in message
            assert "active_response_event_grace" in message
            assert "active_response_lookback" in message

        @pytest.mark.parametrize(
            "key,value",
            [
                ("active_response_polling", 0),
                ("active_response_polling", -30),
                ("active_response_polling", "30"),
                ("active_response_page_size", 0),
                ("active_response_page_size", "1000"),
                ("active_response_event_grace", -1),
                ("active_response_lookback", -1),
                ("active_response_lookback", "120"),
                ("active_response_lookback", True),
            ],
        )
        def test_out_of_range_values_fall_back_to_defaults(self, key, value):
            server = MagicMock()
            server.cluster_items = _common(**{key: value})

            task = ActiveResponseFetchTask(server)

            assert (task.polling_interval, task.page_size, task.event_grace, task.lookback) == (
                task.DEFAULT_POLLING_INTERVAL,
                DEFAULT_PAGE_SIZE,
                EVENT_VISIBILITY_GRACE_SECONDS,
                CURSOR_LOOKBACK_SECONDS,
            )
            task.logger.warning.assert_called_once()
            assert key in str(task.logger.warning.call_args)

    class TestActiveResponseProcessing:
        """Tests for active_response_processing."""

        @pytest.mark.asyncio
        @patch("wazuh.core.indexer.active_response.ActiveResponseBuilder")
        async def test_success_flow(self, mock_builder_cls):
            mock_builder = MagicMock()
            mock_builder.fetch_ars = AsyncMock()
            mock_builder.enrich_ar_with_events_info = AsyncMock()

            mock_builder_cls.return_value = mock_builder

            server = MagicMock()
            server.cluster_items = {}

            task = ActiveResponseFetchTask(server)

            await task.active_response_processing()

            mock_builder.fetch_ars.assert_awaited_once_with(validate=True)
            mock_builder.enrich_ar_with_events_info.assert_awaited_once()
            mock_builder.dispatch.assert_called_once()

        @pytest.mark.asyncio
        @patch("wazuh.core.indexer.active_response.ActiveResponseBuilder")
        async def test_handles_exception(self, mock_builder_cls):
            from wazuh.core.exception import IndexerUnavailableError

            mock_builder = MagicMock()
            mock_builder.fetch_ars = AsyncMock(side_effect=IndexerUnavailableError(2200))

            mock_builder_cls.return_value = mock_builder

            server = MagicMock()
            server.cluster_items = {}

            task = ActiveResponseFetchTask(server)
            task.logger = MagicMock()

            await task.active_response_processing()

            task.logger.warning.assert_called_once_with("Cannot connect to Wazuh Indexer")

    class TestRun:
        """Tests for run."""

        @pytest.mark.asyncio
        @patch(
            "wazuh.core.indexer.active_response.asyncio.sleep", new_callable=AsyncMock
        )
        async def test_single_iteration(self, mock_sleep):
            server = MagicMock()
            server.cluster_items = {
                "intervals": {"common": {"active_response_polling": 1}}
            }

            task = ActiveResponseFetchTask(server)

            task.active_response_processing = AsyncMock()

            # cortar el loop después de 1 iteración
            async def stop_loop(*args, **kwargs):
                raise asyncio.CancelledError()

            import asyncio

            mock_sleep.side_effect = stop_loop

            with pytest.raises(asyncio.CancelledError):
                await task.run()

            task.active_response_processing.assert_awaited_once()
            mock_sleep.assert_awaited_once_with(1)

        @pytest.mark.asyncio
        @pytest.mark.parametrize("worked", [True, False])
        @patch(
            "wazuh.core.indexer.active_response.asyncio.sleep", new_callable=AsyncMock
        )
        async def test_cycle_lines_are_info_only_when_the_cycle_worked(self, mock_sleep, worked):
            """`Starting` is always DEBUG; `Finished` is INFO only for a cycle that handled something."""
            import asyncio

            server = MagicMock()
            server.cluster_items = {"intervals": {"common": {"active_response_polling": 1}}}
            task = ActiveResponseFetchTask(server)
            task.logger = MagicMock()
            task.active_response_processing = AsyncMock(return_value=worked)
            mock_sleep.side_effect = asyncio.CancelledError()

            with pytest.raises(asyncio.CancelledError):
                await task.run()

            task.logger.debug.assert_any_call("Starting")
            finished = [str(c.args[0]) for c in (task.logger.info if worked else task.logger.debug).call_args_list
                        if str(c.args[0]).startswith("Finished in ")]
            assert len(finished) == 1
            if not worked:
                task.logger.info.assert_not_called()

        @pytest.mark.asyncio
        @patch(
            "wazuh.core.indexer.active_response.asyncio.sleep", new_callable=AsyncMock
        )
        async def test_handles_processing_error(self, mock_sleep):
            import asyncio

            server = MagicMock()
            server.cluster_items = {
                "intervals": {"common": {"active_response_polling": 1}}
            }

            task = ActiveResponseFetchTask(server)
            task.logger = MagicMock()

            task.active_response_processing = AsyncMock(side_effect=Exception("boom"))

            async def stop_loop(*args, **kwargs):
                raise asyncio.CancelledError()

            mock_sleep.side_effect = stop_loop

            with pytest.raises(asyncio.CancelledError):
                await task.run()

            task.logger.error.assert_called_once()


#: A `found` mget hit that carries no `_source`: an index that does not store it.
NO_SOURCE = object()

ALERT_REF = {"index": "wazuh-findings-v5-security", "doc_id": "alert-1"}


def _channel(location, agent_id=None):
    """The `wazuh.active_response` block the producer writes for a channel."""
    return {
        "agent_id": agent_id,
        "executable": "block-ip",
        "extra_arguments": "1.2.3.4",
        "location": location,
        "name": "test-ar",
        "type": "stateless",
    }


GOOD_AR = {
    "event": ALERT_REF,
    "wazuh": {"agent": {"id": "001"}, "active_response": _channel("defined-agent", "007")},
}

# A response whose event is not in the fake indexer.
WAITING_AR = {
    "event": {"index": "wazuh-findings-v5-security", "doc_id": "not-yet"},
    "wazuh": {"active_response": _channel("defined-agent", "007")},
}

# A referenced document's shape is out of AR_SCHEMA's reach: it is only known after the mget.
EVENT_WAZUH_IS_A_STRING = {
    "event": {"index": "wazuh-events-v5-other", "doc_id": "weird-1"},
    "wazuh": {"active_response": _channel("defined-agent", "007")},
}

# V1 and V2 fail AR_SCHEMA; V3 and V5 pass it and used to raise out of dispatch() or
# get_events_by_ar(); the last two fail it outright. Adding a shape is one line here.
POISON_DOCS = [
    pytest.param(
        {"event": ALERT_REF, "wazuh": {"active_response": _channel("local")}},
        id="local-without-wazuh-agent",
    ),
    pytest.param(
        {"event": ALERT_REF, "wazuh": {"agent": {"name": "x"}, "active_response": _channel("local")}},
        id="local-agent-without-id",
    ),
    pytest.param(EVENT_WAZUH_IS_A_STRING, id="event-wazuh-is-a-string"),
    pytest.param(
        {
            "event": {"index": "wazuh-events-v5-nosource", "doc_id": "x"},
            "wazuh": {"active_response": _channel("defined-agent", "007")},
        },
        id="event-found-without-source",
    ),
    pytest.param({}, id="empty"),
    pytest.param({"wazuh": "x"}, id="wazuh-is-a-string"),
]

EVENTS = {
    "wazuh-findings-v5-security": {"alert-1": {"wazuh": {"agent": {"id": "001"}}, "rule": {"id": "5710"}}},
    "wazuh-events-v5-other": {"weird-1": {"wazuh": "not-an-object"}},
    "wazuh-events-v5-nosource": {"x": NO_SOURCE},
}


def _hit(doc_id, source, sort, seconds_ago=300):
    """A search hit for an AR document, stamped past the grace window so a missing event is
    discarded rather than held: a hold would also keep the cursor still, for another reason."""
    return {
        "_id": doc_id,
        "_index": ".ds-wazuh-active-responses-000001",
        "_source": {"@timestamp": _stamp(seconds_ago), **source},
        "sort": sort,
    }


class _FakeIndexer:
    """search() answers with the page as given; mget() serves `events` as {index: {doc_id: source}}."""

    def __init__(self, hits, events):
        self.hits = hits
        self.events = events

    async def search(self, index, body):
        self.last_search_body = body
        return {"hits": {"hits": self.hits}}

    async def mget(self, index, body):
        docs = []
        for doc_id in body["ids"]:
            source = self.events.get(index, {}).get(doc_id)
            doc = {"_index": index, "_id": doc_id, "found": source is not None}
            if source is not None and source is not NO_SOURCE:
                doc["_source"] = source
            docs.append(doc)
        return {"docs": docs}


class _FakeTaskManager:
    """Records create_task() calls as (source_id, agent_id), or raises `fail` when set."""

    def __init__(self, fail=None):
        self.created = []
        self.fail = fail

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False

    def create_task(self, agent_id, task_type, create_time, payload, source_id):
        if self.fail:
            raise self.fail
        self.created.append((source_id, agent_id))
        return {"task_id": f"t{len(self.created)}"}


class _SpyBookmark(ActiveResponseBookmark):
    """A real bookmark that records the cursor writes instead of persisting them."""

    def __init__(self):
        super().__init__()
        self.updates = []

    def ensure_only_events_after(self):
        return 0

    def update(self, sort):
        self.updates.append(sort)
        super().update(sort)


async def _run_cycle(
    hits, events=EVENTS, task_manager=None, all_agents=("001", "007"), cluster_items=None, indexer=None
):
    """One active_response_processing() over a fake indexer and Task Manager.

    Returns the Task Manager, the bookmark and the logger the cycle used."""
    task_manager = task_manager if task_manager is not None else _FakeTaskManager()
    bookmark = _SpyBookmark()
    indexer = indexer if indexer is not None else _FakeIndexer(hits, events)

    @asynccontextmanager
    async def indexer_client():
        yield indexer

    logger = MagicMock()
    server = MagicMock()
    server.logger.getChild.return_value = logger
    server.cluster_items = cluster_items if cluster_items is not None else _common()

    with (
        patch("wazuh.core.indexer.active_response.get_indexer_client", indexer_client),
        patch("wazuh.core.indexer.active_response.TaskManagerHTTPClient", lambda: task_manager),
        patch("wazuh.core.indexer.active_response.ActiveResponseBookmarkFile", lambda: bookmark),
        patch(
            "wazuh.core.indexer.active_response.ActiveResponseHelpers.get_all_agents",
            return_value=list(all_agents),
        ),
    ):
        await ActiveResponseFetchTask(server).active_response_processing()

    return task_manager, bookmark, logger


class TestCycleSurvivesAnyDocument:
    """No document the indexer accepts into the stream may abort a polling cycle: the rest of the
    page is still dispatched and the cursor moves past all of it."""

    @pytest.mark.asyncio
    @pytest.mark.parametrize("poison", POISON_DOCS)
    async def test_cycle_survives_arbitrary_document(self, poison):
        hits = [_hit("poison", poison, sort=[1, "poison"]), _hit("good", GOOD_AR, sort=[2, "good"])]

        task_manager, bookmark, _ = await _run_cycle(hits)

        assert task_manager.created == [("good", "007")]
        assert bookmark.updates == [[2, "good"]]

    @pytest.mark.asyncio
    async def test_unusable_shape_is_logged_with_its_id(self):
        hits = [_hit("poison", EVENT_WAZUH_IS_A_STRING, sort=[1, "poison"])]

        _, _, logger = await _run_cycle(hits)

        warnings = [str(call.args[0]) for call in logger.warning.call_args_list]
        assert any("`poison`" in message and "TypeError" in message for message in warnings)

    @pytest.mark.asyncio
    async def test_transport_failure_still_holds_the_page_when_a_shape_error_also_occurred(self):
        hits = [
            _hit("poison", EVENT_WAZUH_IS_A_STRING, sort=[1, "poison"]),
            _hit("good", GOOD_AR, sort=[2, "good"]),
        ]

        _, bookmark, _ = await _run_cycle(
            hits, task_manager=_FakeTaskManager(fail=WazuhInternalError(2021))
        )

        assert bookmark.updates == []

    @pytest.mark.asyncio
    async def test_invalid_document_is_discarded_with_its_id_and_the_page_advances(self):
        """`defined-agent` with a null `agent_id` dispatched to nobody and said nothing; now it dies
        at validation, named, and the page still clears."""
        poison = {"event": ALERT_REF, "wazuh": {"active_response": _channel("defined-agent", None)}}
        hits = [_hit("poison", poison, sort=[1, "poison"]), _hit("good", GOOD_AR, sort=[2, "good"])]

        task_manager, bookmark, logger = await _run_cycle(hits)

        warnings = [str(call.args[0]) for call in logger.warning.call_args_list]
        discard = next(message for message in warnings if "`poison`" in message)
        assert "Reason:" in discard
        # One line, and it names the field: the exception's own text is the whole schema and
        # instance, which floods cluster.log at a page size of 1000.
        assert "\n" not in discard
        assert "$.wazuh.active_response.agent_id" in discard
        assert task_manager.created == [("good", "007")]
        assert bookmark.updates == [[2, "good"]]


# (document, substring the rejection must mention; None means accepted)
SCHEMA_TABLE = [
    pytest.param(
        {"event": ALERT_REF, "wazuh": {"agent": {"id": "001"}, "active_response": _channel("local")}},
        None,
        id="producer-local",
    ),
    pytest.param(
        {"event": ALERT_REF, "wazuh": {"active_response": _channel("defined-agent", "001")}},
        None,
        id="defined-agent",
    ),
    pytest.param(
        {"event": ALERT_REF, "wazuh": {"active_response": _channel("all")}},
        None,
        id="all-without-agent-and-null-agent-id",
    ),
    pytest.param(
        {"wazuh": {"active_response": _channel("defined-agent", "001")}},
        "event",
        id="38904-no-event",
    ),
    *[
        pytest.param(
            {"event": {"index": index, "doc_id": "1"}, "wazuh": {"active_response": _channel("all")}},
            None,
            id=f"allowed-index-{index}",
        )
        for index in ALLOWED_EVENT_INDICES
    ],
    *[
        pytest.param(
            {"event": {"index": index, "doc_id": "1"}, "wazuh": {"active_response": _channel("all")}},
            "does not match",
            id=f"forbidden-index-{index!r}",
        )
        for index in FORBIDDEN_EVENT_INDICES
    ],
    pytest.param(
        {"event": ALERT_REF, "wazuh": {"active_response": _channel("local")}},
        "agent",
        id="local-without-wazuh-agent",
    ),
    pytest.param(
        {"event": ALERT_REF, "wazuh": {"agent": {"name": "x"}, "active_response": _channel("local")}},
        "id",
        id="local-agent-without-id",
    ),
    pytest.param(
        {"event": ALERT_REF, "wazuh": {"agent": {"id": ""}, "active_response": _channel("local")}},
        "",
        id="local-empty-agent-id",
    ),
    pytest.param(
        {"event": ALERT_REF, "wazuh": {"active_response": _channel("defined-agent", None)}},
        "",
        id="defined-agent-null-agent-id",
    ),
    pytest.param(
        {
            "event": {"index": "wazuh-findings-v5-security", "doc_id": ""},
            "wazuh": {"active_response": _channel("defined-agent", "001")},
        },
        "",
        id="empty-doc-id",
    ),
]


class TestArSchema:
    """The schema is data, so it is tested as a table."""

    @pytest.mark.parametrize("document,rejected_with", SCHEMA_TABLE)
    def test_accepts_and_rejects(self, document, rejected_with):
        if rejected_with is None:
            jsonschema.validate(instance=document, schema=AR_SCHEMA)
            return

        with pytest.raises(jsonschema.ValidationError) as excinfo:
            jsonschema.validate(instance=document, schema=AR_SCHEMA)

        assert rejected_with in excinfo.value.message

    @pytest.mark.parametrize("document,rejected_with", SCHEMA_TABLE)
    def test_poller_validator_agrees_with_jsonschema_validate(self, document, rejected_with):
        """The poller's prebuilt validator accepts and rejects exactly as jsonschema.validate()."""
        if rejected_with is None:
            validate_ar_document(document)
            return

        with pytest.raises(jsonschema.ValidationError) as expected:
            jsonschema.validate(instance=document, schema=AR_SCHEMA)
        with pytest.raises(jsonschema.ValidationError) as actual:
            validate_ar_document(document)

        assert actual.value.message == expected.value.message
        assert actual.value.json_path == expected.value.json_path


class TestSettingsReachTheCycle:
    """The values are passed down explicitly; nothing reads a module global at call time."""

    @pytest.mark.asyncio
    async def test_page_size_is_the_search_size(self):
        indexer = _FakeIndexer([_hit("good", GOOD_AR, sort=[1, "good"])], EVENTS)

        await _run_cycle([], indexer=indexer, cluster_items=_common(active_response_page_size=2))

        assert indexer.last_search_body["size"] == 2

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "grace,age,updates",
        [
            (5, 10, [[1, "waiting"]]),
            (600, 200, []),
            (0, 0, [[1, "waiting"]]),
        ],
        ids=["expired-is-discarded", "inside-the-window-is-held", "grace-zero-never-holds"],
    )
    async def test_event_grace_bounds_the_hold(self, grace, age, updates):
        waiting = {
            "event": {"index": "wazuh-findings-v5-security", "doc_id": "not-yet"},
            "wazuh": {"active_response": _channel("defined-agent", "007")},
        }
        hits = [_hit("waiting", waiting, sort=[1, "waiting"], seconds_ago=age)]

        _, bookmark, _ = await _run_cycle(
            hits, cluster_items=_common(active_response_event_grace=grace)
        )

        assert bookmark.updates == updates


_SUMMARY = re.compile(
    r"Created (?P<tasks>\d+) task\(s\) for (?P<dispatched>\d+) of (?P<read>\d+) active response\(s\) read\."
    r"(?: Held: (?P<held>\d+)\.)?(?: Discarded: (?P<discarded>[^.]*)\.)?"
)


def _summary(logger):
    """The cycle's one INFO summary line, parsed."""
    lines = [str(c.args[0]) for c in logger.info.call_args_list if str(c.args[0]).startswith("Created ")]
    assert len(lines) == 1, lines
    match = _SUMMARY.fullmatch(lines[0])
    assert match, lines[0]
    discarded = dict(part.split("=") for part in match["discarded"].split(", ")) if match["discarded"] else {}
    return {
        "line": lines[0],
        "tasks": int(match["tasks"]),
        "dispatched": int(match["dispatched"]),
        "read": int(match["read"]),
        "held": int(match["held"] or 0),
        "discarded": {reason: int(n) for reason, n in discarded.items()},
    }


class TestCycleSummary:
    """One INFO line per cycle, and read == dispatched + held + sum(discarded) on every page."""

    @pytest.mark.asyncio
    async def test_idle_cycle_logs_its_summary_at_debug(self):
        """A cycle with nothing to read runs every polling interval, so it stays out of the INFO log."""
        _, _, logger = await _run_cycle([])

        assert not any(str(c.args[0]).startswith("Created ") for c in logger.info.call_args_list)
        assert call("Created 0 task(s) for 0 of 0 active response(s) read.") in logger.debug.call_args_list

    @pytest.mark.asyncio
    async def test_summary_is_silent_when_nothing_was_lost(self):
        _, _, logger = await _run_cycle([_hit("good", GOOD_AR, sort=[1, "good"])])

        assert _summary(logger)["line"] == "Created 1 task(s) for 1 of 1 active response(s) read."

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "source,task_manager,all_agents,reason",
        [
            pytest.param(
                {"event": ALERT_REF, "wazuh": {"active_response": _channel("defined-agent", None)}},
                None, ("001", "007"), "invalid_schema", id="invalid_schema",
            ),
            pytest.param(
                {**WAITING_AR, "@timestamp": _stamp(300)},
                None, ("001", "007"), "event_not_visible_expired", id="event_not_visible_expired",
            ),
            pytest.param(
                {**GOOD_AR, "@timestamp": "garbage"},
                None, ("001", "007"), "unparseable_timestamp", id="unparseable_timestamp",
            ),
            pytest.param(
                {**GOOD_AR, "@timestamp": None},
                None, ("001", "007"), "unparseable_timestamp", id="missing_timestamp",
            ),
            pytest.param(EVENT_WAZUH_IS_A_STRING, None, ("001", "007"), "unusable_shape", id="unusable_shape"),
            pytest.param(
                {"event": ALERT_REF, "wazuh": {"active_response": _channel("all")}},
                None, (), "zero_targets", id="zero_targets",
            ),
            pytest.param(
                GOOD_AR, _FakeTaskManager(fail=WazuhError(2019)), ("001", "007"),
                "task_manager_refused", id="task_manager_refused",
            ),
        ],
    )
    async def test_each_loss_path_moves_exactly_its_counter(self, source, task_manager, all_agents, reason):
        hits = [_hit("poison", source, sort=[1, "poison"])]

        _, bookmark, logger = await _run_cycle(hits, task_manager=task_manager, all_agents=all_agents)

        summary = _summary(logger)
        assert (summary["dispatched"], summary["held"], summary["discarded"]) == (0, 0, {reason: 1})
        # Every one of these is terminal: the page clears.
        assert bookmark.updates == [[1, "poison"]]

    @pytest.mark.asyncio
    async def test_zero_targets_is_said_out_loud(self):
        source = {"event": ALERT_REF, "wazuh": {"active_response": _channel("all")}}

        _, _, logger = await _run_cycle([_hit("nobody", source, sort=[1, "nobody"])], all_agents=())

        warnings = [str(call.args[0]) for call in logger.warning.call_args_list]
        assert any("`nobody`" in message and "no agent" in message for message in warnings)

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "source,task_manager",
        [
            pytest.param({**WAITING_AR, "@timestamp": _stamp(10)}, None, id="event-not-visible-yet"),
            pytest.param(GOOD_AR, _FakeTaskManager(fail=WazuhInternalError(2021)), id="task-manager-unreachable"),
        ],
    )
    async def test_a_held_response_is_counted_as_held(self, source, task_manager):
        hits = [_hit("waiting", source, sort=[1, "waiting"])]

        _, bookmark, logger = await _run_cycle(hits, task_manager=task_manager)

        summary = _summary(logger)
        assert (summary["dispatched"], summary["held"], summary["discarded"]) == (0, 1, {})
        assert bookmark.updates == []

    @pytest.mark.asyncio
    async def test_an_event_hold_is_said_once_per_cycle(self):
        """Two responses wait for their events: one WARNING, naming the first, at the end of the cycle."""
        hits = [
            _hit("first", {**WAITING_AR, "@timestamp": _stamp(10)}, sort=[1, "first"]),
            _hit("second", {**WAITING_AR, "@timestamp": _stamp(10)}, sort=[2, "second"]),
        ]

        _, _, logger = await _run_cycle(hits)

        holds = [c.args[0] for c in logger.warning.call_args_list if "is not visible yet" in c.args[0]]
        assert holds == [
            "The event of active response `first` is not visible yet. Holding the cursor short of it so it "
            "and the rest of the page are read again on the next cycle."
        ]
        assert _summary(logger)["held"] == 2

    @pytest.mark.asyncio
    async def test_a_cycle_without_an_event_hold_does_not_say_one(self):
        _, _, logger = await _run_cycle([_hit("good", GOOD_AR, sort=[1, "good"])])

        assert not [c for c in logger.warning.call_args_list if "is not visible yet" in c.args[0]]

    @pytest.mark.asyncio
    async def test_cycle_summary_reports_read_dispatched_and_discarded(self):
        hits = [
            _hit(
                "schema",
                {"event": ALERT_REF, "wazuh": {"active_response": _channel("defined-agent", None)}},
                sort=[1, "schema"],
            ),
            _hit("shape", EVENT_WAZUH_IS_A_STRING, sort=[2, "shape"]),
            _hit("expired", WAITING_AR, sort=[3, "expired"], seconds_ago=300),
            _hit("waiting", WAITING_AR, sort=[4, "waiting"], seconds_ago=10),
            _hit("good", GOOD_AR, sort=[5, "good"]),
        ]

        task_manager, bookmark, logger = await _run_cycle(hits)

        summary = _summary(logger)
        assert summary["read"] == summary["dispatched"] + summary["held"] + sum(summary["discarded"].values())
        assert (summary["tasks"], summary["dispatched"], summary["read"], summary["held"]) == (1, 1, 5, 1)
        assert summary["discarded"] == {"event_not_visible_expired": 1, "invalid_schema": 1, "unusable_shape": 1}
        assert task_manager.created == [("good", "007")]
        # Held short of `waiting`: the last response resolved before it.
        assert bookmark.updates == [[2, "shape"]]

    @pytest.mark.asyncio
    @patch(
        "wazuh.core.indexer.active_response.ActiveResponseHelpers.get_events_by_ar",
        new_callable=AsyncMock,
        return_value={},
    )
    async def test_unusable_event_reference_is_counted_when_validation_is_off(self, _):
        """Unreachable once AR_SCHEMA has run; still a loss path for a caller that skips it."""
        builder = ActiveResponseBuilder(logger=MagicMock(), all_agents=[], bookmark_file=MagicMock())
        builder._ars = [_ar({"wazuh": {"active_response": _channel("all")}})]

        await builder.enrich_ar_with_events_info()

        assert builder.discards == {"unusable_event_reference": 1}


class _PagedIndexer(_FakeIndexer):
    """search() applies the query's `@timestamp` floor, `search_after` and `size` to the hits it
    holds, as the indexer would for hits sorted by [timestamp, id]. Records every query body."""

    def __init__(self, hits, events=EVENTS):
        super().__init__(hits, events)
        self.bodies = []

    async def search(self, index, body):
        self.bodies.append({**body, "search_after": body.get("search_after")})
        bounds = body["query"]["bool"]["filter"][0]["range"]["@timestamp"]
        after = body.get("search_after")
        page = [
            hit
            for hit in sorted(self.hits, key=lambda hit: hit["sort"])
            if hit["sort"][0] >= bounds.get("gte", 0) and (after is None or hit["sort"] > after)
        ]
        return {"hits": {"hits": page[: body["size"]]}}


class _MemoryBookmark(ActiveResponseBookmark):
    """A bookmark that keeps the cursor like the file does, and records its writes."""

    def __init__(self, sort=None, only_events_after=0):
        super().__init__(sort=list(sort or []), only_events_after=only_events_after)
        self.updates = []

    def ensure_only_events_after(self):
        return self.only_events_after

    def update(self, sort):
        self.updates.append(sort)
        self.sort = sort


class _Poller:
    """An ActiveResponseFetchTask run for several cycles against one indexer, Task Manager and
    bookmark, as clusterd runs it."""

    def __init__(self, indexer, bookmark=None, task_manager=None, all_agents=("001", "007"), **settings):
        self.indexer = indexer
        self.bookmark = bookmark if bookmark is not None else _MemoryBookmark()
        self.task_manager = task_manager if task_manager is not None else _FakeTaskManager()
        self.all_agents = MagicMock(return_value=list(all_agents))
        self.logger = MagicMock()
        server = MagicMock()
        server.logger.getChild.return_value = self.logger
        server.cluster_items = _common(**settings)
        self.task = ActiveResponseFetchTask(server)

    def patches(self):
        indexer = self.indexer

        @asynccontextmanager
        async def indexer_client():
            yield indexer

        return (
            patch("wazuh.core.indexer.active_response.get_indexer_client", indexer_client),
            patch("wazuh.core.indexer.active_response.TaskManagerHTTPClient", lambda: self.task_manager),
            patch("wazuh.core.indexer.active_response.ActiveResponseBookmarkFile", lambda: self.bookmark),
            patch("wazuh.core.indexer.active_response.ActiveResponseHelpers.get_all_agents", self.all_agents),
        )

    async def cycle(self):
        a, b, c, d = self.patches()
        with a, b, c, d:
            return await self.task.active_response_processing()


#: A cursor timestamp far from zero, so a window behind it has room.
T0 = 1_000_000_000


class TestLookback:
    """Every read starts behind the cursor, and what was handled is not dispatched again."""

    @pytest.mark.asyncio
    async def test_the_read_starts_behind_the_cursor(self):
        indexer = _PagedIndexer([])
        poller = _Poller(indexer, _MemoryBookmark(sort=[T0, "x"]), active_response_lookback=60)

        await poller.cycle()

        body = indexer.bodies[0]
        assert body["search_after"] is None
        assert body["query"]["bool"]["filter"][0]["range"]["@timestamp"]["gte"] == T0 - 60_000

    @pytest.mark.asyncio
    async def test_the_read_never_starts_before_the_first_one(self):
        indexer = _PagedIndexer([])
        bookmark = _MemoryBookmark(sort=[T0, "x"], only_events_after=T0 - 5_000)
        poller = _Poller(indexer, bookmark, active_response_lookback=60)

        await poller.cycle()

        assert indexer.bodies[0]["query"]["bool"]["filter"][0]["range"]["@timestamp"]["gte"] == T0 - 5_000

    @pytest.mark.asyncio
    async def test_lookback_zero_reads_strictly_after_the_cursor(self):
        indexer = _PagedIndexer([_hit("old", GOOD_AR, sort=[T0 - 1, "old"])])
        poller = _Poller(indexer, _MemoryBookmark(sort=[T0, "x"]), active_response_lookback=0)

        await poller.cycle()

        body = indexer.bodies[0]
        assert body["search_after"] == [T0, "x"]
        assert "gte" not in body["query"]["bool"]["filter"][0]["range"]["@timestamp"]
        assert poller.task_manager.created == []

    @pytest.mark.asyncio
    async def test_a_cursor_that_does_not_lead_with_a_timestamp_is_read_as_before(self):
        indexer = _PagedIndexer([])
        poller = _Poller(indexer, _MemoryBookmark(sort=["a", "x"]))
        poller.task._seen["stale"] = 1

        await poller.cycle()

        assert indexer.bodies[0]["search_after"] == ["a", "x"]
        assert poller.task._seen == {}

    @pytest.mark.asyncio
    async def test_a_document_that_appears_behind_the_cursor_is_dispatched_once(self):
        indexer = _PagedIndexer([_hit("first", GOOD_AR, sort=[T0, "first"])])
        poller = _Poller(indexer)

        await poller.cycle()
        # Stamped before the cursor, searchable only now.
        indexer.hits.append(_hit("late", GOOD_AR, sort=[T0 - 30_000, "late"]))
        await poller.cycle()
        await poller.cycle()

        assert poller.task_manager.created == [("first", "007"), ("late", "007")]
        # The page of the second cycle ends before the cursor: it is not written back.
        assert poller.bookmark.updates == [[T0, "first"]]

    @pytest.mark.asyncio
    async def test_a_document_outside_the_window_is_not_read(self):
        indexer = _PagedIndexer([_hit("first", GOOD_AR, sort=[T0, "first"])])
        poller = _Poller(indexer, active_response_lookback=10)

        await poller.cycle()
        indexer.hits.append(_hit("too-late", GOOD_AR, sort=[T0 - 30_000, "too-late"]))
        await poller.cycle()

        assert poller.task_manager.created == [("first", "007")]

    @pytest.mark.asyncio
    async def test_handled_documents_do_not_hide_the_ones_after_them(self):
        """A window that fills whole pages with handled documents is paged through."""
        hits = [_hit(f"d{n}", GOOD_AR, sort=[T0 + n, f"d{n}"]) for n in range(4)]
        indexer = _PagedIndexer(hits)
        poller = _Poller(indexer, active_response_page_size=2)

        await poller.cycle()
        await poller.cycle()
        indexer.hits.append(_hit("d4", GOOD_AR, sort=[T0 + 4, "d4"]))
        searches = len(indexer.bodies)
        await poller.cycle()

        assert [source for source, _ in poller.task_manager.created] == ["d0", "d1", "d2", "d3", "d4"]
        assert poller.bookmark.sort == [T0 + 4, "d4"]
        # Two pages of handled documents, then the page with the new one.
        assert [body["search_after"] for body in indexer.bodies[searches:]] == [
            None,
            [T0 + 1, "d1"],
            [T0 + 3, "d3"],
        ]

    @pytest.mark.asyncio
    async def test_entries_the_read_cannot_reach_are_forgotten(self):
        indexer = _PagedIndexer([_hit("first", GOOD_AR, sort=[T0, "first"])])
        poller = _Poller(indexer, active_response_lookback=10)

        await poller.cycle()
        assert poller.task._seen == {"first": T0}

        indexer.hits.append(_hit("next", GOOD_AR, sort=[T0 + 60_000, "next"]))
        await poller.cycle()
        await poller.cycle()

        assert poller.task._seen == {"next": T0 + 60_000}

    @pytest.mark.asyncio
    async def test_discarded_documents_are_reported_once(self):
        hits = [
            _hit("schema", {"wazuh": "x"}, sort=[T0, "schema"]),
            _hit("expired", WAITING_AR, sort=[T0 + 1, "expired"], seconds_ago=300),
        ]
        poller = _Poller(_PagedIndexer(hits))

        await poller.cycle()
        warnings = poller.logger.warning.call_count
        await poller.cycle()

        assert set(poller.task._seen) == {"schema", "expired"}
        assert poller.logger.warning.call_count == warnings

    @pytest.mark.asyncio
    async def test_a_held_response_is_read_again_and_the_ones_after_it_are_not(self):
        hits = [
            _hit("waiting", WAITING_AR, sort=[T0, "waiting"], seconds_ago=10),
            _hit("good", GOOD_AR, sort=[T0 + 1, "good"]),
        ]
        indexer = _PagedIndexer(hits)
        poller = _Poller(indexer)

        await poller.cycle()
        assert "waiting" not in poller.task._seen
        assert poller.bookmark.updates == []

        indexer.events = {**EVENTS, "wazuh-findings-v5-security": {**EVENTS["wazuh-findings-v5-security"], "not-yet": {}}}
        await poller.cycle()

        assert poller.task_manager.created == [("good", "007"), ("waiting", "007")]
        assert poller.bookmark.sort == [T0 + 1, "good"]

    @pytest.mark.asyncio
    async def test_a_response_the_task_manager_could_not_take_is_read_again(self):
        task_manager = _FakeTaskManager(fail=WazuhInternalError(2021))
        poller = _Poller(_PagedIndexer([_hit("good", GOOD_AR, sort=[T0, "good"])]), task_manager=task_manager)

        await poller.cycle()
        assert poller.task._seen == {}
        assert poller.bookmark.updates == []

        task_manager.fail = None
        await poller.cycle()

        assert task_manager.created == [("good", "007")]
        assert poller.bookmark.updates == [[T0, "good"]]

    @pytest.mark.asyncio
    async def test_a_new_task_dispatches_the_window_again(self):
        """What a restart costs: the ids are gone, the Task Manager absorbs the repeat."""
        indexer = _PagedIndexer([_hit("good", GOOD_AR, sort=[T0, "good"])])
        first = _Poller(indexer)
        await first.cycle()

        second = _Poller(indexer, bookmark=first.bookmark, task_manager=first.task_manager)
        await second.cycle()

        assert first.task_manager.created == [("good", "007"), ("good", "007")]
        assert first.bookmark.updates == [[T0, "good"]]


ALL_AR = {"event": ALERT_REF, "wazuh": {"agent": {"id": "001"}, "active_response": _channel("all")}}


class TestDispatchOffTheLoop:
    """Creating the tasks is synchronous socket I/O: it runs in a thread and stops early."""

    @pytest.mark.asyncio
    async def test_dispatch_runs_in_its_own_thread_and_the_loop_keeps_running(self):
        release = threading.Event()
        seen_thread = []

        class _Blocking(_FakeTaskManager):
            def create_task(self, **kwargs):
                seen_thread.append(threading.current_thread().name)
                assert release.wait(10)
                return super().create_task(**kwargs)

        poller = _Poller(_PagedIndexer([_hit("good", GOOD_AR, sort=[T0, "good"])]), task_manager=_Blocking())
        cycle = asyncio.ensure_future(poller.cycle())

        # The loop runs while the pass waits for its answer.
        for _ in range(200):
            if seen_thread:
                break
            await asyncio.sleep(0.01)
        assert seen_thread and seen_thread[0].startswith("ar-dispatch")
        assert not cycle.done()

        release.set()
        assert await cycle is True
        assert poller.task_manager.created == [("good", "007")]

    @pytest.mark.asyncio
    async def test_a_cancelled_cycle_stops_the_pass_and_leaves_the_cursor(self):
        release = threading.Event()
        started = threading.Event()

        class _Blocking(_FakeTaskManager):
            def create_task(self, **kwargs):
                started.set()
                assert release.wait(10)
                return super().create_task(**kwargs)

        hits = [_hit("all", ALL_AR, sort=[T0, "all"]), _hit("good", GOOD_AR, sort=[T0 + 1, "good"])]
        poller = _Poller(_PagedIndexer(hits), task_manager=_Blocking(), all_agents=("001", "002", "003"))
        a, b, c, d = poller.patches()
        with a, b, c, d:
            cycle = asyncio.ensure_future(poller.task.active_response_processing())
            for _ in range(200):
                if started.is_set():
                    break
                await asyncio.sleep(0.01)

            cycle.cancel()
            with pytest.raises(asyncio.CancelledError):
                await cycle
            release.set()

            # The pass ends before anything else runs in its thread.
            from wazuh.core.indexer.active_response import _DISPATCH_EXECUTOR

            await asyncio.get_running_loop().run_in_executor(_DISPATCH_EXECUTOR, lambda: None)

        # The request in flight was answered; nothing after it was sent.
        assert poller.task_manager.created == [("all", "001")]
        assert poller.bookmark.updates == []
        assert poller.task._seen == {}
        # The response it left half way and the one it did not reach are both held.
        summary = _summary(poller.logger)
        assert (summary["tasks"], summary["dispatched"], summary["read"], summary["held"]) == (1, 0, 2, 2)

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "error",
        [WazuhInternalError(2020), WazuhInternalError(2021), WazuhInternalError(2022), WazuhError(2013)],
        ids=["timeout", "connect", "unparseable", "send"],
    )
    async def test_the_pass_stops_at_the_first_request_that_gets_no_answer(self, error):
        task_manager = MagicMock()
        task_manager.__enter__.return_value = task_manager
        task_manager.create_task.side_effect = error
        hits = [_hit("all", ALL_AR, sort=[T0, "all"]), _hit("good", GOOD_AR, sort=[T0 + 1, "good"])]
        poller = _Poller(_PagedIndexer(hits), task_manager=task_manager, all_agents=("001", "002", "003"))

        await poller.cycle()

        assert task_manager.create_task.call_count == 1
        summary = _summary(poller.logger)
        assert (summary["tasks"], summary["dispatched"], summary["read"], summary["held"]) == (0, 0, 2, 2)
        assert poller.bookmark.updates == []
        assert "Task Manager did not take the task" in str(poller.logger.warning.call_args)

    @pytest.mark.asyncio
    async def test_a_refusal_does_not_stop_the_pass(self):
        class _Refusing(_FakeTaskManager):
            def create_task(self, agent_id, **kwargs):
                if agent_id == "002":
                    raise WazuhError(2019)
                return super().create_task(agent_id=agent_id, **kwargs)

        poller = _Poller(
            _PagedIndexer([_hit("all", ALL_AR, sort=[T0, "all"])]),
            task_manager=_Refusing(),
            all_agents=("001", "002", "003"),
        )

        await poller.cycle()

        assert poller.task_manager.created == [("all", "001"), ("all", "003")]
        assert poller.bookmark.updates == [[T0, "all"]]

    @pytest.mark.asyncio
    async def test_a_response_left_half_way_counts_as_held_and_is_finished_next_cycle(self):
        class _FailingOnce(_FakeTaskManager):
            failed = False

            def create_task(self, agent_id, **kwargs):
                if agent_id == "002" and not self.failed:
                    self.failed = True
                    raise WazuhInternalError(2021)
                return super().create_task(agent_id=agent_id, **kwargs)

        poller = _Poller(
            _PagedIndexer([_hit("all", ALL_AR, sort=[T0, "all"])]),
            task_manager=_FailingOnce(),
            all_agents=("001", "002", "003"),
        )

        await poller.cycle()

        summary = _summary(poller.logger)
        assert (summary["tasks"], summary["dispatched"], summary["read"], summary["held"]) == (1, 0, 1, 1)
        assert poller.bookmark.updates == []
        assert poller.task._seen == {}

        poller.logger.reset_mock()
        await poller.cycle()

        summary = _summary(poller.logger)
        assert (summary["tasks"], summary["dispatched"], summary["read"], summary["held"]) == (3, 1, 1, 0)
        assert poller.bookmark.updates == [[T0, "all"]]

    @pytest.mark.asyncio
    @pytest.mark.parametrize("status,held", [(400, False), (413, False), (500, True), (503, True), (504, True)])
    async def test_a_request_shed_or_failed_holds_the_page_and_a_refused_one_does_not(self, status, held):
        error = WazuhError(2019)
        error.status_code = status
        poller = _Poller(
            _PagedIndexer([_hit("good", GOOD_AR, sort=[T0, "good"])]), task_manager=_FakeTaskManager(fail=error)
        )

        await poller.cycle()

        summary = _summary(poller.logger)
        if held:
            assert (summary["held"], summary["discarded"]) == (1, {})
            assert poller.bookmark.updates == []
            assert poller.task._seen == {}
        else:
            assert (summary["held"], summary["discarded"]) == (0, {"task_manager_refused": 1})
            assert poller.bookmark.updates == [[T0, "good"]]
            assert poller.task._seen == {"good": T0}

    @pytest.mark.asyncio
    async def test_the_agent_list_is_read_only_for_a_response_to_every_agent(self):
        poller = _Poller(_PagedIndexer([_hit("good", GOOD_AR, sort=[T0, "good"])]))

        await poller.cycle()
        poller.all_agents.assert_not_called()

        poller.indexer.hits = [
            _hit("all-1", ALL_AR, sort=[T0 + 1, "all-1"]),
            _hit("all-2", ALL_AR, sort=[T0 + 2, "all-2"]),
        ]
        await poller.cycle()

        poller.all_agents.assert_called_once()
        assert poller.task_manager.created[1:] == [
            ("all-1", "001"),
            ("all-1", "007"),
            ("all-2", "001"),
            ("all-2", "007"),
        ]

    @pytest.mark.asyncio
    @pytest.mark.parametrize("error", [WazuhError(2003), WazuhInternalError(2005)])
    async def test_an_agent_list_that_cannot_be_read_holds_the_page(self, error):
        hits = [_hit("all", ALL_AR, sort=[T0, "all"]), _hit("good", GOOD_AR, sort=[T0 + 1, "good"])]
        poller = _Poller(_PagedIndexer(hits))
        poller.all_agents.side_effect = error

        await poller.cycle()

        summary = _summary(poller.logger)
        assert (summary["tasks"], summary["held"], summary["discarded"]) == (0, 2, {})
        assert poller.bookmark.updates == []
        assert "The agent list could not be read." in str(poller.logger.warning.call_args)

        poller.all_agents.side_effect = None
        await poller.cycle()

        assert poller.task_manager.created == [("all", "001"), ("all", "007"), ("good", "007")]
        assert poller.bookmark.updates == [[T0 + 1, "good"]]

    @pytest.mark.asyncio
    async def test_an_empty_agent_list_discards_the_response(self):
        poller = _Poller(_PagedIndexer([_hit("all", ALL_AR, sort=[T0, "all"])]), all_agents=())

        await poller.cycle()

        assert _summary(poller.logger)["discarded"] == {"zero_targets": 1}
        assert poller.bookmark.updates == [[T0, "all"]]

    def test_the_cursor_is_not_written_backwards(self):
        bookmark = _MemoryBookmark(sort=[T0, "x"])
        bookmark.page_end_sort = [T0 - 1, "late"]
        builder = ActiveResponseBuilder(logger=MagicMock(), all_agents=[], bookmark_file=bookmark)

        with patch("wazuh.core.indexer.active_response.TaskManagerHTTPClient", _FakeTaskManager):
            builder.dispatch()

        assert bookmark.updates == []
