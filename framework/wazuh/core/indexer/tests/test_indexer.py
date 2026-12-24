# Copyright (C) Wazuh Inc.
# Created by Wazuh, Inc. <info@wazuh.com>.
# This program is free software; you can redistribute it and/or modify it under the terms of GPLv2

from unittest.mock import AsyncMock, MagicMock, patch, call
import json
import os
import ssl
from datetime import datetime, timedelta

import pytest

from wazuh.core.indexer.indexer import (
    Indexer,
    get_indexer_client,
    resolve_wazuh_path,
    _get_cached_indexer_config,
    _create_ssl_context,
    _IndexerCircuitBreaker,
)
from wazuh.core.exception import IndexerUnavailableError, WazuhIndexerError

# The frozen effective document test_configuration.py's test_get_manager_conf() checks
# against: schema defaults applied to a <indexer> with no <ssl> block at all. Reading
# indexer.ssl from here instead of hand-typing it keeps this test tied to whatever the
# config loader actually produces, so a shape change here fails visibly instead of
# silently matching a stale literal.
EFFECTIVE_CONFIG_FIXTURE = os.path.join(
    os.path.dirname(__file__), "..", "..", "tests", "data", "configuration", "wazuh-manager.effective.json"
)


def _load_effective_indexer_ssl():
    with open(EFFECTIVE_CONFIG_FIXTURE) as f:
        return json.load(f)["indexer"]["ssl"]


def test_resolve_wazuh_path_keeps_absolute_paths():
    path = "/tmp/indexer-ca.pem"

    assert resolve_wazuh_path(path) == path


def test_resolve_wazuh_path_uses_wazuh_path_for_relative_paths():
    with patch("wazuh.core.indexer.indexer.common.WAZUH_PATH", "/var/wazuh-manager"):
        assert (
            resolve_wazuh_path("etc/certs/indexer-ca.pem")
            == "/var/wazuh-manager/etc/certs/indexer-ca.pem"
        )


@pytest.mark.asyncio
async def test_get_indexer_client_resolves_relative_certificate_paths():
    client = AsyncMock()
    client.close = AsyncMock()
    keystore_client = MagicMock()
    keystore_client.__enter__.return_value.get.side_effect = [
        {"status": "ok", "value": "wazuh-manager"},
        {"status": "ok", "value": "wazuh-manager"},
    ]

    wazuh_config = {
        "indexer": {
            "hosts": ["https://localhost:9200"],
            "ssl": {
                "certificate_authorities": ["etc/certs/indexer-ca.pem"],
                "certificate": "etc/certs/indexer-connector.pem",
                "key": "etc/certs/indexer-connector-key.pem",
            },
        }
    }

    mock_ssl_context = MagicMock(spec=ssl.SSLContext)

    with patch("wazuh.core.indexer.indexer.common.WAZUH_PATH", "/var/wazuh-manager"), \
            patch(
                "wazuh.core.indexer.indexer._get_cached_indexer_config",
                new_callable=AsyncMock,
                return_value=wazuh_config,
            ), \
            patch(
                "wazuh.core.indexer.indexer.KeystoreClient",
                return_value=keystore_client,
            ), \
            patch(
                "wazuh.core.indexer.indexer._create_ssl_context",
                return_value=mock_ssl_context,
            ) as create_ssl_context, \
            patch(
                "wazuh.core.indexer.indexer.create_indexer",
                new_callable=AsyncMock,
                return_value=client,
            ) as create_indexer, \
            patch(
                "wazuh.core.indexer.indexer._IndexerCircuitBreaker.check",
                new_callable=AsyncMock,
            ):
        async with get_indexer_client():
            pass

    # Verify SSL context was created with resolved paths
    create_ssl_context.assert_called_once_with(
        "/var/wazuh-manager/etc/certs/indexer-connector.pem",
        "/var/wazuh-manager/etc/certs/indexer-connector-key.pem",
        ["/var/wazuh-manager/etc/certs/indexer-ca.pem"],
    )

    # Verify indexer was created with SSL context instead of cert paths
    create_indexer.assert_awaited_once_with(
        hosts=[{"host": "localhost", "port": 9200, "use_ssl": True}],
        user="wazuh-manager",
        password="wazuh-manager",
        ssl_context=mock_ssl_context,
    )
    client.close.assert_awaited_once()


async def _run_get_indexer_client(indexer_extra, hosts=("https://localhost:9200",), with_create_indexer=False):
    """Run get_indexer_client() with a given indexer config and return the
    _create_ssl_context mock, so callers can assert what it was called with (and the
    create_indexer mock too when with_create_indexer is set)."""
    client = AsyncMock()
    client.close = AsyncMock()
    keystore_client = MagicMock()
    keystore_client.__enter__.return_value.get.side_effect = [
        {"status": "ok", "value": "wazuh-manager"},
        {"status": "ok", "value": "wazuh-manager"},
    ]

    wazuh_config = {"indexer": {"hosts": list(hosts), **indexer_extra}}
    mock_ssl_context = MagicMock(spec=ssl.SSLContext)

    with patch("wazuh.core.indexer.indexer.common.WAZUH_PATH", "/var/wazuh-manager"), \
            patch(
                "wazuh.core.indexer.indexer._get_cached_indexer_config",
                new_callable=AsyncMock,
                return_value=wazuh_config,
            ), \
            patch(
                "wazuh.core.indexer.indexer.KeystoreClient",
                return_value=keystore_client,
            ), \
            patch(
                "wazuh.core.indexer.indexer._create_ssl_context",
                return_value=mock_ssl_context,
            ) as create_ssl_context, \
            patch(
                "wazuh.core.indexer.indexer.create_indexer",
                new_callable=AsyncMock,
                return_value=client,
            ) as create_indexer, \
            patch(
                "wazuh.core.indexer.indexer._IndexerCircuitBreaker.check",
                new_callable=AsyncMock,
            ):
        async with get_indexer_client():
            pass

    if with_create_indexer:
        return create_ssl_context, create_indexer
    return create_ssl_context


@pytest.mark.asyncio
@pytest.mark.parametrize("ssl_section", [
    {},
    {"certificate_authorities": ["etc/certs/indexer-ca.pem"]},
    # Invalid for TLS (certificate without key), irrelevant without it.
    {"certificate": "etc/certs/indexer-connector.pem"},
], ids=["no-ssl", "ca-only", "certificate-without-key"])
async def test_get_indexer_client_http_hosts_connect_without_tls(ssl_section):
    """An http:// host means plain HTTP, as for the C++ indexer connector: no TLS context is built
    and indexer.ssl is neither required nor validated."""
    create_ssl_context, create_indexer = await _run_get_indexer_client(
        {"ssl": ssl_section}, hosts=("http://wazuh.indexer:9200",), with_create_indexer=True
    )

    create_ssl_context.assert_not_called()
    create_indexer.assert_awaited_once_with(
        hosts=[{"host": "wazuh.indexer", "port": 9200, "use_ssl": False}],
        user="wazuh-manager",
        password="wazuh-manager",
        ssl_context=None,
    )


@pytest.mark.asyncio
async def test_get_indexer_client_https_hosts_use_tls():
    create_ssl_context, create_indexer = await _run_get_indexer_client(
        {}, hosts=("https://node1:9200", "HTTPS://node2:9201"), with_create_indexer=True
    )

    create_ssl_context.assert_called_once_with(None, None, [])
    kwargs = create_indexer.await_args.kwargs
    assert kwargs["ssl_context"] is create_ssl_context.return_value
    assert kwargs["hosts"] == [
        {"host": "node1", "port": 9200, "use_ssl": True},
        {"host": "node2", "port": 9201, "use_ssl": True},
    ]


@pytest.mark.asyncio
async def test_get_indexer_client_mixed_schemes_use_tls_per_host():
    """Each host uses TLS by its own scheme, as for the C++ indexer connector: one https:// host is
    enough to build the TLS context, and the http:// host stays plain HTTP."""
    create_ssl_context, create_indexer = await _run_get_indexer_client(
        {}, hosts=("https://node1:9200", "http://node2:9200"), with_create_indexer=True
    )

    create_ssl_context.assert_called_once_with(None, None, [])
    kwargs = create_indexer.await_args.kwargs
    assert kwargs["ssl_context"] is create_ssl_context.return_value
    assert kwargs["hosts"] == [
        {"host": "node1", "port": 9200, "use_ssl": True},
        {"host": "node2", "port": 9200, "use_ssl": False},
    ]


@pytest.mark.asyncio
@pytest.mark.parametrize("host, node", [
    ("https://proxy:9200/indexer", {"host": "proxy", "port": 9200, "use_ssl": True, "url_prefix": "/indexer"}),
    ("https://proxy:9200/indexer/", {"host": "proxy", "port": 9200, "use_ssl": True, "url_prefix": "/indexer/"}),
    ("http://proxy:9200", {"host": "proxy", "port": 9200, "use_ssl": False}),
    ("http://proxy:9200/", {"host": "proxy", "port": 9200, "use_ssl": False}),
], ids=["path", "path-trailing-slash", "no-path", "root-path"])
async def test_get_indexer_client_keeps_the_host_path(host, node):
    """The path of a host URL is the base of every request to it, as for the C++ indexer connector."""
    _, create_indexer = await _run_get_indexer_client({}, hosts=(host,), with_create_indexer=True)

    assert create_indexer.await_args.kwargs["hosts"] == [node]


@pytest.mark.asyncio
@pytest.mark.parametrize("host, node", [
    ("https://indexer.example.com", {"host": "indexer.example.com", "port": 443, "use_ssl": True}),
    ("http://indexer.example.com", {"host": "indexer.example.com", "port": 80, "use_ssl": False}),
    ("https://gateway.example.com/indexer",
     {"host": "gateway.example.com", "port": 443, "use_ssl": True, "url_prefix": "/indexer"}),
    ("http://indexer.example.com:9200", {"host": "indexer.example.com", "port": 9200, "use_ssl": False}),
    ("http://indexer.example.com:0", {"host": "indexer.example.com", "port": 0, "use_ssl": False}),
], ids=["https", "http", "https-path", "explicit-port", "port-zero"])
async def test_get_indexer_client_host_without_port_uses_the_scheme_port(host, node):
    """A host without a port uses its scheme's port, as for the C++ indexer connector, not 9200."""
    _, create_indexer = await _run_get_indexer_client({}, hosts=(host,), with_create_indexer=True)

    assert create_indexer.await_args.kwargs["hosts"] == [node]


def test_indexer_passes_each_node_to_the_client():
    """Each node keeps its own TLS switch and path prefix; the TLS context is shared by all of them."""
    nodes = [
        {"host": "node1", "port": 9200, "use_ssl": True, "url_prefix": "/indexer"},
        {"host": "node2", "port": 9200, "use_ssl": False},
    ]
    ssl_context = MagicMock(spec=ssl.SSLContext)

    with patch("wazuh.core.indexer.indexer.AsyncOpenSearch") as async_opensearch:
        Indexer(hosts=nodes, user="wazuh-manager", password="wazuh-manager", ssl_context=ssl_context)

    async_opensearch.assert_called_once_with(
        hosts=nodes,
        http_compress=True,
        use_ssl=True,
        timeout=30,
        http_auth=("wazuh-manager", "wazuh-manager"),
        ssl_context=ssl_context,
    )


def test_indexer_http_nodes_need_no_ssl_context():
    with patch("wazuh.core.indexer.indexer.AsyncOpenSearch") as async_opensearch:
        Indexer(hosts=[{"host": "node1", "port": 9200, "use_ssl": False}],
                user="wazuh-manager", password="wazuh-manager")

    assert "ssl_context" not in async_opensearch.call_args.kwargs


def test_indexer_requires_ssl_context_for_a_tls_node():
    nodes = [{"host": "node1", "port": 9200, "use_ssl": True}, {"host": "node2", "port": 9200, "use_ssl": False}]

    with patch("wazuh.core.indexer.indexer.AsyncOpenSearch"), pytest.raises(WazuhIndexerError) as error:
        Indexer(hosts=nodes, user="wazuh-manager", password="wazuh-manager")

    assert "SSL context required" in error.value.remediation


def test_indexer_node_without_use_ssl_uses_tls():
    """A node that does not set "use_ssl" uses TLS, so it needs the TLS context."""
    with patch("wazuh.core.indexer.indexer.AsyncOpenSearch"), pytest.raises(WazuhIndexerError) as error:
        Indexer(hosts=[{"host": "node1", "port": 9200}], user="wazuh-manager", password="wazuh-manager")

    assert "SSL context required" in error.value.remediation


@pytest.mark.parametrize("node, scheme", [
    ({"host": "node1", "port": 9200}, "https"),
    ({"host": "node1", "port": 9200, "use_ssl": True}, "https"),
    ({"host": "node1", "port": 9200, "use_ssl": False}, "http"),
], ids=["absent", "true", "false"])
def test_indexer_node_connection_scheme(node, scheme):
    """The connection opensearch-py builds for each node follows its "use_ssl", TLS when absent."""
    indexer = Indexer(hosts=[node], user="wazuh-manager", password="wazuh-manager",
                      ssl_context=ssl.create_default_context())

    connection = indexer._client.transport.connection_class(
        **{**indexer._client.transport.kwargs, **node}
    )
    assert connection.host == f"{scheme}://node1:9200"


@pytest.mark.parametrize("url_prefix", ["/indexer", "/indexer/"], ids=["path", "path-trailing-slash"])
def test_indexer_node_connection_url_prefix(url_prefix):
    """opensearch-py requests every path under the node's "url_prefix", without its trailing slash."""
    node = {"host": "node1", "port": 9200, "use_ssl": True, "url_prefix": url_prefix}
    indexer = Indexer(hosts=[node], user="wazuh-manager", password="wazuh-manager",
                      ssl_context=ssl.create_default_context())

    connection = indexer._client.transport.connection_class(
        **{**indexer._client.transport.kwargs, **node}
    )
    assert connection.url_prefix == "/indexer"


@pytest.mark.asyncio
async def test_get_indexer_client_refuses_an_unknown_scheme():
    with pytest.raises(IndexerUnavailableError, match="Unsupported indexer host scheme: ftp"):
        await _run_get_indexer_client({}, hosts=("ftp://node1:9200",))


@pytest.mark.asyncio
async def test_get_indexer_client_without_ssl_section_has_no_client_cert():
    create_ssl_context = await _run_get_indexer_client({})

    create_ssl_context.assert_called_once_with(None, None, [])


@pytest.mark.asyncio
async def test_get_indexer_client_with_empty_ssl_section_has_no_client_cert():
    create_ssl_context = await _run_get_indexer_client({"ssl": {}})

    create_ssl_context.assert_called_once_with(None, None, [])


@pytest.mark.asyncio
async def test_get_indexer_client_with_schema_default_ssl_has_no_client_cert():
    """Same as the empty-<ssl> case above, but sourced from the frozen effective-config
    fixture instead of a hand-typed literal (see EFFECTIVE_CONFIG_FIXTURE)."""
    create_ssl_context = await _run_get_indexer_client({"ssl": _load_effective_indexer_ssl()})

    create_ssl_context.assert_called_once_with(None, None, [])


@pytest.mark.asyncio
async def test_get_indexer_client_with_only_certificate_authorities_has_no_client_cert():
    create_ssl_context = await _run_get_indexer_client(
        {"ssl": {"certificate_authorities": ["etc/certs/indexer-ca.pem"]}}
    )

    create_ssl_context.assert_called_once_with(
        None, None, ["/var/wazuh-manager/etc/certs/indexer-ca.pem"]
    )


@pytest.mark.asyncio
async def test_get_indexer_client_resolves_every_configured_certificate_authority():
    create_ssl_context = await _run_get_indexer_client(
        {
            "ssl": {
                "certificate_authorities": [
                    "etc/certs/old-ca.pem",
                    "etc/certs/new-ca.pem",
                ]
            }
        }
    )

    create_ssl_context.assert_called_once_with(
        None,
        None,
        [
            "/var/wazuh-manager/etc/certs/old-ca.pem",
            "/var/wazuh-manager/etc/certs/new-ca.pem",
        ],
    )


@pytest.mark.asyncio
async def test_get_indexer_client_raises_when_certificate_set_without_key():
    with pytest.raises(IndexerUnavailableError, match="must be set together"):
        await _run_get_indexer_client(
            {"ssl": {"certificate": "etc/certs/indexer-connector.pem"}}
        )


@pytest.mark.asyncio
async def test_get_indexer_client_raises_on_a_lone_empty_certificate_authority():
    """A single blank <ca></ca> entry can never resolve to a usable file, so it is
    rejected instead of silently treated as "no CA configured" (that case is an empty
    list, not a list holding one empty string)."""
    with pytest.raises(IndexerUnavailableError, match="must not contain empty entries"):
        await _run_get_indexer_client({"ssl": {"certificate_authorities": [""]}})


@pytest.mark.asyncio
async def test_get_indexer_client_raises_on_a_mixed_empty_certificate_authority():
    """Same as above, but mixed in with an otherwise valid CA -- the valid entry must
    not mask the blank one."""
    with pytest.raises(IndexerUnavailableError, match="must not contain empty entries"):
        await _run_get_indexer_client(
            {"ssl": {"certificate_authorities": ["etc/certs/indexer-ca.pem", ""]}}
        )


@pytest.mark.asyncio
async def test_get_indexer_client_wraps_ssl_context_errors():
    """A bad certificate path must not escape as a raw FileNotFoundError -- it should be
    wrapped in IndexerUnavailableError so the log names the actual problem instead of the
    generic "Indexer is not configured or unavailable" manage_indexer_tasks() falls back to."""
    import wazuh.core.indexer.indexer as indexer_module

    indexer_module._ssl_context_cache = None
    indexer_module._ssl_context_cache_key = None

    client = AsyncMock()
    keystore_client = MagicMock()
    keystore_client.__enter__.return_value.get.side_effect = [
        {"status": "ok", "value": "wazuh-manager"},
        {"status": "ok", "value": "wazuh-manager"},
    ]

    wazuh_config = {
        "indexer": {
            "hosts": ["https://localhost:9200"],
            "ssl": {
                "certificate": "/nonexistent/typo.pem",
                "key": "/nonexistent/typo-key.pem",
            },
        }
    }

    with patch(
                "wazuh.core.indexer.indexer._get_cached_indexer_config",
                new_callable=AsyncMock,
                return_value=wazuh_config,
            ), \
            patch(
                "wazuh.core.indexer.indexer.KeystoreClient",
                return_value=keystore_client,
            ), \
            patch(
                "wazuh.core.indexer.indexer.create_indexer",
                new_callable=AsyncMock,
                return_value=client,
            ), \
            patch(
                "wazuh.core.indexer.indexer._IndexerCircuitBreaker.check",
                new_callable=AsyncMock,
            ):
        with pytest.raises(IndexerUnavailableError, match="Failed to build SSL context"):
            async with get_indexer_client():
                pass


@pytest.mark.asyncio
async def test_get_cached_indexer_config_caches_result():
    """Test that config is cached and not re-read on subsequent calls."""
    config = {"indexer": {"hosts": ["localhost:9200"]}}

    with patch("wazuh.core.indexer.indexer.get_manager_conf", return_value=config) as mock_get_conf, \
         patch("wazuh.core.indexer.indexer.os.path.getmtime", return_value=123456.0):
        # First call - should read config
        result1 = await _get_cached_indexer_config()
        assert result1 == config
        assert mock_get_conf.call_count == 1

        # Second call - should use cache
        result2 = await _get_cached_indexer_config()
        assert result2 == config
        assert mock_get_conf.call_count == 1  # Still only called once


@pytest.mark.asyncio
async def test_get_cached_indexer_config_invalidates_on_file_change():
    """Test that cache is invalidated when config file mtime changes."""
    import wazuh.core.indexer.indexer as indexer_module

    # Clear cache first
    indexer_module._config_cache = None
    indexer_module._config_mtime = None

    config1 = {"indexer": {"hosts": ["localhost:9200"]}}
    config2 = {"indexer": {"hosts": ["localhost:9201"]}}

    with patch("wazuh.core.indexer.indexer.get_manager_conf", side_effect=[config1, config2]) as mock_get_conf, \
         patch("wazuh.core.indexer.indexer.os.path.getmtime", side_effect=[123456.0, 789012.0]):
        # First call
        result1 = await _get_cached_indexer_config()
        assert result1 == config1

        # Second call with different mtime - should re-read
        result2 = await _get_cached_indexer_config()
        assert result2 == config2
        assert mock_get_conf.call_count == 2


def test_create_ssl_context_caching():
    """Test that SSL context is cached with double-checked locking."""
    import wazuh.core.indexer.indexer as indexer_module

    cert = "/path/cert.pem"
    key = "/path/key.pem"
    ca = ["/path/ca.pem"]

    # Clear the cache first
    indexer_module._ssl_context_cache = None
    indexer_module._ssl_context_cache_key = None

    with patch("wazuh.core.indexer.indexer.ssl.create_default_context") as mock_create:
        mock_context = MagicMock(spec=ssl.SSLContext)
        mock_create.return_value = mock_context

        # First call
        result1 = _create_ssl_context(cert, key, ca)
        assert mock_create.call_count == 1

        # Second call with same params - should use cache
        result2 = _create_ssl_context(cert, key, ca)
        assert result1 is result2
        assert mock_create.call_count == 1  # Still only called once

        # Clear cache and try different params - should create new context
        indexer_module._ssl_context_cache = None
        indexer_module._ssl_context_cache_key = None
        result3 = _create_ssl_context("/other/cert.pem", key, ca)
        assert mock_create.call_count == 2


def test_create_ssl_context_trusts_every_configured_certificate_authority():
    """Every CA in the list must end up trusted, not just the first one."""
    import wazuh.core.indexer.indexer as indexer_module

    indexer_module._ssl_context_cache = None
    indexer_module._ssl_context_cache_key = None

    with patch("wazuh.core.indexer.indexer.ssl.create_default_context") as mock_create:
        mock_context = MagicMock(spec=ssl.SSLContext)
        mock_create.return_value = mock_context

        _create_ssl_context(None, None, ["/path/old-ca.pem", "/path/new-ca.pem"])

        # The first CA is loaded exclusively (no system trust store fallback)...
        mock_create.assert_called_once_with(
            purpose=ssl.Purpose.SERVER_AUTH, cafile="/path/old-ca.pem"
        )
        # ...and every additional CA is trusted on top of it.
        mock_context.load_verify_locations.assert_called_once_with(cafile="/path/new-ca.pem")


@pytest.mark.asyncio
async def test_circuit_breaker_allows_connection_when_closed():
    """Test that circuit breaker allows connections when closed."""
    # Reset circuit breaker
    _IndexerCircuitBreaker._open_until = None

    # Should not raise
    await _IndexerCircuitBreaker.check()


@pytest.mark.asyncio
async def test_circuit_breaker_blocks_connection_when_open():
    """Test that circuit breaker blocks connections when open."""
    # Open the circuit breaker
    await _IndexerCircuitBreaker.record_failure()

    # Should raise IndexerUnavailableError
    with pytest.raises(IndexerUnavailableError, match="Circuit breaker open"):
        await _IndexerCircuitBreaker.check()

    # Reset for other tests
    _IndexerCircuitBreaker._open_until = None


@pytest.mark.asyncio
async def test_circuit_breaker_closes_on_success():
    """Test that circuit breaker closes after successful connection."""
    # Open the circuit breaker
    await _IndexerCircuitBreaker.record_failure()
    assert _IndexerCircuitBreaker._open_until is not None

    # Record success
    await _IndexerCircuitBreaker.record_success()
    assert _IndexerCircuitBreaker._open_until is None

    # Should now allow connections
    await _IndexerCircuitBreaker.check()


@pytest.mark.asyncio
async def test_circuit_breaker_reopens_after_timeout():
    """Test that circuit breaker allows retry after timeout period."""
    # Open the circuit breaker with past timestamp
    past_time = datetime.now() - timedelta(seconds=10)
    _IndexerCircuitBreaker._open_until = past_time

    # Should allow connection (timeout expired)
    await _IndexerCircuitBreaker.check()

    # Reset
    _IndexerCircuitBreaker._open_until = None


@pytest.mark.asyncio
async def test_get_indexer_client_raises_when_circuit_breaker_open():
    """Test that get_indexer_client respects circuit breaker."""
    # Open circuit breaker
    await _IndexerCircuitBreaker.record_failure()

    try:
        with pytest.raises(IndexerUnavailableError, match="Circuit breaker open"):
            async with get_indexer_client():
                pass
    finally:
        # Reset for other tests
        _IndexerCircuitBreaker._open_until = None


@pytest.mark.asyncio
async def test_circuit_breaker_closes_when_the_configuration_changes():
    """A wazuh-manager.conf change may have fixed the failure: the next attempt is let through."""
    with patch("wazuh.core.indexer.indexer.os.path.getmtime", return_value=100.0):
        await _IndexerCircuitBreaker.record_failure()
        with pytest.raises(IndexerUnavailableError, match="Circuit breaker open"):
            await _IndexerCircuitBreaker.check()

    with patch("wazuh.core.indexer.indexer.os.path.getmtime", return_value=200.0):
        await _IndexerCircuitBreaker.check()

    assert _IndexerCircuitBreaker._open_until is None


@pytest.mark.asyncio
@pytest.mark.parametrize("indexer_extra, hosts", [
    ({"ssl": {"certificate": "etc/certs/indexer-connector.pem"}}, ("https://localhost:9200",)),
    ({}, ("ftp://node1:9200",)),
    ({}, ()),
], ids=["certificate-without-key", "unknown-scheme", "no-hosts"])
async def test_get_indexer_client_reports_unusable_configuration_as_configuration_error(indexer_extra, hosts):
    """Failures that retrying cannot fix are IndexerConfigurationError, so clusterd reports them once instead
    of backing off as for an outage. It stays an IndexerUnavailableError for every existing handler."""
    from wazuh.core.exception import IndexerConfigurationError

    with pytest.raises(IndexerConfigurationError) as error:
        await _run_get_indexer_client(indexer_extra, hosts=hosts)

    assert isinstance(error.value, IndexerUnavailableError)


@pytest.mark.asyncio
async def test_get_indexer_client_missing_keystore_entry_is_a_configuration_error():
    from wazuh.core.exception import IndexerConfigurationError

    keystore_client = MagicMock()
    keystore_client.__enter__.return_value.get.side_effect = KeyError("indexer/username")
    with patch("wazuh.core.indexer.indexer._get_cached_indexer_config", new_callable=AsyncMock,
               return_value={"indexer": {"hosts": ["https://localhost:9200"]}}), \
            patch("wazuh.core.indexer.indexer.KeystoreClient", return_value=keystore_client), \
            patch("wazuh.core.indexer.indexer._IndexerCircuitBreaker.check", new_callable=AsyncMock):
        with pytest.raises(IndexerConfigurationError, match="Missing credential entry"):
            async with get_indexer_client():
                pass


@pytest.mark.asyncio
async def test_get_indexer_client_unreachable_keystore_is_not_a_configuration_error():
    """The keystore daemon being down is transient: it keeps the outage backoff."""
    from wazuh.core.exception import IndexerConfigurationError

    keystore_client = MagicMock()
    keystore_client.__enter__.return_value.get.side_effect = ConnectionRefusedError("keystore.sock")
    with patch("wazuh.core.indexer.indexer._get_cached_indexer_config", new_callable=AsyncMock,
               return_value={"indexer": {"hosts": ["https://localhost:9200"]}}), \
            patch("wazuh.core.indexer.indexer.KeystoreClient", return_value=keystore_client), \
            patch("wazuh.core.indexer.indexer._IndexerCircuitBreaker.check", new_callable=AsyncMock):
        with pytest.raises(IndexerUnavailableError, match="Keystore operation failed") as error:
            async with get_indexer_client():
                pass

    assert not isinstance(error.value, IndexerConfigurationError)


@pytest.mark.asyncio
@pytest.mark.parametrize("responses, key, detail", [
    ([{"status": "error", "message": "Timed out waiting for the keystore lock"},
      {"status": "ok", "value": "wazuh-manager"}], "username", "Timed out waiting for the keystore lock"),
    ([{"status": "ok", "value": "wazuh-manager"},
      {"status": "error", "message": "Timed out waiting for the keystore lock"}], "password",
     "Timed out waiting for the keystore lock"),
    ([{"status": "error"}, {"status": "ok", "value": "wazuh-manager"}], "username", "unexpected response"),
    ([{"value": "wazuh-manager"}, {"status": "ok", "value": "wazuh-manager"}], "username", "unexpected response"),
    ([None, {"status": "ok", "value": "wazuh-manager"}], "username", "unexpected response"),
], ids=["username-lock-timeout", "password-lock-timeout", "error-without-message", "no-status", "no-response"])
async def test_get_indexer_client_keystore_error_answer_is_reported_as_keystore_failure(responses, key, detail):
    """A keystore error answer means the value could not be read, not that it is empty: it must name the
    keystore failure (and stay transient) instead of turning into "Empty or missing username"."""
    from wazuh.core.exception import IndexerConfigurationError

    keystore_client = MagicMock()
    keystore_client.__enter__.return_value.get.side_effect = responses
    with patch("wazuh.core.indexer.indexer._get_cached_indexer_config", new_callable=AsyncMock,
               return_value={"indexer": {"hosts": ["https://localhost:9200"]}}), \
            patch("wazuh.core.indexer.indexer.KeystoreClient", return_value=keystore_client), \
            patch("wazuh.core.indexer.indexer._IndexerCircuitBreaker.check", new_callable=AsyncMock):
        with pytest.raises(IndexerUnavailableError) as error:
            async with get_indexer_client():
                pass

    assert error.value.code == 2201
    assert f"Keystore could not read indexer/{key}: {detail}" in str(error.value)
    assert "Empty or missing" not in str(error.value)
    assert not isinstance(error.value, IndexerConfigurationError)


@pytest.mark.asyncio
@pytest.mark.parametrize("responses, key", [
    ([{"status": "ok", "value": ""}, {"status": "ok", "value": "wazuh-manager"}], "username"),
    ([{"status": "ok", "value": "wazuh-manager"}, {"status": "ok", "value": ""}], "password"),
], ids=["empty-username", "empty-password"])
async def test_get_indexer_client_empty_keystore_value_is_a_configuration_error(responses, key):
    """A successful read of an empty value is the unset credential: retrying cannot fix it."""
    from wazuh.core.exception import IndexerConfigurationError

    keystore_client = MagicMock()
    keystore_client.__enter__.return_value.get.side_effect = responses
    with patch("wazuh.core.indexer.indexer._get_cached_indexer_config", new_callable=AsyncMock,
               return_value={"indexer": {"hosts": ["https://localhost:9200"]}}), \
            patch("wazuh.core.indexer.indexer.KeystoreClient", return_value=keystore_client), \
            patch("wazuh.core.indexer.indexer._IndexerCircuitBreaker.check", new_callable=AsyncMock):
        with pytest.raises(IndexerConfigurationError, match=f"Empty or missing {key} in keystore"):
            async with get_indexer_client():
                pass
