import asyncio
import errno
import os
from pathlib import PosixPath
from unittest.mock import AsyncMock, patch

from asyncinotify import Mask
import pytest

from api.constants import SECURITY_PATH
from api.signals import (
    cancel_signal_handler,
    clean_auth_keys_cache,
    clean_general_request_stats,
    lifespan_handler,
)

# Tests


@pytest.mark.asyncio
async def test_cancel_signal_handler_catch_cancelled_error_and_dont_rise():
    coroutine_mock = AsyncMock(side_effect=asyncio.CancelledError)
    await cancel_signal_handler(coroutine_mock)()

    coroutine_mock.assert_awaited_once()


@patch('api.signals.clean_general_request_stats')
@patch('api.signals.clean_auth_keys_cache')
@pytest.mark.asyncio
async def test_register_background_tasks(clean_auth_keys_cache_mock, clean_general_request_stats_mock):
    class AwaitableMock(AsyncMock):
        def __await__(self):
            self.await_count += 1
            return iter([])

    with patch('api.signals.asyncio') as create_task_mock:
        create_task_mock.create_task.return_value = AwaitableMock(spec=asyncio.Task)
        create_task_mock.create_task.return_value.cancel = AsyncMock()

        async with lifespan_handler(None):
            assert create_task_mock.create_task.call_count == 2

        assert create_task_mock.create_task.return_value.cancel.call_count == 2


@pytest.mark.asyncio
@pytest.mark.parametrize('listening_hosts, expected', [
    (None, "Listening on ['0.0.0.0', '192.0.2.1']:55000."),
    (['0.0.0.0'], "Listening on ['0.0.0.0']:55000."),
])
async def test_lifespan_handler_logs_the_bound_addresses(listening_hosts, expected):
    """The startup line lists the addresses that were bound, and the configured ones only when
       nothing recorded them."""
    api_conf = {'host': ['0.0.0.0', '192.0.2.1'], 'port': 55000}
    with patch('api.signals.clean_auth_keys_cache', new=AsyncMock()), \
            patch('api.signals.clean_general_request_stats', new=AsyncMock()), \
            patch('api.signals.configuration.api_conf', new=api_conf), \
            patch('api.signals.listening_hosts', new=listening_hosts), \
            patch('api.signals.logger') as logger_mock:
        async with lifespan_handler(None):
            logger_mock.info.assert_called_once_with(expected)
            # Let the background tasks run before they are cancelled
            await asyncio.sleep(0)


@pytest.mark.asyncio
@pytest.mark.parametrize('error, hint', [
    (OSError(errno.EMFILE, 'Too many open files'), True),
    (OSError(errno.ENOSPC, 'No space left on device'), True),
    (OSError(errno.ENOENT, 'No such file or directory'), False),
])
@pytest.mark.parametrize('fails_at', ['instance', 'watch'])
async def test_clean_auth_keys_cache_continues_without_inotify(fails_at, error, hint):
    """A host that cannot give an inotify instance or watch gets one warning naming the cause, and
       the task ends without raising."""
    with patch('api.signals.Inotify') as inotify_mock, patch('api.signals.logger') as logger_mock:
        if fails_at == 'instance':
            inotify_mock.side_effect = error
        else:
            inotify_mock.return_value.__enter__.return_value.add_watch.side_effect = error

        await clean_auth_keys_cache()

    logger_mock.warning.assert_called_once()
    message = logger_mock.warning.call_args.args[0]
    assert message.startswith(f"Could not watch '{SECURITY_PATH}' for changes of the JWT key pair: {error}")
    assert ('fs.inotify.max_user_instances' in message) is hint
    assert message.endswith('a changed key pair is still detected when it is used.')


@pytest.mark.asyncio
@patch('api.signals.cleanup_login_attempt_stats', new_callable=AsyncMock)
@patch('api.signals.cleanup_general_request_stats', new_callable=AsyncMock)
async def test_clean_general_request_stats(cleanup_mock, cleanup_login_mock):
    """Test that `clean_general_request_stats` sleeps then sweeps both the rate limiter and the
       login-attempt stats on each iteration, and stops cleanly (via `cancel_signal_handler`) once
       cancelled."""
    with patch('api.signals.asyncio.sleep', new_callable=AsyncMock) as sleep_mock:
        sleep_mock.side_effect = [None, asyncio.CancelledError]

        await clean_general_request_stats()

        assert sleep_mock.await_count == 2
        cleanup_mock.assert_awaited_once()
        cleanup_login_mock.assert_awaited_once()


@pytest.mark.asyncio
@patch('api.signals._private_key_path', new='/path/to/private.key')
@patch('api.signals._public_key_path', new='/path/to/public.key')
@patch('api.signals.generate_keypair.cache_clear')
@pytest.mark.parametrize(
    'filename',
    ['/path/to/private.key', '/path/to/public.key', 'other_file.txt']
)
async def test_clean_auth_keys_cache(mock_generate_keypair_cache, filename):
    with patch('api.signals.Inotify') as inotify_mock:
        inotify_instance = inotify_mock.return_value.__enter__.return_value
        event_mock = AsyncMock()
        event_mock.path = PosixPath(filename)
        inotify_instance.__aiter__.return_value = [event_mock]

        task = asyncio.create_task(
            clean_auth_keys_cache()
        )
        await asyncio.sleep(1)

        task.cancel()

        inotify_instance.add_watch.assert_called_with(
            SECURITY_PATH, Mask.MODIFY | Mask.CREATE
        )
        if filename in {'/path/to/private.key', '/path/to/public.key'}:
            mock_generate_keypair_cache.assert_called_once()
        else:
            mock_generate_keypair_cache.assert_not_called()
