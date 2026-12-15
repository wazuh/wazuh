# Copyright (C) Wazuh Inc.
# Created by Wazuh, Inc. <info@wazuh.com>.
# This program is free software; you can redistribute it and/or modify it under the terms of GPLv2

import calendar
import glob
import gzip
import logging
import os
import re
import tempfile
import time
from datetime import date
from os.path import join, exists
from random import randint
from unittest.mock import patch, PropertyMock

import pytest

with patch('wazuh.core.common.wazuh_uid'):
    with patch('wazuh.core.common.wazuh_gid'):
        from wazuh.core import wlogging


def test_timebasedfilerotatinghandler_dorollover():
    """Test if method doRollover of TimeBasedFileRotatingHandler works properly."""
    with tempfile.TemporaryDirectory() as tmp_dir:
        test_str = 'test string'
        log_file = join(tmp_dir, 'test.log')
        with open(log_file, 'w') as f:
            f.write(test_str)

        fh = wlogging.TimeBasedFileRotatingHandler(filename=log_file)
        fh.doRollover()
        today = date.today()
        backup_file = join(tmp_dir, 'test', str(today.year),
                           today.strftime("%b"),
                           f"test.log-{today.day:02d}.gz")

        with gzip.open(backup_file, 'r') as backup:
            assert backup.read().decode() == test_str


@pytest.mark.parametrize('rotated_file', ['test.log.2021-08-03', 'test.log.2019-07-04'])
@patch('wazuh.core.utils.mkdir_with_mode')
def test_timebasedfilerotatinghandler_compute_log_directory(mock_mkdir, rotated_file):
    """Test if method compute_log_directory of TimeBasedFileRotatingHandler works properly.

    Parameters
    ----------
    rotated_file : str
        Test log file used to compute the directory.
    """
    with tempfile.TemporaryDirectory() as tmp_dir:
        log_file = join(tmp_dir, 'test.log')
        with open(log_file, 'w') as _:
            pass

        fh = wlogging.TimeBasedFileRotatingHandler(filename=log_file)
        year, month, day = rotated_file.split('-')
        year = year.split('.')[2]
        month = calendar.month_abbr[int(month)]
        log_path = join(tmp_dir, 'test', year, month)
        expected_name = join(log_path, f"test.log-{int(day):02d}.gz")
        computed_name = fh.compute_log_directory(rotated_file)

        assert expected_name == computed_name
        mock_mkdir.assert_called_with(log_path, 0o750)


def test_sizebasedfilerotatinghandler_dorollover():
    """Test if method doRollover of SizeBasedFileRotatingHandler works properly."""
    with tempfile.TemporaryDirectory() as tmp_dir:
        test_str = 'test string'
        log_file = join(tmp_dir, 'test.log')

        fh = wlogging.SizeBasedFileRotatingHandler(filename=log_file, maxBytes=1, backupCount=1)

        with open(log_file, 'w') as f:
            f.write(test_str)

        fh.doRollover()
        today = date.today()
        backup_file = join(tmp_dir, 'test', str(today.year),
                           today.strftime("%b"),
                           f"test.log-{today.day:02d}_1.gz")

        with gzip.open(backup_file, 'r') as backup:
            assert backup.read().decode() == test_str


@patch('wazuh.core.utils.mkdir_with_mode')
def test_sizebasedfilerotatinghandler_compute_log_directory(mock_mkdir):
    """Test if method compute_log_directory of SizeBasedFileRotatingHandler works properly."""
    previous_rotated_logs = randint(2, 15)

    def _mock_exists(path):
        path_regex = re.match(r".+_(\d+)\.gz", path)
        if path_regex is None:
            return exists(path)
        else:
            return False if int(path_regex.group(1)) > previous_rotated_logs else True

    with tempfile.TemporaryDirectory() as tmp_dir:
        log_file = join(tmp_dir, 'test.log')
        with open(log_file, 'w') as _:
            pass

        fh = wlogging.SizeBasedFileRotatingHandler(filename=log_file, maxBytes=1, backupCount=1)
        today = date.today()
        year, month, day = today.year, today.month, today.day
        month = calendar.month_abbr[int(month)]

        log_path = join(tmp_dir, 'test', str(year), month)

        # Expect the first rotated log
        expected_name = join(log_path, f"test.log-{int(day):02d}_1.gz")
        computed_name = fh.compute_log_directory()

        assert expected_name == computed_name
        mock_mkdir.assert_called_with(log_path, 0o750)

        # Expect the 4th rotated log
        with patch("wazuh.core.wlogging.os.path.exists", new=_mock_exists):
            expected_name = join(log_path, f"test.log-{int(day):02d}_{previous_rotated_logs + 1}.gz")
            computed_name = fh.compute_log_directory()

            assert expected_name == computed_name
            mock_mkdir.assert_called_with(log_path, 0o750)


@pytest.mark.parametrize('max_size', [0, 500])
@patch('logging.addLevelName')
@patch('logging.Logger.addHandler')
@patch('wazuh.core.wlogging.SizeBasedFileRotatingHandler')
@patch('wazuh.core.wlogging.TimeBasedFileRotatingHandler')
def test_wazuh_logger_setup_logger(mock_time_handler, mock_size_handler, mock_add_handler, mock_add_level_name,
                                   max_size):
    """Test if method setup_logger of WazuhLogger setups the logger attribute properly.

    Parameters
    ----------
    max_size : int
        `max_size` input value.
    """
    tmp_dir = tempfile.TemporaryDirectory()
    # To bypass the checking of the existence of a valid Wazuh install
    # Check time handler
    with patch('os.path.join', return_value=tmp_dir.name):
        w_logger = wlogging.WazuhLogger(foreground_mode=True, log_path=tmp_dir.name,
                                        tag='%(test)s %(test)s: %(test)s',
                                        debug_level=[0, 'test'], max_size=max_size)
    w_logger.setup_logger()
    if max_size == 0:
        mock_time_handler.assert_called_once_with(filename=tmp_dir.name, when='midnight')
        assert not mock_size_handler.called, "Size handler should not be called when using time based rotation"
    else:
        mock_size_handler.assert_called_with(filename=tmp_dir.name, maxBytes=max_size, backupCount=1)
        assert not mock_time_handler.called, "Time handler should not be called when using size based rotation"

    mock_add_handler.assert_called()
    mock_add_level_name.assert_called()


@patch.object(wlogging.WazuhLogger, 'log_path', create=True, new_callable=PropertyMock)
@patch.object(wlogging.WazuhLogger, 'tag', create=True, new_callable=PropertyMock)
@patch.object(wlogging.WazuhLogger, 'logger', create=True, new_callable=PropertyMock)
@patch.object(wlogging.WazuhLogger, 'foreground_mode', create=True, new_callable=PropertyMock)
@patch.object(wlogging.WazuhLogger, 'debug_level', create=True, new_callable=PropertyMock)
@patch.object(wlogging.WazuhLogger, 'logger_name', create=True, new_callable=PropertyMock)
@patch.object(wlogging.WazuhLogger, 'custom_formatter', create=True, new_callable=PropertyMock)
@patch.object(wlogging.WazuhLogger, 'max_size', create=True, new_callable=PropertyMock)
@patch('logging.Formatter')
def test_wazuh_logger__init__(mock_lformatter, mock_max_size, mock_formatter, mock_logger_name, mock_debug_level,
                              mock_foreground_mode, mock_logger, mock_tag, mock_log_path):
    """Test if WazuhLogger __init__ method initialize all attributes properly."""
    # To bypass the checking of the existence of a valid Wazuh install
    with patch('os.path.join'):
        wlogging.WazuhLogger(foreground_mode=mock_foreground_mode, log_path=mock_log_path, tag=mock_tag,
                             debug_level=mock_debug_level, logger_name=mock_logger_name,
                             custom_formatter=mock_formatter, max_size=mock_max_size)
    for x in [mock_formatter, mock_logger_name, mock_debug_level, mock_foreground_mode,
              mock_logger, mock_log_path]:
        x.assert_called()


@pytest.mark.parametrize('attribute, expected_exception, expected_value', [
    ('level', None, 0),
    ('foreground_mode', None, True),
    ('doesnt_exists', AttributeError, None)
])
@patch('wazuh.core.wlogging.SizeBasedFileRotatingHandler')
@patch('wazuh.core.wlogging.TimeBasedFileRotatingHandler')
def test_wazuh_logger_getattr(mock_time_handler, mock_size_handler, attribute, expected_exception, expected_value):
    """Test if WazuhLogger __getattr__ method works properly."""
    tmp_dir = tempfile.TemporaryDirectory()
    # To bypass the checking of the existence of a valid Wazuh install
    with patch('os.path.join'):
        w_logger = wlogging.WazuhLogger(foreground_mode=True, log_path=tmp_dir.name, tag='%(test)s %(test)s: %(test)s',
                                        debug_level=[0, 'test'], logger_name='test')
    w_logger.setup_logger()

    if expected_exception is None:
        assert w_logger.__getattr__(attribute) == expected_value
    else:
        with pytest.raises(expected_exception):
            w_logger.__getattr__('doesnt_exists')


def test_customfilter():
    """
    Test if CustomFilter class works properly.
    """
    class MockedRecord():
        def __init__(self, log_type):
            if log_type:
                self.log_type = log_type
    # Return True
    for value in ['test', None]:
        cf = wlogging.CustomFilter(value)
        assert cf.filter(MockedRecord(value))

    # Return False
    cf = wlogging.CustomFilter('testA')
    assert not cf.filter(MockedRecord('testB'))


@pytest.mark.parametrize('handler_kwargs', [
    {'cls': 'TimeBasedFileRotatingHandler', 'kwargs': {}},
    {'cls': 'SizeBasedFileRotatingHandler', 'kwargs': {'maxBytes': 1, 'backupCount': 1}},
])
def test_rotating_handlers_keep_the_live_log_mode(handler_kwargs):
    """The log file a handler opens, at creation and after a rollover, has `LOG_FILE_MODE` whatever the umask."""
    import os

    previous_umask = os.umask(0o022)
    try:
        with tempfile.TemporaryDirectory() as tmp_dir:
            log_file = join(tmp_dir, 'test.log')
            fh = getattr(wlogging, handler_kwargs['cls'])(filename=log_file, **handler_kwargs['kwargs'])
            try:
                assert os.stat(log_file).st_mode & 0o777 == wlogging.LOG_FILE_MODE
                fh.stream.write('test string')
                fh.stream.flush()
                fh.doRollover()
                assert os.stat(log_file).st_mode & 0o777 == wlogging.LOG_FILE_MODE
            finally:
                fh.close()
    finally:
        os.umask(previous_umask)


def test_timebasedfilerotatinghandler_dorollover_appends_to_existing_archive():
    """A rotation whose archive already exists adds the rotated log to it instead of replacing it."""
    with tempfile.TemporaryDirectory() as tmp_dir:
        log_file = join(tmp_dir, 'test.log')
        with open(log_file, 'w') as f:
            f.write('new line\n')

        fh = wlogging.TimeBasedFileRotatingHandler(filename=log_file)
        today = date.today()
        backup_file = join(tmp_dir, 'test', str(today.year), today.strftime("%b"), f"test.log-{today.day:02d}.gz")
        os.makedirs(os.path.dirname(backup_file))
        with gzip.open(backup_file, 'wb') as f:
            f.write(b'archived line\n')

        fh.doRollover()
        fh.close()

        with gzip.open(backup_file, 'r') as backup:
            assert backup.read() == b'archived line\nnew line\n'


@pytest.mark.parametrize('replaced', [True, False])
def test_timebasedfilerotatinghandler_follows_a_log_rotated_by_another_process(replaced):
    """A handler whose log another process rotated or removed writes to the file on disk instead of rotating it.

    Parameters
    ----------
    replaced : bool
        Whether the other process left a new log file in place of the rotated one.
    """
    with tempfile.TemporaryDirectory() as tmp_dir:
        log_file = join(tmp_dir, 'test.log')
        fh = wlogging.TimeBasedFileRotatingHandler(filename=log_file, when='midnight')
        try:
            archive_dir = join(tmp_dir, 'test')
            stale_day = time.strftime(fh.suffix, time.localtime(time.time() - 1 - fh.interval))
            archive = fh.compute_log_directory(f"{log_file}.{stale_day}")
            with gzip.open(archive, 'wb') as f:
                f.write(b'archived line\n')
            with open(archive, 'rb') as f:
                archive_bytes = f.read()

            os.rename(log_file, join(tmp_dir, 'rotated'))
            os.unlink(join(tmp_dir, 'rotated'))
            if replaced:
                with open(log_file, 'w') as f:
                    f.write('other process line\n')
            fh.rolloverAt = int(time.time()) - 1

            fh.emit(logging.makeLogRecord({'msg': 'own line'}))

            with open(log_file) as f:
                assert f.read() == ('other process line\n' if replaced else '') + 'own line\n'
            assert os.fstat(fh.stream.fileno()).st_ino == os.stat(log_file).st_ino
            assert fh.rolloverAt > time.time()
            assert not glob.glob(f"{log_file}.*")
            assert [join(dp, n) for dp, _, names in os.walk(archive_dir) for n in names] == [archive]
            with open(archive, 'rb') as f:
                assert f.read() == archive_bytes
        finally:
            fh.close()


def test_timebasedfilerotatinghandler_follows_a_rotated_log_when_closing_the_old_stream_fails():
    """A flush that fails while closing the stream of a rotated log does not stop the handler from following it."""
    with tempfile.TemporaryDirectory() as tmp_dir:
        log_file = join(tmp_dir, 'test.log')
        fh = wlogging.TimeBasedFileRotatingHandler(filename=log_file, when='midnight')
        try:
            # Pending data on a descriptor that fails every write with ENOSPC: close() raises.
            fh.stream.write('pending line\n')
            full = os.open('/dev/full', os.O_WRONLY)
            os.dup2(full, fh.stream.fileno())
            os.close(full)
            os.rename(log_file, join(tmp_dir, 'rotated'))
            with open(log_file, 'w') as f:
                f.write('other process line\n')
            fh.rolloverAt = int(time.time()) - 1

            with patch.object(fh, 'handleError') as mock_handle_error:
                fh.emit(logging.makeLogRecord({'msg': 'own line'}))

            mock_handle_error.assert_not_called()
            with open(log_file) as f:
                assert f.read() == 'other process line\nown line\n'
            assert fh.rolloverAt > time.time()
            assert not exists(join(tmp_dir, 'test'))
        finally:
            fh.close()


@pytest.mark.parametrize('written', [200, 50])
def test_sizebasedfilerotatinghandler_follows_a_log_rotated_by_another_process(written):
    """A handler whose log another process rotated reopens the file on disk instead of rotating it.

    The stream offset of the rotated file can be past maxBytes or below it: a forked worker shares it with the
    parent, which rotates before writing the record that would exceed the limit.
    """
    with tempfile.TemporaryDirectory() as tmp_dir:
        log_file = join(tmp_dir, 'test.log')
        fh = wlogging.SizeBasedFileRotatingHandler(filename=log_file, maxBytes=100, backupCount=1)
        try:
            fh.stream.write('x' * written)
            fh.stream.flush()
            os.rename(log_file, join(tmp_dir, 'rotated'))
            with open(log_file, 'w') as f:
                f.write('other process line\n')

            fh.emit(logging.makeLogRecord({'msg': 'own line'}))

            with open(log_file) as f:
                assert f.read() == 'other process line\nown line\n'
            assert not exists(join(tmp_dir, 'test'))
            assert not glob.glob(f"{log_file}.*")
        finally:
            fh.close()


def test_timebasedfilerotatinghandler_forked_worker_after_parent_rotation():
    """A forked worker that logs after its parent rotated the log writes to the parent's new file."""
    with tempfile.TemporaryDirectory() as tmp_dir:
        log_file = join(tmp_dir, 'test.log')
        fh = wlogging.TimeBasedFileRotatingHandler(filename=log_file, when='midnight')
        fh.emit(logging.makeLogRecord({'msg': 'before fork'}))
        fh.rolloverAt = int(time.time()) - 1
        read_end, write_end = os.pipe()
        pid = os.fork()
        if pid == 0:
            exit_code = 1
            try:
                os.read(read_end, 1)
                fh.emit(logging.makeLogRecord({'msg': 'worker line'}))
                exit_code = 0
            finally:
                os._exit(exit_code)
        try:
            fh.emit(logging.makeLogRecord({'msg': 'parent line 1'}))
            os.write(write_end, b'x')
            _, status = os.waitpid(pid, 0)
            fh.emit(logging.makeLogRecord({'msg': 'parent line 2'}))

            assert os.waitstatus_to_exitcode(status) == 0
            with open(log_file) as f:
                assert f.read() == 'parent line 1\nworker line\nparent line 2\n'
            archives = glob.glob(join(tmp_dir, 'test', '*', '*', '*.gz'))
            assert len(archives) == 1
            with gzip.open(archives[0], 'r') as backup:
                assert backup.read() == b'before fork\n'
        finally:
            os.close(read_end)
            os.close(write_end)
            fh.close()
