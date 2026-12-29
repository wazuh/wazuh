# Copyright (C) Wazuh Inc.
# Created by Wazuh, Inc. <info@wazuh.com>.
# This program is a free software; you can redistribute it and/or modify it under the terms of GPLv2

import json
import os
import socket
import subprocess
import sys
from unittest.mock import call, patch, MagicMock

import pytest

sys.path.append(os.path.join(os.path.dirname(os.path.realpath(__file__)), '..'))  # noqa: E501
docker_listener = __import__("DockerListener")


def test_DockerListener__init__():
    """Test if an instance of DockerListener is created properly."""
    dl = docker_listener.DockerListener()
    for attribute in ['wazuh_path', 'wazuh_queue', 'msg_header', 'client', 'thread1', 'thread2']:
        assert hasattr(dl, attribute)


@patch('sys.platform', 'win32')
@patch('sys.stderr.write')
def test_DockerListener__init__ko(mock_stderr):
    """Test DockerListener exists if attempting to run in Windows environments."""
    with pytest.raises(SystemExit) as err:
        docker_listener.DockerListener()
    assert err.value.code == 1
    mock_stderr.assert_called_once()


@patch('DockerListener.threading.Thread')
@patch('DockerListener.DockerListener.connect')
@patch('DockerListener.log')
def test_DockerListener_start(mock_log, mock_connect, mock_thread):
    """Test if start creates the expected Threads and calls to the connect function."""
    dl = docker_listener.DockerListener()
    dl.start()
    mock_log.assert_called_once()
    mock_connect.assert_called_with(first_time=True)
    mock_thread.assert_has_calls([call(target=dl.listen), call(target=dl.listen)])
    assert dl.thread1
    assert dl.thread2


@pytest.mark.parametrize('first_time', [True, False])
@pytest.mark.parametrize('alive', [True, False])
@patch('DockerListener.threading.Thread')
@patch('DockerListener.log')
@patch('DockerListener.DockerListener.check_docker_service', return_value=True)
def test_DockerListener_connect(mock_service, mock_log, mock_thread, first_time, alive):
    """Test DockerListener successfully connects to the Docker service by starting the expected thread."""
    dl = docker_listener.DockerListener()
    m = MagicMock()
    m.is_alive.return_value = alive
    dl.thread1 = m

    dl.connect(first_time=first_time)

    mock_service.assert_called_once()

    if first_time:
        dl.thread1.start.assert_called_once()
    elif alive:
        mock_thread.assert_called_with(target=dl.listen)
        dl.thread2.start.assert_called_once()
    else:
        mock_thread.assert_called_with(target=dl.listen)
        dl.thread1.start.assert_called_once()

    mock_log.assert_called_once()


@pytest.mark.parametrize('first_time', [True, False])
@patch('DockerListener.threading.Thread')
@patch('DockerListener.time.sleep')
@patch('DockerListener.DockerListener.check_docker_service')
@patch('DockerListener.log')
def test_DockerListener_connect_ko(mock_log, mock_service, mock_time, mock_thread, first_time):
    """Test connect function will attempt to reconnect to the docker service until accomplished."""
    docker_service_values = [False, False, True, True]
    mock_service.side_effect = docker_service_values

    dl = docker_listener.DockerListener()
    dl.thread1 = MagicMock()
    dl.thread1.is_alive.return_value = False

    dl.connect(first_time=first_time)

    assert mock_service.call_count == len(docker_service_values)
    assert mock_log.call_count == (3 if first_time else 2)
    mock_time.assert_called_with(dl.wait_time)
    mock_thread.assert_called_with(target=dl.listen)
    dl.thread1.start.assert_called_once()


@patch('DockerListener.docker.from_env', return_value=MagicMock())
def test_DockerListener_check_docker_service(mock_env):
    """Test check_docker_service verifies the docker service status."""
    dl = docker_listener.DockerListener()
    is_running = dl.check_docker_service()
    mock_env.assert_called_once()
    dl.client.ping.assert_called_once()
    assert is_running


@patch('DockerListener.docker.from_env', Exception)
def test_DockerListener_check_docker_service_ko():
    """Test check_docker_service returns False when the service is not running."""
    dl = docker_listener.DockerListener()
    assert not dl.check_docker_service()


@patch('DockerListener.DockerListener.connect')
@patch('DockerListener.log')
@patch('DockerListener.DockerListener.process')
def test_DockerListener_listen(mock_process, mock_log, mock_connect):
    """Test listen function process every event received from the client."""
    event_list = [b'{}\n', b'{"a":1}\n', b'{"a":2}\n']
    dl = docker_listener.DockerListener()
    dl.client = MagicMock()
    dl.client.events.return_value = event_list
    dl.listen()
    assert mock_process.call_args_list == [call(x.rstrip(b'\n')) for x in event_list]
    mock_log.assert_called_once()
    mock_connect.assert_called_once()


@patch('DockerListener.DockerListener.connect')
@patch('DockerListener.socket.socket')
def test_listener_reassembles_events(mock_socket, mock_connect):
    """Chunk boundaries can split a UTF-8 character or contain more than one event."""
    dl = docker_listener.DockerListener()
    dl.client = MagicMock()
    first = {'Action': 'start', 'label': 'x' * 6000 + 'ü'}
    data = json.dumps(first, ensure_ascii=False).encode() + b'\n'
    split = data.index('ü'.encode()) + 1

    def chunks():
        yield data[:4096]
        yield data[4096:split]
        mock_socket.return_value.send.assert_not_called()
        yield data[split:] + b'{"Action":"stop"}\n'
        # The stream normally stays open. Do not wait for EOF to forward events.
        assert mock_socket.return_value.send.call_count == 2

    dl.client.events.return_value = chunks()
    dl.listen()

    expected = [first, {'Action': 'stop'}]
    assert mock_socket.return_value.send.call_args_list == [
        call((dl.msg_header + json.dumps({'integration': 'docker', 'docker': event})).encode())
        for event in expected
    ]
    mock_connect.assert_called_once()


@pytest.mark.parametrize('bad_event', [b'{"broken":', b'{"label":"\xff"}'])
@patch('DockerListener.DockerListener.connect')
@patch('DockerListener.socket.socket')
def test_listener_skips_invalid_event(mock_socket, mock_connect, bad_event, capsys):
    """A malformed line must not hide the next event, even at EOF without a newline."""
    dl = docker_listener.DockerListener()
    dl.client = MagicMock()
    dl.client.events.return_value = [bad_event + b'\n{"Action":"stop"}']

    dl.listen()

    assert capsys.readouterr().err.startswith('WARN Skipping invalid Docker event')
    expected = json.dumps({'integration': 'docker', 'docker': {'Action': 'stop'}})
    mock_socket.return_value.send.assert_called_once_with((dl.msg_header + expected).encode())
    mock_connect.assert_called_once()


@patch('DockerListener.DockerListener.connect')
@patch('DockerListener.DockerListener.process')
def test_listener_bounds_unfinished_event(mock_process, mock_connect, capsys):
    """Discard the whole oversized line, including fragments that look like valid events."""
    dl = docker_listener.DockerListener()
    dl.client = MagicMock()
    limit = docker_listener.MAX_INPUT_SIZE
    exact = b'{}' + b' ' * (limit - 2)

    def chunks():
        yield exact
        yield b'\n' + exact
        mock_process.assert_called_once()
        yield b'x'
        assert capsys.readouterr().err.count('WARN ') == 1
        yield b'y' * limit
        yield b'{}\n{"next":true}\n'
        assert mock_process.call_args_list == [call(exact), call(b'{"next":true}')]

    dl.client.events.return_value = chunks()
    dl.listen()
    assert 'WARN ' not in capsys.readouterr().err
    mock_connect.assert_called_once()


@patch('DockerListener.DockerListener.connect')
@patch('DockerListener.socket.socket')
def test_listener_accepts_escaped_input_larger_than_queue(mock_socket, mock_connect, capsys):
    """JSON escapes can occupy six input bytes for one output byte."""
    dl = docker_listener.DockerListener()
    dl.client = MagicMock()
    raw = b'{"label":"' + b'\\u0026' * 11000 + b'"}'
    assert len(raw) > docker_listener.MAX_EVENT_SIZE
    dl.client.events.return_value = [raw[:4096], raw[4096:] + b'\n']

    dl.listen()

    expected = json.dumps({'integration': 'docker', 'docker': {'label': '&' * 11000}})
    mock_socket.return_value.send.assert_called_once_with((dl.msg_header + expected).encode())
    assert 'WARN ' not in capsys.readouterr().err


@patch('DockerListener.DockerListener.connect')
@patch('DockerListener.socket.socket')
def test_listener_retries_large_unicode_event_as_utf8(mock_socket, mock_connect, capsys):
    """Preserve the complete event and continue reading after the UTF-8 fallback."""
    dl = docker_listener.DockerListener()
    dl.client = MagicMock()
    event = {'label': 'ü' * 11000}
    raw = json.dumps(event, ensure_ascii=False).encode()
    assert len(raw) < docker_listener.MAX_EVENT_SIZE < len(json.dumps(event))
    dl.client.events.return_value = [raw + b'\n{"next":true}\n']

    dl.listen()

    assert 'WARN ' not in capsys.readouterr().err
    messages = mock_socket.return_value.send.call_args_list
    assert len(messages) == 2
    for sent, expected in zip(messages, [event, {'next': True}]):
        packet = sent.args[0]
        assert packet.startswith(dl.msg_header.encode())
        assert len(packet) <= docker_listener.MAX_EVENT_SIZE
        assert json.loads(packet[len(dl.msg_header):]) == {'integration': 'docker', 'docker': expected}


@patch('DockerListener.DockerListener.connect')
@patch('DockerListener.socket.socket')
def test_listener_skips_event_still_too_large_in_utf8(mock_socket, mock_connect, capsys):
    """Measure bytes including the header and resume with the next event."""
    dl = docker_listener.DockerListener()
    dl.client = MagicMock()
    raw = json.dumps({'label': 'ü' * 32750}, ensure_ascii=False).encode()
    assert len(raw) < docker_listener.MAX_EVENT_SIZE
    dl.client.events.return_value = [raw + b'\n{"next":true}\n']

    dl.listen()

    assert capsys.readouterr().err.count('WARN ') == 1
    expected = json.dumps({'integration': 'docker', 'docker': {'next': True}})
    mock_socket.return_value.send.assert_called_once_with((dl.msg_header + expected).encode())


@pytest.mark.parametrize('delta', [-1, 0, 1])
@pytest.mark.parametrize('compact', [False, True])
@patch('DockerListener.socket.socket')
def test_queue_limit_includes_header(mock_socket, compact, delta, capsys):
    dl = docker_listener.DockerListener()
    options = {'separators': (',', ':')} if compact else {}
    overhead = len((dl.msg_header + json.dumps(dl.format_msg('{"label":""}'), **options)).encode())
    size = docker_listener.MAX_EVENT_SIZE + delta
    dl.send_msg(json.dumps({'label': 'x' * (size - overhead)}))

    if compact and delta > 0:
        mock_socket.assert_not_called()
        assert capsys.readouterr().err.startswith('WARN ')
    else:
        mock_socket.return_value.send.assert_called_once()
        packet = mock_socket.return_value.send.call_args.args[0]
        assert len(packet) <= docker_listener.MAX_EVENT_SIZE
        if compact or delta <= 0:
            assert len(packet) == size
        assert json.loads(packet[len(dl.msg_header):])['docker']['label'] == 'x' * (size - overhead)
        assert 'WARN ' not in capsys.readouterr().err


@patch('DockerListener.DockerListener.connect')
@patch('DockerListener.DockerListener.send_msg')
@patch('DockerListener.DockerListener.process')
def test_DockerListener_listen_ko(mock_process, mock_send, mock_connect):
    """Test listen raises an exception when is caught."""
    dl = docker_listener.DockerListener()
    dl.client = MagicMock()
    dl.client.events.side_effect = Exception
    with pytest.raises(Exception):
        dl.listen()
    mock_process.assert_not_called()
    mock_send.assert_not_called()
    mock_connect.assert_not_called()


@patch('DockerListener.DockerListener.send_msg')
def test_DockerListener_process(mock_send):
    """Test process function sends the decoded events to the Wazuh socket."""
    event = b"test"
    dl = docker_listener.DockerListener()
    dl.process(event)
    mock_send.assert_called_with(event.decode("utf-8"))


def test_DockerListener_format_msg():
    """Test format_msg returns a dict with the expected key and values."""
    msg = '{"test": "value"}'
    dl = docker_listener.DockerListener()
    result = dl.format_msg(msg)
    assert isinstance(result, dict)
    assert result.get("integration") == "docker"
    assert result.get("docker") == json.loads(msg)


@patch('DockerListener.socket.socket')
def test_DockerListener_send_msg(mock_socket):
    """Test send_msg sends the messages with the expected contents to the Wazuh socket."""
    msg = '{"test": "value"}'

    m = MagicMock()
    mock_socket.return_value = m
    dl = docker_listener.DockerListener()
    dl.send_msg(msg)

    mock_socket.assert_called_with(socket.AF_UNIX, socket.SOCK_DGRAM)
    m.connect.assert_called_with(dl.wazuh_queue)
    formatted_msg = json.dumps(dl.format_msg(msg))
    m.send.assert_called_with(f"{dl.msg_header}{formatted_msg}".encode())
    m.close.assert_called_once()


@pytest.mark.parametrize('exception_code, exit_code', [
    (111, 11),
    (1, 13),
    (None, 13)
])
@patch('sys.stderr.write')
@patch('DockerListener.json', MagicMock())
@patch('DockerListener.socket.socket')
def test_DockerListener_send_msg_ko(mock_socket, mock_stderr, exception_code, exit_code):
    """Test send_message handle the socket exceptions."""
    if exception_code:
        s = socket.error()
        s.errno = exception_code
        mock_socket.side_effect = s
    else:
        mock_socket.side_effect = Exception

    dl = docker_listener.DockerListener()

    with pytest.raises(SystemExit) as err:
        dl.send_msg("")
    assert err.value.code == exit_code
    mock_stderr.assert_called_once()


@pytest.mark.parametrize('docker_dir, init_body, message', [
    (False, None, "'docker' module needs to be installed"),
    (True, None, "'docker' module needs to be installed"),
    (True, "raise ImportError(\"cannot import name 'DEFAULT_CIPHERS' from 'urllib3.util.ssl_'\")\n",
     "'docker' module could not be imported: ImportError: cannot import name 'DEFAULT_CIPHERS'"),
    (True, "import missing_dependency_of_docker\n",
     "'docker' module could not be imported: ModuleNotFoundError: No module named 'missing_dependency_of_docker'"),
    (True, "raise AttributeError('incompatible urllib3')\n",
     "'docker' module could not be imported: AttributeError: incompatible urllib3"),
])
def test_docker_import_failure_exits_with_a_message(tmp_path, docker_dir, init_body, message):
    """Test a missing SDK (absent, or a namespace directory) and a broken one exit 1 with the right message.

    Runs without site-packages (-S), so an SDK installed on the test host does not get in the way.
    """
    if docker_dir:
        (tmp_path / 'docker').mkdir()
        if init_body is not None:
            (tmp_path / 'docker' / '__init__.py').write_text(init_body)
    script = os.path.join(os.path.dirname(os.path.realpath(__file__)), '..', 'DockerListener.py')

    result = subprocess.run([sys.executable, '-S', script], env={**os.environ, 'PYTHONPATH': str(tmp_path)},
                            capture_output=True, text=True)

    assert result.returncode == 1
    assert message in result.stderr
    assert 'Traceback' not in result.stderr
