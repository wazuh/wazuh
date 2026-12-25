#!/usr/bin/env python3

# Copyright (C) Wazuh Inc.
#
# This program is free software; you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation; either version 2 of the License, or
# (at your option) any later version.

import os
import threading
import json
import socket
import sys
import time
from os.path import abspath, dirname

# wodles/ holds utils.py but also the installed wodles/docker/ dir, which would shadow the SDK as a
# namespace package, so keep it on sys.path only while importing utils.
WODLES_DIR = dirname(dirname(abspath(__file__)))
sys.path.insert(0, WODLES_DIR)
try:
    from utils import MAX_EVENT_SIZE
finally:
    sys.path.remove(WODLES_DIR)

# Docker can encode one ASCII byte as a six-byte JSON escape (e.g. \u0026).
MAX_INPUT_SIZE = 6 * MAX_EVENT_SIZE

DOCKER_MISSING = "'docker' module needs to be installed. Execute 'pip3 install docker' to do it.\n"

try:
    import docker
except ModuleNotFoundError as e:
    # Only the SDK itself missing; a dependency it cannot find is a broken install.
    if e.name == 'docker':
        sys.stderr.write(DOCKER_MISSING)
    else:
        sys.stderr.write(f"'docker' module could not be imported: {type(e).__name__}: {e}\n")
    sys.exit(1)
except Exception as e:
    # Installed but broken (for example docker 4.x with urllib3 2.x): name the cause.
    sys.stderr.write(f"'docker' module could not be imported: {type(e).__name__}: {e}\n")
    sys.exit(1)

# A docker/ directory elsewhere on the path imports as a namespace package; treat it as a missing SDK.
if not hasattr(docker, 'from_env'):
    sys.stderr.write(DOCKER_MISSING)
    sys.exit(1)


def log(msg):
    if not msg.endswith("\n"):
        msg += "\n"
    sys.stderr.write("INFO " + msg)
    sys.stderr.flush()

class DockerListener:
    wait_time = 5

    def __init__(self):
        """
        DockerListener constructor

        """
        if sys.platform == "win32":
            sys.stderr.write("This wodle does not work on Windows.\n")
            sys.exit(1)
        # socket variables
        self.wazuh_path = os.path.abspath(os.path.join(__file__, "..", "..", ".."))
        self.wazuh_queue = os.path.join(self.wazuh_path, "queue", "sockets", "queue")
        self.msg_header = "1:Wazuh-Docker:"
        # docker variables
        self.client = None
        self.thread1 = None
        self.thread2 = None

    def start(self):
        log("Wodle started.\n")
        self.thread1 = threading.Thread(target=self.listen)
        self.thread2 = threading.Thread(target=self.listen)
        self.connect(first_time=True)

    def connect(self, first_time=False):
        """
        Connects to Docker service, retrying if connection is not successful

        """
        if self.check_docker_service():
            if not first_time:
                # this is for having a thread assigned to a variable ever
                if self.thread1.is_alive():
                    self.thread2 = threading.Thread(target=self.listen)
                    self.thread2.start()
                else:
                    self.thread1 = threading.Thread(target=self.listen)
                    self.thread1.start()
            else:
                self.thread1.start()
            log("Docker service was started.\n")
        else:
            if first_time:
                log("Docker service is not running.\n")
            while not self.check_docker_service():
                log("Reconnecting...\n")
                time.sleep(self.wait_time)
            self.connect()

    def check_docker_service(self):
        """
        Checks if Docker service is running

        :return: True if Docker service is active or False if it is inactive.
        """
        try:
            self.client = docker.from_env()
            self.client.ping()
            return True
        except Exception:
            return False

    def listen(self):
        """Read newline-delimited Docker events across HTTP chunk boundaries."""
        pending = bytearray()
        discarding = False
        for chunk in self.client.events():
            start = 0
            while start < len(chunk):
                newline = chunk.find(b'\n', start)
                end = len(chunk) if newline == -1 else newline
                # Check before copying, even if a single chunk contains a very long line.
                if not discarding:
                    if len(pending) + (end - start) > MAX_INPUT_SIZE:
                        sys.stderr.write(f"WARN Skipping Docker event larger than {MAX_INPUT_SIZE} input bytes.\n")
                        pending.clear()
                        discarding = True
                    else:
                        pending.extend(chunk[start:end])
                if newline == -1:
                    break
                if pending:
                    self.process(bytes(pending))
                    pending.clear()
                # Resume at the next record, which may start in this same chunk.
                discarding = False
                start = newline + 1
        if pending:
            self.process(bytes(pending))

        log("Docker service was stopped.\n")
        self.connect()

    def process(self, event):
        """
        Processes a main Docker event

        :param event: Docker event.
        """
        if not event.strip():
            return
        try:
            self.send_msg(event.decode('utf-8'))
        except ValueError as exc:
            sys.stderr.write(f"WARN Skipping invalid Docker event: {exc}\n")

    def format_msg(self, msg):
        """
        Formats a Docker event

        :param msg: message to be formatted.
        :return: formatted message.
        """
        return {'integration': 'docker', 'docker': json.loads(msg)}

    def send_msg(self, msg):
        """
        Sends a Docker event to the Wazuh Queue

        :param msg: message to be sent.
        """
        event = self.format_msg(msg)
        encoded_msg = (self.msg_header + json.dumps(event)).encode()
        # Preserve the usual wire format whenever it fits. Escaping Unicode can
        # otherwise push a valid event over the queue limit.
        if len(encoded_msg) > MAX_EVENT_SIZE:
            compact = json.dumps(event, ensure_ascii=False, separators=(',', ':'))
            encoded_msg = (self.msg_header + compact).encode('utf-8', errors='backslashreplace')

        if len(encoded_msg) > MAX_EVENT_SIZE:
            sys.stderr.write(f"WARN Event size exceeds the maximum allowed limit of {MAX_EVENT_SIZE} bytes. "
                             "Skipping Docker event.\n")
            return

        try:
            s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
            s.connect(self.wazuh_queue)
            s.send(encoded_msg)
            s.close()
        except socket.error as e:
            if e.errno == 111:
                sys.stderr.write('Wazuh must be running.\n')
                sys.exit(11)
            else:
                sys.stderr.write("Error sending message to wazuh: {}\n".format(e))
                sys.exit(13)
        except Exception as e:
            sys.stderr.write("Error sending message to wazuh: {}\n".format(e))
            sys.exit(13)


if __name__ == "__main__":
    dl = DockerListener()
    dl.start()
