"""
Copyright (C) Wazuh Inc.
Created by Wazuh, Inc. <info@wazuh.com>.
This program is free software; you can redistribute it and/or modify it under the terms of GPLv2
"""
import re
from pathlib import Path

from wazuh_testing.constants.paths.logs import WAZUH_LOG_PATH
from wazuh_testing.tools.monitors import file_monitor
from wazuh_testing.utils import callbacks


def clear_log():
    """Empty ossec.log, so the next wait only sees what the agent logs from now on."""
    Path(WAZUH_LOG_PATH).write_text('')


def wait_for_log(pattern: str, timeout: int, accumulations: int = 1):
    """Wait until ossec.log has `accumulations` lines matching `pattern`. Returns the last match groups or None."""
    log_monitor = file_monitor.FileMonitor(WAZUH_LOG_PATH)
    log_monitor.start(callback=callbacks.generate_callback(pattern), timeout=timeout, accumulations=accumulations)
    return log_monitor.callback_result


def log_contains(pattern: str) -> bool:
    """Tell whether any line of ossec.log matches `pattern`."""
    regex = re.compile(pattern)
    with open(WAZUH_LOG_PATH, errors='ignore') as log:
        return any(regex.match(line) for line in log)
