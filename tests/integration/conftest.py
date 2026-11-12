"""
Copyright (C) Wazuh Inc.
Created by Wazuh, Inc. <info@wazuh.com>.
This program is free software; you can redistribute it and/or modify it under the terms of GPLv2
"""

import os
import re
import subprocess
import pytest
import sys
import time

from wazuh_testing.constants.platforms import WINDOWS, MACOS
from py.xml import html
from wazuh_testing import session_parameters
from wazuh_testing.constants import platforms
from wazuh_testing.constants.daemons import WAZUH_MANAGER, API_DAEMONS_REQUIREMENTS
from wazuh_testing.constants.paths import ROOT_PREFIX, WAZUH_PATH
from wazuh_testing.constants.paths.variables import VAR_RUN_PATH
from wazuh_testing.constants.paths.api import RBAC_DATABASE_PATH
from wazuh_testing.constants.paths.logs import (
    WAZUH_LOG_PATH,
    ALERTS_JSON_PATH,
    ARCHIVES_LOG_PATH,
    WAZUH_API_LOG_FILE_PATH,
    WAZUH_API_JSON_LOG_FILE_PATH,
)
from wazuh_testing.constants.paths.configurations import WAZUH_CLIENT_KEYS_PATH, SHARED_CONFIGURATIONS_PATH, WAZUH_CONF_PATH
from wazuh_testing.logger import logger
from wazuh_testing.tools import socket_controller
from wazuh_testing.tools.monitors import queue_monitor
from wazuh_testing.tools.monitors.file_monitor import FileMonitor
from wazuh_testing.tools.simulators.agent_simulator import create_agents, connect
from wazuh_testing.tools.simulators.authd_simulator import AuthdSimulator
from wazuh_testing.tools.simulators.remoted_simulator import RemotedSimulator
from wazuh_testing.utils import configuration, database, file, mocking, services
from wazuh_testing.utils.file import remove_file
from wazuh_testing.utils.manage_agents import remove_agents
import wazuh_testing.utils.configuration as wazuh_configuration
from wazuh_testing.utils.services import control_service

WAZUH_MERGED_MG_PATH = os.path.join(SHARED_CONFIGURATIONS_PATH, 'merged.mg')
WAZUH_SHARED_AGENT_CONF_PATH = os.path.join(SHARED_CONFIGURATIONS_PATH, 'agent.conf')
AUTHD_PENDING_PURGES_PATH = os.path.join(WAZUH_PATH, 'queue', 'authd', 'pending-purges')
# The manager configuration directory is fixed: a custom installation home never moves it.
MANAGER_CONF_DIR = '/etc/wazuh-manager'
MANAGER_CERTS_DIR = os.path.join(MANAGER_CONF_DIR, 'certs')


def truncate_file(file_path: str) -> None:
    """Empty a file, creating it only if it is missing: with O_CREAT, fs.protected_regular=2 refuses to
    let root open the agent's own log in the sticky logs/."""
    with open(file_path, 'r+' if os.path.exists(file_path) else 'w') as f:
        f.truncate()


# Every test module imports the helper from the framework after this file is loaded.
file.truncate_file = truncate_file


# - - - - - - - - - - - - - - - - - - - - - - - - -Pytest configuration - - - - - - - - - - - - - - - - - - - - - - -


@pytest.hookimpl(hookwrapper=True, tryfirst=True)
def pytest_runtest_makereport(item, call):
    """Stash each phase's TestReport on the item (item.rep_setup/rep_call/rep_teardown).

    Standard pytest recipe: fixtures can't see their own test's outcome directly (it isn't known
    yet during setup, and a plain teardown has no result object), so truncate_monitored_files
    reads item.rep_call.failed here to decide whether to preserve ossec.log on a failure instead
    of wiping it.
    """
    outcome = yield
    rep = outcome.get_result()
    setattr(item, f"rep_{rep.when}", rep)


def pytest_addoption(parser: pytest.Parser) -> None:
    """Add command-line options to the tests.

    Args:
        parser (pytest.Parser): Parser for command line arguments and ini-file values.
    """
    parser.addoption(
        "--tier",
        action="append",
        metavar="level",
        default=None,
        type=int,
        help="only run tests with a tier level equal to 'level'",
    )
    parser.addoption(
        "--tier-minimum",
        action="store",
        metavar="minimum_level",
        default=-1,
        type=int,
        help="only run tests with a tier level greater or equal than 'minimum_level'",
    )
    parser.addoption(
        "--tier-maximum",
        action="store",
        metavar="maximum_level",
        default=sys.maxsize,
        type=int,
        help="only run tests with a tier level less or equal than 'minimum_level'",
    )


def pytest_collection_modifyitems(
    config: pytest.Config, items: list[pytest.Item]
) -> None:
    """Deselect tests that do not match with the specified environment or tier.

    Args:
        config (pytest.Config): Access to configuration values, pluginmanager and plugin hooks.
        items (list): List of items where each item is a basic test invocation.
    """
    selected_tests = []
    deselected_tests = []
    _host_types = set(["server", "agent"])
    _platforms = set(
        [platforms.LINUX, platforms.WINDOWS, platforms.MACOS]
    )

    for item in items:
        supported_platforms = _platforms.intersection(
            mark.name for mark in item.iter_markers()
        )
        plat = sys.platform

        selected = True
        if supported_platforms and plat not in supported_platforms:
            selected = False

        host_type = "agent" if "agent" in services.get_service() else "server"
        supported_types = _host_types.intersection(
            mark.name for mark in item.iter_markers()
        )
        if supported_types and host_type not in supported_types:
            selected = False
        # Consider only first mark
        levels = [mark.kwargs["level"] for mark in item.iter_markers(name="tier")]
        if levels and len(levels) > 0:
            tiers = item.config.getoption("--tier")
            if tiers is not None and levels[0] not in tiers:
                selected = False
            elif item.config.getoption("--tier-minimum") > levels[0]:
                selected = False
            elif item.config.getoption("--tier-maximum") < levels[0]:
                selected = False
        if selected:
            selected_tests.append(item)
        else:
            deselected_tests.append(item)

    config.hook.pytest_deselected(items=deselected_tests)
    items[:] = selected_tests


@pytest.hookimpl(optionalhook=True)
def pytest_html_results_summary(prefix, summary, postfix):
    """Add custom information to the HTML report summary section.

    Args:
        prefix: Content to be added before the summary table
        summary: The summary table element
        postfix: Content to be added after the summary table
    """
    commit_sha = os.getenv('GITHUB_SHA', os.getenv('GIT_COMMIT', 'unknown'))
    branch_name = os.getenv('GITHUB_REF_NAME', os.getenv('GIT_BRANCH', 'unknown'))

    prefix.extend([
        html.p(html.strong("Branch: "), branch_name),
        html.p(html.strong("Commit SHA: "), commit_sha)
    ])


# - - - - - - - - - - - - - - - - - - - - - - -End of Pytest configuration - - - - - - - - - - - - - - - - - - - - - - -


@pytest.fixture(scope="session")
def load_wazuh_basic_configuration():
    """Load a new basic configuration to the manager"""
    # Load wazuh configuration file with all disabled settings
    minimal_configuration = configuration.get_minimal_configuration()

    # The framework's template still points auth at etc/certs/authd.pem, which no 5.x installation
    # has: the credential resolver issues remoted.pem and remoted-key.pem at installation (or the CI
    # workflow provisions them with wazuh-certs-tool), and authd reuses that pair. Its certificate paths
    # are also relative ('etc/certs/...'), which resolve against the installation home, while the
    # certificates live in the fixed manager configuration directory. The strict loader checks the files
    # at service start, so a stale path would abort the whole restart. It also names an indexer client
    # pair, which no installation configures or stages, and the credential resolver refuses to start
    # without a configured pair. Fix all three here until the template is updated in
    # qa-integration-framework.
    minimal_configuration = [re.sub(r'(?<![\w/])etc/certs/', MANAGER_CERTS_DIR + '/',
                                    line.replace('etc/certs/authd.pem', 'etc/certs/remoted.pem')
                                        .replace('etc/certs/authd-key.pem', 'etc/certs/remoted-key.pem'))
                             for line in minimal_configuration if 'indexer-connector' not in line]

    # Make a backup from current configuration
    backup_ossec_configuration = configuration.get_wazuh_conf()

    # Write new configuration
    configuration.write_wazuh_conf(minimal_configuration)

    yield

    # Restore the wazuh configuration file backup
    configuration.write_wazuh_conf(backup_ossec_configuration)


@pytest.fixture()
def backup_wazuh_configuration() -> None:
    """Backup wazuh configuration. Saves the initial configuration and restores it after the test."""
    # Save configuration
    backup_config = configuration.get_wazuh_conf()

    yield

    # Restore configuration
    configuration.write_wazuh_conf(backup_config)


@pytest.fixture()
def set_wazuh_configuration(request: pytest.FixtureRequest, test_configuration: dict) -> None:
    """Set wazuh configuration

    Args:
        test_configuration (dict): Configuration template data to write in the ossec.conf
    """
    # Save current configuration
    backup_config = configuration.get_wazuh_conf()

    # Configuration for testing
    template = None
    template_spec = getattr(request.module, "wazuh_configuration_template", None)
    use_minimal_template = getattr(request.module, "use_minimal_wazuh_configuration", False)

    if use_minimal_template:
        template = configuration.get_minimal_configuration()
    elif template_spec is not None:
        if template_spec == "minimal":
            template = configuration.get_minimal_configuration()
        elif isinstance(template_spec, list):
            template = template_spec
        else:
            template = file.read_file_lines(os.fspath(template_spec))

    test_config = configuration.set_section_wazuh_conf(
        test_configuration.get("sections"), template=template
    )

    # Set new configuration
    configuration.write_wazuh_conf(test_config)

    # Set current configuration
    session_parameters.current_configuration = test_config

    yield

    # Restore previous configuration
    configuration.write_wazuh_conf(backup_config)


@pytest.fixture()
def configure_local_internal_options_function(request):
    """Fixture to configure the local internal options file.

    It uses the test variable local_internal_options. This should be
    a dictionary wich keys and values corresponds to the internal option configuration, For example:
    local_internal_options = {'monitord.rotate_log': '0', 'syscheck.debug': '0' }

    Args:
        request (fixture): Provide information on the executing test function.

    """
    try:
        local_internal_options = request.param
    except AttributeError:
        try:
            local_internal_options = getattr(request.module, "local_internal_options")
        except AttributeError:
            logger.debug("local_internal_options is not set")
            raise AttributeError(
                'Error when using the fixture "configure_local_internal_options_module", no '
                "parameter has been passed explicitly, nor is the variable local_internal_options "
                "found in the module."
            ) from AttributeError

    backup_local_internal_options = (
        wazuh_configuration.get_local_internal_options_dict()
    )

    logger.debug(f"Set local_internal_option to {str(local_internal_options)}")
    wazuh_configuration.set_local_internal_options_dict(local_internal_options)

    yield

    logger.debug(
        f"Restore local_internal_option to {str(backup_local_internal_options)}"
    )
    wazuh_configuration.set_local_internal_options_dict(backup_local_internal_options)


@pytest.fixture()
def restart_wazuh_function(request):
    """Restart before starting a test, and stop it after finishing.

    Args:
         request (fixture): Provide information on the executing test function.
    """
    # If there is a list of required daemons defined in the test module, restart daemons, else restart all daemons.
    try:
        daemons = request.module.REQUIRED_DAEMONS
    except AttributeError:
        daemons = []

    if len(daemons) == 0:
        logger.debug("Restarting all daemon")
        control_service("restart")
    else:
        for daemon in daemons:
            logger.debug(f"Restarting {daemon}")
            # Restart daemon instead of starting due to legacy used fixture in the test suite.
            control_service("restart", daemon=daemon)

    yield

    # Stop all daemons by default (daemons = None)
    if len(daemons) == 0:
        logger.debug("Stopping all daemons")
        control_service("stop")
    else:
        # Stop a list daemons in order (as Wazuh does)
        daemons.reverse()
        for daemon in daemons:
            logger.debug(f"Stopping {daemon}")
            control_service("stop", daemon=daemon)


@pytest.fixture()
def file_monitoring(request):
    """Fixture to handle the monitoring of a specified file.

    It uses the variable `file_to_monitor` to determinate the file to monitor. Default `LOG_FILE_PATH`

    Args:
        request (fixture): Provide information on the executing test function.
    """
    if hasattr(request.module, "file_to_monitor"):
        file_to_monitor = getattr(request.module, "file_to_monitor")
    else:
        file_to_monitor = WAZUH_LOG_PATH

    logger.debug(f"Initializing file to monitor to {file_to_monitor}")

    file_monitor = FileMonitor(file_to_monitor)
    setattr(request.module, "log_monitor", file_monitor)

    yield

    truncate_file(file_to_monitor)
    logger.debug(f"Trucanted {file_to_monitor}")


def truncate_monitored_files_implementation(request: pytest.FixtureRequest = None) -> None:
    """Truncate all the log files and json alerts files before the test execution, and after it too --
    unless the test failed and `request` was given, in which case the post-test truncation is skipped
    so ossec.log (etc.) survives on disk exactly as it was at the moment of failure, for post-mortem
    diagnosis instead of being wiped by this same fixture's own teardown a moment later.

    Args:
        request (pytest.FixtureRequest, optional): Needed only to check the test's outcome
            (item.rep_call, set by pytest_runtest_makereport) for the skip-on-failure behavior above.
            Omitted by module-scoped callers, where a single outcome doesn't apply to the whole module.
    """
    if services.get_service() == WAZUH_MANAGER:
        log_files = [
            WAZUH_LOG_PATH,
            ALERTS_JSON_PATH,
            ARCHIVES_LOG_PATH,
            WAZUH_API_LOG_FILE_PATH,
            WAZUH_API_JSON_LOG_FILE_PATH,
            WAZUH_CLIENT_KEYS_PATH,
            # authd's purge state, alongside client.keys: it stores the highest agent id ever handed
            # out, and authd refuses to walk that counter backwards. Left in place, the mark survives
            # the client.keys truncation and every later test gets ids continuing from the previous
            # one instead of starting at 001.
            AUTHD_PENDING_PURGES_PATH,
        ]
    else:
        log_files = [WAZUH_LOG_PATH]

    for log_file in log_files:
        if os.path.isfile(os.path.join(ROOT_PREFIX, log_file)):
            file.truncate_file(log_file)

    yield

    if request is not None and getattr(request.node, 'rep_call', None) is not None and request.node.rep_call.failed:
        logger.warning(f"Test failed: preserving {log_files} for diagnosis instead of truncating them.")
        return

    for log_file in log_files:
        if os.path.isfile(os.path.join(ROOT_PREFIX, log_file)):
            file.truncate_file(log_file)


@pytest.fixture()
def truncate_monitored_files(request: pytest.FixtureRequest) -> None:
    """Wrapper of `truncate_monitored_files_implementation` which contains the general implementation."""
    yield from truncate_monitored_files_implementation(request)


@pytest.fixture(scope="module")
def truncate_monitored_files_module() -> None:
    """Wrapper of `truncate_monitored_files_implementation` which contains the general implementation."""
    yield from truncate_monitored_files_implementation()


def daemons_handler_implementation(request: pytest.FixtureRequest) -> None:
    """Helper function to handle Wazuh daemons.

    It uses `daemons_handler_configuration` of each module in order to configure the behavior of the fixture.

    The  `daemons_handler_configuration` should be a dictionary with the following keys:
        daemons (list, optional): List with every daemon to be used by the module. In case of empty a ValueError
            will be raised
        all_daemons (boolean): Configure to restart all wazuh services. Default `False`.
        ignore_errors (boolean): Configure if errors in daemon handling should be ignored. This option is available
        in order to use this fixture along with invalid configuration. Default `False`

    Args:
        request (pytest.FixtureRequest): Provide information about the current test function which made the request.
    """
    daemons = []
    ignore_errors = False
    all_daemons = False

    if config := getattr(request.module, "daemons_handler_configuration", None):
        if "daemons" in config:
            daemons = config["daemons"]
            if not daemons or len(daemons) == 0 or type(daemons) not in [list, tuple]:
                logger.error("Daemons list/tuple is not set")
                raise ValueError

        if "all_daemons" in config:
            logger.debug(f"Wazuh control set to {config['all_daemons']}")
            all_daemons = config["all_daemons"]

        if "ignore_errors" in config:
            logger.debug(f"Ignore error set to {config['ignore_errors']}")
            ignore_errors = config["ignore_errors"]
    else:
        logger.debug("Wazuh control set to 'all_daemons'")
        all_daemons = True

    try:
        if all_daemons:
            logger.debug("Restarting wazuh using wazuh-control")
            services.control_service("restart")
        else:
            for daemon in daemons:
                if daemon is not None:
                    logger.debug(f"Restarting {daemon}")
                    # Restart daemon instead of starting due to legacy used fixture in the test suite.
                    services.control_service("restart", daemon=daemon)

    except ValueError as value_error:
        logger.error(f"{str(value_error)}")
        if not ignore_errors:
            raise value_error
    except subprocess.CalledProcessError as called_process_error:
        logger.error(f"{str(called_process_error)}")
        if not ignore_errors:
            raise called_process_error

    # On a fresh install the service can report running before the logger has created
    # ossec.log (first-ever start, e.g. right after the MSI install on the Windows
    # runners), and monitors built right after this fixture require the file to exist.
    # Wait for it instead of racing the first log write.
    for _ in range(30):
        if os.path.isfile(os.path.join(ROOT_PREFIX, WAZUH_LOG_PATH)):
            break
        time.sleep(1)
    else:
        logger.warning(f"{WAZUH_LOG_PATH} was not created after starting the daemons")

    yield

    # Suites set ignore_errors because their cases start the service on configurations it
    # rejects. Stopping a service left in that state can fail as well (systemctl reporting
    # "Job for wazuh-agent.service canceled." and exiting 1), so the same tolerance applies.
    try:
        if all_daemons:
            logger.debug("Stopping wazuh using wazuh-control")
            services.control_service("stop")
        else:
            if daemons == API_DAEMONS_REQUIREMENTS:
                daemons.reverse()  # Stop in reverse, otherwise the next start will fail
            for daemon in daemons:
                if daemon is not None:
                    logger.debug(f"Stopping {daemon}")
                    services.control_service("stop", daemon=daemon)
    except (ValueError, subprocess.CalledProcessError) as stop_error:
        logger.error(f"{str(stop_error)}")
        if not ignore_errors:
            raise stop_error


@pytest.fixture()
def daemons_handler(request: pytest.FixtureRequest) -> None:
    """Wrapper of `daemons_handler_implementation` which contains the general implementation.

    Args:
        request (pytest.FixtureRequest): Provide information about the current test function which made the request.
    """
    yield from daemons_handler_implementation(request)


@pytest.fixture(scope="module")
def daemons_handler_module(request: pytest.FixtureRequest) -> None:
    """Wrapper of `daemons_handler_implementation` which contains the general implementation.

    Args:
        request (pytest.FixtureRequest): Provide information about the current test function which made the request.
    """
    yield from daemons_handler_implementation(request)


@pytest.fixture(scope="module")
def restart_wazuh_daemon_after_finishing_module(daemon: str = None) -> None:
    """Restart a Wazuh daemons and clears the wazuh log after the test module finishes execution.
    Args:
        daemon (str): provide which daemon to restart. If None, all daemons will be restarted.
    """
    yield
    file.truncate_file(WAZUH_LOG_PATH)
    services.control_service("restart", daemon=daemon)


def configure_local_internal_options_handler(
    request: pytest.FixtureRequest, test_metadata
) -> None:
    """Configure the local internal options file.

    Takes the `local_internal_options` variable from the request.
    The `local_internal_options` is a dict with keys and values as the Wazuh `local_internal_options` format.
    E.g.: local_internal_options = {'monitord.rotate_log': '0', 'syscheck.debug': '0' }

    Args:
        request (pytest.FixtureRequest): Provide information about the current test function which made the request.
        test_metadata (map): Data with configuration parameters
    """
    try:
        local_internal_options = request.param
    except AttributeError:
        try:
            local_internal_options = getattr(request.module, "local_internal_options")
        except AttributeError:
            raise AttributeError(
                'Error when using the fixture "configure_local_internal_options", no '
                "parameter has been passed explicitly, nor is the variable local_internal_options "
                "found in the module."
            ) from AttributeError

    backup_local_internal_options = configuration.get_local_internal_options_dict()

    if test_metadata and "local_internal_options" in test_metadata:
        for key in test_metadata["local_internal_options"]:
            local_internal_options[key] = test_metadata["local_internal_options"][key]

    configuration.set_local_internal_options_dict(local_internal_options)

    yield

    configuration.set_local_internal_options_dict(backup_local_internal_options)


@pytest.fixture()
def configure_local_internal_options(
    request: pytest.FixtureRequest, test_metadata
) -> None:
    """Configure the local internal options file.

    Takes the `local_internal_options` variable from the request.
    The `local_internal_options` is a dict with keys and values as the Wazuh `local_internal_options` format.
    E.g.: local_internal_options = {'monitord.rotate_log': '0', 'syscheck.debug': '0' }

    Args:
        request (pytest.FixtureRequest): Provide information about the current test function which made the request.
        test_metadata (map): Data with configuration parameters
    """
    yield from configure_local_internal_options_handler(request, test_metadata)


@pytest.fixture(scope="module")
def configure_local_internal_options_module(
    request: pytest.FixtureRequest, test_metadata
) -> None:
    """Wrapper of `configure_local_internal_options_handler` which contains the general implementation.

    Args:
        request (pytest.FixtureRequest): Provide information about the current test function which made the request.
        test_metadata (map): Data with configuration parameters
    """
    yield from configure_local_internal_options_handler(request, test_metadata)


def configure_sockets_environment_implementation(
    request: pytest.FixtureRequest,
) -> None:
    """Configure environment for sockets and MITM.

    Args:
        request (pytest.FixtureRequest): Provide information about the current test function which made the request.
    """

    monitored_sockets_params = getattr(request.module, "monitored_sockets_params")

    monitored_sockets = list()
    started_mitms = list()
    started_daemons = list()

    try:
        # Stop wazuh-service and ensure all daemons are stopped
        try:
            services.control_service("stop")
        except Exception as e:
            logger.error(f"Setup step failed: {e}")
            raise

        try:
            services.wait_expected_daemon_status(running_condition=False)
        except Exception as e:
            logger.error(f"Setup step failed: {e}")
            raise


        # Clean leftover daemons. Missing files are the expected case when the
        # previous teardown ran cleanly, so swallow FileNotFoundError silently.
        for daemon, mitm, daemon_first in monitored_sockets_params:

            if daemon is not None:
                pid_file = os.path.join(VAR_RUN_PATH, f"{daemon}.pid")
                try:
                    os.unlink(pid_file)
                except FileNotFoundError:
                    pass

            if mitm is not None and mitm.family == "AF_UNIX":
                try:
                    os.unlink(mitm.listener_socket_address)
                except FileNotFoundError:
                    pass

                try:
                    os.unlink(f"{mitm.listener_socket_address}.original")
                except FileNotFoundError:
                    pass

                mitm.event.clear()

        # Start selected daemons and monitored sockets MITM
        for daemon, mitm, daemon_first in monitored_sockets_params:
            if not daemon_first and mitm is not None:
                mitm.start()
                started_mitms.append(mitm)

            services.control_service("start", daemon=daemon, debug_mode=True)

            if daemon is not None:
                started_daemons.append(daemon)

            # Use a 60s timeout (vs the framework default of 10s) because
            # test_authd_key_request_worker has been observed to need >30s for
            # wazuh-manager-authd to publish its pid file when started right after the
            # previous module killed wazuh-manager-authd (likely TIME_WAIT on port 1515
            # or post-fork init taking longer than expected). If the timeout
            # still hits, the next step is to capture /var/ossec/logs/ossec.log
            # to see what wazuh-manager-authd is doing after goDaemon().
            services.wait_expected_daemon_status(
                target_daemon=daemon,
                running_condition=True,
                timeout=60,
                extra_sockets=[mitm.listener_socket_address]
                if mitm is not None and mitm.family == "AF_UNIX"
                else [],
            )

            if daemon_first and mitm is not None:
                mitm.start()
                started_mitms.append(mitm)

            if mitm is not None:
                monitored_sockets.append(
                    queue_monitor.QueueMonitor(monitored_object=mitm.queue)
                )

        setattr(request.module, "monitored_sockets", monitored_sockets)

        yield
    finally:
        # Stop daemons and monitored sockets MITM
        for daemon, mitm, _ in monitored_sockets_params:
            if mitm is not None and mitm in started_mitms:
                try:
                    mitm.shutdown()
                except Exception as e:
                    logger.warning(f"Cleanup step failed: {e}")

            if daemon in started_daemons:
                try:
                    services.control_service("stop", daemon=daemon)
                except Exception as e:
                    logger.warning(f"Cleanup step failed: {e}")

                try:
                    services.wait_expected_daemon_status(
                        running_condition=False,
                        target_daemon=daemon,
                        extra_sockets=[mitm.listener_socket_address]
                        if mitm is not None and mitm.family == "AF_UNIX"
                        else [],
                    )
                except Exception as e:
                    logger.warning(f"Cleanup step failed: {e}")

        # Delete all db
        try:
            database.delete_dbs()
        except Exception as e:
            logger.error(f"Cleanup step failed: {e}")
            raise

        try:
            services.control_service("start")
        except Exception as e:
            logger.error(f"Cleanup step failed: {e}")
            raise


@pytest.fixture(scope="module")
def configure_sockets_environment_module(request: pytest.FixtureRequest) -> None:
    """Wrapper of `configure_sockets_environment_implementation` which contains the general implementation.

    Args:
        request (pytest.FixtureRequest): Provide information about the current test function which made the request.
    """
    yield from configure_sockets_environment_implementation(request)


@pytest.fixture()
def configure_sockets_environment(request: pytest.FixtureRequest) -> None:
    """Wrapper of `configure_sockets_environment_implementation` which contains the general implementation.

    Args:
        request (pytest.FixtureRequest): Provide information about the current test function which made the request.
    """
    yield from configure_sockets_environment_implementation(request)


def connect_to_sockets_implementation(request: pytest.FixtureRequest) -> None:
    """Connect to the specified sockets for the test.

    Args:
        request (pytest.FixtureRequest): Provide information about the current test function which made the request.

    Returns:
        receiver_sockets (list): List of SocketControllers.
    """
    receiver_sockets_params = getattr(request.module, "receiver_sockets_params")

    # Create the SocketControllers
    receiver_sockets = list()
    for address, family, protocol in receiver_sockets_params:
        receiver_sockets.append(
            socket_controller.SocketController(
                address=address, family=family, connection_protocol=protocol
            )
        )

    setattr(request.module, "receiver_sockets", receiver_sockets)

    yield receiver_sockets

    for socket in receiver_sockets:
        try:
            # We flush the buffer before closing the connection if the protocol is TCP:
            if socket.protocol == 1:
                socket.sock.settimeout(5)
                socket.receive()  # Flush buffer before closing connection
            socket.close()
        except OSError as e:
            if e.errno == 9:
                # Do not try to close the socket again if it was reused or closed already
                pass


@pytest.fixture()
def connect_to_sockets(request: pytest.FixtureRequest) -> None:
    """Wrapper of `connect_to_sockets_implementation` which contains the general implementation.

    Args:
        request (pytest.FixtureRequest): Provide information about the current test function which made the request.
    """
    yield from connect_to_sockets_implementation(request)


@pytest.fixture(scope="module")
def connect_to_sockets_module(request: pytest.FixtureRequest) -> None:
    """Wrapper of `connect_to_sockets_implementation` which contains the general implementation.

    Args:
        request (pytest.FixtureRequest): Provide information about the current test function which made the request.
    """
    yield from connect_to_sockets_implementation(request)


@pytest.fixture(scope="module")
def mock_agent_module():
    """Fixture to create a mocked agent in wazuh databases"""
    agent_id = mocking.create_mocked_agent(name="mocked_agent")

    yield agent_id

    mocking.delete_mocked_agent(agent_id)


@pytest.fixture()
def mock_agent_with_custom_system(agent_system: str) -> int:
    """Fixture to create a mocked agent with custom system specified as parameter
    Args:
        agent_system (str, optional): System to be mocked. Defaults to 'RHEL8'.
    Returns:
        int: Agent ID of the mocked agent
    """
    if agent_system not in mocking.SYSTEM_DATA:
        raise ValueError(
            f"{agent_system} is not supported as mocked system for an agent"
        )

    agent_id = mocking.create_mocked_agent(**mocking.SYSTEM_DATA[agent_system])

    yield agent_id

    mocking.delete_mocked_agent(agent_id)


@pytest.fixture()
def mock_agent_packages(mock_agent_with_custom_system) -> list:
    """Add 10 mocked packages to the mocked agent
    Args:
        mock_agent_with_custom_system (int): Agent ID of the mocked agent
    Returns:
        list: List of package names added to the mocked agent
    """
    package_names = mocking.insert_mocked_packages(
        agent_id=mock_agent_with_custom_system
    )

    yield package_names

    mocking.delete_mocked_packages(agent_id=mock_agent_with_custom_system)


@pytest.fixture(autouse=True)
def ensure_merged_mg() -> None:
    """Write the default dummy merged.mg whose SHA-256 matches a freshly-constructed
    RemotedSimulator's default config_hash, so the HTTPS startup gate
    (startup_gate_check_manager_config_hash()) can release immediately on the first
    /control notify instead of waiting for a /download round trip.

    It also writes an empty agent.conf when there is none, as a real unmerge leaves one next to
    merged.mg: wazuh-agentd validates it at startup and discards merged.mg when it is missing.

    On Linux the files are created with group-writable permissions (0o660) and
    owned by root:wazuh so that wazuh-agentd can overwrite them when receiving
    a new merged.mg from the manager (or simulator).
    """
    os.makedirs(os.path.dirname(WAZUH_MERGED_MG_PATH), exist_ok=True)
    files = {WAZUH_MERGED_MG_PATH: RemotedSimulator.DEFAULT_MERGED_MG_CONTENT}
    if not os.path.exists(WAZUH_SHARED_AGENT_CONF_PATH):
        files[WAZUH_SHARED_AGENT_CONF_PATH] = b'<agent_config>\n</agent_config>\n'

    for path, content in files.items():
        with open(path, 'wb') as f:
            f.write(content)
        if sys.platform != platforms.WINDOWS:
            import grp
            os.chmod(path, 0o660)
            try:
                wazuh_gid = grp.getgrnam('wazuh').gr_gid
                os.chown(path, -1, wazuh_gid)
            except (KeyError, PermissionError):
                pass


@pytest.fixture()
def clean_merged_mg():
    """Remove merged.mg before the test so the agent starts with no local file.

    After the test, any merged.mg left by the simulator push is also removed
    to avoid leaking state between tests.
    """
    if os.path.exists(WAZUH_MERGED_MG_PATH):
        os.remove(WAZUH_MERGED_MG_PATH)
    yield
    if os.path.exists(WAZUH_MERGED_MG_PATH):
        os.remove(WAZUH_MERGED_MG_PATH)


@pytest.fixture()
def remoted_simulator() -> RemotedSimulator:
    """
    Fixture for an RemotedSimulator instance.

    This fixture creates an instance of the RemotedSimulator and starts it.
    The simulator is yielded to the test function, allowing to interact
    with it. After the test function finishes, the simulator is shut down.

    Returns:
        RemotedSimulator: An instance of the RemotedSimulator.

    """
    remoted = RemotedSimulator()
    remoted.start()

    yield remoted

    remoted.shutdown()


@pytest.fixture()
def authd_simulator() -> AuthdSimulator:
    """
    Fixture for an AuthdSimulator instance.

    This fixture creates an instance of the AuthdSimulator and starts it.
    The simulator is yielded to the test function, allowing to interact
    with it. After the test function finishes, the simulator is shut down.

    Returns:
        AuthdSimulator: An instance of the AuthdSimulator.

    """
    authd = AuthdSimulator()
    authd.start()

    yield authd

    authd.shutdown()


@pytest.fixture
def prepare_test_files(request: pytest.FixtureRequest) -> None:
    """Create the files/directories required by the test, and then delete them to clean up the environment.

    The test module must define a variable called `test_files` which is a list of files (defined as str or os.PathLike)

    Args:
        request (pytest.FixtureRequest): Provide information about the current test function which made the request.
    """
    files_required = request.module.test_files

    created_files = file.create_files(files_required)

    yield

    # Reverse to delete in the correct order
    file.delete_files(created_files.reverse())


@pytest.fixture
def simulate_agent():
    """Simulate an agent and remove it using the API."""
    agent = create_agents(1, "localhost")[0]
    _, injector = connect(agent)

    yield agent

    # Stop and delete simulated agent
    injector.stop_receive()
    remove_agents(agent.id, "api")


@pytest.fixture
def remove_test_file(request):
    """Remove a test file before and after the test execution."""
    remove_file(request.module.test_file)

    yield

    remove_file(request.module.test_file)


@pytest.fixture
def add_user_in_rbac(request):
    """Add a new user in the RBAC database."""

    database.run_sql_script(RBAC_DATABASE_PATH, request.module.add_user_sql_script)

    yield

    database.run_sql_script(RBAC_DATABASE_PATH, request.module.delete_user_sql_script)


@pytest.fixture(autouse=True)
def autostart_simulators(request: pytest.FixtureRequest) -> None:
    """
    Fixture for starting simulators in wazuh-agent executions.

    This fixture starts both Authd and Remoted simulators only in the cases where the service is not
    WAZUH_MANAGER, and when the test function is not already using the simulator fixture, if it does
    use one of them, only start the remaining simulator.

    This is required so all wazuh-agent instances are being tested with the wazuh-manager connection
    being mocked.
    """
    create_authd = "authd_simulator" not in request.fixturenames
    create_remoted = "remoted_simulator" not in request.fixturenames

    if services.get_service() is not WAZUH_MANAGER:
        authd = AuthdSimulator() if create_authd else None
        remoted = RemotedSimulator() if create_remoted else None

        authd.start() if create_authd else None
        remoted.start() if create_remoted else None

    yield

    if services.get_service() is not WAZUH_MANAGER:
        authd.shutdown() if create_authd else None
        remoted.shutdown() if create_remoted else None


@pytest.fixture()
def simulate_agents(test_metadata):

    agents_amount = test_metadata.get("agents_number", 1)
    agents = create_agents(agents_amount, "localhost", retry_enrollment=True)

    yield agents

    # Delete simulated agents
    control_service("start")
    remove_agents([a.id for a in agents], "api")
    control_service("stop")

@pytest.fixture(scope="session", autouse=True)
def fix_ossec_conf_multiple_roots():
    """Temporary fix: DEB/RPM packages install ossec.conf with two <ossec_config> root
    blocks. The test framework's XML parser only supports a single root element, so we
    merge both blocks by removing the closing tag of the first block and the opening tag
    of the second block before the test session begins.
    """
    if sys.platform == WINDOWS:
        return

    try:
        with open(WAZUH_CONF_PATH, 'r') as f:
            content = f.read()

        # Only act when two root blocks are present
        if content.count('</ossec_config>') < 2:
            return

        # Remove the boundary between the two blocks: </ossec_config>...<ossec_config>
        import re
        fixed = re.sub(r'</ossec_config>\s*<ossec_config>', '', content, count=1)

        with open(WAZUH_CONF_PATH, 'w') as f:
            f.write(fixed)
    except OSError:
        # Not installed or no permission — tests will fail on their own if needed
        pass
