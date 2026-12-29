# Copyright (C) Wazuh Inc.
# Created by Wazuh, Inc. <info@wazuh.com>.
# This program is free software; you can redistribute it and/or modify it
# under the terms of either the GNU General Public License, version 2, or
# the GNU Affero General Public License, version 3 or (at your option) any
# later version, both as published by the Free Software Foundation.
#
# SPDX-License-Identifier: GPL-2.0-only OR AGPL-3.0-or-later

from subprocess import Popen, PIPE
import logging
import os
import pytest
from pathlib import Path

LOGGER = logging.getLogger(__name__)
KEYSTORE_BINARY = "./wazuh-manager-keystore"
KEYSTORE_TESTTOOL_BINARY = "./wazuh-keystore-testtool"
KEYSTORE_DB_PATH = "queue/keystore"

# Helper methods

def run_command(command):
    """ Runs a command using subprocess.Popen and returns the stdout. In case of failure, it logs the error and fails the test.

    Args:
        command (str): The command to run

    Returns:
        str: The stdout of the command
    """
    with Popen(command, stdout=PIPE, stderr=PIPE, shell=True) as process:
        stdout, stderr = process.communicate()
        if process.returncode != 0:
            LOGGER.error("Error running command: %s", command)
            LOGGER.error("stdout: %s", stdout.decode())
            LOGGER.error("stderr: %s", stderr.decode())
            pytest.fail()
    return stdout.decode()

def get_password():
    """ Runs the testtool to get the password from the keystore and returns it.

    Returns:
        str: The password stored in the keystore stripped of any leading/trailing whitespaces.
    """
    command = [KEYSTORE_TESTTOOL_BINARY, "-c", "indexer", "-k", "password"]
    command = " ".join(command)
    return run_command(command).strip()

def set_password(password):
    """ Sets the password in the keystore using the keystore binary and the value parameter.

    Args:
        password (str): The password to set in the keystore.
    """
    command = [KEYSTORE_BINARY, "-f", "indexer", "-k", "password", "-v", f"'{password}'"]
    command = " ".join(command)
    run_command(command)

def set_password_echo(password):
    """ Sets the password in the keystore using the keystore binary and the 'echo' command.

    Args:
        password (str): The password to set in the keystore.
    """
    command = ["echo",f"'{password}'", "|" , KEYSTORE_BINARY, "-f", "indexer", "-k", "password"]
    command = " ".join(command)
    run_command(command)

def set_password_from_file(password):
    """ Sets the password in the keystore using the keystore binary and the value from path parameter.

    Args:
        password (str): The password to set in the keystore.
    """
    with open("password.txt", "w", encoding='utf-8') as f:
        f.write(password)
    command = [KEYSTORE_BINARY, "-f", "indexer", "-k", "password", "-vp", "./password.txt"]
    command = " ".join(command)
    run_command(command)
    os.remove("password.txt")

def set_password_redirect_file(password):
    """ Sets the password in the keystore using the keystore binary and redirecting the value from a file.

    Args:
        password (str): The password to set in the keystore.
    """
    with open("password.txt", "w", encoding='utf-8') as f:
        f.write(password)
    command = [KEYSTORE_BINARY, "-f", "indexer", "-k", "password","<","./password.txt"]
    command = " ".join(command)
    run_command(command)
    os.remove("password.txt")

def set_password_cat_file(password):
    """ Sets the password in the keystore using the keystore binary and reading the value from a file with cat.

    Args:
        password (str): The password to set in the keystore.
    """
    with open("password.txt", "w", encoding='utf-8') as f:
        f.write(password)
    command = ["cat", "./password.txt", "|", KEYSTORE_BINARY, "-f", "indexer", "-k", "password"]
    command = " ".join(command)
    run_command(command)
    os.remove("password.txt")

def clear_password():
    """ This method clears the password stored in the keystore.
    """
    command = [KEYSTORE_BINARY, "-f", "indexer", "-k", "password", "-v", "NOT_USED_PASS"]
    command = " ".join(command)
    run_command(command)

# Fixtures

@pytest.fixture(autouse=True, scope='session')
def setup_teardown():
    """ Setup and teardown for all tests. The keystore database is removed after them. """
    # Setup

    # Move to root folder
    os.chdir(Path(__file__).parent.parent.parent.parent)

    yield

    # Teardown
    os.system(f"rm -rf {KEYSTORE_DB_PATH}")

# Tests

password_list = ["password",
                 "kdashf 781264723(/$%&)(IUGHB/)",
                 """~`R4+$b"Eç-öÇsý~ðe^î4"ôÙÆ-DXõ$ÁW"ô´C©~7ÙU9ZZ9[S£>KPû3ñ{Äñ¦}@ED×DCË`$Ï@©}¸ÉR2ÚðÑqí§XÄ(¬x%ã,ú»cf}céq%~Ð°n¾ëÜKÀ®;sÓí½(Ccô;zÙê³¯â¼{s""",
                 """"NñÚ?e2"CÀ !Û(z"û>ESÊ¥â½°|NØ3~}¬éØ#ÓÐ`\èï9¤ ¢,Ñ|`Éà©jqø!ßõ§JÐØæ"ê¢8åzL)-yE1ª58Ñõ×ùCd;©6^{Ý¬[Æ:n&F½²Ð 1á(Çt{*¤}^êt2H¬¢ñ0=âËàÕÐ>àBí"""]

insertion_methods = [set_password,
                     set_password_from_file,
                     set_password_redirect_file,
                     set_password_cat_file,
                     set_password_echo]

@pytest.mark.parametrize("password", password_list)
@pytest.mark.parametrize("insertion_method", insertion_methods)
def test_keystore_parameters(password, insertion_method):
    """ Verifies each password insertion method with different passwords.

    Args:
        password (str): The password to insert and verify in the keystore.
        insertion_method: The method to insert the password in the keystore.
    """
    insertion_method(password)
    pass_from_DB = get_password()
    clear_password()
    assert pass_from_DB == password


def run_get(family, key):
    """ Runs the keystore binary in read mode and returns its exit status and stdout.

    Unlike `run_command`, a non-zero exit status is a valid outcome here: it is how the CLI reports
    that the key is not set.

    Args:
        family (str): Column family to read from.
        key (str): Key to read.

    Returns:
        tuple[int, str]: Exit status and stripped stdout.
    """
    command = " ".join([KEYSTORE_BINARY, "-f", family, "-k", key, "-g"])
    with Popen(command, stdout=PIPE, stderr=PIPE, shell=True) as process:
        stdout, _ = process.communicate()
        return process.returncode, stdout.decode().strip()


@pytest.mark.parametrize("password", password_list)
def test_keystore_get_returns_the_stored_value(password):
    """ `-g` prints what was stored and exits 0.

    This is the read side the credential resolver needs: without it the CLI was write-only and
    nothing could answer "is this credential already in our own store?".
    """
    set_password(password)
    status, value = run_get("indexer", "password")
    clear_password()

    assert status == 0
    assert value == password


def test_keystore_get_of_an_unset_key_exits_non_zero():
    """ An unset key exits non-zero and prints nothing.

    It must not answer a default: a caller cannot otherwise tell "not set" from "set to whatever the
    default happens to be", which is what https://github.com/wazuh/wazuh/issues/39554 removed.
    """
    status, value = run_get("indexer", "a-key-that-was-never-set")

    assert status != 0
    assert value == ""


@pytest.mark.parametrize("args", [["-g"], ["-v", "something"]])
def test_keystore_version_key_is_reserved(args):
    """ `version` is the keystore's own format stamp: reading or writing it is refused by name. """
    set_password("any")
    command = " ".join([KEYSTORE_BINARY, "-f", "indexer", "-k", "version"] + args)
    with Popen(command, stdout=PIPE, stderr=PIPE, shell=True) as process:
        stdout, stderr = process.communicate()
        clear_password()
        assert process.returncode == 1
        assert stdout.decode().strip() == ""
        assert "The key 'version' is reserved by the keystore" in stderr.decode()


def test_keystore_get_rejects_a_value_argument():
    """ `-g` reads; combining it with a value to write is a usage error rather than a silent write. """
    command = " ".join([KEYSTORE_BINARY, "-f", "indexer", "-k", "password", "-g", "-v", "something"])
    with Popen(command, stdout=PIPE, stderr=PIPE, shell=True) as process:
        process.communicate()
        assert process.returncode != 0


def run_refused_write(args, stdin=b""):
    """ Seeds a value, runs a write the keystore binary is expected to refuse, and reads the key back.

    Args:
        args (list[str]): Arguments that follow `-f indexer -k password`.
        stdin (bytes): What the binary reads from its standard input.

    Returns:
        tuple[int, str, str, tuple[int, str]]: Exit status, stdout and stderr of the refused write, and
        the exit status and value `-g` reports afterwards.
    """
    set_password("kept-value")
    with Popen([KEYSTORE_BINARY, "-f", "indexer", "-k", "password"] + args,
               stdin=PIPE, stdout=PIPE, stderr=PIPE) as process:
        stdout, stderr = process.communicate(stdin)
        status = process.returncode
    stored = run_get("indexer", "password")
    clear_password()

    return status, stdout.decode(), stderr.decode(), stored


@pytest.mark.parametrize("content", ["\nsecond-line\n", "\n"])
def test_keystore_value_file_with_an_empty_first_line_is_refused(content, tmp_path):
    """ `-vp` takes the first line of the file: an empty one is an error, as it is on stdin.

    Storing it would leave the key unset while reporting success.
    """
    value_file = tmp_path / "value.txt"
    value_file.write_text(content, encoding='utf-8')

    status, stdout, stderr, stored = run_refused_write(["-vp", str(value_file)])

    assert status == 1
    assert "Error reading file." in stderr
    assert "Usage: wazuh-manager-keystore" in stdout
    assert stored == (0, "kept-value")


def test_keystore_value_file_that_is_empty_is_refused(tmp_path):
    """ `-vp` with a file that has no line at all is an error and changes nothing. """
    value_file = tmp_path / "value.txt"
    value_file.write_text("", encoding='utf-8')

    status, stdout, stderr, stored = run_refused_write(["-vp", str(value_file)])

    assert status == 1
    assert "Error reading file." in stderr
    assert "Usage: wazuh-manager-keystore" in stdout
    assert stored == (0, "kept-value")


def test_keystore_stdin_with_an_empty_first_line_is_refused():
    """ Without `-v` and `-vp` the value is the first line of stdin: an empty one is an error. """
    status, _, stderr, stored = run_refused_write([], stdin=b"\nsecond-line\n")

    assert status == 1
    assert "Error reading from stdin." in stderr
    assert stored == (0, "kept-value")


@pytest.mark.parametrize("args", [["-z"], ["-f", "indexer", "-k", "password", "-z", "-v", "something"]])
def test_keystore_unknown_option_is_named(args):
    """ An unknown option is reported by name, before anything is read or written. """
    command = " ".join([KEYSTORE_BINARY] + args)
    with Popen(command, stdout=PIPE, stderr=PIPE, shell=True) as process:
        _, stderr = process.communicate()
        assert process.returncode != 0
        assert "Unknown option: -z" in stderr.decode()


@pytest.mark.parametrize("value", ["-g", "-h", "-v", "-z", "--not-an-option"])
def test_keystore_value_may_start_with_a_dash(value):
    """ The argument after `-v` is the value, even when it is spelled like an option.

    `-v -g` stores `-g` (it is not a read), `-v -h` stores `-h` (it does not print the usage) and
    `-v -z` stores `-z` (it is not an unknown option).
    """
    with Popen([KEYSTORE_BINARY, "-f", "indexer", "-k", "password", "-v", value], stdout=PIPE, stderr=PIPE) as process:
        _, stderr = process.communicate()
        assert process.returncode == 0, stderr.decode()

    status, stored = run_get("indexer", "password")
    clear_password()

    assert status == 0
    assert stored == value
