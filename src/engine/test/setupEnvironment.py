#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later

import os
import pwd
import shutil
import argparse
import subprocess
from pathlib import Path


def setup_engine(engine_src_dir, environment_dir):
    schemas = ["wazuh-logpar-overrides", "engine-schema", "allowed-fields"]

    for schema in schemas:
        print(f"Copying schema {schema}")
        schema_dir = os.path.join(environment_dir, 'store/schema', schema)
        os.makedirs(schema_dir, exist_ok=True)
        schema_json_path = os.path.join(engine_src_dir, 'ruleset/schemas', f'{schema}.json')
        shutil.copy(schema_json_path, os.path.join(schema_dir, '0'))

    dirs_to_create = [
        os.path.join(environment_dir, 'queue/sockets'),
        os.path.join(environment_dir, 'queue/keystore'),
        os.path.join(environment_dir, 'kvdb'),
        os.path.join(environment_dir, 'logs'),
        os.path.join(environment_dir, 'outputs'),  # For CM/CTI output files
        os.path.join(environment_dir, 'content')
    ]

    for directory in dirs_to_create:
        os.makedirs(directory, exist_ok=True)

    # Copy timezone database
    tzdb_path = Path(engine_src_dir) / '..' / 'external' / 'tzdata'
    tzdb_dest = Path(environment_dir) / 'tzdb' / 'iana'
    print(f"Copying timezone database from {tzdb_path} to {tzdb_dest}")
    if not tzdb_path.exists():
        print(f"Error: TZDB in {tzdb_path} does not exist, download the dependencies first")
        exit(1)
    shutil.copytree(tzdb_path, tzdb_dest, dirs_exist_ok=True)

    # Copy engine binary
    engine_bin = Path(engine_src_dir) / '..' / 'build' / 'engine' / 'wazuh-engine'
    engine_bin_dest = Path(environment_dir) / 'wazuh-engine'
    print(f"Copying from {engine_bin} to {engine_bin_dest}")
    # If source not exists, show error message
    if not engine_bin.exists():
        print(f"Error: {engine_bin} not exists, compile the engine first")
        exit(1)
    shutil.copy(engine_bin, engine_bin_dest)

    # The indexer connector reads its credentials from <home>/queue/keystore and refuses to start
    # without them. The engine runs from this directory, and the test indexer does not check them.
    keystore_bin = Path(engine_src_dir) / '..' / 'build' / 'bin' / 'wazuh-manager-keystore'
    if not keystore_bin.exists():
        print(f"Error: {keystore_bin} not exists, compile the manager first")
        exit(1)

    # Run as root, the keystore binary switches to the wazuh-manager account before it opens the
    # database, so the directory it writes into has to belong to that user; a sandbox created by
    # root is not writable by it. Where that account does not exist the binary keeps its
    # privileges, and a non-root sandbox already belongs to the caller.
    if os.geteuid() == 0:
        try:
            runtime_user = pwd.getpwnam('wazuh-manager')
        except KeyError:
            runtime_user = None

        if runtime_user is not None:
            keystore_dir = os.path.join(environment_dir, 'queue/keystore')
            # follow_symlinks=False only covers the last component: with <env>/queue itself a symlink the
            # chown would land on whatever it points at, so the resolved path is checked against the sandbox.
            sandbox = os.path.realpath(environment_dir)
            if os.path.commonpath([sandbox, os.path.realpath(keystore_dir)]) != sandbox:
                print(f"Error: {keystore_dir} resolves outside {sandbox}, refusing to change its owner")
                exit(1)
            os.chown(keystore_dir, runtime_user.pw_uid, runtime_user.pw_gid, follow_symlinks=False)

    for key, value in (('username', 'test-user'), ('password', 'test-password')):
        subprocess.run([str(keystore_bin), '-f', 'indexer', '-k', key], input=value, text=True, check=True,
                       env={**os.environ, 'WAZUH_MANAGER_HOME': environment_dir})


def main():
    parser = argparse.ArgumentParser(description='Setup engine directories.')
    parser.add_argument('-e', '--environment', help='Environment directory')

    args = parser.parse_args()

    environment_directory = args.environment
    if environment_directory is None:
        print("environment_directory is optional. For default is wazuh directory. Usage: python script.py -e <environment_directory>")

    SCRIPT_DIR = os.path.dirname(os.path.realpath(__file__))
    ENGINE_SRC_DIR = os.path.join(SCRIPT_DIR, '../')
    WAZUH_DIR = os.path.realpath(os.path.join(SCRIPT_DIR, '../../../'))
    ENVIRONMENT_DIR = environment_directory or os.path.join(WAZUH_DIR, 'environment')
    ENVIRONMENT_DIR = str(Path(ENVIRONMENT_DIR).resolve())

    setup_engine(ENGINE_SRC_DIR, ENVIRONMENT_DIR)


if __name__ == "__main__":
    main()
