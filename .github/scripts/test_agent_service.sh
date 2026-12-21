#!/bin/bash

# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) Wazuh Inc.
#
# This program is free software; you can redistribute it
# and/or modify it under the terms of the GNU General Public
# License (version 2) as published by the FSF - Free Software
# Foundation.

# Verify the packaged unit with only wazuh-control available as an executable.
# systemd-analyze reads the unit without starting any services.
set -eu

init_dir="$(cd "$(dirname "$0")/../../src/init" && pwd)"
root="$(mktemp -d)"
trap 'rm -rf "$root"' EXIT
units="$root/etc/systemd/system"
mkdir -p "$units" "$root/var/ossec/bin"
for target in sysinit basic shutdown; do
    printf '[Unit]\nDescription=%s\n' "$target" > "$units/$target.target"
done
install -m 0750 "$init_dir/wazuh-client.sh" "$root/var/ossec/bin/wazuh-control"
sed 's:WAZUH_HOME_TMP:/var/ossec:g' "$init_dir/templates/wazuh-agent.service" > "$units/wazuh-agent.service"

systemd-analyze verify --root="$root" wazuh-agent.service
