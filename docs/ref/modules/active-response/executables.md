# Active Response Executables Reference

The Active Response executables shipped with the Wazuh agent: what each does on each platform, what
it reads from its input and what it logs, and how to write your own.

## Overview

Wazuh provides two Active Response executables, **`block-ip`** and **`disable-account`**.
`block-ip` has a platform-specific implementation for Unix/Linux, macOS and Windows, so the
inventory below lists four source variants; a given installation ships the ones built for its
platform (`disable-account` is not built on Windows). The installer places them in
`active-response/bin/` under the agent's installation directory, owned `root:wazuh` with mode
`0750`.

All of them read the message described in [JSON protocol](architecture.md#json-protocol) from
stdin, accept `enable` and `disable`, and on `enable` send `wazuh-execd` a `check_keys` line before
acting. Whether a response is reverted depends on the channel's `type`, not on the executable: each
one handles both commands.

## Executable Inventory

### 1. block-ip (Unix/Linux)

**Source**: `src/active-response/src/block-ip-unix.c`

**Purpose**: Blocks or unblocks `source.ip` on Linux, FreeBSD, OpenBSD and NetBSD. The method chain
is chosen when the binary is built for its operating system.

**Keys**: the IP address. For a response with a timeout it is written in its canonical form, in the key
and in the rules alike (`2001:0db8:0:0:0:0:0:1` and `2001:db8::1` are one key and one rule); a response
without timeout uses the address as received (hosts.deny always writes the canonical form).

**Methods** (tried in order; a method that is unavailable or fails passes to the next):

| Platform | Chain |
|---|---|
| Linux | firewalld → iptables → hosts.deny → route |
| FreeBSD | ipfw → pf → hosts.deny → route |
| OpenBSD | pf → hosts.deny → route |
| NetBSD | npf → hosts.deny → route |

| Method | Block (enable) | Unblock (disable) | Preconditions |
|---|---|---|---|
| firewalld | `firewall-cmd --add-rich-rule "rule family=ipv4 source address=192.168.1.100 drop"` (`ipv6` for an IPv6 address) | `--remove-rich-rule` with the same rule | `firewall-cmd` found and `systemctl is-active firewalld` answers `active`; retried up to 4 times with a growing pause |
| iptables | A response with a timeout: `iptables -I INPUT -s 192.168.1.100 -j wazuh-active-response` and the same on `FORWARD` (`ip6tables` for IPv6), unless `iptables -C` finds that rule already there. The `wazuh-active-response` chain is created when missing, with a single `-j DROP` (appended again if the chain was flushed); if it cannot be made to drop, no block is inserted and the method fails. Each block is a rule of its own inserted at the top of `INPUT` and `FORWARD`, so it keeps its place among your rules; its target tells it apart from an identical `-s 192.168.1.100 -j DROP` of yours, which is neither taken for it nor removed. The `wazuh-active-response` chain and the rules that jump to it are reserved for block-ip: do not add rules to the chain or jumps to it. Requires `iptables -C` (upstream 1.4.11 and later; backported to RHEL 6's 1.4.7); without it, every timed block falls through to the next method. If a check keeps finding the xtables lock taken (iptables before 1.8 does not wait for it), that rule is not inserted (the other chain's still is) and the method fails, so the next method blocks the address too; the reversal removes what is there of both. A response without a timeout, never reverted, inserts `iptables -I INPUT -s 192.168.1.100 -j DROP` (and on `FORWARD`) every time, so a timed block of the same address, a rule of its own, removes only itself | A response with a timeout: `-C` then `-D` of the same rule on each chain (a rule already gone is not a failure); the chain stays. Without a timeout: `-D` | `iptables` / `ip6tables` found |
| ipfw | `ipfw -q table 00001 add 192.168.1.100`; creates rules `00001` denying traffic from and to `table(00001)` when `ipfw show` lacks them | `ipfw -q table 00001 delete 192.168.1.100` | `ipfw` found |
| pf | `pfctl -t wazuh_fwtable -T add 192.168.1.100`, then `pfctl -k 192.168.1.100` | `pfctl -t wazuh_fwtable -T delete 192.168.1.100` | `pfctl` found, `/dev/pf` present, `pfctl -s info` reports `Status: Enabled` |
| npf | `npfctl table wazuh_blacklist add 192.168.1.100` | `npfctl table wazuh_blacklist del 192.168.1.100` | `npfctl` found, `npfctl show` reports filtering active and a `wazuh_blacklist` table |
| hosts.deny | appends `ALL:192.168.1.100` to `/etc/hosts.deny`; FreeBSD appends `ALL : 192.168.1.100 : deny` to `/etc/hosts.allow`. The address is written in its canonical form, and a file that already holds that exact line is left as it is | removes only the lines identical to that rule; a line of your own that merely contains the address is kept | the file exists |
| route | Linux: `route add 192.168.1.100 reject`; BSD: `route -q add 192.168.1.100 127.0.0.1 -blackhole` | Linux: `route del 192.168.1.100 reject`; FreeBSD: `route -q delete 192.168.1.100 127.0.0.1 -blackhole`; OpenBSD/NetBSD: `route -q delete 192.168.1.100` | `route` found |

**Responses with a timeout (Linux)**: `block-ip` records which methods applied each one, in
`active-response/block-ip/<address>` under the installation directory, one line per method: its name,
and `1` if the block added the rule or `0` if the rule was there before it (a firewalld rich rule or a
hosts.deny line of a block without timeout, or of yours). The reversal removes, in each recorded method,
the rule the block added, leaves a rule that was there before, and tries no other method, so an
identical rule of a block without timeout or of yours elsewhere is not removed. A rule already gone (a
reboot without a saved rule set) counts as removed. If a rule cannot be removed, or whether it is there
cannot be told (the xtables lock kept taken), the reversal exits with failure and keeps the record of
what is left, for wazuh-execd to try again. iptables is recorded also when it failed with the rule in
place on one chain only, not when it placed nothing (no permission to change the rules). A block that
no method applied is recorded as `none`, and its reversal removes nothing. A response applied again
keeps what the record says about a method already in it. Without a record (one that could not be
written, which is logged, or read), the reversal tries the methods in order, as before. A response
without a timeout is never recorded.

pf's `wazuh_fwtable` table, npf's `wazuh_blacklist` table and their block rules are not created by
`block-ip`; ipfw's table rules are. firewalld, iptables and hosts.deny take a lock directory under `active-response/bin/`
(`block-ip-lock`, `block-ip-hostsdeny-lock`) so two runs do not edit the firewall at once.

**Input validation**: after the key exchange, `source.ip` must parse as a numeric IPv4 or IPv6
address (`getaddrinfo` without name resolution), otherwise `Invalid IP address: '<value>'`.

**Logging**: `logs/active-responses.log` under the agent's installation directory.

---

### 2. block-ip (macOS)

**Source**: `src/active-response/src/block-ip-macos.c`

**Purpose**: Blocks or unblocks `source.ip` using macOS-specific mechanisms.

**Keys**: the IP address.

**Methods** (tried in order):

| Priority | Method | Tool | Command Example |
|----------|--------|------|-----------------|
| 1 | pf | `pfctl` | `pfctl -t wazuh_fwtable -T add 192.168.1.100` |
| 2 | route | `route` | IPv4: `route -q add 192.168.1.100 127.0.0.1 -blackhole` · IPv6: `route -q add -inet6 2001:db8::1 ::1 -blackhole` |

**macOS-Specific Details**:
- **PF Table**: Uses table name `wazuh_fwtable`
- **Connection Killing**: When blocking, also kills existing connections: `pfctl -k 192.168.1.100`. Best effort: a failure here is not reported.
- **Table Precondition**: The `wazuh_fwtable` table and its block rules are a one-time setup owned by the administrator, the same way `wazuh_blacklist` is for `npf` on NetBSD. `block-ip` does not use a PF anchor file, never edits `/etc/pf.conf` and never reloads the packet filter ruleset: if the table is absent it declines and the next method in the chain is tried. The macOS package does not apply or announce it — `install.sh`'s notice runs at package build time, not on the endpoint — so it has to be applied by hand.
- **Fallback**: Falls back to a `route` blackhole if `pf` is unavailable, not enabled or missing its table — the same no-configuration-needed fallback the Unix/Linux chain has, so a stock macOS install (pf disabled) still blocks the address
- **No hosts.deny**: unlike the Unix/Linux binary, the macOS one does not use `/etc/hosts.deny`. macOS has no TCP wrappers, so a line there blocks nothing, even when the file exists
- **hosts.deny entries left by a 5.0.0 pre-release**: pre-releases appended `ALL:<IP>` to `/etc/hosts.deny` when the file existed and reported the address as blocked. An unblock removes that line if it is still there, only when it is exactly `ALL:<IP>`, with the address as received or in its canonical form; a line of your own that merely contains the address is kept. Finding one or not does not change the result of the unblock, which still goes through the chain. A line whose unblock never came (`wazuh-execd` killed, or a stateless response) stays until the same address is blocked and unblocked again, or until you delete it by hand
- **Unblocking**: `pf` declines when the address is not in its table (`pfctl` reports `0/1 addresses deleted.`), so the unblock reaches `route`. Without this a block applied by `route` would never be lifted once `pf` became available.
- **route results**: `route` exits 0 whatever happens, so the result is read from its stderr; `File exists` on a block and `not in table` on an unblock count as success.
- **Permissions**: Requires root privileges

**Example pf.conf setup** (added by the administrator, then `sudo pfctl -f /etc/pf.conf`):
```
# /etc/pf.conf
table <wazuh_fwtable> persist
block in quick from <wazuh_fwtable> to any
block out quick from any to <wazuh_fwtable>
```

**Input validation**: same as the Unix/Linux binary.

**Logging**: `/Library/Ossec/logs/active-responses.log`

---

### 3. block-ip (Windows)

**Source**: `src/active-response/src/block-ip-windows.c`

**Purpose**: Blocks or unblocks `source.ip` using Windows firewall mechanisms. Installed as
`active-response\bin\block-ip.exe`; a channel `executable` of `block-ip` finds it, because
`wazuh-execd` appends `.exe` to a name without a `.`.

**Keys**: the IP address.

**Method**: netsh (Windows Firewall) only. There is no fallback: a route can't filter inbound connections, so it can't block an address.

| Method | Tool | Command Example |
|--------|------|-----------------|
| netsh | `netsh.exe` | `netsh advfirewall firewall add rule name="WAZUH ACTIVE RESPONSE BLOCKED IP" interface=any dir=in action=block remoteip=192.168.1.100/32` (plus a matching `dir=out` rule) |

The `remoteip` prefix matches the address family: `/32` for IPv4 and `/128` for IPv6.

**Windows-Specific Details**:
- **Firewall Rules**: Creates rules named `"WAZUH ACTIVE RESPONSE BLOCKED IP"`, one inbound (`dir=in`) and one outbound (`dir=out`). A failed outbound rule is logged and does not fail the block.
- **Is the block enforced?** Windows only applies the rules on networks whose firewall profile is on, and only if Group Policy lets local rules apply. After adding the rules, `block-ip` checks the profiles of the networks in use (`INetFwPolicy2::CurrentProfileTypes`):
  - Firewall state per profile: the Group Policy value (`EnableFirewall` under `HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\<Domain|Private|Public>Profile`) when set, otherwise the local setting (`INetFwPolicy2::FirewallEnabled`). Group Policy wins over the local setting in both directions. For Private and Public, the older `StandardProfile` key is read instead only when neither the `PrivateProfile` nor the `PublicProfile` key exists, which is when Windows applies it.
  - Local rules: `INetFwPolicy2::LocalPolicyModifyState`. A Group Policy with *Apply local firewall rules: No* (`AllowLocalPolicyMerge` = 0) makes Windows ignore the rules `block-ip` adds. When the networks in use differ (`S_FALSE`), the profiles with `AllowLocalPolicyMerge` = 0 in their Group Policy key (the same key the firewall state was read from) are named; if none is, the block is reported as unconfirmed. A profile that blocks all inbound connections also makes the profiles differ, so a block on such a host is reported as unconfirmed even though it is in place.

  The block is reported as done (`[INFO] Method=netsh Action=success Details=IP <ip> successfully blocked`, exit `0`) only when the firewall is on and local rules apply for **every** network in use. Otherwise `block-ip` logs `[ERROR] Method=netsh Action=not_enforced` with one of these causes, and exits with a failure, which `wazuh-execd` logs in `ossec.log` as `Active response command '<path>\block-ip.exe' reported failure (exit code -1).`:
  - `is not blocked: Windows Firewall is off for the networks in use (profiles: <names>)`
  - `is not blocked on every network in use: Windows Firewall is off for some of them (profiles: <names>)`
  - `is not blocked: Group Policy doesn't apply local firewall rules to the networks in use`
  - `is not blocked on every network in use: Group Policy doesn't apply local firewall rules to some of them (profiles: <names>)`
  - `may not be blocked on every network in use: the firewall policy differs between them`
  - `may not be blocked: ... the firewall state of the networks in use can't be read`

  The chain then adds `[WARNING] Method=netsh Action=invalid_state`, as for any method that doesn't apply. The rules are kept in every case, so they take effect if the cause goes away before the unblock: for a stateful response the unblock at its timeout removes them; a stateless response has no unblock, so they stay, as any stateless block does.
  - Policy set through MDM (Intune Firewall CSP) is not read: only Group Policy and the local setting are.
- **Input validation**: `source.ip` must consist only of the characters of a numeric IPv4 address, or of hex digits, `:` and `.` for IPv6, 2 to 45 characters long, so nothing else reaches the netsh command line.
- **Permissions**: Requires Administrator privileges

**Removal**:

Unblock removes the netsh rules whether or not the firewall is on, since they may have been added while it was on:
- netsh: `netsh advfirewall firewall delete rule name="WAZUH ACTIVE RESPONSE BLOCKED IP" remoteip=192.168.1.100/32`; for an IPv6 address the `/128` rule and then a `/32` rule, the prefix older agents wrote for IPv6

The unblock logs `IP <ip> successfully unblocked` if a rule was removed; if nothing matched, a warning is logged (the IP may already be unblocked). It exits `0` in both cases.

**Logging**: `C:\Program Files (x86)\ossec-agent\active-response\active-responses.log`

---

### 4. disable-account (Linux, macOS)

**Source**: `src/active-response/src/disable-account.c`

**Purpose**: Locks or unlocks the local account named in `user.name`.

**Keys**: the user name.

**Implementation**:

| Platform | Enable (lock the account) | Disable (unlock the account) |
|----------|--------------------------|---------------------------|
| Linux | `passwd -l -- <username>` | `passwd -u -- <username>` |
| macOS | `pwpolicy -u <username> -disableuser` | `pwpolicy -u <username> -enableuser` |

On any other system (the binary is also built on the BSDs) it logs `Invalid system: '<name>'` and
exits with failure.

**Input validation**: `user.name` must be 1 to 256 characters from `A-Z`, `a-z`, `0-9`, `.`, `_`,
`-` and `$`, must not start with `-`, and must not be `root`; otherwise `Cannot read 'user.name'
from data or invalid username format`. The name is not checked against the account database: an
account that does not exist makes `passwd` or `pwpolicy` fail, which is logged as
`Command '<path>' failed to disable the account '<username>' (exit code <n>): <first output line>`
(`enable` instead of `disable` when unlocking).

**Limitations**:
- **Existing Sessions**: Locking the account does not end the user's existing sessions
- **Local accounts only**: a name qualified with `@realm` is rejected

**Logging**: `logs/active-responses.log` under the agent's installation directory.

---

## Agent Restart and Reload

There is no restart or reload executable: agent restart and reload are `agent_restart` /
`agent_reload` tasks of the [Control Module](../control/README.md).

---

## Common Features

### Input and keys

The message format, the `check_keys` line and execd's `continue` / `abort` answer are specified in
[JSON protocol](architecture.md#json-protocol); how execd uses the keys is in
[Deduplication and timeouts](architecture.md#deduplication-and-timeouts). The keys are exchanged on
`enable` only.

### Logging

Every executable appends to `active-responses.log`, one line per message:

```
<YYYY/MM/DD HH:MM:SS> <path>: <message>
```

`<path>` is the executable as execd started it (`active-response/bin/block-ip`). A `block-ip` run
logs `Starting`, the input line, the `check_keys` line and execd's answer, then one line per method
in the form `[<LEVEL>] Method=<method> Action=<action> Details=<details>`, and `Ended`:

```
2026/03/31 15:30:45 active-response/bin/block-ip: Starting
2026/03/31 15:30:45 active-response/bin/block-ip: {"source":{"ip":"192.168.1.100"},"wazuh":{"active_response":{...}},"command":"enable"}
2026/03/31 15:30:45 active-response/bin/block-ip: {"version":1,"origin":{"name":"block-ip","module":"active-response"},"command":"check_keys","parameters":{"keys":["192.168.1.100"]}}
2026/03/31 15:30:45 active-response/bin/block-ip: {"source":{"ip":"192.168.1.100"},"wazuh":{"active_response":{...}},"command":"continue"}
2026/03/31 15:30:45 active-response/bin/block-ip: [INFO] Method=firewalld Action=start Details=Attempting method: firewalld (lock=yes)
2026/03/31 15:30:46 active-response/bin/block-ip: [INFO] Method=firewalld Action=success Details=IP 192.168.1.100 successfully blocked
2026/03/31 15:30:46 active-response/bin/block-ip: Ended
```

### Error Handling

| Situation | Log line | Exit |
|---|---|---|
| No input, or input that is not JSON with a string `command` and a `wazuh` object | `Cannot read input from stdin` / `Invalid input format` | failure |
| `command` other than `enable` / `disable` | `Invalid value of 'command'` | failure |
| Missing field | `Cannot read 'source.ip' from data` / `Cannot read 'user.name' from data or invalid username format` | failure |
| execd answers `abort` | `Aborted` | success |
| A `block-ip` method unavailable or failing | `[WARNING] Method=<m> Action=<a> …` with `<a>` `skipped`, `failed` or `invalid_state`, then the next method | — |
| Every `block-ip` method failed | `WARNING: All <n> firewall methods failed or unavailable (<u> unavailable, <e> execution errors)` | failure |

Success is exit status `0`; failure is `OS_INVALID` (`-1`, exit status 255 on Unix), which
`wazuh-execd` logs as `Active response command '<path>' reported failure (exit code <n>).`

---

## Custom Active Response Scripts

Users can create custom Active Response scripts following these guidelines:

### Requirements

1. **Location**: Place the file in `active-response/bin/` under the agent's installation directory; its file name is the channel's `executable`, exactly (on Windows, `.exe` is appended when the name has no `.`)
2. **Executable**: Owner `root:wazuh`, mode `0750`, with a proper shebang line (e.g. `#!/bin/bash` or `#!/usr/bin/python3`) on Unix
3. **JSON Input**: Read **one line** from stdin using `read -r` (bash) or `sys.stdin.readline()` (Python)
4. **Keys**: On `enable`, write one `check_keys` line on stdout and read execd's answer as a second line; without it a stateful response is never reverted
5. **Commands**: Support both `enable` and `disable`
6. **Exit Codes**: Return 0 on success, non-zero on failure
7. **Logging**: Write to `logs/active-responses.log`
8. **Run time**: Bound your own run time: execd waits for the script to exit and runs one at a time

### Example 1: Stateful Bash Script (FIM Response)

This example demonstrates a complete stateful Active Response script for FIM events:

```bash
#!/bin/bash
# Custom Active Response for FIM events
# Save as: /var/ossec/active-response/bin/custom-fim-response

# Log file path
LOG_FILE="/var/ossec/logs/active-responses.log"

# Function to write log messages
log_message() {
    local timestamp=$(date '+%Y/%m/%d %H:%M:%S')
    echo "$timestamp $(basename $0): $1" >> "$LOG_FILE"
}

# Function to send keys for stateful deduplication
send_keys() {
    local keys=$1
    local script_name=$(basename "$0")

    # Build keys message
    local keys_msg="{\"version\":1,\"origin\":{\"name\":\"$script_name\",\"module\":\"active-response\"},\"command\":\"check_keys\",\"parameters\":{\"keys\":[$keys]}}"

    log_message "Sending keys: $keys_msg"
    echo "$keys_msg"

    # Read response from execd
    read -r response
    log_message "Received response: $response"

    # Check if we should continue or abort
    local cmd=$(echo "$response" | jq -r '.command // empty')
    if [ "$cmd" = "abort" ]; then
        log_message "Duplicate detected, aborting execution"
        exit 0
    elif [ "$cmd" = "continue" ]; then
        log_message "Continuing execution"
        return 0
    else
        log_message "Invalid response from execd: $response"
        exit 1
    fi
}

log_message "Starting script"

# CRITICAL: Use 'read -r' to read ONE line, NOT '$(</dev/stdin)'
# Using $(</dev/stdin) causes deadlock with execd
read -r INPUT
log_message "Received input (${#INPUT} bytes)"

# Parse JSON fields
COMMAND=$(echo "$INPUT" | jq -r '.command // empty')
AR_TYPE=$(echo "$INPUT" | jq -r '.wazuh.active_response.type // empty')
FILE_PATH=$(echo "$INPUT" | jq -r '.file.path // empty')

log_message "Command: $COMMAND, Type: $AR_TYPE, File: $FILE_PATH"

# Validate command
if [ -z "$COMMAND" ]; then
    log_message "ERROR: No command found in input"
    exit 1
fi

case "$COMMAND" in
    enable)
        log_message "Executing enable command"

        # For stateful responses, implement keys protocol
        if [ "$AR_TYPE" = "stateful" ]; then
            # JSON-encode the key: a path may contain quotes or backslashes
            KEYS=$(jq -cn --arg key "$FILE_PATH" '$key')
            send_keys "$KEYS"
        fi

        # Execute your custom action here
        log_message "ACTION: Processing file $FILE_PATH"
        # Example: Quarantine file, send alert, create backup, etc.

        log_message "Enable command completed successfully"
        ;;

    disable)
        log_message "Executing disable command"

        # Revert the action
        log_message "ACTION: Reverting action for file $FILE_PATH"
        # Example: Remove backup, restore file, etc.

        log_message "Disable command completed successfully"
        ;;

    *)
        log_message "ERROR: Invalid command '$COMMAND'"
        exit 1
        ;;
esac

log_message "Script finished successfully"
exit 0
```

### Example 2: Python Script

This example uses a custom Python script:

```python
#!/usr/bin/python3
# Save as: /var/ossec/active-response/bin/custom-ar

import os
import sys
import json
import datetime
from pathlib import PureWindowsPath, PurePosixPath
import platform

if os.name == 'nt':
    LOG_FILE = "C:\\Program Files (x86)\\ossec-agent\\active-response\\active-responses.log"
elif platform.system() == 'Darwin':
    LOG_FILE = "/Library/Ossec/logs/active-responses.log"
else:
    LOG_FILE = "/var/ossec/logs/active-responses.log"

ENABLE_COMMAND = 0
DISABLE_COMMAND = 1
CONTINUE_COMMAND = 2
ABORT_COMMAND = 3

OS_SUCCESS = 0
OS_INVALID = -1

class message:
    def __init__(self):
        self.alert = ""
        self.command = 0


def write_debug_file(ar_name, msg):
    with open(LOG_FILE, mode="a") as log_file:
        ar_name_posix = str(PurePosixPath(PureWindowsPath(ar_name[ar_name.find("active-response"):])))
        log_file.write(str(datetime.datetime.now().strftime('%Y/%m/%d %H:%M:%S')) + " " + ar_name_posix + ": " + msg +"\n")


def setup_and_check_message(argv):

    # get alert from stdin
    input_str = sys.stdin.readline()

    write_debug_file(argv[0], input_str)

    try:
        data = json.loads(input_str)
    except ValueError:
        write_debug_file(argv[0], 'Decoding JSON has failed, invalid input format')
        message.command = OS_INVALID
        return message

    message.alert = data

    command = data.get("command")

    if command == "enable":
        message.command = ENABLE_COMMAND
    elif command == "disable":
        message.command = DISABLE_COMMAND
    else:
        message.command = OS_INVALID
        write_debug_file(argv[0], 'Not valid command: ' + str(command))

    return message


def send_keys_and_check_message(argv, keys):

    # build and send message with keys
    keys_msg = json.dumps({"version": 1,"origin":{"name": os.path.basename(argv[0]),"module":"active-response"},"command":"check_keys","parameters":{"keys":keys}})

    write_debug_file(argv[0], keys_msg)

    print(keys_msg)
    sys.stdout.flush()

    # read the response of previous message
    input_str = sys.stdin.readline()

    write_debug_file(argv[0], input_str)

    try:
        data = json.loads(input_str)
    except ValueError:
        write_debug_file(argv[0], 'Decoding JSON has failed, invalid input format')
        return OS_INVALID

    action = data.get("command")

    if "continue" == action:
        ret = CONTINUE_COMMAND
    elif "abort" == action:
        ret = ABORT_COMMAND
    else:
        ret = OS_INVALID
        write_debug_file(argv[0], "Invalid value of 'command'")

    return ret


def main(argv):

    write_debug_file(argv[0], "Started")

    # validate json and get command
    msg = setup_and_check_message(argv)

    if msg.command < 0:
        sys.exit(OS_INVALID)

    if msg.command == ENABLE_COMMAND:

        """ Start Custom Key
        At this point, it is necessary to select the keys from the alert and add them into the keys array.
        """

        alert = msg.alert

        source_ip = alert.get("source", {}).get("ip", "unknown")
        keys = [source_ip]

        """ End Custom Key """

        action = send_keys_and_check_message(argv, keys)

        # if necessary, abort execution
        if action != CONTINUE_COMMAND:

            if action == ABORT_COMMAND:
                write_debug_file(argv[0], "Aborted")
                sys.exit(OS_SUCCESS)
            else:
                write_debug_file(argv[0], "Invalid command")
                sys.exit(OS_INVALID)

        """ Start Custom Action Enable """

        # Replace this section with your custom action
        with open("ar-test-result.txt", mode="a") as test_file:
            test_file.write("Active response triggered for: <" + str(keys) + ">\n")

        """ End Custom Action Enable """

    elif msg.command == DISABLE_COMMAND:

        """ Start Custom Action Disable """

        # Replace this section with your disable action
        try:
            os.remove("ar-test-result.txt")
        except FileNotFoundError:
            write_debug_file(argv[0], "File not found, nothing to remove")

        """ End Custom Action Disable """

    else:
        write_debug_file(argv[0], "Invalid command")

    write_debug_file(argv[0], "Ended")

    sys.exit(OS_SUCCESS)


if __name__ == "__main__":
    main(sys.argv)
```

`ar-test-result.txt` is relative to the working directory, which execd sets to the agent's
installation directory.

**Customization Guide**:

1. **Custom Keys** (between `Start Custom Key` and `End Custom Key`): define which fields identify
   the action; execd treats two responses with the same keys as the same action
   ```python
   # Example: Use IP and username as keys
   source_ip = alert.get("source", {}).get("ip", "unknown")
   username = alert.get("user", {}).get("name", "unknown")
   keys = [source_ip, username]
   ```

2. **Enable Action** (`Start Custom Action Enable`): replace with your custom action
   ```python
   # Example: Add firewall rule, lock account, etc.
   subprocess.run(["iptables", "-I", "INPUT", "-s", source_ip, "-j", "DROP"])
   ```

3. **Disable Action** (`Start Custom Action Disable`): implement the reversion
   ```python
   # Example: Remove firewall rule, unlock account, etc.
   subprocess.run(["iptables", "-D", "INPUT", "-s", source_ip, "-j", "DROP"])
   ```

### Installation

```bash
# Bash script (Example 1)
sudo cp custom-fim-response.sh /var/ossec/active-response/bin/custom-fim-response
sudo chmod 750 /var/ossec/active-response/bin/custom-fim-response
sudo chown root:wazuh /var/ossec/active-response/bin/custom-fim-response

# Python script (Example 2)
sudo cp custom-ar.py /var/ossec/active-response/bin/custom-ar
sudo chmod 750 /var/ossec/active-response/bin/custom-ar
sudo chown root:wazuh /var/ossec/active-response/bin/custom-ar
```

### Best Practices

- **⚠️ stdin Reading**: ALWAYS read one line (`read -r INPUT` in bash, `sys.stdin.readline()` in Python), never to end of file (`$(</dev/stdin)`): execd keeps stdin open while it waits for your `check_keys` line, so reading to EOF deadlocks
- **Path Processing**: Use `PurePosixPath(PureWindowsPath())` for cross-platform path handling
- **Validate Input**: Check JSON structure and required fields before processing
- **Implement Deduplication**: For stateful scripts, always send the keys
- **Field paths**: Read fields at the paths the monitored event uses (`source.ip`, `user.name`, `file.path`, …) and the response metadata under `wazuh.active_response`
- **Log Everything**: Detailed logging to `active-responses.log` aids troubleshooting
- **Test Thoroughly**: Test both enable and disable commands with real alerts
- **Handle Errors**: Gracefully handle missing fields, invalid JSON, and failed operations
- **Use Absolute Paths**: Don't rely on PATH environment variable for external commands
- **Python3**: Ensure Python 3 is installed on all agents before deployment
- **Dependencies**: Document any required libraries or external tools (e.g., `jq` for bash)

---

## Testing Active Response Scripts

### Manual Testing

Run an executable as execd would, from the installation directory. An `enable` reads two lines —
the message, then execd's answer to its `check_keys` line — so give it both:

```bash
cd /var/ossec

# Test enable command
printf '%s\n' \
  '{"wazuh":{"active_response":{"name":"block-ip","executable":"block-ip","type":"stateless"}},"source":{"ip":"192.168.1.100"},"command":"enable"}' \
  '{"wazuh":{"active_response":{"name":"block-ip","executable":"block-ip","type":"stateless"}},"source":{"ip":"192.168.1.100"},"command":"continue"}' \
  | active-response/bin/block-ip

# Test disable command (one line: no key exchange on disable)
echo '{"wazuh":{"active_response":{"name":"block-ip","executable":"block-ip","type":"stateless"}},"source":{"ip":"192.168.1.100"},"command":"disable"}' | \
  active-response/bin/block-ip
```

The messages above are stateless, so `block-ip` adds and removes the plain `DROP` rule. To test the
rules of a block with a timeout, as `wazuh-execd` reverts it, use `"type":"stateful","stateful_timeout":600`
in the three lines: a stateless `disable` does not remove a timed block, nor the other way round.

### Verify Firewall Changes

**Linux (iptables)**:
```bash
iptables -L INPUT -n | grep 192.168.1.100
```

**Linux (firewalld)**:
```bash
firewall-cmd --list-rich-rules | grep 192.168.1.100
```

**macOS (pf)**:
```bash
pfctl -t wazuh_fwtable -T show
```

**Windows (netsh)**:
```powershell
netsh advfirewall firewall show rule name="WAZUH ACTIVE RESPONSE BLOCKED IP"
```

### Check Logs

```bash
tail -f /var/ossec/logs/active-responses.log
```

---

## See Also

- [Active Response README](README.md) - Module overview and features
- [Architecture](architecture.md) - Technical implementation details
- [Control Module](../control/README.md) - Agent restart/reload (separated in v5.0)
