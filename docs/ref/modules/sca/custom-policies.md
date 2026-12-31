# Creating custom SCA policies

When creating custom SCA policy files, you need to consider the following four sections, although not all of them are required.

## Policy file sections

| Section       | Required |
|--------------|----------|
| policy       | Yes      |
| requirements | No       |
| variables    | No       |
| checks       | Yes      |

---

## SCA policy example

```yaml
# Security Configuration Assessment
# Audit for UNIX systems
# Copyright (C) Wazuh Inc.
#
# This program is free software; you can redistribute it
# and/or modify it under the terms of the GNU General Public
# License (version 2) as published by the FSF - Free Software
# Foundation

policy:
  id: "unix_audit"
  file: "sca_unix_audit.yml"
  name: "System audit for Unix based systems"
  description: "Guidance for establishing a secure configuration for Unix based systems."
  references:
    - https://www.ssh.com/ssh/

requirements:
  name: "Check that the SSH service and password-related files are present on the system"
  description: "Requirements for running the SCA scan against the Unix based systems policy."
  condition: any
  rules:
    - 'f:$sshd_file'
    - 'f:/etc/passwd'
    - 'f:/etc/shadow'

variables:
  $sshd_file: /etc/ssh/sshd_config
  $pam_d_files: /etc/pam.d/common-password,/etc/pam.d/password-auth,/etc/pam.d/system-auth,/etc/pam.d/system-auth-ac,/etc/pam.d/passwd

checks:
  - id: 3000
    name: "SSH Hardening: Port should not be 22"
    description: "The ssh daemon should not be listening on port 22 (the default value) for incoming connections."
    rationale: "Changing the default port you may reduce the number of successful attacks from zombie bots."
    remediation: "Change the Port option value in the sshd_config file."
    compliance:
      pci_dss: ["2.2.4"]
      nist_800_53: ["CM.1"]
    mitre:
      tactic:
        id:
          - "TA0008"
        name:
          - "Lateral Movement"
      technique:
        id:
          - "T1021"
        name:
          - "Remote Services"
    condition: all
    rules:
      - 'f:$sshd_file -> !r:^# && r:Port && !r:\s*\t*22$'

  - id: 3001
    name: "SSH Hardening: Protocol should be set to 2"
    description: "The SSH protocol should not be set to version 1, which is insecure."
    rationale: "Version 1 of the SSH protocol has known security weaknesses."
    remediation: "Change the Protocol option value in the sshd_config file."
    compliance:
      pci_dss: ["4.1"]
    condition: none
    rules:
      - 'f:$sshd_file -> !r:^# && r:Protocol\s+1'
```

> **Note**  
> If the `requirements` of a policy file are not met, or cannot be evaluated, its checks are not evaluated: each is
> reported as `Not applicable` with the reason `Policy requirements not met`, and the agent logs
> `Policy "<id>" skipped: its requirements are not met.` or
> `Policy "<id>" skipped: its requirements could not be evaluated: <reason>` at INFO level. When a requirement rule could
> not be run (a command that timed out), the checks are reported as `Not run` instead.

---

## Policy section

| Field        | Mandatory | Type             | Allowed values               | Description         |
|-------------|-----------|------------------|------------------------------|---------------------|
| id          | Yes       | String           | Any string                   | Policy ID           |
| file        | Yes       | String           | Any string                   | Policy filename     |
| name        | Yes       | String           | Any string                   | Policy name         |
| description | Yes       | String           | Any string                   | Brief description   |
| references  | No        | Array of strings | Any string                   | Reference links     |

The agent only reads `policy.id` when it loads the file; a policy file needs a `policy` object with an `id` and a `checks` list to be loaded. The `id` must be a non-empty string, so a number must be quoted (`id: "1001"`). The other fields are part of the policy data, which is checked against the `wazuh-states-sca` schema before it is synchronized.

---

## Requirements section

| Field       | Mandatory | Type             | Allowed values |
|------------|-----------|------------------|----------------|
| name       | No        | String           | Any string     |
| description| No        | String           | Any string     |
| condition  | Yes if `rules` is not empty | String | all, any, none |
| rules      | No        | Array of strings | Any string     |

A `requirements` section without rules is always met. A rule that cannot be parsed is dropped with `Failed to parse rule: <rule>`.

---

## Variables section

| Field         | Mandatory | Type             | Allowed values |
|--------------|-----------|------------------|----------------|
| variable_name| Yes       | String           | Any string     |

A variable whose value is not a string is ignored. To use a list, write the values in one string separated by commas, as in `$pam_d_files` in the example; a file or directory rule then checks each path of the list (see [Lists in file and directory rules](#lists-in-file-and-directory-rules)).

> **Note**  
> The `id` field under `policy` and `checks` must be unique across policy files: the agent stores, synchronizes and indexes policies and checks by their `id` alone. When an `id` is repeated, the policy or check loaded first keeps it and the later one is skipped with a warning (the policy files of the default ruleset folder are loaded before the ones added in `<policies>`, in no defined order within the folder):
>
> - A policy file whose `policy.id` is already used by a loaded policy file is not loaded: `Duplicate policy id '<policy id>': already used by another policy file. Skipping policy file '<file>'.`
> - A check whose `id` is already used by a loaded check, in an earlier policy or earlier in the same policy, is not loaded; the rest of its policy is: `Duplicate check id '<check id>': already used by policy '<policy id>'. Skipping it in policy '<policy id>' (policy file '<file>').`

---

## Variables

Variables are defined in the `variables` section and are prefixed with `$`. Each variable is replaced by its value, as text, in every string of the policy file before the rules are read.

Examples:

```yaml
variables:
  $list_of_files: /etc/ssh/sshd_config,/etc/sysctl.conf,/var/log/dmesg
  $list_of_folders: /etc,/var,/tmp
  $program_name: apache2
```

Example rules using variables:

```yaml
f:$list_of_files -> r:^Content to be found
c:systemctl is-enabled $program_name -> r:^enabled
```

There is no limit on the number of variables per rule.

### Lists in file and directory rules

The target of a file (`f:`) or directory (`d:`) rule is a comma-separated list of paths, whether written in the rule or brought by a variable: `f:$list_of_files` above is `f:/etc/ssh/sshd_config,/etc/sysctl.conf,/var/log/dmesg`. Blanks around each path and empty elements are ignored, so a path that contains a comma cannot be checked by these rules. The other rule types take their value whole.

The rule checks the paths in order and combines their results like this:

- **Found** as soon as one path is found (it exists or, with `->`, its content matches); the remaining paths are not checked.
- Otherwise **invalid** if a path could not be evaluated (for example, a file that does not exist in a content check), with the reason of the first such path. An invalid rule counts as `Not applicable` in the [condition evaluation table](#condition-evaluation-table).
- Otherwise **not found**.

`not` applies to that combined result: `not f:$list_of_files` passes only when none of the files exists, and `not f:$list_of_files -> r:REGEX` only when every file of the list could be read and none matches.

---

## Checks

Checks define what actions the agent performs and how results are evaluated.

### Checks section

| Field        | Mandatory | Type                      | Allowed values        |
|-------------|-----------|---------------------------|-----------------------|
| id          | Yes       | Integer or string         | Any integer or string |
| name        | Yes       | String                    | Any string            |
| description | No        | String                    | Any string            |
| rationale   | No        | String                    | Any string            |
| remediation | No        | String                    | Any string            |
| compliance  | No        | Object                    | See [Compliance keys](#compliance-keys) |
| mitre       | No        | Object                    | See [MITRE keys](#mitre-keys) |
| references  | No        | Array of strings          | Any string            |
| condition   | Yes       | String                    | all, any, none        |
| rules       | Yes       | Array of strings          | Any string            |

A check without a valid `id` or `condition` is skipped: the agent logs the policy file and the check, and scans the rest of the policy. A rule that cannot be parsed (no `:`, an unknown type, or a registry rule on Linux or macOS) is dropped with `Failed to parse rule: <rule>`; a check left without rules is reported as `Not applicable` with the reason `None of the check's rules could be evaluated on this system`. A `requirements` section with `rules` but without a valid `condition` makes the agent skip the whole policy file.

SCA rules are evaluated with PCRE2. Custom policies migrated from 4.x must not rely on OSRegex syntax. See [SCA policies from 4.x to 5.x](../../../guide/migration/sca-policies-4x-to-5x.md) for migration guidance.

#### Compliance keys

The `compliance` field is an object that maps compliance framework keys to arrays of identifier strings. Only the following keys are allowed:

`cmmc`, `fedramp`, `gdpr`, `hipaa`, `iso_27001`, `nis2`, `nist_800_171`, `nist_800_53`, `pci_dss`, `tsc`

Unknown keys are rejected with a warning and excluded from the check.

#### MITRE keys

The `mitre` field is an object that maps MITRE ATT&CK categories to their identifiers and names. The following keys are supported:

`tactic`, `technique`, `subtechnique`

Each key is an object with two parallel arrays:

| Subkey | Type             | Description                          |
|--------|------------------|--------------------------------------|
| id     | Array of strings | MITRE ATT&CK identifiers (e.g. `TA0008`, `T1021`) |
| name   | Array of strings | Human-readable names matching each identifier in order (e.g. `Lateral Movement`, `Remote Services`) |

The `id` and `name` arrays must have the same length, with each name corresponding to the identifier at the same position. Names are taken from the MITRE ATT&CK catalog (https://attack.mitre.org/).

```yaml
mitre:
  tactic:
    id:
      - "TA0008"
    name:
      - "Lateral Movement"
  technique:
    id:
      - "T1021"
    name:
      - "Remote Services"
```

---

## Condition

Conditions define how rule results are aggregated:

- `all`: Pass if all rules pass
- `any`: Pass if at least one rule passes
- `none`: Pass if no rule passes

### Condition evaluation table

| Condition | Passed | Failed | Not applicable | Result           |
|----------|--------|--------|----------------|------------------|
| all      | yes    | no     | no             | Passed           |
| all      | *      | no     | yes            | Not applicable   |
| all      | *      | yes    | *              | Failed           |
| any      | yes    | *      | *              | Passed           |
| any      | no     | yes    | no             | Failed           |
| any      | no     | *      | yes            | Not applicable   |
| none     | yes    | *      | *              | Failed           |
| none     | no     | *      | yes            | Not applicable   |
| none     | no     | yes    | no             | Passed           |

`*` does not affect the final result.

When no rule settles the check and a rule could not be run (for example a command that timed out), the result is `Not run` instead of `Not applicable`.

---

## Rules

Rules define existence or content checks.

### Rule types

| Type      | Character |
|----------|-----------|
| File     | `f`       |
| Directory| `d`       |
| Process  | `p`       |
| Command  | `c`       |
| Registry | `r`       |

---

## Existence checking rules

```yaml
RULE_TYPE:target
```

Examples:

- `f:/etc/sshd_config`
- `d:/etc`
- `not p:sshd`
- `r:HKEY_LOCAL_MACHINE\System\CurrentControlSet\Control\Lsa`

---

## Content checking rules

```yaml
RULE_TYPE:target -> OPERATOR:value
```

Examples:

```yaml
f:/etc/ssh_config -> !r:PermitRootLogin
f:/etc/ssh_config -> !r:^# && r:Protocol && r:2
c:systemctl is-enabled cups -> r:^enabled
```

> **Notes**
> - Content checks operate at line level
> - Spaces around `->`, `&&`, and `compare` are mandatory

---

## Patterns

The value after `->`, and the value of a process rule, is either a plain value or a pattern.

| Form | Passes when |
|------|-------------|
| `r:REGEX` | `REGEX` matches |
| `!r:REGEX` | `REGEX` does not match |
| `n:REGEX compare OPERATOR NUMBER` | the number captured by `REGEX` satisfies the comparison |
| `!n:REGEX compare OPERATOR NUMBER` | the comparison is not satisfied |
| `TERM && TERM ...` | every term holds (see below) |
| `!VALUE` (as a term) | the plain value does not match |
| Any other value | plain value, compared as described below |

- **Where patterns apply:** for files and commands, the value is a pattern only when it starts with `r:`,
  `!r:`, `n:` or `!n:`. Any other value is taken whole as a plain value, even if it contains `&&` or starts
  with `!`: `f:/etc/hosts -> 127.0.0.1 localhost && r:x` looks for that exact line. Inside a pattern, a term
  without `r:` or `n:` is a plain value, and a leading `!` negates it (`r:^Port && !Port 22`). For processes,
  every value is a pattern (see [Processes](#processes)).

- **Engine:** every regular expression is PCRE2. The `regex_type` field of policies and checks is ignored.
- **Case:** regular expressions in `r:` and `n:` terms are case-insensitive, so `r:permitrootlogin` matches
  `PermitRootLogin`. Start the expression with `(?-i)` to make it case-sensitive: `r:(?-i)^PermitRootLogin`.
- **Lines:** the content is split into lines, and a pattern passes when one line satisfies every term. In
  `f:/etc/ssh/sshd_config -> !r:^# && r:Port\s+22`, the same line must not be a comment and must set the port.
  A single negated term is the exception: `!r:REGEX` on its own passes only when no line matches.
- **Numbers:** `n:` takes the first capture group of `REGEX` (the whole match if it has no group) as an integer.
  `OPERATOR` is one of `<`, `<=`, `==`, `!=`, `>=` or `>`.
- **Plain values** are compared whole, never as a substring, alone or as a term of `&&`:
  - files: a line equal to the value, case-sensitive (`f:/proc/sys/net/ipv4/ip_forward -> 1`);
  - commands: the whole output (standard output and standard error together), without its trailing
    newlines, case-sensitive;
  - processes: a process name equal to the value, case-insensitive.
- **Commands:** standard output and standard error are captured together, as one output, and the pattern is
  matched against it. A command that cannot be run makes the rule invalid (`Command execution failed: <command>`).
- **Errors:** a regular expression that does not compile, or an `n:` term without `compare`, makes the rule
  invalid. The check is reported as `Not applicable` with the reason, and an error is logged.

Examples:

```yaml
f:/etc/ssh/sshd_config -> r:^\s*PermitRootLogin\s+no
f:/etc/ssh/sshd_config -> !r:^\s*PermitEmptyPasswords\s+yes
f:/etc/login.defs -> n:^PASS_MAX_DAYS\s+(\d+) compare <= 365
c:sysctl net.ipv4.ip_forward -> r:=\s*0$
c:stat -L /etc/passwd -> r:(?-i)Access:\s*\(0644
```

---

## Rule examples by type

### Files

- `f:/path/to/file`
- `f:/path/to/file -> r:REGEX`
- `f:/path/to/file -> n:REGEX(\d+) compare <= 4`

### Directories

- `d:/path/to/directory`
- `d:/path/to/directory -> file_name`
- `d:/path/to/directory -> r:REGEX`
- `d:/path/to/directory -> file_name -> CONTENT`
- `d:/path/to/directory -> r:REGEX -> CONTENT`

Without `->` the rule checks that the directory exists. With `->` the directory and its subdirectories are
searched for a file whose name equals `file_name` (case-sensitive) or matches `r:REGEX`; symbolic links are
skipped. With a second `->`, the content of each matching file is checked as in a file rule, and the rule is
found as soon as one file matches (`d:/etc/audit/rules.d -> r:.+\.rules$ -> r:^-w && r:/etc/passwd`). A
directory that does not exist makes a rule with `->` invalid, not "not found".

### Processes

- `p:process_name`
- `not p:process_name`
- `p:r:REGEX`
- `p:r:REGEX && !r:REGEX`

A process rule matches when any running process has a name that matches the value. The names
checked are the process name, its executable path or argv[0], and, on Linux, the kernel task name
(`/proc/<pid>/comm`). The kernel task name lets `p:nginx` match a process that rewrites its argv[0]
(`nginx: master process ...`) and `p:firewalld` match a script run through its interpreter
(`/usr/bin/python3 -s /usr/sbin/firewalld`). The kernel truncates it to 15 characters.

The value is matched as a pattern (see [Patterns](#patterns)) against each name, and with `&&` every term
must hold on the same name. Plain values, alone or as a term of `&&`, are compared case-insensitively:
`p:NGINX` and `p:NGINX && !r:worker` both match `nginx`. On Linux the names do not include the process
arguments. A process rule takes no content pattern: `p:process_name -> r:REGEX` is reported as invalid.

To require that a process is not running, negate the rule (`not p:...`). A negated term such as
`p:!sshd` or `p:!r:REGEX` passes as soon as any process has a name that does not match, which is almost
always.

Examples, with nginx running (master and workers) and firewalld running through `/usr/bin/python3`:

| Rule | Result | Why |
|------|--------|-----|
| `p:nginx` | Passed | kernel task name `nginx` |
| `p:NGINX` | Passed | plain values ignore case |
| `p:firewalld` | Passed | kernel task name of the script |
| `p:r:^nginx$` | Passed | kernel task name |
| `p:r:^nginx: master process` | Passed | argv[0] of the master |
| `p:r:(?-i)NGINX` | Failed | case-sensitive expression |
| `p:r:nginx && !r:worker` | Passed | the master's names do not contain `worker` |
| `p:NGINX && !r:worker` | Passed | plain terms ignore case inside `&&` too |
| `p:r:^nginx$ && r:master` | Failed | no single name satisfies both terms |
| `p:n:^python(\d+)$ compare >= 3` | Passed | process name `python3` |
| `p:r:/usr/sbin/firewalld` | Failed | on Linux the script path is an argument, not a name |
| `not p:r:^telnetd$` | Passed | no such process |
| `p:nginx -> r:master` | Not applicable | process rules take no content pattern |

### Commands

- `c:command -> r:REGEX`
- `c:command -> n:REGEX(\d+) compare >= number`

On Linux and macOS the command is run directly, not through a shell: it is split into arguments at spaces,
keeping double-quoted text together. Pipes, redirections and several commands need a shell, as in
`c:sh -c "systemctl is-enabled autofs.service & systemctl is-active autofs.service" -> r:^active$|^enabled$`.
The command runs for at most [`sca.commands_timeout`](configuration.md#scacommands_timeout) seconds. In a remote
policy, command rules run only when [`sca.remote_commands`](configuration.md#scaremote_commands) is enabled.

### Registry (Windows)

- `r:path/to/key`
- `r:path/to/key -> name` or `r:path/to/key -> r:REGEX`
- `r:path/to/key -> value -> content`

The first form checks that the key exists; the second, that the key has a subkey or a value whose name
equals `name` or matches `r:REGEX`; the third compares the data of value `value` with `content`, a plain
value or a pattern (see [Patterns](#patterns)). A key that does not exist makes the second and third forms
invalid, and so does a missing `value` in the third. The key is looked up in the 64-bit registry view and then in the 32-bit one, and the rule is
found if either view matches. Registry rules are only parsed on Windows.

On Windows, environment variables written as `%NAME%` (for example `%SystemRoot%`) are expanded in every
rule before it is parsed.

---

## Composite rules

- `f:/etc/ssh/sshd_config -> !r:^# && r:Port\s+22`
- `not f:/etc/ssh/sshd_config -> !r:^# && r:Port\s+22`

---

## Additional examples

- `f:/proc/sys/net/ipv4/ip_forward -> 1`
- `p:avahi-daemon`
- `d:/etc/mysql`
- `c:sshd -T -> !r:^\s*maxauthtries\s+4\s*$`
- `f:/etc/passwd -> !r:^# && !r:^root: && r:^[\w@-]+:[\w@-]+:0:`
