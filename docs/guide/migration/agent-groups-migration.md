# Migrating Agent Groups to Wazuh 5.0

In Wazuh 4.x, agent group assignments were stored in the manager's `global.db` database and shared group configurations lived under `/var/ossec/etc/shared/`. Each group folder contained an `agent.conf` and a compiled `merged.mg` file that the manager pushed to agents on check-in.

Starting with Wazuh 5.0, the manager installation path changed from `/var/ossec/` to `/var/wazuh-manager/`. Group configurations moved from `/var/ossec/etc/shared/` to `/etc/wazuh-manager/shared/`, outside the installation directory. Group membership is also no longer inferred by the manager: the agent declares its group during the **enrollment handshake**, and the manager stores that assignment in `global.db`. This means an agent will only be placed in its original group if that group is configured on the agent **before** it (re)enrolls. There is no automatic checksum-based group guessing in Wazuh 5.0. The full mechanism is covered in [How group assignment works](#how-group-assignment-works) below.

> There is no automatic migration tooling for agent groups. You must manually transfer your group configuration files to the new manager before reconnecting any agents.

> [!IMPORTANT]
> This guide covers the case where agents **re-enroll** against the 5.0 manager and therefore get new ids and only the groups their own `ossec.conf` declares. If you can carry `client.keys` and `global.db` from the 4.x manager, follow [Manager migration from 4.x to 5.0](manager-4x-to-5x.md) instead: agents keep their ids and every group assignment, including those made from the manager side, and nothing in this guide is needed, except for agents with an id above `9999999` migrated with the tool.

## How group assignment works

Group assignment in Wazuh 5.0 is driven by the agent's enrollment:

1. **Enrollment (the handshake that carries the group).** When an agent enrolls (registers) with the manager, it includes the group(s) configured in its `ossec.conf` under `<enrollment><groups>`. The manager's enrollment service (`wazuh-manager-authd`) validates the group and writes the assignment into `global.db`; an enrollment that declares no group is recorded in `default`. If a declared group has no folder under `/etc/wazuh-manager/shared/` on the manager, **enrollment is rejected and the agent cannot connect**; the agent keeps retrying with a backoff, so it enrolls on its own once the group exists. An agent installed with an enrollment token does the same on its first start: it keeps the token and retries with it.
2. **Persistence.** The assignment persists in `global.db` and survives agent and manager restarts, so it does not need to be resent on every connection.
3. **Reconnection.** On each keepalive, the agent's copy of the merged shared configuration (`merged.mg`) of its groups is checked against the manager's: a 5.0 agent gets the file's hash in the answer and downloads the new file when it differs; a 4.x agent reports its copy's checksum and the manager sends it the new file when it differs.

> [!IMPORTANT]
> Earlier Wazuh versions could *guess* an agent's group by matching its `merged.mg` checksum against the groups present on the manager (the `remoted.guess_agent_group` internal option). **This mechanism has been removed in Wazuh 5.0.** A reconnecting agent that has no group configured in its `ossec.conf` and no prior assignment in `global.db` will be placed in the `default` group. To restore its original group you must either re-enroll the agent with the group configured, or assign the group manually (see [Workaround: manual group assignment](#workaround-manual-group-assignment)).

## Prerequisites

This guide assumes you will **back up the group configurations from the 4.x manager and then perform a fresh Wazuh 5.0 installation**, typically on the same host, removing 4.x and installing 5.0 in its place. The migration is carried through the backup you take *before* removing 4.x.

Before proceeding, make sure you have:

- Root or terminal access to the manager host
- The group configured on each agent's `ossec.conf` under `<enrollment><groups>`, so the group is sent on enrollment (recommended, not a blocker)
- **Agents stopped**, and kept stopped until the group folders are restored and each agent's group is configured. Otherwise, an agent that reconnects mid-migration is either assigned the `default` group (if it declares no group) or has its enrollment rejected and cannot connect (if it declares a group that does not yet exist on the manager).
  To turn off an agent:
  ```bash
  # On each agent
  systemctl stop wazuh-agent
  ```
  For large deployments, apply this across hosts using your orchestration tooling (Ansible, an SSH loop, MDM, GPO, etc.).

## Migration steps

### 1. Back up group configurations from the 4.x manager

On the **4.x manager**, archive the custom group folders under `shared/`, excluding the runtime-generated `merged.mg` and the `default` group:

```bash
cd /var/ossec/etc
tar -cvzf /tmp/wazuh_groups_backup.tar.gz --exclude='*/merged.mg' --exclude='shared/default' shared/*/
```

The `shared/*/` glob matches only the group folders, so non-group files in `shared/` (such as `ar.conf` and `agent-template.conf`) are left out. `default` is excluded because the 5.0 package ships its own `default` folder and the 4.x one would replace it with 4.x files; if you customized `shared/default/agent.conf`, copy that single file and merge it into the 5.0 one by hand.

To migrate only specific groups, replace `shared/*/` with the folder names:

```bash
cd /var/ossec/etc
tar -cvzf /tmp/wazuh_groups_backup.tar.gz --exclude='*/merged.mg' \
    shared/<group-name-1>/ shared/<group-name-2>/
```

The archive will contain only the customized `agent.conf` files and any additional files you placed in each group folder.

Keep this archive somewhere that **survives the reinstall** (for example, off the host or on external storage), so it is not lost when you remove 4.x.

### 2. Restore group configurations on the 5.x manager

> [!IMPORTANT]
> Complete this step **before** connecting any agents to the 5.0 manager. The manager validates the declared group during enrollment: if an agent enrolls with a `<groups>` value that does not yet exist on the manager, **enrollment is rejected and the agent cannot connect**. (An agent with no `<groups>` tag still connects and lands in `default`.)

After installing Wazuh 5.0, copy the backup archive back onto the manager host. Stop the manager, extract the archive and fix ownership, then start it again:

```bash
systemctl stop wazuh-manager
tar -xvzf /tmp/wazuh_groups_backup.tar.gz -C /etc/wazuh-manager
chown -R wazuh-manager:wazuh-manager /etc/wazuh-manager/shared/*/
systemctl start wazuh-manager
```

The `chown` covers the group folders only: `/etc/wazuh-manager/shared/` itself stays `root:wazuh-manager`, mode `0770`, as the package installs it.

Extract with the manager stopped: the extracted folders carry the 4.x owner until the `chown` runs, and a running `wazuh-manager-modulesd` that checks a group folder it cannot read in that window logs `Couldn't open directory '/etc/wazuh-manager/shared/<group>' ... a 'delete-group' will be sent anyway` and removes the group from the database until the next synchronization.

Verify the group folders were restored:

```bash
ls /etc/wazuh-manager/shared/
```

#### 4.x agents keep their configuration when their group is unchanged

A 4.x agent reloads every time the manager sends it a `merged.mg`, and the reload drops the events it kept while the manager was unreachable. The 4.x manager added its `shared/ar.conf` to every `merged.mg`; the 5.0 manager does not, but it recognizes the checksum a 4.x agent reports for the same group files with that `ar.conf` in place. A 4.x agent whose group folder was restored unchanged is therefore not sent a new file on its first connection, and it does not reload. Once the group's files change, the agent gets the new `merged.mg` and reloads, as it does on any configuration change.

- **Default active responses.** Nothing to do: the manager uses the `ar.conf` that every 4.x manager wrote when no active response was configured.
- **Custom active responses.** Copy the 4.x `ar.conf` before the agents connect, so the checksums match:

  ```bash
  install -o root -g wazuh-manager -m 0640 /tmp/ar.conf /etc/wazuh-manager/shared/ar.conf
  ```

  where `/tmp/ar.conf` is a copy of the 4.x manager's `/var/ossec/etc/shared/ar.conf`. The manager reads it on every group scan; on a cluster, the master's copy reaches the workers with the rest of `shared/`. It is used only for this comparison and is never sent to agents. When the manager starts using it, `wazuh-manager-remoted` logs `4.x agents' shared configuration is compared using '/etc/wazuh-manager/shared/ar.conf'.` If the file is there but cannot be used (unreadable by the `wazuh-manager` user, not a regular file, or larger than 1 MiB), it logs `WARNING: Cannot use '/etc/wazuh-manager/shared/ar.conf': <reason>. 4.x agents' shared configuration is compared using the default 4.x ar.conf.` and the 4.x agents reload on their first connection.
- **Groups migrated with the migration tool.** [`wazuh-migrate-identity.py`](manager-4x-to-5x.md#1-back-up-the-4x-manager) uploads each `agent.conf` through the Server API, which re-formats it: it indents every element and drops blank lines. A file last saved from the 4.x API or dashboard is already in that format and is kept byte for byte. A file edited by hand on the 4.x manager changes, so the 4.x agents of that group receive the new `merged.mg` and reload once. To keep them from reloading, restore that group's folder with the manual steps instead.
- **The `default` group.** The 5.0 package ships its own `default/agent.conf`, which differs from the 4.x one, so 4.x agents in `default` receive the 5.0 file and reload once on their first connection.

> [!WARNING]
> **Configuration validity:** The restored `agent.conf` files must be valid for the agents that receive them. The manager distributes the file as it is; a 5.0 agent tests what it downloads and, when a section fails, keeps its current configuration and logs `The shared configuration the manager provides (hash=<hash>) is invalid; the agent keeps its current configuration until the manager provides a valid one.` Review each group's `agent.conf` against [Centralized configuration](../../ref/modules/agent-management/centralized-configuration.md#supported-configuration-sections) and remove or update any incompatible settings before proceeding.

### 3. Ensure each agent has its group configured

On every **agent** that should belong to a non-default group, confirm the group is set in `/var/ossec/etc/ossec.conf`:

```xml
<enrollment>
  <enabled>yes</enabled>
  <groups>group-name</groups>
</enrollment>
```

> [!IMPORTANT]
> An agent showing a group on the 4.x dashboard does **not** necessarily mean that group is in its `ossec.conf`. Depending on how it was deployed or assigned, the membership may exist only on the manager. Check the agent's `ossec.conf` rather than relying on the dashboard.
>
> If an agent starts without a group configured, it will fall into the `default` group and you must [assign its group manually](#workaround-manual-group-assignment).

### 4. Start the agents and verify group assignment

With the group folders in place and each agent's group configured, start each agent. The group is only sent when the agent **enrolls**, so an agent still holding a stale key from the old manager must enroll fresh.

> [!IMPORTANT]
> Agents still on 4.x enroll on `1515` and connect on `1514`, and a default installation keeps both
> closed. While any remain, `sudo /var/wazuh-manager/bin/wazuh-manager-conf get remote.legacy.enabled`
> must print `true` on every manager node the 4.x agents reach: set `<remote><legacy><enabled>` to `yes`
> in `/etc/wazuh-manager/wazuh-manager.conf`, adding `<legacy><enabled>yes</enabled></legacy>` inside
> `<remote>` if the file has no `<legacy>` block, and restart the manager before you start them.

> [!IMPORTANT]
> Starting with Wazuh 5.0, the enrollment service requires a password by default (`auth.use_password` defaults to `yes`, and the installer writes `yes`). Before starting each agent, copy the enrollment password from the manager:
>
> ```bash
> # On the manager
> sudo cat /etc/wazuh-manager/authd.pass
>
> # On each agent
> echo "<password>" | sudo tee /var/ossec/etc/authd.pass
> sudo chown root:wazuh /var/ossec/etc/authd.pass
> sudo chmod 640 /var/ossec/etc/authd.pass
> ```
>
> Without this file the enrollment request will be rejected. See [`use_password`](../../ref/modules/authd/configuration.md#use_password) for details.
>
> This is the path for an agent that already exists and has to enroll again. An agent **installed**
> fresh against a 5.0 manager takes an enrollment token instead, which carries the credential along
> with the manager address and its CA, and needs no password file: see
> [Agent enrollment lifecycle](../../ref/modules/authd/enrollment-lifecycle.md). Note also that the
> 5.0 package upgrade deletes `etc/authd.pass` from the endpoint, so an agent upgraded after you
> place it here needs it placed again.

Clear its key first, then start it:

```bash
# On each agent
rm -f /var/ossec/etc/client.keys
systemctl start wazuh-agent
```

During enrollment the agent sends its configured group to the manager, which records the assignment in `global.db`. On the following keepalive the agent gets the group's shared configuration (see [How group assignment works](#how-group-assignment-works), item 3).

> [!WARNING]
> If an agent declares a group that does not exist on the manager, **enrollment is rejected** and the agent cannot connect (`wazuh-manager-authd` logs `WARNING: Invalid group: <group>`; a 5.0 agent enrolling over HTTPS on `1517` sees HTTP `400`, authd code `9014`). See [Workaround: agent fails to connect (missing group)](#workaround-agent-fails-to-connect-missing-group) to resolve it.

To verify, view the group assignments from the Wazuh dashboard under **Agents management -> Summary**.

![Agent list showing groups in the Wazuh 5.0 dashboard](../../images/agent-groups-migration/dashboard-agent-list.png)

You can also check the group assignment for a specific agent using the Wazuh API.

> [!NOTE]
> The API requires an authentication token. Request one from the manager with your API credentials (default user `wazuh`), then reuse it in the calls below. The token can expire, so request a new one if it stops working:
> ```bash
> TOKEN=$(curl -u <user>:<password> -k -X POST \
>     "https://<manager-ip>:55000/security/user/authenticate?raw=true")
> ```

```bash
curl -k -X GET "https://<manager-ip>:55000/agents?agents_list=<agent-id>&select=group" \
     -H "Authorization: Bearer $TOKEN"
```

Or, on the manager host, with the `agent_groups` tool:

```bash
# Groups of one agent
/var/wazuh-manager/bin/agent_groups -s -i <agent-id>
# Agents in one group
/var/wazuh-manager/bin/agent_groups -l -g <group-name>
```

You have now migrated your agent groups from Wazuh 4.x to Wazuh 5.0.

## Workaround: agent fails to connect (missing group)

If an agent declares a group that does not exist on the manager, **enrollment is rejected** and the agent cannot connect. The manager's `/var/wazuh-manager/logs/wazuh-manager.log` shows:

```
wazuh-manager-authd: WARNING: Invalid group: <group>
```

It is a client's mistake, so it is a `WARNING`, and it is throttled: the first rejection for a
missing group is logged at once, the ones in the next 90 seconds only at debug level, and the next
logged one ends with `(and <n> more like it in the last <s> s)`. With several agents declaring
missing groups, look for that suffix, or enable debug logging to see every one.

On a 5.0 agent, which enrolls over HTTPS on `1517`, `ossec.log` shows the rejection relayed by `wazuh-manager-remoted` (HTTP `400`, authd code `9014`) with the groups the agent asked for, and the agent keeps retrying:

```
wazuh-agentd: ERROR: Enrollment rejected by the manager: a group in <enrollment><groups> ('Servers-EU') does not exist on the manager, or its name is not valid there (Invalid Group(s) Name(s)). Create the group on the manager, or fix <groups> in this agent's configuration.
```

The line is repeated once an hour while the refusal lasts; the retries in between log at debug level.

An agent installed with an enrollment token, on its first start, follows the first such line with
`INFO: Token bootstrap: the manager refused the enrollment; retrying with the same enrollment token.`
(later consecutive refusals log `Token bootstrap: the manager still refuses the enrollment; retrying.` at debug level).
It keeps the token, does not exit, and enrolls with it once the group exists. This holds for the missing group (authd code `9014`) only: any other `400` is a malformed request, and the agent exits with `Enrollment-token bootstrap failed: <reason>`, keeping the token.

A 4.x agent, which enrolls on `1515`, logs `ERROR: Invalid group: <group>. Unable to add agent (from manager)` instead.

To resolve it, do one of the following:

### Option 1: Restore the group first

Make sure the group folder is in place on the manager ([step 2](#2-restore-group-configurations-on-the-5x-manager)). The agent's next retry enrolls it; restart the agent to retry at once.

### Option 2: Create the group manually

This lets the agent connect; you add the group's configuration afterward. From the dashboard, go to **Agents management -> Groups -> Add new group** and enter the name of the missing group, then click **Save new group**:

![Creating a group from the Wazuh 5.0 dashboard](../../images/agent-groups-migration/dashboard-create-group.png)

You can also create it through the Wazuh API:

```bash
curl -k -X POST "https://<manager-ip>:55000/groups" \
     -H "Authorization: Bearer $TOKEN" \
     -H "Content-Type: application/json" \
     -d '{"group_id": "<group-name>"}'
```

Or, on the manager host: `/var/wazuh-manager/bin/agent_groups -a -g <group-name> -q`.

The agent's next enrollment retry succeeds once the group exists; restart the agent to retry at once.

To add the configuration afterward, either complete the migration of that group ([step 2](#2-restore-group-configurations-on-the-5x-manager)) or edit it from the dashboard: go to **Agents management -> Groups** and, in the **Actions** column, select the pencil icon (**Edit group configuration**) to edit it manually. Once you have finished, click **Save**:

![Editing a group's configuration from the Wazuh 5.0 dashboard](../../images/agent-groups-migration/dashboard-edit-group-config.png)

### Option 3: Drop the group from the agent

Remove the `<groups>` tag from the agent's `ossec.conf` so it lands in `default`, then restart the agent and [assign the group manually](#workaround-manual-group-assignment).

## Workaround: manual group assignment

If an agent started without its group configured in `ossec.conf` (so no group was sent during enrollment), it will be in the `default` group. Assign the correct group manually after the agents have reconnected.

From the dashboard, go to **Agents management -> Summary**. In the **Actions** column, click the `...` icon for the agent, then select **Edit groups**. In the popup window, type the group name or pick it from the dropdown list, then click **Save**.

![Editing an agent's groups from the Wazuh 5.0 dashboard](../../images/agent-groups-migration/dashboard-edit-groups.png)

You can also assign it through the Wazuh API:

```bash
# Assign a single agent to a group
curl -k -X PUT "https://<manager-ip>:55000/agents/<agent-id>/group/<group-name>" \
     -H "Authorization: Bearer $TOKEN"
```

Or, on the manager host (`-q` skips the confirmation prompt):

```bash
/var/wazuh-manager/bin/agent_groups -a -i <agent-id> -g <group-name> -q
```

For bulk assignment, list the agents in each group and assign them in a loop:

```bash
for agent_id in 001 002 003; do
    curl -k -X PUT "https://<manager-ip>:55000/agents/${agent_id}/group/<group-name>" \
         -H "Authorization: Bearer $TOKEN"
done
```

After manual assignment, restart each agent or wait for its next keepalive, when it gets the updated `merged.mg`.

## Migration example

The following example walks through a complete migration of a group called `linux-servers` that has a custom `agent.conf`. It uses two agents to show both outcomes: one with the group set in `ossec.conf` (assigned automatically on enrollment) and one without it (which lands in `default` and is fixed with the [manual workaround](#workaround-manual-group-assignment)).

### 4.x state

Group folder on the 4.x manager at `/var/ossec/etc/shared/linux-servers/`:

```bash
# ls -la /var/ossec/etc/shared/linux-servers/
total 8
drwx------ 1 wazuh wazuh  38 Jun  2 18:39 .
drwxrwx--- 1 root  wazuh  92 Jun  2 18:38 ..
-rw-rw---- 1 wazuh wazuh 215 Jun  2 18:39 agent.conf
-rw-r--r-- 1 wazuh wazuh 487 Jun  2 18:39 merged.mg
```

Example `agent.conf`:

```bash
# cat /var/ossec/etc/shared/linux-servers/agent.conf
  <agent_config>
    <localfile>
      <log_format>syslog</log_format>
      <location>/var/log/secure</location>
    </localfile>
    <syscheck>
      <frequency>43200</frequency>
    </syscheck>
  </agent_config>
```

Agents 001 (`web-server-01`) and 002 (`web-server-02`) are members of `linux-servers`.

```bash
# /var/ossec/bin/agent_groups -l -g linux-servers
2 agent(s) in group 'linux-servers':
  ID: 001  Name: web-server-01.
  ID: 002  Name: web-server-02.
```

### Step 1: Export from 4.x

```bash
# cd /var/ossec/etc
# tar -cvzf /tmp/wazuh_groups_backup.tar.gz --exclude='*/merged.mg' shared/linux-servers/
shared/linux-servers/
shared/linux-servers/agent.conf
```

Inspect the archive to confirm contents:

```bash
# tar -tvzf /tmp/wazuh_groups_backup.tar.gz
drwx------ wazuh/wazuh       0 2026-06-02 18:39 shared/linux-servers/
-rw-rw---- wazuh/wazuh     215 2026-06-02 18:39 shared/linux-servers/agent.conf
```

### Step 2: Restore on 5.x

```bash
# tar -xvzf /tmp/wazuh_groups_backup.tar.gz -C /etc/wazuh-manager
shared/linux-servers/
shared/linux-servers/agent.conf
# chown -R wazuh-manager:wazuh-manager /etc/wazuh-manager/shared/*/
# ls -la /etc/wazuh-manager/shared/linux-servers/
total 8
drwx------ 1 wazuh-manager wazuh-manager  38 Jun  2 19:31 .
drwxrwx--- 1 root          wazuh-manager  78 Jun  2 19:31 ..
-rw-rw---- 1 wazuh-manager wazuh-manager 215 Jun  2 18:39 agent.conf
-rw-r--r-- 1 wazuh-manager wazuh-manager 246 Jun  2 19:31 merged.mg
```

The groups are now visible from the dashboard in **Agents management -> Groups**.

![Wazuh dashboard showing restored groups](../../images/agent-groups-migration/dashboard-restored-groups.png)

### Step 3: Configure the group on one agent only

To show both outcomes, the group is configured only on **agent 001**.

**Agent 001** (`web-server-01`) is pointed at the 5.0 manager and its group set under `<enrollment>` in `/var/ossec/etc/ossec.conf`:

```bash
# sed -n '/<enrollment>/,/<\/enrollment>/p' /var/ossec/etc/ossec.conf
    <enrollment>
      <enabled>yes</enabled>
      <agent_name>web-server-01</agent_name>
      <groups>linux-servers</groups>
      <authorization_pass_path>etc/authd.pass</authorization_pass_path>
    </enrollment>
```

**Agent 002** (`web-server-02`) is pointed at the same manager **without** the `<groups>` tag. It will land in the `default` group, which is later fixed in [Step 6](#step-6-assign-the-remaining-agent-manually).

```bash
# sed -n '/<enrollment>/,/<\/enrollment>/p' /var/ossec/etc/ossec.conf
    <enrollment>
      <enabled>yes</enabled>
      <agent_name>web-server-02</agent_name>
      <authorization_pass_path>etc/authd.pass</authorization_pass_path>
    </enrollment>
```

### Step 4: Enroll the agents

The group is sent during the enrollment handshake; the agent performs a fresh enrollment. Any stale key from the old manager is cleared and the agent is started.

On each agent:
```bash
# rm -f /var/ossec/etc/client.keys
# systemctl start wazuh-agent
```

### Step 5: Verify

Both agents can be checked from the dashboard under **Agents management -> Summary**:

![Dashboard showing agent 001 in linux-servers and agent 002 in default](../../images/agent-groups-migration/dashboard-agent-list-example.png)

The same can be confirmed from the API:

```bash
# curl -k -X GET \
     "https://localhost:55000/agents?agents_list=001,002&select=id,name,group" \
     -H "Authorization: Bearer $TOKEN"
```

```json
{
  "data": {
    "affected_items": [
      {"id": "001", "name": "web-server-01", "group": ["linux-servers"]}, 
      {"id": "002", "name": "web-server-02", "group": ["default"]}
    ], 
    "total_affected_items": 2, 
    "total_failed_items": 0, 
    "failed_items": []
  }, 
  "message": "All selected agents information was returned", 
  "error": 0
}
```

Agent 001 enrolled with its group and was assigned `linux-servers`; agent 002 had no group configured and fell into `default`.

### Step 6: Assign the remaining agent manually

Agent 002 landed in `default` because its group was not in `ossec.conf`. From the dashboard, it is assigned to `linux-servers` through **Agents management -> Summary -> Actions -> Edit groups**, where the group is added in the popup and saved:

![Editing an agent's groups from the Wazuh 5.0 dashboard](../../images/agent-groups-migration/dashboard-edit-groups.png)

The same can be done from the API:

```bash
# curl -k -X PUT "https://localhost:55000/agents/002/group/linux-servers" \
     -H "Authorization: Bearer $TOKEN"
```

```json
{
  "data": {
    "affected_items": ["002"], 
    "total_affected_items": 1, 
    "total_failed_items": 0, 
    "failed_items": []
  }, 
  "message": "All selected agents were assigned to linux-servers", 
  "error": 0
}
```

Both agents now belong to `linux-servers`:

![Wazuh dashboard showing both agents belong to linux-servers group](../../images/agent-groups-migration/dashboard-agent-list.png)

The same can be confirmed from the API:

```bash
# curl -k -X GET \
     "https://localhost:55000/agents?agents_list=001,002&select=id,name,group" \
     -H "Authorization: Bearer $TOKEN"
```

```json
{
  "data": {
    "affected_items": [
      {"id": "001", "name": "web-server-01", "group": ["linux-servers"]}, 
      {"id": "002", "name": "web-server-02", "group": ["default", "linux-servers"]}
    ], 
    "total_affected_items": 2, 
    "total_failed_items": 0, 
    "failed_items": []
  }, 
  "message": "All selected agents information was returned", 
  "error": 0
}
```

### Step 7 (Optional): Remove the `default` group from agent 002

Assigning a group **adds** it, so agent 002 keeps its original `default` membership alongside `linux-servers`. To leave it in `linux-servers` only, `default` is removed from the same **Agents management -> Summary -> Actions -> Edit groups** dialog, by clearing the `default` entry in the popup and saving:

![Removing the `default` group from agent 002](../../images/agent-groups-migration/dashboard-edit-groups-example.png)

The same can be done through the API:

```bash
# curl -k -X DELETE "https://localhost:55000/agents/002/group/default" \
     -H "Authorization: Bearer $TOKEN"
```

```json
{
  "message": "Agent '002' removed from 'default'.", 
  "error": 0
}
```
