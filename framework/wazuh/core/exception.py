# Copyright (C) Wazuh Inc.
# Created by Wazuh, Inc. <info@wazuh.com>.
# This program is free software; you can redistribute it and/or modify it under the terms of GPLv2

from copy import deepcopy
from typing import Union

from wazuh.core.cluster import __version__
from wazuh.core.common import AGENT_NAME_LEN_LIMIT, MAX_GROUPS_PER_MULTIGROUP, MAX_SOCKET_BUFFER_SIZE

GENERIC_ERROR_MSG = "Wazuh Internal Error. See log for more detail"
DOCU_VERSION = 'current' if __version__ == '' else '.'.join(__version__.split('.')[:2]).lstrip('v')
# The sections and fields of wazuh-manager.conf are those of the manager configuration schema.
MANAGER_CONF_REFERENCE_REMEDIATION = ('See the manager configuration reference for the sections and fields of '
                                      'wazuh-manager.conf, or run `/var/wazuh-manager/bin/wazuh-manager-conf dump` '
                                      'on the node to list them with their effective values')

class WazuhException(Exception):
    """
    Wazuh Exception object.
    """

    ERRORS = {
        # < 999: API
        900: 'One of the API child processes terminated abruptly and its process pool is being created again. '
             'Retry the request; restart the Wazuh API if the error persists',
        901: 'The API child process running the request terminated abruptly and its process pool is being created '
             'again. Retry the request; restart the Wazuh API if the error persists',

        # Wazuh: 0999 - 1099
        999: 'Incompatible version of Python',
        1000: {'message': 'Wazuh Internal Error',
               'remediation': 'Please, check `WAZUH_HOME/logs/wazuh-manager.log`, `WAZUH_HOME/logs/cluster.log` and '
                              '`WAZUH_HOME/logs/api.log` to get more information about the error'},
        1001: 'Error importing module',
        1005: {'message': 'Error reading file',
               'remediation': 'Please, ensure you have the right file permissions in Wazuh directories'},
        1006: {'message': 'File/directory does not exist or there is a problem with the permissions',
               'remediation': 'Please, check if path to file/directory is correct and `wazuh-manager` '
                              'has the appropriate permissions'},
        1010: 'Unable to connect to queue',
        1011: 'Error communicating with queue',
        1012: {'message': 'Invalid message to queue'},
        1013: {'message': 'Unable to connect with socket',
               'remediation': 'Please, restart Wazuh to restore sockets'},
        1014: {'message': 'Error communicating with socket',
               'remediation': 'Please, restart Wazuh to restore sockets'},
        1016: {'message': 'Error moving file',
               'remediation': 'Please, ensure you have the required file permissions in Wazuh directories'},
        1017: 'Some Wazuh daemons are not ready yet in node "{node_name}" ({not_ready_daemons})',
        1018: 'Body request is not a valid JSON',
        1019: 'Error trying to create backup file',
        1020: {'message': 'Could not find any Wazuh log file',
               'remediation': 'Please check `WAZUH_HOME/logs`'},

        # Configuration: 1100 - 1199
        1101: {'message': 'Requested component does not exist'},
        1102: {'message': 'Invalid section',
               'remediation': MANAGER_CONF_REFERENCE_REMEDIATION},
        1103: {'message': 'Invalid field in section',
               'remediation': MANAGER_CONF_REFERENCE_REMEDIATION},
        1104: {'message': 'Invalid type',
               'remediation': 'Insert a valid type'},
        1105: 'Error reading API configuration',
        1106: {'message': 'Requested section not present in configuration',
               'remediation': f'Please, check your configuration file. {MANAGER_CONF_REFERENCE_REMEDIATION}'},
        1107: 'Internal options file not found',
        1108: 'Value not found in internal_options.conf',
        1109: 'Option must be a digit',
        1110: 'Option value is out of the limits',
        1111: "Remote group file updates are only available in 'agent.conf' file",
        1112: {'message': 'Empty files are not supported',
               'remediation': 'Please, provide another file'
               },
        1113: {'message': 'XML syntax error',
               'remediation': 'Please, ensure file content has correct XML'
               },
        1114: "Wazuh syntax error",
        1115: {'message': 'Error executing verify-agent-conf',
               'remediation': 'Please, check your configuration file and try again'
               },
        1116: {'message': "Requested component configuration does not exist",
               'remediation': f"Please, visit the official documentation (https://documentation.wazuh.com/"
                              f"{DOCU_VERSION}/user-manual/api/reference.html#operation/"
                              f"api.controllers.cluster_controller.get_node_config) to check available component "
                              f"configurations"},
        1117: {'message': "Unable to connect with component. The component might be disabled."},
        1118: {'message': "Could not request component configuration"},
        1119: "Directory '/tmp' needs read, write & execution permission for 'wazuh-manager' user",
        1121: {'message': "Error connecting with socket",
               'remediation': "Please ensure the selected module is running and properly configured"},
        1123: {
            'message': f"Error communicating with socket. Query too long, maximum allowed size for queries is "
                       f"{MAX_SOCKET_BUFFER_SIZE // 1024} KB"},
        1124: {'message': 'Remote command detected',
               'remediation': f'To solve this issue, please enable the remote commands in the API settings or add an '
                              f'exception: https://documentation.wazuh.com/{DOCU_VERSION}/user-manual/api/'
                              f'configuration.html#remote-commands-localfile-and-wodle-command'},
        1125: {'message': 'Invalid manager configuration',
               'remediation': 'Please, provide a valid manager configuration (/etc/wazuh-manager/wazuh-manager.conf)'
               },
        1126: {'message': 'Error updating manager configuration',
               'remediation': 'Please, ensure `/etc/wazuh-manager/wazuh-manager.conf` has the proper permissions and ownership.'
               },
        1127: {'message': 'Protected section was modified',
               'remediation': 'To solve this, either revert the changes made to this section or disable the protection '
                              'in the API settings: '
                              f"https://documentation.wazuh.com/{DOCU_VERSION}/user-manual/api/configuration.html"},
        1128: {'message': 'Invalid configuration for the given component'},
        1129: {'message': 'Higher version agents detected',
               'remediation': f'To solve this issue, please enable agents higher versions in the API settings: '
                              f'https://documentation.wazuh.com/{DOCU_VERSION}/user-manual/api/'
                              f'configuration.html#agents'},
        1130: {'message': 'Configuration does not match the schema',
               'remediation': 'The message names the offending option as a JSON pointer (e.g. /auth/use_password). '
                              'Fix it in `/etc/wazuh-manager/wazuh-manager.conf`; `bin/wazuh-manager-conf validate` '
                              'reports the same problem.'},
        1131: {'message': 'XML syntax error',
               'remediation': 'Please, provide a well-formed XML file with the single root <wazuh_config>: unescaped '
                              '& or <, legacy comments and multiple roots are not accepted.'},
        1132: {'message': 'Secret option was modified',
               'remediation': 'Changing the cluster key or the indexer section (hosts, TLS) requires the '
                              '`cluster:read_secrets` action over the node. Send the key back as returned by the API '
                              '(masked as `*****`) and the indexer section unchanged to keep the current ones.'},
        1133: {'message': 'Masked value could not be restored',
               'remediation': 'A credential option sent back masked (`*****`), as the API returns it to a caller '
                              'without `cluster:read_secrets`, keeps the value the group\'s current `agent.conf` holds '
                              'at the same place: the same sections, with the same attributes, and as many options '
                              'there as now. Send the real value, or leave the option where it is.'},

        # Stats: 1300 - 1399
        1307: {'message': 'Invalid parameters',
               'remediation': 'Please, check that the update is correct, there is a problem while reading the results, '
                              'contact us at [official repository](https://github.com/wazuh/wazuh/issues)'
               },

        # Utils: 1400 - 1499
        1400: 'Invalid offset',
        1401: 'Invalid limit',
        1402: {'message': 'Invalid sort_ascending field',
               'remediation': 'Please, use only true if ascending or false if descending'
               },
        1403: {'message': 'Not a valid sort field',
               'remediation': 'Please, use only allowed sort fields'
               },
        1405: {'message': 'Specified limit exceeds maximum allowed',
               'remediation': 'Please select a limit between 1 and 1000'
               },
        1406: {'message': '0 is not a valid limit',
               'remediation': 'Please select a limit between 1 and 1000'
               },
        1407: 'Query does not match expected format',
        1408: 'Field does not exist',
        1409: 'Invalid query operator',
        1411: 'TimeFrame is not valid',
        1412: 'Date filter not valid. Valid formats are YYYY-MM-DD HH:mm:ss, YYYY-MM-DDTHH:mm:ssZ or YYYY-MM-DD',

        # Agents: 1700 - 1799
        1701: {'message': 'Agent does not exist',
               'remediation': 'Please, use `GET /agents?select=id,name` to find all available agents'
               },
        1705: {'message': 'There is an agent with the same name',
               'remediation': 'Please choose another name'
               },
        1706: {'message': 'There is an agent with the same IP or the IP is invalid',
               'remediation': 'Please choose another IP'
               },
        1708: {'message': 'There is an agent with the same ID',
               'remediation': 'Please choose another ID'
               },
        1709: {'message': 'Too short key size',
               'remediation': 'The necessary size for the key is 64 characters at least'
               },
        1710: {'message': 'The group does not exist',
               'remediation': 'Please, use `GET /groups` to find all available groups'
               },
        1711: {'message': 'The group already exists',
               'remediation': 'Please, use another group ID'
               },
        1712: {'message': 'Default group is not deletable',
               'remediation': f'Please, visit the official documentation (https://documentation.wazuh.com/'
                              f'{DOCU_VERSION}/user-manual/agents/grouping-agents.html)'
                              'to get more information'
               },
        1713: {'message': 'Invalid group ID. Some IDs are restricted for internal purposes',
               'remediation': 'Please, use another group ID'},
        1722: {'message': 'Incorrect format for group_id',
               'remediation': 'Characters supported  a-z, A-Z, 0-9, ., _ and -. Max length is 255'
               },
        1723: 'Hash algorithm not available',
        1724: {'message': 'Not a valid select field',
               'remediation': 'Please, use only allowed select fields'
               },
        1725: {'message': 'Error registering a new agent',
               'remediation': 'Please check all data fields and try again'
               },
        1726: {'message': 'Wazuh authd is not running',
               'remediation': 'Please enable authd or check if there is any error'
               },
        1727: {'message': 'Error listing group files',
               'remediation': 'Please, use `GET /groups/{group_id}/files` to get all available group files'
               },
        1728: {'message': 'Invalid node type',
               'remediation': f'Valid types are `master` and `worker`. Please, visit https://documentation.wazuh.com/'
                              f'{DOCU_VERSION}/user-manual/configuring-cluster/index.html '
                              'to get more information about cluster configuration'},
        1730: {'message': 'Node does not exist',
               'remediation': 'Make sure the name is correct and that the node is up. You can check it using '
                              f'`cluster_control -l` (https://documentation.wazuh.com/{DOCU_VERSION}/user-manual/'
                              f'reference/tools/cluster_control.html#get-connected-nodes)'},
        1731: {'message': 'Agent is not eligible for the action to be performed',
               'remediation': 'Please, make sure the agent meets the requirements.'},
        1734: {'message': 'Error removing agent from group',
               'remediation': f'Agent does not belong to specified group, to assign the agent to a group follow: '
                              f'https://documentation.wazuh.com/{DOCU_VERSION}/user-manual/agents/grouping-agents.html'
               },
        1737: {'message': f"Maximum number of groups per multigroup is {MAX_GROUPS_PER_MULTIGROUP}",
               'remediation': 'Please choose another group or remove an agent from the target group'
               },
        1738: {'message': 'Agent name is too long',
               'remediation': f'Max length allowed for agent name is {AGENT_NAME_LEN_LIMIT}'
               },
        1740: {'message': 'Action only available for active agents',
               'remediation': 'Please activate the agent to synchronize it'
               },
        1743: 'Error running Wazuh syntax validator',
        1745: "Agent only belongs to 'default' and it cannot be unassigned from this group.",
        1751: {'message': 'Could not assign agent to group',
               'remediation': 'Agent already belongs to specified group, please select another agent'},
        1752: {'message': 'Could not force single group for the agent'},
        1757: {'message': 'Error deleting an agent',
               'remediation': 'Please check all data fields and try again'
               },
        1761: {'message': 'Could not send restart/reload command. This operation via API requires agent version 5.0 or higher.'
               },
        1762: {'message': 'Could not get statistics from the agent. '
                          'This daemon statistics query is only available for agents running a '
                          'version lower than 5.0; agents on 5.0 or higher report their own '
                          'statistics over HTTPS instead.'
               },
        1763: {'message': 'The agent ID cannot be reused yet',
               'remediation': 'The documents of the agent that previously used this ID are still '
                              'being deleted from the indexer. Retry in a few seconds, or use a '
                              'different agent ID'
               },
        1764: {'message': 'Vulnerability scanning requires agent version 5.0 or higher.'
               },
        1765: {'message': 'The agent ID is not valid',
               'remediation': 'The agent ID must be a positive integer no greater than 9999999 (seven digits), '
                              'and other than 0, which is reserved for the manager'
               },
        1766: {'message': 'The agent was not deleted: too many deletions are still pending',
               'remediation': 'The manager is still removing the documents of previously deleted '
                              'agents from the indexer. The agent is untouched and can be deleted '
                              'again once the backlog drains; check the indexer is reachable if it '
                              'does not'
               },
        1767: {'message': 'Enrollment token not found',
               'remediation': 'Check the token id with GET /agents/enrollment-tokens; a revoked token '
                              'is still listed'
               },
        1768: {'message': 'Enrollment token refused',
               'remediation': 'The detail names the reason. A request field (address, description, prefix, ttl) '
                              'must be corrected as it says; a refusal about the listener certificate means the '
                              'address must be one of the names in remote.https.certificate, signed by '
                              'remote.https.ca_certificate'
               },
        1769: {'message': 'Enrollment tokens can only be managed on the master node',
               'remediation': 'Send the request to the master node; workers only replicate the token store'
               },
        1770: {'message': 'Invalid enrollment token purge scope',
               'remediation': 'Valid scopes are `dead` (revoked, expired or exhausted tokens) and `all`'
               },
        1771: {'message': 'The enrollment token store could not be written',
               'remediation': 'The change is applied on this manager and will be written as soon as the '
                              'store file is writable again; check the disk and the permissions of '
                              '/etc/wazuh-manager/enrollment_tokens.json, then retry'
               },
        1772: {'message': 'The agent credentials could not be recorded',
               'remediation': 'The manager refused the enrollment instead of handing out credentials it '
                              'could not write down; check the disk and the permissions of '
                              'queue/authd, and whether too many enrollments are still waiting for '
                              'wazuh-db, then retry'
               },
        1773: {'message': 'Enrollment token request refused by the manager',
               'remediation': 'Check the request against the field limits in the API spec, then retry'
               },
        1774: {'message': 'The agent has never connected to this node, which holds no information about it',
               'remediation': 'The command is queued on this node and will run when the agent connects to it, '
                              'within task-manager.task_ttl; do not send it again, as a second request creates a '
                              'second task and the agent would run both. On a cluster the request is sent to '
                              'every node and an agent only appears on the nodes it has connected to, so check '
                              'the `nodes` field for the outcome reported by the node the agent does connect to'
               },
        1775: {'message': 'The task could not be created',
               'remediation': 'The Task Manager did not store the command, so nothing is queued for the agent; '
                              'see the detail for its answer, check that wazuh-manager-modulesd is running, '
                              'then send the request again'
               },
        1776: {'message': 'The operative system of the agent is unknown',
               'remediation': 'The agent has not reported its operative system yet. Please, use `GET /agents?select='
                              'id,name,status` to check whether it has ever connected'
               },
        1777: {'message': 'The maximum number of agents has been reached',
               'remediation': 'Remove agents that are no longer needed, or raise `authd.max_agents` in the '
                              'internal options'
               },
        1778: {'message': 'No agent ID is left to assign: the agent ID counter has reached its maximum',
               'remediation': 'Agent IDs are never reused, so removing agents does not free any. An agent can '
                              'still be added with an unused ID no greater than 9999999 through '
                              '`POST /agents/insert`'
               },

        # Manager:
        1901: {'message': 'Control socket has not been created'
               },
        1902: {'message': 'Connection to control socket failed'
               },
        1903: {'message': 'The manager service-control request could not be made or its helper could not be run',
               'remediation': 'Check that `bin/wazuh-manager-service-control` is installed as `root:wazuh-manager` '
                              'with mode 4750 or, on a systemd host, that `wazuh-manager-service-control-restart.path` '
                              'and `wazuh-manager-service-control-reload.path` are active (`systemctl start` them) and '
                              '`var/service-control` is a `wazuh-manager` directory; or restart the manager on the '
                              'node with `systemctl restart wazuh-manager`'
               },
        1904: {'message': 'The manager service-control helper refused the {action} request ({detail})',
               'remediation': 'Run `wazuh-manager-control check` as root on the node to see why, fix the cause and '
                              'send the request again'
               },
        1908: {'message': 'Error validating configuration',
               'remediation': 'Please, fix the corrupted files'
               },
        1911: {'message': 'Error parsing body request to UTF-8',
               'remediation': 'Please, check if the file content is valid UTF-8'},
        1912: {'message': 'Body is empty',
               'remediation': 'Please, check the content of the file to be uploaded'},
        1913: {'message': 'Error getting manager status, directory /proc is not found or permissions to see its status '
                          'are not granted',
               'remediation': 'Please, ensure /proc exists and permissions are granted'},

        # Database:
        2000: {'message': 'No such database file'},
        2001: {'message': 'Incompatible version of SQLite'},
        2003: {'message': 'Error in wazuhdb request',
               'remediation': 'Make sure the request is correct'},
        2004: {'message': 'Database query not valid'},
        2005: {'message': 'Could not connect to wdb socket'},
        2006: {'message': 'Received JSON from Wazuh DB is not correctly formatted'},
        2007: {'message': 'Error retrieving data from Wazuh DB'},
        2008: {'message': 'Corrupted RBAC database',
               'remediation': 'Restart the Wazuh service to restore the RBAC database to default'},
        2009: {'message': 'Pagination error. Response from wazuh-manager-db was over the maximum socket buffer size'},
        2010: {'message': 'The requested read operation did not complete fully'},
        2011: {'message': 'Could not connect to the wazuh-manager-db unix socket'},
        2012: {'message': 'Invalid wazuh-manager-db HTTP request'},
        2013: {'message': 'Error sending HTTP request'},
        2014: {'message': 'The wazuh-manager-db client connection timeout has been exceeded'},
        2015: {'message': 'Invalid request URL scheme'},
        2016: {'message': 'Invalid unix socket path'},
        2017: {'message': 'Could not retrieve agents synchronization information from wazuh-manager-db'},
        # Engine:
        2018: {'message': 'Could not connect to the Engine API unix socket'},
        2019: {'message': 'Invalid Engine API HTTP response'},
        2020: {'message': 'Engine API request timeout'},
        2021: {'message': 'Engine API connection error'},
        2022: {'message': 'Could not parse Engine API response as JSON'},
        # Modulesd:
        2023: {'message': 'Could not connect to the modulesd unix socket'},
        2024: {'message': 'Invalid modulesd HTTP response'},
        2025: {'message': 'Modulesd request timeout'},
        2026: {'message': 'Modulesd connection error'},
        2027: {'message': 'Could not parse modulesd response as JSON'},
        # Remoted (admin socket):
        2028: {'message': 'Could not connect to the remoted admin unix socket'},
        2029: {'message': 'Invalid remoted admin HTTP response'},
        2030: {'message': 'Remoted admin request timeout'},
        2031: {'message': 'Remoted admin connection error'},
        2032: {'message': 'Could not parse remoted admin response as JSON'},

        2033: {'message': 'Could not connect to the wazuh-db unix socket'},
        2034: {'message': 'Invalid wazuh-db HTTP response'},
        2035: {'message': 'wazuh-db request timeout'},
        2036: {'message': 'wazuh-db connection error'},
        2037: {'message': 'Could not parse wazuh-db response as JSON'},

        # Indexer
        2200: {'message': 'Error connecting to the Indexer service'},
        2201: {'message': 'Error in authentication credentials for Indexer service'},

        # Cluster
        3000: 'Cluster',
        3001: 'Error creating zip file',
        3002: {'message': 'Error creating PID file'},
        3003: {'message': 'Error during file handling'},
        3004: {'message': 'Error in cluster configuration',
               'remediation': f'Please, visit the official documentation (https://documentation.wazuh.com/'
                              f'{DOCU_VERSION}/user-manual/configuring-cluster/index.html)'
                              ' to get more information about how to configure a cluster'},
        3005: 'Error reading cluster JSON file',
        3006: {'message': 'Error reading cluster configuration',
               'remediation': f'Please, visit the official documentation (https://documentation.wazuh.com/'
                              f'{DOCU_VERSION}/user-manual/configuring-cluster/index.html)'
                              ' to get more information about how to configure a cluster'},
        3007: 'Client.keys file received in master node',
        3009: {'message': 'Error executing distributed API request',
               'remediation': ''},
        3015: 'Cannot access directory',
        3016: 'Received an error response',
        3018: 'Error sending request',
        3020: {'message': 'Timeout sending request',
               'remediation': 'Please, try to make the request again'},
        3021: 'Timeout executing API request',
        3022: {'message': 'Unknown node ID',
               'remediation': 'Check the name of the node'},
        3023: {'message': 'Worker node is not connected to master',
               'remediation': 'Check the cluster.log located at WAZUH_HOME/logs/cluster.log file to see if there are '
                              'connection errors. Restart the `wazuh-manager` service.'},
        3024: "Length of command exceeds limit defined in wazuh.cluster.common.Handler.cmd_len.",
        3025: {'message': "Could not decrypt message",
               'remediation': "Check the cluster key is correct in the worker's "
                              f"[wazuh-manager.conf](https://documentation.wazuh.com/{DOCU_VERSION}/user-manual/reference/"
                              f"ossec-conf/cluster.html#key)"
                              ", ensure it is the same that the master's."},
        3026: "Error sending request: Memory error. Request chunk size divided by 2.",
        3027: "Unknown received task name",
        3028: {'message': "Worker node ID already exists",
               'remediation': f"Check and fix [worker names](https://documentation.wazuh.com/{DOCU_VERSION}/"
                              f"user-manual/reference/ossec-conf/cluster.html#node-name)"
                              " and restart the `wazuh-manager` service."},
        3029: {"message": "Connected worker with same name as the master",
               "remediation": f"Check and fix the [worker name](https://documentation.wazuh.com/{DOCU_VERSION}/"
                              f"user-manual/reference/ossec-conf/cluster.html#node-name)"
                              " and restart the `wazuh-manager` service in the node"},
        3030: {'message': 'Worker does not belong to the same cluster',
               'remediation': f"Change the [cluster name](https://documentation.wazuh.com/{DOCU_VERSION}/"
                              f"user-manual/reference/ossec-conf/cluster.html#name)"
                              " in the worker configuration to match the master's and restart the `wazuh-manager` "
                              "service"},
        3031: {'message': "Worker and master versions are not the same",
               'remediation': f"[Update](https://documentation.wazuh.com/{DOCU_VERSION}/upgrade-guide/index.html)"
                              " master and workers to the same version."},
        3032: "Could not forward DAPI request. Connection not available.",
        3034: "Error sending file. File not found.",
        3035: "String couldn't be found",
        3036: "JSON couldn't be loaded",
        3037: 'Error while processing Agent-info chunks',
        3038: "Error while processing extra-valid files",
        3039: "Timeout while waiting to receive a file",
        3040: "Error while waiting to receive a file",
        3050: "Payload size exceeds maximum allowed limit",
        3051: "Too many concurrent divided messages",
        3052: "Invalid cluster file parameter",
        3053: "Decompressed file exceeds the maximum allowed size",
        3060: {'message': "Invalid node name format",
               'remediation': f"Check and fix [worker names](https://documentation.wazuh.com/{DOCU_VERSION}/"
                              f"user-manual/reference/ossec-conf/cluster.html#node-name)"
                              " and restart the `wazuh-manager` service."},
        3061: {'message': 'Unknown cluster item key',
               'remediation': 'The received file metadata refers to a cluster item key which is not defined in the '
                              'local cluster configuration. Check that every node of the cluster runs the same Wazuh '
                              'version and check the `WAZUH_HOME/logs/cluster.log` file to identify the rejected '
                              'item key.'},
        3062: {'message': 'Rejected by the cluster synchronization guard',
               'remediation': 'The reported file was not synchronized because it resolves outside its cluster item '
                              'directory, is listed as an excluded file, or belongs to a cluster item which is not '
                              'allowed to be synchronized. Check the `WAZUH_HOME/logs/cluster.log` file to identify '
                              'the rejected file.'},
        3063: {'message': 'Cluster protocol handshake failed',
               'remediation': 'The peer did not complete the cluster protocol handshake: it opened the connection '
                              'with an unsupported preamble, or it sent a frame the handshake does not allow (one '
                              'before proving the cluster key, or one larger than a single chunk). Check that every '
                              'node of the cluster runs the same Wazuh version, that only cluster nodes can reach '
                              'the cluster port, and check the `WAZUH_HOME/logs/cluster.log` file for the rejected '
                              'connection.'},
        3064: {'message': 'Cluster message failed session verification',
               'remediation': 'A message was decrypted but was not the next message of this connection, or its header '
                              'did not match its contents. The connection was closed; it may indicate replayed or '
                              'tampered cluster traffic. Check the `WAZUH_HOME/logs/cluster.log` file.'},

        # RBAC exceptions
        # The messages of these exceptions are provisional until the RBAC documentation is published.
        4000: {'message': "Permission denied",
               'remediation': "Please, make sure you have permissions to execute the current request. "
                              f"For more information on how to set up permissions, please visit https://documentation."
                              f"wazuh.com/{DOCU_VERSION}/user-manual/api/rbac/configuration.html"},
        4001: {'message': 'The body of the request is empty, you must specify what you want to modify'},
        4002: {'message': 'The specified role does not exist',
               'remediation': 'Please, create the specified role with the endpoint POST /security/roles'},
        4003: {'message': 'The specified rule is invalid',
               'remediation': 'The rule must be a non-empty JSON object whose keys are the logical operators AND, '
                              'OR and NOT, holding a rule or a non-empty list of rules, or the functions MATCH, '
                              'MATCH$, FIND and FIND$, holding a non-empty object.'},
        4005: {'message': 'The specified name or rule already exists'},
        4006: {'message': 'The specified policy is invalid',
               'remediation': 'The policy must be in JSON format and its keys must be "actions", "resources" and'
                              ' "effect". The actions and resources must be split by ":". Example: agent:id:001. '
                              'Neither list may be empty, every action and resource type must be one listed by '
                              'GET /security/actions and GET /security/resources, and the effect must be "allow" '
                              'or "deny"'},
        4007: {'message': 'The specified policy does not exist',
               'remediation': 'Please, create the specified policy with the endpoint POST /security/policies'},
        4008: {'message': 'The specified resource is required for a correct Wazuh\'s functionality'},
        4009: {'message': 'The specified name or policy already exists'},
        4010: {'message': 'The specified role-policy relation does not exist',
               'remediation': 'Please, create the specified role-policy relation with the endpoint '
                              'POST /security/roles/{role_id}/policies'},
        4011: {'message': 'The specified role-policy link already exist'},
        4013: {'message': 'The specified name already exists'},
        4016: {'message': 'The specified user-role relation does not exist',
               'remediation': 'Please, create the specified user-role relation with the endpoint '
                              'POST /security/user/{username}/roles'},
        4017: {'message': 'The specified user-role relation already exists'},
        4018: {'message': 'Level cannot be a negative number'},
        4019: {'message': 'Invalid resource specified',
               'remediation': f'Please, check the current RBAC resources, for more information please visit https:/'
                              f'/documentation.wazuh.com/{DOCU_VERSION}/user-manual/api/rbac/configuration.html'},
        4020: {'message': 'Invalid endpoint specified',
               'remediation': 'Valid endpoints are: '},
        4021: 'Error reading security configuration',
        4022: {'message': 'The specified security rule does not exist',
               'remediation': 'Please, create the specified security rule with the endpoint POST /security/rules'},
        4023: {'message': 'The specified role-rule relation already exist'},
        4024: {'message': 'The specified role-rule relation does not exist',
               'remediation': 'Please, create the specified role-rules relation with the endpoint '
                              'POST /security/roles/{role_id}/rules'},
        4025: {'message': 'The specify relationship could not be removed'},
        4500: {'message': 'The specified resources are invalid',
               'remediation': 'Please, make sure permissions are properly defined, '
                              f'for more information on setting up permissions please visit https://documentation.'
                              f'wazuh.com/{DOCU_VERSION}/user-manual/api/rbac/configuration.html'},

        # User management
        5000: {'message': 'The user could not be created',
               'remediation': 'Please check that the user does not exist, '
                              'to do this you can use the `GET /security/users` call'},
        5001: {'message': 'The user does not exist',
               'remediation': 'The user can be created with the endpoint POST /security/users'},
        5004: {'message': 'The user could not be removed or updated',
               'remediation': 'Administrator users cannot be removed or updated'},
        5007: {'message': 'Insecure user password provided',
               'remediation': 'The password must contain at least one letter and one number, and only '
                              'printable ASCII characters without spaces.'},
        5008: {'message': 'The current user cannot be deleted',
               'remediation': 'You can delete this user with the administrator user (wazuh) or '
                              'any other user with the necessary permissions'},
        5009: {'message': 'Insecure user password provided',
               'remediation': 'The password must contain a length between 12 and 64 characters.'},
        5010: {'message': 'The value of the parameter allow_run_as is invalid',
               'remediation': 'The value of the allow_run_as parameter must be true (enabled authentication through '
                              'authorization context) or false (disabled authentication through authorization context).'
               },
        5011: {'message': 'Administrator users can only be modified by themselves',
               'remediation': 'Log in as administrator and try again'},

        # Security issues
        6000: {'message': 'Limit of login attempts reached. '
                          'The current IP has been blocked due to a high number of login attempts'},
        6001: {'message': 'Maximum number of requests per minute reached',
               'remediation': f'This limit can be changed in api.yaml file. More information here: https:/'
                              f'/documentation.wazuh.com/{DOCU_VERSION}/user-manual/api/configuration.html#'
                              f'configuration-file'},
        6005: {'message': 'Maximum number of unauthenticated requests per minute reached',
               'remediation': f'This limit can be changed in api.yaml file. More information here: https:/'
                              f'/documentation.wazuh.com/{DOCU_VERSION}/user-manual/api/configuration.html#'
                              f'configuration-file'},
        6006: {'message': 'Too many login attempts are being processed',
               'remediation': 'Try again later'},
        6002: {'message': 'The request body has no content-type or one the operation does not accept'},
        6003: {'message': 'Error trying to load the JWT secret',
               'remediation': 'Make sure you have the right permissions: WAZUH_PATH/api/configuration/security/'
                              'jwt_secret'},
        6004: {'message': 'The current user does not have authentication enabled through authorization context',
               'remediation': f'You can enable it using the following endpoint: https://documentation.wazuh.com/'
                              f'{DOCU_VERSION}/user-manual/api/reference.html#operation/api.controllers.'
                              f'security_controller.edit_run_as'},

        # Vulnerability scan
        8001: {'message': 'Vulnerability detection module has not been initialized yet'},
        8002: {'message': 'Vulnerability detection feed is not ready yet'},
        8003: {'message': 'Vulnerability scanner is not ready yet'},
        8004: {'message': 'Indexer is not available for vulnerability scanning'},
        8005: {'message': 'Vulnerability scan queue is full, please retry later'},
        8006: {'message': 'Vulnerability scanner module is shutting down'},
    }

    # Reserve vulnerability scan's remaining custom errors
    ERRORS.update({key: {'message': 'Vulnerability scan\'s reserved exception IDs (8001-9000). '
                                    'The error message will be the output of vulnerability scan module'}
                   for key in range(8007, 9000)})

    def __init__(self, code: int, extra_message: str = None, extra_remediation: str = None, cmd_error: bool = False,
                 dapi_errors: dict = None, title: str = None, type: str = None):
        """Create a WazuhException object.

        Parameters
        ----------
        code : int
            Exception code.
        extra_message : str
            Adds an extra message to the error description.
        extra_remediation : str
            Adds an extra description to remediation.
        cmd_error : bool
            If it is a custom error code (i.e. ossec commands), the error description will be the message.
        dapi_errors : dict
            Dictionary with details about node and logfile. I.e.: {'master-node': {'error': 'Wazuh Internal error',
            'logfile': WAZUH_HOME/logs/api.log}}
        title : str
            Name of the exception to be shown.
        type : str
            Type of the exception.
        """
        self._type = type if type else 'about:blank'
        self._title = title if title else self.__class__.__name__
        self._code = code
        self._extra_message = extra_message
        self._extra_remediation = extra_remediation
        self._cmd_error = cmd_error
        self._dapi_errors = {} if dapi_errors is None else deepcopy(dapi_errors)

        if not cmd_error and self._code in self.ERRORS:
            error_details = self.ERRORS[self._code]
            if isinstance(error_details, dict):
                code_message, code_remediation = error_details.get('message', ''), error_details.get('remediation', None)
            else:
                code_message, code_remediation = error_details, None

            if extra_message:
                if isinstance(extra_message, dict):
                    self._message = code_message.format(**extra_message)
                else:
                    self._message = f"{code_message}: {extra_message}"
            else:
                self._message = code_message
            self._remediation = code_remediation if extra_remediation is None \
                else f"{code_remediation}: {extra_remediation}"
        else:
            self._message = extra_message
            self._remediation = None

    def __str__(self):
        return f"Error {self._code} - {self._message}"

    def __repr__(self):
        return repr(self.to_dict())

    def __eq__(self, other):
        if not isinstance(other, WazuhException):
            return NotImplemented
        return (self._type,
                self._title,
                self._code,
                self._extra_message,
                self._extra_remediation,
                self._cmd_error) == (other._type,
                                     other._title,
                                     other._code,
                                     other._extra_message,
                                     other._extra_remediation,
                                     other._cmd_error)

    def __hash__(self):
        return hash(
            (self._type, self._title, self._code, self._extra_message if isinstance(self._extra_message, str) else None,
              self._extra_remediation, self._cmd_error))

    def __or__(self, other):
        if isinstance(other, WazuhException):
            result = self.__class__(**self.to_dict())
            result.dapi_errors = {**self._dapi_errors, **other.dapi_errors}
        else:
            result = other | self
        return result

    def __deepcopy__(self, memodict=None):
        obj = self.__class__(self.code)
        obj.__dict__ = deepcopy(dict(self.__dict__))
        return obj

    def to_dict(self) -> dict:
        return {'type': self._type,
                'title': self._title,
                'code': self._code,
                'extra_message': self._extra_message,
                'extra_remediation': self._extra_remediation,
                'cmd_error': self._cmd_error,
                'dapi_errors': self._dapi_errors
                }

    @property
    def type(self):
        return self._type

    @property
    def title(self):
        return self._title

    @property
    def message(self):
        return self._message

    @property
    def remediation(self):
        return self._remediation

    @property
    def dapi_errors(self):
        return self._dapi_errors

    @dapi_errors.setter
    def dapi_errors(self, value):
        self._dapi_errors = value

    @property
    def code(self):
        return self._code

    @classmethod
    def from_dict(cls, dct):
        return cls(**dct)


class WazuhInternalError(WazuhException):
    """
    This type of exception is raised when an unexpected error in framework code occurs,
    which means an internal error could not be handled
    """
    _default_type = "about:blank"
    _default_title = "Wazuh Internal Error"

    def __init__(self, code: int, extra_message: str = None, extra_remediation: str = None, cmd_error: bool = False,
                 dapi_errors: dict = None, ids: Union[list, set] = None, title: str = None, type: str = None):
        """Create a WazuhInternalError exception.

        Parameters
        ----------
        code : int
            Exception code.
        extra_message : str
            Adds an extra message to the error description.
        extra_remediation : str
            Adds an extra description to remediation.
        cmd_error : bool
            If it is a custom error code (i.e. ossec commands), the error description will be the message.
        dapi_errors : dict
            Dictionary with details about node and logfile. I.e.: {'master-node': {'error': 'Wazuh Internal error',
            'logfile': WAZUH_HOME/logs/api.log}}
        title : str
            Name of the exception to be shown.
        type : str
            Type of the exception.
        ids : list or set
            List or set with the ids involved in the exception
        """

        super().__init__(code, extra_message=extra_message,
                         extra_remediation=extra_remediation,
                         cmd_error=cmd_error,
                         dapi_errors=dapi_errors,
                         title=title if title else self._default_title,
                         type=type if type else self._default_type
                         )
        self._ids = set() if ids is None else set(ids)


class WazuhClusterError(WazuhInternalError):
    """
    This type of exception is raised inside the cluster.
    """
    _default_type = "about:blank"
    _default_title = "Wazuh Cluster Error"




class WazuhIndexerError(WazuhInternalError):
    """Indexer client exception."""

    _default_type = 'about:blank'
    _default_title = 'Wazuh Indexer Error'


class WazuhError(WazuhException):
    """
    This type of exception is raised as a controlled response to a bad request from user
    that cannot be performed properly.
    """
    _default_type = "about:blank"
    _default_title = "Bad Request"

    def __init__(self, code: int, extra_message: str = None, extra_remediation: str = None, cmd_error: bool = False,
                 dapi_errors: dict = None, ids: Union[list, set] = None, title: str = None, type: str = None):
        """Create a WazuhError exception.

        Parameters
        ----------
        code : int
            Exception code.
        extra_message : str
            Adds an extra message to the error description.
        extra_remediation : str
            Adds an extra description to remediation.
        cmd_error : bool
            If it is a custom error code (i.e. ossec commands), the error description will be the message.
        dapi_errors : dict
            Dictionary with details about node and logfile. I.e.: {'master-node': {'error': 'Wazuh Internal error',
            'logfile': WAZUH_HOME/logs/api.log}}
        title : str
            Name of the exception to be shown.
        type : str
            Type of the exception.
        ids : list or set
            List or set with the ids involved in the exception
        """

        super().__init__(code, extra_message=extra_message,
                         extra_remediation=extra_remediation,
                         cmd_error=cmd_error,
                         dapi_errors=dapi_errors,
                         title=title if title else self._default_title,
                         type=type if type else self._default_type
                         )
        self._ids = set() if ids is None else set(ids)

    @property
    def ids(self):
        return self._ids

    def __or__(self, other):
        result: WazuhError = super().__or__(other)
        if isinstance(result, WazuhError):
            if hasattr(other, 'ids'):
                result._ids = self.ids | other.ids
        return result

    def to_dict(self) -> dict:
        result = super().to_dict()
        result['ids'] = list(self.ids)

        return result


class WazuhPermissionError(WazuhError):
    """
    This type of exception is raised as a controlled response to a permission denied accessing a resource.
    """
    _default_type = "about:blank"
    _default_title = "Permission Denied"


class WazuhResourceNotFound(WazuhError):
    """
    This type of exception is raised as a controlled response to a not found resource.
    """
    _default_type = "about:blank"
    _default_title = "Resource Not Found"


class WazuhTooManyRequests(WazuhError):
    """
    This type of exception is raised as a controlled response to too many requests.
    """
    _default_type = "about:blank"
    _default_title = "Too Many Requests"


class WazuhUnsupportedMediaType(WazuhError):
    """
    This type of exception is raised as a controlled response to a request body whose content type is missing or is
    not one the operation accepts
    """
    _default_type = "about:blank"
    _default_title = "Unsupported Media Type"

class IndexerUnavailableError(WazuhIndexerError):
    """
    Raised when the indexer is temporarily unavailable after exhausting retries
    """
    _default_type = "about:blank"
    _default_title = "Wazuh Indexer Unavailable"


class IndexerConfigurationError(IndexerUnavailableError):
    """
    Raised when the indexer cannot be used because of the manager's own configuration or credentials (the indexer
    section, its hosts or TLS material, the keystore entries). Retrying without changing them cannot succeed.
    """
    _default_title = "Wazuh Indexer Misconfigured"
