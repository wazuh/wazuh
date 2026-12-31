#!/bin/bash
# Installs /agent.rpm, starts the agent and removes it. Runs with the bash 3.2 and rpm 4.4 of CentOS 5.
set -e

rpm -i /agent.rpm
sed -i 's,<endpoint>.*</endpoint>,<endpoint>127.0.0.1:1517/wazuh-manager/</endpoint>,' /var/ossec/etc/ossec.conf
/var/ossec/bin/wazuh-control start # Also loads the libraries of the modules, to check the configuration
sleep 15
cat /var/ossec/logs/ossec.log
/var/ossec/bin/wazuh-control status # Fails if a daemon is not running
rpm -e wazuh-agent
