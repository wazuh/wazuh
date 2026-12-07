# Wazuh

[![Slack](https://img.shields.io/badge/slack-join-blue.svg)](https://wazuh.com/community/join-us-on-slack/)
[![Email](https://img.shields.io/badge/email-join-blue.svg)](https://groups.google.com/forum/#!forum/wazuh)
[![Documentation](https://img.shields.io/badge/docs-view-green.svg)](https://documentation.wazuh.com)
[![Documentation](https://img.shields.io/badge/web-view-green.svg)](https://wazuh.com)
[![Coverity](https://scan.coverity.com/projects/10992/badge.svg)](https://scan.coverity.com/projects/wazuh-wazuh)
[![Twitter](https://img.shields.io/twitter/follow/wazuh?style=social)](https://twitter.com/wazuh)
[![YouTube](https://img.shields.io/youtube/views/peTSzcAueEc?style=social)](https://www.youtube.com/watch?v=peTSzcAueEc)


Wazuh is a free and open source platform used for threat prevention, detection, and response. It is capable of protecting workloads across on-premises, virtualized, containerized, and cloud-based environments.

Wazuh solution consists of an endpoint security agent, deployed to the monitored systems, and a management server, which collects and analyzes data gathered by the agents. Besides, Wazuh is fully integrated with the Wazuh Indexer, providing a search engine and data visualization tool that allows users to navigate through their security alerts.

## Wazuh capabilities

A brief presentation of some of the more common use cases of the Wazuh solution.

**Intrusion detection**

Wazuh agents scan the monitored systems looking for malware, rootkits and suspicious anomalies. They can detect hidden files, cloaked processes or unregistered network listeners, as well as inconsistencies in system call responses.

In addition to agent capabilities, the server component uses a signature-based approach to intrusion detection, using its regular expression engine to analyze collected log data and look for indicators of compromise.

**Log data analysis**

Wazuh agents read operating system and application logs, and securely forward them to a central manager for rule-based analysis and storage. When no agent is deployed, the server can also receive data via syslog from network devices or applications.

The Wazuh rules help make you aware of application or system errors, misconfigurations, attempted and/or successful malicious activities, policy violations and a variety of other security and operational issues.

**File integrity monitoring**

Wazuh monitors the file system, identifying changes in content, permissions, ownership, and attributes of files that you need to keep an eye on. In addition, it natively identifies users and applications used to create or modify files.

File integrity monitoring capabilities can be used in combination with threat intelligence to identify threats or compromised hosts. In addition, several regulatory compliance standards, such as PCI DSS, require it.

**Vulnerability detection**

Wazuh agents pull software inventory data and send this information to the server, where it is correlated with continuously updated CVE (Common Vulnerabilities and Exposure) databases, in order to identify well-known vulnerable software.

Automated vulnerability assessment helps you find the weak spots in your critical assets and take corrective action before attackers exploit them to sabotage your business or steal confidential data.

**Configuration assessment**

Wazuh monitors system and application configuration settings to ensure they are compliant with your security policies, standards and/or hardening guides. Agents perform periodic scans to detect applications that are known to be vulnerable, unpatched, or insecurely configured.

Additionally, configuration checks can be customized, tailoring them to properly align with your organization. Alerts include recommendations for better configuration, references and mapping with regulatory compliance.

**Incident response**

Wazuh agents provide out-of-the-box active responses to perform various countermeasures to address active threats, such as blocking access to a system from the threat source when certain criteria are met.

In addition, Wazuh can be used to remotely run commands or system queries on agents, identifying indicators of compromise (IOCs) and helping perform other live forensics or incident response tasks.

**Regulatory compliance**

Wazuh provides some of the necessary security controls to become compliant with industry standards and regulations. These features, combined with its scalability and multi-platform support help organizations meet technical compliance requirements.

Wazuh is widely used by payment processing companies and financial institutions to meet PCI DSS (Payment Card Industry Data Security Standard) requirements. Its web user interface provides reports and dashboards that can help with this and other regulations (e.g. GPG13 or GDPR).

**Cloud security**

Wazuh helps monitoring cloud infrastructure at an API level, using integration modules that are able to pull security data from well known cloud providers, such as Amazon AWS, Azure or Google Cloud. In addition, Wazuh provides rules to assess the configuration of your cloud environment, easily spotting weaknesses.

In addition, Wazuh light-weight and multi-platform agents are commonly used to monitor cloud environments at the instance level.

**Containers security**

Wazuh provides security visibility into your Docker hosts and containers, monitoring their behavior and detecting threats, vulnerabilities and anomalies. The Wazuh agent has native integration with the Docker engine allowing users to monitor images, volumes, network settings, and running containers.

Wazuh continuously collects and analyzes detailed runtime information. For example, alerting for containers running in privileged mode, vulnerable applications, a shell running in a container, changes to persistent volumes or images, and other possible threats.

## WUI

The Wazuh WUI provides a powerful user interface for data visualization and analysis. This interface can also be used to manage Wazuh configuration and to monitor its status.

**Modules overview**

![Modules overview](https://github.com/wazuh/wazuh-dashboard-plugins/raw/main/screenshots/app.png)

**Security events**

![Overview](https://github.com/wazuh/wazuh-dashboard-plugins/blob/main/screenshots/app2.png)

**Integrity monitoring**

![Overview](https://github.com/wazuh/wazuh-dashboard-plugins/blob/main/screenshots/app3.png)

**Vulnerability detection**

![Overview](https://github.com/wazuh/wazuh-dashboard-plugins/blob/main/screenshots/app4.png)

**Regulatory compliance**

![Overview](https://github.com/wazuh/wazuh-dashboard-plugins/blob/main/screenshots/app5.png)

**Agents overview**

![Overview](https://github.com/wazuh/wazuh-dashboard-plugins/blob/main/screenshots/app6.png)

**Agent summary**

![Overview](https://github.com/wazuh/wazuh-dashboard-plugins/blob/main/screenshots/app7.png)

## Orchestration

Here you can find all the automation tools maintained by the Wazuh team.

* [Wazuh AWS CloudFormation](https://github.com/wazuh/wazuh-cloudformation)

* [Docker containers](https://github.com/wazuh/wazuh-docker)

* [Wazuh Ansible](https://github.com/wazuh/wazuh-ansible)

* [Wazuh Chef](https://github.com/wazuh/wazuh-chef)

* [Wazuh Puppet](https://github.com/wazuh/wazuh-puppet)

* [Wazuh Kubernetes](https://github.com/wazuh/wazuh-kubernetes)

* [Wazuh Bosh](https://github.com/wazuh/wazuh-bosh)

* [Wazuh Salt](https://github.com/wazuh/wazuh-salt)

## Branches

* `main` branch contains the latest code, be aware of possible bugs on this branch.

## Software and libraries used

<!-- third-party:begin -->
| Software                                                                | Version    | Author                          | License                                                                      |
| ----------------------------------------------------------------------- | ---------- | ------------------------------- | ---------------------------------------------------------------------------- |
| [abseil-cpp](https://github.com/abseil/abseil-cpp)                      | 20250127.2 | Google Inc.                     | Apache 2.0 License                                                           |
| [asio](https://github.com/chriskohlhoff/asio)                           | 1.38.2     | Christopher M. Kohlhoff         | Boost Software License 1.0                                                   |
| [Brotli](https://github.com/google/brotli)                              | 1.2.1      | The Brotli Authors              | MIT License                                                                  |
| [bzip2](https://github.com/libarchive/bzip2)                            | 1.0.8      | Julian Seward                   | BSD License                                                                  |
| [cJSON](https://github.com/DaveGamble/cJSON)                            | 1.7.18     | Dave Gamble                     | MIT License                                                                  |
| [concurrentqueue](https://github.com/cameron314/concurrentqueue)        | 1.0.4      | Cameron Desrochers              | BSD 2-Clause or Boost Software License 1.0                                   |
| [cpp-httplib](https://github.com/yhirose/cpp-httplib)                   | 0.51.0     | yhirose                         | MIT License                                                                  |
| [cPython](https://github.com/python/cpython)                            | 3.12.16    | Guido van Rossum                | Python Software Foundation License version 2                                 |
| [cURL](https://github.com/curl/curl)                                    | 8.20.0     | Daniel Stenberg                 | curl License                                                                 |
| [dbus](https://gitlab.freedesktop.org/dbus/dbus)                        | 1.14.10    | freedesktop.org                 | GNU Public License version 2                                                 |
| [expected-lite](https://github.com/martinmoene/expected-lite)           | 0.10.0     | Martin Moene                    | Boost Software License 1.0                                                   |
| [fast_float](https://github.com/fastfloat/fast_float)                   | 6.1.4      | Daniel Lemire et al.            | Apache 2.0, Boost 1.0 or MIT License                                         |
| [Flatbuffers](https://github.com/google/flatbuffers/)                   | 23.5.26    | Google Inc.                     | Apache 2.0 License                                                           |
| [fmt](https://github.com/fmtlib/fmt)                                    | 8.1.1      | Victor Zverovich                | MIT License                                                                  |
| [Google Benchmark](https://github.com/google/benchmark)                 | 1.6.1      | Google Inc.                     | Apache 2.0 License                                                           |
| [GoogleTest](https://github.com/google/googletest)                      | 1.11.0     | Google Inc.                     | 3-Clause "New" BSD License                                                   |
| [Hinnant date](https://github.com/HowardHinnant/date)                   | 3.0.1      | Howard Hinnant                  | MIT License                                                                  |
| [IANA tzdata](https://data.iana.org/time-zones/)                        | 2026a      | IANA / tz contributors          | Public Domain                                                                |
| [jemalloc](https://github.com/jemalloc/jemalloc)                        | 5.2.1      | Jason Evans                     | 2-Clause "Simplified" BSD License                                            |
| [jwt-cpp](https://github.com/Thalhammer/jwt-cpp)                        | 0.7.2      | Dominik Thalhammer              | MIT License                                                                  |
| [libbpf](https://github.com/libbpf/libbpf)                              | 1.7.0      | libbpf                          | GNU Lesser General Public License version 2.1                                |
| [libdb](https://github.com/yasuhirokimura/db18)                         | 18.1.40    | Oracle Corporation              | Affero GPL v3                                                                |
| [libffi](https://github.com/libffi/libffi)                              | 3.2.1      | Anthony Green                   | MIT License                                                                  |
| [libgcc_s](https://gcc.gnu.org/)                                        | GCC 14     | Free Software Foundation, Inc.  | GNU Public License version 3 or later with the GCC Runtime Library Exception |
| [libmaxminddb](https://github.com/maxmind/libmaxminddb)                 | 1.9.1      | MaxMind, Inc.                   | Apache 2.0 License                                                           |
| [libpcre2](https://github.com/PCRE2Project/pcre2)                       | 10.42      | Philip Hazel                    | BSD License                                                                  |
| [libplist](https://github.com/libimobiledevice/libplist)                | 2.2.0      | Aaron Burghardt et al.          | GNU Lesser General Public License version 2.1                                |
| [libstdc++](https://gcc.gnu.org/)                                       | GCC 14     | Free Software Foundation, Inc.  | GNU Public License version 3 or later with the GCC Runtime Library Exception |
| [libYAML](https://github.com/yaml/libyaml)                              | 0.2.1      | Kirill Simonov                  | MIT License                                                                  |
| [Linux Audit userspace](https://github.com/linux-audit/audit-userspace) | 2.8.4      | Rik Faith                       | GNU Lesser General Public License version 2.1                                |
| [llhttp](https://github.com/nodejs/llhttp)                              | 9.4.2      | Fedor Indutny                   | MIT License                                                                  |
| [Lua](https://github.com/lua/lua)                                       | 5.4.8      | PUC-Rio                         | MIT License                                                                  |
| [nlohmann](https://github.com/nlohmann/json)                            | 3.11.2     | Niels Lohmann                   | MIT License                                                                  |
| [OpenSSL](https://github.com/openssl/openssl)                           | 3.6.2      | OpenSSL Software Foundation     | Apache 2.0 License                                                           |
| [popt](https://github.com/rpm-software-management/popt)                 | 1.18       | Jeff Johnson & Erik Troan       | MIT License                                                                  |
| [procps](https://gitlab.com/procps-ng/procps)                           | 3.2.8      | Brian Edmonds et al.            | GNU Library General Public License version 2                                 |
| [protobuf](https://github.com/protocolbuffers/protobuf)                 | 3.21.12    | Google Inc.                     | 3-Clause "New" BSD License                                                   |
| [pugixml](https://github.com/zeux/pugixml)                              | 1.15       | Arseny Kapoulkine               | MIT License                                                                  |
| [RapidJSON](https://github.com/Tencent/rapidjson)                       | 1.1.0      | THL A29 Limited and Milo Yip    | MIT License                                                                  |
| [RE2](https://github.com/google/re2)                                    | 2024-06-01 | The RE2 Authors                 | 3-Clause "New" BSD License                                                   |
| [RESTinio](https://github.com/Stiffstream/restinio)                     | 0.7.10     | Stiffstream                     | BSD 3-Clause, Boost 1.0, MIT and zlib Licenses                               |
| [RocksDB](https://github.com/facebook/rocksdb/)                         | 8.3.2      | Facebook Inc.                   | Apache 2.0 License                                                           |
| [rpm](https://github.com/rpm-software-management/rpm)                   | 4.20.1     | Marc Ewing & Erik Troan         | GNU Public License version 2                                                 |
| [RxCpp](https://github.com/ReactiveX/RxCpp)                             | 4.1.1      | RxCpp contributors              | Apache 2.0 License                                                           |
| [simdjson](https://github.com/simdjson/simdjson)                        | 3.13.0     | Daniel Lemire                   | Apache License 2.0 or MIT License                                            |
| [spdlog](https://github.com/gabime/spdlog)                              | 1.14.1     | Gabi Melman                     | MIT License                                                                  |
| [sqlite](https://github.com/sqlite/sqlite)                              | 3.53.1     | D. Richard Hipp                 | Public Domain (no restrictions)                                              |
| [Taskflow](https://github.com/taskflow/taskflow)                        | 3.7.0      | Tsung-Wei Huang                 | MIT License                                                                  |
| [yaml-cpp](https://github.com/jbeder/yaml-cpp)                          | 0.8.0      | Jesse Beder                     | MIT License                                                                  |
| [zlib](https://github.com/madler/zlib)                                  | 1.3.1      | Jean-loup Gailly & Mark Adler   | zlib/libpng License                                                          |
| [zstd](https://github.com/facebook/zstd)                                | 1.5.7      | Meta Platforms, Inc. (Facebook) | 3-Clause "New" BSD License                                                   |
<!-- third-party:end -->

* [PyPi packages](framework/requirements.txt)

## Documentation

* [Full documentation](http://documentation.wazuh.com)
* [Wazuh installation guide](https://documentation.wazuh.com/current/installation-guide/index.html)
* [CISA KEV and NVD CVE Vulnerability MCP](https://mcpstamp.com/free-servers/cisa-kev-nvd-cve-vulnerability-mcp/) for free zero-key CVE severity and Known Exploited Vulnerabilities lookups in AI triage workflows

## Get involved

Become part of the [Wazuh's community](https://wazuh.com/community/) to learn from other users, participate in discussions, talk to our developers and contribute to the project.

If you want to contribute to our project please don’t hesitate to make pull-requests, submit issues or send commits, we will review all your questions.

You can also join our [Slack community channel](https://wazuh.com/community/join-us-on-slack/) and [mailing list](https://groups.google.com/d/forum/wazuh) by sending an email to [wazuh+subscribe@googlegroups.com](mailto:wazuh+subscribe@googlegroups.com), to ask questions and participate in discussions.

Stay up to date on news, releases, engineering articles and more.

* [Wazuh website](http://wazuh.com)
* [Linkedin](https://www.linkedin.com/company/wazuh)
* [YouTube](https://www.youtube.com/c/wazuhsecurity)
* [Twitter](https://twitter.com/wazuh)
* [Wazuh blog](https://wazuh.com/blog/)
* [Slack announcements channel](https://wazuh.com/community/join-us-on-slack/)

## Authors

Copyright (C) Wazuh Inc.

Based on the OSSEC project started by Daniel Cid.

The Wazuh engine (`src/engine/`, installed as `wazuh-manager-analysisd`) is licensed under the GNU Affero General Public License v3.0 or later. See [src/engine/COPYING-engine](src/engine/COPYING-engine) and [src/engine/LICENSE-engine](src/engine/LICENSE-engine). The shared libraries it links together with the rest of the manager and the agent (`src/shared_modules/utils`, `manager_config`, `keystore`, `common`, `indexer_client`, `content_manager` and the `http-request` submodule) are dual-licensed under GPLv2 or AGPLv3 (`GPL-2.0-only OR AGPL-3.0-or-later`). Everything else is licensed under GPLv2; see [LICENSE](LICENSE).
