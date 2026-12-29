# Getting Started

This section walks through deploying the Wazuh Manager, from sizing the host to
a running installation:

- [Requirements](requirements.md) — supported operating systems and minimum hardware.
- [Packages](packages.md) — available packages per platform and where to download them.
- [Installation](installation.md) — installing the manager (DEB and RPM packages, or `install.sh` from
  sources), verifying it, and installing and enrolling agents.
- [Credentials](credentials.md) — how the manager provisions its passwords, the indexer
  credential and its TLS certificates, and what to do when it refuses to start.

After installing, continue with the [Configuration](../configuration/README.md)
section, and review the [Upgrade](../upgrade.md) page for version migration
constraints (a 4.x manager cannot be upgraded in place to 5.x).
