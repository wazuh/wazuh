/*
 * Wazuh SysInfo
 * Copyright (C) 2015, Wazuh Inc.
 * December 16, 2026.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */
#include "sysInfoProcessLinux_test.h"
#include "processNameLinux.h"

TEST_F(SysInfoProcessLinuxTest, KeepsFullNameOfLongBinary)
{
    EXPECT_EQ("wazuh-logcollector", linuxProcessName("wazuh-logcollec", "/var/ossec/bin/wazuh-logcollector"));
}

TEST_F(SysInfoProcessLinuxTest, KernelThreadUsesComm)
{
    EXPECT_EQ("kworker/0:1", linuxProcessName("kworker/0:1", ""));
}

TEST_F(SysInfoProcessLinuxTest, ArgvEndingInSlashUsesComm)
{
    EXPECT_EQ("bash", linuxProcessName("bash", "/usr/bin/"));
}

TEST_F(SysInfoProcessLinuxTest, ShortNameMatchingArgv)
{
    EXPECT_EQ("rsyslogd", linuxProcessName("rsyslogd", "/usr/sbin/rsyslogd"));
}

TEST_F(SysInfoProcessLinuxTest, CoreutilsMultiCall)
{
    EXPECT_EQ("coreutils", linuxProcessName("tail", "/usr/bin/coreutils"));
}

TEST_F(SysInfoProcessLinuxTest, ScriptRunByInterpreter)
{
    EXPECT_EQ("bash", linuxProcessName("entrypoint.sh", "/bin/bash"));
}

TEST_F(SysInfoProcessLinuxTest, RetitledWithSlash)
{
    EXPECT_EQ("0", linuxProcessName("bash", "sshd: root@pts/0"));
}

TEST_F(SysInfoProcessLinuxTest, RetitledWithoutSlash)
{
    EXPECT_EQ("qa3ctl", linuxProcessName("bash", "qa3ctl"));
}

TEST_F(SysInfoProcessLinuxTest, RetitledStartingWithComm)
{
    EXPECT_EQ("nginx -g daemon on; master_process on;",
              linuxProcessName("nginx", "nginx: master process /usr/sbin/nginx -g daemon on; master_process on;"));
}

TEST_F(SysInfoProcessLinuxTest, RetitledPostgres)
{
    EXPECT_EQ("main: checkpointer", linuxProcessName("postgres", "postgres: 14/main: checkpointer"));
}
