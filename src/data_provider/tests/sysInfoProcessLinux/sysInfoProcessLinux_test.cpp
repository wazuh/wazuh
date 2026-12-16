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

TEST_F(SysInfoProcessLinuxTest, CoreutilsMultiCallUsesComm)
{
    EXPECT_EQ("tail", linuxProcessName("tail", "/usr/bin/coreutils"));
}

TEST_F(SysInfoProcessLinuxTest, ScriptRunByInterpreterUsesComm)
{
    EXPECT_EQ("entrypoint.sh", linuxProcessName("entrypoint.sh", "/bin/bash"));
}

TEST_F(SysInfoProcessLinuxTest, RetitledWithSlashUsesComm)
{
    EXPECT_EQ("bash", linuxProcessName("bash", "sshd: root@pts/0"));
}

TEST_F(SysInfoProcessLinuxTest, RetitledWithoutSlashUsesComm)
{
    EXPECT_EQ("bash", linuxProcessName("bash", "qa3ctl"));
}

TEST_F(SysInfoProcessLinuxTest, RetitledStartingWithCommUsesComm)
{
    EXPECT_EQ("nginx", linuxProcessName("nginx", "nginx: master process /usr/sbin/nginx -g daemon on; master_process on;"));
}

TEST_F(SysInfoProcessLinuxTest, RetitledPostgresUsesComm)
{
    EXPECT_EQ("postgres", linuxProcessName("postgres", "postgres: 14/main: checkpointer"));
}

TEST_F(SysInfoProcessLinuxTest, UntruncatedFifteenCharacterName)
{
    EXPECT_EQ("abcdefghijklmno", linuxProcessName("abcdefghijklmno", "/usr/bin/abcdefghijklmno"));
}

TEST_F(SysInfoProcessLinuxTest, TruncatedCommNotExtendedByArgvUsesComm)
{
    EXPECT_EQ("my-long-script-", linuxProcessName("my-long-script-", "/usr/bin/python3"));
}

TEST_F(SysInfoProcessLinuxTest, TruncatedCommWithoutArgvUsesComm)
{
    EXPECT_EQ("wazuh-logcollec", linuxProcessName("wazuh-logcollec", ""));
}

TEST_F(SysInfoProcessLinuxTest, TruncatedCommShorterArgvUsesComm)
{
    EXPECT_EQ("wazuh-logcollec", linuxProcessName("wazuh-logcollec", "/var/ossec/bin/wazuh"));
}

TEST_F(SysInfoProcessLinuxTest, ReexecThroughProcSelfExeUsesArgv)
{
    EXPECT_EQ("dockerd", linuxProcessName("exe", "/usr/bin/dockerd"));
}

TEST_F(SysInfoProcessLinuxTest, ExecOfFdUsesArgv)
{
    EXPECT_EQ("sleep", linuxProcessName("3", "/usr/bin/sleep"));
}

TEST_F(SysInfoProcessLinuxTest, ExecOfFdWithoutArgvUsesComm)
{
    EXPECT_EQ("3", linuxProcessName("3", ""));
}

TEST_F(SysInfoProcessLinuxTest, CommStartingWithDigitsUsesComm)
{
    EXPECT_EQ("7z", linuxProcessName("7z", "/usr/bin/bash"));
}
