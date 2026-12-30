/*
 * Wazuh SysInfo
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */
#include "sysInfoPort_test.h"
#include "ports/portImpl.h"
#include "ports/portProcessNameLinux.h"

void SysInfoPortTest::SetUp() {};

void SysInfoPortTest::TearDown()
{
};

using ::testing::_;
using ::testing::Return;

class SysInfoPortWrapperMock: public IPortWrapper
{
    public:
        SysInfoPortWrapperMock() = default;
        virtual ~SysInfoPortWrapperMock() = default;
        MOCK_METHOD(std::string, protocol, (), (const override));
        MOCK_METHOD(std::string, localIp, (), (const override));
        MOCK_METHOD(int32_t, localPort, (), (const override));
        MOCK_METHOD(std::string, remoteIP, (), (const override));
        MOCK_METHOD(int32_t, remotePort, (), (const override));
        MOCK_METHOD(int32_t, txQueue, (), (const override));
        MOCK_METHOD(int32_t, rxQueue, (), (const override));
        MOCK_METHOD(int64_t, inode, (), (const override));
        MOCK_METHOD(std::string, state, (), (const override));
        MOCK_METHOD(int32_t, pid, (), (const override));
        MOCK_METHOD(std::string, processName, (), (const override));
};

TEST_F(SysInfoPortTest, Test_SPEC_Data)
{
    SysInfoPortWrapperMock mock;
    nlohmann::json port {};
    EXPECT_CALL(mock, protocol()).Times(1).WillOnce(Return("1"));
    EXPECT_CALL(mock, localIp()).Times(1).WillOnce(Return("2"));
    EXPECT_CALL(mock, localPort()).Times(1).WillOnce(Return(3));
    EXPECT_CALL(mock, remoteIP()).Times(1).WillOnce(Return("4"));
    EXPECT_CALL(mock, remotePort()).Times(1).WillOnce(Return(5));
    EXPECT_CALL(mock, txQueue()).Times(1).WillOnce(Return(6));
    EXPECT_CALL(mock, rxQueue()).Times(1).WillOnce(Return(7));
    EXPECT_CALL(mock, inode()).Times(1).WillOnce(Return(4274126910));
    EXPECT_CALL(mock, state()).Times(1).WillOnce(Return("9"));
    EXPECT_CALL(mock, pid()).Times(1).WillOnce(Return(10));
    EXPECT_CALL(mock, processName()).Times(1).WillOnce(Return("11"));

    EXPECT_NO_THROW(PortImpl(mock).buildPortData(port));
    EXPECT_EQ("1", port.at("network_transport").get_ref<const std::string&>());
    EXPECT_EQ("2", port.at("source_ip").get_ref<const std::string&>());
    EXPECT_EQ(3, port.at("source_port").get<int32_t>());
    EXPECT_EQ("4", port.at("destination_ip").get_ref<const std::string&>());
    EXPECT_EQ(5, port.at("destination_port").get<int32_t>());
    EXPECT_EQ(6, port.at("host_network_egress_queue").get<int32_t>());
    EXPECT_EQ(7, port.at("host_network_ingress_queue").get<int32_t>());
    EXPECT_EQ(4274126910, port.at("file_inode").get<int64_t>());
    EXPECT_EQ("9", port.at("interface_state").get_ref<const std::string&>());
    EXPECT_EQ(10, port.at("process_pid").get<int32_t>());
    EXPECT_EQ("11", port.at("process_name").get_ref<const std::string&>());
}

TEST_F(SysInfoPortTest, ProcessNameFromStat)
{
    EXPECT_EQ("ctl", processNameFromStat("13207 (ctl) S 1 13207 13207 0 -1 4194304\n"));
    EXPECT_EQ("tmux: server", processNameFromStat("812 (tmux: server) S 1 812 812 0 -1 4194304\n"));
}

TEST_F(SysInfoPortTest, ProcessNameFromStatKeepsParentheses)
{
    EXPECT_EQ("x)y", processNameFromStat("13201 (x)y) S 1 13201 13201 0 -1 4194304\n"));
    EXPECT_EQ("a) S 1 (b", processNameFromStat("13202 (a) S 1 (b) S 1 13202 13202 0 -1 4194304\n"));
    EXPECT_EQ("(sd-pam)", processNameFromStat("905 ((sd-pam)) S 904 904 904 0 -1 4194304\n"));
}

TEST_F(SysInfoPortTest, ProcessNameFromStatWithoutNameIsUnknown)
{
    EXPECT_EQ(UNKNOWN_VALUE, processNameFromStat(""));
    EXPECT_EQ(UNKNOWN_VALUE, processNameFromStat("13201 (x"));
}
