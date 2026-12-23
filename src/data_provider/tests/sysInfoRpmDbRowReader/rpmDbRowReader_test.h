/*
 * Wazuh SysInfo
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */
#ifndef _RPM_DB_ROW_READER_TEST_H
#define _RPM_DB_ROW_READER_TEST_H

#include "gtest/gtest.h"
#include "gmock/gmock.h"

class RpmDbRowReaderTest : public ::testing::Test
{
    protected:

        RpmDbRowReaderTest() = default;
        virtual ~RpmDbRowReaderTest() = default;

        void SetUp() override;
        void TearDown() override;
};

#endif //_RPM_DB_ROW_READER_TEST_H
