/*
 * Wazuh task manager module
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include "upgrade/httpWpkRepository.hpp"

#include <gtest/gtest.h>

using namespace task_manager::upgrade;

TEST(UpgradeHttpWpkRepositoryTest, UserAgentDropsTheVersionPrefix)
{
    EXPECT_EQ(HttpWpkRepository::userAgentFor("v5.0.0"), "wazuh-manager/5.0.0");
}

TEST(UpgradeHttpWpkRepositoryTest, UserAgentKeepsAVersionWithoutPrefix)
{
    EXPECT_EQ(HttpWpkRepository::userAgentFor("5.0.1"), "wazuh-manager/5.0.1");
}

TEST(UpgradeHttpWpkRepositoryTest, AFailureNamesTheUrlAndTheCause)
{
    const std::string url {"https://packages.example/wpk/versions"};

    // The repository answered: its status is the cause.
    EXPECT_EQ(HttpWpkRepository::describeFailure(url, "HTTP response code said error", 404),
              "Request to the WPK repository failed for '" + url + "': HTTP 404.");

    // It did not: the transport's own reason.
    EXPECT_EQ(HttpWpkRepository::describeFailure(url, "Couldn't resolve host name", 0),
              "Request to the WPK repository failed for '" + url + "': Couldn't resolve host name.");
    EXPECT_EQ(HttpWpkRepository::describeFailure(url, "", -1),
              "Request to the WPK repository failed for '" + url + "': no answer.");
}

TEST(UpgradeHttpWpkRepositoryTest, UserAgentIsNeverEmpty)
{
    // An empty CURLOPT_USERAGENT sends no header, which is exactly what a WAF blocks.
    EXPECT_EQ(HttpWpkRepository::userAgentFor(""), "wazuh-manager");
    EXPECT_EQ(HttpWpkRepository::userAgentFor("v"), "wazuh-manager");
    EXPECT_EQ(HttpWpkRepository::Options {}.userAgent, "wazuh-manager");
}
