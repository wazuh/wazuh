/*
 * Wazuh Inventory Harvester - SocketDBWrapper mock
 * Copyright (C) 2015, Wazuh Inc.
 * November 30, 2026.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */
#ifndef _MOCK_SOCKETDBWRAPPER_HPP
#define _MOCK_SOCKETDBWRAPPER_HPP

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include <chrono>
#include <optional>

#include "json.hpp"

/**
 * @class MockSocketDBWrapper
 *
 * @brief Mock of the wazuh-db client the harvester owns, to verify the queries it sends.
 */
class MockSocketDBWrapper
{
public:
    MockSocketDBWrapper() = default;
    virtual ~MockSocketDBWrapper() = default;

    /**
     * @brief Mock method for query.
     *
     * @note This method is intended for testing purposes and does not perform any real action.
     */
    MOCK_METHOD(void,
                query,
                (const std::string& query,
                 nlohmann::json& response,
                 const std::optional<std::chrono::milliseconds>& timeout),
                ());
};

#endif // _MOCK_SOCKETDBWRAPPER_HPP
