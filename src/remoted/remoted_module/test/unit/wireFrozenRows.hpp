/*
 * Wazuh remoted module (C++ worker bridge)
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifndef _REMOTED_TEST_WIRE_FROZEN_ROWS_HPP
#define _REMOTED_TEST_WIRE_FROZEN_ROWS_HPP

// The frozen rows of the wire suites, by sub-row ID, for a check that runs a sub-row somewhere else
// (the facade) and must hold it to the very same expectation. Each map stays in its suite's file, next
// to the case that asserts it; these functions only hand it out, so a literal is written once -- also
// for a suite that expects the very same answer as another one's row (the budget's refusal).

#include "wireRow.hpp"

#include <map>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace remoted::test::wire::frozen
{
    /// T1-T18: agentWireTransport_test.cpp.
    const std::map<std::string, Frozen>& transportRows();
    /// G1-G11: agentWireGateway_test.cpp.
    const std::map<std::string, Frozen>& gatewayRows();
    /// E1-E9: agentWireEnroll_test.cpp.
    const std::map<std::string, Frozen>& enrollRows();
    /// C1-C4: agentWireCacerts_test.cpp (a PEM body is this run's fixture, built when first asked).
    const std::map<std::string, Frozen>& cacertsRows();

    /// The frozen row of @p id in the suite that asserts it (T, G, E or C); null when it has none.
    inline const Frozen* rowOf(const std::string& id)
    {
        const std::map<std::string, Frozen>* rows = nullptr;
        switch (id.empty() ? '\0' : id.front())
        {
            case 'T': rows = &transportRows(); break;
            case 'G': rows = &gatewayRows(); break;
            case 'E': rows = &enrollRows(); break;
            case 'C': rows = &cacertsRows(); break;
            default: return nullptr;
        }
        const auto it = rows->find(id);
        return it == rows->end() ? nullptr : &it->second;
    }

    /// The frozen row of @p id under @p profile: its exception when it has one, otherwise rowOf().
    inline const Frozen* rowOf(const BackendProfile& profile, const std::string& id)
    {
        const auto exception = profile.exceptions.find(id);
        return exception != profile.exceptions.end() ? &exception->second.expected : rowOf(id);
    }

    /// The in-flight budget's refusal: T5's frozen row, byte for byte (Connection: close, no Server, no
    /// Date, the profile's close after the response), with @p milestones in place of T5's when given.
    inline Frozen budgetRefusal(std::optional<std::vector<std::string>> milestones = std::nullopt)
    {
        auto f = transportRows().at("T5.budget_503");
        if (milestones)
        {
            f.milestones = std::move(*milestones);
        }
        return f;
    }
} // namespace remoted::test::wire::frozen

#endif // _REMOTED_TEST_WIRE_FROZEN_ROWS_HPP
