/*
 * Wazuh SCA
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#pragma once

#include <json.hpp>

#include <array>
#include <string>

namespace sca
{
    /// @brief Columns of the check metadata that a policy file may leave out.
    constexpr std::array<const char*, 6> OPTIONAL_CHECK_COLUMNS
    {
        "description", "rationale", "remediation", "refs", "compliance", "mitre"
    };

    /// @brief Removes the metadata stored as an empty string, which stands for a key the policy file does not have.
    /// @param check Check JSON object (modified in place)
    inline void RemoveEmptyMetadata(nlohmann::json& check)
    {
        for (const auto* column : OPTIONAL_CHECK_COLUMNS)
        {
            if (check.contains(column) && check[column] == "")
            {
                check.erase(column);
            }
        }
    }

    /// @brief Turns the "mitre" field of a check into what the index schema accepts.
    ///
    /// Shared by the delta events and the recovery snapshot: when only one of them dropped the invalid
    /// entries, the other one had the whole check rejected.
    ///
    /// @param check Check JSON object (modified in place)
    inline void NormalizeMitre(nlohmann::json& check)
    {
        if (check.contains("mitre") && check["mitre"].is_string())
        {
            try
            {
                check["mitre"] = nlohmann::json::parse(check["mitre"].get<std::string>());
            }
            catch (const nlohmann::json::parse_error&)
            {
                check.erase("mitre");
            }
        }

        if (!check.contains("mitre") || !check["mitre"].is_object())
        {
            return;
        }

        static const std::array<const char*, 3> MITRE_FIELDS = {"tactic", "technique", "subtechnique"};
        static const std::array<const char*, 2> MITRE_SUBFIELDS = {"id", "name"};

        for (const auto* field : MITRE_FIELDS)
        {
            if (!check["mitre"].contains(field))
            {
                continue;
            }

            auto& mitreField = check["mitre"][field];

            // Each tactic/technique/subtechnique is an object holding "id" and "name" lists.
            if (!mitreField.is_object())
            {
                check["mitre"].erase(field);
                continue;
            }

            for (const auto* subfield : MITRE_SUBFIELDS)
            {
                if (mitreField.contains(subfield) && !mitreField[subfield].is_array())
                {
                    // Keep schema alignment by dropping invalid mitre subfield types.
                    mitreField.erase(subfield);
                }
            }

            if (mitreField.empty())
            {
                check["mitre"].erase(field);
            }
        }

        if (check["mitre"].empty())
        {
            check.erase("mitre");
        }
    }
} // namespace sca
