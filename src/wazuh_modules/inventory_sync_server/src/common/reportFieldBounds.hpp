/*
 * Wazuh inventory sync server module
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifndef _INVSYNC_COMMON_REPORT_FIELD_BOUNDS_HPP
#define _INVSYNC_COMMON_REPORT_FIELD_BOUNDS_HPP

/**
 * @file reportFieldBounds.hpp
 * @brief The bounds on the fields one agent report (`/stats`, `/config`) may name.
 *
 * The `modules` object of a report is stored as it arrives, and the index maps every member name it
 * does not know yet as a new field. `wazuh-agent-stats` and `wazuh-agent-config` hold one document per
 * agent under one mapping, so the fields of a report are checked against what that mapping can hold
 * before the report is accepted: the write is asynchronous, and a report the index refuses is
 * otherwise answered `200`.
 *
 * A field is a path of member names. The indexer splits a name at each '.', so `{"a.b":1}` and
 * `{"a":{"b":1}}` name the same field and are counted as one; an array adds no level, and the
 * elements of an array share the fields of the member that holds it.
 */

#include <json.hpp>

#include <cstddef>
#include <string>
#include <string_view>
#include <unordered_set>
#include <utility>
#include <vector>

namespace invsync::common
{
    /// Most distinct fields one report may name below `modules`, objects included. It is the field
    /// limit of the index itself (`index.mapping.total_fields.limit`, 1000): a report naming more
    /// could never be stored whole.
    constexpr std::size_t MAX_REPORT_FIELDS {1000};

    /// Most levels of member names below `modules` (the module name is level 1). The index maps at most
    /// 20 levels (`index.mapping.depth.limit`) and `modules` is mounted three (`/stats`) or four
    /// (`/config`) levels down. The agent's own reports stay under half of it.
    constexpr std::size_t MAX_REPORT_FIELD_DEPTH {16};

    /// Most bytes in one member name, dots included. The longest name an agent module reports is a
    /// fraction of it; same value as the other agent-supplied strings (`MAX_AGENT_HOST_FIELD_BYTES`).
    constexpr std::size_t MAX_REPORT_FIELD_NAME_BYTES {255};

    /**
     * @brief Why a member name cannot become a field, or nullptr when it can.
     *
     * A name is refused when it is empty or longer than MAX_REPORT_FIELD_NAME_BYTES, when it holds a
     * control character (a byte below 0x20, or 0x7F), or when splitting it at its dots leaves an empty
     * segment (`"a..b"`, `".a"`, `"a."`): the index refuses each of those, or keeps it as a field no
     * query can spell.
     *
     * @param name A JSON member name.
     * @return A caller-facing reason with static storage, or nullptr.
     */
    inline const char* reportFieldNameViolation(std::string_view name)
    {
        if (name.empty())
        {
            return "Report holds an empty member name";
        }
        if (name.size() > MAX_REPORT_FIELD_NAME_BYTES)
        {
            return "Report holds a member name longer than the allowed limit";
        }
        if (name.front() == '.' || name.back() == '.' || name.find("..") != std::string_view::npos)
        {
            return "Report holds a member name with an empty dotted segment";
        }
        for (const auto ch : name)
        {
            const auto byte = static_cast<unsigned char>(ch);
            if (byte < 0x20 || byte == 0x7F)
            {
                return "Report holds a member name with a control character";
            }
        }
        return nullptr;
    }

    /**
     * @brief Why the fields named by @p modules cannot be stored, or nullptr when they can.
     *
     * Checks every member name with reportFieldNameViolation(), the depth of every field against
     * MAX_REPORT_FIELD_DEPTH and the number of distinct fields against MAX_REPORT_FIELDS. It stops at
     * the first violation, so a refused report costs no more than the part of it already walked.
     *
     * Iterative (explicit stack): it never recurses, whatever the depth. Callers still bound the raw
     * nesting first with exceedsNestingDepth(), because parsing the document does recurse.
     *
     * @param modules The `modules` member of a report.
     * @return A caller-facing reason with static storage, or nullptr.
     */
    inline const char* reportFieldsViolation(const nlohmann::json& modules)
    {
        struct Pending
        {
            const nlohmann::json* value;
            const std::string* path; ///< The field that holds the value; points into `fields`.
            std::size_t depth;
        };

        // Node-based: a pointer to an element stays valid while the set grows.
        std::unordered_set<std::string> fields;
        const std::string root;
        std::vector<Pending> pending {{&modules, &root, 0}};
        std::string path;

        while (!pending.empty())
        {
            const auto current = pending.back();
            pending.pop_back();

            if (current.value->is_array())
            {
                for (const auto& element : *current.value)
                {
                    if (element.is_structured())
                    {
                        pending.push_back({&element, current.path, current.depth});
                    }
                }
                continue;
            }

            for (auto it = current.value->begin(); it != current.value->end(); ++it)
            {
                const std::string_view name {it.key()};
                if (const auto* reason = reportFieldNameViolation(name))
                {
                    return reason;
                }

                // One field per dotted segment: the indexer maps `a.b` as the object `a` holding `b`.
                path.assign(*current.path);
                auto depth = current.depth;
                const std::string* field = current.path;
                std::size_t begin = 0;
                while (begin <= name.size())
                {
                    auto end = name.find('.', begin);
                    if (end == std::string_view::npos)
                    {
                        end = name.size();
                    }

                    if (++depth > MAX_REPORT_FIELD_DEPTH)
                    {
                        return "Report nests its fields deeper than the allowed limit";
                    }
                    if (!path.empty())
                    {
                        path.push_back('.');
                    }
                    path.append(name.substr(begin, end - begin));

                    const auto inserted = fields.insert(path);
                    if (inserted.second && fields.size() > MAX_REPORT_FIELDS)
                    {
                        return "Report names more fields than the allowed limit";
                    }
                    field = &*inserted.first;
                    begin = end + 1;
                }

                if (it.value().is_structured())
                {
                    pending.push_back({&it.value(), field, depth});
                }
            }
        }
        return nullptr;
    }
} // namespace invsync::common

#endif // _INVSYNC_COMMON_REPORT_FIELD_BOUNDS_HPP
