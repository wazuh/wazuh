/*
 * Copyright (C) Wazuh Inc.
 * This program is free software; you can redistribute it and/or modify it
 * under the terms of either the GNU General Public License, version 2, or
 * the GNU Affero General Public License, version 3 or (at your option) any
 * later version, both as published by the Free Software Foundation.
 *
 * SPDX-License-Identifier: GPL-2.0-only OR AGPL-3.0-or-later
 */
#include "yamlToJson.hpp"

#include <yaml.h>

#include <algorithm>
#include <charconv>
#include <cstdint>
#include <limits>
#include <string>
#include <unordered_map>
#include <utility>

namespace manager_config::detail
{
    namespace
    {

        /// Rejection of the document itself. Like the XML step's "invalid XML:", the prefix is what tells a
        /// consumer that the error has no JSON pointer because it is not about one option.
        Error yamlError(std::size_t line, std::size_t column, const std::string& reason)
        {
            return Error {"",
                          "invalid YAML: line " + std::to_string(line) + ", column " + std::to_string(column) + ": " +
                              reason};
        }

        Error yamlError(const yaml_mark_t& mark, const std::string& reason)
        {
            return yamlError(mark.line + 1, mark.column + 1, reason);
        }

        /// RFC 6901 escaping of one reference token (a key holding '/' or '~').
        std::string escapeToken(std::string_view token)
        {
            std::string escaped;
            for (const char c : token)
            {
                if (c == '~')
                {
                    escaped += "~0";
                }
                else if (c == '/')
                {
                    escaped += "~1";
                }
                else
                {
                    escaped += c;
                }
            }
            return escaped;
        }

        bool allOf(std::string_view text, bool (*accept)(char))
        {
            return !text.empty() && std::all_of(text.begin(), text.end(), accept);
        }

        bool isDecimal(char c)
        {
            return c >= '0' && c <= '9';
        }
        bool isOctal(char c)
        {
            return c >= '0' && c <= '7';
        }
        bool isHex(char c)
        {
            return isDecimal(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
        }

        /// Digits in `base` as an int64, or as a double when they do not fit (as the core schema leaves the
        /// precision of integers to the application; the schema then rejects the double where it wants a string).
        void setInteger(std::string_view digits, int base, bool negative, rapidjson::Value& out)
        {
            std::int64_t value = 0;
            const auto [end, error] = std::from_chars(digits.data(), digits.data() + digits.size(), value, base);
            if (error == std::errc() && end == digits.data() + digits.size())
            {
                out.SetInt64(negative ? -value : value);
                return;
            }
            double approximate = 0;
            for (const char c : digits)
            {
                const int digit = isDecimal(c) ? c - '0' : (c | 0x20) - 'a' + 10;
                approximate = approximate * base + digit;
            }
            out.SetDouble(negative ? -approximate : approximate);
        }

        /// The core schema's float: [-+]?(\.[0-9]+|[0-9]+(\.[0-9]*)?)([eE][-+]?[0-9]+)?
        bool isCoreFloat(std::string_view text)
        {
            std::size_t i = (!text.empty() && (text[0] == '-' || text[0] == '+')) ? 1 : 0;
            const auto digits = [&]()
            {
                const std::size_t start = i;
                while (i < text.size() && isDecimal(text[i]))
                {
                    ++i;
                }
                return i - start;
            };
            const std::size_t integral = digits();
            std::size_t fraction = 0;
            if (i < text.size() && text[i] == '.')
            {
                ++i;
                fraction = digits();
            }
            if (integral == 0 && fraction == 0)
            {
                return false;
            }
            if (i < text.size() && (text[i] == 'e' || text[i] == 'E'))
            {
                ++i;
                if (i < text.size() && (text[i] == '-' || text[i] == '+'))
                {
                    ++i;
                }
                if (digits() == 0)
                {
                    return false;
                }
            }
            return i == text.size();
        }

        /// Type a plain scalar by the YAML 1.2 core schema (tag resolution of untagged plain scalars).
        void
        typedPlainScalar(std::string_view text, rapidjson::Value& out, rapidjson::Document::AllocatorType& allocator)
        {
            if (text.empty() || text == "~" || text == "null" || text == "Null" || text == "NULL")
            {
                out.SetNull();
                return;
            }
            if (text == "true" || text == "True" || text == "TRUE")
            {
                out.SetBool(true);
                return;
            }
            if (text == "false" || text == "False" || text == "FALSE")
            {
                out.SetBool(false);
                return;
            }
            const bool sign = text[0] == '-' || text[0] == '+';
            if (allOf(text.substr(sign ? 1 : 0), isDecimal))
            {
                setInteger(text.substr(sign ? 1 : 0), 10, text[0] == '-', out);
                return;
            }
            if (text.size() > 2 && text.substr(0, 2) == "0o" && allOf(text.substr(2), isOctal))
            {
                setInteger(text.substr(2), 8, false, out);
                return;
            }
            if (text.size() > 2 && text.substr(0, 2) == "0x" && allOf(text.substr(2), isHex))
            {
                setInteger(text.substr(2), 16, false, out);
                return;
            }
            const std::string_view unsigned_ = text.substr(sign ? 1 : 0);
            if (unsigned_ == ".inf" || unsigned_ == ".Inf" || unsigned_ == ".INF")
            {
                const double infinity = std::numeric_limits<double>::infinity();
                out.SetDouble(text[0] == '-' ? -infinity : infinity);
                return;
            }
            if (text == ".nan" || text == ".NaN" || text == ".NAN")
            {
                out.SetDouble(std::numeric_limits<double>::quiet_NaN());
                return;
            }
            if (isCoreFloat(text))
            {
                double value = 0;
                const auto digits = text.substr(text[0] == '+' ? 1 : 0); // from_chars takes no leading '+'
                std::from_chars(digits.data(), digits.data() + digits.size(), value);
                out.SetDouble(value);
                return;
            }
            out.SetString(text.data(), static_cast<rapidjson::SizeType>(text.size()), allocator);
        }

        bool isPlain(const yaml_event_t& event)
        {
            return event.type == YAML_SCALAR_EVENT && event.data.scalar.style == YAML_PLAIN_SCALAR_STYLE;
        }

        std::string_view scalarText(const yaml_event_t& event)
        {
            return {reinterpret_cast<const char*>(event.data.scalar.value), event.data.scalar.length};
        }

        /// One libyaml event, released when it goes out of scope or is replaced.
        class Event
        {
        public:
            Event() = default;
            Event(const Event&) = delete;
            Event& operator=(const Event&) = delete;
            ~Event()
            {
                release();
            }
            yaml_event_t* fill()
            {
                release();
                m_owned = true;
                return &m_event;
            }
            const yaml_event_t& operator*() const
            {
                return m_event;
            }
            const yaml_event_t* operator->() const
            {
                return &m_event;
            }

        private:
            void release()
            {
                if (m_owned)
                {
                    yaml_event_delete(&m_event);
                    m_owned = false;
                }
            }
            yaml_event_t m_event {};
            bool m_owned {false};
        };

        /// Walks libyaml's event stream into a rapidjson value, enforcing the rules of the configuration file.
        /// Every node is checked on its start event, so a rejected construct stops the parse before the parser
        /// reads any further (deep nesting in particular: libyaml's cost grows faster than linearly with it).
        class Reader
        {
        public:
            Reader(std::string_view text, rapidjson::Document::AllocatorType& allocator, std::vector<Error>& problems)
                : m_text(text)
                , m_allocator(allocator)
                , m_problems(&problems)
            {
                m_ready = yaml_parser_initialize(&m_parser) != 0;
                if (m_ready)
                {
                    // The encoding is left to libyaml's detection, which is what skips a UTF-8 byte order mark;
                    // a text it detects as UTF-16 is refused on the stream start event.
                    yaml_parser_set_input_string(
                        &m_parser, reinterpret_cast<const unsigned char*>(text.data()), text.size());
                }
            }
            Reader(const Reader&) = delete;
            Reader& operator=(const Reader&) = delete;
            ~Reader()
            {
                if (m_ready)
                {
                    yaml_parser_delete(&m_parser);
                }
            }

            std::optional<Error> stream(rapidjson::Value& out)
            {
                if (!m_ready)
                {
                    return Error {"", "invalid YAML: cannot initialize the parser"};
                }
                Event event;
                if (auto error = next(event); error || event->type != YAML_STREAM_START_EVENT)
                {
                    return error ? error : yamlError(event->start_mark, "unexpected start of the stream");
                }
                if (event->data.stream_start.encoding != YAML_UTF8_ENCODING)
                {
                    return yamlError(event->start_mark, "the configuration must be UTF-8");
                }
                out.SetObject(); // no document at all (an empty or comment-only text): an empty mapping
                bool seen = false;
                while (true)
                {
                    if (auto error = next(event))
                    {
                        return error;
                    }
                    if (event->type == YAML_STREAM_END_EVENT)
                    {
                        return std::nullopt;
                    }
                    if (seen)
                    {
                        return yamlError(event->start_mark, "only one document is allowed");
                    }
                    seen = true;
                    if (auto error = documentStart(*event))
                    {
                        return error;
                    }
                    if (auto error = next(event))
                    {
                        return error;
                    }
                    if (auto error = node(event, "", 0, out))
                    {
                        return error;
                    }
                    if (auto error = next(event))
                    {
                        return error;
                    }
                    // The document end event follows the root node: anything else would be a libyaml error.
                }
            }

        private:
            std::optional<Error> next(Event& event)
            {
                if (yaml_parser_parse(&m_parser, event.fill()) != 0)
                {
                    return std::nullopt;
                }
                const std::string reason =
                    std::string {m_parser.problem != nullptr ? m_parser.problem : "malformed text"} +
                    (m_parser.context != nullptr ? " (" + std::string {m_parser.context} + ")" : std::string {});
                if (m_parser.error == YAML_READER_ERROR)
                {
                    // Encoding problems carry a byte offset of the input, not a mark.
                    const auto upto = std::min(m_parser.problem_offset, m_text.size());
                    const auto before = m_text.substr(0, upto);
                    const auto newline = before.rfind('\n');
                    const std::size_t line =
                        1 + static_cast<std::size_t>(std::count(before.begin(), before.end(), '\n'));
                    const std::size_t column = newline == std::string_view::npos ? upto + 1 : upto - newline;
                    return yamlError(line, column, reason);
                }
                return yamlError(m_parser.problem_mark, reason);
            }

            static std::optional<Error> documentStart(const yaml_event_t& event)
            {
                const auto& start = event.data.document_start;
                if (start.version_directive != nullptr &&
                    (start.version_directive->major != 1 || start.version_directive->minor != 2))
                {
                    return yamlError(event.start_mark, "only the %YAML 1.2 directive is allowed");
                }
                if (start.tag_directives.start != start.tag_directives.end)
                {
                    return yamlError(event.start_mark, "%TAG directives are not allowed");
                }
                return std::nullopt;
            }

            /// Rules every node start obeys, whatever it holds.
            static std::optional<Error> plainNode(const yaml_event_t& event, int depth)
            {
                const yaml_char_t* anchor = nullptr;
                const yaml_char_t* tag = nullptr;
                switch (event.type)
                {
                    case YAML_ALIAS_EVENT: return yamlError(event.start_mark, "aliases are not allowed");
                    case YAML_SCALAR_EVENT:
                        anchor = event.data.scalar.anchor;
                        tag = event.data.scalar.tag;
                        break;
                    case YAML_SEQUENCE_START_EVENT:
                        anchor = event.data.sequence_start.anchor;
                        tag = event.data.sequence_start.tag;
                        break;
                    case YAML_MAPPING_START_EVENT:
                        anchor = event.data.mapping_start.anchor;
                        tag = event.data.mapping_start.tag;
                        break;
                    default: return yamlError(event.start_mark, "unexpected YAML event");
                }
                if (anchor != nullptr)
                {
                    return yamlError(event.start_mark, "anchors are not allowed");
                }
                if (tag != nullptr)
                {
                    return yamlError(event.start_mark, "tags are not allowed");
                }
                if (event.type != YAML_SCALAR_EVENT && depth + 1 > MAX_YAML_DEPTH)
                {
                    return yamlError(event.start_mark,
                                     "document nested deeper than " + std::to_string(MAX_YAML_DEPTH) + " levels");
                }
                return std::nullopt;
            }

            /// Converts the node whose first event is `event` (already read) into `out`; `depth` is the number of
            /// collections that enclose it (0 for the root), so a collection starting at depth d opens the (d+1)th.
            std::optional<Error> node(Event& event, const std::string& pointer, int depth, rapidjson::Value& out)
            {
                if (auto error = plainNode(*event, depth))
                {
                    return error;
                }
                if (event->type == YAML_SCALAR_EVENT)
                {
                    if (isPlain(*event))
                    {
                        typedPlainScalar(scalarText(*event), out, m_allocator);
                    }
                    else
                    {
                        const auto text = scalarText(*event);
                        out.SetString(text.data(), static_cast<rapidjson::SizeType>(text.size()), m_allocator);
                    }
                    return std::nullopt;
                }
                if (event->type == YAML_SEQUENCE_START_EVENT)
                {
                    out.SetArray();
                    for (rapidjson::SizeType index = 0;; ++index)
                    {
                        if (auto error = next(event))
                        {
                            return error;
                        }
                        if (event->type == YAML_SEQUENCE_END_EVENT)
                        {
                            return std::nullopt;
                        }
                        rapidjson::Value item;
                        if (auto error = node(event, pointer + "/" + std::to_string(index), depth + 1, item))
                        {
                            return error;
                        }
                        out.PushBack(item, m_allocator);
                    }
                }
                return mapping(event, pointer, depth, out);
            }

            std::optional<Error> mapping(Event& event, const std::string& pointer, int depth, rapidjson::Value& out)
            {
                out.SetObject();
                std::unordered_map<std::string, std::size_t> lines; // key -> line of its first occurrence
                while (true)
                {
                    if (auto error = next(event))
                    {
                        return error;
                    }
                    if (event->type == YAML_MAPPING_END_EVENT)
                    {
                        return std::nullopt;
                    }
                    if (auto error = plainNode(*event, depth + 1))
                    {
                        return error;
                    }
                    const std::size_t line = event->start_mark.line + 1;
                    std::string problem;
                    std::string key;
                    std::string keyPointer = pointer;
                    if (event->type != YAML_SCALAR_EVENT)
                    {
                        problem = "a key must be a string, not a " +
                                  std::string {event->type == YAML_MAPPING_START_EVENT ? "mapping" : "sequence"} +
                                  " (line " + std::to_string(line) + ")";
                        rapidjson::Value ignored;
                        if (auto error = skipped(event, depth + 1, ignored))
                        {
                            return error;
                        }
                    }
                    else
                    {
                        key = std::string {scalarText(*event)};
                        if (isPlain(*event))
                        {
                            if (key == "<<")
                            {
                                return yamlError(event->start_mark, "merge keys are not allowed");
                            }
                            rapidjson::Value typed;
                            typedPlainScalar(key, typed, m_allocator);
                            if (!typed.IsString())
                            {
                                problem = "key '" + key + "' is not a string; quote it to use it as a name (line " +
                                          std::to_string(line) + ")";
                            }
                        }
                        if (problem.empty())
                        {
                            keyPointer = pointer + "/" + escapeToken(key);
                            if (const auto first = lines.find(key); first != lines.end())
                            {
                                problem = "duplicate key '" + key + "' (lines " + std::to_string(first->second) +
                                          " and " + std::to_string(line) + ")";
                            }
                        }
                    }
                    if (auto error = next(event))
                    {
                        return error;
                    }
                    rapidjson::Value value;
                    if (!problem.empty())
                    {
                        m_problems->push_back({keyPointer, problem});
                        if (auto error = skipped(event, depth + 1, value))
                        {
                            return error;
                        }
                        continue;
                    }
                    lines.emplace(key, line);
                    if (auto error = node(event, keyPointer, depth + 1, value))
                    {
                        return error;
                    }
                    out.AddMember(
                        rapidjson::Value(key.data(), static_cast<rapidjson::SizeType>(key.size()), m_allocator),
                        value,
                        m_allocator);
                }
            }

            /// Converts a node that is left out of the document: the document-level rules still apply to it, but
            /// what is wrong inside it is not reported, since none of it reaches the document.
            std::optional<Error> skipped(Event& event, int depth, rapidjson::Value& out)
            {
                std::vector<Error> ignored;
                auto* const saved = std::exchange(m_problems, &ignored);
                auto error = node(event, "", depth, out);
                m_problems = saved;
                return error;
            }

            std::string_view m_text;
            rapidjson::Document::AllocatorType& m_allocator;
            std::vector<Error>* m_problems;
            yaml_parser_t m_parser {};
            bool m_ready {false};
        };

    } // namespace

    std::optional<Error> yamlToJson(std::string_view text, rapidjson::Document& out, std::vector<Error>& problems)
    {
        out.SetObject();
        if (text.size() > MAX_YAML_BYTES)
        {
            return Error {"", "configuration file larger than " + std::to_string(MAX_YAML_BYTES) + " bytes"};
        }
        rapidjson::Value root;
        Reader reader(text, out.GetAllocator(), problems);
        if (auto error = reader.stream(root))
        {
            out.SetObject();
            return error;
        }
        static_cast<rapidjson::Value&>(out) = root;
        return std::nullopt;
    }

} // namespace manager_config::detail
