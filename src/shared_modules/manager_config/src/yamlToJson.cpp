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
#include <set>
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
                    // a text it detects as UTF-16 is refused on the stream start event. libyaml asserts on a null
                    // input, which an empty view may carry: that is the empty text.
                    const char* const input = text.data() != nullptr ? text.data() : "";
                    yaml_parser_set_input_string(&m_parser, reinterpret_cast<const unsigned char*>(input), text.size());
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

            /// Where a value node starts and ends, as libyaml marks them (character counts, not bytes).
            struct NodeMarks
            {
                std::string pointer;
                yaml_mark_t start;
                yaml_mark_t end;
                /// A block scalar or block collection: its end mark lies past the line breaks that follow it.
                bool block;
            };

            /// Also record the marks of every value node whose pointer is in `wanted`, a duplicate key's value
            /// included, as the walk goes.
            void collect(const std::set<std::string>& wanted, std::vector<NodeMarks>& marks)
            {
                m_wanted = &wanted;
                m_marks = &marks;
            }

            /// The element-level problems found past MAX_YAML_PROBLEMS.
            std::size_t unlisted() const
            {
                return m_unlisted;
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
                    const auto style = event->data.scalar.style;
                    m_lastEnd = event->end_mark;
                    record(pointer,
                           event->start_mark,
                           event->end_mark,
                           style == YAML_LITERAL_SCALAR_STYLE || style == YAML_FOLDED_SCALAR_STYLE);
                    if (isPlain(*event))
                    {
                        typedPlainScalar(scalarText(*event), out, m_allocator);
                    }
                    else
                    {
                        const auto text = scalarText(*event);
                        // Only an escape (\0, \x00, \u0000) brings a NUL into a quoted scalar. The consumers read
                        // values as C strings and would see only the text before it.
                        if (text.find('\0') != std::string_view::npos)
                        {
                            problem(pointer,
                                    "a value may not contain the NUL character (line " +
                                        std::to_string(event->start_mark.line + 1) + ")");
                        }
                        out.SetString(text.data(), static_cast<rapidjson::SizeType>(text.size()), m_allocator);
                    }
                    return std::nullopt;
                }
                if (event->type == YAML_SEQUENCE_START_EVENT)
                {
                    const yaml_mark_t start = event->start_mark;
                    const bool flow = event->data.sequence_start.style == YAML_FLOW_SEQUENCE_STYLE;
                    out.SetArray();
                    for (rapidjson::SizeType index = 0;; ++index)
                    {
                        if (auto error = next(event))
                        {
                            return error;
                        }
                        if (event->type == YAML_SEQUENCE_END_EVENT)
                        {
                            collectionEnd(pointer, start, flow, *event);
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
                const yaml_mark_t start = event->start_mark;
                const bool flow = event->data.mapping_start.style == YAML_FLOW_MAPPING_STYLE;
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
                        collectionEnd(pointer, start, flow, *event);
                        return std::nullopt;
                    }
                    if (auto error = plainNode(*event, depth + 1))
                    {
                        return error;
                    }
                    const std::size_t line = event->start_mark.line + 1;
                    std::string problem;
                    bool duplicate = false;
                    std::string key;
                    std::string keyPointer = pointer;
                    if (event->type != YAML_SCALAR_EVENT)
                    {
                        problem = "a key must be a string, not a " +
                                  std::string {event->type == YAML_MAPPING_START_EVENT ? "mapping" : "sequence"} +
                                  " (line " + std::to_string(line) + ")";
                        rapidjson::Value ignored;
                        if (auto error = skipped(event, depth + 1, ignored, nullptr))
                        {
                            return error;
                        }
                    }
                    else
                    {
                        if (scalarText(*event).size() > MAX_YAML_KEY_BYTES)
                        {
                            return yamlError(event->start_mark,
                                             "key longer than " + std::to_string(MAX_YAML_KEY_BYTES) + " bytes");
                        }
                        key = std::string {scalarText(*event)};
                        if (key.find('\0') != std::string::npos)
                        {
                            problem = "a key may not contain the NUL character (line " + std::to_string(line) + ")";
                        }
                        else if (isPlain(*event))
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
                                duplicate = true;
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
                        this->problem(keyPointer, std::move(problem));
                        // A duplicate's value still has a pointer, and its marks are recorded under it; the value
                        // of a key that is not a string has none.
                        if (auto error = skipped(event, depth + 1, value, duplicate ? &keyPointer : nullptr))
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
            std::optional<Error> skipped(Event& event, int depth, rapidjson::Value& out, const std::string* pointer)
            {
                const bool reporting = std::exchange(m_reporting, false);
                // A left-out node inside another is left out too, even where it has a pointer of its own (a duplicate).
                const bool recording = std::exchange(m_recording, m_recording && pointer != nullptr);
                auto error = node(event, pointer != nullptr ? *pointer : std::string {}, depth, out);
                m_recording = recording;
                m_reporting = reporting;
                return error;
            }

            /// Keeps an element-level problem, up to MAX_YAML_PROBLEMS of them; past that it is only counted.
            void problem(const std::string& pointer, std::string message)
            {
                if (!m_reporting)
                {
                    return;
                }
                if (m_kept < MAX_YAML_PROBLEMS)
                {
                    m_problems->push_back({pointer, std::move(message)});
                    ++m_kept;
                }
                else
                {
                    ++m_unlisted;
                }
            }

            void record(const std::string& pointer, const yaml_mark_t& start, const yaml_mark_t& end, bool block)
            {
                if (m_wanted != nullptr && m_recording && m_wanted->count(pointer) != 0)
                {
                    m_marks->push_back({pointer, start, end, block});
                }
            }

            /// A flow collection ends at its closing bracket; a block one has no closing token, and libyaml marks its
            /// end on the line after it, so it ends where its last value does.
            void collectionEnd(const std::string& pointer, const yaml_mark_t& start, bool flow, const yaml_event_t& end)
            {
                if (flow)
                {
                    m_lastEnd = end.end_mark;
                }
                record(pointer, start, m_lastEnd, !flow);
            }

            std::string_view m_text;
            rapidjson::Document::AllocatorType& m_allocator;
            std::vector<Error>* m_problems;
            yaml_parser_t m_parser {};
            bool m_ready {false};
            const std::set<std::string>* m_wanted {nullptr};
            std::vector<NodeMarks>* m_marks {nullptr};
            bool m_recording {true};
            bool m_reporting {true};
            std::size_t m_kept {0};
            std::size_t m_unlisted {0};
            yaml_mark_t m_lastEnd {};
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
        if (const auto unlisted = reader.unlisted(); unlisted != 0)
        {
            problems.push_back({"", std::to_string(unlisted) + " more problems in the YAML text are not listed"});
        }
        static_cast<rapidjson::Value&>(out) = root;
        return std::nullopt;
    }

} // namespace manager_config::detail

namespace manager_config
{

    namespace
    {

        std::size_t utf8Length(char lead)
        {
            const auto byte = static_cast<unsigned char>(lead);
            return byte < 0x80 ? 1 : (byte >> 5) == 0x6 ? 2 : (byte >> 4) == 0xE ? 3 : (byte >> 3) == 0x1E ? 4 : 1;
        }

        /// Length of the line break that starts at `i`, or 0: the breaks libyaml reads are CR LF, LF, CR, and the UTF-8
        /// encodings of NEL, LS and PS.
        std::size_t lineBreakAt(std::string_view text, std::size_t i)
        {
            if (text.compare(i, 2, "\r\n") == 0)
            {
                return 2;
            }
            if (i < text.size() && (text[i] == '\n' || text[i] == '\r'))
            {
                return 1;
            }
            if (text.compare(i, 2, "\xC2\x85") == 0)
            {
                return 2;
            }
            if (text.compare(i, 3, "\xE2\x80\xA8") == 0 || text.compare(i, 3, "\xE2\x80\xA9") == 0)
            {
                return 3;
            }
            return 0;
        }

        /// Length of the line break that ends just before `end`, or 0. The longest is tried first, so a CR LF pair is
        /// one break.
        std::size_t lineBreakBefore(std::string_view text, std::size_t end)
        {
            for (const std::size_t length : {std::size_t {3}, std::size_t {2}, std::size_t {1}})
            {
                if (end >= length && lineBreakAt(text, end - length) == length)
                {
                    return length;
                }
            }
            return 0;
        }

        /// Byte offsets of the character indices libyaml reports (sorted, unique), found in one forward pass over the
        /// text: libyaml counts characters, not bytes, and starts counting after a UTF-8 byte order mark.
        std::vector<std::size_t> byteOffsets(std::string_view text, const std::vector<std::size_t>& characters)
        {
            std::vector<std::size_t> offsets;
            offsets.reserve(characters.size());
            std::size_t byte = text.substr(0, 3) == "\xEF\xBB\xBF" ? 3 : 0;
            std::size_t character = 0;
            for (const auto wanted : characters)
            {
                while (character < wanted && byte < text.size())
                {
                    byte += utf8Length(text[byte]);
                    ++character;
                }
                offsets.push_back(std::min(byte, text.size()));
            }
            return offsets;
        }

    } // namespace

    std::variant<std::vector<ValueRange>, Error> yamlValueRanges(std::string_view text,
                                                                 const std::vector<std::string>& pointers)
    {
        if (text.size() > detail::MAX_YAML_BYTES)
        {
            return Error {"", "configuration file larger than " + std::to_string(detail::MAX_YAML_BYTES) + " bytes"};
        }
        const std::set<std::string> wanted(pointers.begin(), pointers.end());
        std::vector<detail::Reader::NodeMarks> marks;
        rapidjson::Document scratch;
        std::vector<Error> problems; // element-level problems do not stop the search
        rapidjson::Value root;
        detail::Reader reader(text, scratch.GetAllocator(), problems);
        reader.collect(wanted, marks);
        if (auto error = reader.stream(root))
        {
            return *error;
        }

        std::vector<std::size_t> characters;
        characters.reserve(2 * marks.size());
        for (const auto& mark : marks)
        {
            characters.push_back(mark.start.index);
            characters.push_back(mark.end.index);
        }
        std::sort(characters.begin(), characters.end());
        characters.erase(std::unique(characters.begin(), characters.end()), characters.end());
        const auto offsets = byteOffsets(text, characters);
        const auto byteOf = [&](std::size_t character)
        {
            return offsets[static_cast<std::size_t>(std::lower_bound(characters.begin(), characters.end(), character) -
                                                    characters.begin())];
        };

        std::vector<ValueRange> ranges;
        ranges.reserve(marks.size());
        for (const auto& mark : marks)
        {
            if (mark.start.index == mark.end.index)
            {
                // An empty value. Written after a colon it is marked just past the colon (and the spaces after it in
                // flow style); without one (`? key`, `{key}`) libyaml marks it on the next token, where no value can
                // be written, so it has no range.
                std::size_t before = byteOf(mark.start.index);
                while (before > 0 && (text[before - 1] == ' ' || text[before - 1] == '\t'))
                {
                    --before;
                }
                if (before == 0 || text[before - 1] != ':')
                {
                    continue;
                }
            }
            ValueRange range {mark.pointer,
                              byteOf(mark.start.index),
                              byteOf(mark.end.index),
                              mark.start.line + 1,
                              mark.start.column + 1,
                              mark.end.line + 1,
                              mark.end.column + 1};
            if (mark.block)
            {
                // The end mark lies past the line breaks (and the next line's indentation) that close a block: the
                // value ends at its last character, so a replaced value leaves the next key on its own line.
                const std::size_t marked = range.end;
                while (range.end > range.begin)
                {
                    if (text[range.end - 1] == ' ' || text[range.end - 1] == '\t')
                    {
                        --range.end;
                    }
                    else if (const auto length = lineBreakBefore(text, range.end);
                             length != 0 && range.end - length >= range.begin)
                    {
                        range.end -= length;
                    }
                    else
                    {
                        break;
                    }
                }
                std::size_t breaks = 0;
                for (std::size_t i = range.end; i < marked;)
                {
                    const auto length = lineBreakAt(text, i);
                    breaks += length != 0 ? 1 : 0;
                    i += length != 0 ? length : 1;
                }
                if (breaks == 0)
                {
                    range.endColumn -= marked - range.end; // only spaces and tabs, one byte each
                }
                else
                {
                    range.endLine -= breaks;
                    std::size_t lineStart = range.end;
                    while (lineStart > 0 && lineBreakBefore(text, lineStart) == 0)
                    {
                        --lineStart;
                    }
                    range.endColumn = 1;
                    for (std::size_t i = lineStart; i < range.end; ++i)
                    {
                        range.endColumn += (static_cast<unsigned char>(text[i]) & 0xC0) != 0x80 ? 1 : 0;
                    }
                    if (lineStart == 0 && text.substr(0, 3) == "\xEF\xBB\xBF")
                    {
                        --range.endColumn; // libyaml does not count the byte order mark
                    }
                }
            }
            ranges.push_back(std::move(range));
        }
        // A node is recorded when it ends, so an inner value comes before the collection that holds it: back to the
        // order of the text, the enclosing range first where two start together.
        std::stable_sort(ranges.begin(),
                         ranges.end(),
                         [](const ValueRange& a, const ValueRange& b)
                         { return a.begin != b.begin ? a.begin < b.begin : a.end > b.end; });
        return ranges;
    }

} // namespace manager_config
