/*
 * Copyright (C) Wazuh Inc.
 * This program is free software; you can redistribute it and/or modify it
 * under the terms of either the GNU General Public License, version 2, or
 * the GNU Affero General Public License, version 3 or (at your option) any
 * later version, both as published by the Free Software Foundation.
 *
 * SPDX-License-Identifier: GPL-2.0-only OR AGPL-3.0-or-later
 */
#include "jsonToYaml.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdio>
#include <utility>

namespace manager_config::detail
{

    namespace
    {

        /// The code point that starts at `text[i]` and its length in bytes. A malformed, overlong or surrogate
        /// sequence decodes to std::nullopt with a length of one byte.
        std::pair<std::optional<char32_t>, std::size_t> decode(std::string_view text, std::size_t i)
        {
            const auto lead = static_cast<unsigned char>(text[i]);
            if (lead < 0x80)
            {
                return {lead, 1};
            }
            const std::size_t length = lead >= 0xF0 ? 4 : lead >= 0xE0 ? 3 : lead >= 0xC0 ? 2 : 0;
            if (length == 0 || lead > 0xF4 || i + length > text.size())
            {
                return {std::nullopt, 1};
            }
            char32_t codePoint = lead & (0x7F >> length);
            for (std::size_t k = 1; k < length; ++k)
            {
                const auto next = static_cast<unsigned char>(text[i + k]);
                if ((next & 0xC0) != 0x80)
                {
                    return {std::nullopt, 1};
                }
                codePoint = (codePoint << 6) | (next & 0x3F);
            }
            constexpr std::array<char32_t, 5> SHORTEST {0, 0, 0x80, 0x800, 0x10000};
            if (codePoint < SHORTEST[length] || codePoint > 0x10FFFF || (codePoint >= 0xD800 && codePoint <= 0xDFFF))
            {
                return {std::nullopt, 1};
            }
            return {codePoint, length};
        }

        /// Characters a YAML stream may not carry as written (controls, the byte-order mark, the non-characters),
        /// and the line breaks libyaml recognises besides LF and CR: NEL, which it folds into a space inside a quoted
        /// string, and LS and PS, which it keeps but which would end the line for a reader of the file.
        bool needsEscape(char32_t codePoint)
        {
            return codePoint < 0x20 || codePoint == 0x7F || (codePoint >= 0x80 && codePoint <= 0x9F) ||
                   codePoint == 0x2028 || codePoint == 0x2029 || codePoint == 0xFEFF || codePoint == 0xFFFE ||
                   codePoint == 0xFFFF;
        }

        std::string escapePointerSegment(std::string_view name)
        {
            std::string segment;
            for (const char c : name)
            {
                segment += c == '~' ? "~0" : c == '/' ? "~1" : std::string(1, c);
            }
            return segment;
        }

        /// A key YAML reads as a string only: a name of letters, digits, '_' and '-' starting with a letter or
        /// '_', other than the core schema's null and boolean words.
        bool isPlainKey(std::string_view key)
        {
            if (key.empty() || !(std::isalpha(static_cast<unsigned char>(key[0])) || key[0] == '_'))
            {
                return false;
            }
            const bool nameCharacters =
                std::all_of(key.begin(),
                            key.end(),
                            [](char c) { return std::isalnum(static_cast<unsigned char>(c)) || c == '_' || c == '-'; });
            std::string lower(key);
            std::transform(lower.begin(),
                           lower.end(),
                           lower.begin(),
                           [](char c) { return static_cast<char>(std::tolower(static_cast<unsigned char>(c))); });
            return nameCharacters && lower != "null" && lower != "true" && lower != "false";
        }

        class Emitter
        {
        public:
            std::variant<std::string, Error> run(const rapidjson::Value& root, std::string_view source)
            {
                m_out = "# Converted from " + commentSafe(source) + " by wazuh-manager-conf migrate-to-yml.\n" +
                        "# Comments in the original file are not carried over.\n";
                if (!root.IsObject())
                {
                    return Error {"", "internal error: the document is not an object"};
                }
                members(root, 0, "");
                if (m_error)
                {
                    return *m_error;
                }
                return std::move(m_out);
            }

        private:
            std::string m_out;
            std::optional<Error> m_error;

            void fail(const std::string& pointer, const char* what)
            {
                refuse(pointer, std::string {"internal error: the value cannot be written as YAML ("} + what + ")");
            }

            /// A property of the file, not a bug: the XML reader does not check the encoding, and YAML is UTF-8.
            void failEncoding(const std::string& pointer, const char* what)
            {
                refuse(pointer,
                       std::string {"the "} + what + " is not valid UTF-8, which YAML cannot carry: re-encode the " +
                           "file as UTF-8");
            }

            void refuse(const std::string& pointer, std::string message)
            {
                if (!m_error)
                {
                    m_error = Error {pointer, std::move(message)};
                }
            }

            static std::string commentSafe(std::string_view text)
            {
                std::string safe;
                for (std::size_t i = 0; i < text.size();)
                {
                    const auto [codePoint, length] = decode(text, i);
                    if (codePoint && !needsEscape(*codePoint))
                    {
                        safe.append(text.substr(i, length));
                    }
                    else
                    {
                        safe += '?';
                    }
                    i += length;
                }
                return safe;
            }

            /// `text` double-quoted; std::nullopt when it is not valid UTF-8, which no YAML escape can carry.
            static std::optional<std::string> quoted(std::string_view text)
            {
                std::string out = "\"";
                for (std::size_t i = 0; i < text.size();)
                {
                    const auto [codePoint, length] = decode(text, i);
                    if (!codePoint)
                    {
                        return std::nullopt;
                    }
                    const char32_t c = *codePoint;
                    if (c == '"' || c == '\\')
                    {
                        out += '\\';
                        out += static_cast<char>(c);
                    }
                    else if (c == '\t' || c == '\n' || c == '\r')
                    {
                        out += c == '\t' ? "\\t" : c == '\n' ? "\\n" : "\\r";
                    }
                    else if (needsEscape(c))
                    {
                        std::array<char, 8> escape {};
                        std::snprintf(escape.data(),
                                      escape.size(),
                                      c <= 0xFF ? "\\x%02X" : "\\u%04X",
                                      static_cast<unsigned int>(c));
                        out += escape.data();
                    }
                    else
                    {
                        out.append(text.substr(i, length));
                    }
                    i += length;
                }
                out += '"';
                return out;
            }

            std::optional<std::string> scalar(const rapidjson::Value& value, const std::string& pointer)
            {
                if (value.IsString())
                {
                    auto text = quoted({value.GetString(), value.GetStringLength()});
                    if (!text)
                    {
                        failEncoding(pointer, "value");
                    }
                    return text;
                }
                if (value.IsBool())
                {
                    return std::string {value.GetBool() ? "true" : "false"};
                }
                if (value.IsInt64())
                {
                    return std::to_string(value.GetInt64());
                }
                if (value.IsUint64())
                {
                    return std::to_string(value.GetUint64());
                }
                fail(pointer,
                     value.IsNull()     ? "a null"
                     : value.IsNumber() ? "a floating-point number"
                                        : "a collection inside a list");
                return std::nullopt;
            }

            void members(const rapidjson::Value& object, std::size_t indent, const std::string& pointer)
            {
                const std::string pad(2 * indent, ' ');
                for (const auto& member : object.GetObject())
                {
                    const std::string_view name {member.name.GetString(), member.name.GetStringLength()};
                    const std::string at = pointer + "/" + escapePointerSegment(name);
                    std::string key;
                    if (isPlainKey(name))
                    {
                        key = name;
                    }
                    else if (auto text = quoted(name))
                    {
                        key = *text;
                    }
                    else
                    {
                        failEncoding(at, "option name");
                        return;
                    }
                    m_out += pad + key + ":";
                    const auto& value = member.value;
                    if (value.IsObject())
                    {
                        if (value.ObjectEmpty())
                        {
                            m_out += " {}\n";
                            continue;
                        }
                        m_out += "\n";
                        members(value, indent + 1, at);
                    }
                    else if (value.IsArray())
                    {
                        if (value.Empty())
                        {
                            m_out += " []\n";
                            continue;
                        }
                        m_out += "\n";
                        for (rapidjson::SizeType i = 0; i < value.Size(); ++i)
                        {
                            const auto item = scalar(value[i], at + "/" + std::to_string(i));
                            if (!item)
                            {
                                return;
                            }
                            m_out += pad + "  - " + *item + "\n";
                        }
                    }
                    else if (const auto text = scalar(value, at))
                    {
                        m_out += " " + *text + "\n";
                    }
                    if (m_error)
                    {
                        return;
                    }
                }
            }
        };

        std::optional<std::string>
        difference(const rapidjson::Value& a, const rapidjson::Value& b, const std::string& pointer)
        {
            if (a.GetType() != b.GetType())
            {
                return pointer;
            }
            if (a.IsObject())
            {
                auto left = a.MemberBegin();
                auto right = b.MemberBegin();
                for (; left != a.MemberEnd() && right != b.MemberEnd(); ++left, ++right)
                {
                    const std::string at =
                        pointer + "/" + escapePointerSegment({left->name.GetString(), left->name.GetStringLength()});
                    if (left->name != right->name)
                    {
                        return at;
                    }
                    if (auto inner = difference(left->value, right->value, at))
                    {
                        return inner;
                    }
                }
                // One side has members the other lacks: the first of them.
                for (const auto& extra : {std::make_pair(left, a.MemberEnd()), std::make_pair(right, b.MemberEnd())})
                {
                    if (extra.first != extra.second)
                    {
                        const auto& name = extra.first->name;
                        return pointer + "/" + escapePointerSegment({name.GetString(), name.GetStringLength()});
                    }
                }
                return std::nullopt;
            }
            if (a.IsArray())
            {
                const auto common = std::min(a.Size(), b.Size());
                for (rapidjson::SizeType i = 0; i < common; ++i)
                {
                    if (auto inner = difference(a[i], b[i], pointer + "/" + std::to_string(i)))
                    {
                        return inner;
                    }
                }
                if (a.Size() != b.Size())
                {
                    return pointer + "/" + std::to_string(common);
                }
                return std::nullopt;
            }
            if (a != b)
            {
                return pointer;
            }
            return std::nullopt;
        }

    } // namespace

    std::variant<std::string, Error> jsonToYaml(const rapidjson::Value& root, std::string_view source)
    {
        return Emitter {}.run(root, source);
    }

    std::optional<std::string> firstDifference(const rapidjson::Value& a, const rapidjson::Value& b)
    {
        return difference(a, b, "");
    }

} // namespace manager_config::detail
