/*
 * Copyright (C) Wazuh Inc.
 * This program is free software; you can redistribute it and/or modify it
 * under the terms of either the GNU General Public License, version 2, or
 * the GNU Affero General Public License, version 3 or (at your option) any
 * later version, both as published by the Free Software Foundation.
 *
 * SPDX-License-Identifier: GPL-2.0-only OR AGPL-3.0-or-later
 */
#include "manager_config/manager_config.hpp"

#include <rapidjson/document.h>
#include <rapidjson/stringbuffer.h>
#include <rapidjson/writer.h>

#include <algorithm>
#include <cerrno>
#include <fstream>
#include <sstream>
#include <system_error>
#include <vector>

#include "defaults.hpp"
#include "embeddedSchema.hpp"
#include "jsonToYaml.hpp"
#include "schemaValidate.hpp"
#include "semantics.hpp"
#include "xmlToJson.hpp"
#include "yamlToJson.hpp"

namespace manager_config
{

    std::string Error::what() const
    {
        return pointer.empty() ? message : pointer + ": " + message;
    }

    struct Document::Impl
    {
        rapidjson::Document effective;
    };

    Document::Document(std::unique_ptr<Impl> impl)
        : m_impl(std::move(impl))
    {
    }
    Document::Document(Document&&) noexcept = default;
    Document& Document::operator=(Document&&) noexcept = default;
    Document::~Document() = default;

    std::optional<std::string> legacyConfigHint(const std::filesystem::path& missing)
    {
        if (missing.filename() != CONFIG_FILE_NAME)
        {
            return std::nullopt;
        }
        const auto legacy = missing.parent_path() / LEGACY_CONFIG_FILE_NAME;
        std::error_code ec;
        if (!std::filesystem::is_regular_file(legacy, ec))
        {
            return std::nullopt;
        }
        // The CLI by its path (its directory is not on PATH): the one beside the running binary, since every daemon
        // and tool of an installation shares <home>/bin with it, or the default installation's when there is none.
        // It is told which file to convert: without -f it converts the one in /etc/wazuh-manager, whatever file
        // was missing.
        std::filesystem::path cli {"/var/wazuh-manager/bin/wazuh-manager-conf"};
        const auto self = std::filesystem::read_symlink("/proc/self/exe", ec);
        if (!ec)
        {
            const auto beside = self.parent_path() / cli.filename();
            if (std::filesystem::is_regular_file(beside, ec))
            {
                cli = beside;
            }
        }
        return legacy.string() + " is the previous version's configuration: convert it with '" + cli.string() + " -f " +
               legacy.string() + " migrate-to-yml --replace'";
    }

    namespace
    {

        std::string toJson(const rapidjson::Value& value)
        {
            rapidjson::StringBuffer buffer;
            rapidjson::Writer<rapidjson::StringBuffer> writer(buffer);
            value.Accept(writer);
            return buffer.GetString();
        }

        std::variant<std::string, Error> readFile(const std::filesystem::path& file)
        {
            std::error_code ec;
            const auto size = std::filesystem::file_size(file, ec);
            if (ec)
            {
                // Only a path that is not there is "not found"; anything else (permission denied, a directory...)
                // is reported as the system names it, so the operator is not sent looking for a missing file.
                if (ec == std::errc::no_such_file_or_directory || ec == std::errc::not_a_directory)
                {
                    // A 5.0 installation that was never converted has only the XML file: say how to convert it.
                    const auto hint = legacyConfigHint(file);
                    return Error {"", "configuration file not found: " + file.string() + (hint ? "; " + *hint : "")};
                }
                return Error {"", "configuration file cannot be read: " + file.string() + ": " + ec.message()};
            }
            if (size > detail::MAX_XML_BYTES)
            {
                return Error {"",
                              "configuration file larger than " + std::to_string(detail::MAX_XML_BYTES) +
                                  " bytes: " + file.string()};
            }
            // A regular file that cannot be opened (permission denied...): the reason is open()'s errno, which
            // the stream does not keep, so it is read right after the attempt.
            errno = 0;
            std::ifstream in(file, std::ios::binary);
            if (!in)
            {
                const int error = errno;
                return Error {
                    "",
                    "configuration file cannot be read: " + file.string() + ": " +
                        (error != 0 ? std::generic_category().message(error) : std::string {"cannot open the file"})};
            }
            std::stringstream buffer;
            buffer << in.rdbuf();
            return buffer.str();
        }

        /// The parsing step of `format`: text -> canonical JSON, with the same two failure kinds.
        std::optional<Error>
        textToJson(Format format, std::string_view text, rapidjson::Document& out, std::vector<Error>& problems)
        {
            return format == Format::Yaml ? detail::yamlToJson(text, out, problems)
                                          : detail::xmlToJson(text, out, problems);
        }

        /// The whole pipeline into `effective`, stopping at the first error. When `rawOut` is given and the text
        /// is valid, it receives the validated document as the text wrote it, before the defaults are filled.
        std::optional<Error> parseText(std::string_view text,
                                       const LoadOptions& options,
                                       rapidjson::Document& effective,
                                       rapidjson::Document* rawOut)
        {
            std::vector<Error> problems;
            if (auto error = textToJson(options.format, text, effective, problems))
            {
                return error;
            }
            // Each stage collects in document order, so the first problem is the one the file shows first.
            if (!problems.empty())
            {
                return problems.front();
            }
            if (auto error = detail::validateAgainstSchema(effective, options.format))
            {
                return error;
            }
            // The paired-option rules need to see what the operator actually wrote: both halves of every
            // certificate/key pair carry non-empty schema defaults, so once fillDefaults() runs they are
            // always "set". Keep a copy of the validated raw document for checkSemantics().
            rapidjson::Document raw;
            raw.CopyFrom(effective, raw.GetAllocator());
            detail::fillDefaults(
                detail::schemaDocument(), detail::schemaDocument(), effective, effective.GetAllocator());
            if (auto errors = detail::checkSemantics(effective, raw, options); !errors.empty())
            {
                return errors.front();
            }
            if (rawOut != nullptr)
            {
                rawOut->Swap(raw);
            }
            return std::nullopt;
        }

    } // namespace

    std::variant<Document, Error> Document::parse(std::string_view text, const LoadOptions& options)
    {
        auto impl = std::make_unique<Impl>();
        if (auto error = parseText(text, options, impl->effective, nullptr))
        {
            return *error;
        }
        return Document(std::move(impl));
    }

    std::variant<Document, Error> Document::load(const std::filesystem::path& file, const LoadOptions& options)
    {
        auto content = readFile(file);
        if (auto* error = std::get_if<Error>(&content))
        {
            return *error;
        }
        return parse(std::get<std::string>(content), options);
    }

    bool Document::hasSection(std::string_view section) const
    {
        const std::string name {section};
        return m_impl->effective.IsObject() && m_impl->effective.HasMember(name.c_str());
    }

    std::string Document::sectionJson(std::string_view section) const
    {
        const std::string name {section};
        if (!hasSection(section))
        {
            return {};
        }
        return toJson(m_impl->effective[name.c_str()]);
    }

    std::string Document::documentJson() const
    {
        return toJson(m_impl->effective);
    }

    std::optional<Error> validateFile(const std::filesystem::path& file, const LoadOptions& options)
    {
        auto result = Document::load(file, options);
        if (auto* error = std::get_if<Error>(&result))
        {
            return *error;
        }
        return std::nullopt;
    }

    std::vector<Error> validateAll(std::string_view text, const LoadOptions& options)
    {
        rapidjson::Document document;
        std::vector<Error> errors;
        if (auto error = textToJson(options.format, text, document, errors))
        {
            // A document-level error (malformed text, a wrong root, a rejected YAML construct): there is no
            // document to judge any further.
            return {*error};
        }
        // The elements the conversion left out (duplicates, stray text...) are absent from the document, so the
        // schema judges what remains and every violation comes out of one run.
        auto schemaErrors = detail::validateAgainstSchemaAll(document, options.format);
        errors.insert(
            errors.end(), std::make_move_iterator(schemaErrors.begin()), std::make_move_iterator(schemaErrors.end()));

        // The cross-field rules read only values of the type the schema expects, so they run even on a document
        // the schema refused; a rule broken by an option already reported is not reported twice.
        rapidjson::Document raw;
        raw.CopyFrom(document, raw.GetAllocator());
        detail::fillDefaults(detail::schemaDocument(), detail::schemaDocument(), document, document.GetAllocator());
        for (auto& error : detail::checkSemantics(document, raw, options))
        {
            const bool reported = std::any_of(
                errors.begin(), errors.end(), [&error](const Error& other) { return other.pointer == error.pointer; });
            if (!reported)
            {
                errors.push_back(std::move(error));
            }
        }
        return errors;
    }

    std::vector<Error> validateFileAll(const std::filesystem::path& file, const LoadOptions& options)
    {
        auto content = readFile(file);
        if (auto* error = std::get_if<Error>(&content))
        {
            return {*error};
        }
        return validateAll(std::get<std::string>(content), options);
    }

    std::variant<std::string, std::vector<Error>>
    convertToYaml(std::string_view xmlText, std::string_view sourceName, const LoadOptions& options)
    {
        LoadOptions xml = options;
        xml.format = Format::Xml;
        rapidjson::Document effective;
        rapidjson::Document raw;
        if (auto error = parseText(xmlText, xml, effective, &raw))
        {
            auto errors = validateAll(xmlText, xml);
            if (errors.empty())
            {
                errors.push_back(std::move(*error));
            }
            return errors;
        }

        auto emitted = detail::jsonToYaml(raw, sourceName);
        if (auto* error = std::get_if<Error>(&emitted))
        {
            return std::vector<Error> {std::move(*error)};
        }
        auto& yaml = std::get<std::string>(emitted);

        // The writer and the reader check each other on every conversion: the text must read back to the very
        // document it was written from, or nothing is returned.
        rapidjson::Document reread;
        std::vector<Error> problems;
        const auto readError = detail::yamlToJson(yaml, reread, problems);
        std::optional<std::string> pointer;
        if (readError)
        {
            pointer = "";
        }
        else if (!problems.empty())
        {
            pointer = problems.front().pointer;
        }
        else
        {
            pointer = detail::firstDifference(raw, reread);
        }
        if (pointer)
        {
            return std::vector<Error> {
                {*pointer, "internal error: the converted text does not read back as the same configuration"}};
        }
        return std::move(yaml);
    }

    std::variant<std::string, std::vector<Error>> convertFileToYaml(const std::filesystem::path& file,
                                                                    const LoadOptions& options)
    {
        auto content = readFile(file);
        if (auto* error = std::get_if<Error>(&content))
        {
            return std::vector<Error> {std::move(*error)};
        }
        std::error_code ec;
        const auto absolute = std::filesystem::absolute(file, ec).lexically_normal();
        return convertToYaml(std::get<std::string>(content), (ec ? file : absolute).string(), options);
    }

    std::string_view schemaJson()
    {
        return detail::EMBEDDED_SCHEMA;
    }

} // namespace manager_config
