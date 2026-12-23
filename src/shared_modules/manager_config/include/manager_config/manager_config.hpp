/*
 * Wazuh manager configuration loader (/etc/wazuh-manager/wazuh-manager.yml; the previous version's XML file is
 * still read by the converter).
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms of either the GNU General Public License, version 2, or
 * the GNU Affero General Public License, version 3 or (at your option) any
 * later version, both as published by the Free Software Foundation.
 *
 * SPDX-License-Identifier: GPL-2.0-only OR AGPL-3.0-or-later
 */
#pragma once

#include <filesystem>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

namespace manager_config
{

    /// First problem found while loading. `pointer` is a JSON pointer into the document ("" = whole file).
    struct Error
    {
        std::string pointer;
        std::string message;

        /// "<pointer>: <message>" (or just the message when the pointer is empty).
        std::string what() const;
    };

    /// Language of a configuration text. Both produce the same canonical document; only the parsing step differs.
    enum class Format
    {
        Xml,
        Yaml
    };

    /// Name of the manager configuration file, inside /etc/wazuh-manager.
    inline constexpr std::string_view CONFIG_FILE_NAME = "wazuh-manager.yml";
    /// Name of the previous version's XML configuration file, which only the converter (migrate-to-yml) reads.
    inline constexpr std::string_view LEGACY_CONFIG_FILE_NAME = "wazuh-manager.conf";

    struct LoadOptions
    {
        /// Check that the certificate/key files named in the document exist (relative paths resolve against `home`).
        bool checkFiles {true};
        /// Manager home used to resolve relative paths; empty = current working directory.
        std::filesystem::path home {};
        /// Language of the text or file to load. XML is the previous version's language, kept for the converter.
        Format format {Format::Yaml};
    };

    /// When `missing` is a CONFIG_FILE_NAME that does not exist and the previous version's LEGACY_CONFIG_FILE_NAME is
    /// beside it, the sentence that tells how to convert that file; nothing otherwise. The file loaders append it to
    /// their not-found error.
    std::optional<std::string> legacyConfigHint(const std::filesystem::path& missing);

    /// Effective configuration: parsed text, validated against the embedded schema, defaults filled, semantics checked.
    class Document
    {
    public:
        static std::variant<Document, Error> load(const std::filesystem::path& file, const LoadOptions& options = {});
        /// Parse a configuration text in `options.format`.
        static std::variant<Document, Error> parse(std::string_view text, const LoadOptions& options = {});

        Document(Document&&) noexcept;
        Document& operator=(Document&&) noexcept;
        ~Document();

        /// Canonical JSON of one top-level section of the effective document; empty string if the section is
        /// not defined by the schema.
        std::string sectionJson(std::string_view section) const;
        /// Canonical JSON of the whole effective document.
        std::string documentJson() const;
        /// True when the schema defines `section` (every schema section exists in the effective document).
        bool hasSection(std::string_view section) const;

    private:
        struct Impl;
        explicit Document(std::unique_ptr<Impl> impl);
        std::unique_ptr<Impl> m_impl;
    };

    /// Validate a file without keeping the document (bin/<daemon> -t); the first problem only, as `load()`.
    std::optional<Error> validateFile(const std::filesystem::path& file, const LoadOptions& options = {});

    /// Every problem of a configuration text in `options.format` in one pass (wazuh-manager-conf validate), in the
    /// order of the file: element-level problems (duplicates, stray text...), then every schema violation of the
    /// rest of the document, then the cross-field rules. A document-level error (malformed text, a wrong root, a
    /// rejected YAML construct) stops at that one error. Empty exactly when `Document::parse()` succeeds with the
    /// same options.
    std::vector<Error> validateAll(std::string_view text, const LoadOptions& options = {});

    /// validateAll() over a file; a missing, unreadable or oversized file is its single error.
    std::vector<Error> validateFileAll(const std::filesystem::path& file, const LoadOptions& options = {});

    /**
     * Convert an XML configuration text to YAML (wazuh-manager-conf migrate-to-yml). The result holds only the
     * values the text sets (no defaults), in the order of the text, every string double-quoted, under a two-line
     * comment header naming `sourceName`; it is read back before it is returned and must give the same document,
     * value for value and type for type.
     *
     * The text is always read as XML, whatever `options.format` says; `checkFiles` and `home` apply as when
     * loading. A text that is not a valid configuration returns validateAll()'s errors, every one, in the order
     * of the file. No error carries a secret: errors name pointers, and only the certificate, key and port rules
     * quote the path or port they are about. A value that is not valid UTF-8 is refused on its pointer: YAML
     * cannot carry it, and the XML reader does not check the encoding.
     */
    std::variant<std::string, std::vector<Error>>
    convertToYaml(std::string_view xmlText, std::string_view sourceName, const LoadOptions& options = {});

    /// convertToYaml() over a file, whose absolute path (`.` and `..` resolved by name) the header names; a missing,
    /// unreadable or oversized file is its single error.
    std::variant<std::string, std::vector<Error>> convertFileToYaml(const std::filesystem::path& file,
                                                                    const LoadOptions& options = {});

    /// Where one value sits in a YAML text: `text.substr(begin, end - begin)` is the value as written.
    struct ValueRange
    {
        std::string pointer;     ///< The JSON pointer asked for.
        std::size_t begin;       ///< Byte offset of the value's first character.
        std::size_t end;         ///< Byte offset just past its last character.
        std::size_t beginLine;   ///< 1-based line of `begin`.
        std::size_t beginColumn; ///< 1-based column of `begin`, in characters, as the loader's errors count them.
        std::size_t endLine;     ///< 1-based line of `end`.
        std::size_t endColumn;   ///< 1-based column of `end`, in characters.
    };

    /**
     * The source range of every value that one of `pointers` names in a YAML configuration text, in the order of the
     * text, so that a caller can replace exactly those bytes (to mask a secret) and keep the rest of the file as it
     * is, comments and layout included.
     *
     * A quoted scalar's quotes and a flow collection's brackets are inside its range; a block scalar or block
     * collection ends at its last character, before the line break that closes it; an empty value (`key:`) is a
     * zero-width range just after its colon (and the spaces after it in flow style), where a replacement needs a
     * separating space, and an empty value written with no colon at all (`? key`, `{key}`) has no range. Every
     * occurrence is reported, the value of a duplicated key included; the value of a key that is not a string is not. A
     * pointer that names nothing yields no range.
     *
     * Only the text's YAML rules are checked, not the schema: a document-level problem (malformed text, a tag, an
     * anchor, a second document, too deep or too large) is the same error Document::parse() reports.
     */
    std::variant<std::vector<ValueRange>, Error> yamlValueRanges(std::string_view text,
                                                                 const std::vector<std::string>& pointers);

    /// The embedded JSON Schema (draft-04) text.
    std::string_view schemaJson();

} // namespace manager_config
