/*
 * Wazuh SYSINFO
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifndef _BREW_WRAPPER_H
#define _BREW_WRAPPER_H

#include "ipackageWrapper.h"
#include <optional>
#include "sharedDefs.h"
#include "stringHelper.h"
#include "timeHelper.h"
#include "packageMetadataFile.hpp"
#include <filesystem_wrapper.hpp>

class BrewWrapper final : public IPackageWrapper
{
    public:
        explicit BrewWrapper(const PackageContext& ctx)
            : m_name{ctx.package}
            , m_version{Utils::splitIndex(ctx.version, '_', 0)}
            , m_groups{UNKNOWN_VALUE}
            , m_description {UNKNOWN_VALUE}
            , m_architecture{UNKNOWN_VALUE}
            , m_format{"pkg"}
            , m_source{"homebrew"}
            , m_location{ctx.filePath}
            , m_priority{UNKNOWN_VALUE}
            , m_size{std::nullopt}
            , m_vendor{UNKNOWN_VALUE}
            , m_installTime{UNKNOWN_VALUE}
        {
            const std::string packagePath = ctx.filePath + "/" + ctx.package + "/" + ctx.version;
            const std::string installReceiptPath = packagePath + "/INSTALL_RECEIPT.json";
            const std::string legacyBrewPath = packagePath + "/.brew/" + ctx.package + ".rb";

            const file_system::FileSystemWrapper fs;
            // PackageMetadataFile skips oversized and non-regular files
            std::string content;

            // An empty result means the walk could not establish a size: an error, the entry cap
            // or the deadline. It stays unknown rather than becoming zero, so a scan that fails to
            // measure does not overwrite the size a previous scan established.
            const auto measured {fs.directory_size(packagePath, PACKAGE_SIZE_MAX_ENTRIES, PACKAGE_SIZE_DEADLINE)};

            if (measured.has_value())
            {
                m_size = static_cast<int64_t>(*measured);
            }

            // Try modern INSTALL_RECEIPT.json format first (Homebrew 2.0+)
            if (fs.is_regular_file(installReceiptPath))
            {
                if (PackageMetadataFile::read(installReceiptPath, content))
                {
                    try
                    {
                        const auto jsonData = nlohmann::json::parse(content);

                        // Extract architecture (e.g., "arm64", "x86_64")
                        if (jsonData.contains("arch") && !jsonData["arch"].is_null())
                        {
                            m_architecture = jsonData["arch"].get<std::string>();
                        }

                        // The receipt holds epoch seconds; the inventory expects an ISO 8601 date, so no later than year 9999
                        if (jsonData.contains("time") && jsonData["time"].is_number_integer() && jsonData["time"].get<int64_t>() > 0
                                && jsonData["time"].get<int64_t>() <= 253402300799)
                        {
                            const auto installed {Utils::rawTimestampToISO8601(std::string_view {std::to_string(jsonData["time"].get<int64_t>())})};

                            if (!installed.empty())
                            {
                                m_installTime = installed;
                            }
                        }

                        // Extract vendor/tap information
                        if (jsonData.contains("source") && jsonData["source"].contains("tap") && !jsonData["source"]["tap"].is_null())
                        {
                            m_vendor = jsonData["source"]["tap"].get<std::string>();
                        }

                        // Extract version from source if available (more accurate than directory name)
                        if (jsonData.contains("source") && jsonData["source"].contains("version") && !jsonData["source"]["version"].is_null())
                        {
                            const auto sourceVersion = jsonData["source"]["version"].get<std::string>();

                            if (!sourceVersion.empty())
                            {
                                m_version = sourceVersion;
                            }
                        }
                    }
                    catch (const std::exception& e)
                    {
                        // If JSON parsing fails, continue with default values
                    }
                }
            }
            // Fallback to legacy .brew/*.rb format for older Homebrew versions
            else if (fs.is_regular_file(legacyBrewPath))
            {
                if (PackageMetadataFile::read(legacyBrewPath, content))
                {
                    const auto rows { Utils::split(content, '\n')};

                    for (const auto& row : rows)
                    {
                        auto rowParsed { Utils::trim(row) };

                        if (Utils::startsWith(rowParsed, "desc "))
                        {
                            Utils::replaceFirst(rowParsed, "desc ", "");
                            Utils::replaceAll(rowParsed, "\"", "");
                            m_description = rowParsed;
                            break;
                        }
                    }
                }
            }

            /* Some brew packages have the version in the name separated by a '@'
              but we'll only remove the last occurrence if it matches with a version
              in case there is a '@' in the package name */
            const auto pos { m_name.rfind('@') };

            if (pos != std::string::npos)
            {
                if (std::isdigit(m_name[pos + 1]))
                {
                    m_name.resize(pos);
                }
            }
        }

        ~BrewWrapper() = default;

        std::string name() const override
        {
            return m_name;
        }
        std::string version() const override
        {
            return m_version;
        }
        std::string groups() const override
        {
            return m_groups;
        }
        std::string description() const override
        {
            return m_description;
        }
        std::string architecture() const override
        {
            return m_architecture;
        }
        std::string format() const override
        {
            return m_format;
        }
        std::string osPatch() const override
        {
            return m_osPatch;
        }
        std::string source() const override
        {
            return m_source;
        }
        std::string location() const override
        {
            return m_location;
        }
        std::string vendor() const override
        {
            return m_vendor;
        }

        std::string priority() const override
        {
            return m_priority;
        }

        std::optional<int64_t> size() const override
        {
            return m_size;
        }

        std::string install_time() const override
        {
            return m_installTime;
        }

        std::string multiarch() const override
        {
            return m_multiarch;
        }
    private:
        std::string m_name;
        std::string m_version;
        std::string m_groups;
        std::string m_description;
        std::string m_architecture;
        const std::string m_format;
        std::string m_osPatch;
        const std::string m_source;
        const std::string m_location;
        std::string m_priority;
        std::optional<int64_t> m_size;
        std::string m_vendor;
        std::string m_installTime;
        std::string m_multiarch;
};


#endif //_BREW_WRAPPER_H
