/*
 * Wazuh data provider.
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifndef _PACKAGES_PACMAN_HPP
#define _PACKAGES_PACMAN_HPP

#include <ifilesystem_wrapper.hpp>
#include <filesystem_wrapper.hpp>

#include <ifile_io_utils.hpp>
#include "packageMetadataFile.hpp"
#include "json.hpp"
#include "sharedDefs.h"
#include "stringHelper.h"
#include "timeHelper.h"
#include <cstdint>
#include <filesystem>
#include <functional>
#include <iostream>
#include <limits>
#include <map>
#include <memory>
#include <string>
#include <vector>

/**
 * @brief Reads the packages pacman installed (Arch Linux and the systems built on it: CachyOS, Manjaro,
 * EndeavourOS) from its local database, without libalpm.
 * @details The database holds one folder per package, "<name>-<version>", whose "desc" file is pacman's own text:
 * a "%KEY%" line opens a section, the lines after it are its values, and an empty line closes it. Other entries
 * (ALPM_DB_VERSION) are not folders and are skipped.
 */
class Pacman final
{
        using Sections = std::map<std::string, std::vector<std::string>>;

        std::unique_ptr<IFileIOUtils> m_fileIOUtils;
        std::unique_ptr<IFileSystemWrapper> m_fileSystemWrapper;

        Sections readDesc(const std::filesystem::path& descPath) const
        {
            Sections sections;
            std::string current;

            m_fileIOUtils->readLineByLine(descPath,
                                          [&sections, &current](const std::string & rawLine) -> bool
            {
                const auto line {Utils::trim(rawLine, "\r")};

                if (line.empty())
                {
                    current.clear();
                }
                else if (line.size() > 2 && line.front() == '%' && line.back() == '%')
                {
                    current = line.substr(1, line.size() - 2);
                    sections[current];
                }
                else if (!current.empty())
                {
                    sections[current].push_back(line);
                }

                return true;
            });

            return sections;
        }

        static std::string firstValue(const Sections& sections, const std::string& key)
        {
            const auto it {sections.find(key)};
            return it == sections.end() || it->second.empty() ? std::string {} : it->second.front();
        }

        // A whole number of at most 18 digits (it fits an int64_t), or nothing.
        static bool toNumber(const std::string& text, int64_t& number)
        {
            if (text.empty() || text.size() > 18 || text.find_first_not_of("0123456789") != std::string::npos)
            {
                return false;
            }

            number = std::stoll(text);
            return true;
        }

        static std::string joined(const std::vector<std::string>& values)
        {
            std::string text;

            for (const auto& value : values)
            {
                text += (text.empty() ? "" : ",") + value;
            }

            return text;
        }

        static nlohmann::json toPackage(const Sections& sections)
        {
            nlohmann::json package;
            const auto name {firstValue(sections, "NAME")};
            const auto version {firstValue(sections, "VERSION")};

            if (name.empty() || version.empty())
            {
                return package;
            }

            const auto architecture {firstValue(sections, "ARCH")};
            const auto description {firstValue(sections, "DESC")};
            int64_t installDate {0};
            int64_t size {0};
            const auto groups {sections.find("GROUPS")};

            package["name"] = name;
            package["version_"] = version;
            package["architecture"] = architecture.empty() ? UNKNOWN_VALUE : architecture;
            package["type"] = "pacman";
            package["vendor"] = "Arch Linux";
            package["installed"] = toNumber(firstValue(sections, "INSTALLDATE"), installDate)
                                   && installDate <= std::numeric_limits<uint32_t>::max()
                                   ? Utils::rawTimestampToISO8601(static_cast<uint32_t>(installDate))
                                   : UNKNOWN_VALUE;
            package["size"] = toNumber(firstValue(sections, "SIZE"), size) ? size : 0;
            package["description"] = description.empty() ? UNKNOWN_VALUE : description;
            package["category"] = groups == sections.end() || groups->second.empty()
                                  ? UNKNOWN_VALUE
                                  : joined(groups->second);
            package["source"] = UNKNOWN_VALUE;
            package["path"] = UNKNOWN_VALUE;
            package["priority"] = UNKNOWN_VALUE;
            package["multiarch"] = UNKNOWN_VALUE;
            return package;
        }

    public:
        explicit Pacman(std::unique_ptr<IFileIOUtils> fileIOUtils = nullptr,
                        std::unique_ptr<IFileSystemWrapper> fileSystemWrapper = nullptr)
            : m_fileIOUtils(fileIOUtils ? std::move(fileIOUtils) : std::make_unique<PackageMetadataFileIOUtils>())
            , m_fileSystemWrapper(fileSystemWrapper ? std::move(fileSystemWrapper)
                                  : std::make_unique<file_system::FileSystemWrapper>())
        {
        }
        ~Pacman() = default;

        void getPackages(const std::filesystem::path& localDb, const std::function<void(nlohmann::json&)>& callback) const
        {
            std::vector<std::filesystem::path> entries;

            try
            {
                entries = m_fileSystemWrapper->list_directory(localDb);
            }
            catch (const std::exception& e)
            {
                std::cerr << "Error reading the pacman database: " << localDb.string() << ", " << e.what() << std::endl;
                return;
            }

            for (const auto& entry : entries)
            {
                try
                {
                    const auto descPath {entry / "desc"};

                    if (!m_fileSystemWrapper->is_directory(entry) || !m_fileSystemWrapper->is_regular_file(descPath))
                    {
                        continue;
                    }

                    auto package = toPackage(readDesc(descPath));

                    if (!package.empty())
                    {
                        callback(package);
                    }
                }
                catch (const std::exception& e)
                {
                    std::cerr << "Error parsing pacman package: " << entry.string() << ", " << e.what() << std::endl;
                }
            }
        }
};

#endif // _PACKAGES_PACMAN_HPP
