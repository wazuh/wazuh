/*
 * wazuh-manager-conf: validate, query and dump the manager configuration (/etc/wazuh-manager/wazuh-manager.yml), and
 * convert the previous version's XML file to it.
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms of either the GNU General Public License, version 2, or
 * the GNU Affero General Public License, version 3 or (at your option) any
 * later version, both as published by the Free Software Foundation.
 *
 * SPDX-License-Identifier: GPL-2.0-only OR AGPL-3.0-or-later
 */

#include <manager_config/manager_config.hpp>

#include <rapidjson/document.h>
#include <rapidjson/pointer.h>
#include <rapidjson/prettywriter.h>
#include <rapidjson/stringbuffer.h>
#include <rapidjson/writer.h>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <exception>
#include <filesystem>
#include <fstream>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>
#include <variant>
#include <vector>

#include "managerConfDir.hpp"

// Operator-facing messages: same codes and text the manager daemons print. Macros, so that "\n" concatenates and the
// compiler checks the format arguments.
#define NO_CONFIG      "(1239): Configuration file not found: '%s'."
#define CONFIG_INVALID "(1244): Invalid configuration at '%s': %s."

#ifndef WAZUH_MANAGER_CONF_VERSION
#define WAZUH_MANAGER_CONF_VERSION "unknown"
#endif

namespace
{
    constexpr int EXIT_INVALID = 1; ///< Invalid configuration, missing file or usage error.
    constexpr int EXIT_NOT_SET = 2; ///< `get` of a key absent from the effective document.

    /// Same variable w_homedir() honours for the manager (defs.h WAZUH_HOME_ENV).
    constexpr const char* HOME_ENV = "WAZUH_MANAGER_HOME";
    /// What migrate-to-yml --replace writes beside the converted file, and what every other command reads.
    const std::string YAML_FILE_NAME {manager_config::CONFIG_FILE_NAME};

    void usage(std::FILE* out)
    {
        std::fputs("Usage: wazuh-manager-conf [-f <file>] [-H <home>] [--skip-file-checks] <command>\n"
                   "\n"
                   "Commands:\n"
                   "  validate            Check the file (YAML, schema and cross-field rules). On success, print\n"
                   "                      one line naming the file checked; else one line per problem found.\n"
                   "  get <key.path>      Print one option of the effective configuration (defaults applied):\n"
                   "                      scalars as plain text, objects and lists as JSON.\n"
                   "  dump                Print the whole effective configuration as JSON.\n"
                   "  locate <pointer>... Print where each value named by a JSON pointer (/cluster/key) sits in the\n"
                   "                      file, as JSON: byte offsets and the line and column of its start.\n"
                   "  migrate-to-yml      Convert the previous version's XML file to YAML: only the options it sets,\n"
                   "                      every string quoted.\n"
                   "                      The result is read back and must give the same configuration before it\n"
                   "                      is printed (or written with -o); an invalid file prints its problems.\n"
                   "\n"
                   "Options:\n"
                   "  -f <file>           Configuration file (default: /etc/wazuh-manager/wazuh-manager.yml; for\n"
                   "                      migrate-to-yml, /etc/wazuh-manager/wazuh-manager.conf; whatever the home).\n"
                   "  -o <file>           migrate-to-yml: write a new file instead (never an existing one), with\n"
                   "                      the permissions of the source, and its owner when run as root.\n"
                   "  --check             migrate-to-yml: convert in memory and report only the exit status.\n"
                   "  --replace           migrate-to-yml, upgrade mode: write wazuh-manager.yml beside the file,\n"
                   "                      with its owner and mode, and keep the file as <file>.deprecated_backup.\n"
                   "                      Nothing is done when wazuh-manager.yml exists or the file does not;\n"
                   "                      nothing changes when the conversion fails.\n"
                   "  -H <home>           Manager home used to resolve relative paths (default: $WAZUH_MANAGER_HOME,\n"
                   "                      else the parent of the bin/ directory holding this program).\n"
                   "  --skip-file-checks  Do not require the certificate/key files named in the file to exist.\n"
                   "  -h, --help          This help.\n"
                   "  -V, --version       Print the version.\n"
                   "\n"
                   "Exit status: 0 success; 1 invalid configuration, missing file or usage error; 2 key not set.\n",
                   out);
    }

    int usageError(const std::string& message)
    {
        std::fprintf(stderr, "wazuh-manager-conf: %s\n", message.c_str());
        usage(stderr);
        return EXIT_INVALID;
    }

    /// -H, then $WAZUH_MANAGER_HOME, then the parent of this binary's bin/ directory (as w_homedir()).
    std::filesystem::path resolveHome(const std::string& fromOption)
    {
        if (!fromOption.empty())
        {
            return fromOption;
        }
        if (const char* env = std::getenv(HOME_ENV); env != nullptr && *env != '\0')
        {
            return env;
        }
        std::error_code ec;
        const auto exe = std::filesystem::read_symlink("/proc/self/exe", ec);
        if (!ec && exe.has_parent_path())
        {
            return exe.parent_path().parent_path();
        }
        return std::filesystem::current_path(ec);
    }

    /// Whether the file's first character, after a byte order mark and blanks, is '<': XML, never a YAML
    /// configuration, most likely the previous version's wazuh-manager.conf given with -f.
    bool looksLikeXml(const std::filesystem::path& file)
    {
        std::ifstream in(file, std::ios::binary);
        std::string head(256, '\0');
        in.read(head.data(), static_cast<std::streamsize>(head.size()));
        head.resize(static_cast<std::size_t>(in.gcount()));
        std::size_t i = head.rfind("\xEF\xBB\xBF", 0) == 0 ? 3 : 0;
        while (i < head.size() && (head[i] == ' ' || head[i] == '\t' || head[i] == '\r' || head[i] == '\n'))
        {
            ++i;
        }
        return i < head.size() && head[i] == '<';
    }

    /// `a.b.c` -> `/a/b/c` (RFC 6901 escaping of `~` and `/` inside a segment).
    std::string toJsonPointer(std::string_view dotted)
    {
        std::string pointer;
        std::string segment;
        const auto flush = [&]()
        {
            pointer += '/';
            pointer += segment;
            segment.clear();
        };
        for (const char c : dotted)
        {
            if (c == '.')
            {
                flush();
            }
            else if (c == '~')
            {
                segment += "~0";
            }
            else if (c == '/')
            {
                segment += "~1";
            }
            else
            {
                segment += c;
            }
        }
        flush();
        return pointer;
    }

    template<typename Writer>
    std::string toJson(const rapidjson::Value& value)
    {
        rapidjson::StringBuffer buffer;
        Writer writer(buffer);
        value.Accept(writer);
        return buffer.GetString();
    }

    /// Scalars in plain text (strings unquoted), everything else as compact JSON.
    void printValue(const rapidjson::Value& value)
    {
        if (value.IsString())
        {
            std::printf("%s\n", value.GetString());
        }
        else if (value.IsBool())
        {
            std::puts(value.GetBool() ? "true" : "false");
        }
        else if (value.IsNull())
        {
            std::puts("null");
        }
        else
        {
            std::printf("%s\n", toJson<rapidjson::Writer<rapidjson::StringBuffer>>(value).c_str());
        }
    }

    int reportInvalid(const manager_config::Error& error)
    {
        const std::string pointer = error.pointer.empty() ? "/" : error.pointer;
        std::fprintf(stderr, CONFIG_INVALID "\n", pointer.c_str(), error.message.c_str());
        return EXIT_INVALID;
    }

    int reportFailure(const std::string& message)
    {
        std::fprintf(stderr, "wazuh-manager-conf: %s\n", message.c_str());
        return EXIT_INVALID;
    }

    /// Write `text` through `fd`, a new file at `output` created 0600 so it is never readable by more than the
    /// source is, sync it, then give it the source's owner when running as root (only root may give a file away)
    /// and the source's permission bits, and close it. Any failure removes the file. Returns the reason of a
    /// failure.
    std::optional<std::string>
    writeContent(int fd, const std::filesystem::path& output, const std::string& text, const struct stat& source)
    {
        const auto failed = [&](const char* step)
        {
            const int error = errno;
            ::close(fd);
            ::unlink(output.c_str());
            return output.string() + ": " + step + ": " + std::strerror(error);
        };
        for (std::size_t written = 0; written < text.size();)
        {
            const auto n = ::write(fd, text.data() + written, text.size() - written);
            if (n < 0 && errno == EINTR)
            {
                continue;
            }
            if (n <= 0)
            {
                return failed("write");
            }
            written += static_cast<std::size_t>(n);
        }
        if (::fsync(fd) != 0)
        {
            return failed("fsync");
        }
        // The owner first: a change of owner may clear the set-id bits that the mode then restores.
        if (::geteuid() == 0 && ::fchown(fd, source.st_uid, source.st_gid) != 0)
        {
            return failed("cannot give it the owner of the source");
        }
        if (::fchmod(fd, source.st_mode & 07777) != 0)
        {
            return failed("cannot give it the permissions of the source");
        }
        if (::close(fd) != 0)
        {
            const int error = errno;
            ::unlink(output.c_str());
            return output.string() + ": close: " + std::strerror(error);
        }
        return std::nullopt;
    }

    /// writeContent() into `output`, which must not exist yet.
    std::optional<std::string>
    writeNewFile(const std::filesystem::path& output, const std::string& text, const struct stat& source)
    {
        const int fd = ::open(output.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (fd < 0)
        {
            return output.string() + ": " + std::strerror(errno);
        }
        return writeContent(fd, output, text, source);
    }

    void warn(const std::string& message)
    {
        std::fprintf(stderr, "wazuh-manager-conf: WARNING: %s\n", message.c_str());
    }

    /// Whether `path` names anything, a dangling link included; std::nullopt (errno set) when that cannot be told.
    std::optional<bool> present(const std::filesystem::path& path)
    {
        struct stat st {};
        if (::lstat(path.c_str(), &st) == 0)
        {
            return true;
        }
        if (errno == ENOENT || errno == ENOTDIR)
        {
            return false;
        }
        return std::nullopt;
    }

    /// migrate-to-yml --replace, the upgrade step: `conf` becomes wazuh-manager.yml in its directory, with its owner
    /// and mode, and is then kept as `<conf>.deprecated_backup`. An existing wazuh-manager.yml or backup is never
    /// overwritten, and a conversion that fails leaves every file as it was.
    int replace(const std::filesystem::path& conf, const manager_config::LoadOptions& options)
    {
        const std::filesystem::path dir = conf.has_parent_path() ? conf.parent_path() : std::filesystem::path(".");
        const std::filesystem::path yml = dir / YAML_FILE_NAME;
        const std::filesystem::path backup = conf.string() + ".deprecated_backup";

        const auto ymlPresent = present(yml);
        if (!ymlPresent)
        {
            return reportFailure(yml.string() + ": " + std::strerror(errno));
        }
        const auto confPresent = present(conf);
        if (!confPresent)
        {
            return reportFailure(conf.string() + ": " + std::strerror(errno));
        }
        const auto ignored = [&]()
        {
            warn(conf.string() + " is ignored: " + yml.string() + " is the active configuration.");
        };
        if (*ymlPresent)
        {
            // Already migrated (or a YAML written by hand): the active file is never touched.
            if (*confPresent)
            {
                ignored();
            }
            return 0;
        }
        if (!*confPresent)
        {
            // A fresh installation, or a migration already completed.
            return 0;
        }
        struct stat source {};
        if (::stat(conf.c_str(), &source) != 0)
        {
            return reportInvalid(
                {"", "configuration file cannot be read: " + conf.string() + ": " + std::strerror(errno)});
        }
        if (!S_ISREG(source.st_mode))
        {
            return reportInvalid({"", "configuration file cannot be read: " + conf.string() + ": not a regular file"});
        }

        auto converted = manager_config::convertFileToYaml(conf, options);
        if (const auto* errors = std::get_if<std::vector<manager_config::Error>>(&converted))
        {
            for (const auto& error : *errors)
            {
                reportInvalid(error);
            }
            return EXIT_INVALID;
        }

        // Written beside the target so that publishing it is a link within one file system.
        std::string tempName = (dir / ("." + YAML_FILE_NAME + ".XXXXXX")).string();
        const int fd = ::mkostemp(tempName.data(), O_CLOEXEC);
        if (fd < 0)
        {
            return reportFailure(dir.string() + ": cannot create a temporary file: " + std::strerror(errno));
        }
        const std::filesystem::path temp = tempName;
        if (auto failure = writeContent(fd, temp, std::get<std::string>(converted), source))
        {
            return reportFailure(*failure);
        }
        // What landed on disk must load as the configuration it replaces.
        auto yamlOptions = options;
        yamlOptions.format = manager_config::Format::Yaml;
        if (auto error = manager_config::validateFile(temp, yamlOptions))
        {
            ::unlink(temp.c_str());
            return reportInvalid(*error);
        }

        // link() publishes the file under its name without ever replacing one that appeared meanwhile.
        if (::link(temp.c_str(), yml.c_str()) != 0)
        {
            const int error = errno;
            ::unlink(temp.c_str());
            if (error == EEXIST)
            {
                ignored();
                return 0;
            }
            if (error == EPERM || error == EOPNOTSUPP)
            {
                // A file system without hard links (some network volumes). Nothing was changed; the same result can
                // be reached by hand, since -o creates its file without a link and a rename needs none either.
                std::error_code ec;
                const auto self = std::filesystem::read_symlink("/proc/self/exe", ec);
                const std::string cli = ec ? std::string {"wazuh-manager-conf"} : self.string();
                return reportFailure(yml.string() + ": " + std::strerror(error) + ": the file system of " +
                                     dir.string() +
                                     " may not support hard links, which this step needs; nothing was changed. "
                                     "Convert by hand with '" +
                                     cli + " -f " + conf.string() + " migrate-to-yml -o " + yml.string() +
                                     "', then rename " + conf.string() + " to " + backup.string());
            }
            return reportFailure(yml.string() + ": " + std::strerror(error));
        }
        ::unlink(temp.c_str());

        // The YAML is active from here on: a backup that cannot be made leaves the original where it is, which the
        // next run treats as an ignored leftover.
        std::string original = conf.string() + " left in place";
        if (::link(conf.c_str(), backup.c_str()) == 0)
        {
            if (::unlink(conf.c_str()) == 0)
            {
                original = "original kept as " + backup.string();
            }
            else
            {
                warn(conf.string() + ": cannot remove it after the backup: " + std::strerror(errno));
            }
        }
        else if (errno == EEXIST)
        {
            warn(backup.string() + " already exists: " + conf.string() + " was left in place.");
        }
        else
        {
            warn(backup.string() + ": " + std::strerror(errno) + ": " + conf.string() + " was left in place.");
        }
        if (const int dirFd = ::open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC); dirFd >= 0)
        {
            if (::fsync(dirFd) != 0)
            {
                warn(dir.string() + ": fsync: " + std::strerror(errno));
            }
            ::close(dirFd);
        }
        std::printf("%s converted to %s; %s.\n", conf.c_str(), yml.c_str(), original.c_str());
        return 0;
    }

    /// migrate-to-yml: the YAML on standard output, in a new file (-o), or only the exit status (--check). No
    /// message prints a secret: errors name pointers, and only the certificate, key and port rules quote the path
    /// or port they are about.
    int migrate(const std::filesystem::path& filePath,
                const manager_config::LoadOptions& options,
                const std::optional<std::string>& output,
                bool check)
    {
        std::error_code ec;
        if (output && std::filesystem::exists(std::filesystem::symlink_status(*output, ec)))
        {
            return reportFailure(*output + ": the output file already exists");
        }

        auto converted = manager_config::convertFileToYaml(filePath, options);
        if (const auto* errors = std::get_if<std::vector<manager_config::Error>>(&converted))
        {
            for (const auto& error : *errors)
            {
                reportInvalid(error);
            }
            return EXIT_INVALID;
        }
        const auto& yaml = std::get<std::string>(converted);

        if (check)
        {
            return 0;
        }
        if (!output)
        {
            if (std::fwrite(yaml.data(), 1, yaml.size(), stdout) != yaml.size() || std::fflush(stdout) != 0)
            {
                return reportFailure(std::string {"cannot write the standard output: "} + std::strerror(errno));
            }
            return 0;
        }
        struct stat source {};
        if (::stat(filePath.c_str(), &source) != 0)
        {
            return reportFailure(filePath.string() + ": " + std::strerror(errno));
        }
        if (auto failure = writeNewFile(*output, yaml, source))
        {
            return reportFailure(*failure);
        }
        return 0;
    }

    /// Bytes read from a file given to `locate`: the YAML reader refuses anything larger.
    constexpr std::size_t LOCATE_MAX_BYTES = 1024 * 1024 + 1;

    /// locate: where each value named by `pointers` sits in the file, as a JSON array (byte offsets and the 1-based
    /// line and column of its start), so a caller can replace exactly those bytes. Never prints a value.
    int locate(const std::filesystem::path& filePath, const std::vector<std::string>& pointers)
    {
        std::ifstream in(filePath, std::ios::binary);
        if (!in)
        {
            return reportInvalid({"", "configuration file cannot be read: " + filePath.string()});
        }
        std::string text(LOCATE_MAX_BYTES, '\0');
        in.read(text.data(), static_cast<std::streamsize>(text.size()));
        text.resize(static_cast<std::size_t>(in.gcount()));

        const auto located = manager_config::yamlValueRanges(text, pointers);
        if (const auto* error = std::get_if<manager_config::Error>(&located))
        {
            return reportInvalid(*error);
        }
        rapidjson::StringBuffer buffer;
        rapidjson::Writer<rapidjson::StringBuffer> writer(buffer);
        writer.StartArray();
        for (const auto& range : std::get<std::vector<manager_config::ValueRange>>(located))
        {
            writer.StartObject();
            writer.Key("pointer");
            writer.String(range.pointer.c_str(), static_cast<rapidjson::SizeType>(range.pointer.size()));
            writer.Key("begin");
            writer.Uint64(range.begin);
            writer.Key("end");
            writer.Uint64(range.end);
            writer.Key("line");
            writer.Uint64(range.beginLine);
            writer.Key("column");
            writer.Uint64(range.beginColumn);
            writer.EndObject();
        }
        writer.EndArray();
        std::printf("%s\n", buffer.GetString());
        return 0;
    }

    int run(int argc, char** argv)
    {
        std::string file;
        std::string home;
        std::optional<std::string> output;
        bool skipFileChecks = false;
        bool check = false;
        bool replaceMode = false;
        std::vector<std::string> positional;

        for (int i = 1; i < argc; ++i)
        {
            const std::string_view arg = argv[i];
            if (arg == "-h" || arg == "--help")
            {
                usage(stdout);
                return 0;
            }
            if (arg == "-V" || arg == "--version")
            {
                std::printf("wazuh-manager-conf %s\n", WAZUH_MANAGER_CONF_VERSION);
                return 0;
            }
            if (arg == "--skip-file-checks")
            {
                skipFileChecks = true;
            }
            else if (arg == "--check")
            {
                check = true;
            }
            else if (arg == "--replace")
            {
                replaceMode = true;
            }
            else if (arg == "-f" || arg == "-H" || arg == "-o")
            {
                if (i + 1 >= argc)
                {
                    return usageError(std::string(arg) + " needs an argument");
                }
                const char* value = argv[++i];
                if (arg == "-o")
                {
                    output = value;
                }
                else
                {
                    (arg == "-f" ? file : home) = value;
                }
            }
            else if (arg.size() > 1 && arg[0] == '-')
            {
                return usageError("unknown option '" + std::string(arg) + "'");
            }
            else
            {
                positional.emplace_back(arg);
            }
        }

        if (positional.empty())
        {
            return usageError("missing command");
        }
        const std::string& command = positional[0];
        std::string key;
        if (command == "get")
        {
            if (positional.size() != 2)
            {
                return usageError("'get' takes exactly one key (e.g. cluster.node_type)");
            }
            key = positional[1];
        }
        else if (command == "locate")
        {
            if (positional.size() < 2)
            {
                return usageError("'locate' takes one or more JSON pointers (e.g. /cluster/key)");
            }
            // A dotted key (the 'get' syntax) matches nothing and would answer [] as an absent value does, which
            // to a caller masking secrets reads as "nothing to mask". The empty pointer names the whole document,
            // never a value.
            for (std::size_t i = 1; i < positional.size(); ++i)
            {
                if (positional[i].empty() || positional[i].front() != '/')
                {
                    return usageError("'locate' takes JSON pointers, which start with '/' (e.g. /cluster/key, not "
                                      "cluster.key): '" +
                                      positional[i] + "'");
                }
            }
        }
        else if (command == "validate" || command == "dump" || command == "migrate-to-yml")
        {
            if (positional.size() != 1)
            {
                return usageError("'" + command + "' takes no arguments");
            }
        }
        else
        {
            return usageError("unknown command '" + command + "'");
        }
        if ((output || check || replaceMode) && command != "migrate-to-yml")
        {
            return usageError("-o, --check and --replace apply only to 'migrate-to-yml'");
        }
        if (static_cast<int>(output.has_value()) + static_cast<int>(check) + static_cast<int>(replaceMode) > 1)
        {
            return usageError("-o, --check and --replace cannot be used together");
        }

        const std::filesystem::path homePath = resolveHome(home);
        // The configuration directory is fixed: -H moves the home (relative paths inside the file), never
        // the default file. migrate-to-yml converts the previous version's XML file; every other command reads YAML.
        const std::string_view defaultName =
            command == "migrate-to-yml" ? manager_config::LEGACY_CONFIG_FILE_NAME : manager_config::CONFIG_FILE_NAME;
        const std::filesystem::path filePath =
            file.empty() ? std::filesystem::path(Utils::MANAGER_CONF_DIR) / defaultName : std::filesystem::path(file);
        manager_config::LoadOptions options;
        options.checkFiles = !skipFileChecks;
        options.home = homePath;

        // The upgrade mode decides for itself what a missing file means (nothing to migrate), so it runs before
        // the existence checks of the other commands.
        if (replaceMode)
        {
            return replace(filePath, options);
        }

        std::error_code ec;
        const auto fileStatus = std::filesystem::status(filePath, ec);
        if (!std::filesystem::exists(fileStatus))
        {
            // Only a path that is not there is "not found"; a permission error names itself instead.
            if (ec && ec != std::errc::no_such_file_or_directory && ec != std::errc::not_a_directory)
            {
                return reportInvalid(
                    {"", "configuration file cannot be read: " + filePath.string() + ": " + ec.message()});
            }
            std::fprintf(stderr, NO_CONFIG "\n", filePath.c_str());
            if (const auto hint = manager_config::legacyConfigHint(filePath))
            {
                std::fprintf(stderr, "wazuh-manager-conf: %s.\n", hint->c_str());
            }
            return EXIT_INVALID;
        }
        if (!std::filesystem::is_regular_file(fileStatus))
        {
            return reportInvalid(
                {"", "configuration file cannot be read: " + filePath.string() + ": not a regular file"});
        }

        if (command == "migrate-to-yml")
        {
            return migrate(filePath, options, output, check);
        }

        if (command == "locate")
        {
            return locate(filePath, std::vector<std::string>(positional.begin() + 1, positional.end()));
        }

        if (command == "validate")
        {
            // Every problem of the file at once, one line each, so a file migrated from another version is
            // fixed in one pass instead of one run per leftover option.
            const auto errors = manager_config::validateFileAll(filePath, options);
            for (const auto& error : errors)
            {
                reportInvalid(error);
            }
            if (!errors.empty())
            {
                // The XML file reads as broken YAML or as a lone string: say what it is and how to convert it.
                if (looksLikeXml(filePath))
                {
                    std::error_code ec;
                    const auto self = std::filesystem::read_symlink("/proc/self/exe", ec);
                    std::fprintf(stderr,
                                 "wazuh-manager-conf: %s looks like XML, the previous version's format: convert it "
                                 "with '%s -f %s migrate-to-yml'.\n",
                                 filePath.c_str(),
                                 ec ? "wazuh-manager-conf" : self.c_str(),
                                 filePath.c_str());
                }
                return EXIT_INVALID;
            }
            // One line on standard output, so an operator running it by hand can tell a checked file from a
            // command that did nothing; scripts go by the exit status.
            std::printf("%s: configuration is valid%s.\n",
                        filePath.c_str(),
                        skipFileChecks ? " (referenced files not checked)" : "");
            return 0;
        }

        auto loaded = manager_config::Document::load(filePath, options);
        if (const auto* error = std::get_if<manager_config::Error>(&loaded))
        {
            return reportInvalid(*error);
        }
        const auto& document = std::get<manager_config::Document>(loaded);

        rapidjson::Document json;
        json.Parse(document.documentJson().c_str());
        if (json.HasParseError())
        {
            std::fputs("wazuh-manager-conf: internal error: the effective document is not valid JSON\n", stderr);
            return EXIT_INVALID;
        }

        if (command == "dump")
        {
            std::printf("%s\n", toJson<rapidjson::PrettyWriter<rapidjson::StringBuffer>>(json).c_str());
            return 0;
        }

        const rapidjson::Pointer pointer(toJsonPointer(key).c_str());
        const rapidjson::Value* value = pointer.IsValid() ? pointer.Get(json) : nullptr;
        if (value == nullptr)
        {
            std::fprintf(stderr, "wazuh-manager-conf: '%s' is not set\n", key.c_str());
            return EXIT_NOT_SET;
        }
        printValue(*value);
        return 0;
    }
} // namespace

int main(int argc, char** argv)
{
    try
    {
        return run(argc, argv);
    }
    catch (const std::exception& e)
    {
        std::fprintf(stderr, "wazuh-manager-conf: %s\n", e.what());
        return EXIT_INVALID;
    }
}
