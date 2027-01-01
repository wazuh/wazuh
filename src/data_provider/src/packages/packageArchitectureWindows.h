/*
 * Wazuh SYSINFO
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifndef _PACKAGE_ARCHITECTURE_WINDOWS_H
#define _PACKAGE_ARCHITECTURE_WINDOWS_H

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <mutex>
#include <optional>
#include <string>
#include <vector>
#include "windowsHelper.h"
#include "encodingWindowsHelper.h"
#include "osinfo/sysOsInfoWin.h"
#include "sharedDefs.h"
#include "registryHelper.h"
#include "stringHelper.h"

/*
 * Architecture of the Win32 programs listed under the Uninstall key.
 *
 * The registry view an entry was found in says nothing about the program on Windows ARM64, where the
 * 64-bit view holds native ARM64 and emulated x64 programs together. On those hosts the architecture is
 * taken from the program itself: the platform of its MSI package, then the machine of its main
 * executable. Everything else keeps the value of the registry view.
 */
namespace PackageArchitectureWindows
{
    constexpr WORD PE_MACHINE_I386  {0x014C};
    constexpr WORD PE_MACHINE_ARM   {0x01C4};
    constexpr WORD PE_MACHINE_AMD64 {0x8664};
    constexpr WORD PE_MACHINE_ARM64 {0xAA64};

    // Bytes read from the start of an executable, enough for the DOS and the PE headers.
    constexpr size_t PE_HEADER_READ_SIZE {4096};

    // What the Uninstall key of a program says about its files.
    struct UninstallEntry
    {
        std::string keyName;
        bool windowsInstaller {false};
        std::string displayIcon;
        std::string installLocation;
    };

    // The agent is an x86 process, so the machine it runs on is read from the same value as the OS architecture.
    static bool isArm64Host(const std::string& processorArchitecture)
    {
        return SysOsInfoProviderWindows::machineFromProcessorArchitecture(processorArchitecture) == "arm64";
    }

    // The rule used until now: the registry view where the entry was found.
    static std::string fromRegistryView(const REGSAM access)
    {
        std::string architecture {UNKNOWN_VALUE};

        if (access & KEY_WOW64_32KEY)
        {
            architecture = "i686";
        }
        else if (access & KEY_WOW64_64KEY)
        {
            architecture = "x86_64";
        }

        return architecture;
    }

    // Empty for a machine type the inventory has no value for.
    static std::string fromPeMachine(const WORD machine)
    {
        switch (machine)
        {
            case PE_MACHINE_ARM64:
                return "arm64";

            case PE_MACHINE_AMD64:
                return "x86_64";

            case PE_MACHINE_I386:
                return "i686";

            case PE_MACHINE_ARM:
                return "arm";

            default:
                return {};
        }
    }

    /*
     * @brief Maps the Template summary property of an MSI package, "<platform>;<languages>".
     *
     * @return Empty when the package targets several platforms, none, or one with no value for the inventory.
     */
    static std::string fromMsiTemplate(const std::string& msiTemplate)
    {
        const auto platform {Utils::toLowerCase(Utils::trim(msiTemplate.substr(0, msiTemplate.find(';')), " \t"))};

        if (platform == "arm64")
        {
            return "arm64";
        }

        if (platform == "x64" || platform == "amd64")
        {
            return "x86_64";
        }

        if (platform == "intel")
        {
            return "i686";
        }

        if (platform == "arm")
        {
            return "arm";
        }

        return {};
    }

    // Little-endian unsigned value of the given width at an offset, nothing when it lies beyond the bytes read.
    static std::optional<size_t> readLittleEndian(const std::vector<unsigned char>& bytes, const size_t offset, const size_t width)
    {
        if (offset > bytes.size() || bytes.size() - offset < width)
        {
            return std::nullopt;
        }

        size_t value {0};

        for (size_t i {0}; i < width; ++i)
        {
            value |= static_cast<size_t>(bytes[offset + i]) << (8 * i);
        }

        return value;
    }

    /*
     * @brief Tells whether a PE32 image is a .NET assembly built for AnyCPU.
     *
     * Such an image carries the x86 machine but runs as the architecture of the host, so its header says
     * nothing about the program. It is IL only and requires neither a 32-bit process nor prefers one.
     *
     * @param[in] peOffset Offset of the PE signature.
     *
     * @return True when it is AnyCPU, false when it is native or built for x86, nothing when the headers
     * needed to tell are beyond what was read.
     */
    static std::optional<bool> isAnyCpuAssembly(const std::vector<unsigned char>& bytes, const size_t peOffset)
    {
        constexpr size_t OPTIONAL_HEADER_OFFSET {24};
        constexpr size_t SIZE_OF_OPTIONAL_HEADER_OFFSET {20};
        constexpr size_t NUMBER_OF_SECTIONS_OFFSET {6};
        constexpr size_t PE32_COM_DESCRIPTOR_OFFSET {96 + 14 * 8};
        constexpr size_t SECTION_HEADER_SIZE {40};
        constexpr size_t MAX_SECTIONS {96};
        constexpr size_t CLR_FLAGS_OFFSET {16};
        constexpr size_t PE32_MAGIC {0x10B};
        constexpr size_t COMIMAGE_FLAGS_ILONLY {0x1};
        constexpr size_t COMIMAGE_FLAGS_32BITREQUIRED {0x2};
        constexpr size_t COMIMAGE_FLAGS_32BITPREFERRED {0x20000};

        const auto optionalHeader {peOffset + OPTIONAL_HEADER_OFFSET};
        const auto magic {readLittleEndian(bytes, optionalHeader, 2)};

        if (!magic)
        {
            return std::nullopt;
        }

        if (*magic != PE32_MAGIC)
        {
            return false;
        }

        const auto clrRva {readLittleEndian(bytes, optionalHeader + PE32_COM_DESCRIPTOR_OFFSET, 4)};
        const auto clrSize {readLittleEndian(bytes, optionalHeader + PE32_COM_DESCRIPTOR_OFFSET + 4, 4)};

        if (!clrRva || !clrSize)
        {
            return std::nullopt;
        }

        if (*clrRva == 0 || *clrSize == 0)
        {
            return false;
        }

        const auto sections {readLittleEndian(bytes, peOffset + NUMBER_OF_SECTIONS_OFFSET, 2)};
        const auto optionalHeaderSize {readLittleEndian(bytes, peOffset + SIZE_OF_OPTIONAL_HEADER_OFFSET, 2)};

        if (!sections || !optionalHeaderSize)
        {
            return std::nullopt;
        }

        for (size_t i {0}; i < std::min(*sections, MAX_SECTIONS); ++i)
        {
            const auto section {optionalHeader +* optionalHeaderSize + i * SECTION_HEADER_SIZE};
            const auto virtualSize {readLittleEndian(bytes, section + 8, 4)};
            const auto virtualAddress {readLittleEndian(bytes, section + 12, 4)};
            const auto rawSize {readLittleEndian(bytes, section + 16, 4)};
            const auto rawPointer {readLittleEndian(bytes, section + 20, 4)};

            if (!virtualSize || !virtualAddress || !rawSize || !rawPointer)
            {
                return std::nullopt;
            }

            if (*clrRva >= *virtualAddress && *clrRva - *virtualAddress < std::max(*virtualSize, *rawSize))
            {
                const auto flags {readLittleEndian(bytes, *rawPointer + (*clrRva - *virtualAddress) + CLR_FLAGS_OFFSET, 4)};

                if (!flags)
                {
                    return std::nullopt;
                }

                return (*flags & COMIMAGE_FLAGS_ILONLY) && !(*flags & (COMIMAGE_FLAGS_32BITREQUIRED | COMIMAGE_FLAGS_32BITPREFERRED));
            }
        }

        return std::nullopt;
    }

    /*
     * @brief Machine field of the PE header, read from the first bytes of a file.
     *
     * @return Nothing when they are not a PE image, or when the machine says nothing about the program: an
     * AnyCPU .NET assembly, or one whose CLR header is beyond the bytes read.
     */
    static std::optional<WORD> parsePeMachine(const std::vector<unsigned char>& bytes)
    {
        constexpr size_t DOS_HEADER_SIZE {64};
        constexpr size_t E_LFANEW_OFFSET {0x3C};
        constexpr size_t PE_SIGNATURE_SIZE {4};

        if (bytes.size() < DOS_HEADER_SIZE || bytes[0] != 'M' || bytes[1] != 'Z')
        {
            return std::nullopt;
        }

        const auto peOffset {readLittleEndian(bytes, E_LFANEW_OFFSET, 4)};

        if (!peOffset || *peOffset > bytes.size() || bytes.size() - *peOffset < PE_SIGNATURE_SIZE + sizeof(WORD) ||
                bytes[*peOffset] != 'P' || bytes[*peOffset + 1] != 'E' || bytes[*peOffset + 2] != 0 || bytes[*peOffset + 3] != 0)
        {
            return std::nullopt;
        }

        const auto machine {static_cast<WORD>(*readLittleEndian(bytes, *peOffset + PE_SIGNATURE_SIZE, 2))};

        if (machine == PE_MACHINE_I386)
        {
            const auto anyCpu {isAnyCpuAssembly(bytes, *peOffset)};

            if (!anyCpu || *anyCpu)
            {
                return std::nullopt;
            }
        }

        return machine;
    }

    // The Installer folder holds the icon stubs that Windows Installer extracts for the products it installs.
    static bool isInstallerCachePath(const std::string& path)
    {
        return Utils::toLowerCase(path).find("\\windows\\installer\\") != std::string::npos;
    }

    /*
     * @brief Gets the file of a DisplayIcon value, which is "[\"]path[\"][,index]".
     *
     * @return The path, or empty when the value does not point to an executable.
     */
    static std::string parseDisplayIcon(const std::string& displayIcon)
    {
        auto value {Utils::trim(displayIcon, " \t")};

        if (!value.empty() && value.front() == '"')
        {
            const auto closing {value.find('"', 1)};
            value = value.substr(1, closing == std::string::npos ? std::string::npos : closing - 1);
        }
        else
        {
            const auto comma {value.rfind(',')};

            if (comma != std::string::npos && comma + 1 < value.size() &&
                    std::all_of(value.begin() + comma + 1 + (value[comma + 1] == '-' ? 1 : 0), value.end(),
                                [](const char c)
        {
            return c >= '0' && c <= '9';
        }))
            {
                value.erase(comma);
            }
        }

        value = Utils::trim(value, " \t");
        return Utils::endsWith(Utils::toLowerCase(value), ".exe") ? value : std::string {};
    }

    // Installers, uninstallers and updaters ship in the folder of a program but are not the program.
    static bool isAuxiliaryExecutable(const std::string& path)
    {
        const auto separator {path.find_last_of("\\/")};
        const auto name {Utils::toLowerCase(separator == std::string::npos ? path : path.substr(separator + 1))};

        return Utils::startsWith(name, "unins") || Utils::startsWith(name, "uninst") ||
               Utils::startsWith(name, "setup") || Utils::startsWith(name, "update");
    }

    // Case-insensitive replacement of the first occurrence of a token, or of a prefix when it starts the string.
    static void replaceNoCase(std::string& text, const std::string& token, const std::string& replacement, const bool prefixOnly = false)
    {
        const auto position {Utils::toLowerCase(text).find(Utils::toLowerCase(token))};

        if (position != std::string::npos && (!prefixOnly || position == 0))
        {
            text.replace(position, token.size(), replacement);
        }
    }

    /*
     * @brief Makes a registry path point to the native files when the process is x86 on a 64-bit Windows.
     *
     * ExpandEnvironmentStrings expands %ProgramFiles% to "Program Files (x86)" in such a process, and
     * file system redirection sends System32 to SysWOW64, which holds the x86 copy of every binary.
     *
     * @param[in] path              Path with its environment variables not expanded yet.
     * @param[in] x86Process        True when this process is 32-bit.
     * @param[in] expandEnvironment Expands the environment variables of a path.
     */
    template <typename TExpander>
    static std::string toNativePath(std::string path, const bool x86Process, TExpander&& expandEnvironment)
    {
        if (x86Process)
        {
            replaceNoCase(path, "%ProgramFiles%", "%ProgramW6432%");
            replaceNoCase(path, "%CommonProgramFiles%", "%CommonProgramW6432%");
        }

        path = expandEnvironment(path);

        if (x86Process && path.size() > 2 && path[1] == ':')
        {
            auto tail {path.substr(2)};
            replaceNoCase(tail, "\\Windows\\System32\\", "\\Windows\\Sysnative\\", true);
            path = path.substr(0, 2) + tail;
        }

        return path;
    }

    static bool isProductCode(const std::string& name)
    {
        constexpr size_t PRODUCT_CODE_SIZE {38};

        if (name.size() != PRODUCT_CODE_SIZE || name.front() != '{' || name.back() != '}')
        {
            return false;
        }

        for (size_t i {1}; i + 1 < name.size(); ++i)
        {
            const auto dash {i == 9 || i == 14 || i == 19 || i == 24};

            if (dash ? name[i] != '-' : !std::isxdigit(static_cast<unsigned char>(name[i])))
            {
                return false;
            }
        }

        return true;
    }

    /*
     * Reads the Template summary property of the cached package of an MSI product. msi.dll is loaded the first
     * time it is needed and kept for the life of the process: the agent has no link dependency on it, and
     * loading it once spares a load and an unload for every product of every scan. It is never freed because
     * this code can run in a DLL, where releasing a library during process teardown is not safe.
     */
    class MsiPlatformReader
    {
        public:
            /*
             * @return The Template property, or empty when the product has no cached package or it cannot be read.
             */
            static std::string read(const std::string& productCode)
            {
                const auto& api {Api::instance()};

                if (!api.valid())
                {
                    return {};
                }

                std::wstring packagePath(MAX_PATH, L'\0');
                DWORD size {static_cast<DWORD>(packagePath.size())};

                if (api.getProductInfo(Utils::EncodingWindowsHelper::stringToWStringUTF8(productCode).c_str(), L"LocalPackage", packagePath.data(), &size) != ERROR_SUCCESS)
                {
                    return {};
                }

                packagePath.resize(size);

                // The cached package is read like any other file: only from a local fixed drive.
                if (!Utils::isLocalFixedPath(Utils::EncodingWindowsHelper::wstringToStringUTF8(packagePath)))
                {
                    return {};
                }

                // Zero updates: the package is opened read-only.
                SummaryHandle summary {api.closeHandle};

                if (api.getSummaryInfo(0, packagePath.c_str(), 0, &summary.handle) != ERROR_SUCCESS)
                {
                    return {};
                }

                UINT type {0};
                INT integer {0};
                FILETIME time {};
                std::wstring value(MAX_PATH, L'\0');
                DWORD valueSize {static_cast<DWORD>(value.size())};

                if (api.getProperty(summary.handle, PID_TEMPLATE, &type, &integer, &time, value.data(), &valueSize) != ERROR_SUCCESS || type != VT_LPSTR)
                {
                    return {};
                }

                value.resize(valueSize);
                return Utils::EncodingWindowsHelper::wstringToStringUTF8(value);
            }

        private:
            using GetProductInfoFn = UINT (WINAPI*)(LPCWSTR, LPCWSTR, LPWSTR, LPDWORD);
            using GetSummaryInfoFn = UINT (WINAPI*)(unsigned long, LPCWSTR, UINT, unsigned long*);
            using SummaryInfoGetPropertyFn = UINT (WINAPI*)(unsigned long, UINT, PUINT, LPINT, FILETIME*, LPWSTR, LPDWORD);
            using CloseHandleFn = UINT (WINAPI*)(unsigned long);

            static constexpr UINT PID_TEMPLATE {7};
            static constexpr UINT VT_LPSTR {30};

            // Closes the summary information handle on every way out.
            struct SummaryHandle
            {
                explicit SummaryHandle(const CloseHandleFn close)
                    : closeHandle {close}
                {
                }
                SummaryHandle(const SummaryHandle&) = delete;
                SummaryHandle& operator=(const SummaryHandle&) = delete;

                ~SummaryHandle()
                {
                    if (handle)
                    {
                        closeHandle(handle);
                    }
                }

                unsigned long handle {0};
                CloseHandleFn closeHandle;
            };

            struct Api
            {
                    static const Api& instance()
                    {
                        static const Api api;
                        return api;
                    }

                    bool valid() const
                    {
                        return getProductInfo && getSummaryInfo && getProperty && closeHandle;
                    }

                    GetProductInfoFn getProductInfo {nullptr};
                    GetSummaryInfoFn getSummaryInfo {nullptr};
                    SummaryInfoGetPropertyFn getProperty {nullptr};
                    CloseHandleFn closeHandle {nullptr};

                private:
                    Api()
                    {
                        if (const auto msi {LoadLibraryExW(L"msi.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32)})
                        {
                            getProductInfo = reinterpret_cast<GetProductInfoFn>(reinterpret_cast<void*>(GetProcAddress(msi, "MsiGetProductInfoW")));
                            getSummaryInfo = reinterpret_cast<GetSummaryInfoFn>(reinterpret_cast<void*>(GetProcAddress(msi, "MsiGetSummaryInformationW")));
                            getProperty = reinterpret_cast<SummaryInfoGetPropertyFn>(reinterpret_cast<void*>(GetProcAddress(msi, "MsiSummaryInfoGetPropertyW")));
                            closeHandle = reinterpret_cast<CloseHandleFn>(reinterpret_cast<void*>(GetProcAddress(msi, "MsiCloseHandle")));
                        }
                    }
            };
    };

    /*
     * The machine of a PE image, reading its headers only.
     *
     * A file that is itself a reparse point (a symbolic link, a cloud placeholder) is not followed: the paths
     * come from keys that a standard user can write, and the agent must not be made to open a remote or a
     * recalled file. Only the file itself is checked: a folder above it that is a symbolic link or a junction is
     * still followed, so a link to a remote share in a parent folder is not stopped here.
     */
    struct PeMachineReader
    {
        static std::optional<WORD> read(const std::string& path)
        {
            const auto file {CreateFileW(Utils::EncodingWindowsHelper::stringToWStringUTF8(path).c_str(), GENERIC_READ,
                                         FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
                                         FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr)};

            if (file == INVALID_HANDLE_VALUE)
            {
                return std::nullopt;
            }

            std::optional<WORD> machine;
            std::vector<unsigned char> bytes(PE_HEADER_READ_SIZE);
            BY_HANDLE_FILE_INFORMATION information {};
            DWORD read {0};

            if (GetFileType(file) == FILE_TYPE_DISK && GetFileInformationByHandle(file, &information) &&
                    !(information.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) &&
                    ReadFile(file, bytes.data(), static_cast<DWORD>(bytes.size()), &read, nullptr))
            {
                bytes.resize(read);
                machine = parsePeMachine(bytes);
            }

            CloseHandle(file);
            return machine;
        }
    };

    // Everything the resolution needs from the machine, so that tests can stand in for it.
    struct Probes
    {
        static std::string msiPlatform(const std::string& productCode)
        {
            return MsiPlatformReader::read(productCode);
        }

        static std::optional<WORD> peMachine(const std::string& path)
        {
            return PeMachineReader::read(path);
        }

        // The largest .exe of the top level of a folder that is not an installer, uninstaller or updater.
        static std::string mainExecutable(const std::string& directory)
        {
            std::string largest;
            ULONGLONG largestSize {0};
            WIN32_FIND_DATAW data {};
            auto folder {Utils::EncodingWindowsHelper::stringToWStringUTF8(directory)};

            if (!folder.empty() && folder.back() != L'\\' && folder.back() != L'/')
            {
                folder += L'\\';
            }

            const auto find {FindFirstFileExW((folder + L"*.exe").c_str(), FindExInfoBasic, &data, FindExSearchNameMatch, nullptr, 0)};

            if (find == INVALID_HANDLE_VALUE)
            {
                return largest;
            }

            do
            {
                const auto name {Utils::EncodingWindowsHelper::wstringToStringUTF8(data.cFileName)};
                const auto size {(static_cast<ULONGLONG>(data.nFileSizeHigh) << 32) | data.nFileSizeLow};

                if (!(data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) && !isAuxiliaryExecutable(name) && (largest.empty() || size > largestSize))
                {
                    largest = Utils::EncodingWindowsHelper::wstringToStringUTF8(folder) + name;
                    largestSize = size;
                }
            }
            while (FindNextFileW(find, &data));

            FindClose(find);
            return largest;
        }

        // Expanded as UTF-16: the paths are UTF-8, which the ANSI version would read with the code page of the host.
        static std::string expandEnvironment(const std::string& path)
        {
            const auto wide {Utils::EncodingWindowsHelper::stringToWStringUTF8(path)};
            std::wstring expanded(wide.size() + MAX_PATH, L'\0');
            const auto size {ExpandEnvironmentStringsW(wide.c_str(), expanded.data(), static_cast<DWORD>(expanded.size()))};

            if (size == 0 || size > expanded.size())
            {
                return path;
            }

            expanded.resize(size - 1);
            return Utils::EncodingWindowsHelper::wstringToStringUTF8(expanded);
        }

        // The host does not change while the agent runs, so it is read until it succeeds and then kept.
        static bool arm64Host()
        {
            static std::mutex mutex;
            static std::optional<bool> cached;
            const std::lock_guard<std::mutex> lock {mutex};

            if (!cached)
            {
                try
                {
                    Utils::Registry environment {HKEY_LOCAL_MACHINE, R"(System\CurrentControlSet\Control\Session Manager\Environment)"};
                    cached = isArm64Host(environment.string("PROCESSOR_ARCHITECTURE"));
                }
                catch (...)
                {
                    return false;
                }
            }

            return *cached;
        }

        static bool x86Process()
        {
            return sizeof(void*) == 4;
        }

        static bool isLocalFixedPath(const std::string& path)
        {
            return Utils::isLocalFixedPath(path);
        }
    };

    /*
     * @brief Resolves the architecture of the program of an Uninstall entry from the program itself.
     *
     * @return Empty when it cannot be established, so the caller falls back to the registry view.
     */
    template <typename TProbes = Probes>
    static std::string fromProgram(const UninstallEntry& entry)
    {
        try
        {
            if (entry.windowsInstaller && isProductCode(entry.keyName))
            {
                const auto fromMsi {fromMsiTemplate(TProbes::msiPlatform(entry.keyName))};

                if (!fromMsi.empty())
                {
                    return fromMsi;
                }
            }

            std::vector<std::string> executables;

            if (const auto icon {parseDisplayIcon(entry.displayIcon)}; !icon.empty() && !isAuxiliaryExecutable(icon))
            {
                // An icon stub that Windows Installer extracts says nothing about the product.
                if (const auto native {toNativePath(icon, TProbes::x86Process(), &TProbes::expandEnvironment)}; !isInstallerCachePath(native))
                {
                    executables.push_back(native);
                }
            }

            const auto location {toNativePath(Utils::trim(entry.installLocation, " \t\""), TProbes::x86Process(), &TProbes::expandEnvironment)};

            if (!location.empty() && TProbes::isLocalFixedPath(location))
            {
                executables.push_back(TProbes::mainExecutable(location));
            }

            for (const auto& executable : executables)
            {
                if (executable.empty() || !TProbes::isLocalFixedPath(executable))
                {
                    continue;
                }

                if (const auto machine {TProbes::peMachine(executable)}; machine.has_value())
                {
                    const auto fromPe {fromPeMachine(*machine)};

                    if (!fromPe.empty())
                    {
                        return fromPe;
                    }
                }
            }
        }
        catch (...)
        {
        }

        return {};
    }

    /*
     * @brief Architecture of the program of an Uninstall entry.
     *
     * @param[in] arm64Host True when the host is Windows ARM64: the only one where the registry view is not enough.
     * @param[in] access    Registry view the entry was read from, zero for the user hives.
     * @param[in] entry     What the Uninstall key says about the program.
     */
    template <typename TProbes = Probes>
    static std::string architecture(const bool arm64Host, const REGSAM access, const UninstallEntry& entry)
    {
        if (arm64Host)
        {
            const auto fromFiles {fromProgram<TProbes>(entry)};

            if (!fromFiles.empty())
            {
                return fromFiles;
            }
        }

        return fromRegistryView(access);
    }

    /*
     * @brief Architecture of the program of an Uninstall key.
     *
     * What the key says about the program's files is read only on a Windows ARM64 host.
     *
     * @param[in] registry Uninstall key of the program.
     * @param[in] keyName  Name of the key, the product code for an MSI product.
     * @param[in] location InstallLocation of the program, UNKNOWN_VALUE when the key has none.
     * @param[in] access   Registry view the key was read from, zero for the user hives.
     */
    template <typename TRegistry, typename TProbes = Probes>
    static std::string entryArchitecture(const TRegistry& registry, const std::string& keyName, const std::string& location, const REGSAM access)
    {
        UninstallEntry entry {keyName, false, {}, location == UNKNOWN_VALUE ? std::string {} : location};
        const auto arm64Host {TProbes::arm64Host()};

        if (arm64Host)
        {
            try
            {
                DWORD windowsInstaller {0};
                registry.string("DisplayIcon", entry.displayIcon);
                registry.dword("WindowsInstaller", windowsInstaller);
                entry.windowsInstaller = windowsInstaller == 1;
            }
            catch (...)
            {
            }
        }

        return architecture<TProbes>(arm64Host, access, entry);
    }
}

#endif // _PACKAGE_ARCHITECTURE_WINDOWS_H
