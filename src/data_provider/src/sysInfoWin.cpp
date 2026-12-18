/*
 * Wazuh SysInfo
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include <ws2tcpip.h>
#include <psapi.h>
#include <tlhelp32.h>
#include <winternl.h>
#include <ntstatus.h>
#include <iphlpapi.h>
#include <shellapi.h>
#include <algorithm>
#include <limits>
#include <versionhelpers.h>
#include <memory>
#include <mutex>
#include <type_traits>
#include <vector>
#include <list>
#include <set>
#include <system_error>
#include <winternl.h>
#include <ntstatus.h>
#include <netioapi.h>
#include "sysinfoapi.h"
#include "sysInfo.hpp"
#include "cmdHelper.h"
#include "stringHelper.h"
#include "registryHelper.h"
#include "defs.h"
#include "sharedDefs.h"
#include "timeHelper.h"
#include "osinfo/sysOsInfoWin.h"
#include "processes/processArgs.h"
#include "windowsHelper.h"
#include "encodingWindowsHelper.h"
#include "network/networkWindowsWrapper.h"
#include "network/networkFamilyDataAFactory.h"
#include "ports/portWindowsWrapper.h"
#include "ports/portImpl.h"
#include "packages/packagesWindowsParserHelper.h"
#include "packages/packagesWindows.h"
#include "packages/appxWindowsWrapper.h"
#include "packages/offlineRegistryWindows.h"
#include "packages/packagesPYPI.hpp"
#include "packages/packagesNPM.hpp"
#include "packages/modernPackageDataRetriever.hpp"
#include "utilsWrapperWin.hpp"
#include "groups_windows.hpp"
#include "user_groups_windows.hpp"
#include "logged_in_users_win.hpp"
#include "users_windows.hpp"
#include "services_windows.hpp"
#include "chrome.hpp"
#include "firefox.hpp"
#include "ie_explorer.hpp"


constexpr auto CENTRAL_PROCESSOR_REGISTRY {"HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0"};
const std::string UNINSTALL_REGISTRY{"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall"};
const std::string PROFILE_LIST_REGISTRY{"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList"};
// The profile service loads NTUSER.MAN, the user hive of a mandatory profile, in preference to NTUSER.DAT.
const std::vector<std::wstring> USER_HIVE_FILES{L"\\NTUSER.MAN", L"\\NTUSER.DAT"};
const std::wstring USER_CLASSES_HIVE_FILE{L"\\AppData\\Local\\Microsoft\\Windows\\UsrClass.dat"};
const std::string USER_CLASSES_HIVE_SUFFIX{"_Classes"};


static const std::map<std::string, DWORD> gs_firmwareTableProviderSignature
{
    {"ACPI", 0x41435049},
    {"FIRM", 0x4649524D},
    {"RSMB", 0x52534D42}
};

static constexpr auto ProcessCommandLineInformation = static_cast<PROCESSINFOCLASS>(60);

class SysInfoProcess final
{
    public:
        explicit SysInfoProcess(const HANDLE processHandle)
            : m_hProcess{ processHandle },
              m_creationTime{},
              m_kernelModeTime{},
              m_userModeTime{},
              m_timesValid{ false }
        {
            setProcessTimes();
        }

        ~SysInfoProcess() = default;

        std::string cmd()
        {
            std::string ret;
            const auto spReadBuff { std::make_unique<char[]>(OS_MAXSTR) };

            // Get full Windows kernel path for the process
            if (spReadBuff && GetProcessImageFileName(m_hProcess, spReadBuff.get(), OS_MAXSTR))
            {
                // Convert Windows kernel path to a valid Win32 filepath
                // E.g.: "\Device\HarddiskVolume1\Windows\system32\notepad.exe" -> "C:\Windows\system32\notepad.exe"
                ntPath2Win32Path(spReadBuff.get(), ret);
            }

            // else: Unable to retrieve executable path from current process.
            return ret;
        }

        std::wstring cmdLineW()
        {
            std::wstring ret;
            ULONG size = 0;

            auto status = NtQueryInformationProcess(
                              m_hProcess, ProcessCommandLineInformation, nullptr, 0, &size);

            if (STATUS_INFO_LENGTH_MISMATCH != status && STATUS_BUFFER_OVERFLOW != status
                    && STATUS_BUFFER_TOO_SMALL != status)
            {
                return ret;
            }

            auto buffer = std::make_unique<BYTE[]>(size);
            status = NtQueryInformationProcess(
                         m_hProcess, ProcessCommandLineInformation, buffer.get(), size, &size);

            if (NT_SUCCESS(status))
            {
                const auto* unicodeStr = reinterpret_cast<UNICODE_STRING*>(buffer.get());

                if (unicodeStr->Buffer && unicodeStr->Length > 0)
                {
                    ret.assign(unicodeStr->Buffer, unicodeStr->Length / sizeof(WCHAR));
                }
            }

            return ret;
        }

        ULONGLONG creationTime() const
        {
            //convert Win32 Epoch(1 January 1601 00:00:00) to Unix Epoch(1 January 1970 00:00:00)
            return m_creationTime.QuadPart - WINDOWS_UNIX_EPOCH_DIFF_SECONDS;
        }

        ULONGLONG kernelModeTime() const
        {
            return m_kernelModeTime.QuadPart;
        }

        ULONGLONG userModeTime() const
        {
            return m_userModeTime.QuadPart;
        }

        // creationTime(), kernelModeTime() and userModeTime() are meaningless unless this returns
        // true: a zero creation time underflows into a plausible-looking 2009-04-22 timestamp.
        bool timesValid() const
        {
            return m_timesValid;
        }

    private:
        using SystemDrivesMap  = std::map<std::string, std::string>;

        void setProcessTimes()
        {
            constexpr auto TO_SECONDS_VALUE { 10000000ULL };
            FILETIME lpCreationTime{};
            FILETIME lpExitTime{};
            FILETIME lpKernelTime{};
            FILETIME lpUserTime{};

            if (GetProcessTimes(m_hProcess, &lpCreationTime, &lpExitTime, &lpKernelTime, &lpUserTime))
            {
                // Copy the kernel mode filetime high and low parts and convert it to seconds
                m_kernelModeTime.LowPart = lpKernelTime.dwLowDateTime;
                m_kernelModeTime.HighPart = lpKernelTime.dwHighDateTime;
                m_kernelModeTime.QuadPart /= TO_SECONDS_VALUE;

                // Copy the user mode filetime high and low parts and convert it to seconds
                m_userModeTime.LowPart = lpUserTime.dwLowDateTime;
                m_userModeTime.HighPart = lpUserTime.dwHighDateTime;
                m_userModeTime.QuadPart /= TO_SECONDS_VALUE;

                // Copy the creation filetime high and low parts and convert it to seconds
                m_creationTime.LowPart = lpCreationTime.dwLowDateTime;
                m_creationTime.HighPart = lpCreationTime.dwHighDateTime;
                m_creationTime.QuadPart /= TO_SECONDS_VALUE;

                m_timesValid = true;
            }
        }

        static SystemDrivesMap getNtWin32DrivesMap()
        {
            SystemDrivesMap ret;

            // Get the total amount of available logical drives
            // The input size must not include the NULL terminator
            auto spLogicalDrives { std::make_unique<char[]>(OS_MAXSTR) };
            auto res { GetLogicalDriveStrings(OS_MAXSTR - 1, spLogicalDrives.get()) };

            if (res <= 0 || res > OS_MAXSTR)
            {
                throw std::system_error
                {
                    static_cast<int>(GetLastError()),
                    std::system_category(),
                    "Unable to parse logical drive strings."
                };
            }

            const auto logicalDrives { Utils::splitNullTerminatedStrings(spLogicalDrives.get()) };

            for (const auto& logicalDrive : logicalDrives)
            {
                const auto normalizedName { logicalDrive.back() == L'\\' ? logicalDrive.substr(0, logicalDrive.length() - 1) : logicalDrive };
                const auto spDosDevice { std::make_unique<char[]>(OS_MAXSTR) };
                res = QueryDosDevice(normalizedName.c_str(), spDosDevice.get(), OS_MAXSTR);

                if (res)
                {
                    // Make the NT Path <-> DOS Path mapping
                    ret[spDosDevice.get()] = logicalDrive;
                }
            }

            // At least one logical drive couldn't be mapped, trying another use of QueryDosDevice
            if (logicalDrives.size() != ret.size())
            {
                const auto spPhysicalDevices { std::make_unique<char[]>(OS_MAXSTR) };

                if (QueryDosDevice(nullptr, spPhysicalDevices.get(), OS_MAXSTR))
                {
                    const auto tokens = Utils::splitNullTerminatedStrings(spPhysicalDevices.get());
                    const auto spDosDevice { std::make_unique<char[]>(OS_MAXSTR) };

                    for (const auto& token : tokens)
                    {

                        // Checking if token is found in logicalDrives to avoid a large map with unnecessary volumes.
                        // logicalDrives contains a slash at the end but the result of QueryDosDevice doesn't.
                        auto startsWithLambda = [&](const auto & logicalDrive)
                        {
                            return Utils::startsWith(logicalDrive, token);
                        };

                        if (std::find_if(logicalDrives.begin(),
                                         logicalDrives.end(),
                                         startsWithLambda) == logicalDrives.end())
                        {
                            continue;
                        }

                        res = QueryDosDevice(token.c_str(), spDosDevice.get(), OS_SIZE_32768);

                        if (res && ret.find(spDosDevice.get()) == ret.end())
                        {
                            ret[spDosDevice.get()] = token + '\\';

                            if (logicalDrives.size() == ret.size())
                            {
                                break;
                            }
                        }
                    }
                }
            }

            return ret;
        }

        bool fillOutput(const SystemDrivesMap& drivesMap, const std::string& ntPath, std::string& outbuf)
        {
            const auto it
            {
                std::find_if(drivesMap.begin(), drivesMap.end(),
                             [&ntPath](const auto & key) -> bool
                {
                    return Utils::startsWith(ntPath, key.first);
                })
            };

            const bool ret { it != drivesMap.end() };

            if (ret)
            {
                outbuf = it->second + ntPath.substr(it->first.size() + 1);
            }

            return ret;
        }

        void ntPath2Win32Path(const std::string& ntPath, std::string& outbuf)
        {
            static SystemDrivesMap s_drivesMap { getNtWin32DrivesMap() };

            if (!fillOutput(s_drivesMap, ntPath, outbuf))
            {
                s_drivesMap = getNtWin32DrivesMap();

                if (!fillOutput(s_drivesMap, ntPath, outbuf))
                {
                    // If after re-fill the drives map DOS drive is not found, NTPath path will
                    // be returned.
                    outbuf = ntPath;
                }
            }
        }

        HANDLE          m_hProcess;
        ULARGE_INTEGER  m_creationTime;
        ULARGE_INTEGER  m_kernelModeTime;
        ULARGE_INTEGER  m_userModeTime;
        bool            m_timesValid;
};


static nlohmann::json getProcessHandleFields(const PROCESSENTRY32& processEntry)
{
    // An empty object, never a null: this is what buildProcessRecord() overlays, and it is
    // returned as is whenever no handle can be opened.
    auto jsHandleFields = nlohmann::json::object();
    const auto pId { processEntry.th32ProcessID };

    // PROCESS_QUERY_LIMITED_INFORMATION covers every call made on the handle below, and
    // Windows grants it on processes that refuse PROCESS_QUERY_INFORMATION, such as csrss.exe.
    const auto processHandle { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pId) };

    if (processHandle)
    {
        SysInfoProcess process(processHandle);

        if (process.timesValid())
        {
            jsHandleFields["stime"]        = process.kernelModeTime();
            jsHandleFields["utime"]        = process.userModeTime();
            jsHandleFields["start"]        = Utils::rawTimestampToISO8601(static_cast<uint32_t>(process.creationTime()));
        }

        if (isSystemProcess(pId))
        {
            jsHandleFields["command_line"]    = "none";
            jsHandleFields["args"]  = "";
            jsHandleFields["args_count"]  = 0;
        }
        else
        {
            const auto fullCmdLineW = process.cmdLineW();
            const auto parsed = parseProcessCommandLine(fullCmdLineW);

            if (!parsed.cmd.empty())
            {
                jsHandleFields["command_line"]   = parsed.cmd;
                jsHandleFields["args"] = ProcessArgs::encode(parsed.args);
                jsHandleFields["args_count"] = parsed.args.size();
            }
            else
            {
                jsHandleFields["command_line"]   = Utils::EncodingWindowsHelper::stringAnsiToStringUTF8(process.cmd());
                jsHandleFields["args"] = "";
                jsHandleFields["args_count"]  = 0;
            }
        }

        CloseHandle(processHandle);
    }

    return jsHandleFields;
}


template <typename TRegistry = Utils::Registry>
static void getPackagesFromReg(const HKEY key, const std::string& subKey, std::function<void(nlohmann::json&)> returnCallback, const REGSAM access = 0)
{
    try
    {
        const auto callback
        {
            [&](const std::string & package)
            {
                std::string value;
                nlohmann::json packageJson;
                TRegistry packageReg{key, subKey + "\\" + package, access | KEY_READ};

                std::string name;
                std::string version;
                std::string vendor;
                std::string install_time;
                std::string location;
                std::string architecture;

                if (packageReg.string("DisplayName", value))
                {
                    name = value;
                }

                if (packageReg.string("DisplayVersion", value))
                {
                    version = value;
                }

                if (packageReg.string("Publisher", value))
                {
                    vendor = value;
                }

                std::string installDate;

                if (packageReg.string("InstallDate", value))
                {
                    installDate = value;
                }

                install_time = PackageWindowsHelper::getInstallTime(installDate, packageReg.keyModificationDate());

                if (packageReg.string("InstallLocation", value))
                {
                    location = value;
                }
                else
                {
                    location = UNKNOWN_VALUE;
                }

                if (!name.empty())
                {
                    if (access & KEY_WOW64_32KEY)
                    {
                        architecture = "i686";
                    }
                    else if (access & KEY_WOW64_64KEY)
                    {
                        architecture = "x86_64";
                    }
                    else
                    {
                        architecture = UNKNOWN_VALUE;
                    }

                    // EstimatedSize is a REG_DWORD in KiB, converted to bytes to match the
                    // convention already used for Debian packages. Not every installer
                    // publishes it, and the field keeps carrying 0 when none is published.
                    DWORD estimatedSizeKb { 0 };
                    const auto hasSize { packageReg.dword("EstimatedSize", estimatedSizeKb) };

                    packageJson["name"]         = std::move(name);
                    packageJson["description"]  = UNKNOWN_VALUE;
                    packageJson["version_"]     = version.empty() ? UNKNOWN_VALUE : std::move(version);
                    packageJson["category"]     = UNKNOWN_VALUE;
                    packageJson["priority"]     = UNKNOWN_VALUE;
                    packageJson["size"]         = hasSize ? PackageWindowsHelper::estimatedSizeToBytes(estimatedSizeKb) : 0;
                    packageJson["vendor"]       = vendor.empty() ? UNKNOWN_VALUE : std::move(vendor);
                    packageJson["source"]       = UNKNOWN_VALUE;
                    packageJson["installed"]    = install_time.empty() ? UNKNOWN_VALUE : std::move(install_time);
                    packageJson["path"]         = location.empty() ? UNKNOWN_VALUE : std::move(location);
                    packageJson["architecture"] = std::move(architecture);
                    packageJson["type"]         = "win";

                    returnCallback(packageJson);
                }
            }
        };
        TRegistry root{key, subKey, access | KEY_ENUMERATE_SUB_KEYS | KEY_READ};
        root.enumerate(callback);
    }
    catch (...)
    {
    }
}

static std::string joinRegistryPath(const std::string& root, const std::string& subKey)
{
    return root.empty() ? subKey : root + "\\" + subKey;
}

/*
 * @param[in] classesRoot Path of the user classes root under key, empty if key is the classes root itself.
 * @param[in] sizeCache   Sizes already measured during this scan, by package root folder.
 */
template <typename TRegistry = Utils::Registry>
static void getStorePackages(const HKEY key, const std::string& classesRoot, std::function<void(nlohmann::json&)> returnCallback,
                             AppxSizeCache& sizeCache)
{
    std::set<std::string> cacheReg;

    try
    {
        for (const auto& registry : TRegistry{key, joinRegistryPath(classesRoot, CACHE_NAME_REGISTRY), KEY_READ | KEY_ENUMERATE_SUB_KEYS}.enumerate())
        {
            cacheReg.insert(registry);
        }

        const auto callback
        {
            [&](const std::string & nameApp)
            {
                nlohmann::json jsPackage;

                WindowsPackageImpl package {std::make_shared<TAppxWindowsWrapper<TRegistry>>(key, classesRoot, nameApp, cacheReg, &sizeCache)};
                package.buildPackageData(jsPackage);

                if (!jsPackage.at("name").get_ref<const std::string&>().empty())
                {
                    // Only return valid content packages
                    returnCallback(jsPackage);
                }
            }
        };

        TRegistry root(key, joinRegistryPath(classesRoot, APPLICATION_STORE_REGISTRY), KEY_READ | KEY_ENUMERATE_SUB_KEYS);
        root.enumerate(callback);
    }
    catch (...)
    {
    }
}

static std::string getSerialNumber()
{
    std::string ret;

    static auto pfnGetSystemFirmwareTable{Utils::getSystemFirmwareTableFunctionAddress()};

    if (pfnGetSystemFirmwareTable)
    {
        const auto size {pfnGetSystemFirmwareTable(gs_firmwareTableProviderSignature.at("RSMB"), 0, nullptr, 0)};

        if (size)
        {
            const auto spBuff{std::make_unique<unsigned char[]>(size)};

            if (spBuff)
            {
                // Get raw SMBIOS firmware table
                if (pfnGetSystemFirmwareTable(gs_firmwareTableProviderSignature.at("RSMB"), 0, spBuff.get(), size) == size)
                {
                    PRawSMBIOSData smbios{reinterpret_cast<PRawSMBIOSData>(spBuff.get())};
                    // Parse SMBIOS structures
                    ret = Utils::getSerialNumberFromSmbios(smbios->SMBIOSTableData, smbios->Length);
                }
            }
        }
    }

    return ret;
}

static std::string getCpuName()
{
    Utils::Registry reg(HKEY_LOCAL_MACHINE, CENTRAL_PROCESSOR_REGISTRY);
    return reg.string("ProcessorNameString");
}

static int getCpuMHz()
{
    Utils::Registry reg(HKEY_LOCAL_MACHINE, CENTRAL_PROCESSOR_REGISTRY);
    return reg.dword("~MHz");
}

static int getCpuCores()
{
    SYSTEM_INFO siSysInfo{};
    GetSystemInfo(&siSysInfo);
    return siSysInfo.dwNumberOfProcessors;
}

static void getMemory(nlohmann::json& info)
{
    MEMORYSTATUSEX statex;
    statex.dwLength = sizeof(statex);

    if (GlobalMemoryStatusEx(&statex))
    {
        info["memory_total"] = statex.ullTotalPhys;
        info["memory_free"] = statex.ullAvailPhys;
        info["memory_used"] = statex.ullTotalPhys - statex.ullAvailPhys;
    }
    else
    {
        throw std::system_error
        {
            static_cast<int>(GetLastError()),
            std::system_category(),
            "Error calling GlobalMemoryStatusEx"
        };
    }
}

nlohmann::json SysInfo::getHardware() const
{
    nlohmann::json hardware;
    hardware["serial_number"] = getSerialNumber();
    hardware["cpu_name"] = getCpuName();
    hardware["cpu_cores"] = getCpuCores();
    hardware["cpu_speed"] = double(getCpuMHz());
    getMemory(hardware);
    return hardware;
}

static void fillProcessesData(std::function<void(PROCESSENTRY32)> func)
{
    PROCESSENTRY32 processEntry{};
    processEntry.dwSize = sizeof(PROCESSENTRY32);
    const auto processesSnapshot { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };

    if (INVALID_HANDLE_VALUE == processesSnapshot)
    {
        throw std::system_error
        {
            static_cast<int>(GetLastError()),
            std::system_category(),
            "Unable to create process snapshot."
        };
    }

    // Closes the snapshot on every exit path, including func() throwing.
    const std::unique_ptr<void, decltype(&CloseHandle)> snapshotGuard { processesSnapshot, CloseHandle };

    if (!Process32First(processesSnapshot, &processEntry))
    {
        throw std::system_error
        {
            static_cast<int>(GetLastError()),
            std::system_category(),
            "Unable to retrieve process information from the snapshot."
        };
    }

    do
    {
        func(processEntry);
    }
    while (Process32Next(processesSnapshot, &processEntry));
}

nlohmann::json SysInfo::getProcessesInfo() const
{
    nlohmann::json jsProcessesList{};

    getProcessesInfo([&jsProcessesList](nlohmann::json & data)
    {
        jsProcessesList.push_back(data);
    });

    return jsProcessesList;
}

nlohmann::json SysInfo::getPackages() const
{
    nlohmann::json ret;
    getPackages([&ret](nlohmann::json & data)
    {
        ret.push_back(data);
    });
    return ret;
}

nlohmann::json SysInfo::getOsInfo() const
{
    nlohmann::json ret;
    const auto spOsInfoProvider
    {
        std::make_shared<SysOsInfoProviderWindows>()
    };
    SysOsInfo::setOsInfo(spOsInfoProvider, ret);
    // ECS-compliant os.type field (values: linux, macos, unix, windows)
    ret["os_type"] = "windows";
    return ret;
}

nlohmann::json SysInfo::getNetworks() const
{
    nlohmann::json networks {};
    std::unique_ptr<IP_ADAPTER_INFO, Utils::IPAddressSmartDeleter> adapterInfo;
    std::unique_ptr<IP_ADAPTER_ADDRESSES, Utils::IPAddressSmartDeleter> adaptersAddresses;
    Utils::NetworkWindowsHelper::getAdapters(adaptersAddresses);

    auto rawAdapterAddresses { adaptersAddresses.get() };

    while (rawAdapterAddresses)
    {
        nlohmann::json netInterfaceInfo {};

        if ((IF_TYPE_SOFTWARE_LOOPBACK != rawAdapterAddresses->IfType) ||
                (0 != rawAdapterAddresses->IfIndex || 0 != rawAdapterAddresses->Ipv6IfIndex))
        {
            // Ignore either loopback and invalid IPv4/IPv6 indexes interfaces

            auto unicastAddress { rawAdapterAddresses->FirstUnicastAddress };

            while (unicastAddress)
            {
                const auto lpSockAddr { unicastAddress->Address.lpSockaddr };

                if (lpSockAddr)
                {
                    const auto unicastAddressFamily { lpSockAddr->sa_family };

                    if (AF_INET == unicastAddressFamily)
                    {
                        // IPv4 data
                        FactoryNetworkFamilyCreator<OSPlatformType::WINDOWS>::create(std::make_shared<NetworkWindowsInterface>(Utils::NetworkWindowsHelper::IPV4, rawAdapterAddresses, unicastAddress,
                                                                                                                               adapterInfo.get()))->buildNetworkData(netInterfaceInfo);
                    }
                    else if (AF_INET6 == unicastAddressFamily)
                    {
                        // IPv6 data
                        FactoryNetworkFamilyCreator<OSPlatformType::WINDOWS>::create(std::make_shared<NetworkWindowsInterface>(Utils::NetworkWindowsHelper::IPV6, rawAdapterAddresses, unicastAddress,
                                                                                                                               adapterInfo.get()))->buildNetworkData(netInterfaceInfo);
                    }
                }

                unicastAddress = unicastAddress->Next;
            }

            // Common data
            FactoryNetworkFamilyCreator<OSPlatformType::WINDOWS>::create(std::make_shared<NetworkWindowsInterface>(Utils::NetworkWindowsHelper::COMMON_DATA, rawAdapterAddresses, unicastAddress,
                                                                                                                   adapterInfo.get()))->buildNetworkData(netInterfaceInfo);

            networks["iface"].push_back(netInterfaceInfo);
        }

        rawAdapterAddresses = rawAdapterAddresses->Next;
    }

    return networks;
}

template <class T, typename TableClass>
void getTablePorts(TableClass ownerId, int32_t tcpipVersion, std::unique_ptr<T []>& tableList, std::function<DWORD(T*, DWORD*, bool, int32_t, TableClass)> GetTable)
{
    TableClass classId { ownerId };
    DWORD size { 0 };

    if (ERROR_INSUFFICIENT_BUFFER == GetTable(nullptr, &size, true, tcpipVersion, classId))
    {
        tableList = std::make_unique<T []>(size);

        if (tableList)
        {
            if (NO_ERROR != GetTable(tableList.get(), &size, true, tcpipVersion, classId))
            {
                throw std::runtime_error("Error when get table information");
            }
        }
    }
}

template<typename T>
void expandPortData(T data, const std::map<pid_t, std::string>& processDataList, nlohmann::json& result)
{
    if (data)
    {
        for (auto i = 0ul; i < data->dwNumEntries; ++i)
        {
            nlohmann::json port;
            const WindowsPortWrapper wrapper(data->table[i], processDataList);
            PortImpl(wrapper).buildPortData(port);
            result.push_back(std::move(port));
        }
    }
}

nlohmann::json SysInfo::getPorts() const
{
    nlohmann::json ports;
    std::map<pid_t, std::string> processDataList;
    PortTables portTable;

    fillProcessesData([&processDataList](const auto & processEntry)
    {
        processDataList[processEntry.th32ProcessID] = processEntry.szExeFile;
    });

    getTablePorts<MIB_TCPTABLE_OWNER_PID, TCP_TABLE_CLASS>(
        TCP_TABLE_OWNER_PID_ALL,
        AF_INET,
        portTable.tcp,
        [](MIB_TCPTABLE_OWNER_PID * table, DWORD * size, bool order, int32_t tcpipVersion, TCP_TABLE_CLASS tableClass)
    {
        return GetExtendedTcpTable(table, size, order, tcpipVersion, tableClass, 0);
    } );
    expandPortData(portTable.tcp.get(), processDataList, ports);

    getTablePorts<MIB_TCP6TABLE_OWNER_PID, TCP_TABLE_CLASS>(
        TCP_TABLE_OWNER_PID_ALL,
        AF_INET6,
        portTable.tcp6,
        [](MIB_TCP6TABLE_OWNER_PID * table, DWORD * size, bool order, int32_t tcpipVersion, TCP_TABLE_CLASS tableClass)
    {
        return GetExtendedTcpTable(table, size, order, tcpipVersion, tableClass, 0);
    } );
    expandPortData(portTable.tcp6.get(), processDataList, ports);

    getTablePorts<MIB_UDPTABLE_OWNER_PID, UDP_TABLE_CLASS>(
        UDP_TABLE_OWNER_PID,
        AF_INET,
        portTable.udp,
        [](MIB_UDPTABLE_OWNER_PID * table, DWORD * size, bool order, int32_t tcpipVersion, UDP_TABLE_CLASS tableClass)
    {
        return GetExtendedUdpTable(table, size, order, tcpipVersion, tableClass, 0);
    } );
    expandPortData(portTable.udp.get(), processDataList, ports);

    getTablePorts<MIB_UDP6TABLE_OWNER_PID, UDP_TABLE_CLASS>(
        UDP_TABLE_OWNER_PID,
        AF_INET6,
        portTable.udp6,
        [](MIB_UDP6TABLE_OWNER_PID * table, DWORD * size, bool order, int32_t tcpipVersion, UDP_TABLE_CLASS tableClass)
    {
        return GetExtendedUdpTable(table, size, order, tcpipVersion, tableClass, 0);
    } );
    expandPortData(portTable.udp6.get(), processDataList, ports);

    return ports;
}

void SysInfo::getProcessesInfo(std::function<void(nlohmann::json&)> callback) const
{
    fillProcessesData([&callback](const auto & processEntry)
    {
        auto processInfo = buildProcessRecord(processEntry, getProcessHandleFields(processEntry));
        callback(processInfo);
    });
}

void expandFromRegistry(const HKEY key, const std::string& subKey, const std::string& field, std::function<void(const std::string&)> postAction)
{
    std::vector<std::string> installPaths;

    // Get install path from registry
    Utils::expandRegistryPath(key, subKey, installPaths);

    // Get install path from registry expanded keys.
    for (const auto& versionKey : installPaths)
    {
        try
        {
            // Get install path from registry, based on version key.
            const auto dir {Utils::Registry {key, versionKey, KEY_READ | KEY_WOW64_64KEY}.string(field)};

            // Add install path to dirList.
            if (Utils::isLocalFixedPath(dir))
            {
                postAction(dir);
            }
        }
        catch (const std::exception& e)
        {
            // Ignore errors.
        }
    }
}

static void addPythonDirectory(const std::string& pythonDir, std::set<std::string>& pythonDirList)
{
    pythonDirList.insert(pythonDir + R"(Lib\site-packages)");
    pythonDirList.insert(pythonDir + R"(Lib\dist-packages)");
}

/*
 * Microsoft Store Python does not expose its PEP 514 registration under HKEY_USERS
 * (it lives in the MSIX virtualized hive), so its site-packages directory is derived
 * from the package location kept on the AppModel repository.
 */
static void addStorePythonDirectory(const std::string& packageRootFolder, std::set<std::string>& pythonDirList)
{
    /*
     * Only the Python Store packages bundle a site-packages directory. The prefix is
     * anchored to the folder name; PackageRootFolder has no trailing separator, unlike
     * InstallPath.
     */
    if (packageRootFolder.find(std::string(R"(\)") + PYTHON_STORE_PACKAGE_PREFIX) != std::string::npos)
    {
        pythonDirList.insert(packageRootFolder + R"(\Lib\site-packages)");
    }
}

const std::set<std::string> getPythonDirectories()
{
    std::set<std::string> pythonDirList;

    const auto postAction = [&](const std::string & pythonDir)
    {
        addPythonDirectory(pythonDir, pythonDirList);
    };

    const auto storePostAction = [&](const std::string & packageRootFolder)
    {
        addStorePythonDirectory(packageRootFolder, pythonDirList);
    };

    pythonDirList.insert(R"(C:\Users\*\AppData\Roaming\Python\Python*\site-packages)");
    pythonDirList.insert(R"(C:\Users\*\AppData\Local\Packages\PythonSoftwareFoundation.Python.*\LocalCache\local-packages\Python*\site-packages)");

    try
    {
        expandFromRegistry(HKEY_USERS, R"(*\SOFTWARE\Python\PythonCore\*\InstallPath)", "", postAction);
        expandFromRegistry(HKEY_LOCAL_MACHINE, R"(SOFTWARE\Python\PythonCore\*\InstallPath)", "", postAction);
        expandFromRegistry(HKEY_LOCAL_MACHINE, R"(SOFTWARE\WOW6432Node\Python\PythonCore\*\InstallPath)", "", postAction);
        expandFromRegistry(HKEY_USERS,
                           std::string(R"(*\)") + USER_CLASSES_REGISTRY + R"(\)" + APPLICATION_STORE_REGISTRY + R"(\*)",
                           "PackageRootFolder",
                           storePostAction);
    }
    catch (const std::exception&)
    {
        // Ignore errors.
    }

    return pythonDirList;
}

const std::set<std::string> getNodeDirectories()
{
    std::set<std::string> nodeDirList;

    const auto postAction = [&](const std::string & nodeDir)
    {
        nodeDirList.insert(nodeDir);
    };

    try
    {
        expandFromRegistry(HKEY_USERS, R"(*\SOFTWARE\Node.js)", "InstallPath", postAction);
        expandFromRegistry(HKEY_LOCAL_MACHINE, R"(SOFTWARE\Node.js)", "InstallPath", postAction);
        nodeDirList.insert(R"(C:\Users\*\AppData\Roaming\npm)");
        nodeDirList.insert(R"(C:\Users\*)");
    }
    catch (const std::exception&)
    {
        // Ignore errors.
    }

    return nodeDirList;
}

/*
 * Calls postAction with the field of every "<parent>\<subkey><suffix>" key that holds a local fixed
 * path: the expansion of a single wildcard that expandFromRegistry() does, for any registry reader.
 */
template <typename TRegistry>
static void expandSubKeys(const HKEY key,
                          const std::string& parent,
                          const std::string& suffix,
                          const std::string& field,
                          const std::function<void(const std::string&)>& postAction)
{
    try
    {
        for (const auto& subKey : TRegistry {key, parent, KEY_READ | KEY_ENUMERATE_SUB_KEYS}.enumerate())
        {
            if (subKey.find_first_of("*?") != std::string::npos)
            {
                continue;
            }

            try
            {
                const auto dir {TRegistry {key, parent + "\\" + subKey + suffix}.string(field)};

                if (Utils::isLocalFixedPath(dir))
                {
                    postAction(dir);
                }
            }
            catch (...)
            {
            }
        }
    }
    catch (...)
    {
    }
}

// Software found in the hives of a user profile with no session.
struct OfflineProfileData
{
    std::vector<nlohmann::json> packages;
    std::set<std::string> pythonDirs;
    std::set<std::string> nodeDirs;
};

/*
 * @param[in] root Path of the user hive root under key, empty if key is the hive root itself.
 */
template <typename TRegistry>
static void readUserHive(const HKEY key, const std::string& root, OfflineProfileData& data)
{
    getPackagesFromReg<TRegistry>(key, joinRegistryPath(root, UNINSTALL_REGISTRY), [&data](nlohmann::json & package)
    {
        data.packages.push_back(std::move(package));
    });

    expandSubKeys<TRegistry>(key, joinRegistryPath(root, R"(SOFTWARE\Python\PythonCore)"), R"(\InstallPath)", "", [&data](const std::string & pythonDir)
    {
        addPythonDirectory(pythonDir, data.pythonDirs);
    });

    try
    {
        const auto nodeDir {TRegistry {key, joinRegistryPath(root, R"(SOFTWARE\Node.js)")}.string("InstallPath")};

        if (Utils::isLocalFixedPath(nodeDir))
        {
            data.nodeDirs.insert(nodeDir);
        }
    }
    catch (...)
    {
    }
}

/*
 * @param[in] classesRoot Path of the user classes root under key, empty if key is the classes root itself.
 * @param[in] sizeCache   Sizes already measured during this scan, by package root folder.
 */
template <typename TRegistry>
static void readClassesHive(const HKEY key, const std::string& classesRoot, OfflineProfileData& data, AppxSizeCache& sizeCache)
{
    getStorePackages<TRegistry>(key, classesRoot, [&data](nlohmann::json & package)
    {
        data.packages.push_back(std::move(package));
    }, sizeCache);

    expandSubKeys<TRegistry>(key, joinRegistryPath(classesRoot, APPLICATION_STORE_REGISTRY), "", "PackageRootFolder", [&data](const std::string & packageRootFolder)
    {
        addStorePythonDirectory(packageRootFolder, data.pythonDirs);
    });
}

static std::wstring getProfileImagePath(const std::string& sid)
{
    const auto subKey {Utils::EncodingWindowsHelper::stringToWStringAnsi(PROFILE_LIST_REGISTRY + "\\" + sid)};
    HKEY key {nullptr};

    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, subKey.c_str(), 0, KEY_READ | KEY_WOW64_64KEY, &key) != ERROR_SUCCESS)
    {
        return {};
    }

    const std::unique_ptr<std::remove_pointer_t<HKEY>, decltype(&RegCloseKey)> keyGuard {key, &RegCloseKey};
    DWORD size {0};

    // RRF_RT_REG_SZ also accepts REG_EXPAND_SZ values and returns them expanded.
    if (RegGetValueW(key, nullptr, L"ProfileImagePath", RRF_RT_REG_SZ, nullptr, nullptr, &size) != ERROR_SUCCESS || size < sizeof(wchar_t))
    {
        return {};
    }

    std::wstring path(size / sizeof(wchar_t), L'\0');

    if (RegGetValueW(key, nullptr, L"ProfileImagePath", RRF_RT_REG_SZ, nullptr, &path[0], &size) != ERROR_SUCCESS)
    {
        return {};
    }

    path.resize(wcsnlen(path.c_str(), path.size()));
    return path;
}

using HandleGuard = std::unique_ptr<void, decltype(&CloseHandle)>;

// Path of an open file or directory with every junction and symbolic link resolved, or empty on error.
static std::wstring getFinalPath(const HANDLE handle)
{
    std::wstring finalPath(MAX_PATH, L'\0');
    auto size {GetFinalPathNameByHandleW(handle, &finalPath[0], static_cast<DWORD>(finalPath.size()), FILE_NAME_NORMALIZED)};

    // On a short buffer the size returned includes the terminator.
    if (size >= finalPath.size())
    {
        finalPath.resize(size);
        size = GetFinalPathNameByHandleW(handle, &finalPath[0], static_cast<DWORD>(finalPath.size()), FILE_NAME_NORMALIZED);
    }

    if (size == 0 || size >= finalPath.size())
    {
        return {};
    }

    finalPath.resize(size);
    return finalPath;
}

/*
 * Opened without data access and with full sharing, so it never gets in the way of the profile service.
 */
static std::wstring getFinalPath(const std::wstring& path)
{
    const auto handle {CreateFileW(path.c_str(),
                                   FILE_READ_ATTRIBUTES,
                                   FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                   nullptr,
                                   OPEN_EXISTING,
                                   FILE_FLAG_BACKUP_SEMANTICS,
                                   nullptr)};

    if (handle == INVALID_HANDLE_VALUE)
    {
        return {};
    }

    const HandleGuard guard {handle, &CloseHandle};
    return getFinalPath(handle);
}

struct HiveStamp
{
    bool exists {false};
    ULONGLONG lastWriteTime {0};
    ULONGLONG size {0};

    bool operator==(const HiveStamp& other) const
    {
        return exists == other.exists && lastWriteTime == other.lastWriteTime && size == other.size;
    }
};

static HiveStamp getHiveStamp(const std::wstring& file)
{
    HiveStamp stamp;
    WIN32_FILE_ATTRIBUTE_DATA attributes {};

    if (GetFileAttributesExW(file.c_str(), GetFileExInfoStandard, &attributes) && !(attributes.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY))
    {
        stamp.exists = true;
        stamp.lastWriteTime = (static_cast<ULONGLONG>(attributes.ftLastWriteTime.dwHighDateTime) << 32) | attributes.ftLastWriteTime.dwLowDateTime;
        stamp.size = (static_cast<ULONGLONG>(attributes.nFileSizeHigh) << 32) | attributes.nFileSizeLow;
    }

    return stamp;
}

// A hive file is read whole into memory, so larger files are not read.
constexpr ULONGLONG MAX_OFFLINE_HIVE_SIZE {128ULL * 1024 * 1024};

/*
 * Per-user software only changes while the profile is loaded, which rewrites its hive files, so what was
 * read from the hives of a profile with no session is kept until the date or size of a hive file change.
 */
struct OfflineProfileCacheEntry
{
    std::wstring userHiveFile;
    HiveStamp userHive;
    HiveStamp classesHive;
    OfflineProfileData data;
};

struct OfflineProfileCache
{
    std::map<std::string, OfflineProfileCacheEntry> entries;
    std::mutex mutex;
};

/*
 * Never destroyed: sysinfo.dll is loaded with LoadLibrary, and a static destructor run at shutdown could
 * free the cache while the scan thread is still using it.
 */
static OfflineProfileCache& offlineProfileCache()
{
    static const auto cache {new OfflineProfileCache};
    return *cache;
}

// Where the software of a profile was read from, ordered from the most to the least complete.
enum class OfflineProfileSource
{
    Files,
    Registry,
    Failed
};

/*
 * Opens a hive file of a profile with no session. A user can redirect the folders of their own profile,
 * so the final path and the size of the file are checked on an open handle, and offreg reads the file
 * through that same handle. Writes are not shared, so the file cannot change while it is read. The file
 * is held only for the read, as an open hive file also keeps the profile service from loading it.
 *
 * @return ERROR_SUCCESS with the hive set, ERROR_SHARING_VIOLATION if the profile service has the hive
 *         loaded, or another error if the file cannot be read.
 */
static DWORD openProfileHive(const std::wstring& profileFinalPath,
                             const std::wstring& profilePath,
                             const std::wstring& relativePath,
                             std::unique_ptr<OfflineHive>& hive)
{
    const auto path {profilePath + relativePath};
    const auto handle {CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr)};

    if (handle == INVALID_HANDLE_VALUE)
    {
        return GetLastError();
    }

    const HandleGuard guard {handle, &CloseHandle};
    LARGE_INTEGER size {};

    if (!GetFileSizeEx(handle, &size))
    {
        return GetLastError();
    }

    if (static_cast<ULONGLONG>(size.QuadPart) > MAX_OFFLINE_HIVE_SIZE)
    {
        return ERROR_FILE_TOO_LARGE;
    }

    if (_wcsicmp(getFinalPath(handle).c_str(), (profileFinalPath + relativePath).c_str()) != 0)
    {
        return ERROR_ACCESS_DENIED;
    }

    hive = std::make_unique<OfflineHive>(handle);

    // Without OROpenHiveByHandle, the file is read by its path, which the held handle keeps from being redirected.
    if (hive->result() == ERROR_PROC_NOT_FOUND)
    {
        hive = std::make_unique<OfflineHive>(path);
    }

    const auto result {hive->result()};

    if (result != ERROR_SUCCESS)
    {
        hive.reset();
    }

    return result;
}

/*
 * Reads the hive files of a profile with no session. A hive that the profile service loads in the
 * meantime cannot be opened (ERROR_SHARING_VIOLATION) and is read under HKEY_USERS instead.
 */
static OfflineProfileSource readOfflineProfile(const std::string& sid,
                                               const std::wstring& profilePath,
                                               const std::wstring& userHiveFile,
                                               const HiveStamp& classesHive,
                                               const std::set<std::string>& loadedUsers,
                                               AppxSizeCache& sizeCache,
                                               OfflineProfileData& data)
{
    auto source {OfflineProfileSource::Files};
    const auto degrade = [&source](const OfflineProfileSource result)
    {
        source = std::max(source, result);
    };
    const auto profileFinalPath {getFinalPath(profilePath)};

    if (profileFinalPath.empty())
    {
        return OfflineProfileSource::Failed;
    }

    if (!userHiveFile.empty())
    {
        std::unique_ptr<OfflineHive> hive;
        const auto result {openProfileHive(profileFinalPath, profilePath, userHiveFile, hive)};

        if (result == ERROR_SUCCESS)
        {
            readUserHive<OfflineRegistry>(hive->key(), "", data);
        }
        else if (result == ERROR_SHARING_VIOLATION && Utils::Registry::KeyExists("HKEY_USERS", sid))
        {
            degrade(OfflineProfileSource::Registry);
            readUserHive<Utils::Registry>(HKEY_USERS, sid, data);
        }
        else
        {
            degrade(OfflineProfileSource::Failed);
        }
    }

    const auto classesHiveName {sid + USER_CLASSES_HIVE_SUFFIX};

    // A classes hive can stay loaded after the logoff, and then it cannot be opened from its file.
    if (loadedUsers.find(classesHiveName) != loadedUsers.end())
    {
        degrade(OfflineProfileSource::Registry);
        readClassesHive<Utils::Registry>(HKEY_USERS, classesHiveName, data, sizeCache);
    }
    else if (classesHive.exists)
    {
        std::unique_ptr<OfflineHive> hive;
        const auto result {openProfileHive(profileFinalPath, profilePath, USER_CLASSES_HIVE_FILE, hive)};

        if (result == ERROR_SUCCESS)
        {
            readClassesHive<OfflineRegistry>(hive->key(), "", data, sizeCache);
        }
        else if (result == ERROR_SHARING_VIOLATION && Utils::Registry::KeyExists("HKEY_USERS", classesHiveName))
        {
            degrade(OfflineProfileSource::Registry);
            readClassesHive<Utils::Registry>(HKEY_USERS, classesHiveName, data, sizeCache);
        }
        else
        {
            degrade(OfflineProfileSource::Failed);
        }
    }

    return source;
}

/*
 * HKEY_USERS only lists the hives of users with a session, so the software installed per user would
 * come and go with the user logon state. The hives of the remaining user profiles are read from their
 * files, which are neither loaded into the registry nor written.
 */
static std::vector<OfflineProfileData> getOfflineProfiles(const std::set<std::string>& loadedUsers, AppxSizeCache& sizeCache)
{
    std::vector<OfflineProfileData> profiles;
    std::vector<std::string> sids;

    try
    {
        sids = Utils::Registry {HKEY_LOCAL_MACHINE, PROFILE_LIST_REGISTRY, KEY_READ | KEY_ENUMERATE_SUB_KEYS | KEY_WOW64_64KEY}.enumerate();
    }
    catch (...)
    {
    }

    auto& cache {offlineProfileCache()};
    std::lock_guard<std::mutex> lock {cache.mutex};
    std::set<std::string> visited;

    for (const auto& sid : sids)
    {
        if (!OfflineUserProfiles::isOfflineUserProfile(sid, loadedUsers))
        {
            continue;
        }

        const auto profilePath {getProfileImagePath(sid)};

        if (!Utils::isLocalFixedPath(Utils::EncodingWindowsHelper::wstringToStringAnsi(profilePath)))
        {
            continue;
        }

        std::wstring userHiveFile;
        HiveStamp userHive;

        for (const auto& file : USER_HIVE_FILES)
        {
            userHive = getHiveStamp(profilePath + file);

            if (userHive.exists)
            {
                userHiveFile = file;
                break;
            }
        }

        const auto classesHive {getHiveStamp(profilePath + USER_CLASSES_HIVE_FILE)};
        const auto cached {cache.entries.find(sid)};
        visited.insert(sid);

        if (cached != cache.entries.end() && cached->second.userHiveFile == userHiveFile &&
                cached->second.userHive == userHive && cached->second.classesHive == classesHive &&
                loadedUsers.find(sid + USER_CLASSES_HIVE_SUFFIX) == loadedUsers.end())
        {
            profiles.push_back(cached->second.data);
            continue;
        }

        OfflineProfileData data;
        auto source {OfflineProfileSource::Failed};

        try
        {
            source = readOfflineProfile(sid, profilePath, userHiveFile, classesHive, loadedUsers, sizeCache, data);
        }
        catch (...)
        {
        }

        if (source == OfflineProfileSource::Files)
        {
            cache.entries[sid] = OfflineProfileCacheEntry {userHiveFile, userHive, classesHive, data};
        }
        else if (source == OfflineProfileSource::Failed && cached != cache.entries.end())
        {
            // A hive that cannot be read keeps the last result, instead of dropping its packages until it can.
            profiles.push_back(cached->second.data);
            continue;
        }
        else
        {
            cache.entries.erase(sid);
        }

        profiles.push_back(std::move(data));
    }

    // Profiles that were removed, or whose user has a session now.
    for (auto it {cache.entries.begin()}; it != cache.entries.end();)
    {
        it = visited.find(it->first) == visited.end() ? cache.entries.erase(it) : std::next(it);
    }

    return profiles;
}

void SysInfo::getPackages(std::function<void(nlohmann::json&)> callback) const
{
    std::set<std::string> set;

    auto fillList {[&callback, &set](nlohmann::json & data)
    {
        const std::string key {data.at("name").get_ref<const std::string&>() +
                               data.at("version_").get_ref<const std::string&>()};
        const auto result {set.insert(key)};

        if (result.second)
        {
            callback(data);
        }
    }};

    getPackagesFromReg(HKEY_LOCAL_MACHINE, UNINSTALL_REGISTRY, fillList, KEY_WOW64_64KEY);
    getPackagesFromReg(HKEY_LOCAL_MACHINE, UNINSTALL_REGISTRY, fillList, KEY_WOW64_32KEY);

    AppxSizeCache storeSizeCache;
    std::set<std::string> loadedUsers;

    for (const auto& user : Utils::Registry {HKEY_USERS, "", KEY_READ | KEY_ENUMERATE_SUB_KEYS}.enumerate())
    {
        loadedUsers.insert(user);

        // A classes hive is read through <sid>\SOFTWARE\Classes of its user.
        if (Utils::endsWith(user, USER_CLASSES_HIVE_SUFFIX))
        {
            continue;
        }

        getPackagesFromReg(HKEY_USERS, user + "\\" + UNINSTALL_REGISTRY, fillList);
        getStorePackages(HKEY_USERS, user + "\\" + USER_CLASSES_REGISTRY, fillList, storeSizeCache);
    }

    auto pythonDirList {getPythonDirectories()};
    auto nodeDirList {getNodeDirectories()};

    // The profiles are copies of the cached ones, so they are reported after the cache is released.
    for (auto& profile : getOfflineProfiles(loadedUsers, storeSizeCache))
    {
        for (auto& package : profile.packages)
        {
            fillList(package);
        }

        pythonDirList.insert(profile.pythonDirs.begin(), profile.pythonDirs.end());
        nodeDirList.insert(profile.nodeDirs.begin(), profile.nodeDirs.end());
    }

    const std::map<std::string, std::set<std::string>> searchPaths =
    {
        {"PYPI", std::move(pythonDirList)},
        {"NPM", std::move(nodeDirList)}
    };

    ModernFactoryPackagesCreator::getPackages(searchPaths, callback);
}

namespace
{
    /// @brief Per-thread COM initializer for the syscollector hotfixes collector.
    ///
    /// getHotfixes() runs on syscollector's single long-lived scan thread, so COM is
    /// initialized once per thread (issue #37655) instead of on every scan cycle: a
    /// per-cycle CoInitializeEx/CoUninitialize churns the COM/RPC infrastructure (notably
    /// the Windows Update Agent) and leaks ~1 anonymous Event handle per cycle.
    ///
    /// This is deliberately *not* an RAII guard: release() must be called explicitly, on
    /// this thread, before the thread exits -- see SysInfo::releaseThreadResources().
    /// sysinfo.dll is loaded via LoadLibrary rather than linked statically
    /// (src/shared/src/sym_load.c), and thread_local destructors are not reliably
    /// invoked with a valid `this` by the OS/MinGW-emutls at thread exit for a
    /// dynamically-loaded module. Calling CoUninitialize() from ~ThreadComContext() used
    /// to fault with a null `this` inside ntdll's own thread-exit teardown, taking the
    /// whole process down on shutdown once nothing raced past that fault anymore. There
    /// is deliberately no user-declared destructor here, so this type stays trivially
    /// destructible: if release() is ever skipped on some exit path, the worst case is a
    /// leaked COM reference for that thread's remaining lifetime, not a crash.
    class ThreadComContext final
    {
        public:
            ThreadComContext() = default;
            ThreadComContext(const ThreadComContext&) = delete;
            ThreadComContext& operator=(const ThreadComContext&) = delete;

            /// @brief Ensures COM is usable on this thread; retries on transient failure.
            /// @return true when COM can be used for the hotfix queries.
            bool ensureInitialized()
            {
                if (!m_usable)
                {
                    const HRESULT hres = CoInitializeEx(nullptr, COINIT_MULTITHREADED);

                    if (SUCCEEDED(hres))
                    {
                        // We added the reference, so we must balance it in release().
                        m_usable = true;
                        m_ownsInit = true;
                    }
                    else if (hres == RPC_E_CHANGED_MODE)
                    {
                        // COM is already initialized on this thread in another apartment
                        // model; it is still usable, but we did not add a reference, so we
                        // must not call CoUninitialize.
                        m_usable = true;
                    }

                    // Any other failure leaves m_usable false so the next cycle retries.
                }

                return m_usable;
            }

            /// @brief Balances the CoInitializeEx we own, if any. Must be called
            /// explicitly on this same thread before the thread exits. Safe to call
            /// more than once, and safe to skip.
            void release()
            {
                if (m_ownsInit)
                {
                    CoUninitialize();
                    m_ownsInit = false;
                }

                m_usable = false;
            }

        private:
            bool m_usable {false};
            bool m_ownsInit {false};
    };

    // One instance per thread; in practice there is exactly one (syscollector's own
    // long-lived Windows scan thread). Deliberately not `static` inside getHotfixes()
    // any more so releaseThreadResources() can reach the same instance explicitly.
    thread_local ThreadComContext g_hotfixComContext; // NOLINT(cert-err58-cpp)
} // namespace

void SysInfo::releaseThreadResources()
{
    // Explicit, same-thread replacement for ~ThreadComContext() -- call this from the
    // syscollector worker thread before it exits, never rely on automatic thread_local
    // teardown for this object. See the ThreadComContext comment above.
    g_hotfixComContext.release();
}

// Build number and revision (UBR) of the running system, zero when unknown.
static WindowsBuild getRunningWindowsBuild()
{
    WindowsBuild osBuild;

    try
    {
        Utils::Registry currentVersion{HKEY_LOCAL_MACHINE, R"(SOFTWARE\Microsoft\Windows NT\CurrentVersion)", KEY_READ | KEY_WOW64_64KEY};
        std::string build;
        DWORD revision {0};

        if (currentVersion.string("CurrentBuildNumber", build) && currentVersion.dword("UBR", revision))
        {
            osBuild.build = std::stoul(build);
            osBuild.revision = revision;
        }
    }
    catch (...)
    {
        osBuild = {};
    }

    return osBuild;
}

nlohmann::json SysInfo::getHotfixes() const
{
    std::set<std::string> hotfixes;
    std::ostringstream oss;
    ComHelper comHelper;

    // Initialize COM once per thread instead of per scan cycle (issue #37655).
    if (g_hotfixComContext.ensureInitialized())
    {
        try
        {
            // Query hotfixes using WMI
            QueryWMIHotFixes(hotfixes, comHelper);
        }
        catch (...)
        {
            // Ignore the error. The OS does not support WMI API.
        }

        try
        {
            // Query hotfixes using Windows Update API
            QueryWUHotFixes(hotfixes, comHelper, getRunningWindowsBuild());
        }
        catch (...)
        {
            // Ignore the error. The OS does not support WUA API.
        }
    }

    PackageWindowsHelper::addRegistryHotfixes(HKEY_LOCAL_MACHINE, {}, IsWindows8OrGreater(), hotfixes);

    nlohmann::json ret;

    for (auto& hotfix : hotfixes)
    {
        if (!hotfix.empty())
        {
            nlohmann::json hotfixValue;
            hotfixValue["hotfix_name"] = std::move(hotfix);
            ret.push_back(std::move(hotfixValue));
        }
    }

    return ret;
}

nlohmann::json SysInfo::getGroups() const
{
    nlohmann::json result;
    GroupsProvider groupsProvider;
    UserGroupsProvider userGroupsProvider;

    auto collectedGroups = groupsProvider.collect({});

    for (auto& group : collectedGroups)
    {
        nlohmann::json groupItem {};

        groupItem["group_id"] = group["gid"];
        groupItem["group_name"] = (group.contains("groupname") && !group["groupname"].get<std::string>().empty()) ? group["groupname"] : UNKNOWN_VALUE;
        groupItem["group_description"] = group["comment"];
        groupItem["group_id_signed"] = group["gid_signed"];
        groupItem["group_uuid"] = group["group_sid"];
        groupItem["group_is_hidden"] = 0;

        std::set<std::uint32_t> gids {static_cast<std::uint32_t>(group["gid"].get<int>())};
        auto collectedUsersGroups = userGroupsProvider.getUserNamesByGid(gids);

        if (collectedUsersGroups.empty())
        {
            groupItem["group_users"] = UNKNOWN_VALUE;
        }
        else
        {
            groupItem["group_users"] = Utils::join(collectedUsersGroups.get<std::vector<std::string>>(), arraySeparator);
        }

        result.push_back(std::move(groupItem));

    }

    return result;
}

nlohmann::json SysInfo::getUsers() const
{
    nlohmann::json result;

    UsersProvider usersProvider;
    auto collectedUsers = usersProvider.collect();

    LoggedInUsersProvider loggedInUserProvider;
    auto collectedLoggedInUser = loggedInUserProvider.collect();

    UserGroupsProvider userGroupsProvider;

    for (auto& user : collectedUsers)
    {
        nlohmann::json userItem {};

        std::string username = (user.contains("username") && !user["username"].get<std::string>().empty()) ? user["username"] : UNKNOWN_VALUE;

        userItem["user_id"] = user["uid"];
        userItem["user_full_name"] = user["full_name"];
        userItem["user_home"] = user["directory"];
        userItem["user_name"] = username;
        userItem["user_shell"] = user["shell"];
        userItem["user_uid_signed"] = user["uid_signed"];

        // UINT32_MAX means the primary group id could not be read; the ECS layer turns the -1 into null.
        const bool groupIdKnown = user["gid"].get<std::uint64_t>() != std::numeric_limits<std::uint32_t>::max();
        userItem["user_group_id_signed"] = groupIdKnown ? user["gid_signed"] : nlohmann::json(NOT_COLLECTED_VALUE);
        userItem["user_group_id"] = groupIdKnown ? user["gid"] : nlohmann::json(NOT_COLLECTED_VALUE);

        std::set<std::uint32_t> uid {static_cast<std::uint32_t>(user["uid"].get<int>())};
        auto collectedUsersGroups = userGroupsProvider.getGroupNamesByUid(uid);

        if (collectedUsersGroups.empty())
        {
            userItem["user_groups"] = UNKNOWN_VALUE;
        }
        else
        {
            userItem["user_groups"] = Utils::join(collectedUsersGroups.get<std::vector<std::string>>(), arraySeparator);
        }

        // Only in windows
        userItem["user_type"] = user["type"];

        // Macos or windows
        userItem["user_uuid"] = user["uuid"];

        // Windows does not collect these; the INTEGER columns reject a text placeholder.
        userItem["user_is_remote"] = NOT_COLLECTED_VALUE;
        userItem["user_is_hidden"] = NOT_COLLECTED_VALUE;

        // Only Macos
        userItem["user_created"] = UNKNOWN_VALUE;
        userItem["user_auth_failed_count"] = NOT_COLLECTED_VALUE;
        userItem["user_auth_failed_timestamp"] = UNKNOWN_VALUE;

        auto matched = false;
        auto lastLogin = 0;

        userItem["host_ip"] = UNKNOWN_VALUE;

        //TODO: Avoid this iteration, move logic to LoggedInUsersProvider
        for (auto& item : collectedLoggedInUser)
        {
            // tty,host,time and pid can take more than one value due to different logins.
            if (item["user"] == username)
            {
                matched = true;
                userItem["login_status"] = 1;

                auto newDate = item["time"].get<int32_t>();

                if (newDate > lastLogin)
                {
                    lastLogin = newDate;
                    userItem["user_last_login"] = Utils::rawTimestampToISO8601(static_cast<uint32_t>(newDate));
                    userItem["login_tty"] = item["tty"].get<std::string>();
                    userItem["login_type"] = item["type"].get<std::string>();
                    userItem["process_pid"] = item["pid"].get<int32_t>();
                }

                const auto& hostStr = item["host"].get_ref<const std::string&>();

                if (!hostStr.empty())
                {
                    // Validate IP address before assigning to host_ip field
                    static auto pfnInetPton { Utils::getInetPtonFunctionAddress() };

                    bool isValidIp = false;

                    if (pfnInetPton)
                    {
                        struct in_addr ipv4;
                        struct in6_addr ipv6;
                        isValidIp = (pfnInetPton(AF_INET, hostStr.c_str(), &ipv4) == 1) ||
                                    (pfnInetPton(AF_INET6, hostStr.c_str(), &ipv6) == 1);
                    }

                    // Only assign if valid IP, otherwise keep UNKNOWN_VALUE
                    if (isValidIp)
                    {
                        userItem["host_ip"] = userItem["host_ip"].get<std::string>() == UNKNOWN_VALUE
                                              ? hostStr
                                              : (userItem["host_ip"].get<std::string>() + arraySeparator + hostStr);
                    }
                }
            }
        }

        if (!matched)
        {
            userItem["login_status"] = 0;
            userItem["login_tty"] = UNKNOWN_VALUE;
            userItem["login_type"] = UNKNOWN_VALUE;
            userItem["process_pid"] = NOT_COLLECTED_VALUE;
            userItem["user_last_login"] = UNKNOWN_VALUE;
        }

        userItem["user_password_expiration_date"] = UNKNOWN_VALUE;
        userItem["user_password_hash_algorithm"] = UNKNOWN_VALUE;
        userItem["user_password_inactive_days"] = NOT_COLLECTED_VALUE;
        userItem["user_password_last_change"] = user["password_last_change"];
        userItem["user_password_max_days_between_changes"] = NOT_COLLECTED_VALUE;
        userItem["user_password_min_days_between_changes"] = NOT_COLLECTED_VALUE;

        // null: account state unreadable (e.g. SYSTEM, domain accounts)
        if (user["account_disabled"].is_boolean())
        {
            userItem["user_password_status"] = user["account_disabled"].get<bool>() ? "locked" : "active";
        }
        else
        {
            userItem["user_password_status"] = UNKNOWN_VALUE;
        }

        userItem["user_password_warning_days_before_expiration"] = NOT_COLLECTED_VALUE;

        result.push_back(std::move(userItem));
    }

    return result;
}

nlohmann::json SysInfo::getServices() const
{
    nlohmann::json result = nlohmann::json::array();

    ServicesProvider servicesProvider;
    auto collectedServices = servicesProvider.collect();

    for (auto& svc : collectedServices)
    {
        nlohmann::json serviceItem{};

        serviceItem["service_id"]                            = (svc.contains("name") && !svc["name"].get<std::string>().empty()) ? svc["name"] : UNKNOWN_VALUE;
        serviceItem["service_name"]                          = svc.value("display_name", UNKNOWN_VALUE);
        serviceItem["service_description"]                   = svc.value("description",  UNKNOWN_VALUE);
        serviceItem["service_type"]                          = svc.value("service_type", UNKNOWN_VALUE);
        serviceItem["service_state"]                         = svc.value("status",       UNKNOWN_VALUE);
        serviceItem["service_sub_state"]                     = UNKNOWN_VALUE;
        serviceItem["service_enabled"]                       = UNKNOWN_VALUE;
        serviceItem["service_start_type"]                    = svc.value("start_type",   UNKNOWN_VALUE);
        serviceItem["service_restart"]                       = UNKNOWN_VALUE;
        serviceItem["service_frequency"]                     = 0;
        serviceItem["service_starts_on_mount"]               = 0;
        serviceItem["service_starts_on_path_modified"]       = UNKNOWN_VALUE;
        serviceItem["service_starts_on_not_empty_directory"] = UNKNOWN_VALUE;
        serviceItem["service_inetd_compatibility"]           = 0;
        serviceItem["process_pid"]                           = svc.value("pid", 0);
        serviceItem["process_executable"]                    = svc.value("path",         UNKNOWN_VALUE);
        serviceItem["process_args"]                          = UNKNOWN_VALUE;
        serviceItem["process_user_name"]                     = svc.value("user_account", UNKNOWN_VALUE);
        serviceItem["process_group_name"]                    = UNKNOWN_VALUE;
        serviceItem["process_working_directory"]             = UNKNOWN_VALUE;
        serviceItem["process_root_directory"]                = UNKNOWN_VALUE;
        serviceItem["file_path"]                             = UNKNOWN_VALUE;
        serviceItem["service_address"]                       = svc.value("module_path",  UNKNOWN_VALUE);
        serviceItem["log_file_path"]                         = UNKNOWN_VALUE;
        serviceItem["error_log_file_path"]                   = UNKNOWN_VALUE;
        serviceItem["service_exit_code"]                     = svc.value("service_exit_code", 0);
        serviceItem["service_win32_exit_code"]               = svc.value("win32_exit_code", 0);
        serviceItem["service_following"]                     = UNKNOWN_VALUE;
        serviceItem["service_object_path"]                   = UNKNOWN_VALUE;
        serviceItem["service_target_ephemeral_id"]           = 0;
        serviceItem["service_target_type"]                   = UNKNOWN_VALUE;
        serviceItem["service_target_address"]                = UNKNOWN_VALUE;

        result.push_back(std::move(serviceItem));
    }

    return result;
}

nlohmann::json SysInfo::getBrowserExtensions() const
{
    nlohmann::json result = nlohmann::json::array();

    try
    {
        // Collect Chrome extensions
        chrome::ChromeExtensionsProvider chromeProvider;
        auto collectedChromeExtensions = chromeProvider.collect();

        for (auto& ext : collectedChromeExtensions)
        {
            nlohmann::json extensionItem{};

            // Convert string fields to int
            auto stringToInt = [&ext](const std::string & fieldName) -> int
            {
                if (ext.contains(fieldName))
                {
                    try
                    {
                        auto valueStr = ext[fieldName].get<std::string>();
                        return valueStr.empty() ? 0 : std::stoi(valueStr);
                    }
                    catch (const std::exception&)
                    {
                        return 0;
                    }
                }

                return 0;
            };

            extensionItem["browser_name"]              = (ext.contains("browser_type") && !ext["browser_type"].get<std::string>().empty()) ? ext["browser_type"] : UNKNOWN_VALUE;
            extensionItem["user_id"]                   = (ext.contains("uid") && !ext["uid"].get<std::string>().empty()) ? ext["uid"] : UNKNOWN_VALUE;
            extensionItem["package_name"]              = (ext.contains("name") && !ext["name"].get<std::string>().empty()) ? ext["name"] : UNKNOWN_VALUE;
            extensionItem["package_id"]                = ext.value("identifier",          UNKNOWN_VALUE);
            extensionItem["package_version_"]           = (ext.contains("version") && !ext["version"].get<std::string>().empty()) ? ext["version"] : UNKNOWN_VALUE;
            extensionItem["package_description"]       = ext.value("description",         UNKNOWN_VALUE);
            extensionItem["package_vendor"]            = ext.value("author",              UNKNOWN_VALUE);
            extensionItem["package_build_version"]     = UNKNOWN_VALUE;
            extensionItem["package_path"]              = ext.value("path",                UNKNOWN_VALUE);
            extensionItem["browser_profile_name"]      = (ext.contains("profile") && !ext["profile"].get<std::string>().empty()) ? ext["profile"] : UNKNOWN_VALUE;
            extensionItem["browser_profile_path"]      = (ext.contains("profile_path") && !ext["profile_path"].get<std::string>().empty()) ? ext["profile_path"] : UNKNOWN_VALUE;
            extensionItem["package_reference"]         = ext.value("update_url",          UNKNOWN_VALUE);
            extensionItem["package_permissions"]       = ext.value("permissions",         UNKNOWN_VALUE);
            extensionItem["package_type"]              = UNKNOWN_VALUE;
            extensionItem["package_enabled"]            = (ext.value("state", std::string("1")) == "1") ? 1 : 0;
            extensionItem["package_visible"]           = 0;
            extensionItem["package_autoupdate"]        = 0;
            extensionItem["package_persistent"]        = stringToInt("persistent");
            extensionItem["package_from_webstore"]     = stringToInt("from_webstore");
            extensionItem["browser_profile_referenced"] = stringToInt("referenced");
            extensionItem["package_installed"]         = ext.value("install_timestamp",  UNKNOWN_VALUE);
            extensionItem["file_hash_sha256"]          = ext.value("manifest_hash",      UNKNOWN_VALUE);

            result.push_back(std::move(extensionItem));
        }
    }
    catch (const std::exception&)
    {
        // Keep collecting the remaining browsers
    }

    try
    {
        // Collect Firefox extensions
        FirefoxAddonsProvider firefoxProvider;
        auto collectedFirefoxExtensions = firefoxProvider.collect();

        for (auto& ext : collectedFirefoxExtensions)
        {
            nlohmann::json extensionItem{};

            extensionItem["browser_name"]              = "firefox";
            extensionItem["user_id"]                   = (ext.contains("uid") && !ext["uid"].get<std::string>().empty()) ? ext["uid"] : UNKNOWN_VALUE;
            extensionItem["package_name"]              = (ext.contains("name") && !ext["name"].get<std::string>().empty()) ? ext["name"] : UNKNOWN_VALUE;
            extensionItem["package_id"]                = ext.value("identifier",          UNKNOWN_VALUE);
            extensionItem["package_version_"]           = (ext.contains("version") && !ext["version"].get<std::string>().empty()) ? ext["version"] : UNKNOWN_VALUE;
            extensionItem["package_description"]       = ext.value("description",         UNKNOWN_VALUE);
            extensionItem["package_vendor"]            = ext.value("creator",             UNKNOWN_VALUE);
            extensionItem["package_build_version"]     = UNKNOWN_VALUE;
            extensionItem["package_path"]              = ext.value("path",                UNKNOWN_VALUE);
            extensionItem["browser_profile_name"]      = UNKNOWN_VALUE;
            extensionItem["browser_profile_path"]      = UNKNOWN_VALUE;
            extensionItem["package_reference"]         = ext.value("source_url",          UNKNOWN_VALUE);
            extensionItem["package_permissions"]       = UNKNOWN_VALUE;
            extensionItem["package_type"]              = ext.value("type",                UNKNOWN_VALUE);
            extensionItem["package_enabled"]           = ext["disabled"].get<bool>() ? 0 : 1;
            extensionItem["package_visible"]            = ext["visible"].get<bool>() ? 1 : 0;
            extensionItem["package_autoupdate"]        = (ext.contains("autoupdate") && ext["autoupdate"].get<bool>()) ? 1 : 0;
            extensionItem["package_persistent"]        = 0;
            extensionItem["package_from_webstore"]     = 0;
            extensionItem["browser_profile_referenced"] = 0;
            extensionItem["package_installed"]         = UNKNOWN_VALUE;
            extensionItem["file_hash_sha256"]          = UNKNOWN_VALUE;

            result.push_back(std::move(extensionItem));
        }
    }
    catch (const std::exception&)
    {
        // Keep collecting the remaining browsers
    }

    try
    {
        // Collect Internet Explorer extensions
        IEExtensionsProvider ieProvider;
        auto collectedIEExtensions = ieProvider.collect();

        for (auto& ext : collectedIEExtensions)
        {
            nlohmann::json extensionItem{};

            extensionItem["browser_name"]              = "ie";
            extensionItem["user_id"]                   = UNKNOWN_VALUE;
            extensionItem["package_name"]              = (ext.contains("name") && !ext["name"].get<std::string>().empty()) ? ext["name"] : UNKNOWN_VALUE;
            extensionItem["package_id"]                = UNKNOWN_VALUE;
            extensionItem["package_version_"]           = (ext.contains("version") && !ext["version"].get<std::string>().empty()) ? ext["version"] : UNKNOWN_VALUE;
            extensionItem["package_description"]       = UNKNOWN_VALUE;
            extensionItem["package_vendor"]            = UNKNOWN_VALUE;
            extensionItem["package_build_version"]     = UNKNOWN_VALUE;
            extensionItem["package_path"]              = ext.value("path",                UNKNOWN_VALUE);
            extensionItem["browser_profile_name"]      = UNKNOWN_VALUE;
            extensionItem["browser_profile_path"]      = (ext.contains("registry_path") && !ext["registry_path"].get<std::string>().empty()) ? ext["registry_path"] : UNKNOWN_VALUE;
            extensionItem["package_reference"]         = ext.value("registry_path",      UNKNOWN_VALUE);
            extensionItem["package_permissions"]       = UNKNOWN_VALUE;
            extensionItem["package_type"]              = UNKNOWN_VALUE;
            extensionItem["package_enabled"]           = 1;
            extensionItem["package_visible"]           = 0;
            extensionItem["package_autoupdate"]        = 0;
            extensionItem["package_persistent"]        = 0;
            extensionItem["package_from_webstore"]     = 0;
            extensionItem["browser_profile_referenced"] = 0;
            extensionItem["package_installed"]         = UNKNOWN_VALUE;
            extensionItem["file_hash_sha256"]          = UNKNOWN_VALUE;

            result.push_back(std::move(extensionItem));
        }
    }
    catch (const std::exception& e)
    {
        // Log error but don't fail completely
    }

    return result;
}
