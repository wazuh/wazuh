/*
 * Wazuh shared modules utils
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms of either the GNU General Public License, version 2, or
 * the GNU Affero General Public License, version 3 or (at your option) any
 * later version, both as published by the Free Software Foundation.
 *
 * SPDX-License-Identifier: GPL-2.0-only OR AGPL-3.0-or-later
 */

#ifdef WIN32

#ifndef _NETWORK_WINDOWS_HELPER_H
#define _NETWORK_WINDOWS_HELPER_H

#include <map>
#include <memory>
#include <vector>
#include <array>
#include <cctype>
#include <system_error>
#include <winsock2.h>
#include <windows.h>
#include <algorithm>
#include <cstddef>
#include <time.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include <versionhelpers.h>
#include "mem_op.h"
#include "stringHelper.h"
#include "encodingWindowsHelper.h"
#include "timeHelper.h"

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-function"
#pragma GCC diagnostic ignored "-Wreturn-type"
#pragma GCC diagnostic ignored "-Wcast-function-type"

constexpr auto WORKING_ADAPTERS_INFO_BUFFER_SIZE
{
    15000
};
constexpr auto MAX_ADAPTERS_INFO_TRIES
{
    3
};

constexpr auto WINDOWS_UNIX_EPOCH_DIFF_SECONDS
{
    11644473600ULL
};

constexpr BYTE SYSTEM_INFORMATION_TYPE
{
    1
};

constexpr BYTE BASEBOARD_INFORMATION_TYPE
{
    2
};

typedef struct RawSMBIOSData
{
    BYTE    Used20CallingMethod;
    BYTE    SMBIOSMajorVersion;
    BYTE    SMBIOSMinorVersion;
    BYTE    DmiRevision;
    DWORD   Length;
    BYTE    SMBIOSTableData[];
} RawSMBIOSData, *PRawSMBIOSData;

typedef struct SMBIOSStructureHeader
{
    BYTE Type;
    BYTE FormattedAreaLength;
    WORD Handle;
} SMBIOSStructureHeader;

typedef struct SMBIOSBaseboardInfoStructure
{
    BYTE Type;
    BYTE FormattedAreaLength;
    WORD Handle;
    BYTE Manufacturer;
    BYTE Product;
    BYTE Version;
    BYTE SerialNumber;
} SMBIOSBaseboardInfoStructure;
constexpr auto REFERENCE_YEAR
{
    1900
};

//140512 represents 14:05:12.
constexpr auto HOURMINSEC_VALUE_SIZE
{
    6
};

constexpr auto INSTALLDATE_REGISTRY_VALUE_SIZE
{
    8
};


namespace Utils
{
    struct IPAddressSmartDeleter
    {
        void operator()(IP_ADAPTER_INFO* address)
        {
            win_free(address);
            address = nullptr;
        }
        void operator()(IP_ADAPTER_ADDRESSES* address)
        {
            win_free(address);
            address = nullptr;
        }
    };

    typedef UINT (WINAPI* GetSystemFirmwareTable_t)(DWORD, DWORD, PVOID, DWORD);
    static GetSystemFirmwareTable_t getSystemFirmwareTableFunctionAddress()
    {
        GetSystemFirmwareTable_t ret{nullptr};
        auto hKernel32 { GetModuleHandle(TEXT("kernel32.dll")) };

        if (hKernel32)
        {
            ret = reinterpret_cast<GetSystemFirmwareTable_t>(GetProcAddress(hKernel32, "GetSystemFirmwareTable"));
        }

        return ret;
    }

    typedef DWORD (WINAPI* ConvertLengthToIpv4Mask_t)(ULONG, PULONG);
    static ConvertLengthToIpv4Mask_t getConvertLengthToIpv4MaskFunctionAddress()
    {
        ConvertLengthToIpv4Mask_t ret{nullptr};
        auto hIphlpapi { GetModuleHandle(TEXT("Iphlpapi.dll")) };

        if (hIphlpapi)
        {
            ret = reinterpret_cast<ConvertLengthToIpv4Mask_t>(GetProcAddress(hIphlpapi, "ConvertLengthToIpv4Mask"));
        }

        return ret;
    }

    typedef DWORD (WINAPI* GetIfEntry2_t)(PMIB_IF_ROW2);
    static GetIfEntry2_t getIfEntry2FunctionAddress()
    {
        GetIfEntry2_t ret{nullptr};
        auto hIphlpapi { GetModuleHandle(TEXT("Iphlpapi.dll")) };

        if (hIphlpapi)
        {
            ret = reinterpret_cast<GetIfEntry2_t>(GetProcAddress(hIphlpapi, "GetIfEntry2"));
        }

        return ret;
    }

    typedef INT (WINAPI* inet_pton_t)(INT, PCSTR, PVOID);
    static inet_pton_t getInetPtonFunctionAddress()
    {
        inet_pton_t ret{nullptr};
        auto hWs232 { GetModuleHandle(TEXT("ws2_32.dll")) };

        if (hWs232)
        {
            ret = reinterpret_cast<inet_pton_t>(GetProcAddress(hWs232, "inet_pton"));
        }

        return ret;
    }

    typedef PCSTR (WINAPI* inet_ntop_t)(INT, PVOID, PSTR, size_t);
    static inet_ntop_t getInetNtopFunctionAddress()
    {
        inet_ntop_t ret{nullptr};
        auto hWs232 { GetModuleHandle(TEXT("ws2_32.dll")) };

        if (hWs232)
        {
            ret = reinterpret_cast<inet_ntop_t>(GetProcAddress(hWs232, "inet_ntop"));
        }

        return ret;
    }

    // Allow-list: only "X:\..." or "X:/..." on a fixed local drive; rejects UNC, device and remote paths.
    static bool isLocalFixedPath(const std::string& path)
    {
        if (path.size() < 3 || !std::isalpha(static_cast<unsigned char>(path[0])) || path[1] != ':' ||
                (path[2] != '\\' && path[2] != '/'))
        {
            return false;
        }

        const std::string root {path.substr(0, 2) + "\\"};
        return GetDriveTypeA(root.c_str()) == DRIVE_FIXED;
    }

    // https://en.wikipedia.org/wiki/ISO_8601#Calendar_dates
    // https://en.wikipedia.org/wiki/ISO_8601#Combined_date_and_time_representations
    // Returns a UTC "YYYY/MM/DD hh:mm:ss": dateISO8601CombinedFormat (a UTC key modification date) when it falls on
    // dateISO8601CalendarDateFormat (a local date) under some UTC offset, otherwise local midnight of
    // dateISO8601CalendarDateFormat. Throws when either value is invalid.
    static std::string normalizeTimestamp(const std::string& dateISO8601CalendarDateFormat, const std::string& dateISO8601CombinedFormat)
    {
        std::string normalizedTimestamp;

        if (dateISO8601CalendarDateFormat.size() != INSTALLDATE_REGISTRY_VALUE_SIZE)
        {
            throw std::runtime_error("Invalid dateISO8601CalendarDateFormat size.");
        }

        if (!isNumber(dateISO8601CalendarDateFormat))
        {
            throw std::runtime_error("Invalid dateISO8601CalendarDateFormat format.");
        }

        const auto pos = dateISO8601CombinedFormat.find(' ');

        if (pos != std::string::npos)
        {
            // Substracts "YYYY/MM/DD" from "YYYY/MM/DD hh:mm:ss" string.
            auto dateTrimmed = dateISO8601CombinedFormat.substr(0, pos);
            // Substracts "hh:mm:ss" from "YYYY/MM/DD hh:mm:ss" string.
            auto timeTrimmed = dateISO8601CombinedFormat.substr(pos + 1);

            // Converts "YYYY/MM/DD" string to "YYYYMMDD".
            Utils::replaceAll(dateTrimmed, "/", "");
            // Converts "hh:mm:ss" string to "hhmmss".
            Utils::replaceAll(timeTrimmed, ":", "");

            if (dateTrimmed.size() == INSTALLDATE_REGISTRY_VALUE_SIZE
                    && timeTrimmed.size() == HOURMINSEC_VALUE_SIZE)
            {
                tm modification_time_s {};
                std::istringstream modificationStream {dateISO8601CombinedFormat};
                modificationStream >> std::get_time(&modification_time_s, "%Y/%m/%d %H:%M:%S");

                if (modificationStream.fail())
                {
                    throw std::runtime_error("Invalid dateISO8601CombinedFormat format.");
                }

                tm local_time_s {};

                // Parsing YYYYMMDD date format string.
                local_time_s.tm_year = std::stoi(dateISO8601CalendarDateFormat.substr(0, 4)) - REFERENCE_YEAR;
                local_time_s.tm_mon = std::stoi(dateISO8601CalendarDateFormat.substr(4, 2)) - 1;
                local_time_s.tm_mday = std::stoi(dateISO8601CalendarDateFormat.substr(6, 2));

                // UTC midnight of InstallDate and the modification instant, to compare them as instants.
                tm installDay_s {local_time_s};
                const time_t installDay {_mkgmtime(&installDay_s)};
                const time_t modificationTime {_mkgmtime(&modification_time_s)};

                // _mkgmtime normalizes a day the month does not have (20260231 becomes March 3rd), so a date that
                // changed is invalid. Before 1970 or out of range: let the caller fall back to the modification time.
                if (installDay == -1 || modificationTime == -1 || installDay_s.tm_year != local_time_s.tm_year
                        || installDay_s.tm_mon != local_time_s.tm_mon || installDay_s.tm_mday != local_time_s.tm_mday)
                {
                    throw std::runtime_error("Invalid dateISO8601CalendarDateFormat date.");
                }

                // InstallDate is a local date in the time zone the package was installed under, which is unknown.
                // UTC offsets range from -12h to +14h, so a modification time that falls on InstallDate under one of
                // them is the install time.
                constexpr time_t SECONDS_PER_HOUR {60 * 60};
                constexpr time_t MAX_OFFSET_AHEAD_OF_UTC {14 * SECONDS_PER_HOUR};
                constexpr time_t MAX_OFFSET_BEHIND_UTC {12 * SECONDS_PER_HOUR};
                constexpr time_t SECONDS_PER_DAY {24 * SECONDS_PER_HOUR};

                if (modificationTime >= installDay - MAX_OFFSET_AHEAD_OF_UTC
                        && modificationTime < installDay + SECONDS_PER_DAY + MAX_OFFSET_BEHIND_UTC)
                {
                    normalizedTimestamp = dateISO8601CombinedFormat;
                }
                else
                {
                    local_time_s.tm_hour = 0;
                    local_time_s.tm_min = 0;
                    local_time_s.tm_sec = 0;
                    // Let mktime work out whether DST applies on that date.
                    local_time_s.tm_isdst = -1;
                    time_t local_time = mktime(&local_time_s);

                    if (local_time == -1)
                    {
                        throw std::runtime_error("Invalid dateISO8601CalendarDateFormat date.");
                    }

                    // Local midnight of InstallDate, expressed in UTC like the other branch.
                    normalizedTimestamp = Utils::getTimestamp(local_time);
                }
            }
            else
            {
                throw std::runtime_error("Invalid dateISO8601CombinedFormat format.");
            }
        }
        else
        {
            throw std::runtime_error("Invalid dateISO8601CombinedFormat date/time separator.");
        }

        return normalizedTimestamp;
    }

    /* Reference: https://www.dmtf.org/sites/default/files/standards/documents/DSP0134_2.6.0.pdf */
    // Offset of the first structure of the given type, or rawDataSize if there is none.
    static DWORD findSmbiosStructure(const BYTE* rawData, const DWORD rawDataSize, const BYTE type, const BYTE minLength)
    {
        DWORD offset{0};

        while (nullptr != rawData && rawDataSize - offset > sizeof(SMBIOSStructureHeader))
        {
            const BYTE length{rawData[offset + offsetof(SMBIOSStructureHeader, FormattedAreaLength)]};

            if (length >= rawDataSize - offset)
            {
                break;
            }

            if (type == rawData[offset] && length >= minLength)
            {
                return offset;
            }

            offset += length;

            // Search for the end of the unformatted structure (\0\0)
            while (offset + 1 < rawDataSize && (rawData[offset] || rawData[offset + 1]))
            {
                ++offset;
            }

            offset = std::min<DWORD>(offset + 2, rawDataSize);
        }

        return rawDataSize;
    }

    // The baseboard (type 2) and the system (type 1) structures hold the serial number at the same offset.
    static std::string getSerialNumberFromSmbios(const BYTE* rawData, const DWORD rawDataSize, const BYTE type = BASEBOARD_INFORMATION_TYPE)
    {
        const auto structure{findSmbiosStructure(rawData, rawDataSize, type, sizeof(SMBIOSBaseboardInfoStructure))};

        if (structure < rawDataSize)
        {
            auto offset{structure + rawData[structure + offsetof(SMBIOSStructureHeader, FormattedAreaLength)]};

            // String references start at 1, 0 means that there is no string.
            for (auto reference{rawData[structure + offsetof(SMBIOSBaseboardInfoStructure, SerialNumber)]}; reference > 0 && offset < rawDataSize; --reference)
            {
                const auto value{reinterpret_cast<const char*>(rawData + offset)};
                const auto length{strnlen(value, rawDataSize - offset)};

                if (0 == length)
                {
                    break;
                }

                if (1 == reference)
                {
                    return std::string(value, length);
                }

                offset += length + 1;
            }
        }

        return "";
    }

    // Empty when the firmware does not set it (all bits to 0 or to 1).
    static std::string getSystemUuidFromSmbios(const BYTE* rawData, const DWORD rawDataSize)
    {
        constexpr auto UUID_OFFSET{8};
        constexpr auto UUID_SIZE{16};
        const auto structure{findSmbiosStructure(rawData, rawDataSize, SYSTEM_INFORMATION_TYPE, UUID_OFFSET + UUID_SIZE)};

        if (structure >= rawDataSize)
        {
            return "";
        }

        const auto uuid{rawData + structure + UUID_OFFSET};
        const auto isByte{[uuid](const BYTE value) { return std::all_of(uuid, uuid + UUID_SIZE, [value](const BYTE byte) { return byte == value; }); }};

        if (isByte(0x00) || isByte(0xFF))
        {
            return "";
        }

        // Little-endian for every SMBIOS version, to match Win32_ComputerSystemProduct.UUID.
        constexpr BYTE BYTE_ORDER_WMI[] {3, 2, 1, 0, 5, 4, 7, 6, 8, 9, 10, 11, 12, 13, 14, 15};
        std::string ret;

        for (auto i = 0; i < UUID_SIZE; ++i)
        {
            char hex[3]{};
            snprintf(hex, sizeof(hex), "%02x", uuid[BYTE_ORDER_WMI[i]]);
            ret += (4 == i || 6 == i || 8 == i || 10 == i) ? "-" : "";
            ret += hex;
        }

        return ret;
    }

    static std::string buildTimestamp(const ULONGLONG time)
    {
        // Format of value is 18-digit LDAP/FILETIME timestamps.
        // 18-digit LDAP/FILETIME timestamps -> Epoch/Unix time
        // (value/10000000ULL) - 11644473600ULL
        const time_t epochTime { static_cast<long int> ((time / 10000000ULL) - WINDOWS_UNIX_EPOCH_DIFF_SECONDS) };
        char formatString[20] = {0};

        tm utc_time;
        gmtime_s(&utc_time, &epochTime);

        std::strftime(formatString, sizeof(formatString), "%Y/%m/%d %H:%M:%S", &utc_time);
        return formatString;
    }

    class NetworkWindowsHelper final
    {
            static DWORD getAdapterAddresses(PIP_ADAPTER_ADDRESSES& ipAdapterAddresses)
            {
                // Set the flags to pass to GetAdaptersAddresses()
                // When the GAA_FLAG_INCLUDE_PREFIX flag is set, IP address prefixes are returned for both IPv6 and IPv4 addresses.
                const auto adapterAddressesFlags = GAA_FLAG_INCLUDE_PREFIX | GAA_FLAG_INCLUDE_GATEWAYS;

                ULONG bufferLen { WORKING_ADAPTERS_INFO_BUFFER_SIZE };
                DWORD dwRetVal  { 0 };
                auto attempts   { 0 };
                bool adapterAddressesFound { false };

                do
                {
                    ipAdapterAddresses = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(win_alloc(bufferLen));

                    if (!ipAdapterAddresses)
                    {
                        throw std::system_error
                        {
                            static_cast<int>(GetLastError()),
                            std::system_category(),
                            "Unable to allocate memory for PIP_ADAPTER_ADDRESSES struct."
                        };
                    }

                    // Two calls of GetAdaptersAddresses are needed. One for getting the size needed (bufferLen variable),
                    // and the second one for getting the actual data we want.
                    dwRetVal = GetAdaptersAddresses(AF_UNSPEC, adapterAddressesFlags, nullptr, ipAdapterAddresses, &bufferLen);

                    if (ERROR_BUFFER_OVERFLOW == dwRetVal)
                    {
                        win_free(ipAdapterAddresses);
                        ipAdapterAddresses = nullptr;
                    }
                    else
                    {
                        adapterAddressesFound = true;
                    }

                    ++attempts;
                }
                while (!adapterAddressesFound && attempts < MAX_ADAPTERS_INFO_TRIES);

                return dwRetVal;
            }

        public:

            enum NetworkFamilyTypes
            {
                UNDEF,
                IPV4,
                IPV6,
                COMMON_DATA
            };

            static std::string getAdapterNameStr(const std::wstring& adapterName)
            {
                return Utils::EncodingWindowsHelper::wstringToStringUTF8(adapterName);
            }

            static void getAdapters(std::unique_ptr<IP_ADAPTER_ADDRESSES, IPAddressSmartDeleter>& interfacesAddress)
            {
                PIP_ADAPTER_ADDRESSES ipAdapterAddresses { nullptr };
                const DWORD dwRetVal { getAdapterAddresses(ipAdapterAddresses) };

                if (NO_ERROR == dwRetVal)
                {
                    interfacesAddress.reset(ipAdapterAddresses);
                }
                else
                {
                    throw std::system_error
                    {
                        static_cast<int>(dwRetVal),
                        std::system_category(),
                        "Error reading network adapter addresses"
                    };
                }
            }

            static std::string IAddressToString(const int family, in_addr address)
            {
                std::string retVal;
                auto plainAddress { std::make_unique<char[]>(NI_MAXHOST) };

                static auto pfnInetNtop { getInetNtopFunctionAddress() };

                if (pfnInetNtop)
                {
                    if (pfnInetNtop(family, &address, plainAddress.get(), NI_MAXHOST))
                    {
                        retVal = plainAddress.get();
                    }
                }

                return retVal;
            }

            static std::string IAddressToString(const int family, in6_addr address)
            {
                std::string retVal;
                auto plainAddress { std::make_unique<char[]>(NI_MAXHOST) };

                static auto pfnInetNtop { getInetNtopFunctionAddress() };

                if (pfnInetNtop)
                {
                    if (pfnInetNtop(family, &address, plainAddress.get(), NI_MAXHOST))
                    {
                        retVal = plainAddress.get();
                    }
                }

                return retVal;
            }

            static std::string broadcastAddress(const std::string& ipAddress, const std::string& netmask)
            {
                struct in_addr host {};
                struct in_addr mask {};
                struct in_addr broadcast {};

                std::string broadcastAddr;

                static auto pfnInetPton { getInetPtonFunctionAddress() };

                if (pfnInetPton)
                {
                    if (pfnInetPton(AF_INET, ipAddress.c_str(), &host) == 1 && pfnInetPton(AF_INET, netmask.c_str(), &mask) == 1)
                    {
                        broadcast.s_addr = host.s_addr | ~mask.s_addr;
                        broadcastAddr = IAddressToString(AF_INET, broadcast);
                    }
                }

                return broadcastAddr;
            }

            static std::string getIpV6Address(const uint8_t* addrParam)
            {
                if (!addrParam ) {
                    return "";
                }

                sockaddr_in6 sa6 {};
                sa6.sin6_family = AF_INET6;
                memcpy(&sa6.sin6_addr, addrParam, 16);

                char buffer[INET6_ADDRSTRLEN] = {};
                DWORD bufSize = sizeof(buffer);

                if (WSAAddressToStringA(reinterpret_cast<SOCKADDR*>(&sa6), sizeof(sa6), nullptr, buffer, &bufSize) != 0)
                {
                    return "";
                }

                return std::string(buffer);
            }

            static std::string ipv6Netmask(const uint8_t maskLength)
            {
                static const auto MAX_BITS_LENGTH { 128 };
                std::string netmask;

                if (maskLength <= MAX_BITS_LENGTH)
                {
                    // For a unicast IPv6 address, any value greater than 128 is an illegal value

                    // Each chunks of addresses has four letters "f" following by a ":"
                    // If "maskLength" is not multiple of 4, we need to fill the current
                    // "chunk" depending of the amount of letters needed. That's why
                    // the need of the following map.
                    static std::map<int, std::string> NET_MASK_FILLER_CHARS_MAP =
                    {
                        { 1, "8"},
                        { 2, "c"},
                        { 3, "e"}
                    };
                    static const int BITS_PER_CHUNK     { 4 };
                    static const int NETMASK_TOTAL_BITS { 32 };

                    netmask = "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"; // 128 bits address
                    const int value          { maskLength / BITS_PER_CHUNK };
                    const int remainingValue { maskLength % BITS_PER_CHUNK };
                    const int totalSum       { value + remainingValue };
                    const int refillData     { totalSum % BITS_PER_CHUNK };
                    const int separators     { value / BITS_PER_CHUNK };
                    const int remainingSeparators     { value % BITS_PER_CHUNK };
                    const int finalNumberOfSeparators { remainingSeparators == 0 ? separators - 1 : separators };

                    // Add the needed ":" separators
                    netmask = netmask.substr(0, value + finalNumberOfSeparators);

                    if (remainingValue)
                    {
                        // If the maskLength is not multiple of 4, let's refill with the corresponding
                        // character
                        const auto it { NET_MASK_FILLER_CHARS_MAP.find(remainingValue) };

                        if (NET_MASK_FILLER_CHARS_MAP.end() != it)
                        {
                            netmask += it->second;
                        }
                    }
                    else
                    {
                        netmask += std::string(refillData, '0'); // Refill data with 0's if applies
                    }

                    if (totalSum < (NETMASK_TOTAL_BITS - BITS_PER_CHUNK))
                    {
                        // Append "::" to fill the complete 128 bits address (IPv6 representation)
                        netmask += "::";
                    }
                }

                return netmask;
            }
    };
}

#pragma GCC diagnostic pop

#endif // _NETWORK_WINDOWS_HELPER_H

#endif //WIN32
