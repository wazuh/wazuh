#include <algorithm>
#include <cwctype>
#include <functional>
#include <iostream>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "services_windows.hpp"
#include "services_utils_wrapper.hpp"
#include "winsvc_wrapper.hpp"
#include "windows_api_wrapper.hpp"
#include "encodingWindowsHelper.h"

const std::string K_SERVICE_START_TYPE[] = {"BOOT_START", "SYSTEM_START", "AUTO_START", "DEMAND_START", "DISABLED"};

const std::string K_SERVICE_STATUS[] =
{
    "UNKNOWN", "STOPPED", "START_PENDING", "STOP_PENDING", "RUNNING", "CONTINUE_PENDING", "PAUSE_PENDING", "PAUSED"
};

/* Possible values defined here (dwServiceType):
 * https://learn.microsoft.com/en-us/windows/win32/api/winsvc/ns-winsvc-service_status
 * https://learn.microsoft.com/en-us/windows/win32/api/winsvc/ns-winsvc-query_service_configw
 */
const std::map<int, std::string> K_SERVICE_TYPE = {{0x00000001, "KERNEL_DRIVER"},
    {0x00000002, "FILE_SYSTEM_DRIVER"},
    {0x00000010, "OWN_PROCESS"},
    {0x00000020, "SHARE_PROCESS"},
    {0x00000050, "USER_OWN_PROCESS"},
    {0x00000060, "USER_SHARE_PROCESS"},
    {0x000000d0, "USER_OWN_PROCESS(Instance)"},
    {0x000000e0, "USER_SHARE_PROCESS(Instance)"},
    {0x00000100, "INTERACTIVE_PROCESS"},
    {0x00000110, "OWN_PROCESS(Interactive)"},
    {0x00000120, "SHARE_PROCESS(Interactive)"}
};

namespace
{
    bool isBlank(wchar_t c)
    {
        return c == L' ' || c == L'\t';
    }

    bool isAbsolutePath(const std::wstring& path)
    {
        const bool drive = path.size() > 2 && std::iswalpha(path[0]) && path[1] == L':' && (path[2] == L'\\' || path[2] == L'/');
        return drive || (path.size() > 1 && path[0] == L'\\' && path[1] == L'\\');
    }

    // The end of the first blank-delimited prefix of an unquoted command line that names a file,
    // ".exe" appended when its last component has no extension, as CreateProcess resolves it.
    // Only absolute prefixes are probed: a relative one would be resolved against the agent's own
    // directory. npos if none exists.
    size_t findExistingModule(const std::wstring& commandLine,
                              size_t start,
                              const std::function<bool(const std::wstring&)>& isFile)
    {
        for (size_t end = start; end <= commandLine.size(); ++end)
        {
            const bool wordEnd = end > start && !isBlank(commandLine[end - 1]) &&
                                 (end == commandLine.size() || isBlank(commandLine[end]));

            if (!wordEnd)
            {
                continue;
            }

            const auto candidate = commandLine.substr(start, end - start);

            if (!isAbsolutePath(candidate))
            {
                return std::wstring::npos;
            }

            // An extension is a last-component dot with no blank after it.
            const auto separator = candidate.find_last_of(L"\\/");
            const auto dot = candidate.find_last_of(L'.');
            const bool hasExtension = dot != std::wstring::npos && (separator == std::wstring::npos || dot > separator) &&
                                      candidate.find_first_of(L" \t", dot) == std::wstring::npos;

            if (isFile(hasExtension ? candidate : candidate + L".exe"))
            {
                return end;
            }
        }

        return std::wstring::npos;
    }

    bool startsWithNoCase(const std::wstring& text, const std::wstring& prefix)
    {
        if (text.size() < prefix.size())
        {
            return false;
        }

        for (size_t i = 0; i < prefix.size(); ++i)
        {
            if (std::towlower(text[i]) != std::towlower(prefix[i]))
            {
                return false;
            }
        }

        return true;
    }

    // Arguments after argv[0], as the C runtime splits them: 2n backslashes before a quote are n
    // backslashes and the quote toggles quoting, 2n+1 are n and a literal quote, and "" inside
    // quotes is a literal quote.
    void splitArguments(const std::wstring& text, size_t i, std::vector<std::wstring>& argv)
    {
        std::wstring current;
        bool inToken {false};
        bool inQuotes {false};

        while (i < text.size())
        {
            const auto c = text[i];

            if (c == L'\\')
            {
                size_t backslashes {0};

                while (i < text.size() && text[i] == L'\\')
                {
                    ++backslashes;
                    ++i;
                }

                if (i < text.size() && text[i] == L'"')
                {
                    current.append(backslashes / 2, L'\\');

                    if (backslashes % 2 == 1)
                    {
                        current += L'"';
                        ++i;
                    }
                }
                else
                {
                    current.append(backslashes, L'\\');
                }

                inToken = true;
            }
            else if (c == L'"')
            {
                if (inQuotes && i + 1 < text.size() && text[i + 1] == L'"')
                {
                    current += L'"';
                    ++i;
                }
                else
                {
                    inQuotes = !inQuotes;
                }

                inToken = true;
                ++i;
            }
            else if (!inQuotes && isBlank(c))
            {
                if (inToken)
                {
                    argv.push_back(std::move(current));
                    current.clear();
                    inToken = false;
                }

                ++i;
            }
            else
            {
                current += c;
                inToken = true;
                ++i;
            }
        }

        if (inToken)
        {
            argv.push_back(std::move(current));
        }
    }
}

std::wstring ServicesProvider::normalizeImagePath(const std::wstring& imagePath)
{
    if (startsWithNoCase(imagePath, L"\\??\\"))
    {
        return imagePath.substr(4);
    }

    if (startsWithNoCase(imagePath, L"\\SystemRoot\\"))
    {
        return L"%SystemRoot%" + imagePath.substr(11);
    }

    if (startsWithNoCase(imagePath, L"System32\\"))
    {
        return L"%SystemRoot%\\" + imagePath;
    }

    return imagePath;
}

void ServicesProvider::splitImagePath(const std::wstring& commandLine,
                                      std::wstring& executable,
                                      std::vector<std::wstring>& argv,
                                      const std::function<bool(const std::wstring&)>& isFile)
{
    size_t start {0};

    while (start < commandLine.size() && isBlank(commandLine[start]))
    {
        ++start;
    }

    size_t rest {commandLine.size()};

    if (start < commandLine.size() && commandLine[start] == L'"')
    {
        const auto closing = commandLine.find(L'"', start + 1);
        executable = commandLine.substr(start + 1, closing == std::wstring::npos ? std::wstring::npos : closing - start - 1);
        rest = closing == std::wstring::npos ? commandLine.size() : closing + 1;
    }
    else
    {
        // As CreateProcess does: the first blank-delimited prefix that names a file.
        size_t end {isFile ? findExistingModule(commandLine, start, isFile) : std::wstring::npos};

        // Without a file on disk, the first ".exe" or ".sys" followed by a blank.
        if (end == std::wstring::npos)
        {
            std::wstring lowered {commandLine};

            for (auto& c : lowered)
            {
                c = static_cast<wchar_t>(std::towlower(c));
            }

            static constexpr const wchar_t* EXTENSIONS[] {L".exe", L".sys"};

            for (const auto* extension : EXTENSIONS)
            {
                for (auto pos = lowered.find(extension, start); pos != std::wstring::npos; pos = lowered.find(extension, pos + 1))
                {
                    const auto after = pos + 4;

                    if (after == lowered.size() || isBlank(lowered[after]))
                    {
                        end = std::min(end, after);
                        break;
                    }
                }
            }
        }

        if (end == std::wstring::npos)
        {
            end = start;

            while (end < commandLine.size() && !isBlank(commandLine[end]))
            {
                ++end;
            }
        }

        executable = commandLine.substr(start, end - start);
        rest = end;
    }

    argv.clear();

    if (executable.empty())
    {
        return;
    }

    argv.push_back(executable);
    splitArguments(commandLine, rest, argv);
}

ServicesProvider::ServicesProvider(std::shared_ptr<IServicesHelper> servicesHelper,
                                   std::shared_ptr<IWinSvcWrapper> winSvcWrapper,
                                   std::shared_ptr<IWindowsApiWrapper> winApiWrapper)
    : m_servicesHelper(std::move(servicesHelper))
    , m_winSvcWrapper(std::move(winSvcWrapper))
    , m_winApiWrapper(std::move(winApiWrapper))
{}

ServicesProvider::ServicesProvider()
    : m_servicesHelper(std::make_shared<ServicesHelper>())
    , m_winSvcWrapper(std::make_shared<WinSvcWrapper>())
    , m_winApiWrapper(std::make_shared<WindowsApiWrapper>())
{}

bool ServicesProvider::getService(SC_HANDLE scmHandle, const ENUM_SERVICE_STATUS_PROCESSW& svc, nlohmann::json& results)
{

    auto svcHandle = m_winSvcWrapper->OpenServiceWWrapper(scmHandle, svc.lpServiceName, SERVICE_QUERY_CONFIG);

    if (!svcHandle)
    {
        // std::cerr << "Error opening service handle: " << m_winApiWrapper->GetLastErrorWrapper() << "\n";
        return false;
    }

    DWORD cbBufSize = 0;
    m_winSvcWrapper->QueryServiceConfigWWrapper(svcHandle, nullptr, 0, &cbBufSize);

    if (m_winApiWrapper->GetLastErrorWrapper() != ERROR_INSUFFICIENT_BUFFER)
    {
        // std::cerr << "Error getting config size: " << m_winApiWrapper->GetLastErrorWrapper() << "\n";
        m_winSvcWrapper->CloseServiceHandleWrapper(svcHandle);
        return false;
    }

    auto configBuf = std::make_unique<wchar_t[]>(cbBufSize);
    auto config = reinterpret_cast<LPQUERY_SERVICE_CONFIGW>(configBuf.get());

    if (!m_winSvcWrapper->QueryServiceConfigWWrapper(svcHandle, config, cbBufSize, &cbBufSize))
    {
        // std::cerr << "Error reading service config: " << m_winApiWrapper->GetLastErrorWrapper() << "\n";
        m_winSvcWrapper->CloseServiceHandleWrapper(svcHandle);
        return false;
    }

    nlohmann::json item;
    item["name"] = Utils::EncodingWindowsHelper::wstringToStringUTF8(svc.lpServiceName);
    item["display_name"] = Utils::EncodingWindowsHelper::wstringToStringUTF8(svc.lpDisplayName);
    item["status"] = K_SERVICE_STATUS[svc.ServiceStatusProcess.dwCurrentState];
    item["pid"] = svc.ServiceStatusProcess.dwProcessId;
    item["win32_exit_code"] = svc.ServiceStatusProcess.dwWin32ExitCode;
    item["service_exit_code"] = svc.ServiceStatusProcess.dwServiceSpecificExitCode;
    item["start_type"] = K_SERVICE_START_TYPE[config->dwStartType];
    const std::wstring imagePath {normalizeImagePath(config->lpBinaryPathName ? config->lpBinaryPathName : L"")};
    std::wstring executable;
    std::vector<std::wstring> argv;
    splitImagePath(m_servicesHelper->expandEnvStringW(imagePath).value_or(imagePath), executable, argv,
                   [this](const std::wstring & path)
    {
        return m_servicesHelper->isFile(path);
    });

    item["executable"] = Utils::EncodingWindowsHelper::wstringToStringUTF8(executable);
    item["args"] = nlohmann::json::array();

    // A driver is loaded by the kernel, not started with a command line.
    if ((config->dwServiceType & SERVICE_DRIVER) == 0)
    {
        for (const auto& argument : argv)
        {
            item["args"].push_back(Utils::EncodingWindowsHelper::wstringToStringUTF8(argument));
        }
    }

    item["user_account"] = Utils::EncodingWindowsHelper::wstringToStringUTF8(config->lpServiceStartName);

    if (K_SERVICE_TYPE.count(config->dwServiceType) > 0)
    {
        item["service_type"] = K_SERVICE_TYPE.at(config->dwServiceType);
    }
    else
    {
        item["service_type"] = "UNKNOWN";
    }

    item["description"] = "";

    DWORD descBufSize = 0;
    m_winSvcWrapper->QueryServiceConfig2WWrapper(svcHandle, SERVICE_CONFIG_DESCRIPTION, nullptr, 0, &descBufSize);

    if (m_winApiWrapper->GetLastErrorWrapper() == ERROR_INSUFFICIENT_BUFFER && descBufSize > 0)
    {
        auto descBuf = std::make_unique<BYTE[]>(descBufSize);
        auto desc = reinterpret_cast<LPSERVICE_DESCRIPTIONW>(descBuf.get());

        if (m_winSvcWrapper->QueryServiceConfig2WWrapper(svcHandle, SERVICE_CONFIG_DESCRIPTION, descBuf.get(), descBufSize, &descBufSize))
        {
            if (desc->lpDescription != nullptr)
            {
                item["description"] = Utils::EncodingWindowsHelper::wstringToStringUTF8(desc->lpDescription);
            }
        }
        else
        {
            // std::cerr << "Warning: Failed to get service description. Error: " << m_winApiWrapper->GetLastErrorWrapper() << "\n";
        }
    }

    auto serviceDll = m_servicesHelper->readServiceDllFromParameters(svc.lpServiceName);

    if (serviceDll.has_value())
    {
        auto expanded = m_servicesHelper->expandEnvStringW(serviceDll.value());
        std::wstring finalPath = expanded.value_or(serviceDll.value());
        item["module_path"] = Utils::EncodingWindowsHelper::wstringToStringUTF8(finalPath);
    }
    else
    {
        item["module_path"] = "";
    }

    results.push_back(item);
    m_winSvcWrapper->CloseServiceHandleWrapper(svcHandle);
    return true;
}

nlohmann::json ServicesProvider::collect()
{
    nlohmann::json results = nlohmann::json::array();

    auto scmHandle = m_winSvcWrapper->OpenSCManagerWrapper(nullptr, nullptr, GENERIC_READ);

    if (!scmHandle)
    {
        // std::cerr << "Failed to connect to Service Connection Manager: " << m_winApiWrapper->GetLastErrorWrapper() << "\n";
        return results;
    }

    DWORD bytesNeeded = 0;
    DWORD serviceCount = 0;
    m_winSvcWrapper->EnumServicesStatusExWWrapper(scmHandle,
                                                  SC_ENUM_PROCESS_INFO,
                                                  SERVICE_WIN32 | SERVICE_DRIVER,
                                                  SERVICE_STATE_ALL,
                                                  nullptr,
                                                  0,
                                                  &bytesNeeded,
                                                  &serviceCount,
                                                  nullptr,
                                                  nullptr);

    if (m_winApiWrapper->GetLastErrorWrapper() != ERROR_MORE_DATA)
    {
        // std::cerr << "Error querying buffer size: " << m_winApiWrapper->GetLastErrorWrapper() << "\n";
        m_winSvcWrapper->CloseServiceHandleWrapper(scmHandle);
        return results;
    }

    auto buffer = std::make_unique<BYTE[]>(bytesNeeded);
    auto services = reinterpret_cast<ENUM_SERVICE_STATUS_PROCESSW*>(buffer.get());

    if (!m_winSvcWrapper->EnumServicesStatusExWWrapper(scmHandle,
                                                       SC_ENUM_PROCESS_INFO,
                                                       SERVICE_WIN32 | SERVICE_DRIVER,
                                                       SERVICE_STATE_ALL,
                                                       buffer.get(),
                                                       bytesNeeded,
                                                       &bytesNeeded,
                                                       &serviceCount,
                                                       nullptr,
                                                       nullptr))
    {
        // std::cerr << "Error enumerating services: " << m_winApiWrapper->GetLastErrorWrapper() << "\n";
        m_winSvcWrapper->CloseServiceHandleWrapper(scmHandle);
        return results;
    }

    for (DWORD i = 0; i < serviceCount; ++i)
    {
        if (!getService(scmHandle, services[i], results))
        {
            // std::cerr << "Warning: Failed to get details for service\n";
        }
    }

    m_winSvcWrapper->CloseServiceHandleWrapper(scmHandle);
    return results;
}
