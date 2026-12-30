#include "os_scanner.hpp"

#include "container_file.hpp"
#include "osinfo/sysOsParsers.h"

#include <sys/utsname.h>

#include <sstream>
#include <string>

namespace wazuh::container_baseline {

namespace {

// One short line, matched with std::regex, which overflows the stack on a long one.
constexpr std::uint64_t MAX_CENTOS_RELEASE_BYTES = 256;

} // namespace

std::vector<OsBaselineRow> ScanContainerOs(const std::string& rootfs, ReadProblems& problems)
{
    std::vector<OsBaselineRow> out;
    std::string content;
    nlohmann::json os;
    bool found = false;

    // The second file is only for an image whose first one is missing or empty.
    for (const char* path : {"/etc/os-release", "/usr/lib/os-release"})
    {
        const FileState state = ReadContainerFile(rootfs, path, MAX_OS_RELEASE_BYTES, content);
        problems.note(state);
        if (state == FileState::Absent) continue;
        if (state != FileState::Ok) return out;

        std::istringstream file{content};
        found = UnixOsParser{}.parseFile(file, os);
        if (found) break;
    }
    if (!found) return out;

    const FileState centos = ReadContainerFile(rootfs, "/etc/centos-release", MAX_CENTOS_RELEASE_BYTES, content);
    // Optional, so one that is refused leaves nothing out of the record.
    if (centos != FileState::Refused) problems.note(centos);
    if (centos == FileState::Ok)
    {
        std::istringstream file{content};
        CentosOsParser{}.parseFile(file, os);
    }
    setOsFull(os);

    const std::string none;
    OsBaselineRow row;
    row.name     = os.value("os_name", none);
    row.full     = os.value("os_full", none);
    row.version  = os.value("os_version", none);
    row.major    = os.value("os_major", none);
    row.minor    = os.value("os_minor", none);
    row.patch    = os.value("os_patch", none);
    row.build    = os.value("os_build", none);
    row.codename = os.value("os_codename", none);
    row.platform = os.value("os_platform", none);

    struct utsname u;
    if (uname(&u) == 0)
    {
        row.kernel       = u.release;
        row.architecture = u.machine;
    }

    out.push_back(std::move(row));
    return out;
}

} // namespace wazuh::container_baseline
