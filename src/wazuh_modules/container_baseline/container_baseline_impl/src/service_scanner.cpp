#include "service_scanner.hpp"

#include "package_scanner.hpp"

#include <set>
#include <sstream>

namespace wazuh::container_baseline {

namespace {

// systemd unit search path, highest precedence first (etc overrides usr/lib).
constexpr const char* kUnitDirs[] = {
    "/etc/systemd/system",
    "/usr/lib/systemd/system",
    "/lib/systemd/system",
};

std::string Trim(const std::string& s)
{
    const auto b = s.find_first_not_of(" \t\r\n");
    if (b == std::string::npos) return {};
    const auto e = s.find_last_not_of(" \t\r\n");
    return s.substr(b, e - b + 1);
}

bool EndsWith(const std::string& s, const std::string& suffix)
{
    return s.size() >= suffix.size() && s.compare(s.size() - suffix.size(), suffix.size(), suffix) == 0;
}

// Bounds a unit directory that is not what it claims to be; a systemd tree holds hundreds of units.
constexpr std::size_t kMaxDirectoryEntries = 65536;

// Units symlinked under any <rootfs>/etc/systemd/system/*.wants directory are the
// enabled ones: `systemctl enable` creates exactly those links.
std::set<std::string> EnabledUnits(int root_fd)
{
    std::set<std::string> enabled;
    const std::string base = "/etc/systemd/system";

    std::vector<std::string> names;
    if (!ListDirectoryInRoot(root_fd, base, kMaxDirectoryEntries, names)) return enabled;

    for (const auto& name : names)
    {
        if (!EndsWith(name, ".wants")) continue;

        std::vector<std::string> units;
        if (!ListDirectoryInRoot(root_fd, base + "/" + name, kMaxDirectoryEntries, units)) continue;
        enabled.insert(units.begin(), units.end());
    }
    return enabled;
}

} // namespace

void ParseUnitFile(const std::string& contents, std::string& description, std::string& executable)
{
    std::istringstream iss(contents);
    std::string line;
    while (std::getline(iss, line))
    {
        const std::string t = Trim(line);
        if (description.empty() && t.rfind("Description=", 0) == 0)
        {
            description = Trim(t.substr(12));
        }
        else if (executable.empty() && t.rfind("ExecStart=", 0) == 0)
        {
            std::string cmd = Trim(t.substr(10));
            size_t p = 0; // strip systemd exec prefixes (- @ + ! :).
            while (p < cmd.size() &&
                   (cmd[p] == '-' || cmd[p] == '@' || cmd[p] == '+' || cmd[p] == '!' || cmd[p] == ':'))
            {
                ++p;
            }
            cmd = cmd.substr(p);
            const auto sp = cmd.find(' ');
            executable = (sp == std::string::npos) ? cmd : cmd.substr(0, sp);
        }
    }
}

std::vector<ServiceBaselineRow> ScanRootfsServices(const std::string& rootfs)
{
    std::vector<ServiceBaselineRow> out;

    // Everything is resolved inside the container's root: a symlink never leads to the host's files.
    const RootDir root{rootfs};
    if (!root) return out;

    const auto enabled = EnabledUnits(root.get());

    std::set<std::string> seen; // a unit may appear in several dirs: highest precedence wins.

    for (const char* dir : kUnitDirs)
    {
        std::vector<std::string> names;
        if (!ListDirectoryInRoot(root.get(), dir, kMaxDirectoryEntries, names)) continue;

        for (const auto& fname : names)
        {
            if (!EndsWith(fname, ".service") || fname.size() <= 8) continue;
            if (!seen.insert(fname).second) continue;

            // A unit that resolves to something that is not a regular file (a masked one points at /dev/null)
            // is still a unit, with nothing to read: nothing is opened. A dangling link, or a unit that is over
            // the cap or cannot be read, is skipped.
            std::string contents;
            const auto status = ReadFileInRoot(root.get(), std::string(dir) + "/" + fname, MAX_ROOTFS_FILE_SIZE, contents);
            if (status != InRootReadStatus::Ok && status != InRootReadStatus::NotRegular) continue;

            ServiceBaselineRow row;
            row.name = fname.substr(0, fname.size() - 8);
            ParseUnitFile(contents, row.description, row.executable);
            row.state     = "unknown";
            row.enabled   = enabled.count(fname) ? "enabled" : "disabled";
            row.type      = "systemd";
            row.file_path = std::string(dir) + "/" + fname;
            out.push_back(std::move(row));
        }
    }
    return out;
}

std::vector<ServiceBaselineRow> ScanContainerServices(pid_t pid)
{
    return ScanRootfsServices("/proc/" + std::to_string(pid) + "/root");
}

} // namespace wazuh::container_baseline
