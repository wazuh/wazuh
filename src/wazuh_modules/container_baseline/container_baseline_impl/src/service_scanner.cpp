#include "service_scanner.hpp"

#include "container_file.hpp"

#include <algorithm>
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

// Units symlinked under any /etc/systemd/system/*.wants directory are the
// enabled ones — `systemctl enable` creates exactly those links.
std::set<std::string> EnabledUnits(const std::string& rootfs, bool& failed)
{
    std::set<std::string> enabled;
    const std::string base = "/etc/systemd/system";

    std::vector<std::string> names;
    if (ListContainerDirectory(rootfs, base, names) == FileState::Error) failed = true;

    for (const auto& name : names)
    {
        if (!EndsWith(name, ".wants")) continue;

        std::vector<std::string> units;
        if (ListContainerDirectory(rootfs, base + "/" + name, units) == FileState::Error) failed = true;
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

std::vector<ServiceBaselineRow> ScanContainerServices(const std::string& rootfs, bool& failed)
{
    std::vector<ServiceBaselineRow> out;
    const auto enabled = EnabledUnits(rootfs, failed);

    std::set<std::string> seen; // a unit may appear in several dirs — highest precedence wins.
    std::uint64_t remaining = MAX_DIRECTORY_FILES_BYTES;

    for (const char* dir : kUnitDirs)
    {
        std::vector<std::string> names;
        if (ListContainerDirectory(rootfs, dir, names) == FileState::Error) failed = true;

        for (const auto& fname : names)
        {
            if (!EndsWith(fname, ".service") || fname.size() <= 8) continue;
            if (!seen.insert(fname).second) continue;

            const std::string path = std::string(dir) + "/" + fname;
            std::string content;
            const auto state = ReadContainerFile(rootfs, path, std::min(MAX_SMALL_FILE_BYTES, remaining), content);

            if (state == FileState::Error) failed = true;
            if (state == FileState::Error || state == FileState::Absent) continue;
            remaining -= content.size();

            ServiceBaselineRow row;
            row.name = fname.substr(0, fname.size() - 8);
            ParseUnitFile(content, row.description, row.executable);
            row.state     = "unknown";
            row.enabled   = enabled.count(fname) ? "enabled" : "disabled";
            row.type      = "systemd";
            row.file_path = path;
            out.push_back(std::move(row));
        }
    }
    return out;
}

} // namespace wazuh::container_baseline
