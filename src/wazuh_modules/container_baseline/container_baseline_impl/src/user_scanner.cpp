#include "user_scanner.hpp"

#include "package_scanner.hpp"

#include <charconv>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <vector>

namespace wazuh::container_baseline {

namespace {

std::vector<std::string_view> SplitFields(std::string_view line, char sep)
{
    std::vector<std::string_view> out;
    size_t start = 0;
    while (true) {
        const auto pos = line.find(sep, start);
        if (pos == std::string_view::npos) {
            out.push_back(line.substr(start));
            return out;
        }
        out.push_back(line.substr(start, pos - start));
        start = pos + 1;
    }
}

[[nodiscard]] bool ParseId(std::string_view field, int64_t& out)
{
    const auto* end = field.data() + field.size();
    const auto [ptr, ec] = std::from_chars(field.data(), end, out);
    return ec == std::errc{} && ptr == end;
}

[[nodiscard]] bool IsSkippable(std::string_view line)
{
    return line.empty() || line.front() == '#';
}

} // namespace

bool ParsePasswdLine(std::string_view line, UserBaselineRow& row)
{
    if (IsSkippable(line)) return false;

    const auto fields = SplitFields(line, ':');
    if (fields.size() != 7) return false;

    int64_t uid = 0;
    int64_t gid = 0;
    if (!ParseId(fields[2], uid) || !ParseId(fields[3], gid)) return false;
    if (fields[0].empty()) return false;

    row.name        = std::string{fields[0]};
    row.uid         = uid;
    row.gid         = gid;
    row.description = std::string{fields[4]};
    row.home        = std::string{fields[5]};
    row.shell       = std::string{fields[6]};
    return true;
}

bool ParseGroupLine(std::string_view line, GroupBaselineRow& row)
{
    if (IsSkippable(line)) return false;

    const auto fields = SplitFields(line, ':');
    if (fields.size() != 4) return false;

    int64_t gid = 0;
    if (!ParseId(fields[2], gid)) return false;
    if (fields[0].empty()) return false;

    row.name = std::string{fields[0]};
    row.gid  = gid;
    row.members.clear();
    if (!fields[3].empty()) {
        for (const auto member : SplitFields(fields[3], ',')) {
            if (!member.empty()) row.members.emplace_back(member);
        }
    }
    return true;
}

namespace {

template <typename Row, typename Parser>
std::vector<Row> ScanRootfsAccountFile(const std::string& rootfs, const char* rel_path, Parser parse)
{
    std::vector<Row> out;

    // Absent (the distroless case), not a regular file, too big or unreadable (a PID that died, a rootfs
    // that cannot be entered) all yield the same empty result, and the caller decides whether to retry
    // with another PID. The file is resolved inside the container's root, never on the host.
    const RootDir root{rootfs};
    std::string content;
    if (!root) return out;

    const auto status = ReadFileInRoot(root.get(), rel_path, MAX_ROOTFS_FILE_SIZE, content);
    if (status != InRootReadStatus::Ok) {
        if (status != InRootReadStatus::Absent) {
            LogScan(ScanLogLevel::Debug, std::string{"The file '"} + rel_path + "' of '" + rootfs +
                    "' was skipped: it is not a regular file, is over the size limit or could not be read.");
        }
        return out;
    }

    std::istringstream file{content};
    std::string line;
    while (std::getline(file, line)) {
        Row row;
        if (parse(line, row)) out.push_back(std::move(row));
    }
    return out;
}

} // namespace

std::vector<UserBaselineRow> ScanRootfsUsers(const std::string& rootfs)
{
    return ScanRootfsAccountFile<UserBaselineRow>(rootfs, "/etc/passwd", ParsePasswdLine);
}

std::vector<GroupBaselineRow> ScanRootfsGroups(const std::string& rootfs)
{
    return ScanRootfsAccountFile<GroupBaselineRow>(rootfs, "/etc/group", ParseGroupLine);
}

std::vector<UserBaselineRow> ScanContainerUsers(pid_t pid)
{
    return ScanRootfsUsers("/proc/" + std::to_string(pid) + "/root");
}

std::vector<GroupBaselineRow> ScanContainerGroups(pid_t pid)
{
    return ScanRootfsGroups("/proc/" + std::to_string(pid) + "/root");
}

void ResolveAccountMemberships(std::vector<UserBaselineRow>& users, std::vector<GroupBaselineRow>& groups)
{
    // Every entry counts, the dropped duplicates included.
    std::map<std::string, std::set<int64_t>> listedIn;
    std::map<int64_t, std::set<std::string>> membersOf;
    for (const auto& group : groups) {
        for (const auto& member : group.members) {
            listedIn[member].insert(group.gid);
            membersOf[group.gid].insert(member);
        }
    }
    for (const auto& user : users) membersOf[user.gid].insert(user.name);

    std::map<int64_t, std::string> nameOf;
    std::vector<GroupBaselineRow> unique;
    for (auto& group : groups) {
        if (nameOf.emplace(group.gid, group.name).second) {
            const auto& members = membersOf[group.gid];
            group.members.assign(members.begin(), members.end());
            unique.push_back(std::move(group));
        }
    }
    groups = std::move(unique);

    for (auto& user : users) {
        std::set<int64_t> others;
        if (const auto listed = listedIn.find(user.name); listed != listedIn.end()) others = listed->second;
        others.erase(user.gid);

        user.groups.clear();
        const auto addName = [&](int64_t gid) {
            if (const auto name = nameOf.find(gid); name != nameOf.end()) user.groups.push_back(name->second);
        };
        addName(user.gid);
        for (const auto gid : others) addName(gid);
    }
}

} // namespace wazuh::container_baseline
