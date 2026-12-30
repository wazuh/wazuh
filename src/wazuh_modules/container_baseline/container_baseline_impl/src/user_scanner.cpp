#include "user_scanner.hpp"

#include "container_file.hpp"

#include <algorithm>
#include <cstdint>
#include <cstdlib>
#include <iterator>
#include <limits>
#include <sstream>
#include <string>
#include <unordered_map>
#include <vector>

namespace wazuh::container_baseline {

namespace {

/// Splits into at most `max` fields; the last one keeps any further separators.
std::vector<std::string_view> SplitFields(std::string_view line, char sep, size_t max = std::string_view::npos)
{
    std::vector<std::string_view> out;
    size_t start = 0;
    while (true) {
        const auto pos = out.size() + 1 < max ? line.find(sep, start) : std::string_view::npos;
        if (pos == std::string_view::npos) {
            out.push_back(line.substr(start));
            return out;
        }
        out.push_back(line.substr(start, pos - start));
        start = pos + 1;
    }
}

[[nodiscard]] std::string_view SkipSpaces(std::string_view text)
{
    const size_t start = text.find_first_not_of(" \t\n\v\f\r");
    return start == std::string_view::npos ? std::string_view{} : text.substr(start);
}

/// glibc also uses strtoul, and most builds of it cap what does not fit an id.
[[nodiscard]] bool ParseId(std::string_view field, int64_t& out)
{
    const std::string text{field};
    char* end = nullptr;
    const unsigned long value = std::strtoul(text.c_str(), &end, 10);
    if (end == text.c_str() || end != text.c_str() + text.size()) return false;

    out = std::min<unsigned long>(value, std::numeric_limits<uint32_t>::max());
    return true;
}

[[nodiscard]] bool IsSkippable(std::string_view line)
{
    return line.empty() || line.front() == '#';
}

} // namespace

bool ParsePasswdLine(std::string_view line, UserBaselineRow& row)
{
    line = SkipSpaces(line.substr(0, line.find('\0')));
    if (IsSkippable(line)) return false;

    std::vector<std::string_view> fields = SplitFields(line, ':', 7);
    if (fields.size() < 4) return false;
    fields.resize(7);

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
    line = SkipSpaces(line.substr(0, line.find('\0')));
    if (IsSkippable(line)) return false;

    std::vector<std::string_view> fields = SplitFields(line, ':', 4);
    if (fields.size() < 3) return false;
    fields.resize(4);

    int64_t gid = 0;
    if (!ParseId(fields[2], gid)) return false;
    if (fields[0].empty()) return false;

    row.name = std::string{fields[0]};
    row.gid  = gid;
    row.members.clear();
    for (const std::string_view field : SplitFields(fields[3], ',')) {
        const std::string_view member = SkipSpaces(field);
        if (!member.empty()) row.members.emplace_back(member);
    }
    return true;
}

namespace {

template <typename Row, typename Parser>
std::vector<Row> ScanRootfsAccountFile(const std::string& rootfs, const char* path, Parser parse, ReadProblems& problems)
{
    std::vector<Row> out;
    std::string content;

    const auto state = ReadContainerFile(rootfs, path, MAX_ACCOUNTS_FILE_BYTES, content);
    problems.note(state);
    if (state != FileState::Ok) return out;

    std::istringstream file{content};
    std::string line;
    while (std::getline(file, line)) {
        Row row;
        if (!parse(line, row)) continue;
        if (out.size() == MAX_TABLE_ROWS) {
            problems.refused = true;
            return {};
        }
        out.push_back(std::move(row));
    }
    return out;
}

} // namespace

std::vector<UserBaselineRow> ScanContainerUsers(const std::string& rootfs, ReadProblems& problems)
{
    return ScanRootfsAccountFile<UserBaselineRow>(rootfs, "/etc/passwd", ParsePasswdLine, problems);
}

std::vector<GroupBaselineRow> ScanContainerGroups(const std::string& rootfs, ReadProblems& problems)
{
    return ScanRootfsAccountFile<GroupBaselineRow>(rootfs, "/etc/group", ParseGroupLine, problems);
}

bool ResolveAccountMemberships(std::vector<UserBaselineRow>& users, std::vector<GroupBaselineRow>& groups)
{
    // Only of users that exist: the file can list any number of other names.
    std::unordered_map<std::string, std::vector<int64_t>> listedIn;
    for (const auto& user : users) listedIn[user.name];

    std::unordered_map<int64_t, std::size_t> indexOf;
    std::vector<GroupBaselineRow> unique;
    for (auto& group : groups) {
        for (const auto& member : group.members) {
            if (const auto user = listedIn.find(member); user != listedIn.end()) user->second.push_back(group.gid);
        }

        // Every entry's members count, the dropped duplicates' included.
        const auto [entry, first] = indexOf.emplace(group.gid, unique.size());
        if (first) {
            unique.push_back(std::move(group));
        } else {
            auto& members = unique[entry->second].members;
            std::move(group.members.begin(), group.members.end(), std::back_inserter(members));
        }
    }
    groups = std::move(unique);

    for (const auto& user : users) {
        if (const auto group = indexOf.find(user.gid); group != indexOf.end()) {
            groups[group->second].members.push_back(user.name);
        }
    }

    const auto sortUnique = [](auto& values) {
        std::sort(values.begin(), values.end());
        values.erase(std::unique(values.begin(), values.end()), values.end());
    };
    for (auto& group : groups) sortUnique(group.members);
    for (auto& [name, gids] : listedIn) sortUnique(gids);

    std::uint64_t bytes = 0;
    for (auto& user : users) {
        user.groups.clear();
        const auto addName = [&](int64_t gid) {
            const auto group = indexOf.find(gid);
            if (group == indexOf.end()) return;

            const auto& name = groups[group->second].name;
            bytes += sizeof(name) + name.size();
            if (bytes <= MAX_USER_GROUPS_BYTES) user.groups.push_back(name);
        };
        addName(user.gid);
        for (const auto gid : listedIn[user.name]) {
            if (gid != user.gid) addName(gid);
        }

        // A few long names listing many users expand far past the file's size.
        if (bytes > MAX_USER_GROUPS_BYTES) {
            for (auto& each : users) each.groups = {};
            return false;
        }
    }
    return true;
}

} // namespace wazuh::container_baseline
