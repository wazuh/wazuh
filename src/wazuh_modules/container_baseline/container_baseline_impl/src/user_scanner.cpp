#include "user_scanner.hpp"

#include "container_file.hpp"
#include "extended_sources/users/include/shadowRules.hpp"

#include <algorithm>
#include <cstdint>
#include <cstdlib>
#include <iterator>
#include <limits>
#include <map>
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

/// Reads a day count and the colon after it. As in most builds of glibc, what does
/// not fit 32 bits is capped, which gives -1 like an empty count.
[[nodiscard]] bool TakeDays(const std::string& line, size_t& pos, int64_t& days)
{
    if (pos == line.size()) return false;

    const char* start = line.c_str() + pos;
    char* end = nullptr;
    const unsigned long value = std::strtoul(start, &end, 10);
    if (*end != ':' && *end != '\0') return false;

    const auto capped = static_cast<uint32_t>(std::min<unsigned long>(value, std::numeric_limits<uint32_t>::max()));
    days = end == start ? -1 : static_cast<int32_t>(capped);
    pos  = static_cast<size_t>(end - line.c_str()) + (*end == ':' ? 1 : 0);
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

bool ParseShadowLine(const std::string& line, std::string& name, PasswordFields& fields)
{
    const std::string text{SkipSpaces(std::string_view{line}.substr(0, line.find('\0')))};
    if (IsSkippable(text)) return false;

    const size_t nameEnd = text.find(':');
    if (nameEnd == std::string::npos) return false;
    const size_t passwordEnd = text.find(':', nameEnd + 1);
    if (passwordEnd == std::string::npos) return false;

    int64_t last_change = -1, min = -1, max = -1, warning = -1, inactive = -1, expire = -1;
    size_t  pos = passwordEnd + 1;
    if (!TakeDays(text, pos, last_change) || !TakeDays(text, pos, min) || !TakeDays(text, pos, max)) return false;

    pos = text.size() - SkipSpaces(std::string_view{text}.substr(pos)).size();
    if (pos != text.size()) {
        if (!TakeDays(text, pos, warning) || !TakeDays(text, pos, inactive) || !TakeDays(text, pos, expire)) return false;

        // The reserved field, and nothing after it.
        int64_t flag = 0;
        if (pos != text.size() && (text.find(':', pos) != std::string::npos || !TakeDays(text, pos, flag))) return false;
    }

    // Longer than any real one. Repeated for every account of the same name.
    constexpr size_t kMaxAlgorithmLength = 32;

    const std::string_view password  = std::string_view{text}.substr(nameEnd + 1, passwordEnd - nameEnd - 1);
    const std::string_view algorithm = ShadowRules::hashAlgorithm(password);

    name                  = text.substr(0, nameEnd);
    fields.status         = ShadowRules::passwordStatus(password);
    fields.hash_algorithm = algorithm.size() <= kMaxAlgorithmLength ? std::string{algorithm} : std::string{};
    fields.last_change    = std::max<int64_t>(last_change, 0) * ShadowRules::SECONDS_PER_DAY;
    fields.expiration     = ShadowRules::expirationSeconds(expire);
    fields.min_days       = min;
    fields.max_days       = max;
    fields.warning_days   = warning;
    fields.inactive_days  = inactive;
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

void ReadPasswordFields(const std::string& rootfs, std::vector<UserBaselineRow>& users, ReadProblems& problems)
{
    std::string content;

    const FileState state = ReadContainerFile(rootfs, "/etc/shadow", MAX_ACCOUNTS_FILE_BYTES, content);
    problems.note(state);
    if (state != FileState::Ok) return;

    // Only of users that exist: the file can list any number of other names. A
    // hash table is slow with names chosen to collide.
    std::map<std::string, PasswordFields> byName;
    for (const auto& user : users) byName[user.name];

    std::istringstream file{content};
    std::string line;
    while (std::getline(file, line)) {
        std::string    name;
        PasswordFields fields;
        if (!ParseShadowLine(line, name, fields)) continue;

        // The last entry of a name counts, as on the host.
        if (const auto user = byName.find(name); user != byName.end()) user->second = std::move(fields);
    }

    for (auto& user : users) user.password = byName[user.name];
}

bool ResolveAccountMemberships(std::vector<UserBaselineRow>& users, std::vector<GroupBaselineRow>& groups)
{
    // Only of users that exist, and not a hash table, as in ReadPasswordFields().
    std::map<std::string, std::vector<int64_t>> listedIn;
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

void ScanContainerAccounts(const std::string& rootfs, std::vector<UserBaselineRow>& users,
                           std::vector<GroupBaselineRow>& groups, ReadProblems& problems)
{
    users  = ScanContainerUsers(rootfs, problems);
    groups = ScanContainerGroups(rootfs, problems);
    ReadPasswordFields(rootfs, users, problems);

    // Without one of the files, memberships would be wrong or the password
    // fields would look removed.
    if (problems.failed) {
        users.clear();
        groups.clear();
    }
    if (!ResolveAccountMemberships(users, groups)) problems.refused = true;
}

} // namespace wazuh::container_baseline
