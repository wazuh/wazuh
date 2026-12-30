#pragma once

#include "container_context.hpp"
#include "container_file.hpp"

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace wazuh::container_baseline {

/// @brief What is reported from an account's /etc/shadow entry, never the hash.
/// The defaults are what the host reports for an account that has none.
struct PasswordFields
{
    std::string status;
    std::string hash_algorithm;
    int64_t     last_change{0}; ///< Epoch seconds.
    int64_t     expiration{0};  ///< Epoch seconds; none when not positive.
    int64_t     min_days{0};
    int64_t     max_days{0};
    int64_t     warning_days{0};
    int64_t     inactive_days{0};
};

/// @brief One user account read from a container's own /etc/passwd.
///
/// The UID/GID here are the file's *content* — the container's logical view —
/// which, unlike stat() metadata, is immune to user-namespace remapping: the
/// bytes of /etc/passwd are the same no matter which side of the userns reads
/// them. Field names mirror sysinfo's UsersProvider::genUserJson().
///
/// NOTE(reuse): sysinfo already parses passwd streams (PasswdWrapperLinux::
/// fgetpwent_r, data_provider/src/extended_sources/wrappers/unix/linux/
/// passwd_wrapper.hpp) but its call site hardcodes "/etc/passwd"
/// (users_linux.cpp). That parser is reusable here with a minimal change — a
/// path parameter on UsersProvider::collectLocalUsers() — kept standalone for
/// the spike so the module stays free of the sysinfo link; flag for
/// consolidation when the schema lands (#37203-4).
struct UserBaselineRow : ContainerScoped
{
    std::string name;
    int64_t     uid{0};
    int64_t     gid{0};
    std::string description; ///< GECOS field.
    std::string home;
    std::string shell;
    std::vector<std::string> groups; ///< Filled by ResolveAccountMemberships().
    PasswordFields password;         ///< Filled by ReadPasswordFields().
};

/// @brief One group read from a container's own /etc/group. Same userns
/// immunity note as UserBaselineRow.
///
/// NOTE(reuse): unlike passwd, sysinfo's GroupsProvider is *not* reusable for
/// containers — it enumerates via NSS (getgrent/getgrgid_r, groups_linux.cpp),
/// which libc always resolves against the host's own databases and cannot be
/// pointed at another rootfs. A stream parser is the only host-side option.
struct GroupBaselineRow : ContainerScoped
{
    std::string name;
    int64_t     gid{0};
    std::vector<std::string> members;
};

/// @brief Parse one passwd(5) line ("name:passwd:uid:gid:gecos:home:shell").
/// Follows glibc: the fields after the gid may be missing, the last one keeps
/// any extra ones, spaces are skipped before the name and the ids, and an id too
/// large is capped. Unlike glibc, a NIS "+" or "-" entry needs its ids.
/// @return false for comments, blank lines, or lines without a name / a
///         numeric uid+gid — the row is untouched in that case.
[[nodiscard]] bool ParsePasswdLine(std::string_view line, UserBaselineRow& row);

/// @brief Parse one group(5) line ("name:passwd:gid:member1,member2"), by the
/// same rules. The members may be missing, and spaces before each are skipped.
[[nodiscard]] bool ParseGroupLine(std::string_view line, GroupBaselineRow& row);

/// @brief Read /etc/passwd from the container whose root is `rootfs`
/// ("/proc/<pid>/root"). A distroless/scratch image simply has no such file —
/// that is an empty result, not an error (spike edge-case decision).
[[nodiscard]] std::vector<UserBaselineRow> ScanContainerUsers(const std::string& rootfs, ReadProblems& problems);

/// @brief Read /etc/group. Same absent-file semantics.
[[nodiscard]] std::vector<GroupBaselineRow> ScanContainerGroups(const std::string& rootfs, ReadProblems& problems);

/// @brief Parse one shadow(5) line as glibc does: an empty day count is -1, and
/// the fields after the maximum age may be missing.
/// @return false for comments, blank lines and entries most builds of glibc reject.
[[nodiscard]] bool ParseShadowLine(const std::string& line, std::string& name, PasswordFields& fields);

/// @brief Fill the password fields of `users` from the container's /etc/shadow.
/// It takes no lock, which would create a file inside the container. Separate
/// from ScanContainerUsers(), which the FIM walk also calls for owner names.
void ReadPasswordFields(const std::string& rootfs, std::vector<UserBaselineRow>& users, ReadProblems& problems);

/// @brief Give the rows the membership syscollector reports for the host,
/// which reads it through NSS and cannot be pointed at a container's files:
/// - one group per gid: the first entry names it and later ones are dropped;
/// - a group's members are those of every entry with its gid plus the users
///   whose primary group it is, sorted and without repeats;
/// - a user's groups are its primary group, then the other groups listing it
///   by ascending gid, each named after its first entry; a gid with no group
///   is left out.
/// @return false when the users' groups are past MAX_USER_GROUPS_BYTES in
///         total, and every user's list was left empty instead.
bool ResolveAccountMemberships(std::vector<UserBaselineRow>& users, std::vector<GroupBaselineRow>& groups);

/// @brief Everything reported of a container's users and groups. None of them
/// when one of the files could not be read.
void ScanContainerAccounts(const std::string& rootfs, std::vector<UserBaselineRow>& users,
                           std::vector<GroupBaselineRow>& groups, ReadProblems& problems);

} // namespace wazuh::container_baseline
