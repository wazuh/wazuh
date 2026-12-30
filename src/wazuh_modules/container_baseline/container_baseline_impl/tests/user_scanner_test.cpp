#include "user_scanner.hpp"

#include <gtest/gtest.h>

#include <initializer_list>
#include <string>
#include <vector>

using wazuh::container_baseline::ReadProblems;
using wazuh::container_baseline::GroupBaselineRow;
using wazuh::container_baseline::ParseGroupLine;
using wazuh::container_baseline::ParsePasswdLine;
using wazuh::container_baseline::ParseShadowLine;
using wazuh::container_baseline::PasswordFields;
using wazuh::container_baseline::ResolveAccountMemberships;
using wazuh::container_baseline::UserBaselineRow;

namespace {

std::vector<UserBaselineRow> Users(std::initializer_list<const char*> lines)
{
    std::vector<UserBaselineRow> rows;
    for (const auto* line : lines) {
        UserBaselineRow row;
        EXPECT_TRUE(ParsePasswdLine(line, row)) << line;
        rows.push_back(row);
    }
    return rows;
}

std::vector<GroupBaselineRow> Groups(std::initializer_list<const char*> lines)
{
    std::vector<GroupBaselineRow> rows;
    for (const auto* line : lines) {
        GroupBaselineRow row;
        EXPECT_TRUE(ParseGroupLine(line, row)) << line;
        rows.push_back(row);
    }
    return rows;
}

} // namespace

TEST(ParsePasswdLine, ParsesStandardEntry)
{
    UserBaselineRow row;
    ASSERT_TRUE(ParsePasswdLine("root:x:0:0:root:/root:/bin/bash", row));
    EXPECT_EQ(row.name, "root");
    EXPECT_EQ(row.uid, 0);
    EXPECT_EQ(row.gid, 0);
    EXPECT_EQ(row.description, "root");
    EXPECT_EQ(row.home, "/root");
    EXPECT_EQ(row.shell, "/bin/bash");
}

TEST(ParsePasswdLine, ParsesNologinServiceAccount)
{
    UserBaselineRow row;
    ASSERT_TRUE(ParsePasswdLine("nginx:x:101:101:nginx user,,,:/nonexistent:/usr/sbin/nologin", row));
    EXPECT_EQ(row.name, "nginx");
    EXPECT_EQ(row.uid, 101);
    EXPECT_EQ(row.gid, 101);
    EXPECT_EQ(row.description, "nginx user,,,");
    EXPECT_EQ(row.shell, "/usr/sbin/nologin");
}

TEST(ParsePasswdLine, ParsesEmptyGecosAndShell)
{
    UserBaselineRow row;
    ASSERT_TRUE(ParsePasswdLine("bin:x:1:1::/bin:", row));
    EXPECT_EQ(row.name, "bin");
    EXPECT_TRUE(row.description.empty());
    EXPECT_TRUE(row.shell.empty());
}

TEST(ParsePasswdLine, RejectsBlankLine)
{
    UserBaselineRow row;
    EXPECT_FALSE(ParsePasswdLine("", row));
}

TEST(ParsePasswdLine, RejectsComment)
{
    UserBaselineRow row;
    EXPECT_FALSE(ParsePasswdLine("# a comment", row));
}

TEST(ParsePasswdLine, RejectsWrongFieldCount)
{
    UserBaselineRow row;
    EXPECT_FALSE(ParsePasswdLine("root", row));
    EXPECT_FALSE(ParsePasswdLine("root:x:0", row));
}

// The accepted lines of these tests, and their values, are glibc's.
TEST(ParsePasswdLine, AcceptsMissingAndExtraFields)
{
    UserBaselineRow row;
    ASSERT_TRUE(ParsePasswdLine("bob:x:1000:100", row));
    EXPECT_EQ(row.uid, 1000);
    EXPECT_EQ(row.gid, 100);
    EXPECT_EQ(row.description + row.home + row.shell, "");

    ASSERT_TRUE(ParsePasswdLine("bob:x:1000:100:Bob:/home/bob:/bin/sh:extra", row));
    EXPECT_EQ(row.home, "/home/bob");
    EXPECT_EQ(row.shell, "/bin/sh:extra");
}

TEST(ParsePasswdLine, SkipsSpacesBeforeTheNameAndTheIds)
{
    UserBaselineRow row;
    ASSERT_TRUE(ParsePasswdLine(" \tbob : x: 1000:\t100: Bob: /home/bob: /bin/sh ", row));
    EXPECT_EQ(row.name, "bob ");
    EXPECT_EQ(row.uid, 1000);
    EXPECT_EQ(row.gid, 100);
    EXPECT_EQ(row.description, " Bob");
    EXPECT_EQ(row.home, " /home/bob");
    EXPECT_EQ(row.shell, " /bin/sh ");
    EXPECT_FALSE(ParsePasswdLine("bob:x:1000 :100:::", row));
    EXPECT_FALSE(ParsePasswdLine("  # a comment", row));
    EXPECT_FALSE(ParsePasswdLine("  ", row));
}

// As upstream glibc; Debian's and Ubuntu's drop these entries.
TEST(ParsePasswdLine, CapsIdsOutOfRange)
{
    UserBaselineRow row;
    ASSERT_TRUE(ParsePasswdLine("bob:x:-1:4294967296:::", row));
    EXPECT_EQ(row.uid, 4294967295);
    EXPECT_EQ(row.gid, 4294967295);
    ASSERT_TRUE(ParsePasswdLine("bob:x:4294967294:99999999999999999999999:::", row));
    EXPECT_EQ(row.uid, 4294967294);
    EXPECT_EQ(row.gid, 4294967295);
}

TEST(ParsePasswdLine, RejectsNonNumericIds)
{
    UserBaselineRow row;
    EXPECT_FALSE(ParsePasswdLine("root:x:zero:0:root:/root:/bin/bash", row));
    EXPECT_FALSE(ParsePasswdLine("root:x:0:0abc:root:/root:/bin/bash", row));
}

TEST(ParsePasswdLine, RejectsEmptyName)
{
    UserBaselineRow row;
    EXPECT_FALSE(ParsePasswdLine(":x:0:0:root:/root:/bin/bash", row));
}

TEST(ParseGroupLine, ParsesEntryWithMembers)
{
    GroupBaselineRow row;
    ASSERT_TRUE(ParseGroupLine("adm:x:4:syslog,ubuntu", row));
    EXPECT_EQ(row.name, "adm");
    EXPECT_EQ(row.gid, 4);
    ASSERT_EQ(row.members.size(), 2u);
    EXPECT_EQ(row.members[0], "syslog");
    EXPECT_EQ(row.members[1], "ubuntu");
}

TEST(ParseGroupLine, ParsesEntryWithoutMembers)
{
    GroupBaselineRow row;
    ASSERT_TRUE(ParseGroupLine("root:x:0:", row));
    EXPECT_EQ(row.name, "root");
    EXPECT_EQ(row.gid, 0);
    EXPECT_TRUE(row.members.empty());
}

TEST(ParseGroupLine, RejectsWrongFieldCount)
{
    GroupBaselineRow row;
    EXPECT_FALSE(ParseGroupLine("root", row));
    EXPECT_FALSE(ParseGroupLine("root:x", row));
    EXPECT_FALSE(ParseGroupLine("root:x:", row));
}

TEST(ParseGroupLine, AcceptsAMissingMemberList)
{
    GroupBaselineRow row;
    row.members = {"stale"};
    ASSERT_TRUE(ParseGroupLine("three:x:20", row));
    EXPECT_EQ(row.name, "three");
    EXPECT_EQ(row.gid, 20);
    EXPECT_TRUE(row.members.empty());
}

TEST(ParseGroupLine, SkipsSpacesBeforeEachMember)
{
    GroupBaselineRow row;
    ASSERT_TRUE(ParseGroupLine(" wheel:x: 10:alice, bob,, ,\tcarol ", row));
    EXPECT_EQ(row.name, "wheel");
    EXPECT_EQ(row.gid, 10);
    EXPECT_EQ(row.members, (std::vector<std::string>{"alice", "bob", "carol "}));
}

TEST(ParseGroupLine, EndsTheLineAtANulByte)
{
    using namespace std::string_view_literals;
    GroupBaselineRow row;
    ASSERT_TRUE(ParseGroupLine("wheel:x:+10\0:alice"sv, row));
    EXPECT_EQ(row.gid, 10);
    EXPECT_TRUE(row.members.empty());
}

TEST(ParseGroupLine, KeepsExtraFieldsInTheMemberList)
{
    GroupBaselineRow row;
    ASSERT_TRUE(ParseGroupLine("wheel:x:10:alice:x,bob", row));
    EXPECT_EQ(row.members, (std::vector<std::string>{"alice:x", "bob"}));
}

TEST(ParseGroupLine, RejectsNonNumericGid)
{
    GroupBaselineRow row;
    EXPECT_FALSE(ParseGroupLine("root:x:g0:", row));
}

TEST(ParseShadowLine, DerivesTheStatusAndTheAlgorithm)
{
    const std::string longField(1 << 20, 'a'); // a recursive match would overflow the stack.
    const std::vector<std::vector<std::string>> cases
    {
        // The password field, its status and its algorithm.
        {"", "empty", ""},
        {"!!", "not_set", ""},
        {"!", "locked", ""},
        {"*", "locked", ""},
        {"x", "locked", ""},
        {"!$6$salt$hash", "locked", "6"},
        {"!!$y$j9T$salt$hash", "locked", "y"},
        {"$1$salt$hash", "active", "1"},
        {"$2b$10$hash", "active", "2b"},
        {"$argon2id$v=19$hash", "active", "argon2id"},
        {"ab8sVl2DbyLHM", "active", ""},
        {"$6", "active", ""},
        {"$$hash", "active", ""},
        {"$" + longField + "$", "active", ""},
        {"!" + longField, "locked", ""},
    };

    for (const auto& each : cases)
    {
        std::string name;
        PasswordFields fields;
        ASSERT_TRUE(ParseShadowLine("u:" + each[0] + ":20000:0:99999:7:::", name, fields)) << each[0].substr(0, 40);
        EXPECT_EQ(name, "u");
        EXPECT_EQ(fields.status, each[1]) << each[0].substr(0, 40);
        EXPECT_EQ(fields.hash_algorithm, each[2]) << each[0].substr(0, 40);
    }
}

TEST(ParseShadowLine, ReadsTheDaysAsTheHostDoes)
{
    std::string name;
    PasswordFields fields;

    ASSERT_TRUE(ParseShadowLine("u:!:20228:1:99999:7:30:20819:", name, fields));
    EXPECT_EQ(fields.last_change, 1747699200);
    EXPECT_EQ(fields.min_days, 1);
    EXPECT_EQ(fields.max_days, 99999);
    EXPECT_EQ(fields.warning_days, 7);
    EXPECT_EQ(fields.inactive_days, 30);
    EXPECT_EQ(fields.expiration, 1798761600);

    // Empty counts.
    ASSERT_TRUE(ParseShadowLine("u:!:::::::", name, fields));
    EXPECT_EQ(fields.last_change, 0);
    EXPECT_EQ(fields.min_days, -1);
    EXPECT_EQ(fields.max_days, -1);
    EXPECT_EQ(fields.warning_days, -1);
    EXPECT_EQ(fields.inactive_days, -1);
    EXPECT_EQ(fields.expiration, -1);

    // Past 2038, and past 32 bits.
    ASSERT_TRUE(ParseShadowLine("u:!:99999999999:0:0:7::24856:", name, fields));
    EXPECT_EQ(fields.last_change, 0);
    EXPECT_EQ(fields.expiration, -1);
}

TEST(ParseShadowLine, RejectsWhatGlibcRejects)
{
    std::string name;
    PasswordFields fields;

    for (const std::string line : {"", "# u:!:1:2:3:4:5:6:", "u", "u:!", "u:!:", "u:!:1:2", "u:!:a:0:0:7:::", "u:!:1:2:3:4", "u:!:1:2:3:4:5:6:7:8"})
    {
        EXPECT_FALSE(ParseShadowLine(line, name, fields)) << line;
    }
}

TEST(ScanContainerUsers, MissingRootfsYieldsEmpty)
{
    ReadProblems problems;
    EXPECT_TRUE(wazuh::container_baseline::ScanContainerUsers("/proc/-1/root", problems).empty());
    EXPECT_FALSE(problems.failed);
}

TEST(ScanContainerGroups, MissingRootfsYieldsEmpty)
{
    ReadProblems problems;
    EXPECT_TRUE(wazuh::container_baseline::ScanContainerGroups("/proc/-1/root", problems).empty());
    EXPECT_FALSE(problems.failed);
}

TEST(ResolveAccountMemberships, FindsAMemberListedAfterASpace)
{
    std::vector<UserBaselineRow> users = Users({"bob:x:1000:1000::/home/bob:/bin/sh"});
    std::vector<GroupBaselineRow> groups = Groups({"wheel:x:10:alice, bob"});

    ResolveAccountMemberships(users, groups);

    EXPECT_EQ(users[0].groups, (std::vector<std::string>{"wheel"}));
}

// Groups out of gid order and a duplicated gid, as the host's syscollector reports them.
TEST(ResolveAccountMemberships, MatchesTheHostForTheSameFiles)
{
    auto users = Users({"u:x:1000:1000::/home/u:/bin/sh", "p:x:1001:4000::/home/p:/bin/sh"});
    auto groups = Groups({"u:x:1000:", "zz:x:5000:u", "aa:x:3000:u", "dup1:x:4000:", "dup2:x:4000:u",
                          "other:x:2000:u"});

    ResolveAccountMemberships(users, groups);

    EXPECT_EQ(users[0].groups, (std::vector<std::string>{"u", "other", "aa", "dup1", "zz"}));
    EXPECT_EQ(users[1].groups, (std::vector<std::string>{"dup1"}));

    ASSERT_EQ(groups.size(), 5u);
    EXPECT_EQ(groups[0].name, "u");
    EXPECT_EQ(groups[0].members, (std::vector<std::string>{"u"}));
    EXPECT_EQ(groups[3].name, "dup1");
    EXPECT_EQ(groups[3].members, (std::vector<std::string>{"p", "u"}));
    EXPECT_EQ(groups[4].name, "other");
}

TEST(ResolveAccountMemberships, AGroupListsItsPrimaryUsersSortedAndOnce)
{
    auto users = Users({"c:x:3:10::/:/bin/sh", "b:x:2:10::/:/bin/sh"});
    auto groups = Groups({"g:x:10:b,a,a"});

    ResolveAccountMemberships(users, groups);

    EXPECT_EQ(groups[0].members, (std::vector<std::string>{"a", "b", "c"}));
    EXPECT_EQ(users[1].groups, (std::vector<std::string>{"g"}));
}

TEST(ResolveAccountMemberships, UsersGroupsPastTheLimitAreLeftEmpty)
{
    // 1,000 users in a group whose name is 100 KB: 100 MB of group lists.
    std::vector<UserBaselineRow> users(1000);
    for (std::size_t i = 0; i < users.size(); ++i)
    {
        users[i].name = "u" + std::to_string(i);
        users[i].gid  = 10;
    }
    const std::string group = std::string(100000, 'g') + ":x:10:";
    auto groups = Groups({group.c_str()});

    EXPECT_FALSE(ResolveAccountMemberships(users, groups));
    for (const auto& user : users) EXPECT_TRUE(user.groups.empty());
    ASSERT_EQ(groups.size(), 1u);
    EXPECT_EQ(groups[0].members.size(), 1000u);
}

TEST(ResolveAccountMemberships, APrimaryGidWithNoGroupIsLeftOut)
{
    auto users = Users({"q:x:1:7777::/:/bin/sh"});
    auto groups = Groups({"aa:x:3000:q"});

    ResolveAccountMemberships(users, groups);

    EXPECT_EQ(users[0].groups, (std::vector<std::string>{"aa"}));
    EXPECT_EQ(groups[0].members, (std::vector<std::string>{"q"}));
}
