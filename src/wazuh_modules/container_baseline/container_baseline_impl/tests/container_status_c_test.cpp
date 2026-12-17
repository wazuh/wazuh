#include "container_status_c.hpp"

#include <gtest/gtest.h>

#include <string>

using wazuh::container_baseline::ContainerStatus;
using wazuh::container_baseline::ToCStatus;

TEST(ToCStatus, CarriesEveryFieldTheConsumerDecidesOn)
{
    ContainerStatus status;
    status.container_id = "abc123";
    status.partial = true;
    status.row_cap_hit = true;
    status.rootfs_unreadable = true;
    status.paths_rejected = true;
    status.roots_missing = 3;
    status.roots_scanned = 5;
    status.netns_host_scoped = true;
    status.netns_unreadable = true;
    status.packages_incomplete = true;
    status.packages_gap_permanent = true;

    const auto out = ToCStatus(status);

    EXPECT_EQ(std::string{out.container_id}, "abc123");
    EXPECT_EQ(out.container_id, status.container_id.c_str()) << "borrowed, not copied";
    EXPECT_EQ(out.partial, 1);
    EXPECT_EQ(out.row_cap_hit, 1);
    EXPECT_EQ(out.rootfs_unreadable, 1);
    EXPECT_EQ(out.paths_rejected, 1);
    EXPECT_EQ(out.roots_missing, 3);
    EXPECT_EQ(out.roots_scanned, 5);
    EXPECT_EQ(out.netns_host_scoped, 1);
    EXPECT_EQ(out.netns_unreadable, 1);
    EXPECT_EQ(out.packages_incomplete, 1);
    EXPECT_EQ(out.packages_gap_permanent, 1);
}

TEST(ToCStatus, ACleanStatusIsAllZero)
{
    ContainerStatus status;
    status.container_id = "abc123";

    const auto out = ToCStatus(status);

    EXPECT_EQ(out.partial, 0);
    EXPECT_EQ(out.row_cap_hit, 0);
    EXPECT_EQ(out.rootfs_unreadable, 0);
    EXPECT_EQ(out.paths_rejected, 0);
    EXPECT_EQ(out.roots_missing, 0);
    EXPECT_EQ(out.roots_scanned, 0);
    EXPECT_EQ(out.netns_host_scoped, 0);
    EXPECT_EQ(out.netns_unreadable, 0);
    EXPECT_EQ(out.packages_incomplete, 0);
    EXPECT_EQ(out.packages_gap_permanent, 0);
}

TEST(ToCStatus, PackagesIncompleteIsIndependentOfPartial)
{
    ContainerStatus status;
    status.packages_incomplete = true;

    const auto out = ToCStatus(status);

    EXPECT_EQ(out.packages_incomplete, 1);
    EXPECT_EQ(out.partial, 0) << "the packages table alone is held back";
}
