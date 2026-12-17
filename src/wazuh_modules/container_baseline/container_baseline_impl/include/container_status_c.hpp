#pragma once

#include "container_baseline.h"
#include "container_baseline_scanner.hpp"

namespace wazuh::container_baseline
{

    /// @brief The status of one container as the C API hands it to the consumer.
    ///
    /// `container_id` borrows from `status`: the result is valid while `status` is.
    /// Every field the consumer decides on is copied here, so a field added to
    /// ContainerStatus that is left out of this function reaches nobody.
    inline cb_container_status_t ToCStatus(const ContainerStatus& status)
    {
        cb_container_status_t out{};

        out.container_id        = status.container_id.c_str();
        out.partial             = status.partial ? 1 : 0;
        out.row_cap_hit         = status.row_cap_hit ? 1 : 0;
        out.rootfs_unreadable   = status.rootfs_unreadable ? 1 : 0;
        out.paths_rejected      = status.paths_rejected ? 1 : 0;
        out.roots_missing       = status.roots_missing;
        out.roots_scanned       = status.roots_scanned;
        out.netns_host_scoped   = status.netns_host_scoped ? 1 : 0;
        out.netns_unreadable    = status.netns_unreadable ? 1 : 0;
        out.packages_incomplete = status.packages_incomplete ? 1 : 0;
        out.packages_gap_permanent = status.packages_gap_permanent ? 1 : 0;
        return out;
    }

} // namespace wazuh::container_baseline
