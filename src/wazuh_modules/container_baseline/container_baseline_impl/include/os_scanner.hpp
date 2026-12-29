#pragma once

#include "container_context.hpp"
#include "container_file.hpp"

#include <string>
#include <string_view>
#include <vector>

namespace wazuh::container_baseline {

/// @brief The container image's operating-system identity, read from the
/// container's own os-release(5) file.
///
/// The host row for wazuh-states-inventory-system describes the node; this row
/// describes the *image* distro (debian:12 on an Ubuntu host, etc.), which is
/// what vulnerability detection needs to correlate the container's package rows
/// against the right feed. `kernel` is the host's — containers share it — and
/// is stamped from uname(2) so the row is self-contained for OS+kernel matching.
struct OsBaselineRow : ContainerScoped
{
    std::string name;      ///< NAME= ("Debian GNU/Linux").
    std::string full;      ///< Name and version ("Debian GNU/Linux 12 (bookworm)").
    std::string version;   ///< VERSION=, else VERSION_ID= ("12 (bookworm)").
    std::string major;     ///< Split from the version ("12").
    std::string minor;
    std::string patch;
    std::string build;     ///< BUILD_ID= ("rolling" on Arch Linux).
    std::string codename;  ///< VERSION_CODENAME= ("bookworm").
    std::string platform;  ///< ID= ("debian").
    std::string architecture; ///< The kernel's ("x86_64").
    std::string kernel;    ///< Host kernel release (shared with the container).
};

/// @brief Read the container's os-release files and /etc/centos-release, with
/// the host's parsers. Returns at most one row, or none without an os-release.
[[nodiscard]] std::vector<OsBaselineRow> ScanContainerOs(const std::string& rootfs, ReadProblems& problems);

} // namespace wazuh::container_baseline
