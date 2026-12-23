#pragma once

#include "container_context.hpp"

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
    std::string full;      ///< PRETTY_NAME= ("Debian GNU/Linux 12 (bookworm)").
    std::string version;   ///< VERSION_ID= ("12").
    std::string codename;  ///< VERSION_CODENAME= ("bookworm").
    std::string platform;  ///< ID= ("debian").
    std::string family;    ///< ID_LIKE= first token ("debian" on ubuntu).
    std::string kernel;    ///< Host kernel release (shared with the container).
};

/// @brief Parse one os-release(5) "KEY=value" line. Values may be bare or
/// single/double quoted; double-quoted values un-escape \" \\ \$ \`.
/// Exposed for unit testing.
/// @return false for comments, blank lines, or lines without KEY=.
[[nodiscard]] bool ParseOsReleaseLine(std::string_view line, std::string& key, std::string& value);

/// @brief Read /etc/os-release, or /usr/lib/os-release when it does not exist
/// (the documented precedence), from the container whose root is `rootfs`
/// ("/proc/<pid>/root"). A scratch image has neither file — empty result, not
/// an error, same semantics as the other rootfs scanners.
/// @param failed Set when the file could not be read. Never cleared.
/// @return 0 or 1 rows.
[[nodiscard]] std::vector<OsBaselineRow> ScanContainerOs(const std::string& rootfs, bool& failed);

} // namespace wazuh::container_baseline
