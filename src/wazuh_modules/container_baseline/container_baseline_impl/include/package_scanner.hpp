#pragma once

#include "container_context.hpp"
#include "container_file.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace wazuh::container_baseline {

/// @brief One installed package read from a container's own package database.
///
/// Field names mirror the json PackageLinuxHelper::parseDpkg()/parseRpm()
/// emit (data_provider/src/packages/*.h) — those two helpers are reused
/// verbatim, so this struct is just their common key set plus container
/// context. `format` is "deb", "rpm" or "apk".
struct PackageBaselineRow : ContainerScoped
{
    std::string name;
    std::string version;
    std::string architecture;
    std::string description;
    int64_t     size{0};
    std::string vendor;
    std::string install_time;
    std::string category;
    std::string source;
    std::string format;
    std::string priority;  ///< dpkg only.
    std::string multiarch; ///< dpkg only.
};

/// @brief Which package database(s) a rootfs carries. A normal image has
/// exactly one; distroless/scratch has none (empty result, not an error).
enum class PackageDbFormat
{
    Dpkg,        ///< /var/lib/dpkg/status               (Debian, Ubuntu)
    DpkgStatusD, ///< /var/lib/dpkg/status.d/<pkg>       (distroless: one status block per file)
    Apk,         ///< /lib/apk/db/installed              (Alpine)
    RpmSqlite,   ///< /var/lib/rpm/rpmdb.sqlite          (RHEL 9+, Fedora 37+)
    RpmNdb,      ///< /var/lib/rpm/Packages.db, NDB      (openSUSE, SLES)
    RpmBdb,      ///< /var/lib/rpm/Packages, BerkeleyDB  (RHEL 7/8, CentOS)
};

/// @brief Probe `rootfs` (a "/proc/<pid>/root"-style prefix) for known package
/// databases. Order is fixed: dpkg, apk, rpm. Of the rpm formats only the first
/// found is reported, in the order sqlite, ndb, bdb: a converted database can
/// leave its old BDB file behind.
/// A database that exists but cannot be used still counts, so an older one
/// next to it is not read in its place.
[[nodiscard]] std::vector<PackageDbFormat> DetectPackageDbs(const std::string& rootfs);

/// @brief Parse one apk "installed" block (blank-line-separated, one-letter
/// "K:value" lines: P=name V=version A=arch T=description I=size m=maintainer
/// o=origin t=build-time). Exposed for unit testing.
/// @return false if the block has no P (name) line.
[[nodiscard]] bool ParseApkBlock(const std::vector<std::string>& block, PackageBaselineRow& row);

/// @brief Read every installed package from the container whose root is
/// `rootfs` ("/proc/<pid>/root"), across all databases DetectPackageDbs() finds:
///   - dpkg:       PackageLinuxHelper::parseDpkg() reused verbatim (sysinfo's
///                 getDpkgInfo() is equally reusable — it already takes the
///                 status-file path — but linking it drags the python-package
///                 walker and FileSystemWrapper along, so only the parser
///                 header is included and the 20-line block loop is local).
///   - rpm (all backends): BerkeleyRpmDBReader reused verbatim — its blob
///                 parser is backend-agnostic behind IBerkeleyDbWrapper, so the
///                 BDB backend uses sysinfo's BerkeleyDbWrapper (vendored
///                 libdb, already on the shipped stack — contra the options
///                 matrix, which assumed no BDB parser existed), the sqlite
///                 backend a local SqliteRpmDbWrapper over vendored sqlite3
///                 and the NDB backend a local NdbRpmDbWrapper.
///   - apk:        local parser (no apk support exists anywhere in sysinfo).
/// More than MAX_TABLE_ROWS packages are reported as none, and so is an rpm
/// database that returns more than one of the largest size can hold.
[[nodiscard]] std::vector<PackageBaselineRow> ScanContainerPackages(const std::string& rootfs, ReadProblems& problems);

} // namespace wazuh::container_baseline
