#include "package_scanner.hpp"

#include "container_file.hpp"

// Reused verbatim from sysinfo (data_provider) — parse helpers are header-only,
// so including them costs no sysinfo link (see package_scanner.hpp rationale):
//   - PackageLinuxHelper::parseDpkg()  (packageLinuxParserHelper.h)
//   - PackageLinuxHelper::parseRpm()   (packageLinuxRpmParserHelperLegacy.h)
//   - BerkeleyRpmDBReader + BerkeleyDbWrapper (vendored libdb)
#include "berkeleyDbWrapper.h"
#include "berkeleyRpmDbHelper.h"
#include "packageLinuxParserHelper.h"
#include "packageLinuxRpmParserHelperLegacy.h"

#include <sqlite3.h>
#include <stdlib.h>

#include <algorithm>
#include <cstring>
#include <filesystem>
#include <memory>
#include <sstream>
#include <string>
#include <vector>

namespace wazuh::container_baseline {

namespace {

constexpr auto kDpkgStatusPath   = "/var/lib/dpkg/status";
constexpr auto kDpkgStatusDDir   = "/var/lib/dpkg/status.d";
constexpr auto kApkInstalledPath = "/lib/apk/db/installed";

// rpm keeps its db under /var/lib/rpm classically; newer Fedora moved it to
// /usr/lib/sysimage/rpm with /var/lib/rpm a symlink there. The first probe
// follows that link; the second covers an image that ships only the sysimage
// location. First hit wins so a symlinked layout is never scanned twice.
constexpr const char* kRpmSqliteProbes[] = {"/var/lib/rpm/rpmdb.sqlite", "/usr/lib/sysimage/rpm/rpmdb.sqlite"};
constexpr const char* kRpmBdbProbes[]    = {"/var/lib/rpm/Packages", "/usr/lib/sysimage/rpm/Packages"};

/// The agent failed to read a database, as opposed to the database being unusable.
struct ReadFailure : std::runtime_error
{
    using std::runtime_error::runtime_error;
};

/// @return false when there is nothing to use: absent, or refused.
bool Usable(FileState state, const std::string& path)
{
    if (state == FileState::Error) throw ReadFailure{"Failed to read '" + path + "'"};
    return state == FileState::Ok;
}

/// Counts what exists even when it cannot be used, so a refused database never
/// falls through to another location or format.
[[nodiscard]] bool Exists(const std::string& rootfs, const std::string& path)
{
    return FindContainerPath(rootfs, path).state != FileState::Absent;
}

[[nodiscard]] std::string FirstExisting(const std::string& rootfs, const char* const (&probes)[2])
{
    for (const auto* probe : probes) {
        if (Exists(rootfs, probe)) return probe;
    }
    return {};
}

/// sqlite's unix VFS canonicalizes the database path (symlinks fully
/// resolved), and /proc/<pid>/root is a magic symlink to the container's "/":
/// canonicalization collapses the path onto the *host's* filesystem, where it
/// doesn't exist — sqlite3_open_v2() on the /proc path fails outright, even
/// though plain open()/read() on it works. The db is therefore copied to a
/// private temp dir and opened there. That also solves two problems a direct
/// open would have anyway: no lock/journal side-files ever touch the
/// container's rootfs (which may be a read-only layer), and a pending -wal
/// left by rpm can be applied, since the copy is ours to write.
class TempDbCopy final
{
    public:
        TempDbCopy(const std::string& rootfs, const std::string& db_path)
        {
            char tmpl[] = "/tmp/wazuh_cbaseline_rpmdb_XXXXXX";
            if (::mkdtemp(tmpl) == nullptr) {
                throw ReadFailure{"Failed to create temp dir for rpmdb copy"};
            }
            m_dir.path = tmpl;
            m_copy     = m_dir.path + "/rpmdb.sqlite";

            std::uint64_t db_size  = 0;
            std::uint64_t wal_size = 0;
            const auto    wal_path = db_path + "-wal"; // optional sidecar.

            if (!Usable(CopyContainerFile(rootfs, db_path, MAX_RPM_DB_BYTES, m_copy, db_size), db_path)) {
                throw std::runtime_error{"Unusable rpmdb '" + db_path + "'"};
            }

            const auto wal = CopyContainerFile(rootfs, wal_path, MAX_RPM_DB_BYTES - db_size, m_copy + "-wal", wal_size);

            if (wal != FileState::Absent && !Usable(wal, wal_path)) {
                throw std::runtime_error{"Unusable rpmdb '" + wal_path + "'"};
            }
        }

        TempDbCopy(const TempDbCopy&) = delete;
        TempDbCopy& operator=(const TempDbCopy&) = delete;

        [[nodiscard]] const std::string& path() const noexcept { return m_copy; }

    private:
        // Its own object, so a constructor that throws still removes the copy.
        struct TempDir
        {
            std::string path;

            ~TempDir()
            {
                std::error_code ec;
                if (!path.empty()) std::filesystem::remove_all(path, ec);
            }
        };

        TempDir     m_dir;
        std::string m_copy;
};

/// Serves rpmdb.sqlite package-header blobs through the same one-method
/// interface BerkeleyDbWrapper implements, so BerkeleyRpmDBReader's
/// backend-agnostic header-blob parser handles both RPM backends unchanged.
class SqliteRpmDbWrapper final : public IBerkeleyDbWrapper
{
    public:
        SqliteRpmDbWrapper(const std::string& rootfs, const std::string& db_path)
            : m_temp_copy{rootfs, db_path}
        {
            sqlite3* db = nullptr;

            // READWRITE on the private copy: lets sqlite recover/apply the
            // copied -wal, which a read-only open is not allowed to do.
            if (sqlite3_open_v2(m_temp_copy.path().c_str(), &db, SQLITE_OPEN_READWRITE, nullptr) != SQLITE_OK) {
                const std::string msg = (db != nullptr) ? sqlite3_errmsg(db) : "out of memory";
                sqlite3_close(db);
                throw std::runtime_error{"Failed to open rpmdb '" + db_path + "': " + msg};
            }
            m_db.reset(db);

            sqlite3_stmt* stmt = nullptr;

            if (sqlite3_prepare_v2(m_db.get(), "SELECT blob FROM Packages ORDER BY hnum;", -1, &stmt, nullptr) !=
                    SQLITE_OK) {
                throw std::runtime_error{"Failed to query rpmdb '" + db_path + "': " + sqlite3_errmsg(m_db.get())};
            }
            m_stmt.reset(stmt);
        }

        int32_t getRow(DBT& key, DBT& data) override
        {
            std::memset(&key, 0, sizeof(DBT));
            std::memset(&data, 0, sizeof(DBT));

            // BerkeleyRpmDBReader unconditionally skips the first row it reads
            // (the BDB Packages file starts with a metadata record). sqlite has
            // no such record, so serve one synthetic empty row for that skip.
            if (m_synthetic_first_row) {
                m_synthetic_first_row = false;
                return 0;
            }

            if (sqlite3_step(m_stmt.get()) != SQLITE_ROW) return 1; // non-zero = cursor end.

            const auto* blob = sqlite3_column_blob(m_stmt.get(), 0);
            const auto  size = sqlite3_column_bytes(m_stmt.get(), 0);
            if (blob == nullptr || size <= 0) return getRow(key, data); // NULL blob row: skip to the next.

            m_current_blob.assign(static_cast<const uint8_t*>(blob), static_cast<const uint8_t*>(blob) + size);
            data.data = m_current_blob.data();
            data.size = static_cast<u_int32_t>(m_current_blob.size());
            return 0;
        }

    private:
        struct SqliteCloser
        {
            void operator()(sqlite3* db) const { sqlite3_close(db); }
            void operator()(sqlite3_stmt* stmt) const { sqlite3_finalize(stmt); }
        };

        TempDbCopy                                  m_temp_copy;
        std::unique_ptr<sqlite3, SqliteCloser>      m_db;
        std::unique_ptr<sqlite3_stmt, SqliteCloser> m_stmt;
        std::vector<uint8_t>                        m_current_blob;
        bool                                        m_synthetic_first_row{true};
};

[[nodiscard]] std::string JsonField(const nlohmann::json& j, const char* key)
{
    const auto it = j.find(key);
    if (it == j.end() || !it->is_string()) return {};
    auto value = it->get<std::string>();
    return (value == UNKNOWN_VALUE) ? std::string{} : value; // sysinfo's "unknown" is a single space.
}

[[nodiscard]] PackageBaselineRow RowFromHelperJson(const nlohmann::json& j, std::string format)
{
    PackageBaselineRow row;
    row.name         = JsonField(j, "name");
    row.version      = JsonField(j, "version_"); // dbsync column name, both helpers emit it.
    row.architecture = JsonField(j, "architecture");
    row.description  = JsonField(j, "description");
    row.size         = j.value("size", static_cast<int64_t>(0));
    row.vendor       = JsonField(j, "vendor");
    row.install_time = JsonField(j, "installed");
    row.category     = JsonField(j, "category");
    row.source       = JsonField(j, "source");
    row.format       = std::move(format);
    return row;
}

void ScanDpkg(const std::string& rootfs, std::vector<PackageBaselineRow>& out)
{
    std::string content;
    if (!Usable(ReadContainerFile(rootfs, kDpkgStatusPath, MAX_PACKAGE_LIST_BYTES, content), kDpkgStatusPath)) return;
    std::istringstream file{content};

    // Same block-splitting shape as sysinfo's getDpkgInfo() — that function is
    // directly reusable (it takes the status-file path), but compiling its TU
    // drags FileSystemWrapper + the python-package walker into this module, so
    // the 20-line loop lives here and the actual parser is the reused one.
    std::string line;
    std::vector<std::string> block;

    const auto flush = [&out, &block]() {
        if (block.empty()) return;
        try {
            if (auto pkg = PackageLinuxHelper::parseDpkg(block); !pkg.empty()) {
                out.push_back(RowFromHelperJson(pkg, "deb"));
            }
        } catch (...) {
            // A malformed block (no Status field, non-numeric size) aborts that
            // package only, never the scan.
        }
        block.clear();
    };

    while (out.size() <= MAX_TABLE_ROWS && std::getline(file, line)) {
        if (line.empty()) {
            flush();
        } else if (!block.empty() && line.front() == ' ') {
            block.back() += "\n" + line; // continuation (multi-line Description).
        } else {
            block.push_back(line);
        }
    }
    flush();
}

void ScanDpkgStatusD(const std::string& rootfs, std::vector<PackageBaselineRow>& out)
{
    // Distroless images ship no /var/lib/dpkg/status; each package instead has
    // its own status-format file under status.d/ (usually without a Status
    // line, since dpkg itself never ran). parseDpkg() requires an installed Status,
    // so a synthetic Status line is appended when the block lacks one — every
    // file present in status.d/ is an installed package by construction.
    std::vector<std::string> names;
    if (!Usable(ListContainerDirectory(rootfs, kDpkgStatusDDir, names), kDpkgStatusDDir)) return;

    std::uint64_t remaining = MAX_DIRECTORY_FILES_BYTES;

    for (const auto& name : names) {
        if (std::filesystem::path{name}.extension() == ".md5sums") continue; // checksum sidecars, not package blocks.

        const auto path = std::string{kDpkgStatusDDir} + "/" + name;
        std::string content;
        if (!Usable(ReadContainerFile(rootfs, path, std::min(MAX_SMALL_FILE_BYTES, remaining), content), path)) continue;
        remaining -= content.size();

        std::istringstream file{content};
        std::string line;
        std::vector<std::string> block;
        bool has_status = false;

        while (std::getline(file, line)) {
            if (line.empty()) continue; // one package per file: blank lines never split.
            if (!block.empty() && line.front() == ' ') {
                block.back() += "\n" + line;
            } else {
                has_status = has_status || line.rfind("Status:", 0) == 0;
                block.push_back(line);
            }
        }

        if (block.empty()) continue;
        if (!has_status) block.emplace_back("Status: install ok installed");

        try {
            if (auto pkg = PackageLinuxHelper::parseDpkg(block); !pkg.empty()) {
                out.push_back(RowFromHelperJson(pkg, "deb"));
            }
        } catch (...) {
            // Same per-package containment as the classic status file.
        }
    }
}

void ScanRpm(std::shared_ptr<IBerkeleyDbWrapper> wrapper, std::vector<PackageBaselineRow>& out)
{
    BerkeleyRpmDBReader reader{std::move(wrapper)};

    for (auto row_str = reader.getNext(); !row_str.empty() && out.size() <= MAX_TABLE_ROWS; row_str = reader.getNext()) {
        try {
            if (auto pkg = PackageLinuxHelper::parseRpm(row_str); !pkg.empty()) {
                out.push_back(RowFromHelperJson(pkg, "rpm"));
            }
        } catch (...) {
            // Same per-package containment as dpkg.
        }
    }
}

void ScanRpmBdb(const std::string& rootfs, std::vector<PackageBaselineRow>& out)
{
    const auto path  = FirstExisting(rootfs, kRpmBdbProbes);
    const auto found = FindContainerPath(rootfs, path);
    if (!Usable(found.state, path)) return;

    // Berkeley DB opens it by name, so it is checked here. A procfs file
    // reports size 0.
    const auto size = static_cast<std::uint64_t>(found.st.st_size);
    if (!S_ISREG(found.st.st_mode) || size == 0 || size > MAX_RPM_DB_BYTES) return;

    ScanRpm(std::make_shared<BerkeleyDbWrapper>("/proc/self/fd/" + std::to_string(found.fd.get())), out);
}

void ScanApk(const std::string& rootfs, std::vector<PackageBaselineRow>& out)
{
    std::string content;
    if (!Usable(ReadContainerFile(rootfs, kApkInstalledPath, MAX_PACKAGE_LIST_BYTES, content), kApkInstalledPath)) return;
    std::istringstream file{content};

    std::string line;
    std::vector<std::string> block;

    const auto flush = [&out, &block]() {
        if (block.empty()) return;
        PackageBaselineRow row;
        if (ParseApkBlock(block, row)) out.push_back(std::move(row));
        block.clear();
    };

    while (out.size() <= MAX_TABLE_ROWS && std::getline(file, line)) {
        if (line.empty()) {
            flush();
        } else {
            block.push_back(line);
        }
    }
    flush();
}

} // namespace

bool ParseApkBlock(const std::vector<std::string>& block, PackageBaselineRow& row)
{
    row = PackageBaselineRow{};
    row.format = "apk";

    for (const auto& line : block) {
        if (line.size() < 2 || line[1] != ':') continue;
        const auto value = line.substr(2);

        switch (line.front()) {
            case 'P': row.name = value; break;
            case 'V': row.version = value; break;
            case 'A': row.architecture = value; break;
            case 'T': row.description = value; break;
            case 'm': row.vendor = value; break;
            case 'o': row.source = value; break;
            case 'I':
                try {
                    row.size = std::stoll(value);
                } catch (...) {
                    row.size = 0;
                }
                break;
            default: break; // dependency/checksum lines are not inventory fields.
        }
    }

    return !row.name.empty();
}

std::vector<PackageDbFormat> DetectPackageDbs(const std::string& rootfs)
{
    std::vector<PackageDbFormat> found;

    if (Exists(rootfs, kDpkgStatusPath)) {
        found.push_back(PackageDbFormat::Dpkg);
    } else if (Exists(rootfs, kDpkgStatusDDir)) {
        found.push_back(PackageDbFormat::DpkgStatusD);
    }
    if (Exists(rootfs, kApkInstalledPath)) found.push_back(PackageDbFormat::Apk);

    if (!FirstExisting(rootfs, kRpmSqliteProbes).empty()) {
        found.push_back(PackageDbFormat::RpmSqlite);
    } else if (!FirstExisting(rootfs, kRpmBdbProbes).empty()) {
        // rpm ≥ 4.16 may leave a stale BDB Packages file next to rpmdb.sqlite;
        // BDB is only the truth when no sqlite db exists.
        found.push_back(PackageDbFormat::RpmBdb);
    }

    return found;
}

std::vector<PackageBaselineRow> ScanContainerPackages(const std::string& rootfs, bool& failed)
{
    std::vector<PackageBaselineRow> out;

    for (const auto format : DetectPackageDbs(rootfs)) {
        try {
            switch (format) {
                case PackageDbFormat::Dpkg:
                    ScanDpkg(rootfs, out);
                    break;
                case PackageDbFormat::DpkgStatusD:
                    ScanDpkgStatusD(rootfs, out);
                    break;
                case PackageDbFormat::Apk:
                    ScanApk(rootfs, out);
                    break;
                case PackageDbFormat::RpmSqlite:
                    ScanRpm(std::make_shared<SqliteRpmDbWrapper>(rootfs, FirstExisting(rootfs, kRpmSqliteProbes)), out);
                    break;
                case PackageDbFormat::RpmBdb:
                    ScanRpmBdb(rootfs, out);
                    break;
            }
        } catch (const ReadFailure&) {
            failed = true;
        } catch (...) {
            // A corrupt database yields whatever was parsed before the
            // failure; other databases (and the rest of the baseline) go on.
        }
    }

    if (out.size() > MAX_TABLE_ROWS) out.clear();
    return out;
}

} // namespace wazuh::container_baseline
