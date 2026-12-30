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
#include <zlib.h>

#include <algorithm>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <fstream>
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
constexpr const char* kRpmNdbProbes[]    = {"/var/lib/rpm/Packages.db", "/usr/lib/sysimage/rpm/Packages.db"};
constexpr const char* kRpmBdbProbes[]    = {"/var/lib/rpm/Packages", "/usr/lib/sysimage/rpm/Packages"};

constexpr std::chrono::seconds kSqliteTimeLimit{30};

/// A file we do not use: an unexpected type, or over a limit.
struct RefusedFile : std::runtime_error
{
    using std::runtime_error::runtime_error;
};

/// A database holds more than we read. Its packages are reported as none.
struct OverLimit : std::runtime_error
{
    using std::runtime_error::runtime_error;
};

/// @return false when it is absent.
bool Usable(FileState state, const std::string& path)
{
    if (state == FileState::Error) throw std::runtime_error{"Failed to read '" + path + "'"};
    if (state == FileState::Refused) throw RefusedFile{"Refused '" + path + "'"};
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
/// left by rpm can be applied, since the copy is ours to write. The other
/// formats read a copy too, so the container cannot change it once it is checked.
class TempDbCopy final
{
    public:
        TempDbCopy(const std::string& rootfs, const std::string& db_path)
        {
            char tmpl[] = "/tmp/wazuh_cbaseline_rpmdb_XXXXXX";
            if (::mkdtemp(tmpl) == nullptr) {
                throw std::runtime_error{"Failed to create temp dir for rpmdb copy"};
            }
            m_dir.path = tmpl;
            m_copy     = m_dir.path + "/rpmdb";

            std::uint64_t db_size  = 0;
            std::uint64_t wal_size = 0;
            const auto    wal_path = db_path + "-wal"; // optional sidecar.

            if (!Usable(CopyContainerFile(rootfs, db_path, MAX_RPM_DB_BYTES, m_copy, db_size), db_path)) {
                throw std::runtime_error{"No rpmdb '" + db_path + "'"};
            }

            const auto wal = CopyContainerFile(rootfs, wal_path, MAX_RPM_DB_BYTES - db_size, m_copy + "-wal", wal_size);

            static_cast<void>(Usable(wal, wal_path));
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
                if (path.empty()) return;

                // By name: listing the directory fails when the agent has no
                // descriptors left. The last three are sqlite's.
                for (const auto* name : {"/rpmdb", "/rpmdb-wal", "/rpmdb-shm", "/rpmdb-journal"}) {
                    ::unlink((path + name).c_str());
                }
                ::rmdir(path.c_str());
            }
        };

        TempDir     m_dir;
        std::string m_copy;
};

/// Whether every chain of linked pages in a Berkeley DB hash file ends. libdb
/// follows them inside a single call, which never returns on a cycle and reads
/// a whole record into memory, so one over the limit is refused here.
[[nodiscard]] bool BdbChainsEnd(const std::string& path)
{
    constexpr std::size_t kPageHeaderSize = 26;
    constexpr std::size_t kMetaSize       = 76;
    constexpr uint32_t    kHashMagic      = 0x061561;
    constexpr uint8_t     kUnused = 0, kHashUnsorted = 2, kOverflow = 7, kHashMeta = 8, kHash = 13;

    std::ifstream file{path, std::ios::binary};
    char          header[kMetaSize];
    if (!file.read(header, sizeof(header))) return false;

    const auto word = [&header](std::size_t offset) {
        uint32_t value = 0;
        std::memcpy(&value, header + offset, sizeof(value));
        return value;
    };

    // rpm writes in the byte order of its host, which is the container's.
    const auto pageSize  = word(20);
    const auto maxBucket = word(72);
    if (word(12) != kHashMagic || pageSize < 512 || pageSize > 65536 || (pageSize & (pageSize - 1)) != 0) return false;

    std::error_code ec;
    const auto pages = static_cast<uint32_t>(std::filesystem::file_size(path, ec) / pageSize);
    if (ec || maxBucket >= pages) return false; // libdb visits every bucket.

    std::vector<uint32_t> next(pages, 0);
    std::vector<bool>     overflow(pages, false);

    for (uint32_t page = 1; page < pages; ++page) {
        file.seekg(static_cast<std::streamoff>(page) * pageSize);
        if (!file.read(header, kPageHeaderSize)) return false;

        const auto type = static_cast<uint8_t>(header[25]);
        if (type != kUnused && type != kHashUnsorted && type != kOverflow && type != kHashMeta && type != kHash) {
            return false; // rpm stores no duplicate keys, the only use of other types here.
        }

        // Whatever the type: libdb follows the link without looking at it.
        next[page]     = word(16) < pages ? word(16) : 0;
        overflow[page] = type == kOverflow;
    }

    std::vector<uint32_t> visitedFrom(pages, 0);
    std::vector<uint32_t> overflowPages(pages, 0); // from this page to the end of its record.
    std::vector<uint32_t> chain;

    for (uint32_t start = 1; start < pages; ++start) {
        chain.clear();

        uint32_t page = start;
        while (page != 0 && visitedFrom[page] == 0) {
            visitedFrom[page] = start;
            chain.push_back(page);
            page = next[page];
        }
        if (page != 0 && visitedFrom[page] == start) return false;

        for (auto it = chain.rbegin(); it != chain.rend(); ++it) {
            if (!overflow[*it]) continue;

            overflowPages[*it] = overflowPages[next[*it]] + 1;
            if (static_cast<std::uint64_t>(overflowPages[*it]) * (pageSize - kPageHeaderSize) > MAX_RPM_HEADER_BYTES + pageSize) {
                throw OverLimit{"Too large a record in the rpmdb"};
            }
        }
    }
    return true;
}

/// Bounds what a database serves: a small file can return the same records
/// over and over. Refuses more than a file of the largest size can hold once.
class LimitedRpmDb final : public IBerkeleyDbWrapper
{
    public:
        explicit LimitedRpmDb(std::unique_ptr<IBerkeleyDbWrapper> db)
            : m_db{std::move(db)}
        {
        }

        int32_t getRow(DBT& key, DBT& data) override
        {
            const auto ret = m_db->getRow(key, data);
            if (ret == DB_NOTFOUND) return ret;
            if (ret != 0) throw std::runtime_error{std::string{"Failed to read rpmdb: "} + db_strerror(ret)};

            m_bytes += data.size;

            // One more record than packages: Berkeley DB has a metadata one.
            if (++m_records > MAX_TABLE_ROWS + 1 || data.size > MAX_RPM_HEADER_BYTES || m_bytes > MAX_RPM_DB_BYTES) {
                throw OverLimit{"Too much data in the rpmdb"};
            }
            return ret;
        }

    private:
        std::unique_ptr<IBerkeleyDbWrapper> m_db;
        std::size_t                         m_records{0};
        std::uint64_t                       m_bytes{0};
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

            sqlite3_progress_handler(db, 10000, &SqliteRpmDbWrapper::PastDeadline, this);

            // Refuses a larger record before loading it.
            sqlite3_limit(db, SQLITE_LIMIT_LENGTH, static_cast<int>(MAX_RPM_HEADER_BYTES));

            // A view or a virtual table has no root page, and can return rows
            // forever.
            if (QueryText("SELECT 'stored' FROM sqlite_master WHERE name='Packages' AND rootpage > 0;") != "stored") {
                throw RefusedFile{"No package table in rpmdb '" + db_path + "'"};
            }

            // Also what a copy taken while rpm was writing can fail.
            if (QueryText("PRAGMA quick_check('Packages');") != "ok") {
                throw std::runtime_error{"Inconsistent rpmdb '" + db_path + "'"};
            }

            m_stmt = Prepare("SELECT blob FROM Packages ORDER BY hnum;");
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

            if (!Step(m_stmt.get())) return DB_NOTFOUND;

            const auto* blob = sqlite3_column_blob(m_stmt.get(), 0);
            const auto  size = sqlite3_column_bytes(m_stmt.get(), 0);
            if (blob == nullptr || size <= 0) return 0; // an empty record, which the reader skips.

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

        static int PastDeadline(void* self)
        {
            return std::chrono::steady_clock::now() > static_cast<SqliteRpmDbWrapper*>(self)->m_deadline ? 1 : 0;
        }

        using Statement = std::unique_ptr<sqlite3_stmt, SqliteCloser>;

        [[nodiscard]] Statement Prepare(const char* sql) const
        {
            sqlite3_stmt* stmt = nullptr;
            if (sqlite3_prepare_v2(m_db.get(), sql, -1, &stmt, nullptr) != SQLITE_OK) {
                throw std::runtime_error{std::string{"Failed to query rpmdb: "} + sqlite3_errmsg(m_db.get())};
            }
            return Statement{stmt};
        }

        /// @return false when there are no more rows.
        bool Step(sqlite3_stmt* stmt) const
        {
            const auto ret = sqlite3_step(stmt);
            if (ret == SQLITE_TOOBIG) throw OverLimit{"Too large a record in the rpmdb"};
            if (ret != SQLITE_ROW && ret != SQLITE_DONE) {
                throw std::runtime_error{std::string{"Failed to read rpmdb: "} + sqlite3_errmsg(m_db.get())};
            }
            return ret == SQLITE_ROW;
        }

        /// The first column of a query's first row, or empty when it has none.
        [[nodiscard]] std::string QueryText(const char* sql) const
        {
            const auto stmt = Prepare(sql);
            if (!Step(stmt.get())) return {};

            const auto* text = sqlite3_column_text(stmt.get(), 0);
            return text == nullptr ? std::string{} : reinterpret_cast<const char*>(text);
        }

        TempDbCopy m_temp_copy;
        // After the copy, whose time depends on the disk and not on the database.
        const std::chrono::steady_clock::time_point m_deadline{std::chrono::steady_clock::now() + kSqliteTimeLimit};
        std::unique_ptr<sqlite3, SqliteCloser>      m_db;
        Statement                                   m_stmt;
        std::vector<uint8_t>                        m_current_blob;
        bool                                        m_synthetic_first_row{true};
};

/// Serves the records of an NDB Packages.db through the same interface. The file
/// is in blocks of 16 bytes: a table of slots, whose first two are the file
/// header, and then the records they point to. Makes the checks rpm makes, and
/// verifies each checksum: BerkeleyRpmDBReader skips a record it cannot parse,
/// so a damaged one would look like a removed package.
class NdbRpmDbWrapper final : public IBerkeleyDbWrapper
{
    public:
        NdbRpmDbWrapper(const std::string& rootfs, const std::string& db_path)
            : m_temp_copy{rootfs, db_path}
            , m_file{m_temp_copy.path(), std::ios::binary}
        {
            constexpr std::uint64_t kSlotsPerPage = 256;

            const std::uint64_t size = std::filesystem::file_size(m_temp_copy.path());
            char                block[kBlockSize];

            Read(block, sizeof(block));
            const std::uint64_t slots = Word(block + 12) * kSlotsPerPage;
            Check(HasMagic(block, "RpmP") && Word(block + 4) == 0 && size % kBlockSize == 0);
            Check(slots != 0 && slots <= size / kBlockSize);
            Read(block, sizeof(block)); // the rest of the file header.

            for (std::uint64_t i = 2; i < slots; ++i) {
                Read(block, sizeof(block));
                Check(HasMagic(block, "Slot"));

                const Slot slot{Word(block + 4), Word(block + 8), Word(block + 12)};
                if (slot.offset == 0) continue; // a free slot.

                Check(slot.package != 0 && slot.count != 0 && slot.offset >= slots);
                Check(slot.offset + slot.count <= size / kBlockSize);

                if (m_slots.size() == MAX_TABLE_ROWS) throw OverLimit{"Too many packages in the rpmdb"};
                m_slots.push_back(slot);
            }
        }

        int32_t getRow(DBT& key, DBT& data) override
        {
            std::memset(&key, 0, sizeof(DBT));
            std::memset(&data, 0, sizeof(DBT));

            // For the first row the reader skips, as in SqliteRpmDbWrapper.
            if (m_synthetic_first_row) {
                m_synthetic_first_row = false;
                return 0;
            }

            if (m_next == m_slots.size()) return DB_NOTFOUND;
            const Slot& slot = m_slots[m_next++];

            char head[kBlockSize];
            m_file.seekg(static_cast<std::streamoff>(slot.offset * kBlockSize));
            Read(head, sizeof(head));

            const std::uint64_t length = Word(head + 12);
            Check(HasMagic(head, "BlbS") && Word(head + 4) == slot.package);
            Check(slot.count == (kBlockSize + length + kTailSize + kBlockSize - 1) / kBlockSize);
            if (length > MAX_RPM_HEADER_BYTES) throw OverLimit{"Too large a record in the rpmdb"};

            m_record.resize((slot.count - 1) * kBlockSize);
            Read(m_record.data(), m_record.size());

            const char* tail = m_record.data() + m_record.size() - kTailSize;
            Check(Word(tail + 4) == length && HasMagic(tail + 8, "BlbE"));

            const uLong checksum = adler32(adler32(1, Bytes(head), sizeof(head)), Bytes(m_record.data()), static_cast<uInt>(m_record.size() - kTailSize));
            Check(Word(tail) == checksum);

            data.data = m_record.data();
            data.size = static_cast<u_int32_t>(length);
            return 0;
        }

    private:
        static constexpr std::uint64_t kBlockSize = 16;
        static constexpr std::uint64_t kTailSize  = 12;

        /// 64 bits, so that adding or multiplying the file's values cannot overflow.
        struct Slot
        {
            std::uint64_t package;
            std::uint64_t offset; ///< In blocks, as is the count.
            std::uint64_t count;
        };

        /// Little-endian whatever the host.
        [[nodiscard]] static std::uint64_t Word(const char* bytes)
        {
            std::uint64_t value = 0;
            for (int i = 3; i >= 0; --i) value = value << 8 | static_cast<uint8_t>(bytes[i]);
            return value;
        }

        [[nodiscard]] static const Bytef* Bytes(const char* bytes) { return reinterpret_cast<const Bytef*>(bytes); }

        [[nodiscard]] static bool HasMagic(const char* bytes, const char* magic) { return std::memcmp(bytes, magic, 4) == 0; }

        /// Also what a copy taken while rpm was writing can fail.
        static void Check(bool valid)
        {
            if (!valid) throw std::runtime_error{"Inconsistent rpm Packages.db database"};
        }

        void Read(char* buffer, std::size_t size) { Check(static_cast<bool>(m_file.read(buffer, static_cast<std::streamsize>(size)))); }

        TempDbCopy        m_temp_copy;
        std::ifstream     m_file;
        std::vector<Slot> m_slots;
        std::size_t       m_next{0};
        std::vector<char> m_record;
        bool              m_synthetic_first_row{true};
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
    row.priority     = JsonField(j, "priority");
    row.multiarch    = JsonField(j, "multiarch");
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

void ScanDpkgStatusD(const std::string& rootfs, std::vector<PackageBaselineRow>& out, ReadProblems& problems)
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
        const auto state = ReadContainerFile(rootfs, path, std::min(MAX_SMALL_FILE_BYTES, remaining), content);
        problems.note(state);
        if (state != FileState::Ok) continue;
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

void ScanRpm(std::unique_ptr<IBerkeleyDbWrapper> wrapper, std::vector<PackageBaselineRow>& out)
{
    BerkeleyRpmDBReader reader{std::make_shared<LimitedRpmDb>(std::move(wrapper))};
    std::uint64_t       text = 0;

    for (auto row_str = reader.getNext(); !row_str.empty() && out.size() <= MAX_TABLE_ROWS; row_str = reader.getNext()) {
        // The fields of one record can all point at the same bytes.
        text += row_str.size();
        if (text > MAX_PACKAGE_LIST_BYTES) throw OverLimit{"Too much package data in the rpmdb"};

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
    const TempDbCopy copy{rootfs, FirstExisting(rootfs, kRpmBdbProbes)};

    if (std::filesystem::file_size(copy.path()) == 0) return;

    // Also what a copy taken while rpm was writing can fail.
    if (!BdbChainsEnd(copy.path())) throw std::runtime_error{"Inconsistent rpm Packages database"};

    ScanRpm(std::make_unique<BerkeleyDbWrapper>(copy.path()), out);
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
    } else if (!FirstExisting(rootfs, kRpmNdbProbes).empty()) {
        found.push_back(PackageDbFormat::RpmNdb);
    } else if (!FirstExisting(rootfs, kRpmBdbProbes).empty()) {
        // A database converted to another format may leave a stale BDB Packages
        // file; BDB is only the truth when no other rpm db exists.
        found.push_back(PackageDbFormat::RpmBdb);
    }

    return found;
}

std::vector<PackageBaselineRow> ScanContainerPackages(const std::string& rootfs, ReadProblems& problems)
{
    std::vector<PackageBaselineRow> out;

    for (const auto format : DetectPackageDbs(rootfs)) {
        try {
            switch (format) {
                case PackageDbFormat::Dpkg:
                    ScanDpkg(rootfs, out);
                    break;
                case PackageDbFormat::DpkgStatusD:
                    ScanDpkgStatusD(rootfs, out, problems);
                    break;
                case PackageDbFormat::Apk:
                    ScanApk(rootfs, out);
                    break;
                case PackageDbFormat::RpmSqlite:
                    ScanRpm(std::make_unique<SqliteRpmDbWrapper>(rootfs, FirstExisting(rootfs, kRpmSqliteProbes)), out);
                    break;
                case PackageDbFormat::RpmNdb:
                    ScanRpm(std::make_unique<NdbRpmDbWrapper>(rootfs, FirstExisting(rootfs, kRpmNdbProbes)), out);
                    break;
                case PackageDbFormat::RpmBdb:
                    ScanRpmBdb(rootfs, out);
                    break;
            }
        } catch (const RefusedFile&) {
            problems.refused = true;
        } catch (const OverLimit&) {
            problems.refused = true;
            return {};
        } catch (...) {
            // What was parsed before the failure is reported, and nothing is
            // taken as removed; other databases go on.
            problems.failed = true;
        }
    }

    if (out.size() > MAX_TABLE_ROWS) {
        problems.refused = true;
        out.clear();
    }
    return out;
}

} // namespace wazuh::container_baseline
