/*
 * Wazuh SysInfo
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include "rpmDbRowReader_test.h"
#include "packages/rpmlibWrapper.h"
#include "packages/rpmDbRowReader.h"
#include "packages/packageLinuxRpmParserHelperLegacy.h"
#include <rpm/rpmtag.h>

#include <fcntl.h>
#include <map>
#include <variant>

using ::testing::_;
using ::testing::AnyNumber;
using ::testing::InSequence;
using ::testing::Invoke;
using ::testing::NiceMock;
using ::testing::Return;

void RpmDbRowReaderTest::SetUp() {};
void RpmDbRowReaderTest::TearDown() {};

class RpmLibMock : public IRpmLibWrapper
{
    public:
        RpmLibMock() = default;
        virtual ~RpmLibMock() override {};
        MOCK_METHOD(int, rpmReadConfigFiles, (const char* file, const char* target), (override));
        MOCK_METHOD(void, rpmFreeRpmrc, (), (override));
        MOCK_METHOD(void, rpmFreeMacros, (), (override));
        MOCK_METHOD(int, rpmPushMacro, (const char* name, const char* body), (override));
        MOCK_METHOD(int, rpmlogSetMask, (int mask), (override));
        MOCK_METHOD(int, rpmlogGetNrecsByMask, (unsigned mask), (override));
        MOCK_METHOD(rpmtd, rpmtdNew, (), (override));
        MOCK_METHOD(void, rpmtdFree, (rpmtd td), (override));
        MOCK_METHOD(rpmts, rpmtsCreate, (), (override));
        MOCK_METHOD(int, rpmtsOpenDB, (rpmts ts, int dbmode), (override));
        MOCK_METHOD(int, rpmtsCloseDB, (rpmts ts), (override));
        MOCK_METHOD(rpmts, rpmtsFree, (rpmts ts), (override));
        MOCK_METHOD(int, headerGet, (Header h, rpmTagVal tag, rpmtd td, headerGetFlags flags), (override));
        MOCK_METHOD(const char*, rpmtdGetString, (rpmtd td), (override));
        MOCK_METHOD(uint64_t, rpmtdGetNumber, (rpmtd td), (override));
        MOCK_METHOD(const char*, rpmtdNextString, (rpmtd td), (override));
        MOCK_METHOD(void, rpmtdFreeData, (rpmtd td), (override));
        MOCK_METHOD(int, rpmtsRun, (rpmts ts, rpmps okProbs, rpmprobFilterFlags ignoreSet), (override));
        MOCK_METHOD(rpmdbMatchIterator, rpmtsInitIterator, (const rpmts ts, rpmDbiTagVal rpmtag, const void* keypointer, size_t keylen), (override));
        MOCK_METHOD(rpmVSFlags, rpmtsSetVSFlags, (rpmts ts, rpmVSFlags vsflags), (override));
        MOCK_METHOD(Header, rpmdbNextIterator, (rpmdbMatchIterator mi), (override));
        MOCK_METHOD(rpmdbMatchIterator, rpmdbFreeIterator, (rpmdbMatchIterator mi), (override));
        MOCK_METHOD(rpmfi, rpmfiNew, (rpmts ts, Header h, rpmTagVal tag, rpmfiFlags flags), (override));
        MOCK_METHOD(rpm_count_t, rpmfiFC, (rpmfi fi), (override));
        MOCK_METHOD(int, rpmfiNext, (rpmfi fi), (override));
        MOCK_METHOD(const char*, rpmfiFN, (rpmfi fi), (override));
        MOCK_METHOD(rpmfi, rpmfiFree, (rpmfi fi), (override));
};

namespace
{
    const auto TS = reinterpret_cast<rpmts>(0x45);
    const auto TD = reinterpret_cast<rpmtd>(0x4D);
    const auto ITERATOR = reinterpret_cast<rpmdbMatchIterator>(0x41);

    // A package header as librpm would return it: only the tags listed exist.
    using FakeValue = std::variant<std::string, uint64_t, std::vector<std::string>>;
    using FakeHeader = std::map<rpmTagVal, FakeValue>;

    // Serves a list of headers through the mock: rpmdbNextIterator() walks them, headerGet() answers whether the
    // tag exists and rpmtdGetString()/rpmtdGetNumber()/rpmtdNextString() return the value of the last tag fetched.
    class FakeRpmDb final
    {
        public:
            FakeRpmDb(NiceMock<RpmLibMock>& mock, std::vector<FakeHeader> headers)
                : m_headers {std::move(headers)}
            {
                ON_CALL(mock, rpmtsCreate()).WillByDefault(Return(TS));
                ON_CALL(mock, rpmtdNew()).WillByDefault(Return(TD));
                ON_CALL(mock, rpmtsInitIterator(TS, _, _, _)).WillByDefault(Return(ITERATOR));
                ON_CALL(mock, rpmdbNextIterator(ITERATOR)).WillByDefault(Invoke([this](rpmdbMatchIterator)
                {
                    m_current = m_next < m_headers.size() ? &m_headers[m_next++] : nullptr;
                    return reinterpret_cast<Header>(m_current);
                }));
                ON_CALL(mock, headerGet(_, _, TD, _)).WillByDefault(Invoke([this](Header h, rpmTagVal tag, rpmtd, headerGetFlags flags)
                {
                    EXPECT_EQ(reinterpret_cast<Header>(m_current), h);
                    EXPECT_EQ(0, m_pendingData) << "rpmtdFreeData() was not called before fetching tag " << tag;
                    // The file list is a header extension: librpm builds it only when asked with HEADERGET_EXT.
                    EXPECT_EQ(RPMTAG_FILENAMES == tag, HEADERGET_EXT == flags) << "tag " << tag;
                    m_flags[tag] = flags;
                    const auto it {m_current->find(tag)};
                    m_value = it != m_current->end() ? &it->second : nullptr;
                    m_nextString = 0;

                    if (m_value)
                    {
                        ++m_pendingData;
                    }

                    return m_value ? 1 : 0;
                }));
                ON_CALL(mock, rpmtdGetString(TD)).WillByDefault(Invoke([this](rpmtd)
                {
                    return std::get<std::string>(*m_value).c_str();
                }));
                ON_CALL(mock, rpmtdGetNumber(TD)).WillByDefault(Invoke([this](rpmtd)
                {
                    return std::get<uint64_t>(*m_value);
                }));
                ON_CALL(mock, rpmtdNextString(TD)).WillByDefault(Invoke([this](rpmtd)
                {
                    const auto& strings {std::get<std::vector<std::string>>(*m_value)};
                    return m_nextString < strings.size() ? strings[m_nextString++].c_str() : nullptr;
                }));
                ON_CALL(mock, rpmtdFreeData(TD)).WillByDefault(Invoke([this](rpmtd)
                {
                    --m_pendingData;
                }));
            }

            // The flags the tag was last fetched with.
            headerGetFlags flagsOf(rpmTagVal tag) const
            {
                return m_flags.at(tag);
            }

            // Tag data fetched with headerGet() and not yet released with rpmtdFreeData().
            int pendingData() const
            {
                return m_pendingData;
            }

        private:
            std::vector<FakeHeader> m_headers;
            size_t m_next {0};
            FakeHeader* m_current {nullptr};
            FakeValue* m_value {nullptr};
            size_t m_nextString {0};
            std::map<rpmTagVal, headerGetFlags> m_flags;
            int m_pendingData {0};
    };

    FakeHeader fullHeader()
    {
        return
        {
            {RPMTAG_NAME, std::string {"bash"}},
            {RPMTAG_ARCH, std::string {"x86_64"}},
            {RPMTAG_SUMMARY, std::string {"The GNU Bourne Again shell"}},
            {RPMTAG_SIZE, uint64_t {3667788}},
            {RPMTAG_EPOCH, uint64_t {1}},
            {RPMTAG_RELEASE, std::string {"35.el7_9"}},
            {RPMTAG_VERSION, std::string {"4.2.46"}},
            {RPMTAG_VENDOR, std::string {"CentOS"}},
            {RPMTAG_INSTALLTIME, uint64_t {1605211203}},
            {RPMTAG_GROUP, std::string {"System Environment/Shells"}},
        };
    }

    FakeHeader packageWithFiles(const std::string& name, const std::string& release, std::vector<std::string> files)
    {
        return
        {
            {RPMTAG_NAME, name},
            {RPMTAG_VERSION, std::string {"3.6.8"}},
            {RPMTAG_RELEASE, release},
            {RPMTAG_ARCH, std::string {"x86_64"}},
            {RPMTAG_FILENAMES, std::move(files)},
        };
    }

    // Runs the reader's constructor and returns the message of the std::runtime_error it throws.
    std::string constructionError(const std::shared_ptr<RpmLibMock>& mock)
    {
        try
        {
            RpmDbRowReader reader {mock, true};
        }
        catch (const std::runtime_error& e)
        {
            return e.what();
        }

        return "no exception";
    }
}

TEST_F(RpmDbRowReaderTest, RowWithEveryField)
{
    auto mock {std::make_shared<NiceMock<RpmLibMock>>()};
    FakeRpmDb db {*mock, {fullHeader()}};
    RpmDbRowReader reader {mock, true};

    // Same layout as the row of `rpm -qa --qf` that PackageLinuxHelper::parseRpm() consumes:
    // name, arch, summary, size, epoch, release, version, vendor, installtime, group.
    const auto row {reader.getNext()};
    EXPECT_EQ("bash\tx86_64\tThe GNU Bourne Again shell\t3667788\t1\t35.el7_9\t4.2.46\tCentOS\t1605211203\tSystem Environment/Shells\t\n", row);
    EXPECT_EQ(0, db.pendingData());

    const auto package = PackageLinuxHelper::parseRpm(row);
    EXPECT_EQ("bash", package.at("name"));
    EXPECT_EQ("x86_64", package.at("architecture"));
    EXPECT_EQ("The GNU Bourne Again shell", package.at("description"));
    EXPECT_EQ(3667788, package.at("size"));
    EXPECT_EQ("1:4.2.46-35.el7_9", package.at("version_"));
    EXPECT_EQ("CentOS", package.at("vendor"));
    EXPECT_EQ("2020-11-12T20:00:03.000Z", package.at("installed"));
    EXPECT_EQ("System Environment/Shells", package.at("category"));
    EXPECT_EQ("rpm", package.at("type"));
}

TEST_F(RpmDbRowReaderTest, MissingTagsAreEmptyFields)
{
    auto mock {std::make_shared<NiceMock<RpmLibMock>>()};
    FakeRpmDb db
    {
        *mock,
        {
            {
                {RPMTAG_NAME, std::string {"zlib"}},
                {RPMTAG_ARCH, std::string {"x86_64"}},
                {RPMTAG_RELEASE, std::string {"21.el7_9"}},
                {RPMTAG_VERSION, std::string {"1.2.7"}},
            }
        }
    };
    RpmDbRowReader reader {mock, true};

    const auto row {reader.getNext()};
    EXPECT_EQ("zlib\tx86_64\t\t\t\t21.el7_9\t1.2.7\t\t\t\t\n", row);

    // The legacy parser turns the empty fields into its defaults, as it does for the Berkeley DB reader.
    const auto package = PackageLinuxHelper::parseRpm(row);
    EXPECT_EQ("1.2.7-21.el7_9", package.at("version_"));
    EXPECT_EQ(0, package.at("size"));
    EXPECT_EQ(UNKNOWN_VALUE, package.at("description"));
    EXPECT_EQ(UNKNOWN_VALUE, package.at("vendor"));
    EXPECT_EQ(UNKNOWN_VALUE, package.at("installed"));
    EXPECT_EQ(UNKNOWN_VALUE, package.at("category"));
}

TEST_F(RpmDbRowReaderTest, EpochZeroIsKept)
{
    auto mock {std::make_shared<NiceMock<RpmLibMock>>()};
    auto header {fullHeader()};
    header[RPMTAG_NAME] = std::string {"perl-IO"};
    header[RPMTAG_EPOCH] = uint64_t {0};
    header[RPMTAG_VERSION] = std::string {"1.38"};
    header[RPMTAG_RELEASE] = std::string {"422.el8"};
    FakeRpmDb db {*mock, {header}};
    RpmDbRowReader reader {mock, true};

    // An epoch tag that is present with value 0 is not the same as an absent one: `rpm -qa` and the
    // Berkeley DB reader both report "0:" in the version.
    const auto row {reader.getNext()};
    EXPECT_EQ("perl-IO\tx86_64\tThe GNU Bourne Again shell\t3667788\t0\t422.el8\t1.38\tCentOS\t1605211203\tSystem Environment/Shells\t\n", row);
    EXPECT_EQ("0:1.38-422.el8", PackageLinuxHelper::parseRpm(row).at("version_"));
}

TEST_F(RpmDbRowReaderTest, SizeIsReportedUnsigned)
{
    auto mock {std::make_shared<NiceMock<RpmLibMock>>()};
    auto big {fullHeader()};
    big[RPMTAG_SIZE] = uint64_t {3221225472};
    auto small {fullHeader()};
    small[RPMTAG_SIZE] = uint64_t {1048576};
    FakeRpmDb db {*mock, {big, small}};
    RpmDbRowReader reader {mock, true};

    // 3 GiB does not fit in a signed 32-bit integer: it must not come out negative.
    EXPECT_EQ(3221225472, PackageLinuxHelper::parseRpm(reader.getNext()).at("size"));
    EXPECT_EQ(1048576, PackageLinuxHelper::parseRpm(reader.getNext()).at("size"));
}

TEST_F(RpmDbRowReaderTest, BerkeleyDatabaseStringsAreNotTranslated)
{
    auto mock {std::make_shared<NiceMock<RpmLibMock>>()};
    FakeRpmDb db {*mock, {fullHeader()}};
    RpmDbRowReader reader {mock, true};

    EXPECT_FALSE(reader.getNext().empty());

    // The summary and the group carry a table of languages. The Berkeley DB reader this class replaces took its
    // first string, the untranslated one, whatever the language of the environment: HEADERGET_RAW gives the same.
    const std::vector<rpmTagVal> strings
    {
        RPMTAG_NAME, RPMTAG_ARCH, RPMTAG_SUMMARY, RPMTAG_RELEASE, RPMTAG_VERSION, RPMTAG_VENDOR, RPMTAG_GROUP
    };
    const std::vector<rpmTagVal> numbers
    {
        RPMTAG_SIZE, RPMTAG_EPOCH, RPMTAG_INSTALLTIME
    };

    for (const auto tag : strings)
    {
        EXPECT_EQ(HEADERGET_RAW, db.flagsOf(tag)) << "tag " << tag;
    }

    for (const auto tag : numbers)
    {
        EXPECT_EQ(HEADERGET_DEFAULT, db.flagsOf(tag)) << "tag " << tag;
    }
}

TEST_F(RpmDbRowReaderTest, OtherDatabasesTranslateStringsAsRpmDoes)
{
    auto mock {std::make_shared<NiceMock<RpmLibMock>>()};
    FakeRpmDb db {*mock, {fullHeader()}};
    RpmDbRowReader reader {mock, false};

    EXPECT_FALSE(reader.getNext().empty());

    // Where the baseline is `rpm -qa`, librpm picks the string of the language of the environment, as rpm does.
    const std::vector<rpmTagVal> tags
    {
        RPMTAG_NAME, RPMTAG_ARCH, RPMTAG_SUMMARY, RPMTAG_SIZE, RPMTAG_EPOCH,
        RPMTAG_RELEASE, RPMTAG_VERSION, RPMTAG_VENDOR, RPMTAG_INSTALLTIME, RPMTAG_GROUP
    };

    for (const auto tag : tags)
    {
        EXPECT_EQ(HEADERGET_DEFAULT, db.flagsOf(tag)) << "tag " << tag;
    }
}

// librpm ends the iteration the same way when there are no more packages and when its backend fails to read:
// the difference is whether it logged an error meanwhile. A failed read must not pass for a complete list.
TEST_F(RpmDbRowReaderTest, ReadErrorIsNotTheEndOfTheList)
{
    auto mock {std::make_shared<NiceMock<RpmLibMock>>()};
    FakeRpmDb db {*mock, {fullHeader()}};
    // 3 errors logged before this reader existed, a 4th one while it walked the database.
    EXPECT_CALL(*mock, rpmlogGetNrecsByMask(RPMLOG_UPTO(RPMLOG_ERR))).WillOnce(Return(3)).WillOnce(Return(4));
    EXPECT_CALL(*mock, rpmdbFreeIterator(ITERATOR));
    EXPECT_CALL(*mock, rpmtsCloseDB(TS));
    RpmDbRowReader reader {mock, true};

    EXPECT_FALSE(reader.getNext().empty());
    EXPECT_THROW(
    {
        try
        {
            reader.getNext();
        }
        catch (const std::runtime_error& e)
        {
            EXPECT_STREQ("librpm reported an error while reading the database", e.what());
            throw;
        }
    }, std::runtime_error);
}

TEST_F(RpmDbRowReaderTest, ReadErrorWhileListingPythonFiles)
{
    auto mock {std::make_shared<NiceMock<RpmLibMock>>()};
    FakeRpmDb db {*mock, {}};
    EXPECT_CALL(*mock, rpmlogGetNrecsByMask(RPMLOG_UPTO(RPMLOG_ERR))).WillOnce(Return(0)).WillOnce(Return(2));
    RpmDbRowReader reader {mock, false};

    std::vector<std::string> files;
    EXPECT_THROW(reader.getNextPythonFiles(files), std::runtime_error);
}

TEST_F(RpmDbRowReaderTest, ErrorsLoggedBeforeTheReaderAreNotItsOwn)
{
    auto mock {std::make_shared<NiceMock<RpmLibMock>>()};
    FakeRpmDb db {*mock, {fullHeader()}};
    // The same count before and after: nothing failed while this reader was reading.
    EXPECT_CALL(*mock, rpmlogGetNrecsByMask(RPMLOG_UPTO(RPMLOG_ERR))).WillOnce(Return(7)).WillOnce(Return(7));
    RpmDbRowReader reader {mock, true};

    EXPECT_FALSE(reader.getNext().empty());
    EXPECT_TRUE(reader.getNext().empty());
    EXPECT_TRUE(reader.getNext().empty());
}

TEST_F(RpmDbRowReaderTest, EveryPackageThenEmptyRow)
{
    auto mock {std::make_shared<NiceMock<RpmLibMock>>()};
    auto second {fullHeader()};
    second[RPMTAG_NAME] = std::string {"zlib"};
    FakeRpmDb db {*mock, {fullHeader(), second}};
    RpmDbRowReader reader {mock, true};

    // Two packages and the end of the database: the iterator is not asked again once it is exhausted.
    EXPECT_CALL(*mock, rpmdbNextIterator(ITERATOR)).Times(3);

    EXPECT_EQ(0u, reader.getNext().rfind("bash\t", 0));
    EXPECT_EQ(0u, reader.getNext().rfind("zlib\t", 0));
    EXPECT_TRUE(reader.getNext().empty());
    EXPECT_TRUE(reader.getNext().empty());
}

TEST_F(RpmDbRowReaderTest, WalksThePrimaryDatabaseReadOnly)
{
    auto mock {std::make_shared<NiceMock<RpmLibMock>>()};
    FakeRpmDb db {*mock, {}};

    {
        InSequence sequence;
        EXPECT_CALL(*mock, rpmReadConfigFiles(nullptr, nullptr)).WillOnce(Return(0));
        // librpm warns on stderr about what is normal here (a database in a format its configuration does not
        // name, indexes an old database lacks): only its errors are let through while the database is in use.
        EXPECT_CALL(*mock, rpmlogSetMask(RPMLOG_UPTO(RPMLOG_ERR))).WillOnce(Return(RPMLOG_UPTO(RPMLOG_WARNING)));
        EXPECT_CALL(*mock, rpmtsCreate()).WillOnce(Return(TS));
        EXPECT_CALL(*mock, rpmtsSetVSFlags(TS, RPMVSF_MASK_NOSIGNATURES));
        EXPECT_CALL(*mock, rpmtsOpenDB(TS, O_RDONLY)).WillOnce(Return(0));
        EXPECT_CALL(*mock, rpmtdNew()).WillOnce(Return(TD));
        // RPMDBI_PACKAGES, not the Name index: it needs only the Packages file and stays clear of the
        // btree index code of the read-only Berkeley DB backend.
        EXPECT_CALL(*mock, rpmtsInitIterator(TS, RPMDBI_PACKAGES, nullptr, 0)).WillOnce(Return(ITERATOR));
        EXPECT_CALL(*mock, rpmdbNextIterator(ITERATOR)).WillOnce(Return(nullptr));
        // Released in reverse order, then the process-wide librpm state.
        EXPECT_CALL(*mock, rpmdbFreeIterator(ITERATOR));
        EXPECT_CALL(*mock, rpmtdFree(TD));
        EXPECT_CALL(*mock, rpmtsCloseDB(TS));
        EXPECT_CALL(*mock, rpmtsFree(TS));
        EXPECT_CALL(*mock, rpmlogSetMask(RPMLOG_UPTO(RPMLOG_WARNING)));
        EXPECT_CALL(*mock, rpmFreeMacros());
        EXPECT_CALL(*mock, rpmFreeRpmrc());
    }

    RpmDbRowReader reader {mock, true};
    // A system with an RPM database has packages in it: an empty read means librpm looked at the wrong file.
    EXPECT_THROW(reader.getNext(), std::runtime_error);
}

TEST_F(RpmDbRowReaderTest, EmptyDatabaseIsAnError)
{
    auto mock {std::make_shared<NiceMock<RpmLibMock>>()};
    FakeRpmDb db {*mock, {}};
    RpmDbRowReader reader {mock, false};

    std::vector<std::string> files;
    EXPECT_THROW(
    {
        try
        {
            reader.getNextPythonFiles(files);
        }
        catch (const std::runtime_error& e)
        {
            EXPECT_STREQ("librpm found no packages in the database", e.what());
            throw;
        }
    }, std::runtime_error);
}

TEST_F(RpmDbRowReaderTest, LogMaskIsRestoredWhenTheDatabaseCannotBeOpened)
{
    auto mock {std::make_shared<NiceMock<RpmLibMock>>()};
    EXPECT_CALL(*mock, rpmtsCreate()).WillOnce(Return(TS));
    EXPECT_CALL(*mock, rpmtsOpenDB(TS, O_RDONLY)).WillOnce(Return(-1));
    {
        InSequence sequence;
        EXPECT_CALL(*mock, rpmlogSetMask(RPMLOG_UPTO(RPMLOG_ERR))).WillOnce(Return(RPMLOG_UPTO(RPMLOG_DEBUG)));
        EXPECT_CALL(*mock, rpmlogSetMask(RPMLOG_UPTO(RPMLOG_DEBUG)));
    }

    EXPECT_EQ("rpmtsOpenDB failed", constructionError(mock));
}

// The Berkeley DB reader this class replaces needed nothing but the database file. Neither does this one: on a
// system without rpm's configuration files it reads the database where every distribution keeps it or links it.
TEST_F(RpmDbRowReaderTest, WithoutRpmConfigurationTheDatabaseIsReadFromItsUsualPath)
{
    auto mock {std::make_shared<NiceMock<RpmLibMock>>()};
    FakeRpmDb db {*mock, {fullHeader()}};
    EXPECT_CALL(*mock, rpmReadConfigFiles(_, _)).WillOnce(Return(-1));
    EXPECT_CALL(*mock, rpmPushMacro(::testing::StrEq("_dbpath"), ::testing::StrEq("/var/lib/rpm"))).Times(1);
    RpmDbRowReader reader {mock, true};

    EXPECT_EQ(0u, reader.getNext().rfind("bash\t", 0));
}

TEST_F(RpmDbRowReaderTest, TransactionSetCreateFailure)
{
    auto mock {std::make_shared<NiceMock<RpmLibMock>>()};
    EXPECT_CALL(*mock, rpmtsCreate()).WillOnce(Return(nullptr));
    EXPECT_CALL(*mock, rpmtsFree(_)).Times(0);
    EXPECT_CALL(*mock, rpmFreeMacros());
    EXPECT_CALL(*mock, rpmFreeRpmrc());

    EXPECT_EQ("rpmtsCreate failed", constructionError(mock));
}

TEST_F(RpmDbRowReaderTest, OpenDatabaseFailure)
{
    auto mock {std::make_shared<NiceMock<RpmLibMock>>()};
    EXPECT_CALL(*mock, rpmtsCreate()).WillOnce(Return(TS));
    EXPECT_CALL(*mock, rpmtsOpenDB(TS, O_RDONLY)).WillOnce(Return(-1));
    EXPECT_CALL(*mock, rpmtsCloseDB(_)).Times(0);
    EXPECT_CALL(*mock, rpmtsFree(TS));
    EXPECT_CALL(*mock, rpmFreeMacros());
    EXPECT_CALL(*mock, rpmFreeRpmrc());

    EXPECT_EQ("rpmtsOpenDB failed", constructionError(mock));
}

TEST_F(RpmDbRowReaderTest, TagDataContainerCreateFailure)
{
    auto mock {std::make_shared<NiceMock<RpmLibMock>>()};
    EXPECT_CALL(*mock, rpmtsCreate()).WillOnce(Return(TS));
    EXPECT_CALL(*mock, rpmtsOpenDB(TS, O_RDONLY)).WillOnce(Return(0));
    EXPECT_CALL(*mock, rpmtdNew()).WillOnce(Return(nullptr));
    EXPECT_CALL(*mock, rpmtdFree(_)).Times(0);
    EXPECT_CALL(*mock, rpmtsCloseDB(TS));
    EXPECT_CALL(*mock, rpmtsFree(TS));

    EXPECT_EQ("rpmtdNew failed", constructionError(mock));
}

TEST_F(RpmDbRowReaderTest, IteratorInitFailure)
{
    auto mock {std::make_shared<NiceMock<RpmLibMock>>()};
    EXPECT_CALL(*mock, rpmtsCreate()).WillOnce(Return(TS));
    EXPECT_CALL(*mock, rpmtsOpenDB(TS, O_RDONLY)).WillOnce(Return(0));
    EXPECT_CALL(*mock, rpmtdNew()).WillOnce(Return(TD));
    EXPECT_CALL(*mock, rpmtsInitIterator(TS, RPMDBI_PACKAGES, nullptr, 0)).WillOnce(Return(nullptr));
    EXPECT_CALL(*mock, rpmdbFreeIterator(_)).Times(0);
    EXPECT_CALL(*mock, rpmtdFree(TD));
    EXPECT_CALL(*mock, rpmtsCloseDB(TS));
    EXPECT_CALL(*mock, rpmtsFree(TS));

    EXPECT_EQ("rpmtsInitIterator failed", constructionError(mock));
}

TEST_F(RpmDbRowReaderTest, OnlyOneLibrpmSessionAtATime)
{
    auto mock {std::make_shared<NiceMock<RpmLibMock>>()};
    FakeRpmDb db {*mock, {}};
    RpmDbRowReader reader {mock, true};

    // librpm keeps process-wide state: a second reader (or RpmPackageManager) must not start while one is alive.
    EXPECT_EQ("there is another RPM instance already created", constructionError(mock));
}

TEST_F(RpmDbRowReaderTest, PythonFilesWithTheBerkeleyNameRule)
{
    auto mock {std::make_shared<NiceMock<RpmLibMock>>()};
    FakeRpmDb db
    {
        *mock,
        {
            packageWithFiles("platform-python-setuptools", "62.el8", {"/usr/lib/python3.6/site-packages/setuptools-39.2.0.dist-info", "/usr/lib/python3.6/site-packages/setuptools/__init__.py"}),
            packageWithFiles("libpython-foo", "1.el8", {"/usr/lib/python3.6/site-packages/foo-1.0.egg-info"}),
            packageWithFiles("python3-libs", "62.el8", {"/usr/lib64/python3.6/site-packages/libs-3.6.8.egg-info"}),
            packageWithFiles("bash", "1.python3.el8", {"/usr/bin/bash"}),
        }
    };
    EXPECT_CALL(*mock, headerGet(_, _, TD, _)).Times(AnyNumber());
    // Only the two packages whose name starts with "python" or "platform-python" have their file list fetched.
    EXPECT_CALL(*mock, headerGet(_, RPMTAG_FILENAMES, TD, HEADERGET_EXT)).Times(2);
    RpmDbRowReader reader {mock, true};

    std::vector<std::string> files;
    EXPECT_TRUE(reader.getNextPythonFiles(files));
    EXPECT_EQ(2u, files.size());
    EXPECT_TRUE(reader.getNextPythonFiles(files));
    EXPECT_EQ(2u, files.size());
    EXPECT_TRUE(reader.getNextPythonFiles(files));
    EXPECT_EQ(3u, files.size());
    EXPECT_TRUE(reader.getNextPythonFiles(files));
    EXPECT_FALSE(reader.getNextPythonFiles(files));
    EXPECT_FALSE(reader.getNextPythonFiles(files));

    const std::vector<std::string> expected
    {
        "/usr/lib/python3.6/site-packages/setuptools-39.2.0.dist-info",
        "/usr/lib/python3.6/site-packages/setuptools/__init__.py",
        "/usr/lib64/python3.6/site-packages/libs-3.6.8.egg-info",
    };
    EXPECT_EQ(expected, files);
    EXPECT_EQ(0, db.pendingData());
}

TEST_F(RpmDbRowReaderTest, PythonFilesWithTheQueryNameRule)
{
    auto mock {std::make_shared<NiceMock<RpmLibMock>>()};
    FakeRpmDb db
    {
        *mock,
        {
            packageWithFiles("libpython-foo", "1.el9", {"/usr/lib/python3.9/site-packages/foo-1.0.egg-info"}),
            packageWithFiles("bash", "1.python3.el9", {"/usr/bin/bash"}),
            packageWithFiles("zlib", "1.el9", {"/usr/lib64/libz.so.1"}),
            packageWithFiles("python3-libs", "62.el9", {"/usr/lib64/python3.9/site-packages/libs-3.9.egg-info"}),
        }
    };
    EXPECT_CALL(*mock, headerGet(_, _, TD, _)).Times(AnyNumber());
    // As `rpm -qa | grep python` does: "python" anywhere in name-version-release.architecture.
    EXPECT_CALL(*mock, headerGet(_, RPMTAG_FILENAMES, TD, HEADERGET_EXT)).Times(3);
    RpmDbRowReader reader {mock, false};

    std::vector<std::string> files;

    while (reader.getNextPythonFiles(files));

    const std::vector<std::string> expected
    {
        "/usr/lib/python3.9/site-packages/foo-1.0.egg-info",
        "/usr/bin/bash",
        "/usr/lib64/python3.9/site-packages/libs-3.9.egg-info",
    };
    EXPECT_EQ(expected, files);
    EXPECT_EQ(0, db.pendingData());
}

TEST_F(RpmDbRowReaderTest, PythonPackageWithoutFiles)
{
    auto mock {std::make_shared<NiceMock<RpmLibMock>>()};
    FakeRpmDb db
    {
        *mock,
        {
            {{RPMTAG_NAME, std::string {"python3-empty"}}},
            packageWithFiles("python3-libs", "62.el8", {"/usr/lib64/python3.6/site-packages/libs-3.6.8.egg-info"}),
        }
    };
    RpmDbRowReader reader {mock, true};

    // The files found so far are kept: the reader only appends.
    std::vector<std::string> files {"/already/there.egg-info"};

    while (reader.getNextPythonFiles(files));

    const std::vector<std::string> expected
    {
        "/already/there.egg-info",
        "/usr/lib64/python3.6/site-packages/libs-3.6.8.egg-info",
    };
    EXPECT_EQ(expected, files);
    EXPECT_EQ(0, db.pendingData());
}
