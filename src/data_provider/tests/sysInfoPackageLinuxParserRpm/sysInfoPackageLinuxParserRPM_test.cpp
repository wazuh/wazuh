/*
 * Wazuh SysInfo
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation
 */

#include "sysInfoPackageLinuxParserRPM_test.hpp"
#include "packages/packageLinuxDataRetriever.h"
#include <rpm/header.h>
#include <rpm/rpmdb.h>
#include <rpm/rpmlib.h>
#include <rpm/rpmlog.h>
#include <rpm/rpmts.h>
#include <rpm/rpmmacro.h>
#include <fcntl.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>
#include <fstream>
#include <unordered_set>


using ::testing::_;
using ::testing::Return;
using ::testing::DoAll;
using ::testing::SetArgPointee;
using ::testing::AnyNumber;
using ::testing::HasSubstr;
using ::testing::StartsWith;
using ::testing::StrEq;
using ::testing::UnorderedElementsAre;

class UtilsMock
{
    public:
        MOCK_METHOD(std::string, exec, (const std::string&, const size_t));
        MOCK_METHOD(bool, existsRegular, (const std::string& path));
};

static UtilsMock* gs_utils_mock = NULL;

std::string UtilsWrapperLinux::exec(const std::string& cmd, const size_t bufferSize)
{
    return gs_utils_mock->exec(cmd, bufferSize);
}
bool UtilsWrapperLinux::existsRegular(const std::string& path)
{
    return gs_utils_mock->existsRegular(path);
}

class RpmLibMock
{
    public:
        MOCK_METHOD(int, rpmReadConfigFiles, (const char* file, const char* target));
        MOCK_METHOD(void, rpmFreeRpmrc, ());
        MOCK_METHOD(void, rpmFreeMacros, ());
        MOCK_METHOD(int, rpmPushMacro, (const char* name, const char* body));
        MOCK_METHOD(int, rpmlogSetMask, (int mask));
        MOCK_METHOD(int, rpmlogGetNrecsByMask, (unsigned mask));
        MOCK_METHOD(rpmtd, rpmtdNew, ());
        MOCK_METHOD(rpmtd, rpmtdFree, (rpmtd td));
        MOCK_METHOD(rpmts, rpmtsCreate, ());
        MOCK_METHOD(int, rpmtsOpenDB, (rpmts ts, int dbmode));
        MOCK_METHOD(int, rpmtsCloseDB, (rpmts ts));
        MOCK_METHOD(rpmts, rpmtsFree, (rpmts ts));
        MOCK_METHOD(int, headerGet, (Header h, rpmTagVal tag, rpmtd td, headerGetFlags flags));
        MOCK_METHOD(const char*, rpmtdGetString, (rpmtd td));
        MOCK_METHOD(uint64_t, rpmtdGetNumber, (rpmtd td));
        MOCK_METHOD(const char*, rpmtdNextString, (rpmtd td));
        MOCK_METHOD(void, rpmtdFreeData, (rpmtd td));
        MOCK_METHOD(int, rpmtsRun, (rpmts ts, rpmps okProbs, rpmprobFilterFlags ignoreSet));
        MOCK_METHOD(rpmdbMatchIterator, rpmtsInitIterator, (const rpmts ts, rpmDbiTagVal rpmtag, const void* keypointer, size_t keylen));
        MOCK_METHOD(rpmVSFlags, rpmtsSetVSFlags, (rpmts ts, rpmVSFlags vsflags));
        MOCK_METHOD(Header, rpmdbNextIterator, (rpmdbMatchIterator mi));
        MOCK_METHOD(rpmdbMatchIterator, rpmdbFreeIterator, (rpmdbMatchIterator mi));
        MOCK_METHOD(rpmfi, rpmfiNew, (rpmts ts, Header h, rpmTagVal tag, rpmfiFlags flags));
        MOCK_METHOD(rpm_count_t, rpmfiFC, (rpmfi fi));
        MOCK_METHOD(int, rpmfiNext, (rpmfi fi));
        MOCK_METHOD(const char*, rpmfiFN, (rpmfi fi));
        MOCK_METHOD(rpmfi, rpmfiFree, (rpmfi fi));
};

static RpmLibMock* gs_rpm_mock = NULL;

int rpmReadConfigFiles(const char* file, const char* target)
{
    return gs_rpm_mock->rpmReadConfigFiles(file, target);
}
void rpmFreeRpmrc()
{
    gs_rpm_mock->rpmFreeRpmrc();
}
void rpmFreeMacros(rpmMacroContext mc)
{
    (void)mc;
    gs_rpm_mock->rpmFreeMacros();
}
int rpmPushMacro(rpmMacroContext mc, const char* n, const char* o, const char* b, int level)
{
    (void)mc;
    (void)o;
    (void)level;
    return gs_rpm_mock->rpmPushMacro(n, b);
}
int rpmlogSetMask(int mask)
{
    return gs_rpm_mock->rpmlogSetMask(mask);
}
int rpmlogGetNrecsByMask(unsigned mask)
{
    return gs_rpm_mock->rpmlogGetNrecsByMask(mask);
}
rpmtd rpmtdNew()
{
    return gs_rpm_mock->rpmtdNew();
}
rpmtd rpmtdFree(rpmtd td)
{
    return gs_rpm_mock->rpmtdFree(td);
}
rpmts rpmtsCreate()
{
    return gs_rpm_mock->rpmtsCreate();
}
int rpmtsOpenDB(rpmts ts, int dbmode)
{
    return gs_rpm_mock->rpmtsOpenDB(ts, dbmode);
}
int rpmtsCloseDB(rpmts ts)
{
    return gs_rpm_mock->rpmtsCloseDB(ts);
}
rpmts rpmtsFree(rpmts ts)
{
    return gs_rpm_mock->rpmtsFree(ts);
}
int headerGet(Header h, rpmTagVal tag, rpmtd td, headerGetFlags flags)
{
    return gs_rpm_mock->headerGet(h, tag, td, flags);
}
const char* rpmtdGetString(rpmtd td)
{
    return gs_rpm_mock->rpmtdGetString(td);
}
uint64_t rpmtdGetNumber(rpmtd td)
{
    return gs_rpm_mock->rpmtdGetNumber(td);
}
const char* rpmtdNextString(rpmtd td)
{
    return gs_rpm_mock->rpmtdNextString(td);
}
void rpmtdFreeData(rpmtd td)
{
    gs_rpm_mock->rpmtdFreeData(td);
}
int rpmtsRun(rpmts ts, rpmps okProbs, rpmprobFilterFlags ignoreSet)
{
    return gs_rpm_mock->rpmtsRun(ts, okProbs, ignoreSet);
}
rpmdbMatchIterator rpmtsInitIterator(const rpmts ts, rpmDbiTagVal rpmtag, const void* keypointer, size_t keylen)
{
    return gs_rpm_mock->rpmtsInitIterator(ts, rpmtag, keypointer, keylen);
}
rpmVSFlags rpmtsSetVSFlags(rpmts ts, rpmVSFlags vsflags)
{
    return gs_rpm_mock->rpmtsSetVSFlags(ts, vsflags);
}
Header rpmdbNextIterator(rpmdbMatchIterator mi)
{
    return gs_rpm_mock->rpmdbNextIterator(mi);
}
rpmdbMatchIterator rpmdbFreeIterator(rpmdbMatchIterator mi)
{
    return gs_rpm_mock->rpmdbFreeIterator(mi);
}
rpmfi rpmfiNew(rpmts ts, Header h, rpmTagVal tag, rpmfiFlags flags)
{
    return gs_rpm_mock->rpmfiNew(ts, h, tag, flags);
}
rpm_count_t rpmfiFC(rpmfi fi)
{
    return gs_rpm_mock->rpmfiFC(fi);
}
int rpmfiNext(rpmfi fi)
{
    return gs_rpm_mock->rpmfiNext(fi);
}
const char* rpmfiFN(rpmfi fi)
{
    return gs_rpm_mock->rpmfiFN(fi);
}
rpmfi rpmfiFree(rpmfi fi)
{
    return gs_rpm_mock->rpmfiFree(fi);
}

namespace
{
    constexpr auto NDB_DATABASE {"/var/lib/rpm/Packages.db"};
    constexpr auto BERKELEY_DATABASE {"/var/lib/rpm/Packages"};
    constexpr auto RPM_QUERY {"rpm -qa --qf '%{name}\t%{arch}\t%{summary}\t%{size}\t%{epoch}\t%{release}\t%{version}\t%{vendor}\t%{installtime}\t%{group}\t\n'"};
    constexpr auto RPM_PYTHON_QUERY {"rpm -qa | grep -E 'python.*' | xargs -I {} rpm -ql {} | grep -E '\\.egg-info$|\\.dist-info$'"};

    const auto TS = reinterpret_cast<rpmts>(0x45);
    const auto TD = reinterpret_cast<rpmtd>(0x4D);
    const auto ITERATOR = reinterpret_cast<rpmdbMatchIterator>(0x41);
    const auto HEADER = reinterpret_cast<Header>(0xFE);
    constexpr int PREVIOUS_LOG_MASK = RPMLOG_UPTO(RPMLOG_WARNING);

    // What RpmDbRowReader does with librpm to open the database and to close it: the primary database,
    // read-only, and no transaction run (that is RpmPackageManager's way, kept for NDB).
    void expectRowReaderSession(RpmLibMock& rpm, const int configFilesResult = 0)
    {
        EXPECT_CALL(rpm, rpmReadConfigFiles(_, _)).Times(1).WillOnce(Return(configFilesResult));
        EXPECT_CALL(rpm, rpmlogSetMask(RPMLOG_UPTO(RPMLOG_ERR))).Times(1).WillOnce(Return(PREVIOUS_LOG_MASK));
        EXPECT_CALL(rpm, rpmlogSetMask(PREVIOUS_LOG_MASK)).Times(1);
        EXPECT_CALL(rpm, rpmtsCreate()).Times(1).WillOnce(Return(TS));
        EXPECT_CALL(rpm, rpmtsSetVSFlags(TS, RPMVSF_MASK_NOSIGNATURES)).Times(1).WillOnce(Return(0));
        EXPECT_CALL(rpm, rpmtsOpenDB(TS, O_RDONLY)).Times(1).WillOnce(Return(0));
        EXPECT_CALL(rpm, rpmtdNew()).Times(1).WillOnce(Return(TD));
        EXPECT_CALL(rpm, rpmtsInitIterator(TS, RPMDBI_PACKAGES, nullptr, 0)).Times(1).WillOnce(Return(ITERATOR));
        EXPECT_CALL(rpm, rpmtsRun(_, _, _)).Times(0);
        EXPECT_CALL(rpm, rpmdbFreeIterator(ITERATOR)).Times(1).WillOnce(Return(nullptr));
        EXPECT_CALL(rpm, rpmtdFree(TD)).Times(1).WillOnce(Return(nullptr));
        EXPECT_CALL(rpm, rpmtsCloseDB(TS)).Times(1).WillOnce(Return(0));
        EXPECT_CALL(rpm, rpmtsFree(TS)).Times(1).WillOnce(Return(nullptr));
        EXPECT_CALL(rpm, rpmFreeMacros()).Times(1);
        EXPECT_CALL(rpm, rpmFreeRpmrc()).Times(1);
    }

    // A directory with the two shapes of Python metadata getRpmPythonPackages() accepts: an .egg-info
    // file and a .dist-info directory holding METADATA.
    class PythonMetadataDir final
    {
        public:
            PythonMetadataDir()
            {
                char pattern[] {"/tmp/sysinfo_rpm_python_XXXXXX"};
                m_path = mkdtemp(pattern);
                std::ofstream {eggInfo()} << "Name: foo\n";
                mkdir(distInfo().c_str(), 0700);
                std::ofstream {distInfo() + "/METADATA"} << "Name: bar\n";
            }
            ~PythonMetadataDir()
            {
                unlink((distInfo() + "/METADATA").c_str());
                rmdir(distInfo().c_str());
                unlink(eggInfo().c_str());
                rmdir(m_path.c_str());
            }
            std::string eggInfo() const
            {
                return m_path + "/foo-1.0.egg-info";
            }
            std::string distInfo() const
            {
                return m_path + "/bar-2.0.dist-info";
            }
        private:
            std::string m_path;
    };
}

class CallbackMock
{
    public:
        CallbackMock() = default;
        ~CallbackMock() = default;
        MOCK_METHOD(void, callbackMock, (nlohmann::json&), ());
};

TEST(SysInfoPackageLinuxParserRPM_test, rpmFromLibRPM)
{
    CallbackMock wrapper;

    auto expectedPackage1 =
        R"({"name":"1","architecture":"2","description":"3","size":4,"version_":"5:7-6","vendor":"8","installed":"1970-01-01T00:00:09.000Z","category":"10","type":"rpm","path":" ","priority":" ","source":" "})"_json;

    auto utils_mock { std::make_unique<UtilsMock>() };
    auto rpm_mock { std::make_unique<RpmLibMock>() };

    gs_utils_mock = utils_mock.get();
    gs_rpm_mock = rpm_mock.get();
    rpmts ts = (rpmts) 0x123;
    rpmtd td = (rpmtd) 0x123;
    rpmdbMatchIterator mi = (rpmdbMatchIterator) 0x123;
    Header header = (Header) 0x123;

    EXPECT_CALL(*utils_mock, existsRegular(StrEq(BERKELEY_DATABASE))).Times(1).WillOnce(Return(false));
    EXPECT_CALL(*utils_mock, existsRegular(StrEq(NDB_DATABASE))).Times(1).WillOnce(Return(true));
    EXPECT_CALL(*rpm_mock, rpmReadConfigFiles(_, _)).Times(1).WillOnce(Return(0));
    EXPECT_CALL(*rpm_mock, rpmtsCreate()).Times(1).WillOnce(Return(ts));


    EXPECT_CALL(*rpm_mock, rpmtsOpenDB(_, _)).Times(1).WillOnce(Return(0));
    EXPECT_CALL(*rpm_mock, rpmtsRun(_, _, _)).Times(1).WillOnce(Return(0));
    EXPECT_CALL(*rpm_mock, rpmtdNew()).Times(1).WillOnce(Return(td));
    EXPECT_CALL(*rpm_mock, rpmtsInitIterator(_, RPMTAG_NAME, _, _)).Times(1).WillOnce(Return(mi));
    EXPECT_CALL(*rpm_mock, rpmdbNextIterator(_)).WillOnce(Return(header)).WillOnce(Return(nullptr));
    EXPECT_CALL(*rpm_mock, rpmtsCloseDB(_)).Times(1).WillOnce(Return(0));
    EXPECT_CALL(*rpm_mock, rpmtsFree(_)).Times(1).WillOnce(Return(nullptr));
    EXPECT_CALL(*rpm_mock, rpmtdFree(_)).Times(1).WillOnce(Return(nullptr));
    EXPECT_CALL(*rpm_mock, rpmdbFreeIterator(_)).Times(1).WillOnce(Return(nullptr));
    EXPECT_CALL(*rpm_mock, rpmFreeRpmrc());
    EXPECT_CALL(*rpm_mock, rpmFreeMacros());

    EXPECT_CALL(*rpm_mock, headerGet(_, _, _, _)).Times(AnyNumber()).WillRepeatedly(Return(1));
    // An NDB system keeps reporting the long description, not the summary.
    EXPECT_CALL(*rpm_mock, headerGet(_, RPMTAG_DESCRIPTION, _, _)).Times(1).WillOnce(Return(1));

    EXPECT_CALL(*rpm_mock, rpmtdGetString(_)) \
    .WillOnce(Return("1")) \
    .WillOnce(Return("7")) \
    .WillOnce(Return("6")) \
    .WillOnce(Return("summary")) \
    .WillOnce(Return("8")) \
    .WillOnce(Return("10")) \
    .WillOnce(Return("source")) \
    .WillOnce(Return("2")) \
    .WillOnce(Return("3")) \
    .WillOnce(Return("1"));
    EXPECT_CALL(*rpm_mock, rpmtdGetNumber(_)).WillOnce(Return(5)).WillOnce(Return(9)).WillOnce(Return(4));


    EXPECT_CALL(wrapper, callbackMock(expectedPackage1)).Times(1);
    EXPECT_CALL(*rpm_mock, rpmtsSetVSFlags(ts, RPMVSF_MASK_NOSIGNATURES)).Times(1).WillOnce(Return(0));

    getRpmInfo([&wrapper](nlohmann::json & data)
    {
        wrapper.callbackMock(data);
    });

}

TEST(SysInfoPackageLinuxParserRPM_test, rpmFallbackFromLibRPM)
{
    CallbackMock wrapper;

    auto expectedPackage1 =
        R"({"name":"1","architecture":"2","description":"3","size":4,"version_":"5:7-6","vendor":"8","installed":"1970-01-01T00:00:09.000Z","category":"10","type":"rpm","path":" ","priority":" ","source":" "})"_json;
    auto expectedPackage2 =
        R"({"name":"11","architecture":"12","description":"13","size":14,"version_":"15:17-16","vendor":"18","installed":"1970-01-01T00:00:19.000Z","category":"20","type":"rpm","path":" ","priority":" ","source":" "})"_json;

    auto utils_mock { std::make_unique<UtilsMock>() };
    auto rpm_mock { std::make_unique<RpmLibMock>() };

    gs_utils_mock = utils_mock.get();
    gs_rpm_mock = rpm_mock.get();

    EXPECT_CALL(*utils_mock, existsRegular(StrEq(BERKELEY_DATABASE))).Times(1).WillOnce(Return(false));
    EXPECT_CALL(*utils_mock, existsRegular(StrEq(NDB_DATABASE))).Times(1).WillOnce(Return(true));
    EXPECT_CALL(*rpm_mock, rpmReadConfigFiles(_, _)).Times(1).WillOnce(Return(1));
    EXPECT_CALL(*utils_mock, exec(_, _)).Times(1).WillOnce(Return("1\t2\t3\t4\t5\t6\t7\t8\t9\t10\t\n11\t12\t13\t14\t15\t16\t17\t18\t19\t20\t\n"));
    EXPECT_CALL(wrapper, callbackMock(expectedPackage1)).Times(1);
    EXPECT_CALL(wrapper, callbackMock(expectedPackage2)).Times(1);

    getRpmInfo([&wrapper](nlohmann::json & data)
    {
        wrapper.callbackMock(data);
    });

}

TEST(SysInfoPackageLinuxParserRPM_test, emptyRpmFallback)
{
    CallbackMock wrapper;

    auto utils_mock { std::make_unique<UtilsMock>() };
    auto rpm_mock { std::make_unique<RpmLibMock>() };

    gs_utils_mock = utils_mock.get();
    gs_rpm_mock = rpm_mock.get();

    EXPECT_CALL(*utils_mock, existsRegular(StrEq(BERKELEY_DATABASE))).Times(1).WillOnce(Return(false));
    EXPECT_CALL(*utils_mock, existsRegular(StrEq(NDB_DATABASE))).Times(1).WillOnce(Return(true));
    EXPECT_CALL(*rpm_mock, rpmReadConfigFiles(_, _)).Times(1).WillOnce(Return(1));
    EXPECT_CALL(*utils_mock, exec(_, _)).Times(1).WillOnce(Return(""));
    EXPECT_CALL(wrapper, callbackMock(_)).Times(0);

    getRpmInfo([&wrapper](nlohmann::json & data)
    {
        wrapper.callbackMock(data);
    });
}

TEST(SysInfoPackageLinuxParserRPM_test, invalidPackageParsingRpmFallback)
{
    CallbackMock wrapper;

    auto utils_mock { std::make_unique<UtilsMock>() };
    auto rpm_mock { std::make_unique<RpmLibMock>() };

    gs_utils_mock = utils_mock.get();
    gs_rpm_mock = rpm_mock.get();

    EXPECT_CALL(*utils_mock, existsRegular(StrEq(BERKELEY_DATABASE))).Times(1).WillOnce(Return(false));
    EXPECT_CALL(*utils_mock, existsRegular(StrEq(NDB_DATABASE))).Times(1).WillOnce(Return(true));
    EXPECT_CALL(*rpm_mock, rpmReadConfigFiles(_, _)).Times(1).WillOnce(Return(1));
    EXPECT_CALL(*utils_mock, exec(_, _)).Times(1).WillOnce(Return("this is not a valid rpm -qa output"));
    EXPECT_CALL(wrapper, callbackMock(_)).Times(0);

    getRpmInfo([&wrapper](nlohmann::json & data)
    {
        wrapper.callbackMock(data);
    });
}

// Without Packages.db (Berkeley DB and SQLite systems) the packages come from RpmDbRowReader: librpm walks the
// primary database and the summary is the description, as with the reader it replaces and with `rpm -qa`.
TEST(SysInfoPackageLinuxParserRPM_test, rpmFromRowReaderWithoutNdbDatabase)
{
    CallbackMock wrapper;

    auto expectedPackage1 =
        R"({"name":"1","architecture":"2","description":"3","size":4,"version_":"5:7-6","vendor":"8","installed":"1970-01-01T00:00:09.000Z","category":"10","type":"rpm","path":" ","priority":" ","source":" "})"_json;

    auto utils_mock { std::make_unique<UtilsMock>() };
    auto rpm_mock { std::make_unique<RpmLibMock>() };

    gs_utils_mock = utils_mock.get();
    gs_rpm_mock = rpm_mock.get();

    EXPECT_CALL(*utils_mock, existsRegular(StrEq(BERKELEY_DATABASE))).Times(1).WillOnce(Return(true));
    EXPECT_CALL(*utils_mock, existsRegular(StrEq(NDB_DATABASE))).Times(0);
    EXPECT_CALL(*utils_mock, exec(_, _)).Times(0);
    expectRowReaderSession(*rpm_mock);
    EXPECT_CALL(*rpm_mock, rpmdbNextIterator(ITERATOR)).WillOnce(Return(HEADER)).WillOnce(Return(nullptr));

    // A Berkeley DB system: the seven strings untranslated (HEADERGET_RAW), as the reader it had read them.
    EXPECT_CALL(*rpm_mock, headerGet(HEADER, _, TD, HEADERGET_RAW)).Times(7).WillRepeatedly(Return(1));
    EXPECT_CALL(*rpm_mock, headerGet(HEADER, _, TD, HEADERGET_DEFAULT)).Times(3).WillRepeatedly(Return(1));
    EXPECT_CALL(*rpm_mock, headerGet(_, RPMTAG_DESCRIPTION, _, _)).Times(0);
    EXPECT_CALL(*rpm_mock, rpmtdFreeData(TD)).Times(10);
    EXPECT_CALL(*rpm_mock, rpmtdGetString(TD)) \
    .WillOnce(Return("1")) \
    .WillOnce(Return("2")) \
    .WillOnce(Return("3")) \
    .WillOnce(Return("6")) \
    .WillOnce(Return("7")) \
    .WillOnce(Return("8")) \
    .WillOnce(Return("10"));
    EXPECT_CALL(*rpm_mock, rpmtdGetNumber(TD)).WillOnce(Return(4)).WillOnce(Return(5)).WillOnce(Return(9));

    EXPECT_CALL(wrapper, callbackMock(expectedPackage1)).Times(1);

    getRpmInfo([&wrapper](nlohmann::json & data)
    {
        wrapper.callbackMock(data);
    });
}

// The database cannot be opened (damaged, unknown format): the packages come from `rpm -qa`.
TEST(SysInfoPackageLinuxParserRPM_test, rpmFallbackFromRowReaderOpenError)
{
    CallbackMock wrapper;

    auto expectedPackage1 =
        R"({"name":"1","architecture":"2","description":"3","size":4,"version_":"5:7-6","vendor":"8","installed":"1970-01-01T00:00:09.000Z","category":"10","type":"rpm","path":" ","priority":" ","source":" "})"_json;
    auto expectedPackage2 =
        R"({"name":"11","architecture":"12","description":"13","size":14,"version_":"15:17-16","vendor":"18","installed":"1970-01-01T00:00:19.000Z","category":"20","type":"rpm","path":" ","priority":" ","source":" "})"_json;

    auto utils_mock { std::make_unique<UtilsMock>() };
    auto rpm_mock { std::make_unique<RpmLibMock>() };

    gs_utils_mock = utils_mock.get();
    gs_rpm_mock = rpm_mock.get();

    EXPECT_CALL(*utils_mock, existsRegular(StrEq(BERKELEY_DATABASE))).Times(1).WillOnce(Return(true));
    EXPECT_CALL(*utils_mock, existsRegular(StrEq(NDB_DATABASE))).Times(0);
    EXPECT_CALL(*rpm_mock, rpmReadConfigFiles(_, _)).Times(1).WillOnce(Return(0));
    EXPECT_CALL(*rpm_mock, rpmtsCreate()).Times(1).WillOnce(Return(TS));
    EXPECT_CALL(*rpm_mock, rpmtsOpenDB(TS, O_RDONLY)).Times(1).WillOnce(Return(1));
    EXPECT_CALL(*rpm_mock, rpmlogSetMask(RPMLOG_UPTO(RPMLOG_ERR))).Times(1).WillOnce(Return(PREVIOUS_LOG_MASK));
    EXPECT_CALL(*rpm_mock, rpmlogSetMask(PREVIOUS_LOG_MASK)).Times(1);
    EXPECT_CALL(*rpm_mock, rpmtsInitIterator(_, _, _, _)).Times(0);
    EXPECT_CALL(*rpm_mock, rpmtsFree(TS)).Times(1).WillOnce(Return(nullptr));
    EXPECT_CALL(*rpm_mock, rpmFreeMacros()).Times(1);
    EXPECT_CALL(*rpm_mock, rpmFreeRpmrc()).Times(1);
    EXPECT_CALL(*utils_mock, exec(StrEq(RPM_QUERY), _)).Times(1).WillOnce(Return("1\t2\t3\t4\t5\t6\t7\t8\t9\t10\t\n11\t12\t13\t14\t15\t16\t17\t18\t19\t20\t\n"));
    EXPECT_CALL(wrapper, callbackMock(expectedPackage1)).Times(1);
    EXPECT_CALL(wrapper, callbackMock(expectedPackage2)).Times(1);

    getRpmInfo([&wrapper](nlohmann::json & data)
    {
        wrapper.callbackMock(data);
    });
}

// The database opens but cannot be walked: the packages come from `rpm -qa`.
TEST(SysInfoPackageLinuxParserRPM_test, rpmFallbackFromRowReaderIteratorError)
{
    CallbackMock wrapper;

    auto expectedPackage1 =
        R"({"name":"1","architecture":"2","description":"3","size":4,"version_":"5:7-6","vendor":"8","installed":"1970-01-01T00:00:09.000Z","category":"10","type":"rpm","path":" ","priority":" ","source":" "})"_json;

    auto utils_mock { std::make_unique<UtilsMock>() };
    auto rpm_mock { std::make_unique<RpmLibMock>() };

    gs_utils_mock = utils_mock.get();
    gs_rpm_mock = rpm_mock.get();

    // Neither file: a SQLite system.
    EXPECT_CALL(*utils_mock, existsRegular(StrEq(BERKELEY_DATABASE))).Times(1).WillOnce(Return(false));
    EXPECT_CALL(*utils_mock, existsRegular(StrEq(NDB_DATABASE))).Times(1).WillOnce(Return(false));
    EXPECT_CALL(*rpm_mock, rpmReadConfigFiles(_, _)).Times(1).WillOnce(Return(0));
    EXPECT_CALL(*rpm_mock, rpmtsCreate()).Times(1).WillOnce(Return(TS));
    EXPECT_CALL(*rpm_mock, rpmtsOpenDB(TS, O_RDONLY)).Times(1).WillOnce(Return(0));
    EXPECT_CALL(*rpm_mock, rpmtdNew()).Times(1).WillOnce(Return(TD));
    EXPECT_CALL(*rpm_mock, rpmtsInitIterator(TS, RPMDBI_PACKAGES, nullptr, 0)).Times(1).WillOnce(Return(nullptr));
    EXPECT_CALL(*rpm_mock, rpmtdFree(TD)).Times(1).WillOnce(Return(nullptr));
    EXPECT_CALL(*rpm_mock, rpmtsCloseDB(TS)).Times(1).WillOnce(Return(0));
    EXPECT_CALL(*rpm_mock, rpmtsFree(TS)).Times(1).WillOnce(Return(nullptr));
    EXPECT_CALL(*rpm_mock, rpmFreeMacros()).Times(1);
    EXPECT_CALL(*rpm_mock, rpmFreeRpmrc()).Times(1);
    EXPECT_CALL(*utils_mock, exec(StrEq(RPM_QUERY), _)).Times(1).WillOnce(Return("1\t2\t3\t4\t5\t6\t7\t8\t9\t10\t\n"));
    EXPECT_CALL(wrapper, callbackMock(expectedPackage1)).Times(1);

    getRpmInfo([&wrapper](nlohmann::json & data)
    {
        wrapper.callbackMock(data);
    });
}

// Python files owned by an RPM, Berkeley DB system: only packages named python* or platform-python*.
TEST(SysInfoPackageLinuxParserRPM_test, pythonPackagesFromRowReaderBerkeleyNameRule)
{
    const PythonMetadataDir dir;
    const auto eggInfo { dir.eggInfo() };
    const auto distInfo { dir.distInfo() };

    auto utils_mock { std::make_unique<UtilsMock>() };
    auto rpm_mock { std::make_unique<RpmLibMock>() };

    gs_utils_mock = utils_mock.get();
    gs_rpm_mock = rpm_mock.get();

    const auto otherHeader = reinterpret_cast<Header>(0xFD);

    EXPECT_CALL(*utils_mock, existsRegular(StrEq(BERKELEY_DATABASE))).Times(1).WillOnce(Return(true));
    EXPECT_CALL(*utils_mock, existsRegular(StrEq(NDB_DATABASE))).Times(0);
    EXPECT_CALL(*utils_mock, exec(_, _)).Times(0);
    expectRowReaderSession(*rpm_mock);
    EXPECT_CALL(*rpm_mock, rpmdbNextIterator(ITERATOR)).WillOnce(Return(HEADER)).WillOnce(Return(otherHeader)).WillOnce(Return(nullptr));

    // First package: platform-python-setuptools, with both metadata files. Second: libpython-foo, whose
    // name does not start with "python", so its files are not even asked for.
    EXPECT_CALL(*rpm_mock, headerGet(_, RPMTAG_NAME, TD, HEADERGET_RAW)).Times(2).WillRepeatedly(Return(1));
    EXPECT_CALL(*rpm_mock, rpmtdGetString(TD)).WillOnce(Return("platform-python-setuptools")).WillOnce(Return("libpython-foo"));
    EXPECT_CALL(*rpm_mock, headerGet(HEADER, RPMTAG_FILENAMES, TD, HEADERGET_EXT)).Times(1).WillOnce(Return(1));
    EXPECT_CALL(*rpm_mock, headerGet(otherHeader, RPMTAG_FILENAMES, _, _)).Times(0);
    EXPECT_CALL(*rpm_mock, rpmtdNextString(TD)) \
    .WillOnce(Return(eggInfo.c_str())) \
    .WillOnce(Return("/usr/lib/python3.6/site-packages/setuptools/__init__.py")) \
    .WillOnce(Return(distInfo.c_str())) \
    .WillOnce(Return(nullptr));
    EXPECT_CALL(*rpm_mock, rpmtdFreeData(TD)).Times(3);

    std::unordered_set<std::string> pythonPackages;
    getRpmPythonPackages(pythonPackages);

    EXPECT_THAT(pythonPackages, UnorderedElementsAre(eggInfo, distInfo + "/METADATA"));
}

// Python files owned by an RPM, SQLite system: "python" anywhere in name-version-release.architecture, as
// the `rpm -qa | grep python` query this path replaces.
TEST(SysInfoPackageLinuxParserRPM_test, pythonPackagesFromRowReaderQueryNameRule)
{
    const PythonMetadataDir dir;
    const auto eggInfo { dir.eggInfo() };

    auto utils_mock { std::make_unique<UtilsMock>() };
    auto rpm_mock { std::make_unique<RpmLibMock>() };

    gs_utils_mock = utils_mock.get();
    gs_rpm_mock = rpm_mock.get();

    EXPECT_CALL(*utils_mock, existsRegular(StrEq(BERKELEY_DATABASE))).Times(1).WillOnce(Return(false));
    EXPECT_CALL(*utils_mock, existsRegular(StrEq(NDB_DATABASE))).Times(1).WillOnce(Return(false));
    EXPECT_CALL(*utils_mock, exec(_, _)).Times(0);
    expectRowReaderSession(*rpm_mock);
    EXPECT_CALL(*rpm_mock, rpmdbNextIterator(ITERATOR)).WillOnce(Return(HEADER)).WillOnce(Return(nullptr));

    EXPECT_CALL(*rpm_mock, headerGet(HEADER, _, TD, HEADERGET_DEFAULT)).Times(4).WillRepeatedly(Return(1));
    EXPECT_CALL(*rpm_mock, rpmtdGetString(TD)) \
    .WillOnce(Return("libpython-foo")) \
    .WillOnce(Return("1.0")) \
    .WillOnce(Return("1.el9")) \
    .WillOnce(Return("x86_64"));
    EXPECT_CALL(*rpm_mock, headerGet(HEADER, RPMTAG_FILENAMES, TD, HEADERGET_EXT)).Times(1).WillOnce(Return(1));
    EXPECT_CALL(*rpm_mock, rpmtdNextString(TD)).WillOnce(Return(eggInfo.c_str())).WillOnce(Return(nullptr));
    EXPECT_CALL(*rpm_mock, rpmtdFreeData(TD)).Times(5);

    std::unordered_set<std::string> pythonPackages;
    getRpmPythonPackages(pythonPackages);

    EXPECT_THAT(pythonPackages, UnorderedElementsAre(eggInfo));
}

// The database cannot be read: the Python files come from the `rpm -qa | grep python | xargs rpm -ql` query.
TEST(SysInfoPackageLinuxParserRPM_test, pythonPackagesFallbackFromRowReader)
{
    const PythonMetadataDir dir;
    const auto eggInfo { dir.eggInfo() };
    const auto distInfo { dir.distInfo() };

    auto utils_mock { std::make_unique<UtilsMock>() };
    auto rpm_mock { std::make_unique<RpmLibMock>() };

    gs_utils_mock = utils_mock.get();
    gs_rpm_mock = rpm_mock.get();

    EXPECT_CALL(*utils_mock, existsRegular(StrEq(BERKELEY_DATABASE))).Times(1).WillOnce(Return(true));
    EXPECT_CALL(*utils_mock, existsRegular(StrEq(NDB_DATABASE))).Times(0);
    EXPECT_CALL(*rpm_mock, rpmReadConfigFiles(_, _)).Times(1).WillOnce(Return(0));
    EXPECT_CALL(*rpm_mock, rpmtsCreate()).Times(1).WillOnce(Return(nullptr));
    EXPECT_CALL(*utils_mock, exec(StrEq(RPM_PYTHON_QUERY), _)).Times(1).WillOnce(Return(eggInfo + "\n" + distInfo + "\n"));

    std::unordered_set<std::string> pythonPackages;
    getRpmPythonPackages(pythonPackages);

    EXPECT_THAT(pythonPackages, UnorderedElementsAre(eggInfo, distInfo + "/METADATA"));
}

// With Packages.db (NDB) the Python files keep coming from RpmPackageManager and its file iterator.
TEST(SysInfoPackageLinuxParserRPM_test, pythonPackagesFromLibRPMWithNdbDatabase)
{
    const PythonMetadataDir dir;
    const auto eggInfo { dir.eggInfo() };

    auto utils_mock { std::make_unique<UtilsMock>() };
    auto rpm_mock { std::make_unique<RpmLibMock>() };

    gs_utils_mock = utils_mock.get();
    gs_rpm_mock = rpm_mock.get();

    const auto fi = reinterpret_cast<rpmfi>(0x77);

    EXPECT_CALL(*utils_mock, existsRegular(StrEq(BERKELEY_DATABASE))).Times(1).WillOnce(Return(false));
    EXPECT_CALL(*utils_mock, existsRegular(StrEq(NDB_DATABASE))).Times(1).WillOnce(Return(true));
    EXPECT_CALL(*utils_mock, exec(_, _)).Times(0);
    EXPECT_CALL(*rpm_mock, rpmReadConfigFiles(_, _)).Times(1).WillOnce(Return(0));
    EXPECT_CALL(*rpm_mock, rpmtsCreate()).Times(1).WillOnce(Return(TS));
    EXPECT_CALL(*rpm_mock, rpmtsOpenDB(TS, O_RDONLY)).Times(1).WillOnce(Return(0));
    EXPECT_CALL(*rpm_mock, rpmtsSetVSFlags(TS, RPMVSF_MASK_NOSIGNATURES)).Times(1).WillOnce(Return(0));
    EXPECT_CALL(*rpm_mock, rpmtsRun(TS, _, _)).Times(1).WillOnce(Return(0));
    EXPECT_CALL(*rpm_mock, rpmtdNew()).Times(1).WillOnce(Return(TD));
    EXPECT_CALL(*rpm_mock, rpmtsInitIterator(TS, RPMTAG_NAME, _, _)).Times(1).WillOnce(Return(ITERATOR));
    EXPECT_CALL(*rpm_mock, rpmdbNextIterator(ITERATOR)).WillOnce(Return(HEADER)).WillOnce(Return(nullptr));
    EXPECT_CALL(*rpm_mock, headerGet(HEADER, _, TD, HEADERGET_DEFAULT)).Times(AnyNumber()).WillRepeatedly(Return(1));
    EXPECT_CALL(*rpm_mock, rpmtdGetString(TD)).Times(AnyNumber()).WillRepeatedly(Return("python3-foo"));
    EXPECT_CALL(*rpm_mock, rpmtdGetNumber(TD)).Times(AnyNumber()).WillRepeatedly(Return(1));
    EXPECT_CALL(*rpm_mock, rpmlogSetMask(_)).Times(0);
    EXPECT_CALL(*rpm_mock, rpmfiNew(TS, HEADER, RPMTAG_BASENAMES, _)).Times(1).WillOnce(Return(fi));
    EXPECT_CALL(*rpm_mock, rpmfiFC(fi)).Times(1).WillOnce(Return(1));
    EXPECT_CALL(*rpm_mock, rpmfiNext(fi)).Times(1).WillOnce(Return(0));
    EXPECT_CALL(*rpm_mock, rpmfiFN(fi)).Times(1).WillOnce(Return(eggInfo.c_str()));
    EXPECT_CALL(*rpm_mock, rpmfiFree(fi)).Times(1).WillOnce(Return(nullptr));
    EXPECT_CALL(*rpm_mock, headerGet(_, RPMTAG_FILENAMES, _, _)).Times(0);
    EXPECT_CALL(*rpm_mock, rpmtsCloseDB(TS)).Times(1).WillOnce(Return(0));
    EXPECT_CALL(*rpm_mock, rpmtsFree(TS)).Times(1).WillOnce(Return(nullptr));
    EXPECT_CALL(*rpm_mock, rpmtdFree(TD)).Times(1).WillOnce(Return(nullptr));
    EXPECT_CALL(*rpm_mock, rpmdbFreeIterator(ITERATOR)).Times(1).WillOnce(Return(nullptr));
    EXPECT_CALL(*rpm_mock, rpmFreeMacros()).Times(1);
    EXPECT_CALL(*rpm_mock, rpmFreeRpmrc()).Times(1);

    std::unordered_set<std::string> pythonPackages;
    getRpmPythonPackages(pythonPackages);

    EXPECT_THAT(pythonPackages, UnorderedElementsAre(eggInfo));
}

// librpm reads part of a damaged database and then reports an error: what it read is discarded and the packages
// come from `rpm -qa`, once. An incomplete list would make the missing packages look uninstalled.
TEST(SysInfoPackageLinuxParserRPM_test, rpmFallbackFromRowReaderReadError)
{
    CallbackMock wrapper;

    auto fallbackPackage1 =
        R"({"name":"1","architecture":"2","description":"3","size":4,"version_":"5:7-6","vendor":"8","installed":"1970-01-01T00:00:09.000Z","category":"10","type":"rpm","path":" ","priority":" ","source":" "})"_json;
    auto fallbackPackage2 =
        R"({"name":"11","architecture":"12","description":"13","size":14,"version_":"15:17-16","vendor":"18","installed":"1970-01-01T00:00:19.000Z","category":"20","type":"rpm","path":" ","priority":" ","source":" "})"_json;

    auto utils_mock { std::make_unique<UtilsMock>() };
    auto rpm_mock { std::make_unique<RpmLibMock>() };

    gs_utils_mock = utils_mock.get();
    gs_rpm_mock = rpm_mock.get();

    EXPECT_CALL(*utils_mock, existsRegular(StrEq(BERKELEY_DATABASE))).Times(1).WillOnce(Return(true));
    EXPECT_CALL(*utils_mock, existsRegular(StrEq(NDB_DATABASE))).Times(0);
    expectRowReaderSession(*rpm_mock);
    // One package read, then the backend fails: the iterator ends and librpm has one more error on record.
    EXPECT_CALL(*rpm_mock, rpmdbNextIterator(ITERATOR)).WillOnce(Return(HEADER)).WillOnce(Return(nullptr));
    EXPECT_CALL(*rpm_mock, rpmlogGetNrecsByMask(RPMLOG_UPTO(RPMLOG_ERR))).WillOnce(Return(0)).WillOnce(Return(1));
    EXPECT_CALL(*rpm_mock, headerGet(HEADER, _, TD, _)).Times(10).WillRepeatedly(Return(1));
    EXPECT_CALL(*rpm_mock, rpmtdGetString(TD)).Times(7).WillRepeatedly(Return("partial"));
    EXPECT_CALL(*rpm_mock, rpmtdGetNumber(TD)).Times(3).WillRepeatedly(Return(1));
    EXPECT_CALL(*utils_mock, exec(StrEq(RPM_QUERY), _)).Times(1).WillOnce(Return("1\t2\t3\t4\t5\t6\t7\t8\t9\t10\t\n11\t12\t13\t14\t15\t16\t17\t18\t19\t20\t\n"));

    // Only the two packages of `rpm -qa` reach the callback; the one read before the error does not.
    EXPECT_CALL(wrapper, callbackMock(_)).Times(0);
    EXPECT_CALL(wrapper, callbackMock(fallbackPackage1)).Times(1);
    EXPECT_CALL(wrapper, callbackMock(fallbackPackage2)).Times(1);

    getRpmInfo([&wrapper](nlohmann::json & data)
    {
        wrapper.callbackMock(data);
    });
}

// The same for the Python files: the ones listed before the read error are discarded.
TEST(SysInfoPackageLinuxParserRPM_test, pythonPackagesFallbackFromRowReaderReadError)
{
    const PythonMetadataDir dir;
    const auto eggInfo { dir.eggInfo() };
    const auto distInfo { dir.distInfo() };

    auto utils_mock { std::make_unique<UtilsMock>() };
    auto rpm_mock { std::make_unique<RpmLibMock>() };

    gs_utils_mock = utils_mock.get();
    gs_rpm_mock = rpm_mock.get();

    EXPECT_CALL(*utils_mock, existsRegular(StrEq(BERKELEY_DATABASE))).Times(1).WillOnce(Return(true));
    EXPECT_CALL(*utils_mock, existsRegular(StrEq(NDB_DATABASE))).Times(0);
    expectRowReaderSession(*rpm_mock);
    EXPECT_CALL(*rpm_mock, rpmdbNextIterator(ITERATOR)).WillOnce(Return(HEADER)).WillOnce(Return(nullptr));
    EXPECT_CALL(*rpm_mock, rpmlogGetNrecsByMask(RPMLOG_UPTO(RPMLOG_ERR))).WillOnce(Return(0)).WillOnce(Return(1));
    // The package read before the error owns the .egg-info file...
    EXPECT_CALL(*rpm_mock, headerGet(HEADER, RPMTAG_NAME, TD, HEADERGET_RAW)).Times(1).WillOnce(Return(1));
    EXPECT_CALL(*rpm_mock, rpmtdGetString(TD)).WillOnce(Return("python3-foo"));
    EXPECT_CALL(*rpm_mock, headerGet(HEADER, RPMTAG_FILENAMES, TD, HEADERGET_EXT)).Times(1).WillOnce(Return(1));
    EXPECT_CALL(*rpm_mock, rpmtdNextString(TD)).WillOnce(Return(eggInfo.c_str())).WillOnce(Return(nullptr));
    // ...but only what the `rpm -qa` query lists is kept.
    EXPECT_CALL(*utils_mock, exec(StrEq(RPM_PYTHON_QUERY), _)).Times(1).WillOnce(Return(distInfo + "\n"));

    std::unordered_set<std::string> pythonPackages;
    getRpmPythonPackages(pythonPackages);

    EXPECT_THAT(pythonPackages, UnorderedElementsAre(distInfo + "/METADATA"));
}

// librpm reads no package at all (it picked up a stray file of another format, or found no database where its
// configuration points): an empty list would make every package look uninstalled, so `rpm -qa` is asked.
TEST(SysInfoPackageLinuxParserRPM_test, rpmFallbackFromRowReaderEmptyRead)
{
    CallbackMock wrapper;

    auto fallbackPackage1 =
        R"({"name":"1","architecture":"2","description":"3","size":4,"version_":"5:7-6","vendor":"8","installed":"1970-01-01T00:00:09.000Z","category":"10","type":"rpm","path":" ","priority":" ","source":" "})"_json;

    auto utils_mock { std::make_unique<UtilsMock>() };
    auto rpm_mock { std::make_unique<RpmLibMock>() };

    gs_utils_mock = utils_mock.get();
    gs_rpm_mock = rpm_mock.get();

    // Both files present: the Berkeley one decides, as it did before, and Packages.db is not looked at.
    EXPECT_CALL(*utils_mock, existsRegular(StrEq(BERKELEY_DATABASE))).Times(1).WillOnce(Return(true));
    EXPECT_CALL(*utils_mock, existsRegular(StrEq(NDB_DATABASE))).Times(0);
    expectRowReaderSession(*rpm_mock);
    EXPECT_CALL(*rpm_mock, rpmdbNextIterator(ITERATOR)).WillOnce(Return(nullptr));
    EXPECT_CALL(*utils_mock, exec(StrEq(RPM_QUERY), _)).Times(1).WillOnce(Return("1\t2\t3\t4\t5\t6\t7\t8\t9\t10\t\n"));
    EXPECT_CALL(wrapper, callbackMock(fallbackPackage1)).Times(1);

    getRpmInfo([&wrapper](nlohmann::json & data)
    {
        wrapper.callbackMock(data);
    });
}

// No rpm configuration files (an image with the database but without rpm): the reader still reads the database,
// from its usual path, instead of ending in a `rpm -qa` that such a system cannot run.
TEST(SysInfoPackageLinuxParserRPM_test, rpmFromRowReaderWithoutRpmConfiguration)
{
    CallbackMock wrapper;

    auto expectedPackage1 =
        R"({"name":"1","architecture":"2","description":"3","size":4,"version_":"5:7-6","vendor":"8","installed":"1970-01-01T00:00:09.000Z","category":"10","type":"rpm","path":" ","priority":" ","source":" "})"_json;

    auto utils_mock { std::make_unique<UtilsMock>() };
    auto rpm_mock { std::make_unique<RpmLibMock>() };

    gs_utils_mock = utils_mock.get();
    gs_rpm_mock = rpm_mock.get();

    EXPECT_CALL(*utils_mock, existsRegular(StrEq(BERKELEY_DATABASE))).Times(1).WillOnce(Return(true));
    EXPECT_CALL(*utils_mock, exec(_, _)).Times(0);
    expectRowReaderSession(*rpm_mock, -1);
    EXPECT_CALL(*rpm_mock, rpmPushMacro(StrEq("_dbpath"), StrEq("/var/lib/rpm"))).Times(1).WillOnce(Return(0));
    EXPECT_CALL(*rpm_mock, rpmdbNextIterator(ITERATOR)).WillOnce(Return(HEADER)).WillOnce(Return(nullptr));
    EXPECT_CALL(*rpm_mock, headerGet(HEADER, _, TD, _)).Times(10).WillRepeatedly(Return(1));
    EXPECT_CALL(*rpm_mock, rpmtdGetString(TD)) \
    .WillOnce(Return("1")) \
    .WillOnce(Return("2")) \
    .WillOnce(Return("3")) \
    .WillOnce(Return("6")) \
    .WillOnce(Return("7")) \
    .WillOnce(Return("8")) \
    .WillOnce(Return("10"));
    EXPECT_CALL(*rpm_mock, rpmtdGetNumber(TD)).WillOnce(Return(4)).WillOnce(Return(5)).WillOnce(Return(9));
    EXPECT_CALL(wrapper, callbackMock(expectedPackage1)).Times(1);

    getRpmInfo([&wrapper](nlohmann::json & data)
    {
        wrapper.callbackMock(data);
    });
}
