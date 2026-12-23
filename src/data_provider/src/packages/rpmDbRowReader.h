/*
 * Wazuh SysInfo
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifndef _RPM_DB_ROW_READER_H
#define _RPM_DB_ROW_READER_H

#include <memory>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

// For O_RDONLY
#include <fcntl.h>

#include "rpmPackageManager.h"
#include "rpmlibWrapper.h"

// Reads the installed packages from the RPM database through librpm, whatever its format (Berkeley DB, SQLite
// or NDB), and returns each one as the tab-separated row that PackageLinuxHelper::parseRpm(const std::string&)
// parses: the same row the `rpm -qa --qf` fallback of getRpmInfo() produces.
// With `berkeleyDatabase` it reports what the Berkeley DB reader it replaces did; without it, what `rpm -qa` does.
class RpmDbRowReader final
{
    private:
        // Where every distribution keeps the database, or a link to it. Used on a system that has the database but
        // not rpm's configuration files, which is where librpm would otherwise learn it.
        static constexpr auto DEFAULT_DATABASE_PATH {"/var/lib/rpm"};

        std::shared_ptr<IRpmLibWrapper> m_rpmlib;
        // Owns the process-wide librpm state (configuration and macros) and rejects a second librpm session.
        RpmPackageManager m_session;
        rpmts m_transactionSet {nullptr};
        rpmtd m_dataContainer {nullptr};
        rpmdbMatchIterator m_matches {nullptr};
        bool m_databaseOpen {false};
        int m_logMask {0};
        int m_loggedErrors {0};
        size_t m_packages {0};
        bool m_berkeleyDatabase;
        bool m_end {false};

        // The iterator is freed before the database it reads is closed.
        void release()
        {
            if (m_matches)
            {
                m_rpmlib->rpmdbFreeIterator(m_matches);
            }

            if (m_dataContainer)
            {
                m_rpmlib->rpmtdFree(m_dataContainer);
            }

            if (m_databaseOpen)
            {
                m_rpmlib->rpmtsCloseDB(m_transactionSet);
            }

            if (m_transactionSet)
            {
                m_rpmlib->rpmtsFree(m_transactionSet);
            }

            m_rpmlib->rpmlogSetMask(m_logMask);
        }

        [[noreturn]] void fail(const char* message)
        {
            release();
            throw std::runtime_error {message};
        }

        // The iterator is not asked again once it is exhausted. librpm ends the iteration the same way when there
        // are no more packages and when its backend fails to read (a damaged database): the difference is whether it
        // logged an error meanwhile, and then what was read is not the list of installed packages. Neither is an
        // empty read: a system with an RPM database has packages in it, so librpm looked at the wrong file.
        Header nextHeader()
        {
            if (m_end)
            {
                return nullptr;
            }

            const auto header {m_rpmlib->rpmdbNextIterator(m_matches)};

            if (!header)
            {
                m_end = true;

                if (m_rpmlib->rpmlogGetNrecsByMask(RPMLOG_UPTO(RPMLOG_ERR)) != m_loggedErrors)
                {
                    throw std::runtime_error {"librpm reported an error while reading the database"};
                }

                if (0 == m_packages)
                {
                    throw std::runtime_error {"librpm found no packages in the database"};
                }
            }
            else
            {
                ++m_packages;
            }

            return header;
        }

        // An absent tag is an empty field. The summary and the group can carry one string per language: the
        // Berkeley DB reader took the first one, the untranslated one, which is what HEADERGET_RAW leaves at the
        // front; `rpm -qa` picks the one of the language of the environment, as HEADERGET_DEFAULT does.
        std::string getString(Header header, rpmTagVal tag) const
        {
            std::string retVal;

            if (m_rpmlib->headerGet(header, tag, m_dataContainer, m_berkeleyDatabase ? HEADERGET_RAW : HEADERGET_DEFAULT))
            {
                const auto value {m_rpmlib->rpmtdGetString(m_dataContainer)};

                if (value)
                {
                    retVal = value;
                }

                m_rpmlib->rpmtdFreeData(m_dataContainer);
            }

            return retVal;
        }

        // An absent tag is an empty field; a tag that is present with value 0 is "0", as an epoch of 0 is.
        std::string getNumber(Header header, rpmTagVal tag) const
        {
            std::string retVal;

            if (m_rpmlib->headerGet(header, tag, m_dataContainer, HEADERGET_DEFAULT))
            {
                retVal = std::to_string(m_rpmlib->rpmtdGetNumber(m_dataContainer));
                m_rpmlib->rpmtdFreeData(m_dataContainer);
            }

            return retVal;
        }

        // Each rule is the one of the reader this class replaces, so the same Python packages are skipped as owned
        // by an RPM: the Berkeley DB reader took the names starting with "python" or "platform-python", and the
        // `rpm -qa | grep python` query takes "python" anywhere in name-version-release.architecture.
        bool isPythonPackage(Header header) const
        {
            const auto name {getString(header, RPMTAG_NAME)};

            if (m_berkeleyDatabase)
            {
                return name.rfind("python", 0) == 0 || name.rfind("platform-python", 0) == 0;
            }

            const auto nvra {name + "-" + getString(header, RPMTAG_VERSION) + "-" + getString(header, RPMTAG_RELEASE) + "." + getString(header, RPMTAG_ARCH)};
            return nvra.find("python") != std::string::npos;
        }

    public:
        RpmDbRowReader(std::shared_ptr<IRpmLibWrapper> rpmlib, const bool berkeleyDatabase)
            : m_rpmlib {rpmlib},
              m_session {std::move(rpmlib), DEFAULT_DATABASE_PATH},
              m_berkeleyDatabase {berkeleyDatabase}
        {
            // librpm warns on stderr about what is normal here: a database in a format its configuration does not
            // name, or the indexes an old database lacks. Only its errors are let through while the database is in
            // use; the previous threshold is restored when it is released.
            m_logMask = m_rpmlib->rpmlogSetMask(RPMLOG_UPTO(RPMLOG_ERR));
            m_loggedErrors = m_rpmlib->rpmlogGetNrecsByMask(RPMLOG_UPTO(RPMLOG_ERR));
            m_transactionSet = m_rpmlib->rpmtsCreate();

            if (!m_transactionSet)
            {
                fail("rpmtsCreate failed");
            }

            // Disable signature verification to avoid errors on systems where RPM is compiled without OpenPGP support
            m_rpmlib->rpmtsSetVSFlags(m_transactionSet, RPMVSF_MASK_NOSIGNATURES);

            if (m_rpmlib->rpmtsOpenDB(m_transactionSet, O_RDONLY))
            {
                fail("rpmtsOpenDB failed");
            }

            m_databaseOpen = true;
            m_dataContainer = m_rpmlib->rpmtdNew();

            if (!m_dataContainer)
            {
                fail("rpmtdNew failed");
            }

            // The primary database, as `rpm -qa` reads it: it needs no index, only the packages file.
            m_matches = m_rpmlib->rpmtsInitIterator(m_transactionSet, RPMDBI_PACKAGES, nullptr, 0);

            if (!m_matches)
            {
                fail("rpmtsInitIterator failed");
            }
        }

        ~RpmDbRowReader()
        {
            release();
        }

        RpmDbRowReader(const RpmDbRowReader&) = delete;
        RpmDbRowReader& operator=(const RpmDbRowReader&) = delete;

        // Returns the row of the next package, or an empty string when there are no more.
        std::string getNext()
        {
            std::string retVal;
            const auto header {nextHeader()};

            if (header)
            {
                // Field order of RPMFields (sharedDefs.h).
                retVal += getString(header, RPMTAG_NAME) + "\t";
                retVal += getString(header, RPMTAG_ARCH) + "\t";
                retVal += getString(header, RPMTAG_SUMMARY) + "\t";
                retVal += getNumber(header, RPMTAG_SIZE) + "\t";
                retVal += getNumber(header, RPMTAG_EPOCH) + "\t";
                retVal += getString(header, RPMTAG_RELEASE) + "\t";
                retVal += getString(header, RPMTAG_VERSION) + "\t";
                retVal += getString(header, RPMTAG_VENDOR) + "\t";
                retVal += getNumber(header, RPMTAG_INSTALLTIME) + "\t";
                retVal += getString(header, RPMTAG_GROUP) + "\t";
                retVal += "\n";
            }

            return retVal;
        }

        // Appends the files of the next package when it is a Python package. Returns false when there are no more
        // packages.
        bool getNextPythonFiles(std::vector<std::string>& files)
        {
            const auto header {nextHeader()};

            if (!header)
            {
                return false;
            }

            // The file names as a header extension: librpm joins directory and base names and checks their indexes.
            if (isPythonPackage(header) && m_rpmlib->headerGet(header, RPMTAG_FILENAMES, m_dataContainer, HEADERGET_EXT))
            {
                auto file {m_rpmlib->rpmtdNextString(m_dataContainer)};

                while (file)
                {
                    files.emplace_back(file);
                    file = m_rpmlib->rpmtdNextString(m_dataContainer);
                }

                m_rpmlib->rpmtdFreeData(m_dataContainer);
            }

            return true;
        }
};

#endif // _RPM_DB_ROW_READER_H
