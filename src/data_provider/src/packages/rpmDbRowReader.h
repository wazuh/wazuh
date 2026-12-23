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

// For O_RDONLY
#include <fcntl.h>

#include "rpmPackageManager.h"
#include "rpmlibWrapper.h"

// Reads the installed packages from the RPM database through librpm, whatever its format (Berkeley DB, SQLite
// or NDB), and returns each one as the tab-separated row that PackageLinuxHelper::parseRpm(const std::string&)
// parses: the same row the `rpm -qa --qf` fallback of getRpmInfo() produces.
class RpmDbRowReader final
{
    private:
        std::shared_ptr<IRpmLibWrapper> m_rpmlib;
        // Owns the process-wide librpm state (configuration and macros) and rejects a second librpm session.
        RpmPackageManager m_session;
        rpmts m_transactionSet {nullptr};
        rpmtd m_dataContainer {nullptr};
        rpmdbMatchIterator m_matches {nullptr};
        bool m_databaseOpen {false};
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
        }

        [[noreturn]] void fail(const char* message)
        {
            release();
            throw std::runtime_error {message};
        }

        // An absent tag is an empty field.
        std::string getString(Header header, rpmTagVal tag) const
        {
            std::string retVal;

            if (m_rpmlib->headerGet(header, tag, m_dataContainer, HEADERGET_DEFAULT))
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

    public:
        explicit RpmDbRowReader(std::shared_ptr<IRpmLibWrapper> rpmlib)
            : m_rpmlib {rpmlib}
            , m_session {std::shared_ptr<IRpmLibWrapper> {rpmlib}}
        {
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
            const auto header {m_end ? nullptr : m_rpmlib->rpmdbNextIterator(m_matches)};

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
            else
            {
                m_end = true;
            }

            return retVal;
        }
};

#endif // _RPM_DB_ROW_READER_H
