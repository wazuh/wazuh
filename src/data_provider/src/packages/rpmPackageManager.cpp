/*
 * Wazuh SysInfo
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation
 */

#include "rpmPackageManager.h"

#include <exception>
#include <map>
#include <stdexcept>
#include <vector>
#include <iostream>

// For O_RDONLY
#include <fcntl.h>

bool RpmPackageManager::ms_instantiated = false;

RpmPackageManager::RpmPackageManager(std::shared_ptr<IRpmLibWrapper>&& wrapper, const char* defaultDbPath)
    : m_rpmlib{wrapper}
{
    if (ms_instantiated)
    {
        throw std::runtime_error("there is another RPM instance already created");
    }

    if (m_rpmlib->rpmReadConfigFiles(nullptr, nullptr))
    {
        if (!defaultDbPath)
        {
            throw std::runtime_error("rpmReadConfigFiles failed");
        }

        // The path of the database is all librpm needs from its configuration to read it; the format is detected.
        m_rpmlib->rpmPushMacro("_dbpath", defaultDbPath);
    }

    ms_instantiated = true;
}

RpmPackageManager::~RpmPackageManager()
{
    // the constructor's rpmReadConfigFiles() call loads macros into rpm's
    // process-global macro context (rpmInitMacros()), which is never cleared automatically.
    // rpmFreeRpmrc() alone does not free it (different subsystem) — without this, every
    // construct/destruct cycle of RpmPackageManager permanently grows that global table.
    m_rpmlib->rpmFreeMacros();
    m_rpmlib->rpmFreeRpmrc();
    ms_instantiated = false;
}

std::string RpmPackageManager::Iterator::getAttribute(rpmTag tag) const
{
    std::string retval;

    if (m_rpmlib->headerGet(m_header, tag, m_dataContainer, HEADERGET_DEFAULT))
    {
        auto cstr {m_rpmlib->rpmtdGetString(m_dataContainer)};

        if (cstr)
        {
            retval = cstr;
        }
    }

    return retval;
}

uint64_t RpmPackageManager::Iterator::getAttributeNumber(rpmTag tag) const
{
    uint64_t retval {};

    if (m_rpmlib->headerGet(m_header, tag, m_dataContainer, HEADERGET_DEFAULT))
    {
        retval = m_rpmlib->rpmtdGetNumber(m_dataContainer);
    }

    return retval;
}

std::vector<std::string> RpmPackageManager::Iterator::getFiles() const
{
    std::vector<std::string> files;

    std::string packageName = getAttribute(RPMTAG_NAME);

    if (packageName.rfind("python", 0) != 0)
    {
        return files;
    }

    rpmfi fi = m_rpmlib->rpmfiNew(m_transactionSet, m_header, RPMTAG_BASENAMES, RPMFI_NOHEADER);

    if (!fi)
    {
        return files;
    }

    rpm_count_t file_count = m_rpmlib->rpmfiFC(fi);

    for (rpm_count_t i = 0; i < file_count && m_rpmlib->rpmfiNext(fi) >= 0; i++)
    {
        const char* path = m_rpmlib->rpmfiFN(fi);

        if (path)
        {
            files.emplace_back(path);
        }
    }

    m_rpmlib->rpmfiFree(fi);
    return files;
}

const RpmPackageManager::Iterator RpmPackageManager::END_ITERATOR{};

RpmPackageManager::Iterator::Iterator()
    : m_end{true}
{

}

RpmPackageManager::Iterator::Iterator(std::shared_ptr<IRpmLibWrapper>& rpmlib)
    : m_end{false},
      m_rpmlib{rpmlib},
      m_transactionSet{rpmlib->rpmtsCreate()}
{
    if (!m_transactionSet)
    {
        throw std::runtime_error("rpmtsCreate failed");
    }

    if (rpmlib->rpmtsOpenDB(m_transactionSet, O_RDONLY))
    {
        m_rpmlib->rpmtsFree(m_transactionSet);
        throw std::runtime_error("rpmtsOpenDB failed");
    }

    // Disable signature verification to avoid errors on systems where RPM is compiled without OpenPGP support
    rpmlib->rpmtsSetVSFlags(m_transactionSet, RPMVSF_MASK_NOSIGNATURES);

    if (rpmlib->rpmtsRun(m_transactionSet, nullptr, 0))
    {
        m_rpmlib->rpmtsCloseDB(m_transactionSet);
        m_rpmlib->rpmtsFree(m_transactionSet);
        throw std::runtime_error("rpmtsRun failed");
    }

    m_dataContainer = rpmlib->rpmtdNew();

    if (!m_dataContainer)
    {
        m_rpmlib->rpmtsCloseDB(m_transactionSet);
        m_rpmlib->rpmtsFree(m_transactionSet);
        throw std::runtime_error("rpmtdNew failed");
    }

    m_matches = rpmlib->rpmtsInitIterator(m_transactionSet, RPMTAG_NAME, nullptr, 0);

    if (!m_matches)
    {
        m_rpmlib->rpmtdFree(m_dataContainer);
        m_rpmlib->rpmtsCloseDB(m_transactionSet);
        m_rpmlib->rpmtsFree(m_transactionSet);
        throw std::runtime_error("rpmtsInitIterator failed");
    }

    // Prepare for first call to dereference (*) operator.
    ++(*this);
}

RpmPackageManager::Iterator::~Iterator()
{
    if (m_transactionSet)
    {
        m_rpmlib->rpmtsCloseDB(m_transactionSet);
        m_rpmlib->rpmtsFree(m_transactionSet);
    }

    if (m_dataContainer)
    {
        m_rpmlib->rpmtdFree(m_dataContainer);
    }

    if (m_matches)
    {
        m_rpmlib->rpmdbFreeIterator(m_matches);
    }
}

void RpmPackageManager::Iterator::operator++()
{
    m_header = m_rpmlib->rpmdbNextIterator(m_matches);

    if (!m_header)
    {
        m_end = true;
    }
}

RpmPackageManager::Package RpmPackageManager::Iterator::operator*()
{
    Package p;
    p.name = getAttribute(RPMTAG_NAME);
    p.version = getAttribute(RPMTAG_VERSION);
    p.release = getAttribute(RPMTAG_RELEASE);
    p.epoch = getAttributeNumber(RPMTAG_EPOCH);
    p.summary = getAttribute(RPMTAG_SUMMARY);
    p.installTime = std::to_string(getAttributeNumber(RPMTAG_INSTALLTIME));
    p.size = getAttributeNumber(RPMTAG_SIZE);
    p.vendor = getAttribute(RPMTAG_VENDOR);
    p.group = getAttribute(RPMTAG_GROUP);
    p.source = getAttribute(RPMTAG_SOURCE);
    p.architecture = getAttribute(RPMTAG_ARCH);
    p.description = getAttribute(RPMTAG_DESCRIPTION);
    p.files = getFiles();
    return p;
}
