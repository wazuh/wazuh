/*
 * Wazuh manager certs tool - the CRL half of `--from-master`
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifndef _MANAGER_CERTS_FROM_MASTER_CRL_HPP
#define _MANAGER_CERTS_FROM_MASTER_CRL_HPP

#include "crlFile.hpp"
#include "manager_certs/commands.hpp"

#include <ca_bundle/ca_bundle.hpp>

#include <ostream>
#include <string>
#include <vector>

namespace manager_certs
{
    /// The words of the merge that depend on where the incoming CRLs come from.
    struct CrlMergeWording
    {
        std::string prefix;         // every line on err starts with it
        std::string unusableAdvice; // tail of the "cannot be used (" refusal, from ");"
        std::string ignoredLead;    // head of the "not signed by a CA in the local CA bundle" warning
        std::string onlyTheirs;     // between the two serial lists of a conflict
        std::string conflictAdvice; // tail of a conflict
        std::string origin;         // "imported N CRL(s) from <origin>"
    };

    /// Steps C3-C7 of runFromMaster()'s contract over @p incoming, whatever brought them. The caller
    /// has already refused every incoming CRL with a non-empty crlProfileRefusal(): the merge does
    /// not repeat that check, and compares serial sets on the assumption that it passed.
    int mergeCrls(const WriteContext& context,
                  const FromMasterCrlRequest& request,
                  const BundleNow& bundle,
                  std::vector<ca_bundle::X509CrlPtr> incoming,
                  const CrlMergeWording& wording,
                  std::ostream& out,
                  std::ostream& err);

    /**
     * @brief The CRL half of `--from-master`: steps C1-C7 of runFromMaster()'s contract.
     *
     * Runs inside the bundle half's transaction, still holding the bundle lock @p context owns, and
     * only from its two exit-0 ends. Its return value is the command's exit code.
     *
     * @param context   The bundle half's open transaction: directory, bundle name, clock and IoPort.
     * @param request   The sub-request: `ca/` and the seam of its try-lock.
     * @param transport The same transport the bundle half used.
     * @param url       `https://<authority>:<port><prefix>/crl`, already built from components.
     */
    int importMasterCrls(const WriteContext& context,
                         const FromMasterCrlRequest& request,
                         const MasterTransport& transport,
                         const std::string& url,
                         std::ostream& out,
                         std::ostream& err);

} // namespace manager_certs

#endif // _MANAGER_CERTS_FROM_MASTER_CRL_HPP
