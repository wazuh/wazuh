/*
 * Wazuh manager certs tool - `import-crl`
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include "manager_certs/commands.hpp"

#include "crlFile.hpp"
#include "fromMasterCrl.hpp"

#include <ca_bundle/ca_bundle.hpp>

#include <openssl/err.h>
#include <openssl/x509.h>

#include <ctime>
#include <optional>
#include <set>
#include <string>
#include <utility>

namespace manager_certs
{
    int runImportCrl(WriteRequest request,
                     const FromMasterCrlRequest& crl,
                     const std::string& input,
                     const std::string& inputDisplay,
                     std::ostream& out,
                     std::ostream& err)
    {
        const std::string prefix = "wazuh-manager-certs: import-crl: ";
        const auto refuse = [&err, &prefix](int code, const std::string& text)
        {
            err << prefix << text << '\n';
            return code;
        };

        // 1: the whole input judged before anything is opened or locked -- a file this command
        // refuses must not even create <bundle>.lock. Any CRL that fails refuses the whole file.
        ca_bundle::PemCrls read = ca_bundle::readPemCrls(input);
        if (!read.readToEnd)
        {
            return refuse(1, inputDisplay + ": a PEM block cannot be decoded; nothing imported");
        }
        if (read.crls.empty())
        {
            return refuse(1,
                          inputDisplay + " holds no PEM CRL (an 'X509 CRL' block); convert a DER one with "
                                         "'openssl crl -inform DER'");
        }
        std::set<ca_bundle::IssuerId> issuers;
        for (std::size_t i = 0; i < read.crls.size(); ++i)
        {
            const X509_CRL* each = read.crls[i].get();
            const std::string which =
                "CRL #" + std::to_string(i + 1) + " of " + inputDisplay + " (issuer " + crlIssuerText(each) + ")";
            const std::string refusal = crlProfileRefusal(each);
            if (!refusal.empty())
            {
                return refuse(1, which + " " + refusal);
            }
            // crlProfileRefusal() refuses a CRL without an issuer identity, so it is present here.
            const std::optional<ca_bundle::IssuerId> issuer = ca_bundle::issuerIdOf(each);
            if (!issuers.insert(*issuer).second)
            {
                return refuse(1, inputDisplay + " holds two CRLs of " + crlNamed(each) + "; import one per issuer");
            }
        }
        ERR_clear_error();

        // 2: the bundle lock, blocking like every other writer of the bundle's directory.
        request.command = "import-crl";
        PrepareOutcome prepared = prepareWrite(std::move(request));
        if (!prepared.context)
        {
            err << "wazuh-manager-certs: " << prepared.message << '\n';
            return prepared.exitCode;
        }
        const WriteContext& context = *prepared.context;

        // 3: C1, the bundle as it is now: its CAs decide which CRLs are alive, its group is crl.pem's.
        const BundleNow bundle = readBundleNow(context.directoryFd, context.basename);
        if (!bundle.failure.empty())
        {
            return refuse(2, "cannot read the CA bundle (" + bundle.failure + ")");
        }

        // 4: a file with nothing this node would serve is refused whole. A CRL past its nextUpdate is
        // only warned about: it still lists revocations, and the merge decides by serials alone.
        std::time_t now = context.time.now();
        bool anyLive = false;
        std::string foreign;
        std::string stale;
        for (const auto& each : read.crls)
        {
            if (!isLive(each.get(), bundle.parsed))
            {
                foreign += (foreign.empty() ? "" : ", ") + crlNamed(each.get());
                continue;
            }
            anyLive = true;
            const ASN1_TIME* nextUpdate = X509_CRL_get0_nextUpdate(each.get());
            if (nextUpdate != nullptr && X509_cmp_time(nextUpdate, &now) < 0)
            {
                stale += prefix + "warning: the CRL of " + crlNamed(each.get()) +
                         " is past its nextUpdate; that does not stop it from being imported or served\n";
            }
        }
        ERR_clear_error();
        if (!anyLive)
        {
            return refuse(1, "no CRL of " + inputDisplay + " is signed by a CA in the local CA bundle: " + foreign);
        }
        err << stale;

        // 5: C3-C7, the same merge `--from-master` runs, worded for a file.
        CrlMergeWording wording;
        wording.prefix = prefix;
        wording.unusableAdvice = "); refusing to overwrite existing revocations; restore it from a backup, or move it "
                                 "aside, import or revoke again what it held and repeat import-crl";
        wording.ignoredLead = "ignored the file's CRL of ";
        wording.onlyTheirs = "; only the file revokes ";
        wording.conflictAdvice =
            "; import a CRL that also lists the serials only this node has (CRLs must be cumulative)";
        wording.origin = inputDisplay;
        return mergeCrls(context, crl, bundle, std::move(read.crls), wording, out, err);
    }

} // namespace manager_certs
