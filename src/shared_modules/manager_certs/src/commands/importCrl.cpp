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

#include <openssl/asn1.h>
#include <openssl/err.h>
#include <openssl/objects.h>
#include <openssl/x509.h>

#include <algorithm>
#include <ctime>
#include <initializer_list>
#include <limits>
#include <optional>
#include <set>
#include <string>
#include <utility>

namespace manager_certs
{
    namespace
    {
        /// The name of @p extension as OBJ_obj2txt() gives it: the long name of a known one, the
        /// dotted OID of any other.
        std::string extensionName(X509_EXTENSION* extension)
        {
            char name[128] = {};
            OBJ_obj2txt(name, sizeof(name), X509_EXTENSION_get_object(extension), 0);
            ERR_clear_error();
            return name;
        }

        /// Whether @p extension says something this tool does not model: any critical extension,
        /// and those of delta, partitioned and indirect CRLs (@p refusedNids) even when a
        /// non-conforming CA leaves them non-critical.
        bool unsupported(X509_EXTENSION* extension, std::initializer_list<int> refusedNids)
        {
            if (X509_EXTENSION_get_critical(extension) != 0)
            {
                return true;
            }
            const int nid = OBJ_obj2nid(X509_EXTENSION_get_object(extension));
            return std::find(refusedNids.begin(), refusedNids.end(), nid) != refusedNids.end();
        }

        /// The first extension of @p crl, or of one of its entries, that unsupported() refuses;
        /// empty when there is none.
        std::string unsupportedExtensionOf(const X509_CRL* crl)
        {
            for (int i = 0; i < X509_CRL_get_ext_count(crl); ++i)
            {
                X509_EXTENSION* extension = X509_CRL_get_ext(crl, i);
                if (unsupported(extension, {NID_issuing_distribution_point, NID_delta_crl}))
                {
                    return extensionName(extension);
                }
            }
            const STACK_OF(X509_REVOKED)* entries = X509_CRL_get_REVOKED(const_cast<X509_CRL*>(crl));
            for (int i = 0; i < sk_X509_REVOKED_num(entries); ++i)
            {
                const X509_REVOKED* entry = sk_X509_REVOKED_value(entries, i);
                for (int j = 0; j < X509_REVOKED_get_ext_count(entry); ++j)
                {
                    X509_EXTENSION* extension = X509_REVOKED_get_ext(entry, j);
                    if (unsupported(extension, {NID_certificate_issuer}))
                    {
                        return extensionName(extension);
                    }
                }
            }
            return {};
        }

        /// Whether some entry of @p crl has a negative serial number: serialHexOf() cannot tell
        /// one from its absolute value, so the serial-set merge would lose or un-revoke it.
        bool listsANegativeSerial(const X509_CRL* crl)
        {
            const STACK_OF(X509_REVOKED)* entries = X509_CRL_get_REVOKED(const_cast<X509_CRL*>(crl));
            for (int i = 0; i < sk_X509_REVOKED_num(entries); ++i)
            {
                const ASN1_INTEGER* serial = X509_REVOKED_get0_serialNumber(sk_X509_REVOKED_value(entries, i));
                if (serial == nullptr || (ASN1_STRING_type(serial) & V_ASN1_NEG) != 0)
                {
                    return true;
                }
            }
            return false;
        }
    } // namespace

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
            const std::optional<ca_bundle::IssuerId> issuer = ca_bundle::issuerIdOf(each);
            if (!issuer)
            {
                return refuse(1,
                              which + " has no authority key identifier (a version 1 CRL has none); issue it "
                                      "with authorityKeyIdentifier and crlNumber");
            }
            const std::optional<std::int64_t> number = ca_bundle::crlNumberOf(each);
            if (!number)
            {
                return refuse(1, which + " has no usable CRL number (absent, negative or larger than 63 bits)");
            }
            if (*number == std::numeric_limits<std::int64_t>::max())
            {
                // revoke numbers its CRL above the stored one: this one would leave it nowhere to go.
                return refuse(1, which + " has the largest CRL number there is; revoke could never write a later one");
            }
            if (listsANegativeSerial(each))
            {
                return refuse(1, which + " lists a negative serial number");
            }
            const std::string extension = unsupportedExtensionOf(each);
            if (!extension.empty())
            {
                return refuse(1,
                              which + " carries the extension " + extension +
                                  "; critical extensions and delta, partitioned and indirect CRLs are not "
                                  "supported");
            }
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
