/*
 * Wazuh manager certs tool - the CRL half of `--from-master`
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include "fromMasterCrl.hpp"

#include "atomicWrite.hpp"
#include "crlFile.hpp"
#include "crlLocks.hpp"
#include "masterTransport.hpp"

#include <ca_bundle/ca_bundle.hpp>

#include <openssl/err.h>
#include <openssl/x509.h>

#include <algorithm>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <iterator>
#include <map>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace manager_certs
{
    namespace
    {
        /// The header GET /crl announces the CRL set's digest in; matched case-insensitively by the
        /// transport.
        constexpr const char* kCrlDigestHeader = "Wazuh-CRL-Digest";

        std::string joined(const std::vector<std::string>& serials)
        {
            std::string text;
            for (const std::string& serial : serials)
            {
                if (!text.empty())
                {
                    text += ", ";
                }
                text += serial;
            }
            return text;
        }

        /// Whether @p incoming is a later issue of @p local: a higher CRL number, or the same number
        /// with a later thisUpdate. Decides only between two CRLs that revoke the same serials.
        bool isNewerIssue(const X509_CRL* incoming, const X509_CRL* local)
        {
            const std::int64_t theirs = ca_bundle::crlNumberOf(incoming).value_or(-1);
            const std::int64_t mine = ca_bundle::crlNumberOf(local).value_or(-1);
            if (theirs != mine)
            {
                return theirs > mine;
            }
            // -1 and nothing else: ASN1_TIME_compare() answers -2 for a time it cannot read, and
            // that is not "later".
            return ASN1_TIME_compare(X509_CRL_get0_lastUpdate(local), X509_CRL_get0_lastUpdate(incoming)) == -1;
        }
    } // namespace

    int importMasterCrls(const WriteContext& context,
                         const FromMasterCrlRequest& request,
                         const MasterTransport& transport,
                         const std::string& url,
                         std::ostream& out,
                         std::ostream& err)
    {
        const std::string prefix = "wazuh-manager-certs: --from-master: CRL half: ";
        const auto refuse = [&err, &prefix](int code, const std::string& text)
        {
            err << prefix << text << '\n';
            return code;
        };

        // C1: the bundle as it is now. Its bytes are the only trust anchor of the second download,
        // its certificates decide which CRLs are alive, and its group is crl.pem's. Always re-read:
        // after a write of the bundle half, the context's preImage and bundle are the ones from
        // before it.
        const BundleNow bundle = readBundleNow(context.directoryFd, context.basename);
        if (!bundle.failure.empty())
        {
            return refuse(2, "cannot read the CA bundle (" + bundle.failure + ")");
        }

        // C2: the download, judged whole BEFORE ca/ or crl.pem is touched -- a master that serves no
        // CRL (or a bad one) must not lock, open or block anything on this node.
        MasterFetch query;
        query.url = url;
        query.trustBundle = bundle.bytes;
        query.headerName = kCrlDigestHeader;
        query.maxBodyBytes = ca_bundle::kMaxCrlBytes;
        const MasterTransport effective = transport.get ? transport : curlMasterTransport();
        const MasterFetchResult response = effective.get(query);

        if (response.failure == MasterFetchFailure::preparation)
        {
            return refuse(2, "cannot prepare the request to " + url + ": " + response.message);
        }
        // A master without a CRL route (one that predates it, or that has revoked nothing) is the
        // normal state of a fleet, not an error: the transport reports it as a failed transfer
        // with the status it saw.
        if (response.httpStatus == 404)
        {
            out << "the master serves no CRL; crl.pem left as it is\n";
            return 0;
        }
        // Rate limiting is the master asking for a retry later: an environment condition.
        if (response.httpStatus == 429)
        {
            return refuse(2, "the master at " + url + " is rate limiting (HTTP 429); retry");
        }
        // A server error (a proxy's 502/503 included) is transient too: retryable, as in the bundle half.
        if (response.httpStatus >= 500)
        {
            return refuse(
                2, "the master at " + url + " answered HTTP " + std::to_string(response.httpStatus) + ", not 200");
        }
        // Any other answer is the master answering something it should not: material, not network.
        if (response.httpStatus != 0 && response.httpStatus != 200)
        {
            return refuse(
                1, "the master at " + url + " answered HTTP " + std::to_string(response.httpStatus) + ", not 200");
        }
        if (response.failure != MasterFetchFailure::none || response.httpStatus == 0)
        {
            return refuse(2,
                          "cannot fetch " + url + ": " +
                              (response.message.empty() ? std::string {"no HTTP response"} : response.message));
        }
        if (!response.generation)
        {
            return refuse(1, "the master at " + url + " sent no " + kCrlDigestHeader + " header");
        }
        ca_bundle::ParsedCrlFile served = ca_bundle::parseCrlFile(response.body);
        ERR_clear_error();
        if (!served.wellFormed)
        {
            return refuse(1, "the CRL served by " + url + " is not a canonical CRL file");
        }
        const std::string servedDigest = ca_bundle::crlContentSha256(served.crls);
        ERR_clear_error();
        if (servedDigest.empty() || *response.generation != servedDigest)
        {
            return refuse(1, "the CRL served by " + url + " does not match its " + kCrlDigestHeader + " header");
        }
        // The master's crl.pem may hold CRLs this tool did not write; each is held to what
        // import-crl asks of a file, and the first that fails refuses the whole answer.
        for (std::size_t i = 0; i < served.crls.size(); ++i)
        {
            const X509_CRL* each = served.crls[i].get();
            const std::string refusal = crlProfileRefusal(each);
            if (!refusal.empty())
            {
                return refuse(1,
                              "CRL #" + std::to_string(i + 1) + " served by " + url + " (issuer " +
                                  crlIssuerText(each) + ") " + refusal);
            }
        }

        CrlMergeWording wording;
        wording.prefix = prefix;
        wording.unusableAdvice = "); refusing to overwrite existing revocations; restore it from a backup, or move it "
                                 "aside, revoke again from the kept leaf PEMs and repeat --from-master";
        wording.ignoredLead = "ignored the master's CRL of ";
        wording.onlyTheirs = "; only the master revokes ";
        wording.conflictAdvice = "; revoke on the master the serials only this node has, then run --from-master again";
        wording.origin = url;
        return mergeCrls(context, request, bundle, std::move(served.crls), wording, out, err);
    }

    int mergeCrls(const WriteContext& context,
                  const FromMasterCrlRequest& request,
                  const BundleNow& bundle,
                  std::vector<ca_bundle::X509CrlPtr> incoming,
                  const CrlMergeWording& wording,
                  std::ostream& out,
                  std::ostream& err)
    {
        const auto refuse = [&err, &wording](int code, const std::string& text)
        {
            err << wording.prefix << text << '\n';
            return code;
        };
        std::vector<std::string> warnings;
        const auto flushWarnings = [&err, &wording, &warnings]()
        {
            for (const std::string& warning : warnings)
            {
                err << wording.prefix << "warning: " << warning << '\n';
            }
        };

        // C3: ca/ shared, tried once and never waited for. Only the credentials resolver takes it
        // exclusively, while it installs or clears the CA, and the bundle lock is already held here:
        // waiting up to its timeout would block every other bundle writer meanwhile; a busy ca/ is a
        // retry instead. Held until crl.pem is written.
        const SharedDirLock caLock =
            lockDirectoryShared(request.caDirectory, boundedLockIo(request.lockIo, context.time, 0));
        if (caLock.fd < 0 && caLock.error != ENOENT)
        {
            return refuse(2, caLock.message);
        }

        // C4: this node's crl.pem. Anything not readable whole and exactly is refused: merging into
        // it would overwrite revocations we could not see.
        const std::string crlName = "crl.pem";
        const std::string crlShown = ca_bundle::crlPathFor(context.bundlePath).string();
        CrlFileRead local = readCrlFile(context.directoryFd, crlName);
        if (local.state == CrlFileRead::State::unusable)
        {
            return refuse(2, crlShown + " cannot be used (" + local.reason + wording.unusableAdvice);
        }
        const bool hadLocal = local.state == CrlFileRead::State::read;
        const bool hadLocalCrls = hadLocal && !local.file.crls.empty();

        // C5: local CRLs whose CA this node no longer trusts are dead -- remoted would not serve
        // them -- and are neither compared nor kept. Said only if something is written.
        std::vector<ca_bundle::X509CrlPtr> kept;
        std::vector<std::string> dropped;
        for (auto& crl : local.file.crls)
        {
            if (isLive(crl.get(), bundle.parsed))
            {
                // The comparison below cannot tell one negative serial from another, so it could
                // replace this CRL with one that does not revoke it.
                if (listsANegativeSerial(crl.get()))
                {
                    return refuse(2,
                                  crlShown + " cannot be used (the CRL of " + crlNamed(crl.get()) +
                                      " lists a negative serial number" + wording.unusableAdvice);
                }
                kept.push_back(std::move(crl));
                continue;
            }
            dropped.push_back(droppedCrlWarning(crl.get()));
        }
        std::map<ca_bundle::IssuerId, std::size_t> keptByIssuer;
        for (std::size_t i = 0; i < kept.size(); ++i)
        {
            const auto issuer = ca_bundle::issuerIdOf(kept[i].get());
            if (issuer)
            {
                keptByIssuer.emplace(*issuer, i);
            }
        }

        // C6: per issuer, by revoked serial SETS -- not by CRL number or dates, which two nodes
        // signing with the same CA key can move independently. Only a superset, or the same set in
        // a later issue, may replace what this node has; anything else would forget a revocation.
        std::vector<ca_bundle::X509CrlPtr> taken; ///< Issuers this node had no live CRL of.
        std::size_t importedCount = 0;
        std::vector<std::string> conflicts;
        std::vector<std::string> lowered; ///< Replacements that lower a CRL number; said only if written.
        for (auto& crl : incoming)
        {
            if (!isLive(crl.get(), bundle.parsed))
            {
                warnings.push_back(wording.ignoredLead + crlNamed(crl.get()) +
                                   ": it is not signed by a CA in the local CA bundle");
                continue;
            }
            const auto issuer = ca_bundle::issuerIdOf(crl.get());
            const auto localOne = issuer ? keptByIssuer.find(*issuer) : keptByIssuer.end();
            if (localOne == keptByIssuer.end())
            {
                taken.push_back(std::move(crl));
                ++importedCount;
                continue;
            }

            ca_bundle::X509CrlPtr& localCrl = kept[localOne->second];
            const std::vector<std::string> mine = ca_bundle::revokedSerialsOf(localCrl.get());
            const std::vector<std::string> theirs = ca_bundle::revokedSerialsOf(crl.get());
            if (std::includes(mine.begin(), mine.end(), theirs.begin(), theirs.end(), ca_bundle::serialLess))
            {
                // Nothing this node lacks. The same serials in a later issue replace the local CRL, so
                // nodes converge on one digest and a reissued CRL brings its new nextUpdate; anything
                // else keeps the local CRL, the same object, byte for byte.
                if (theirs.size() == mine.size() && isNewerIssue(crl.get(), localCrl.get()))
                {
                    localCrl = std::move(crl);
                    ++importedCount;
                }
                continue;
            }
            if (std::includes(theirs.begin(), theirs.end(), mine.begin(), mine.end(), ca_bundle::serialLess))
            {
                // A strict superset: the master's CRL replaces this node's in place. The serials
                // decide, so the stored CRL number can go down; a reader that orders CRLs by number
                // would take the replacement for an older issue, hence the warning.
                const std::int64_t theirNumber = ca_bundle::crlNumberOf(crl.get()).value_or(-1);
                const std::int64_t myNumber = ca_bundle::crlNumberOf(localCrl.get()).value_or(-1);
                if (theirNumber < myNumber)
                {
                    lowered.push_back("the CRL of " + crlNamed(crl.get()) + " now has CRL number " +
                                      std::to_string(theirNumber) + ", lower than the " + std::to_string(myNumber) +
                                      " it replaces: it revokes more serials, and the serials decide");
                }
                localCrl = std::move(crl);
                ++importedCount;
                continue;
            }

            std::vector<std::string> onlyMine;
            std::vector<std::string> onlyTheirs;
            std::set_difference(mine.begin(),
                                mine.end(),
                                theirs.begin(),
                                theirs.end(),
                                std::back_inserter(onlyMine),
                                ca_bundle::serialLess);
            std::set_difference(theirs.begin(),
                                theirs.end(),
                                mine.begin(),
                                mine.end(),
                                std::back_inserter(onlyTheirs),
                                ca_bundle::serialLess);
            conflicts.push_back("the CRLs of " + crlNamed(crl.get()) + " diverge: only this node revokes " +
                                joined(onlyMine) + wording.onlyTheirs + joined(onlyTheirs) + wording.conflictAdvice);
        }
        if (!conflicts.empty())
        {
            for (const std::string& conflict : conflicts)
            {
                err << wording.prefix << conflict << '\n';
            }
            flushWarnings();
            return 1;
        }

        // C7: kept local CRLs plus the taken ones. Whether anything is written is decided by the
        // bytes, never by a flag: a merge that changes nothing must not republish crl.pem.
        std::vector<ca_bundle::X509CrlPtr> result = std::move(kept);
        for (auto& crl : taken)
        {
            result.push_back(std::move(crl));
        }

        if (result.empty())
        {
            // Nothing to write: an empty file is "no revocations", which never comes from a pruning,
            // and crl.pem is never removed. Dead CRLs are inert -- remoted does not serve them -- and
            // the next write prunes them.
            if (hadLocalCrls)
            {
                warnings.push_back("every CRL in " + crlShown +
                                   " belongs to a CA that is no longer in the CA bundle; " + crlShown +
                                   " left as it is");
            }
            out << "CRLs already up to date; nothing written\n";
            flushWarnings();
            return 0;
        }

        const std::string contents = ca_bundle::serializeCrls(result);
        ERR_clear_error();
        if (contents.empty())
        {
            flushWarnings();
            return refuse(2, "cannot build the new CRL file (serialisation failed)");
        }
        if (hadLocal && contents == local.bytes)
        {
            out << "CRLs already up to date; nothing written\n";
            flushWarnings();
            return 0;
        }
        if (contents.size() > ca_bundle::kMaxCrlBytes)
        {
            flushWarnings();
            return refuse(1, "the CRL would exceed " + std::to_string(ca_bundle::kMaxCrlBytes) + " bytes");
        }
        const std::string digest = ca_bundle::crlContentSha256(result);
        ERR_clear_error();
        if (digest.empty())
        {
            flushWarnings();
            return refuse(2, "cannot build the new CRL file (cannot compute its digest)");
        }

        CrlWriteRequest write;
        write.directoryFd = context.directoryFd;
        write.name = crlName;
        write.displayPath = crlShown;
        write.contents = contents;
        write.group = bundle.group;
        if (hadLocal)
        {
            write.previous = local.image;
        }
        write.io = context.io;
        const AtomicWriteOutcome written = writeCrlFile(write);
        if (!written.written)
        {
            flushWarnings();
            return refuse(2, written.message);
        }

        out << "imported " << importedCount << " CRL(s) from " << wording.origin << "; CRL digest " << digest << '\n';
        if (!written.message.empty())
        {
            warnings.insert(warnings.begin(), written.message);
        }
        warnings.insert(warnings.begin() + (written.message.empty() ? 0 : 1), dropped.begin(), dropped.end());
        warnings.insert(warnings.end(), lowered.begin(), lowered.end());
        flushWarnings();
        return 0;
    }

} // namespace manager_certs
