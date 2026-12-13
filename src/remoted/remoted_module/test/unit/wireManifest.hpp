/*
 * Wazuh remoted module (C++ worker bridge)
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifndef _REMOTED_TEST_WIRE_MANIFEST_HPP
#define _REMOTED_TEST_WIRE_MANIFEST_HPP

// The counterweight of wireCases.hpp: the sub-row IDs and the test case names the wire matrix must
// have, written out by hand -- deliberately NOT generated from the table, and
// sharing nothing with it, so a sub-row dropped from (or added to) the table, or a suite that stops
// compiling, is caught inside the binary.

#include <string>
#include <vector>

namespace remoted::test::wire::manifest
{
    /// Backend profiles every sub-row is asserted under.
    inline const std::vector<std::string>& profiles()
    {
        static const std::vector<std::string> names {"Restinio"};
        return names;
    }

    /// Every sub-row ID of the matrix, T1-T18 then G1-G11.
    inline const std::vector<std::string>& subrowIds()
    {
        static const std::vector<std::string> ids {
            // T1
            "T1.get_nope",
            "T1.get_stateless",
            "T1.post_percent_encoded",
            // T2
            "T2.keep_alive",
            "T2.close",
            // T3
            "T3.throwing_route",
            // T4
            "T4.get_root",
            "T4.post_stateless",
            // T5
            "T5.control_no_hold",
            "T5.budget_503",
            "T5.exempt_probe",
            // T6
            "T6.url.2047",
            "T6.url.2048",
            "T6.url.2049",
            "T6.url.2049.shorter",
            "T6.name.255",
            "T6.name.256",
            "T6.name.257",
            "T6.name.257.shorter",
            "T6.value.8190",
            "T6.value.8191",
            "T6.value.8192",
            "T6.value.8192.shorter",
            "T6.count.63",
            "T6.count.64",
            "T6.count.65",
            "T6.count.65.shorter",
            "T6.body.65535",
            "T6.body.65536",
            "T6.body.65537",
            // T7
            "T7.read.idle",
            "T7.read.partial_head",
            "T7.read.partial_body",
            "T7.request.deferred_route",
            // T8
            "T8.http10",
            "T8.http10_keep_alive",
            "T8.http20",
            "T8.http09",
            "T8.h2_preface",
            // T9
            "T9.get_root",
            "T9.post_stateless",
            // T10
            "T10.depth_default",
            "T10.control_cap8",
            // T11
            "T11.after_200",
            "T11.after_202",
            "T11.after_400",
            "T11.after_401",
            "T11.after_404",
            "T11.after_503",
            // T12
            "T12.offer_http11",
            "T12.offer_h2",
            // T13
            "T13.tls12",
            // T14
            "T14.probe.root",
            "T14.probe.double_slash",
            "T14.probe.triple_slash",
            "T14.probe.query",
            "T14.letters.exact",
            "T14.letters.trailing_slash",
            "T14.letters.empty_segment",
            "T14.letters.query",
            "T14.letters.uppercase",
            "T14.get_root_body_1k",
            "T14.get_root_body_over_cap",
            "T14.prefix.bare",
            "T14.prefix.bare_slash",
            "T14.prefix.unprefixed_route",
            "T14.prefix.encoded_slash",
            "T14.prefix.encoded_letter",
            "T14.prefix.double_slash",
            "T14.prefix.bare_query",
            // T15
            "T15.content_length_repeated_distinct",
            "T15.content_length_repeated_distinct.shorter",
            "T15.content_length_and_chunked",
            "T15.content_length_and_chunked.shorter",
            "T15.content_encoding_repeated.zstd_first",
            "T15.content_encoding_repeated.gzip_first",
            "T15.chunked_stateless",
            // T16
            "T16.ipv4_peer_dual_stack",
            // T17
            "T17.upgrade_deferred_route",
            // T18
            "T18.queued_work",
            // G1
            "G1.stateless.missing",
            "G1.stateless.v2",
            "G1.stats.missing",
            "G1.stats.v2",
            "G1.config.missing",
            "G1.config.v2",
            "G1.stateful.missing",
            "G1.stateful.v2",
            "G1.download.missing",
            "G1.download.v2",
            "G1.control.missing",
            "G1.control.v2",
            "G1.scan_vd.missing",
            "G1.scan_vd.v2",
            // G2
            "G2.stateless.no_authorization",
            "G2.stateless.no_bearer",
            "G2.stateless.kid_unreadable",
            "G2.stateless.unknown_agent",
            "G2.stateless.foreign_signature",
            "G2.stateless.address_mismatch",
            "G2.stateless.expired",
            "G2.stateless.future",
            "G2.stats.no_authorization",
            "G2.stats.no_bearer",
            "G2.stats.kid_unreadable",
            "G2.stats.unknown_agent",
            "G2.stats.foreign_signature",
            "G2.stats.address_mismatch",
            "G2.stats.expired",
            "G2.stats.future",
            "G2.config.no_authorization",
            "G2.config.no_bearer",
            "G2.config.kid_unreadable",
            "G2.config.unknown_agent",
            "G2.config.foreign_signature",
            "G2.config.address_mismatch",
            "G2.config.expired",
            "G2.config.future",
            "G2.stateful.no_authorization",
            "G2.stateful.no_bearer",
            "G2.stateful.kid_unreadable",
            "G2.stateful.unknown_agent",
            "G2.stateful.foreign_signature",
            "G2.stateful.address_mismatch",
            "G2.stateful.expired",
            "G2.stateful.future",
            "G2.download.no_authorization",
            "G2.download.no_bearer",
            "G2.download.kid_unreadable",
            "G2.download.unknown_agent",
            "G2.download.foreign_signature",
            "G2.download.address_mismatch",
            "G2.download.expired",
            "G2.download.future",
            "G2.control.no_authorization",
            "G2.control.no_bearer",
            "G2.control.kid_unreadable",
            "G2.control.unknown_agent",
            "G2.control.foreign_signature",
            "G2.control.address_mismatch",
            "G2.control.expired",
            "G2.control.future",
            "G2.scan_vd.no_authorization",
            "G2.scan_vd.no_bearer",
            "G2.scan_vd.kid_unreadable",
            "G2.scan_vd.unknown_agent",
            "G2.scan_vd.foreign_signature",
            "G2.scan_vd.address_mismatch",
            "G2.scan_vd.expired",
            "G2.scan_vd.future",
            // G3
            "G3.body_1mib",
            "G3.body_1mib_plus_1",
            // G4
            "G4.control_no_hold",
            "G4.second_of_a",
            "G4.one_of_b",
            // G5
            "G5.gzip",
            "G5.identity",
            "G5.zstd_gzip",
            "G5.zstd_corrupt",
            "G5.zstd_declared_size",
            "G5.zstd_undeclared_size",
            "G5.zstd_over_cap",
            "G5.window_reservation.control",
            "G5.window_reservation.held",
            // G6
            "G6.stateful_alone",
            "G6.stateful_with_held_stateless",
            "G6.single_segment_alone",
            // G7
            "G7.version_and_credential",
            "G7.credential_and_size",
            "G7.size_and_slot",
            "G7.slot_and_encoding",
            "G7.slot_probe.held",
            "G7.slot_probe.released",
            // G8
            "G8.stateless",
            "G8.stats",
            "G8.config",
            "G8.stateful",
            "G8.download",
            "G8.control",
            "G8.scan_vd",
            // G9
            "G9.startup_malformed",
            "G9.startup_too_high",
            "G9.notify_malformed",
            // G10
            "G10.headers_without_body",
            "G10.body_completed",
            "G10.read_deadline",
            // G11
            "G11.held_upload_503",
            "G11.second_served",
            "G11.probe_after_release",
        };
        return ids;
    }

    /// Every test case the matrix must register, as GoogleTest names it ("Suite.Case").
    inline const std::vector<std::string>& testNames()
    {
        static const std::vector<std::string> names {
            "WireTlsClientTest.ReportsCloseNotify",
            "WireTlsClientTest.ReportsTruncation",
            "WireTlsClientTest.ReportsReset",
            "WireTlsClientTest.ReportsTimeoutWithTheConnectionOpen",
            "WireTlsClientTest.ReportsTheSelectedAlpn",
            "WireTlsClientTest.ReportsAHandshakeAlert",
            "WireTlsClientTest.ClassifiesACloseWhileTheClientIsStillWriting",
            "WireTlsClientTest.SplitsTwoContiguousResponses",
            "WireTlsClientTest.ContinuesAReadAfterASilenceWindow",
            "WireTlsClientTest.ReportsAnAlertAfterTheHandshake",
            "WireCasesTest.TheTableMatchesTheManifest",
            "WireCasesTest.TheExpectedCasesAreRegistered",
            "WireCasesTest.TheZstdFramesDeclareTheirWindowAndSize",
            "AgentSlotReleaseTest.TheSlotIsStillHeldInsideTheInnerSend",
            "Backend/AgentWireTransportTest.NotFoundIsByteExact/Restinio",
            "Backend/AgentWireTransportTest.SuccessHeadIsByteExact/Restinio",
            "Backend/AgentWireTransportTest.HandlerExceptionAnswers500/Restinio",
            "Backend/AgentWireTransportTest.FullModeMismatchIsByteExact/Restinio",
            "Backend/AgentWireTransportTest.BudgetExhaustionIsByteExact/Restinio",
            "Backend/AgentWireTransportTest.LimitsAreExactAndSilent/Restinio",
            "Backend/AgentWireTransportTest.ReadAndRequestDeadlinesCloseSilently/Restinio",
            "Backend/AgentWireTransportTest.HttpVersionsOnTheRequestLine/Restinio",
            "Backend/AgentWireTransportTest.AnUpgradeRequestIsAnsweredAndTheConnectionEnds/Restinio",
            "Backend/AgentWireTransportTest.PipelinedRequestsAreServedInOrderUpToTheCap/Restinio",
            "Backend/AgentWireTransportTest.PersistenceAfterEachOutcome/Restinio",
            "Backend/AgentWireTransportTest.AlpnIsNotSelected/Restinio",
            "Backend/AgentWireTransportTest.Tls12IsRefused/Restinio",
            "Backend/AgentWireTransportTest.RouteSpellings/Restinio",
            "Backend/AgentWireTransportTest.RepeatedAndChunkedFraming/Restinio",
            "Backend/AgentWireTransportTest.FullModeOnDualStackRejectsAnIpv4Peer/Restinio",
            "Backend/AgentWireTransportTest.AnUpgradeRequestLeavesTheConnectionWithoutADeadline/Restinio",
            "Backend/AgentWireTransportTest.QueuedWorkIsServedNotRefused/Restinio",
            "Backend/AgentWireGatewayTest.ProtocolVersionRejections/Restinio",
            "Backend/AgentWireGatewayTest.CredentialRejectionsCarryTheirClassAndChallenge/Restinio",
            "Backend/AgentWireGatewayTest.AuthenticatedBodyCapIsExact/Restinio",
            "Backend/AgentWireGatewayTest.AgentSlotExhaustionAnswers503/Restinio",
            "Backend/AgentWireGatewayTest.ContentEncodingOutcomes/Restinio",
            "Backend/AgentWireGatewayTest.AgentByteQuota/Restinio",
            "Backend/AgentWireGatewayTest.SimultaneousFailuresFollowTheGatewayOrder/Restinio",
            "Backend/AgentWireGatewayTest.SuccessRowsPerRoute/Restinio",
            "Backend/AgentWireGatewayTest.ControlVersionOutcomes/Restinio",
            "Backend/AgentWireGatewayTest.RejectionWaitsForTheDeclaredBody/Restinio",
            "Backend/AgentWireGatewayTest.AnUploadInProgressHoldsNoAgentSlot/Restinio",
        };
        return names;
    }

} // namespace remoted::test::wire::manifest

#endif // _REMOTED_TEST_WIRE_MANIFEST_HPP
