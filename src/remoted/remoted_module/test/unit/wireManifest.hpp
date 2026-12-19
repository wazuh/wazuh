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

// The counterweight of wireCases.hpp: the sub-row IDs and the test cases the wire matrix must have,
// written out by hand -- deliberately NOT generated from the table, and sharing nothing with it, so a
// sub-row dropped from (or added to) the table, or a suite that stops compiling, is caught inside the
// binary. The one thing taken from outside is the list of backend profiles (backendProfiles() in
// wireCases.hpp): the parametrized names are each case here crossed with each profile there, so a
// backend is added by adding its profile, never by repeating names.

#include <string>
#include <vector>

namespace remoted::test::wire::manifest
{
    /// Every sub-row ID of the matrix, T1-T18, G1-G11, then E1-E9 and C1-C4, then O1-O4.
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
            "T6.body.65537.head_only",
            // T7
            "T7.read.idle",
            "T7.read.partial_head",
            "T7.read.partial_body",
            "T7.request.deferred_route",
            "T7.request.split_final_octet",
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
            "T14.get_root_body_over_cap.head_only",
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
            // E1
            "E1.disabled",
            "E1.version_missing",
            "E1.version_2",
            "E1.body_over_cap",
            "E1.gzip",
            "E1.zstd_corrupt",
            "E1.zstd_over_16k",
            "E1.body_empty",
            "E1.json_unreadable",
            "E1.name_missing",
            "E1.version_too_high",
            "E1.token_unknown",
            "E1.token_expired",
            "E1.token_revoked",
            "E1.password.no_authorization",
            "E1.password.no_bearer",
            "E1.password.foreign_signature",
            "E1.password.stale_token",
            "E1.password.key_unavailable",
            "E1.open.unverified_bucket_exhausted",
            "E1.verified_bucket_exhausted",
            "E1.buckets.unverified_then_verified",
            "E1.buckets.verified_then_unverified",
            // E2
            "E2.disabled_and_version",
            "E2.version_and_size",
            "E2.size_and_credential",
            "E2.credential_and_unverified_bucket",
            "E2.unverified_bucket_and_gzip",
            "E2.gzip_and_agent_version",
            // E3
            "E3.plain.accepted",
            "E3.plain.invalid_credential",
            "E3.plain.bucket_exhausted",
            "E3.gzip.accepted",
            "E3.gzip.invalid_credential",
            "E3.gzip.bucket_exhausted",
            "E3.zstd_corrupt.accepted",
            "E3.zstd_corrupt.invalid_credential",
            "E3.zstd_corrupt.bucket_exhausted",
            "E3.zstd_over_16k.accepted",
            "E3.zstd_over_16k.invalid_credential",
            "E3.zstd_over_16k.bucket_exhausted",
            "E3.zstd_stored.accepted",
            "E3.zstd_stored.invalid_credential",
            "E3.zstd_stored.bucket_exhausted",
            "E3.window_64k",
            "E3.zstd_stored_skippable",
            "E3.boundary.plain_16384",
            "E3.boundary.plain_16385",
            // E4
            "E4.exact.accepted",
            "E4.exact.invalid_credential",
            "E4.over.accepted",
            "E4.over.invalid_credential",
            "E4.open.over",
            // E5
            "E5.open.grant",
            "E5.open.grant_with_secret",
            "E5.password.grant",
            "E5.password.grant_with_secret",
            "E5.token.grant",
            "E5.token.grant_with_secret",
            "E5.reenroll.unknown_agent",
            // E6
            "E6.slow_upload",
            // E7
            "E7.control_probe",
            "E7.budget_probe",
            "E7.enrollment",
            // E8
            "E8.first",
            "E8.second",
            // E9
            "E9.discarded_9032",
            "E9.authd_stopped",
            "E9.authd_silent",
            // C1
            "C1.empty",
            "C1.foreign_ca",
            "C1.published",
            "C1.trailing_slash",
            "C1.get_with_body",
            "C1.unpublished",
            // C2
            "C2.bundle_8191",
            "C2.bundle_8192",
            "C2.bundle_64k",
            "C2.compact_6",
            "C2.compact_7",
            "C2.bundle_64k_without_leaf_ca",
            // C3
            "C3.control",
            "C3.probe",
            // C4
            "C4.control",
            "C4.probe",
            // O1
            "O1.stateless.version_missing.control",
            "O1.stateless.version_missing.held",
            "O1.stateless.version_2.control",
            "O1.stateless.version_2.held",
            "O1.stateless.no_authorization.control",
            "O1.stateless.no_authorization.held",
            "O1.stateless.foreign_signature.control",
            "O1.stateless.foreign_signature.held",
            "O1.stateless.gzip.control",
            "O1.stateless.gzip.held",
            "O1.stateless.slot_taken.control",
            "O1.stateless.slot_taken.held",
            "O1.stateless.over_auth_cap_at_scale.control",
            "O1.stateless.over_auth_cap_at_scale.held",
            "O1.enroll.version_missing.control",
            "O1.enroll.version_missing.held",
            "O1.enroll.token_unknown.control",
            "O1.enroll.token_unknown.held",
            "O1.enroll.valid.control",
            "O1.enroll.valid.held",
            "O1.enroll.disabled.control",
            "O1.enroll.disabled.held",
            // O2
            "O2.deferred_full.b_refused",
            "O2.deferred_full.control",
            "O2.engine_stopped.stateless",
            "O2.engine_stopped.stats_control",
            "O2.inventory_stopped.stats",
            "O2.inventory_stopped.config",
            "O2.inventory_stopped.stateful",
            "O2.status_500.stateless",
            "O2.status_500.stats",
            "O2.status_500.config",
            "O2.status_500.stateful",
            "O2.status_404.stateful",
            "O2.status_400.stateless",
            "O2.status_400.stats",
            "O2.status_400.config",
            "O2.status_413.stateless",
            "O2.status_413.stats",
            "O2.status_413.config",
            "O2.stateful_409",
            "O2.stateful_503.retry_after_30",
            "O2.stateful_503.retry_after_abc",
            "O2.download.wpk_authorizer_unusable",
            "O2.stateful_timeout.retry_after_20",
            "O2.stateful_timeout.retry_after_0",
            // O3
            "O3.reset.held_client",
            "O3.reset.b_refused",
            "O3.reset.a_after_release",
            "O3.clean_close.held_client",
            "O3.clean_close.b_refused",
            "O3.clean_close.a_after_release",
            // O4
            "O4.reset.stateless_probe",
            "O4.reset.pool_ordinal_2",
            "O4.no_reset.stateless_probe",
            "O4.no_reset.pool_ordinal_2",
            "O4.no_reset.budget_ordinal_1",
        };
        return ids;
    }

    /// The record key of a facade pair (see facadePairs()): it is not the name of any backend profile.
    inline const std::string& facadeRecordName()
    {
        static const std::string name {"Facade"};
        return name;
    }

    /**
     * @brief Sub-rows asserted once against the listener the module itself starts (its facade), outside
     *        the backend profiles: each ID must be recorded exactly once under facadeRecordName().
     *
     * Each one carries the frozen row its own suite asserts on the harness; E1.disabled runs on the
     * instance with enrollment disabled, E5.open.grant on an instance with enrollment enabled and a
     * scripted authd at its socket, C3's two in its burst sequence on an instance with /cacerts at
     * 1 request/s, burst 2, every other one on the instance with enrollment enabled and no authd socket.
     */
    inline const std::vector<std::string>& facadePairs()
    {
        static const std::vector<std::string> ids {
            "T1.get_nope",
            "T1.get_stateless",
            "T1.post_percent_encoded",
            "T2.keep_alive",
            "T2.close",
            "G1.stateless.missing",
            "G1.stats.missing",
            "G1.config.missing",
            "G1.stateful.missing",
            "G1.download.missing",
            "G1.control.missing",
            "G1.scan_vd.missing",
            "G2.stateless.no_authorization",
            "G2.stats.no_authorization",
            "G2.config.no_authorization",
            "G2.stateful.no_authorization",
            "G2.download.no_authorization",
            "G2.control.no_authorization",
            "G2.scan_vd.no_authorization",
            "C1.published",
            "E1.version_missing",
            "E1.zstd_over_16k",
            "E4.open.over",
            "E9.authd_stopped",
            "E1.disabled",
            "E5.open.grant",
            "C3.control",
            "C3.probe",
        };
        return ids;
    }

    /// The cases the matrix registers once, unparametrized ("Suite.Case").
    inline const std::vector<std::string>& plainTestNames()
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
            "WireTlsClientTest.AnUntilCloseBodyIsCompleteOnlyAfterCloseNotify",
            "WireTlsClientTest.CloseCleanAfterAPeerResetFailsWithoutSigpipe",
            "WireCasesTest.TheTableMatchesTheManifest",
            "WireCasesTest.TheExpectedCasesAreRegistered",
            "WireCasesTest.TheZstdFramesDeclareTheirWindowAndSize",
            "WireCasesTest.TheImfFixdateParserRejectsWhatDoesNotRoundTrip",
            "AgentSlotReleaseTest.TheSlotIsStillHeldInsideTheInnerSend",
            "AgentWireFacadeTest.TheHarnessAndTheFacadeRegisterTheSameRoutes",
            "AgentWireFacadeTest.TheFacadeAnswersTheFrozenRows",
        };
        return names;
    }

    /// The cases every backend profile instantiates ("Suite.Case"; GoogleTest names each one
    /// "Backend/Suite.Case/<Profile>").
    inline const std::vector<std::string>& parametrizedCases()
    {
        static const std::vector<std::string> names {
            "AgentWireTransportTest.NotFoundIsByteExact",
            "AgentWireTransportTest.SuccessHeadIsByteExact",
            "AgentWireTransportTest.HandlerExceptionAnswers500",
            "AgentWireTransportTest.FullModeMismatchIsByteExact",
            "AgentWireTransportTest.BudgetExhaustionIsByteExact",
            "AgentWireTransportTest.LimitsAreExactAndSilent",
            "AgentWireTransportTest.ReadAndRequestDeadlinesCloseSilently",
            "AgentWireTransportTest.HttpVersionsOnTheRequestLine",
            "AgentWireTransportTest.AnUpgradeRequestIsAnsweredAndTheConnectionEnds",
            "AgentWireTransportTest.PipelinedRequestsAreServedInOrderUpToTheCap",
            "AgentWireTransportTest.PersistenceAfterEachOutcome",
            "AgentWireTransportTest.AlpnIsNotSelected",
            "AgentWireTransportTest.Tls12IsRefused",
            "AgentWireTransportTest.RouteSpellings",
            "AgentWireTransportTest.RepeatedAndChunkedFraming",
            "AgentWireTransportTest.FullModeOnDualStackRejectsAnIpv4Peer",
            "AgentWireTransportTest.AnUpgradeRequestLeavesTheConnectionWithoutADeadline",
            "AgentWireTransportTest.QueuedWorkIsServedNotRefused",
            "AgentWireGatewayTest.ProtocolVersionRejections",
            "AgentWireGatewayTest.CredentialRejectionsCarryTheirClassAndChallenge",
            "AgentWireGatewayTest.AuthenticatedBodyCapIsExact",
            "AgentWireGatewayTest.AgentSlotExhaustionAnswers503",
            "AgentWireGatewayTest.ContentEncodingOutcomes",
            "AgentWireGatewayTest.AgentByteQuota",
            "AgentWireGatewayTest.SimultaneousFailuresFollowTheGatewayOrder",
            "AgentWireGatewayTest.SuccessRowsPerRoute",
            "AgentWireGatewayTest.ControlVersionOutcomes",
            "AgentWireGatewayTest.RejectionWaitsForTheDeclaredBody",
            "AgentWireGatewayTest.AnUploadInProgressHoldsNoAgentSlot",
            "AgentWireHarnessTest.TheFakeAuthdAnswersByNameAndClosesAfterEachReply",
            "AgentWireHarnessTest.TheFakeAuthdRefusesEveryFunctionButAdd",
            "AgentWireHarnessTest.TheFakeServiceEmitsTheScriptedHeaders",
            "AgentWireHarnessTest.TheBaseConfigurationFixesTheHostSizedThreadPools",
            "AgentWireHarnessTest.CountedRequestsInFlightFollowTheBudgetHold",
            "AgentWireHarnessTest.TheAuthdQueueDepthCountsAWaitingEnrollment",
            "AgentWireHarnessTest.TheBlockedWorkerMarksTheEndOfItsHandler",
            "AgentWireHarnessTest.TheSlotAndDeferredCountersReturnToZero",
            "AgentWireHarnessTest.CacertsAndEnrollReachTheirHandlers",
            "AgentWireEnrollTest.EachRejectionIsByteExact",
            "AgentWireEnrollTest.SimultaneousFailuresFollowTheEnrollOrder",
            "AgentWireEnrollTest.WireCellsAboveTheNewProfileCap",
            "AgentWireEnrollTest.AnAuthBodyCapOtherThanTheDefault",
            "AgentWireEnrollTest.SuccessIsByteExact",
            "AgentWireEnrollTest.ASlowValidUploadStillEnrolls",
            "AgentWireEnrollTest.WaitingForAnHttpWorkerDoesNotConsumeTheAuthdDeadline",
            "AgentWireEnrollTest.WaitingForAuthdRunsAgainstTheDeadline",
            "AgentWireEnrollTest.AuthdOutcomesOnTheWire",
            "AgentWireCacertsTest.OutcomesAreByteExact",
            "AgentWireCacertsTest.ABundleOverTheAgentLimitIsServedWhole",
            "AgentWireCacertsTest.TheRateLimiterAnswers429",
            "AgentWireCacertsTest.IsExemptFromTheBudget",
            "AgentWireOutcomesTest.BudgetExhaustionWinsOverEveryAdmissionFailure",
            "AgentWireOutcomesTest.DownstreamFailuresAreByteExact",
            "AgentWireOutcomesTest.AClientLeavingDuringADeferredResponse",
            "AgentWireOutcomesTest.ARequestWhoseClientResetWhileQueuedStillRuns",
        };
        return names;
    }

    /// Every test case the matrix must register under @p profiles, as GoogleTest names it: the plain
    /// cases, then each parametrized case under each profile.
    inline std::vector<std::string> testNames(const std::vector<std::string>& profiles)
    {
        std::vector<std::string> names = plainTestNames();
        for (const auto& name : parametrizedCases())
        {
            for (const auto& profile : profiles)
            {
                names.push_back("Backend/" + name + "/" + profile);
            }
        }
        return names;
    }

} // namespace remoted::test::wire::manifest

#endif // _REMOTED_TEST_WIRE_MANIFEST_HPP
