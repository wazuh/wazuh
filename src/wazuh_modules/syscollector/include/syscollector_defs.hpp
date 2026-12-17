/*
 * Wazuh Syscollector
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifndef _SYSCOLLECTOR_DEFS_HPP
#define _SYSCOLLECTOR_DEFS_HPP

// Test-only access to Syscollector's internals, following the same pattern as
// vulnerabilityScannerFacade_defs.hpp. Nothing here exists in a production build: the module is
// a `final` singleton with a private constructor, so a test subclass of the kind SCA uses
// (SCAMock, which assigns m_spSyncProtocol directly) is not available to it, and the alternative
// -- a public setter -- would add API that only tests would ever call.
//
// What this buys: the identity resync and its VD-versus-plain routing become assertable. Driving
// them for real needs a manager to answer every notifyDataClean(), which is why the recovery path
// carried no assertions at all until #38601 added these. The same reasoning applies to
// SyscollectorImpTest's local-transport-unavailable cases (#38621): they used to reach in through
// a public setSyncProtocol()/setSyncProtocolVD() pair that existed only for this, the one seam
// that had no compile guard.
//
// The fixture is befriended as well as its cases: FRIEND_TEST reaches the TEST_F bodies only, and
// the setup those bodies share has to establish state that start() computes and never runs here --
// m_vdSyncEnabled above all, so that no case can model a VD lane a real agent could not have.
#ifdef SYSCOLLECTOR_UNIT_TESTING
#include <gtest/gtest_prod.h>

#define SYSCOLLECTOR_FRIEND_TEST_DECLARATIONS                                                                          \
    friend class SyscollectorIdentityTest;                                                                             \
    FRIEND_TEST(SyscollectorImpTest, AdmissionRetractsAndRestoresRetainedRows);                                        \
    FRIEND_TEST(SyscollectorImpTest, StartupLimitsLeaveWithheldRowsUntilAdmissionIsKnown);                             \
    FRIEND_TEST(SyscollectorImpTest, AnUnheardContainerVerdictFiltersSyncAndContextRows);                              \
    FRIEND_TEST(SyscollectorImpTest, AdmissionHoldReportsChangesToSyncedRowsOnly);                                     \
    FRIEND_TEST(SyscollectorImpTest, BaselineSweepKeepsContainersObservedAfterThePoll);                                \
    FRIEND_TEST(SyscollectorImpTest, APendingVerdictDefersOwedRetractions);                                             \
    FRIEND_TEST(SyscollectorImpTest, FailedRetractionsRemainOwedUntilTheirFlagsAreWritten);                            \
    FRIEND_TEST(SyscollectorImpTest, DocumentBudgetsShrinkPromoteAndReleasePerContainer);                              \
    FRIEND_TEST(SyscollectorImpTest, PostScanPromotionVisitsOnlyContainersWithBacklog);                                \
    FRIEND_TEST(SyscollectorImpTest, ContainerBaselineAdmissionAndCleanup);                                            \
    FRIEND_TEST(SyscollectorImpTest, ForgettingContainerContextsRestoresFirstSync);                                    \
    FRIEND_TEST(SyscollectorImpTest, FailedSweepsKeepContextAndBudgetUntilRetrySucceeds);                              \
    FRIEND_TEST(SyscollectorImpTest, FailedContextLookupRetriesOnTheNextRow);                                          \
    FRIEND_TEST(SyscollectorImpTest, RetractionSeesRowsReportedInTheSamePass);                                         \
    FRIEND_TEST(SyscollectorImpTest, RetractionIsScopedToTheContainersThatLostAdmission);                              \
    FRIEND_TEST(SyscollectorImpTest, LoweringTheCapRetractsOnADeltaTickThatRewalksNothing);                            \
    FRIEND_TEST(SyscollectorImpTest, APendingVerdictLeavesTheStoredAdmissionAlone);                                    \
    FRIEND_TEST(SyscollectorImpTest, APartialListingNeitherSweepsNorDeAdmits);                                         \
    FRIEND_TEST(SyscollectorImpTest, APartialListingAtStartupDoesNotArmTheGlobalReconcile);                            \
    FRIEND_TEST(SyscollectorImpTest, AnUnkeyableContainerKeepsItsRowsWithoutBlockingCleanup);                          \
    FRIEND_TEST(SyscollectorIdentityTest, AbsentMarkerIsAdoptedWithoutResync);                                         \
    FRIEND_TEST(SyscollectorIdentityTest, UnchangedIdIsANoOp);                                                         \
    FRIEND_TEST(SyscollectorIdentityTest, UnknownIdIsANoOp);                                                           \
    FRIEND_TEST(SyscollectorIdentityTest, FailedMarkerReadAdoptsNothing);                                              \
    FRIEND_TEST(SyscollectorIdentityTest, ChangedIdResendsEachTableOnItsOwnLane);                                      \
    FRIEND_TEST(SyscollectorIdentityTest, ChangedIdSkipsDisabledCollectors);                                           \
    FRIEND_TEST(SyscollectorIdentityTest, ChangedIdSendsTheVDInventoryAsAFirstSync);                                   \
    FRIEND_TEST(SyscollectorIdentityTest, RefusedDataCleanWithholdsTheMarkerAndKeepsGoing);                            \
    FRIEND_TEST(SyscollectorIdentityTest, ResyncStampsTheIntegrityClockPerTable);                                      \
    FRIEND_TEST(SyscollectorIdentityTest, PlainLaneFailureDoesNotRedoTheVDLaneNextCycle);                              \
    FRIEND_TEST(SyscollectorIdentityTest, DisabledVDLaneDoesNotClaimTheVDMarker);                                      \
    FRIEND_TEST(SyscollectorIdentityTest, NextPassResendsOnlyThePendingTables);                                        \
    FRIEND_TEST(SyscollectorIdentityTest, PassCutByStopResumesWithThePendingTables);                                   \
    FRIEND_TEST(SyscollectorIdentityTest, PerTableMarkerFromAnotherIdIsIgnored);                                       \
    FRIEND_TEST(SyscollectorIdentityTest, UnreadablePerTableMarkerCountsAsNotDone);                                    \
    FRIEND_TEST(SyscollectorIdentityTest, PlainLaneMarkerDoesNotSkipTheVDLane);                                        \
    FRIEND_TEST(SyscollectorIdentityTest, ProgressMarkersAreClearedOnceTheIdentityIsRecorded);                         \
    FRIEND_TEST(SyscollectorIdentityTest, FailedVDTableKeepsTheVDLanePending);                                         \
    FRIEND_TEST(SyscollectorIdentityTest, VDRecoveryAttachesTheDataContext);                                           \
    FRIEND_TEST(SyscollectorIdentityTest, PlainRecoveryLeavesTheVDContextAlone);                                       \
    FRIEND_TEST(SyscollectorIdentityTest, DeferredVDRecoveryDoesNotAttachContext);                                     \
    FRIEND_TEST(SyscollectorIdentityTest, VDRecoveryClearsTheMismatchesStoredByThePlainProtocol);                      \
    FRIEND_TEST(SyscollectorIdentityTest, PlainRecoveryLeavesTheStoredMismatchesToItsClean);                           \
    FRIEND_TEST(SyscollectorIdentityTest, FailedVDCleanKeepsTheStoredMismatches);                                      \
    FRIEND_TEST(SyscollectorIdentityTest, IdentityChangedQueryReportsAChangedId);                                      \
    FRIEND_TEST(SyscollectorIdentityTest, IdentityChangedQueryIgnoresAnUnchangedId);                                   \
    FRIEND_TEST(SyscollectorIdentityTest, IdentityChangedQueryReportsAnUnknownId);                                     \
    FRIEND_TEST(SyscollectorIdentityTest, IdentityChangedQueryIgnoresAnAbsentMarker);                                  \
    FRIEND_TEST(SyscollectorIdentityTest, IdentityChangedQueryReportsUnknownWithoutSyncProtocol);                      \
    FRIEND_TEST(SyscollectorIdentityTest, SyncSkipsWhileAFlushSends);                                                  \
    FRIEND_TEST(SyscollectorIdentityTest, RecoverySkipsWhileAFlushSends);                                              \
    FRIEND_TEST(SyscollectorIdentityTest, RecoverySkipsWhileADataCleanHoldsTheSlot);                                   \
    FRIEND_TEST(SyscollectorIdentityTest, FlushWaitsForARecoveryThenSends);                                            \
    FRIEND_TEST(SyscollectorIdentityTest, FlushWaitingForARecoveryGivesUpOnShutdown);                                  \
    FRIEND_TEST(SyscollectorIdentityTest, FlushClearsItsFlagWhenTheSessionThrows);                                     \
    FRIEND_TEST(SyscollectorIdentityTest, PauseDoesNotWaitForAFlush);                                                  \
    FRIEND_TEST(SyscollectorIdentityTest, ChangedIdResendCountsAsAResyncAttempt);                                      \
    FRIEND_TEST(SyscollectorIdentityTest, FailedSyncCountsAsAResyncAttempt);                                           \
    FRIEND_TEST(SyscollectorIdentityTest, SkippedSyncIsNotAResyncAttempt);                                             \
    FRIEND_TEST(SyscollectorIdentityTest, SyncSkipsWhileTheStartupDataCleanRuns);                                      \
    FRIEND_TEST(SyscollectorIdentityTest, DisabledCollectorsDataCleanWaitsForAFlush);                                  \
    FRIEND_TEST(SyscollectorIdentityTest, DisabledCollectorsDataCleanWaitsForARecovery);                               \
    FRIEND_TEST(SyscollectorIdentityTest, NoDisabledCollectorsDataLeavesTheRecoverySlotAlone);                        \
    FRIEND_TEST(SyscollectorIdentityTest, UncheckedTableIsStampedAndReportedOnce);                                     \
    FRIEND_TEST(SyscollectorIdentityTest, CheckInterruptedByStopLeavesTheTableUnstamped);                              \
    FRIEND_TEST(SyscollectorIdentityTest, UncheckedTablesShareOneWarningAndKeepAReportedMismatch);                     \
    FRIEND_TEST(SyscollectorIdentityTest, RefusedRecoveryDataCleanStampsAndMovesOn);                                   \
    FRIEND_TEST(SyscollectorIdentityTest, StopBetweenTablesLeavesTheRestUnstamped);                                    \
    FRIEND_TEST(SyscollectorIdentityTest, RecoveryInterruptedByStopLeavesTheTableUnstamped);                           \
    FRIEND_TEST(SyscollectorIdentityTest, RecoveryLogsCompletedWhenTheQueueRunsDry);                                   \
    FRIEND_TEST(SyscollectorIdentityTest, RecoveryLogsStillQueuedWhenTheCycleReachedItsBlockLimit);                    \
    FRIEND_TEST(SyscollectorIdentityTest, RecoveryLogsStillQueuedWhenTheVDProtocolReachedItsBlockLimit);               \
    FRIEND_TEST(SyscollectorIdentityTest, RecoveryLogsInterruptedWhenTheCycleWasStoppedBetweenBlocks);                 \
    friend class SyscollectorBaselineTest;                                                                             \
    FRIEND_TEST(SyscollectorBaselineTest, ReenabledCollectorRefillsItsTableWithoutReporting);                          \
    FRIEND_TEST(SyscollectorBaselineTest, ReenabledCollectorReportsWhenFirstScanEventsAreRequested);                   \
    FRIEND_TEST(SyscollectorBaselineTest, CollectorDisabledSinceInstallIsNotReportedWhenEnabled);                      \
    FRIEND_TEST(SyscollectorBaselineTest, CleanupClearsTheBaselineOfTheTablesItEmpties);                               \
    FRIEND_TEST(SyscollectorBaselineTest, TaskSkippedByAStopLeavesItsTableWithoutBaseline);                            \
    FRIEND_TEST(SyscollectorBaselineTest, TaskThatThrowsLeavesItsTableWithoutBaseline);                                \
    FRIEND_TEST(SyscollectorBaselineTest, ConcurrentMetadataWritesKeepEveryKey);                                       \
    FRIEND_TEST(SyscollectorBaselineTest, SyncSessionDoesNotArmTheVDMarker);                                           \
    FRIEND_TEST(SyscollectorBaselineTest, FirstScanSessionArmsTheVDMarker);                                            \
    FRIEND_TEST(SyscollectorBaselineTest, DisabledLaneAtStartClearsTheVDMarkerAndHoldsTheLane);                        \
    FRIEND_TEST(SyscollectorBaselineTest, PendingRearmHoldsTheVDSession);                                              \
    FRIEND_TEST(SyscollectorBaselineTest, RearmWaitsForACompleteScan);                                                 \
    FRIEND_TEST(SyscollectorBaselineTest, RearmResendsTheVDInventoryAsOneFirstScan);                                   \
    FRIEND_TEST(SyscollectorBaselineTest, FailedRequeueKeepsTheRearmPending);                                          \
    FRIEND_TEST(SyscollectorBaselineTest, StopDuringTheRearmKeepsItPending);                                           \
    FRIEND_TEST(SyscollectorBaselineTest, RequeuedLaneIsReleasedUntilTheFirstScanLands);                               \
    FRIEND_TEST(SyscollectorBaselineTest, NextRunRequeuesALaneWhoseFirstScanNeverLanded);                              \
    FRIEND_TEST(SyscollectorBaselineTest, TaskWithAFailedRowWriteLeavesItsTableWithoutBaseline);                       \
    FRIEND_TEST(SyscollectorBaselineTest, RearmHeldByAnIncompleteScanIsWarned);                                        \
    FRIEND_TEST(SyscollectorImpTest, SyncModule_LocalTransportUnavailableWithinToleranceLogsDeferred);                 \
    FRIEND_TEST(SyscollectorImpTest, SyncModule_LocalTransportUnavailableAtToleranceLogsDeferred);                     \
    FRIEND_TEST(SyscollectorImpTest, SyncModule_LocalTransportUnavailablePastToleranceLogsWarning);                    \
    FRIEND_TEST(SyscollectorImpTest, SyncModule_GenericFailureWithinToleranceLogsDeferred);                            \
    FRIEND_TEST(SyscollectorImpTest, SyncModule_GenericFailurePastToleranceLogsWarning);                               \
    FRIEND_TEST(SyscollectorImpTest, SyncModule_VDGenericFailureWithinToleranceLogsDeferred);                          \
    FRIEND_TEST(SyscollectorImpTest, SyncModule_VDGenericFailurePastToleranceLogsWarning);                             \
    FRIEND_TEST(SyscollectorImpTest, SyncModule_VDFeedNotReadyLogsDeferredEvenPastTolerance);                          \
    FRIEND_TEST(SyscollectorImpTest, SweepContainerRowsNotInKeepsEverythingWhenThereAreNoContainerRows);               \
    FRIEND_TEST(SyscollectorImpTest, OrderingFieldsAreTableSpecificAndUnknownTablesHaveNone);                          \
    FRIEND_TEST(SyscollectorImpTest, AnOrderByClauseSplitsEveryFieldAndCarriesTheDirection);                           \
    FRIEND_TEST(SyscollectorImpTest, APerContainerRetractionDoesNotDisarmTheRestartReconcile);                         \
    FRIEND_TEST(SyscollectorImpTest, AnUnkeyableContainerIsRankedLikeAnyOther);                                        \
    FRIEND_TEST(SyscollectorImpTest, ARefreshIsWalkedOnceWithTheDeltaAndCoveredByAFullPass);                           \
    FRIEND_TEST(SyscollectorImpTest, RefreshRequestsCoalesceAndSurviveAPassThatDidNotRun);                             \
    FRIEND_TEST(SyscollectorImpTest, ATableRefreshLeavesTheContainersOtherTablesAlone);                                \
    FRIEND_TEST(SyscollectorImpTest, APassThatThrowsLeavesNoPointerToItsLocals);                                       \
    FRIEND_TEST(SyscollectorImpTest, AScanThatThrowsLeavesNoPointerToItsLocals);                                       \
    FRIEND_TEST(SyscollectorImpTest, APackageListThatWasIncompleteIsSeededQuietlyWhileOtherTablesAlert);               \
    FRIEND_TEST(SyscollectorImpTest, AContainerWhosePackagesNeverReadInFullStillAlertsOnItsOtherTables);               \
    FRIEND_TEST(SyscollectorImpTest, APermanentPackageGapSeedsTheContainerSoLaterInstallsAlertAndNothingIsDeleted);    \
    FRIEND_TEST(SyscollectorImpTest, TheReadsAfterAPermanentPackageGapAreQuietUntilACompleteOne);                      \
    FRIEND_TEST(SyscollectorImpTest, ARowTheDatabaseRefusesOnAnIncompleteWalkDoesNotStopThePass);                      \
    FRIEND_TEST(SyscollectorImpTest, APartialWalkThatReadNothingLeavesEveryStoredRowAndDeletesNothing);                \
    FRIEND_TEST(SyscollectorImpTest, AHostScopedNetworkNamespaceKeepsTheStoredPortRows);                               \
    FRIEND_TEST(SyscollectorImpTest, APackageDatabaseThatWasNotReadInFullDoesNotDeleteStoredPackages);                 \
    FRIEND_TEST(SyscollectorImpTest, AnIncompleteWalkStillCreatesAndModifiesWhatItReadAndKeepsTheRest);                \
    FRIEND_TEST(SyscollectorImpTest, AFreshnessTickRequestsAContainerOnceItsLockHoldersExit);                          \
    FRIEND_TEST(SyscollectorImpTest, TheFreshnessThreadWalksAContainerOnceItsLockHolderExits);                         \
    FRIEND_TEST(SyscollectorImpTest, AnAccountFileChangeIsRequestedOnceItsWaitEnds);                                   \
    FRIEND_TEST(SyscollectorImpTest, TheFreshnessThreadWalksAContainerOnceItsAccountWaitEnds);                         \
    FRIEND_TEST(SyscollectorImpTest, AnIncompleteListingThatNamesItsUnkeyedIdsStillArmsTheRestartReconcile)
#else
#define SYSCOLLECTOR_FRIEND_TEST_DECLARATIONS
#endif // SYSCOLLECTOR_UNIT_TESTING

#endif //_SYSCOLLECTOR_DEFS_HPP
