#pragma once

#include "hash_helper.hpp"
#include "pid_resolver.hpp"

#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <vector>

namespace wazuh::container_baseline {

/// @brief A single `<directories tags="container">`-style entry: an in-container
/// path to walk, independent of any one syscheck.h type so this module has no
/// compile-time dependency on syscheckd's config headers. The FIM call site
/// (src/syscheckd/src/ebpf/src/container_baseline_fim_bridge.c) is responsible
/// for translating syscheck.directories into a vector of these.
struct MonitoredPath
{
    std::string   internal_path;
    int           recursion_level{-1};
    size_t        max_files{20000};      // NFR3-style hard cap; see rootfs_file_walker.hpp.
    size_t        max_hash_bytes{104857600}; // Files LARGER than this are not hashed at all.
    HashSelection hashes{};              // Which digests to compute (default: all three).
};

/// @brief One baseline row rendered in syscollector's dbsync_* column format
/// (Option A: baseline through the host event flow). `json` is a flat object of
/// dbsync columns, including container_id; `table` is the
/// dbsync table name ("dbsync_processes", ...). The consumer (syscollector)
/// groups rows per container per table and pushes them through per-container
/// scoped DBSync transactions so the existing notifyChange/processEvent
/// pipeline emits the deltas.
struct DbsyncRow
{
    std::string container_id;
    std::string table;
    std::string json;
};

using DbsyncRowSink = std::function<void(const DbsyncRow&)>;

/// Receives a container's context once, BEFORE any of that container's rows
/// reach the row sink. Returns false to skip the container entirely, which the
/// consumer does when it could not persist the context: rows referencing a
/// context that was never stored describe a container nothing can identify.
///
/// Unlike the C entry points, where this sits next to the row sink, here it is
/// a trailing defaulted parameter. That is deliberate and purely practical --
/// the ordering contract lives in this comment either way, and placing it next
/// to `sink` would have rewritten some forty call sites, nearly all of them
/// tests that have no context to supply.
using ContainerContextSink = std::function<bool(const std::string& container_id,
                                                const std::string& context_json)>;

/// @brief Per-container outcome, reported after all of that container's rows
/// have been emitted.
///
/// This exists because "produced no row for X" and "X is gone" are different
/// facts, and conflating them makes a baseline emit false deletions. A scan
/// that was capped, or whose namespace could not be entered, has produced a
/// SUBSET of the container's true state — so the consumer must upsert what it
/// received without treating the remainder as deleted.
///
/// D17 (12-blocking-decisions.md) is why the reasons are reported SEPARATELY
/// rather than as one `partial` bit. `partial` used to collapse three
/// different facts, and one of them — a configured root that is simply not in
/// this image — is STATIC, so the bit never cleared and delete detection was
/// suppressed for that container forever (C24). An absent root is now its own
/// fact and is deliberately NOT part of `partial`: the walk did look, and
/// there is nothing there.
struct ContainerStatus
{
    std::string container_id;

    /// The scan is known to be incomplete, so consumers MUST NOT derive
    /// deletions from absent rows for this container. The union of
    /// `row_cap_hit`, `rootfs_unreadable` and `paths_rejected` — every reason
    /// that means "we did not manage to look", and none that means "we looked
    /// and it is not there".
    bool partial{false};

    /// A walk stopped at its max_files cap. The files it did not reach exist;
    /// their rows are simply absent.
    bool row_cap_hit{false};

    /// A configured root could not be examined at all, or the container's
    /// rootfs stopped being addressable partway through (typically the PID
    /// exited). Nothing is known about what is under it.
    bool rootfs_unreadable{false};

    /// A supplied path failed validation and was dropped, so the row set is a
    /// subset of what was asked for. Only reachable through the
    /// single-container entry points, whose paths may come from kernel events
    /// rather than from agent configuration.
    bool paths_rejected{false};

    /// How many configured roots are genuinely absent from this container's
    /// image. NOT a reason to suppress delete detection — that is C24 — but
    /// worth reporting: a configuration that names a directory no image has is
    /// usually a mistake, and silence about it is how C24 went unnoticed.
    int roots_missing{0};

    /// How many configured roots were walked successfully. Together with
    /// `roots_missing` this says what the delete detection that follows is
    /// actually scoped to.
    int roots_scanned{0};

    /// The container shares the host's network namespace, so no
    /// network-namespace-scoped rows (ports, interfaces, addresses, routes)
    /// were attributed to it. Not a failure — the rows genuinely are not the
    /// container's — but the consumer must not read their absence as deletion
    /// either.
    bool netns_host_scoped{false};

    /// The container's network namespace could not be entered (typically a
    /// missing CAP_SYS_ADMIN). Worth logging: interface/address rows are absent
    /// for an environmental reason, not because the container has none.
    bool netns_unreadable{false};

    /// The container's package databases could not all be read in full (a
    /// failed or cancelled read, a file over the size cap). The packages table
    /// is then not collected: its absent rows are not removals, so a consumer
    /// must not derive deletions from them. Unlike `partial` it concerns this
    /// table only.
    bool packages_incomplete{false};

    /// With `packages_incomplete`: the gap belongs to the image and every scan of
    /// it will meet it again (PackageScanResult::retry is false, and a timeout has
    /// repeated). False for a failure of the machine, which may pass.
    bool packages_gap_permanent{false};
};

using ContainerStatusSink = std::function<void(const ContainerStatus&)>;

/// @brief Run the FIM file baseline for every container currently known to
/// container_instances, over every configured MonitoredPath, emitting raw
/// file_entry dbsync rows.
///
/// The consumer (syscheckd's container_baseline_fim.cpp) groups rows per
/// container, opens a per-container scoped fim_db_transaction_start, and lets
/// the existing transaction_callback compute deltas and emit events.
///
/// @param connector_socket_path Unix socket path of the container_instances IPC
///                              server (see container_instances_client.hpp).
/// @param paths Monitored in-container paths.
/// @param sink Invoked once per row.
/// @param status_sink Optional; invoked once per scanned container with its
///                    completeness. Pass an empty function to ignore.
/// @param rate_limit Optional; invoked once per file before it is hashed so the
///                   caller can throttle (FIM passes check_max_fps()). This is
///                   the NFR3 files-per-second bound; empty means no limit.
/// @return Number of containers that were baselined (i.e. had at least one live
///         PID resolvable). Containers known to the connector but with no live
///         PID are skipped and NOT counted — compare against ListContainers()
///         to tell "stopped" apart from "gone".
int RunFimDbsyncBaseline(const std::string&                connector_socket_path,
                          const std::vector<MonitoredPath>& paths,
                          const DbsyncRowSink&              sink,
                          const ContainerStatusSink&        status_sink = {},
                          const std::function<void()>&      rate_limit = {},
                          const ContainerContextSink&      context_sink = {});

/// @brief The tables a Syscollector walk reads, as a bitmask. Mirrors
/// CB_CLASS_* in container_baseline.h (checked where both are visible).
inline constexpr unsigned SCAN_PROCESSES = 1u << 0;
inline constexpr unsigned SCAN_PORTS     = 1u << 1;
inline constexpr unsigned SCAN_ACCOUNTS  = 1u << 2;
inline constexpr unsigned SCAN_PACKAGES  = 1u << 3;
inline constexpr unsigned SCAN_OS        = 1u << 4;
inline constexpr unsigned SCAN_NETWORK   = 1u << 5;
inline constexpr unsigned SCAN_SERVICES  = 1u << 6;
inline constexpr unsigned SCAN_HARDWARE  = 1u << 7;
inline constexpr unsigned SCAN_ALL       = (1u << 8) - 1u;

/// @brief 0, or a bit this build has no name for, means everything.
[[nodiscard]] inline unsigned NormalizeScanClasses(unsigned classes)
{
    return (classes == 0 || (classes & ~SCAN_ALL) != 0) ? SCAN_ALL : classes;
}

/// @brief Run the Syscollector inventory baseline (processes, ports, users,
/// groups, packages, os, interfaces, addresses, routes, services, hardware) for
/// every container currently known to container_instances, emitting raw dbsync
/// rows. Same return semantics as RunFimDbsyncBaseline().
int RunSyscollectorDbsyncBaseline(const std::string&         connector_socket_path,
                                  const DbsyncRowSink&       sink,
                                  const ContainerStatusSink& status_sink = {},
                                  const ContainerContextSink&      context_sink = {});

/// @brief Container identity as the orchestrator consumes it. Declared here
/// (rather than only in baseline_rows.hpp) so the seam below can be described
/// without pulling in the row builders.
struct ContainerIdentity;

/// @brief Seam replacing the IPC discovery step: returns the containers to
/// baseline. Production code uses the socket-path entry points above, which
/// supply a discoverer backed by container_instances; tests supply their own so
/// the orchestrator's lifecycle behaviour can be exercised without a running
/// connector.
using ContainerDiscoverer = std::function<std::vector<ContainerIdentity>()>;

/// @brief FIM baseline over an explicit container list and PID index.
///
/// Same behaviour as RunFimDbsyncBaseline(); exists so the ordering and
/// completeness contracts the consumers depend on can be tested directly:
/// a container's rows are emitted contiguously and are followed by exactly one
/// status callback for that container, and a container with no live PID is
/// skipped without a status and without being counted.
int RunFimDbsyncBaselineFrom(const ContainerDiscoverer&        discover,
                              const PidIndex&                   pids,
                              const std::vector<MonitoredPath>& paths,
                              const DbsyncRowSink&              sink,
                              const ContainerStatusSink&        status_sink = {},
                              const std::function<void()>&      rate_limit = {},
                              /* FORWARD THIS. An empty sink is legal and means "this consumer
                               * does not store context separately, accept every container"
                               * (MakeContextSink, container_baseline.cpp), so a forwarding site
                               * that simply FORGETS it compiles silently and produces rows for
                               * a container whose context was never stored -- rows whose DELETE
                               * events can no longer describe themselves. That happened once,
                               * at RunFimDbsyncBaselineForContainerFrom().
                               *
                               * The default cannot be removed to catch it: status_sink and
                               * rate_limit above default too, and C++ forbids a non-defaulted
                               * parameter after a defaulted one. The guard is the test
                               * "AContainerScanStoresItsContextBeforeAnyRow" instead. */
                              const ContainerContextSink&      context_sink = {});

/// @brief FIM baseline for ONE container, over the paths the caller supplies.
///
/// Serves both actions the eBPF reconcile consumer needs, differing
/// only in what it passes as `paths`:
///   - re-walk a container: the configured monitored paths;
///   - re-read specific files: one MonitoredPath per file. No special mode is
///     needed — WalkContainerPath() emits exactly one row when `internal_path`
///     names a non-directory (rootfs_file_walker.cpp), at any recursion level.
///
/// **Paths are validated** with IsSafeInternalPath() and rejected ones are
/// dropped, because unlike every other entry point here these may come from
/// outside the agent's own configuration — in the eBPF consumer they arrive in
/// kernel events emitted by processes inside the container. A rejection forces
/// the scan to be reported partial, so it suppresses delete detection rather
/// than passing unnoticed.
///
/// @return  1  baselined (a live, addressable PID was found);
///          0  nothing was baselined — the container is unknown to the
///             connector, has no resolvable PID, or was given no usable path.
///             Its stored rows must be KEPT;
///         -1  the connector could not be reached. Its stored rows must be KEPT.
///
/// The tri-state matters and is why this does not return a count like the
/// whole-node entry points do. Those can lean on ListContainers()' own -1 to
/// tell "stopped" from "could not ask"; a single-container caller has no such
/// second signal, and collapsing 0 and -1 would let a momentary connector blip
/// look exactly like "this container has no files any more" — the C15 mass
/// false-delete, one container at a time.
int RunFimDbsyncBaselineForContainer(const std::string&                connector_socket_path,
                                      const std::string&                container_id,
                                      const std::vector<MonitoredPath>& paths,
                                      const DbsyncRowSink&              sink,
                                      const ContainerStatusSink&        status_sink = {},
                                      const std::function<void()>&      rate_limit = {},
                                      const ContainerContextSink&      context_sink = {});

/// @brief Single-container FIM baseline over an explicit container list and PID
/// index, so the selection, path validation and partial-reporting behaviour can
/// be tested without a running connector. See RunFimDbsyncBaselineForContainer()
/// for the contract; this variant cannot report -1, since reachability is the
/// caller's to establish.
int RunFimDbsyncBaselineForContainerFrom(const ContainerDiscoverer&        discover,
                                          const std::string&                container_id,
                                          const PidIndex&                   pids,
                                          const std::vector<MonitoredPath>& paths,
                                          const DbsyncRowSink&              sink,
                                          const ContainerStatusSink&        status_sink = {},
                                          const std::function<void()>&      rate_limit = {},
                                          const ContainerContextSink&      context_sink = {});

/// @brief Syscollector inventory baseline over an explicit container list and
/// PID index. See RunFimDbsyncBaselineFrom().
///
/// `classes_for` names the tables to read for each container (SCAN_*); empty
/// reads all of them. A table outside a container's mask gets no rows.
/// `full_walk` is false for a run over some containers only (the delta-driven and
/// targeted scans): it does not count as a pass of the image-content cache's
/// timeouts.
int RunSyscollectorDbsyncBaselineFrom(const ContainerDiscoverer& discover,
                                       const PidIndex&            pids,
                                       const DbsyncRowSink&       sink,
                                       const ContainerStatusSink& status_sink = {},
                                       const ContainerContextSink&      context_sink = {},
                                       const std::function<unsigned(const std::string&)>& classes_for = {},
                                       bool full_walk = true);

/// @brief Syscollector inventory baseline for ONLY the named containers.
///
/// What a delta-driven caller needs: after learning that three containers
/// changed, re-scanning the other ninety-seven is the cost this exists to
/// avoid.
///
/// Ids the connector does not know are skipped silently rather than reported —
/// a container that has gone between the delta being read and this being called
/// is an ordinary race, not an error, and its removal arrives through the delta
/// in its own right.
///
/// `container_classes` maps each id to the tables to read for it (SCAN_*).
/// Row contiguity and one-status-per-container hold exactly as for the
/// whole-node variant.
///
/// @return Number of containers baselined, or **-1 when the connector could not
///         be reached** — which callers MUST NOT read as "none of those
///         containers exist any more".
int RunSyscollectorDbsyncBaselineForContainers(const std::string&                     connector_socket_path,
                                                const std::map<std::string, unsigned>& container_classes,
                                                const DbsyncRowSink&            sink,
                                                const ContainerStatusSink&      status_sink = {},
                                                const ContainerContextSink&      context_sink = {});

/// Reports one known container and whether it may report to the manager.
///
/// The admission flag rides this sink rather than a second query because the
/// two must be read from the SAME reply: a caller that listed containers and
/// then asked separately about admission could be handed a decision taken
/// after a reconcile that changed the set, and would attribute one container's
/// verdict to another.
using ContainerIdSink = std::function<void(const std::string&, bool)>;

/// @brief Lists every container currently known to container_instances,
/// independent of whether it has a resolvable live PID right now — unlike the
/// Run*Baseline() functions above, a momentarily-stopped container (known,
/// but no live PID) is still reported here. Callers that need to tell
/// "stopped" apart from "gone" should compare this list against a
/// Run*Baseline() call's output rather than treating "produced no rows" as
/// "removed".
///
/// @return Number of containers reported through `sink`, or **-1 when the
///         connector could not be reached or answered malformed**. Callers
///         MUST check for -1 before using the list to authorise deletions: a
///         failed query yields an empty list, and treating that as "nothing
///         exists" deletes every container's stored rows on a momentary
///         connector blip.
/// @brief What one list reply said about its own coverage.
struct ContainerListStatus
{
    /// The keyed list covers every running container. False while the resolver
    /// is still working, so admission and the kernel filter must wait.
    bool complete {false};

    /// The connector reported which containers it could not key. False means a
    /// connector too old to, and then `complete` is the only guard a caller has.
    bool unkeyedKnown {false};

    /// The connector WILL decide admission but has not yet.
    ///
    /// Distinct from `!admittedKnown`, which is also what a connector too old
    /// to decide produces -- and the two call for opposite handling. A caller
    /// must not take this reply's verdict as an answer: while this is set the
    /// reply carries no per-container decision at all, and the flags that
    /// stand in for one all default to "admitted".
    bool admissionPending {false};
    /// A source has not enumerated. Named verdicts may still be applied, but
    /// absent ids remain unknown and neither coverage flag authorises deletion.
    bool sourcesPending {false};
};

/// @param status Optional out-param describing the reply's coverage.
///
/// `sink` is called for every container the connector knows of, including the
/// ones it could not key -- those come after the listed ones, each with the
/// connector's own admission decision. Admission is a question about a
/// container id and never about an attribution key, so reporting them through a
/// sink of their own meant every caller had to supply an answer the connector
/// had already given, and each supplied "admitted", which let the node report
/// past containers.synced_limit for the length of a restart. A caller that
/// deletes on absence therefore needs nothing but this sink: the unkeyed
/// containers are in it, and they are not gone.
///
/// They are NOT included in the return count, which stays the length of the
/// keyed list.
int ListContainers(const std::string& connector_socket_path, const ContainerIdSink& sink,
                   ContainerListStatus* status = nullptr);

/// One answer from the connector, kept whole.
///
/// The ids, the coverage flags and the payload all describe THIS answer and no
/// other. They are one value because holding them in separate variables is
/// exactly what went wrong: the quiescence retry below replaced the list on
/// each disagreeing poll and left the flags and the unkeyed ids behind from the
/// first one. The caller then had a list from the last poll, a completeness
/// flag from the first, and an unkeyed set from the first -- and a container
/// that restarted in between was in neither the list nor the unkeyed ids.
/// Every consumer sweeps on exactly that pair, so it lost every FIM and
/// inventory row it had.
///
/// Templated on the payload so this header needs none of the client's types.
template <typename Payload>
struct PolledListing
{
    Payload payload {};

    /// Ids the connector could key, which is what `payload` describes.
    std::set<std::string> ids;

    /// Ids it knows of but could not key. They EXIST; only an attribution key
    /// is missing.
    std::set<std::string> unkeyed;

    /// The connector's whole admitted set, keyed containers and unkeyed ones
    /// alike. An unkeyed container has no record in `payload` to carry a
    /// `synced` flag, so this is the only place its decision arrives --
    /// and it must arrive, because a consumer that has to guess guesses
    /// "admitted" and the cap then bounds nothing for the length of a
    /// container restart.
    std::set<std::string> admitted;

    bool complete {false};
    bool unkeyedKnown {false};
    bool admissionPending {false};
    bool sourcesPending {false};

    /// Whether the connector sent `admitted` at all. False means one too old to,
    /// and then `admitted` is empty and says nothing: fall back to admitting the
    /// unkeyed ids, which is where this started.
    bool admittedKnown {false};

    /// Every container this answer says exists. What "the node's containers"
    /// means to a caller that sweeps on absence -- and what quiescence is
    /// waiting to see settle, because a container restarting leaves `ids` for
    /// `unkeyed` rather than leaving the node.
    [[nodiscard]] std::set<std::string> settledIds() const
    {
        std::set<std::string> all = ids;
        all.insert(unkeyed.begin(), unkeyed.end());
        return all;
    }
};

/// Poll until two consecutive answers name the same containers.
///
/// `poll` returns nothing when the connector did not answer, which ends the
/// wait without disturbing `listing`: a failed poll is not an empty node. Any
/// answer replaces `listing` whole, so the caller cannot end up holding half of
/// one reply and half of another.
///
/// @return whether two consecutive answers agreed. False means the attempts ran
///         out while containers were still appearing and disappearing; the
///         caller proceeds with the last answer and re-checks next time rather
///         than blocking.
template <typename Payload>
bool SettleContainerListing(PolledListing<Payload>& listing,
                            int attempts,
                            const std::function<std::optional<PolledListing<Payload>>()>& poll,
                            const std::function<void()>& betweenPolls = {})
{
    auto lastIds = listing.settledIds();

    for (int attempt = 1; attempt <= attempts; ++attempt)
    {
        if (betweenPolls)
        {
            betweenPolls();
        }

        auto next = poll();

        if (!next)
        {
            // The connector went away mid-check. Keep the last answer it did
            // give rather than adopting a failed poll's empty one.
            return false;
        }

        auto nextIds = next->settledIds();

        // Adopted BEFORE the comparison decides anything, and whole. Adopting
        // only on the disagreeing path left the caller holding the
        // second-to-last answer on the settled path.
        listing = std::move(*next);

        if (nextIds == lastIds)
        {
            return true;
        }

        lastIds = std::move(nextIds);
    }

    return false;
}

} // namespace wazuh::container_baseline
