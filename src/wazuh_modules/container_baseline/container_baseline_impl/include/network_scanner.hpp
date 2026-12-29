#pragma once

#include "container_context.hpp"
#include "container_scope.hpp"

#include <sys/types.h>

#include <cstdint>
#include <string>
#include <vector>

namespace wazuh::container_baseline {

/// @brief One socket baseline row. Field names mirror syscollector's
/// PORTS_SQL_STATEMENT (dbsync_ports) column-for-column, plus container context.
struct PortBaselineRow : ContainerScoped
{
    std::string network_transport;  ///< "tcp", "tcp6", "udp", "udp6".
    std::string source_ip;
    int64_t     source_port{0};
    std::string destination_ip;
    int64_t     destination_port{0};
    std::string interface_state;    ///< TCP only, e.g. "listening", "established".
    int64_t     process_pid{0};     ///< 0 if the owning process could not be attributed.
    std::string process_name;
    uint64_t    file_inode{0};
};

/// @brief Baseline the container's sockets from /proc/<pid>/net/{tcp,tcp6,udp,udp6},
/// attributing each to its owning PID via an inode -> (pid, comm) map built from
/// /proc/<pid>/fd/ across the container's PIDs.
///
/// Two scoping rules this function enforces, both of which a naive read gets
/// wrong:
///
///  1. **Host-network collapse.** With hostNetwork (K8s) or --network=host
///     (Docker), /proc/<pid>/net/* IS the host's socket table. Attributing it
///     to the container would report every socket on the node as the
///     container's, once per such container. When `scope.netCollapsedToHost()`
///     this returns empty.
///
///  2. **Pod-shared network namespace.** Containers in a Kubernetes pod share
///     one netns, so the socket table is identical for all of them. Reading it
///     "through" a container-owned PID does not disambiguate anything — the
///     file's contents are namespace-wide. When `netns_shared` is true, only
///     sockets whose inode resolves to a PID in THIS container are emitted, so
///     an N-container pod no longer reports each socket N times. When the netns
///     is exclusive to this container (the Docker default), unattributed
///     sockets are still emitted, since they can only belong here.
///
/// Only listening sockets are kept (IsListeningRow()): connections and client
/// sockets come and go with traffic and say nothing about what the container
/// exposes. SetReportAllContainerSockets(true) keeps every socket but TCP ones
/// in TIME_WAIT (IsKeptWithAllSockets()). Rows that share a key are reported
/// once (DropDuplicateKeys()).
///
/// @param container_id CRI container id, stamped onto every row.
/// @param pids Live PIDs of this container (from PidIndex::pidsFor()).
/// @param scope Namespace scoping for this container (DetectContainerScope()).
/// @param netns_shared True when another container shares this network namespace.
/// @return Empty if the container has no live PIDs, the net/ files are
///         unreadable, or the network namespace is the host's.
std::vector<PortBaselineRow> ScanContainerNetwork(const std::string&        container_id,
                                                   const std::vector<pid_t>& pids,
                                                   const ContainerScope&     scope,
                                                   bool                      netns_shared);

/// @brief Make every later ScanContainerNetwork() keep the sockets
/// IsKeptWithAllSockets() accepts (`<ports all="yes">`) rather than only
/// listening ones.
void SetReportAllContainerSockets(bool all);

/// @brief True for a socket a container's port inventory keeps: TCP in LISTEN,
/// or unconnected UDP on a port below `ephemeral_low`. UDP servers bind fixed
/// ports; clients are given one from the ephemeral range.
/// Exposed for unit testing.
[[nodiscard]] bool IsListeningRow(const PortBaselineRow& row, int64_t ephemeral_low);

/// @brief True for a socket kept with `<ports all="yes">`: every socket but a
/// TCP one in TIME_WAIT, which remains for 60 s after its connection closed,
/// so a container making short connections would report a new set of them on
/// every walk. Exposed for unit testing.
[[nodiscard]] bool IsKeptWithAllSockets(const PortBaselineRow& row);

/// @brief Keep the first row of each key syscollector stores port rows under
/// (inode, transport, source address and port). A socket without a file, such
/// as a connection a listener has not accepted yet or is still closing, has
/// inode 0, so the connections to one local address and port share one key and
/// would otherwise be reported as modified on every walk. The first row of a
/// key, in /proc/net order, is the one kept. Exposed for unit testing.
void DropDuplicateKeys(std::vector<PortBaselineRow>& rows);

/// @brief The lower bound of an ip_local_port_range value ("32768\t60999"), or
/// `fallback` when it does not parse. Exposed for unit testing.
[[nodiscard]] int64_t ParseEphemeralPortLow(const std::string& range, int64_t fallback);

/// @brief Decode a /proc/net/{tcp,udp} "AABBCCDD:PPPP" hex address into a
/// dotted-decimal (or colon-hex for v6) address string and a host-order port.
/// Exposed for unit testing.
bool DecodeHexAddress(const std::string& hex_addr_port, bool is_ipv6, std::string& ip_out, int64_t& port_out);

/// @brief Map a /proc/net TCP `st` hex byte to the state name host rows use,
/// or empty for one it does not know.
/// Exposed for unit testing.
std::string TcpStateToString(const std::string& hex_state);

} // namespace wazuh::container_baseline
