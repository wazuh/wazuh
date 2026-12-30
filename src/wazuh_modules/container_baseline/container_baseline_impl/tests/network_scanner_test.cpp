#include "network_scanner.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>

#include <gtest/gtest.h>

using wazuh::container_baseline::DecodeHexAddress;
using wazuh::container_baseline::IsKeptWithAllSockets;
using wazuh::container_baseline::IsListeningRow;
using wazuh::container_baseline::ParseEphemeralPortLow;
using wazuh::container_baseline::PortBaselineRow;
using wazuh::container_baseline::SetReportAllContainerSockets;
using wazuh::container_baseline::TcpStateToString;

namespace
{
PortBaselineRow Row(const std::string& transport, const std::string& state, int64_t port)
{
    PortBaselineRow row;
    row.network_transport = transport;
    row.interface_state   = state;
    row.source_port       = port;
    return row;
}

// A socket bound to the loopback on a kernel-chosen port; closed on scope exit.
struct BoundSocket
{
    int     fd{-1};
    int64_t port{0};

    BoundSocket(int type, bool listen)
    {
        fd = ::socket(AF_INET, type, 0);
        sockaddr_in addr {};
        addr.sin_family      = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        socklen_t len        = sizeof(addr);
        if (fd < 0 || ::bind(fd, reinterpret_cast<sockaddr*>(&addr), len) != 0) return;
        if (listen && ::listen(fd, 1) != 0) return;
        if (::getsockname(fd, reinterpret_cast<sockaddr*>(&addr), &len) == 0) port = ntohs(addr.sin_port);
    }

    ~BoundSocket()
    {
        if (fd >= 0) ::close(fd);
    }
};

bool HasPort(const std::vector<PortBaselineRow>& rows, const std::string& transport, int64_t port)
{
    return std::any_of(rows.begin(), rows.end(), [&](const PortBaselineRow& row)
    {
        return row.network_transport == transport && row.source_port == port;
    });
}
} // namespace

TEST(DecodeHexAddress, Ipv4LoopbackOnHttpPort)
{
    // /proc/net/tcp stores IPv4 as 8 hex chars (byte-reversed 32-bit word) and
    // the port as 4 hex chars: 0100007F:0050 == 127.0.0.1:80.
    std::string ip;
    int64_t     port = 0;
    ASSERT_TRUE(DecodeHexAddress("0100007F:0050", /*is_ipv6=*/false, ip, port));
    EXPECT_EQ(ip, "127.0.0.1");
    EXPECT_EQ(port, 80);
}

TEST(DecodeHexAddress, Ipv4AnyAddressOnHighPort)
{
    std::string ip;
    int64_t     port = 0;
    ASSERT_TRUE(DecodeHexAddress("00000000:1F90", false, ip, port));
    EXPECT_EQ(ip, "0.0.0.0");
    EXPECT_EQ(port, 8080);
}

TEST(DecodeHexAddress, Ipv6LoopbackDecodes)
{
    // ::1 stored as 32 hex chars, port 443.
    std::string ip;
    int64_t     port = 0;
    ASSERT_TRUE(DecodeHexAddress("00000000000000000000000001000000:01BB", true, ip, port));
    EXPECT_EQ(port, 443);
    EXPECT_FALSE(ip.empty());
}

TEST(DecodeHexAddress, MissingColonFails)
{
    std::string ip;
    int64_t     port = 0;
    EXPECT_FALSE(DecodeHexAddress("0100007F0050", false, ip, port));
}

TEST(DecodeHexAddress, WrongLengthIpv4Fails)
{
    std::string ip;
    int64_t     port = 0;
    EXPECT_FALSE(DecodeHexAddress("AB:0050", false, ip, port));
}

TEST(TcpStateToString, KnownStates)
{
    EXPECT_EQ(TcpStateToString("01"), "established");
    EXPECT_EQ(TcpStateToString("0A"), "listening");
    EXPECT_EQ(TcpStateToString("06"), "time_wait");
}

TEST(TcpStateToString, UnknownStateIsEmpty)
{
    EXPECT_EQ(TcpStateToString("FF"), "");
}

TEST(ScanContainerNetwork, EmptyContainerIdReturnsEmpty)
{
    wazuh::container_baseline::ContainerScope scope;
    scope.net = wazuh::container_baseline::ScopeKind::Container;

    EXPECT_TRUE(wazuh::container_baseline::ScanContainerNetwork("", {}, scope, false).empty());
}

TEST(ScanContainerNetwork, NoPidsReturnsEmpty)
{
    wazuh::container_baseline::ContainerScope scope;
    scope.net = wazuh::container_baseline::ScopeKind::Container;

    EXPECT_TRUE(wazuh::container_baseline::ScanContainerNetwork("abc", {}, scope, false).empty());
}

TEST(ScanContainerNetwork, HostNetworkCollapseReturnsEmpty)
{
    // Even with live PIDs, a container on the host's netns must report no
    // sockets: /proc/<pid>/net/* there is the whole node's socket table.
    wazuh::container_baseline::ContainerScope scope;
    scope.net = wazuh::container_baseline::ScopeKind::HostCollapsed;

    EXPECT_TRUE(wazuh::container_baseline::ScanContainerNetwork("abc", {::getpid()}, scope, false).empty());
}

TEST(IsListeningRow, KeepsOnlyListeningTcp)
{
    EXPECT_TRUE(IsListeningRow(Row("tcp", "listening", 80), 32768));
    EXPECT_TRUE(IsListeningRow(Row("tcp6", "listening", 50000), 32768));
    EXPECT_FALSE(IsListeningRow(Row("tcp", "established", 80), 32768));
    EXPECT_FALSE(IsListeningRow(Row("tcp", "time_wait", 80), 32768));
}

TEST(IsListeningRow, KeepsUnconnectedUdpBelowTheEphemeralRange)
{
    EXPECT_TRUE(IsListeningRow(Row("udp", "close", 53), 32768));
    EXPECT_TRUE(IsListeningRow(Row("udp6", "close", 32767), 32768));
    EXPECT_FALSE(IsListeningRow(Row("udp", "close", 32768), 32768));
    EXPECT_FALSE(IsListeningRow(Row("udp6", "close", 50000), 32768));
    EXPECT_FALSE(IsListeningRow(Row("udp", "established", 53), 32768));
}

TEST(IsKeptWithAllSockets, KeepsEverySocketButTimeWait)
{
    for (const char* state : {"listening", "established", "syn_sent", "syn_recv", "fin_wait1", "fin_wait2",
                              "close", "close_wait", "last_ack", "closing"}) {
        EXPECT_TRUE(IsKeptWithAllSockets(Row("tcp", state, 80))) << state;
    }
    EXPECT_TRUE(IsKeptWithAllSockets(Row("udp", "close", 50000)));
    EXPECT_TRUE(IsKeptWithAllSockets(Row("udp6", "established", 53)));

    EXPECT_FALSE(IsKeptWithAllSockets(Row("tcp", "time_wait", 80)));
    EXPECT_FALSE(IsKeptWithAllSockets(Row("tcp6", "time_wait", 80)));
}

TEST(DropDuplicateKeys, KeepsTheFirstRowOfEachKey)
{
    // Two connections a listener on 8080 has not accepted yet: no file, so
    // inode 0 and the listener's address, with different peers.
    PortBaselineRow pending1 = Row("tcp", "syn_recv", 8080);
    pending1.source_ip      = "10.0.0.2";
    pending1.destination_ip = "10.0.0.7";
    PortBaselineRow pending2 = pending1;
    pending2.destination_ip  = "10.0.0.8";

    PortBaselineRow listener = Row("tcp", "listening", 8080);
    listener.source_ip       = "10.0.0.2";
    listener.file_inode      = 1234;

    PortBaselineRow pending6 = pending1;
    pending6.network_transport = "tcp6";

    std::vector<PortBaselineRow> rows {pending1, listener, pending2, pending6};
    wazuh::container_baseline::DropDuplicateKeys(rows);

    ASSERT_EQ(rows.size(), 3U);
    EXPECT_EQ(rows[0].destination_ip, "10.0.0.7");
    EXPECT_EQ(rows[1].file_inode, 1234U);
    EXPECT_EQ(rows[2].network_transport, "tcp6");
}

TEST(ParseEphemeralPortLow, ReadsTheLowerBound)
{
    EXPECT_EQ(ParseEphemeralPortLow("40000\t40100", 32768), 40000);
    EXPECT_EQ(ParseEphemeralPortLow("", 32768), 32768);
    EXPECT_EQ(ParseEphemeralPortLow("junk", 32768), 32768);
    EXPECT_EQ(ParseEphemeralPortLow("0\t0", 32768), 32768);
}

TEST(ScanContainerNetwork, ReportsListenersButNotConnections)
{
    // The test's own sockets stand in for a container's: same netns, so no hop.
    wazuh::container_baseline::ContainerScope scope;
    scope.net = wazuh::container_baseline::ScopeKind::Container;

    BoundSocket listener(SOCK_STREAM, true);
    ASSERT_GT(listener.port, 0);

    // A client connected to it: its end is an established connection.
    BoundSocket client(SOCK_STREAM, false);
    sockaddr_in server {};
    server.sin_family      = AF_INET;
    server.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    server.sin_port        = htons(static_cast<uint16_t>(listener.port));
    ASSERT_EQ(::connect(client.fd, reinterpret_cast<sockaddr*>(&server), sizeof(server)), 0);

    const auto rows = wazuh::container_baseline::ScanContainerNetwork("abc", {::getpid()}, scope, false);

    EXPECT_TRUE(HasPort(rows, "tcp", listener.port));
    EXPECT_FALSE(HasPort(rows, "tcp", client.port));
    EXPECT_TRUE(std::all_of(rows.begin(), rows.end(), [](const PortBaselineRow& row)
    {
        return row.interface_state == (row.network_transport.rfind("udp", 0) == 0 ? "" : "listening");
    }));
}

TEST(ScanContainerNetwork, PortsAllAddsConnectionsAndUdp)
{
    wazuh::container_baseline::ContainerScope scope;
    scope.net = wazuh::container_baseline::ScopeKind::Container;

    // An explicitly bound UDP socket on a kernel-chosen (ephemeral) port is
    // dropped by the rule and kept with <ports all="yes">.
    BoundSocket ephemeralUdp(SOCK_DGRAM, false);
    ASSERT_GT(ephemeralUdp.port, 0);

    // A loopback connection: its client end is established.
    BoundSocket listener(SOCK_STREAM, true);
    BoundSocket client(SOCK_STREAM, false);
    sockaddr_in server {};
    server.sin_family      = AF_INET;
    server.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    server.sin_port        = htons(static_cast<uint16_t>(listener.port));
    ASSERT_EQ(::connect(client.fd, reinterpret_cast<sockaddr*>(&server), sizeof(server)), 0);

    EXPECT_FALSE(HasPort(wazuh::container_baseline::ScanContainerNetwork("abc", {::getpid()}, scope, false),
                         "udp", ephemeralUdp.port));

    SetReportAllContainerSockets(true);
    const auto all = wazuh::container_baseline::ScanContainerNetwork("abc", {::getpid()}, scope, false);
    SetReportAllContainerSockets(false);

    EXPECT_TRUE(HasPort(all, "udp", ephemeralUdp.port));
    EXPECT_TRUE(std::all_of(all.begin(), all.end(), [](const PortBaselineRow& row)
    {
        return row.network_transport.rfind("udp", 0) != 0 || row.interface_state.empty();
    }));
    EXPECT_TRUE(HasPort(all, "tcp", client.port));
}
