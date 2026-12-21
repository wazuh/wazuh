/*
 * Wazuh Utils - Singleton template
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms of either the GNU General Public License, version 2, or
 * the GNU Affero General Public License, version 3 or (at your option) any
 * later version, both as published by the Free Software Foundation.
 *
 * SPDX-License-Identifier: GPL-2.0-only OR AGPL-3.0-or-later
 */
#ifndef _SOCKET_WRAPPER_HPP
#define _SOCKET_WRAPPER_HPP

#include "builder.hpp"
#include "osPrimitives.hpp"
#include "packet.hpp"
#include <arpa/inet.h>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <functional>
#include <iomanip>
#include <iostream>
#include <memory>
#include <mutex>
#include <queue>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>

#ifdef INVALID_SOCKET
#undef INVALID_SOCKET
#endif
constexpr auto INVALID_SOCKET {-1};
constexpr auto SOCKET_ERROR {-1};
using PacketFieldType = uint32_t;
using HeaderFieldType = uint32_t;
constexpr auto PACKET_FIELD_SIZE {sizeof(PacketFieldType)};
constexpr auto HEADER_FIELD_SIZE {sizeof(HeaderFieldType)};
constexpr auto BUFFER_MAX_SIZE {8192 * 8};
// Largest packet size a peer may announce in the length prefix. The prefix is untrusted: without this cap a
// local peer forces a multi-GiB allocation, and 0xFFFFFFFF wrapped the "+ 1" of the resize to an empty buffer.
// Every current producer stays far below it (wazuh-db answers are capped at 64 KiB).
constexpr uint32_t RECEIVE_PACKET_MAX_SIZE {16 * 1024 * 1024};
#ifdef CLIENT
constexpr auto RECEIVE_BUFFER_OPTION {SO_RCVBUFFORCE};
constexpr auto SEND_BUFFER_OPTION {SO_SNDBUFFORCE};
#else
constexpr auto RECEIVE_BUFFER_OPTION {SO_RCVBUF};
constexpr auto SEND_BUFFER_OPTION {SO_SNDBUF};
#endif

enum class SocketType
{
    UNIX,
    TCP
};

// Union for unix and tcp sockets.
struct SocketAddress
{
    SocketType type;
    sockaddr* addr;
    size_t addrSize;
};

template<typename T>
class SockAddress : public Utils::Builder<T>
{
protected:
    SocketAddress m_addr {};

public:
    SockAddress() = default;
    // LCOV_EXCL_START
    virtual ~SockAddress() = default;
    // LCOV_EXCL_STOP
    SocketAddress& data()
    {
        return m_addr;
    }
};

class UnixAddress final : public SockAddress<UnixAddress>
{
private:
    sockaddr_un m_unixAddr {};

public:
    UnixAddress()
    {
        m_unixAddr.sun_family = AF_UNIX;
        m_addr.addr = reinterpret_cast<sockaddr*>(&m_unixAddr);
        m_addr.addrSize = sizeof(m_unixAddr);
    }
    UnixAddress& address(const std::string& path)
    {
        m_unixAddr.sun_family = AF_UNIX;
        if (path.size() >= sizeof(m_unixAddr.sun_path))
        {
            throw std::runtime_error {"Error setting socket path (too long)"};
        }

        std::copy(path.begin(), path.end(), m_unixAddr.sun_path);
        m_unixAddr.sun_path[path.size()] = '\0';

        return *this;
    }
};

class TcpAddress final : public SockAddress<TcpAddress>
{
private:
    sockaddr_in m_tcpAddr {};

public:
    TcpAddress()
    {
        m_tcpAddr.sin_family = AF_INET;
        m_addr.addr = reinterpret_cast<sockaddr*>(&m_tcpAddr);
        m_addr.addrSize = sizeof(m_tcpAddr);
    }
    TcpAddress& address(const std::string& ip)
    {
        inet_pton(AF_INET, ip.data(), &m_tcpAddr.sin_addr);
        return *this;
    }

    TcpAddress& port(const uint16_t port)
    {
        m_tcpAddr.sin_port = htons(port);
        return *this;
    }
};

/**
 * @brief This class is used for the following format:
 *          - 4 bytes: packet size. Mandatory size of the whole packet (body, optional header and header size)
 *          - 4 bytes: header size. Mandatory size of the optional header. It can be 0.
 *          - N bytes: header. Optional header.
 *          - M bytes: body. Mandatory data to send.
 */
class AppendHeaderProtocol final
{
public:
    /**
     * @brief Create the buffer to send according to this protocol.
     *
     * @param buffer        Output buffer to write.
     * @param bufferSize    Size of the output buffer.
     * @param dataBody      Data to send.
     * @param sizeBody      Size of the data to send.
     * @param dataHeader    Optional header to send.
     * @param sizeHeader    Size of the optional header.
     */
    void static buildBuffer(std::vector<char>& buffer,
                            uint32_t& bufferSize,
                            const char* dataBody,
                            uint32_t sizeBody,
                            const char* dataHeader = nullptr,
                            uint32_t sizeHeader = 0)
    {

        if (sizeof(Header) + sizeHeader + sizeBody > BUFFER_MAX_SIZE)
        {
            buffer.resize(sizeof(Header) + sizeHeader + sizeBody + 1);
        }

        // Write packet and header size to the buffer.
        auto* pHeader = reinterpret_cast<struct Header*>(buffer.data());
        pHeader->packetSize = sizeBody + sizeof(Header::headerSize) + sizeHeader;
        pHeader->headerSize = sizeHeader;

        if (sizeHeader > 0)
        {
            std::copy(dataHeader, dataHeader + sizeHeader, std::begin(buffer) + sizeof(Header));
        }

        std::copy(dataBody, dataBody + sizeBody, std::begin(buffer) + sizeof(Header) + sizeHeader);

        bufferSize = sizeof(Header) + sizeHeader + sizeBody;
    }

    /**
     * @brief Get the size of the header according to this protocol.
     *
     * @param buffer Buffer to obtain the header size from.
     * @return auto Header size.
     */
    auto static getHeaderSize(const std::vector<char>& buffer)
    {
        return *reinterpret_cast<const uint32_t*>(buffer.data());
    }

    /**
     * @brief Get the data offset according to this protocol.
     *
     * @param headerSize The size of the header.
     * @return auto Data offset.
     */
    auto static getDataOffset(uint32_t headerSize)
    {
        return sizeof(Header::packetSize) + headerSize;
    }

    /**
     * @brief Get the header offset according to this protocol.
     *
     * @return auto Header offset.
     */
    auto static getHeaderOffset()
    {
        return sizeof(Header::packetSize);
    }

    /**
     * @brief Structure used to write the header and packet size to the buffer.
     *
     */
    struct __attribute__((__packed__)) Header
    {
        PacketFieldType packetSize;
        HeaderFieldType headerSize;
    };
};

/**
 * @brief This class is used for the following format:
 *          - 4 bytes: header size. Mandatory size of the data to send.
 *          - M bytes: body. Mandatory data to send.
 */
class SizeHeaderProtocol final
{
public:
    /**
     * @brief Create the buffer to send according to this protocol.
     *
     * @param buffer        Output buffer to write.
     * @param bufferSize    Size of the output buffer.
     * @param dataBody      Data to send.
     * @param sizeBody      Size of the data to send.
     * @param dataHeader    Optional header to send.
     * @param sizeHeader    Size of the optional header.
     */
    void static buildBuffer(std::vector<char>& buffer,
                            uint32_t& bufferSize,
                            const char* dataBody,
                            uint32_t sizeBody,
                            [[maybe_unused]] const char* dataHeader = nullptr,
                            [[maybe_unused]] uint32_t sizeHeader = 0)
    {
        if (sizeof(Header) + sizeBody > BUFFER_MAX_SIZE)
        {
            buffer.resize(sizeof(Header) + sizeBody + 1);
        }

        // Write packet size to the buffer.
        auto* pHeader = reinterpret_cast<struct Header*>(buffer.data());
        pHeader->packetSize = sizeBody;

        std::copy(dataBody, dataBody + sizeBody, std::begin(buffer) + sizeof(Header));

        bufferSize = sizeof(Header) + sizeBody;
    }

    /**
     * @brief Get the size of the header according to this protocol.
     *
     * @param buffer Buffer to obtain the header size from.
     * @return auto Header size.
     */
    auto static getHeaderSize([[maybe_unused]] const std::vector<char>& buffer)
    {
        return 0;
    }

    /**
     * @brief Get the data offset according to this protocol.
     *
     * @param headerSize The size of the header.
     * @return auto Data offset.
     */
    auto static getDataOffset([[maybe_unused]] uint32_t headerSize)
    {
        return 0;
    }

    /**
     * @brief Get the header offset according to this protocol.
     *
     * @return auto Header offset.
     */
    auto static getHeaderOffset()
    {
        return 0;
    }

    /**
     * @brief Structure used to write the packet size to the buffer.
     *
     */
    struct __attribute__((__packed__)) Header
    {
        PacketFieldType packetSize;
    };
};

/**
 * @brief This class is used for the following format:
 *          - M bytes: body. Mandatory data to send.
 */
class NoHeaderProtocol final
{
public:
    /**
     * @brief Create the buffer to send according to this protocol.
     *
     * @param buffer        Output buffer to write.
     * @param bufferSize    Size of the output buffer.
     * @param dataBody      Data to send.
     * @param sizeBody      Size of the data to send.
     * @param dataHeader    Optional header to send.
     * @param sizeHeader    Size of the optional header.
     */
    void static buildBuffer(std::vector<char>& buffer,
                            uint32_t& bufferSize,
                            const char* dataBody,
                            uint32_t sizeBody,
                            [[maybe_unused]] const char* dataHeader = nullptr,
                            [[maybe_unused]] uint32_t sizeHeader = 0)
    {
        if (sizeBody > BUFFER_MAX_SIZE)
        {
            buffer.resize(sizeBody + 1);
        }

        std::copy(dataBody, dataBody + sizeBody, std::begin(buffer));

        bufferSize = sizeBody;
    }

    /**
     * @brief Get the size of the header according to this protocol.
     *
     * @param buffer Buffer to obtain the header size from.
     * @return auto Header size.
     */
    auto static getHeaderSize([[maybe_unused]] const std::vector<char>& buffer)
    {
        return 0;
    }

    /**
     * @brief Get the data offset according to this protocol.
     *
     * @param headerSize The size of the header.
     * @return auto Data offset.
     */
    auto static getDataOffset([[maybe_unused]] uint32_t headerSize)
    {
        return 0;
    }

    /**
     * @brief Get the header offset according to this protocol.
     *
     * @return auto Header offset.
     */
    auto static getHeaderOffset()
    {
        return 0;
    }
};

enum class SocketStatus
{
    HEADER,
    BODY
};

enum SocketError
{
    ERROR_SUCCESS = 0,
    ERROR_BUFFER_SOCKET_FULL = -1,
    ERROR_INVALID_SOCKET = -2,
    ERROR_SENDING_DATA = -3,
    ERROR_NEED_MORE_DATA = -4,
    ERROR_SHUTDOWN_SOCKET = -5,
    ERROR_READ_ONLY_HEADER = -6,
};

template<typename T, class TCommunicationProtocol = AppendHeaderProtocol>
class Socket final : public T
{
private:
    int m_sock;
    SocketStatus m_status;
    uint32_t m_readPosition;
    uint32_t m_readSize;
    uint32_t m_totalReadSize;
    std::vector<char> m_recvDataBuffer {};
    std::vector<char> m_sendDataBuffer {};
    std::queue<Packet> m_unsentPacketList {};
    std::mutex m_mutex;

    void shrinkRecvBuffer()
    {
        m_recvDataBuffer.resize(BUFFER_MAX_SIZE);
        m_recvDataBuffer.shrink_to_fit();
    }

    // Drop a malformed packet: the next read starts at a new length prefix, with the default buffer.
    void resetReadState()
    {
        m_readPosition = 0;
        m_readSize = PACKET_FIELD_SIZE;
        m_totalReadSize = 0;
        m_status = SocketStatus::HEADER;
        if (m_recvDataBuffer.size() > BUFFER_MAX_SIZE)
        {
            shrinkRecvBuffer();
        }
    }

    // Binds inside a private directory, sets the mode through a pinned descriptor and moves the socket into place.
    void bindUnix(const sockaddr_un& addr)
    {
        const std::string path {addr.sun_path};
        const auto slash {path.rfind('/')};
        std::string tmpDir {(slash == std::string::npos ? std::string {} : path.substr(0, slash + 1)) + ".wXXXXXX"};

        if (::mkdtemp(tmpDir.data()) == nullptr)
        {
            const auto savedErrno {errno};
            closeSocket();
            throw std::runtime_error {"Failed to create bind directory " + std::string(std::strerror(savedErrno))};
        }

        const auto dirFd {::open(tmpDir.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)};
        struct stat dirStat {};
        bool success {false};

        if (dirFd >= 0 && ::fstat(dirFd, &dirStat) == 0)
        {
            if (!S_ISDIR(dirStat.st_mode) || dirStat.st_uid != ::geteuid() ||
                (dirStat.st_mode & (S_IRWXG | S_IRWXO)) != 0)
            {
                errno = EPERM;
            }
            else
            {
                // There is no bindat(): bind through the descriptor so a renamed directory cannot redirect it.
                sockaddr_un tmpAddr {};
                tmpAddr.sun_family = AF_UNIX;
                std::snprintf(tmpAddr.sun_path, sizeof(tmpAddr.sun_path), "/proc/self/fd/%d/s", dirFd);
                // mkdtemp() applies the umask, which is per process: another thread may have narrowed it meanwhile.
                success = ::fchmod(dirFd, S_IRWXU) == 0 &&
                          T::bind(m_sock, reinterpret_cast<const sockaddr*>(&tmpAddr), sizeof(tmpAddr)) == 0 &&
                          ::fchmodat(dirFd, "s", 0660, 0) == 0 && ::renameat(dirFd, "s", AT_FDCWD, path.c_str()) == 0;
            }
        }

        const auto savedErrno {errno};
        if (dirFd >= 0)
        {
            if (!success)
            {
                ::unlinkat(dirFd, "s", 0);
            }
            ::close(dirFd);
        }
        ::rmdir(tmpDir.c_str());

        if (!success)
        {
            closeSocket();
            throw std::runtime_error {"Failed to bind socket " + std::string(std::strerror(savedErrno))};
        }
    }

public:
    explicit Socket(const int sock = INVALID_SOCKET)
        : m_sock {sock}
        , m_status {SocketStatus::HEADER}
        , m_readPosition {0}
        , m_readSize {PACKET_FIELD_SIZE}
        , m_totalReadSize {0}
        , m_recvDataBuffer {}
        , m_sendDataBuffer {}
        , m_unsentPacketList {}
    {
        m_recvDataBuffer.resize(BUFFER_MAX_SIZE);
        m_sendDataBuffer.resize(BUFFER_MAX_SIZE);
    }

    virtual ~Socket()
    {
        closeSocket();
    }

    int& fileDescriptor()
    {
        return m_sock;
    }

    size_t recvBufferSize()
    {
        return m_recvDataBuffer.size();
    }

    size_t sendBufferSize()
    {
        return m_sendDataBuffer.size();
    }

    bool hasUnsentMessages()
    {
        std::lock_guard<std::mutex> lock {m_mutex};
        return !m_unsentPacketList.empty();
    }

    void connect(const SocketAddress& connInfo, int type = (SOCK_STREAM | SOCK_NONBLOCK))
    {
        // Close socket if it was already initialized.
        if (m_sock != INVALID_SOCKET)
        {
            T::close(m_sock);
        }

        // Drop any partially read frame from the previous connection.
        resetReadState();

        // Create socket.
        m_sock = T::socket(connInfo.type == SocketType::UNIX ? AF_UNIX : AF_INET, type, 0);
        if (m_sock != INVALID_SOCKET)
        {
            if (T::connect(m_sock, connInfo.addr, connInfo.addrSize) < 0)
            {
                // Check if connection have some error.
                if (errno != EINPROGRESS && errno != EAGAIN)
                {
                    throw std::system_error(errno, std::generic_category(), "Error connecting to socket");
                }
            }

            constexpr uint32_t UI_OPT {BUFFER_MAX_SIZE};
            if (T::setsockopt(m_sock, SOL_SOCKET, RECEIVE_BUFFER_OPTION, (const char*)&UI_OPT, sizeof(UI_OPT)) < 0)
            {
                // TODO: Handle error
            }

            if (T::setsockopt(m_sock, SOL_SOCKET, SEND_BUFFER_OPTION, (const char*)&UI_OPT, sizeof(UI_OPT)) < 0)
            {
                // TODO: Handle error
            }
        }
        else
        {
            throw std::runtime_error {"Error creating socket."};
        }
    }

    void read(const std::function<void(const int, const char*, uint32_t, const char*, uint32_t)>& callback)
    {
        uint32_t* uip;
        ssize_t ret;
        bool dataToRead = true;

        const auto deliverPacket = [&]()
        {
            auto headerDataSize = TCommunicationProtocol::getHeaderSize(m_recvDataBuffer);
            auto dataOffset = TCommunicationProtocol::getDataOffset(headerDataSize);
            auto headerOffset = TCommunicationProtocol::getHeaderOffset();

            // The inner header size is untrusted too: it must fit inside the packet just read.
            if (static_cast<uint64_t>(dataOffset) > m_totalReadSize)
            {
                resetReadState();
                throw std::runtime_error {"Invalid header size."};
            }

            m_readPosition = 0;
            m_readSize = PACKET_FIELD_SIZE;
            m_status = SocketStatus::HEADER;

            callback(m_sock,
                     m_recvDataBuffer.data() + dataOffset,
                     m_totalReadSize - dataOffset,
                     m_recvDataBuffer.data() + headerOffset,
                     headerDataSize);

            if (m_totalReadSize > BUFFER_MAX_SIZE)
            {
                shrinkRecvBuffer();
            }
        };

        if (m_sock != INVALID_SOCKET)
        {
            while (dataToRead)
            {
                // First read the header.
                if (SocketStatus::HEADER == m_status)
                {
                    ret = T::recv(m_sock, (char*)(m_recvDataBuffer.data() + m_readPosition), m_readSize, 0);

                    if (ret == SOCKET_ERROR)
                    {
                        if (errno == EAGAIN || errno == EWOULDBLOCK)
                        {
                            // No more data to read.
                            dataToRead = false;
                        }
                        else
                        {
                            // Error reading from socket.
                            throw std::runtime_error {"Error reading from socket."};
                        }
                    }
                    else if (ret == 0)
                    {
                        // Remote shutdown / disconnect.
                        throw std::runtime_error {"Remote shutdown / disconnect."};
                    }
                    else
                    {
                        // Check if we have read the entire header.
                        if (ret != m_readSize)
                        {
                            // In this case we need to read more data, when the next read is called.
                            m_readPosition += ret;
                            m_readSize -= ret;
                        }
                        else
                        {
                            uip = (uint32_t*)m_recvDataBuffer.data();
                            m_totalReadSize = *uip;

                            if (m_totalReadSize > RECEIVE_PACKET_MAX_SIZE)
                            {
                                resetReadState();
                                throw std::runtime_error {"Invalid packet size."};
                            }

                            if (m_totalReadSize > BUFFER_MAX_SIZE)
                            {
                                m_recvDataBuffer.resize(static_cast<size_t>(m_totalReadSize) + 1);
                            }

                            if (m_totalReadSize == 0)
                            {
                                // An empty packet has no body to wait for: recv() of zero bytes would never
                                // complete it, leaving the peer without an answer. Deliver it now.
                                deliverPacket();
                            }
                            else
                            {
                                // We have read the entire header, now we need to read the body.
                                m_readPosition = 0;
                                m_readSize = m_totalReadSize;
                                m_status = SocketStatus::BODY;
                            }
                        }
                    }
                }

                if (SocketStatus::BODY == m_status)
                {
                    ret = T::recv(m_sock, (char*)(m_recvDataBuffer.data() + m_readPosition), m_readSize, 0);

                    if (ret == SOCKET_ERROR)
                    {
                        if (errno == EAGAIN || errno == EWOULDBLOCK)
                        {
                            // No more data to read.
                            dataToRead = false;
                        }
                        else
                        {
                            // Error reading from socket.
                            throw std::runtime_error {"Error reading from socket."};
                        }
                    }
                    else if (ret == 0)
                    {
                        // Remote shutdown / disconnect.
                        throw std::runtime_error {"Remote shutdown / disconnect."};
                    }
                    else
                    {
                        if (m_readSize != ret)
                        {
                            m_readSize -= ret;
                            m_readPosition += ret;
                        }
                        else
                        {
                            deliverPacket();
                        }
                    }
                }
            }
        }
        else
        {
            throw std::runtime_error {"Invalid socket"};
        }
    }

    int accept()
    {
        sockaddr addr {};
        socklen_t socketLength = sizeof(addr);

        auto sock = T::accept(m_sock, (struct sockaddr*)&addr, &socketLength);
        if (sock == INVALID_SOCKET)
        {
            throw std::runtime_error {"Failed to accept socket" + std::string(std::strerror(errno))};
        }

        const uint32_t uiOpt {BUFFER_MAX_SIZE};

        if (T::setsockopt(sock, SOL_SOCKET, RECEIVE_BUFFER_OPTION, (const char*)&uiOpt, sizeof(uiOpt)) < 0)
        {
            // TODO: Handle error
        }

        if (T::setsockopt(sock, SOL_SOCKET, SEND_BUFFER_OPTION, (const char*)&uiOpt, sizeof(uiOpt)) < 0)
        {
            // TODO: Handle error
        }

        // Set socket to non-blocking.
        int flags = T::fcntl(sock, F_GETFL, 0);
        if (flags == -1)
        {
            throw std::runtime_error {"Failed to get socket flags"};
        }

        flags |= O_NONBLOCK;
        if (T::fcntl(sock, F_SETFL, flags) == -1)
        {
            throw std::runtime_error {"Failed to set socket flags"};
        }

        return sock;
    }

    void sendUnsentMessages()
    {
        std::lock_guard<std::mutex> lock {m_mutex};
        while (!m_unsentPacketList.empty())
        {
            auto& packet = m_unsentPacketList.front();
            auto ret =
                T::send(m_sock, packet.m_data.get() + packet.m_offset, packet.m_size - packet.m_offset, MSG_NOSIGNAL);
            if (ret <= 0)
            {
                if (errno == EAGAIN || errno == EWOULDBLOCK)
                {
                    throw std::runtime_error {"Waiting for socket to be ready"};
                }
                else
                {
                    throw std::system_error {errno, std::system_category(), "Error sending data to socket"};
                }
            }
            else
            {
                if (ret != static_cast<ssize_t>(packet.m_size - packet.m_offset))
                {
                    // In this case we need to send the rest of the data, when the next send is called.
                    packet.m_offset += ret;
                }
                else
                {
                    // We have sent the entire packet, remove it from the queue.
                    m_unsentPacketList.pop();
                }
            }
        }
    }

    void send(const char* dataBody, uint32_t sizeBody, const char* dataHeader = nullptr, uint32_t sizeHeader = 0)
    {
        uint32_t bufferSize {0};
        ssize_t amountSent {0};
        std::lock_guard<std::mutex> lock {m_mutex};

        TCommunicationProtocol::buildBuffer(m_sendDataBuffer, bufferSize, dataBody, sizeBody, dataHeader, sizeHeader);

        // If there is data in the unsent queue, add it to the queue.
        if (!m_unsentPacketList.empty())
        {
            m_unsentPacketList.emplace(m_sendDataBuffer.data(), bufferSize);
        }
        else
        {
            // Send the data.
            while (bufferSize != amountSent)
            {
                const auto ret =
                    T::send(m_sock, m_sendDataBuffer.data() + amountSent, bufferSize - amountSent, MSG_NOSIGNAL);

                if (ret <= 0)
                {
                    m_unsentPacketList.emplace(m_sendDataBuffer.data() + amountSent, bufferSize - amountSent);
                    throw std::runtime_error {"Error sending data to socket: " + std::string(std::strerror(errno))};
                }
                else
                {
                    amountSent += ret;
                }
            }
        }
    }

    void listen(const SocketAddress& connectInfo)
    {
        if (m_sock != INVALID_SOCKET)
        {
            throw std::runtime_error {"Socket already initialized"};
        }

        const auto connectType = connectInfo.type == SocketType::UNIX ? AF_UNIX : AF_INET;
        m_sock = T::socket(connectType, SOCK_STREAM | SOCK_NONBLOCK, 0);

        if (m_sock != INVALID_SOCKET)
        {
            int reuse = 1;
            if (T::setsockopt(m_sock, SOL_SOCKET, SO_REUSEADDR, (const char*)&reuse, sizeof(reuse)) < 0)
            {
                closeSocket();
                throw std::runtime_error {"Failed to set socket options"};
            }

            if (connectInfo.type == SocketType::UNIX)
            {
                // If the parent directory not exists. Create it.
                auto sunAddr = reinterpret_cast<const sockaddr_un*>(connectInfo.addr);

                std::filesystem::path path {sunAddr->sun_path};
                // if not exists create it.
                if (!std::filesystem::exists(path.parent_path()))
                {
                    std::filesystem::create_directories(path.parent_path());
                }
            }

            if (connectInfo.type == SocketType::UNIX)
            {
                bindUnix(*reinterpret_cast<const sockaddr_un*>(connectInfo.addr));
            }
            else if (T::bind(m_sock, connectInfo.addr, connectInfo.addrSize) != 0)
            {
                closeSocket();
                throw std::runtime_error {"Failed to bind socket " + std::string(std::strerror(errno))};
            }

            if (T::listen(m_sock, SOMAXCONN) != 0)
            {
                closeSocket();
                throw std::runtime_error {"Failed to listen socket " + std::string(std::strerror(errno))};
            }

            const uint32_t uiOpt {BUFFER_MAX_SIZE};
            if (T::setsockopt(m_sock, SOL_SOCKET, RECEIVE_BUFFER_OPTION, (const char*)&uiOpt, sizeof(uiOpt)) < 0)
            {
                // TODO: Handle error
            }

            if (T::setsockopt(m_sock, SOL_SOCKET, SEND_BUFFER_OPTION, (const char*)&uiOpt, sizeof(uiOpt)) < 0)
            {
                // TODO: Handle error
            }
        }
        else
        {
            throw std::runtime_error {"Failed to create socket"};
        }
    }

    void closeSocket() noexcept
    {
        if (m_sock != INVALID_SOCKET)
        {
            if (-1 == T::shutdown(m_sock, SHUT_WR))
            {
                std::cerr << "Shutdown error: " << errno << std::endl;
            }
            T::close(m_sock);
            m_sock = INVALID_SOCKET;
        }
    }
};

#endif // _SOCKET_WRAPPER_HPP
