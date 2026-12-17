/*
 * Wazuh remoted module - Fake authd local socket for tests
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifndef _REMOTED_TEST_FAKE_AUTHD_SERVER_HPP
#define _REMOTED_TEST_FAKE_AUTHD_SERVER_HPP

// authd's local socket as AuthdClient sees it: the size-header framing of FakeUdsServer, one request per
// connection, and the connection closed right after each reply (authd's own accept loop does the same; without
// that close AuthdClient waits out its whole response timeout on every success).
//
// The answer is scripted per agent name: a grant (id, key and, optionally, a re-enrollment secret), an error
// code with its text, or no answer at all. Each request is recorded with its `deadline_ms` and the wall clock
// at which it was read; the requests of a name can be held until the test releases them. Every wait has a
// deadline. A payload that is not an `add` request -- the only operation remoted's AuthdClient sends -- is
// recorded too, with the reason, and answered with an error reply instead of a script's answer: the responder
// never throws.

#include "fakeUdsServer.hpp"

#include <json.hpp>

#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <utility>
#include <vector>

namespace remoted::test
{
    /// What the fake authd answers the requests of one agent name with.
    struct AuthdScript
    {
        enum class Kind
        {
            Grant,  ///< {"error":0,"data":{id, name, ip, key[, reenroll_secret]}}: name and ip echo the request.
            Reject, ///< {"error":code,"message":message}: the message as authd sends it.
            Silent, ///< Reads the request and never answers; the connection stays open until the client leaves.
        };

        Kind kind {Kind::Grant};
        std::string id {"100"};
        std::string key {"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"};
        std::optional<std::string> reenrollSecret;
        int code {0};
        std::string message;

        static AuthdScript grant(std::string id, std::string key, std::optional<std::string> reenrollSecret = {})
        {
            AuthdScript script;
            script.id = std::move(id);
            script.key = std::move(key);
            script.reenrollSecret = std::move(reenrollSecret);
            return script;
        }

        static AuthdScript reject(int code, std::string message)
        {
            AuthdScript script;
            script.kind = Kind::Reject;
            script.code = code;
            script.message = std::move(message);
            return script;
        }

        static AuthdScript silent()
        {
            AuthdScript script;
            script.kind = Kind::Silent;
            return script;
        }
    };

    /// One request the fake authd read.
    struct AuthdRequestRecord
    {
        std::size_t arrival {0}; ///< 0-based position among the arrivals.
        std::string raw;         ///< The frame's payload, verbatim.
        std::string function;    ///< `function`; empty when the payload is not a JSON object.
        std::string name;        ///< `arguments.name`; empty when absent.
        nlohmann::json arguments;
        std::optional<std::int64_t> deadlineMs; ///< `arguments.deadline_ms` when present.
        std::int64_t arrivalWallMs {0};         ///< Wall clock when it was read, ms since the Unix epoch.
        /// Why the payload is not an `add` request (a JSON object whose `function` is the string "add" and
        /// whose object `arguments` has string `name` and `ip`); empty when it is. A malformed request is
        /// answered with kMalformedRequestCode whatever the script says, and is never held.
        std::string malformed;
        /// Monotonic clock, taken on the connection's thread once the whole reply was written and the
        /// connection closed. Empty while unanswered (and for ever when the script is Silent).
        std::optional<std::chrono::steady_clock::time_point> replyClosedAt;
    };

    class FakeAuthdServer
    {
    public:
        /// The error code of the reply to a malformed request.
        static constexpr int kMalformedRequestCode {9999};
        /// The only `function` a well-formed request carries: the enrollment AuthdClient sends for /enroll.
        static constexpr const char* kAddFunction {"add"};

        explicit FakeAuthdServer(std::string socketPath)
            : m_server {std::make_unique<FakeUdsServer>(std::move(socketPath),
                                                        [](const std::string&) { return std::string {}; })}
        {
            // Set before any client knows the path, so the first connection already sees them.
            m_server->setCloseAfterReply(true);
            m_server->setReplyOrSilence([this](const std::string& raw) { return respond(raw); });
            m_server->setOnReplyClosed([this] { onReplyClosed(); });
        }

        FakeAuthdServer(const FakeAuthdServer&) = delete;
        FakeAuthdServer& operator=(const FakeAuthdServer&) = delete;

        ~FakeAuthdServer()
        {
            stop();
        }

        /// The answer for the requests whose `arguments.name` is @p name.
        void script(const std::string& name, AuthdScript script)
        {
            std::lock_guard<std::mutex> lock {m_mutex};
            m_scripts[name] = std::move(script);
        }

        /// The answer for every name without a script of its own (a grant by default).
        void setDefaultScript(AuthdScript script)
        {
            std::lock_guard<std::mutex> lock {m_mutex};
            m_defaultScript = std::move(script);
        }

        /// From now on, the requests of @p name are held before they are answered.
        void holdWhere(const std::string& name)
        {
            std::lock_guard<std::mutex> lock {m_mutex};
            m_holdNames.insert(name);
        }

        /// Releases the held requests of @p name (the hold stays in force for later ones).
        void releaseWhere(const std::string& name)
        {
            {
                std::lock_guard<std::mutex> lock {m_mutex};
                for (const auto arrival : m_held)
                {
                    if (m_requests[arrival].name == name)
                    {
                        m_released.insert(arrival);
                    }
                }
            }
            m_cv.notify_all();
        }

        /// Drops every hold and releases every held request.
        void releaseAll()
        {
            {
                std::lock_guard<std::mutex> lock {m_mutex};
                m_holdNames.clear();
                m_released.insert(m_held.begin(), m_held.end());
            }
            m_cv.notify_all();
        }

        /// Waits until at least @p count requests of @p name have arrived.
        bool awaitArrivals(const std::string& name, std::size_t count, std::chrono::milliseconds timeout)
        {
            std::unique_lock<std::mutex> lock {m_mutex};
            return m_cv.wait_for(lock, timeout, [&] { return arrivalsLocked(name) >= count; });
        }

        /// Waits until at least @p count requests of @p name are being held.
        bool awaitHeldCount(const std::string& name, std::size_t count, std::chrono::milliseconds timeout)
        {
            std::unique_lock<std::mutex> lock {m_mutex};
            return m_cv.wait_for(lock,
                                 timeout,
                                 [&]
                                 {
                                     std::size_t held = 0;
                                     for (const auto arrival : m_held)
                                     {
                                         held += m_requests[arrival].name == name ? 1 : 0;
                                     }
                                     return held >= count;
                                 });
        }

        /**
         * @brief The monotonic instant the reply to the first request of @p name was fully written and
         *        its connection closed, waiting at most @p timeout for it. Empty if it did not happen.
         */
        std::optional<std::chrono::steady_clock::time_point> awaitReplyClosed(const std::string& name,
                                                                              std::chrono::milliseconds timeout)
        {
            std::unique_lock<std::mutex> lock {m_mutex};
            std::optional<std::chrono::steady_clock::time_point> closedAt;
            m_cv.wait_for(lock,
                          timeout,
                          [&]
                          {
                              for (const auto& request : m_requests)
                              {
                                  if (request.name == name)
                                  {
                                      closedAt = request.replyClosedAt;
                                      return closedAt.has_value();
                                  }
                              }
                              return false;
                          });
            return closedAt;
        }

        std::vector<AuthdRequestRecord> requests() const
        {
            std::lock_guard<std::mutex> lock {m_mutex};
            return m_requests;
        }

        /// How many of the requests read so far were malformed (see AuthdRequestRecord::malformed).
        std::size_t malformedRequests() const
        {
            std::lock_guard<std::mutex> lock {m_mutex};
            std::size_t count = 0;
            for (const auto& request : m_requests)
            {
                count += request.malformed.empty() ? 0 : 1;
            }
            return count;
        }

        /// Ends every hold for good (teardown); the socket keeps answering.
        void shutdown()
        {
            {
                std::lock_guard<std::mutex> lock {m_mutex};
                m_shutdown = true;
                m_holdNames.clear();
            }
            m_cv.notify_all();
        }

        /// Ends every hold and stops listening: the socket goes away, so a client can no longer connect.
        /// The record stays readable.
        void stop()
        {
            shutdown();
            m_server->stop();
        }

    private:
        /// Longest a request is ever held: a forgotten release fails the test, never hangs it.
        static constexpr std::chrono::milliseconds kMaxHold {30000};

        /// The arrival the connection served on this thread last read (one request per connection).
        static std::optional<std::size_t>& arrivalOnThisThread()
        {
            static thread_local std::optional<std::size_t> arrival;
            return arrival;
        }

        std::size_t arrivalsLocked(const std::string& name) const
        {
            std::size_t count = 0;
            for (const auto& request : m_requests)
            {
                count += request.name == name ? 1 : 0;
            }
            return count;
        }

        std::optional<std::string> respond(const std::string& raw)
        {
            AuthdRequestRecord record;
            record.raw = raw;
            record.arrivalWallMs = std::chrono::duration_cast<std::chrono::milliseconds>(
                                       std::chrono::system_clock::now().time_since_epoch())
                                       .count();
            // Runs on a connection thread with no handler above it: nothing here may throw, so every field
            // is read only after its type was checked, and the record says what was missing.
            const auto parsed = nlohmann::json::parse(raw, nullptr, /*allow_exceptions=*/false);
            std::string ip;
            if (!parsed.is_object())
            {
                record.malformed = "the payload is not a JSON object";
            }
            else
            {
                if (const auto it = parsed.find("function"); it != parsed.end() && it->is_string())
                {
                    record.function = it->get<std::string>();
                    if (record.function != kAddFunction)
                    {
                        record.malformed = "`function` is \"" + record.function + "\", not \"" + kAddFunction + "\"";
                    }
                }
                else
                {
                    record.malformed = "`function` is missing or not a string";
                }
                if (const auto it = parsed.find("arguments"); it != parsed.end() && it->is_object())
                {
                    record.arguments = *it;
                    if (const auto name = it->find("name"); name != it->end() && name->is_string())
                    {
                        record.name = name->get<std::string>();
                    }
                    else if (record.malformed.empty())
                    {
                        record.malformed = "`arguments.name` is missing or not a string";
                    }
                    if (const auto address = it->find("ip"); address != it->end() && address->is_string())
                    {
                        ip = address->get<std::string>();
                    }
                    else if (record.malformed.empty())
                    {
                        record.malformed = "`arguments.ip` is missing or not a string";
                    }
                    if (const auto deadline = it->find("deadline_ms");
                        deadline != it->end() && deadline->is_number_integer())
                    {
                        record.deadlineMs = deadline->get<std::int64_t>();
                    }
                }
                else if (record.malformed.empty())
                {
                    record.malformed = "`arguments` is missing or not an object";
                }
            }

            std::unique_lock<std::mutex> lock {m_mutex};
            record.arrival = m_requests.size();
            const auto arrival = record.arrival;
            m_requests.push_back(record);
            arrivalOnThisThread() = arrival;
            m_cv.notify_all();
            if (!record.malformed.empty())
            {
                lock.unlock();
                return nlohmann::json {{"error", kMalformedRequestCode},
                                       {"message", "ERROR: malformed request: " + record.malformed}}
                    .dump();
            }
            if (!m_shutdown && m_holdNames.count(record.name) == 1)
            {
                m_held.insert(arrival);
                m_cv.notify_all();
                m_cv.wait_for(lock, kMaxHold, [&] { return m_shutdown || m_released.count(arrival) == 1; });
                m_held.erase(arrival);
            }
            const auto scripted = m_scripts.find(record.name);
            const AuthdScript script = scripted != m_scripts.end() ? scripted->second : m_defaultScript;
            lock.unlock();

            switch (script.kind)
            {
                case AuthdScript::Kind::Silent: return std::nullopt;
                case AuthdScript::Kind::Reject:
                    return nlohmann::json {{"error", script.code}, {"message", script.message}}.dump();
                case AuthdScript::Kind::Grant: break;
            }
            nlohmann::json data {{"id", script.id}, {"name", record.name}, {"ip", ip}, {"key", script.key}};
            if (script.reenrollSecret)
            {
                data["reenroll_secret"] = *script.reenrollSecret;
            }
            return nlohmann::json {{"error", 0}, {"data", std::move(data)}}.dump();
        }

        void onReplyClosed()
        {
            const auto closedAt = std::chrono::steady_clock::now();
            const auto arrival = arrivalOnThisThread();
            if (!arrival)
            {
                return;
            }
            {
                std::lock_guard<std::mutex> lock {m_mutex};
                if (*arrival < m_requests.size())
                {
                    m_requests[*arrival].replyClosedAt = closedAt;
                }
            }
            m_cv.notify_all();
        }

        mutable std::mutex m_mutex;
        std::condition_variable m_cv;
        std::map<std::string, AuthdScript> m_scripts;
        AuthdScript m_defaultScript;
        std::set<std::string> m_holdNames;
        std::set<std::size_t> m_held;
        std::set<std::size_t> m_released;
        std::vector<AuthdRequestRecord> m_requests;
        bool m_shutdown {false};
        // Last on purpose: destroyed first, so its connection threads are joined while the state they use is here.
        std::unique_ptr<FakeUdsServer> m_server;
    };
} // namespace remoted::test

#endif // _REMOTED_TEST_FAKE_AUTHD_SERVER_HPP
