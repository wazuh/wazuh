/*
 * Wazuh remoted module (C++ worker bridge)
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifndef _REMOTED_TEST_WIRE_CASES_ENROLL_HPP
#define _REMOTED_TEST_WIRE_CASES_ENROLL_HPP

// The sub-rows of POST /enroll (E1-E9) and GET /cacerts (C1-C4) in the single table of the agent
// listener's wire matrix, with the scripts that run them and the generators of their bytes: the
// enrollment credentials, the zstd frames above the enrollment cap and the CA bundles of /cacerts.
// As in the rest of the table, NO expected outcome lives here: the timed rate-bucket sequences read their
// sub-rows' frozen rows (wireFrozenRows.hpp) only to tell whether a slow sequence is ambiguous, never to
// judge it.
//
// What a sub-row observes besides its responses goes into the observation itself: what authd
// received, in `forwarded` (one entry per request: its function, the agent name and its arguments,
// a non-zero `deadline_ms` reduced to its presence), and the measures of a script that a suite asserts --
// the wall-clock marks of a deadline, the window of a rate bucket, the lengths of a generated frame --
// into SubrowNotes, by sub-row ID. Both are raw records: nothing in this file judges them.

#include "wireCases.hpp"
#include "wireFrozenRows.hpp"

#include "ca_bundle/ca_bundle.hpp"
#include "endpoints/rateLimitGate.hpp"
#include "enrollment/enrollmentConfig.hpp"
#include "enrollment/enrollmentEndpoint.hpp"
#include "gzipTestHelper.hpp"
#include "jwt/base64Url.hpp"
#include "jwt/enrollKeyDerivation.hpp"
#include "jwt/jwtEnrollTokenSigner.hpp"
#include "jwt/testVectors.hpp"
#include "testCertificates.hpp"
#include "zstdTestHelper.hpp"

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <json.hpp>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <random>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

namespace remoted::test::wire
{
    /**
     * @brief What a scripted sub-row measured besides its wire outcome, by sub-row ID and in the order
     *        it was noted: the wall-clock marks of a deadline, the window of a rate bucket, the lengths
     *        of a generated frame, what a service received. Cleared when the sub-row starts; only what a
     *        suite asserts is noted. Never asserted here.
     */
    class SubrowNotes
    {
    public:
        static SubrowNotes& instance()
        {
            static SubrowNotes notes;
            return notes;
        }

        void clear(const std::string& id)
        {
            std::lock_guard<std::mutex> lock {m_mutex};
            m_notes.erase(id);
        }

        /// Sets @p key for @p id (replacing an earlier value of the same key, keeping its position).
        void set(const std::string& id, const std::string& key, const std::string& value)
        {
            std::lock_guard<std::mutex> lock {m_mutex};
            auto& entries = m_notes[id];
            for (auto& entry : entries)
            {
                if (entry.first == key)
                {
                    entry.second = value;
                    return;
                }
            }
            entries.emplace_back(key, value);
        }

        std::vector<std::pair<std::string, std::string>> of(const std::string& id) const
        {
            std::lock_guard<std::mutex> lock {m_mutex};
            const auto it = m_notes.find(id);
            return it == m_notes.end() ? std::vector<std::pair<std::string, std::string>> {} : it->second;
        }

    private:
        mutable std::mutex m_mutex;
        std::map<std::string, std::vector<std::pair<std::string, std::string>>> m_notes;
    };

    /// The value the script noted for @p id under @p key, verbatim; "" when it noted none.
    inline std::string notedText(const std::string& id, const std::string& key)
    {
        for (const auto& [name, value] : SubrowNotes::instance().of(id))
        {
            if (name == key)
            {
                return value;
            }
        }
        return {};
    }

    namespace enrollment
    {
        using namespace cases;

        // --- Configuration --------------------------------------------------------------------------

        /// Everything an /enroll sub-row depends on, fixed explicitly: the harness starts from a zeroed
        /// configuration, never from the production defaults.
        struct EnrollSettings
        {
            bool enabled {true};
            bool usePassword {false};
            int enrollRate {0}; ///< Requests/second of each /enroll bucket; 0 is "no limit".
            int cacertsRate {0};
            long long authMaxBody {static_cast<long long>(5 * MiB)};
            long httpMaxBody {static_cast<long>(6 * MiB)};
            long long maxInFlight {static_cast<long long>(64 * MiB)};
            int readTimeout {10};
            int requestTimeout {10};
            int httpWorkers {4};
            int authdConnectTimeout {2};
            int authdResponseTimeout {5};
            int authdWorkers {2};
            int authdQueue {16};
        };

        inline void applySettings(const EnrollSettings& s, remoted_module_config_t& config)
        {
            config.enrollment_enabled = s.enabled;
            config.enroll_use_password = s.usePassword;
            config.enroll_use_source_ip = false;
            config.enroll_allow_higher_versions = false;
            config.allow_higher_versions = false;
            config.rate_limit_set = 1;
            config.enroll_rate_limit = s.enrollRate;
            config.cacerts_rate_limit = s.cacertsRate;
            config.jwt_max_age = 60;
            config.jwt_clock_skew = 30;
            config.jwt_clock_skew_set = 1;
            config.auth_max_body_size = s.authMaxBody;
            config.http_max_body_size = s.httpMaxBody;
            config.max_inflight_bytes = s.maxInFlight;
            config.http_read_timeout = s.readTimeout;
            config.http_request_timeout = s.requestTimeout;
            config.http_worker_threads = s.httpWorkers;
            config.authd_connect_timeout = s.authdConnectTimeout;
            config.authd_response_timeout = s.authdResponseTimeout;
            config.authd_worker_threads = s.authdWorkers;
            config.authd_max_queue_size = s.authdQueue;
        }

        inline std::function<void(remoted_module_config_t&)> configured(EnrollSettings settings)
        {
            return [settings](remoted_module_config_t& config)
            {
                applySettings(settings, config);
            };
        }

        inline EnrollSettings openMode(int rate = 0)
        {
            EnrollSettings s;
            s.enrollRate = rate;
            return s;
        }

        inline EnrollSettings passwordMode(int rate = 0)
        {
            EnrollSettings s;
            s.usePassword = true;
            s.enrollRate = rate;
            return s;
        }

        // --- Credentials ----------------------------------------------------------------------------

        /// authd.pass of the harness (at least 16 bytes, as authd requires).
        constexpr std::string_view kWirePassword {"wire-enrollment-password-0123456789"};
        /// Another password: a bearer signed with its key is a foreign signature.
        constexpr std::string_view kForeignPassword {"another-enrollment-password-9876543"};

        namespace token_vectors = jwt_profile::v1::test_vectors::enroll_token;

        /// A 16-byte token id whose bytes count up from @p first, as the store and the `kid` spell it.
        inline std::string tokenId(std::uint8_t first)
        {
            std::uint8_t bytes[16];
            for (std::size_t i = 0; i < sizeof(bytes); ++i)
            {
                bytes[i] = static_cast<std::uint8_t>(first + i);
            }
            return jwt_profile::v1::base64UrlEncode(bytes, sizeof(bytes));
        }

        /// The tokens of the store: live (the frozen vector's id), expired, revoked; one id is absent.
        inline std::string liveTokenId()
        {
            return std::string {token_vectors::kIdB64Url};
        }
        inline std::string expiredTokenId()
        {
            return tokenId(0x20);
        }
        inline std::string revokedTokenId()
        {
            return tokenId(0x30);
        }
        inline std::string unknownTokenId()
        {
            return tokenId(0x40);
        }

        /// The enrollment token store the harness's TokenKeySource reads: every token shares the
        /// frozen vector's secret (bytes 0x10..0x1f).
        inline std::string tokenStore()
        {
            const auto entry = [](const std::string& id, long long expires, bool revoked)
            {
                return R"({"id":")" + id + R"(","secret":")" + std::string {token_vectors::kSecretB64Url} +
                       R"(","adr":"siem.example.local","pin":")" + std::string {token_vectors::kPinB64Url} +
                       R"(","ca":null,"created":1700000000,"expires":)" + std::to_string(expires) +
                       R"(,"max_uses":1000,"uses":0,"revoked":)" + (revoked ? "true" : "false") +
                       R"(,"description":null})";
            };
            return R"({"version":1,"tokens":[)" + entry(liveTokenId(), 4102444800LL, false) + "," +
                   entry(expiredTokenId(), 1700000001LL, false) + "," + entry(revokedTokenId(), 4102444800LL, true) +
                   "]}";
        }

        /// authd.pass and the token store, both present.
        inline EnrollmentFiles standardFiles()
        {
            EnrollmentFiles files;
            files.authdPassword = std::string {kWirePassword} + "\n";
            files.tokenStore = tokenStore();
            return files;
        }

        /// The token store alone: no authd.pass on disk.
        inline EnrollmentFiles filesWithoutPassword()
        {
            EnrollmentFiles files;
            files.tokenStore = tokenStore();
            return files;
        }

        enum class Credential
        {
            None,
            Password,        ///< Signed with the key of kWirePassword, issued now.
            ForeignPassword, ///< Signed with the key of kForeignPassword.
            StalePassword,   ///< kWirePassword's key, issued an hour ago.
            Basic,           ///< `Authorization: Basic ...`: not a bearer.
            TokenLive,
            TokenExpired,
            TokenRevoked,
            TokenUnknown,
            Reenroll, ///< The frozen re-enrollment bearer of agent 001 (never verified by remoted).
        };

        inline std::string passwordBearer(std::string_view password, long ageSeconds)
        {
            const auto key = jwt_profile::v1::enroll::deriveEnrollKey(password);
            if (!key)
            {
                throw GenerationError("cannot derive the enrollment key");
            }
            const auto token = jwt_profile::v1::enroll::JwtEnrollTokenSigner::sign(
                *key, std::chrono::system_clock::now() - std::chrono::seconds {ageSeconds});
            if (!token)
            {
                throw GenerationError("cannot sign the enrollment bearer");
            }
            return "Bearer " + *token;
        }

        inline std::string tokenBearer(const std::string& id)
        {
            jwt_profile::v1::SecureBytes secret(jwt_profile::v1::enroll::kTokenSecretBytes);
            for (std::size_t i = 0; i < secret.size(); ++i)
            {
                secret.data()[i] = static_cast<std::uint8_t>(0x10 + i);
            }
            const auto key = jwt_profile::v1::enroll::deriveEnrollTokenKey(secret);
            if (!key)
            {
                throw GenerationError("cannot derive the token key");
            }
            const auto token =
                jwt_profile::v1::enroll::JwtEnrollTokenSigner::signWithKid(*key, std::chrono::system_clock::now(), id);
            if (!token)
            {
                throw GenerationError("cannot sign the token bearer for " + id);
            }
            return "Bearer " + *token;
        }

        /// The Authorization value of @p credential, signed when the request is generated.
        inline std::optional<std::string> authorizationFor(Credential credential)
        {
            switch (credential)
            {
                case Credential::None: return std::nullopt;
                case Credential::Password: return passwordBearer(kWirePassword, 0);
                case Credential::ForeignPassword: return passwordBearer(kForeignPassword, 0);
                case Credential::StalePassword: return passwordBearer(kWirePassword, 3600);
                case Credential::Basic: return std::string {"Basic d2lyZTp3aXJl"};
                case Credential::TokenLive: return tokenBearer(liveTokenId());
                case Credential::TokenExpired: return tokenBearer(expiredTokenId());
                case Credential::TokenRevoked: return tokenBearer(revokedTokenId());
                case Credential::TokenUnknown: return tokenBearer(unknownTokenId());
                case Credential::Reenroll: return "Bearer " + std::string {token_vectors::kAgentKidJwt};
            }
            return std::nullopt;
        }

        // --- Bodies ---------------------------------------------------------------------------------

        /// The agent name a sub-row enrolls: its ID, which only uses the characters a name may carry.
        inline std::string nameOf(const std::string& id)
        {
            return "wire-" + id;
        }

        inline std::string enrollmentJson(const std::string& name, const std::string& version = "5.0.0")
        {
            return R"({"name":")" + name + R"(","version":")" + version + R"("})";
        }

        /// A valid enrollment of exactly @p size bytes: JSON spaces before the closing brace.
        inline std::string paddedEnrollment(const std::string& name, std::size_t size)
        {
            auto json = enrollmentJson(name);
            if (json.size() > size)
            {
                throw GenerationError("an enrollment cannot be that small");
            }
            json.insert(json.size() - 1, size - json.size(), ' ');
            return json;
        }

        /// @p size bytes no compressor can shrink (a fixed seed: the same bytes in every run).
        inline std::string noise(std::size_t size, std::uint32_t seed)
        {
            std::mt19937 generator {seed};
            std::string out(size, '\0');
            for (auto& byte : out)
            {
                byte = static_cast<char>(generator() & 0xFF);
            }
            return out;
        }

        /// A POST /enroll: protocol-version (unless @p version is empty), the credential, @p extra and
        /// the body; an empty body still declares `Content-Length: 0`.
        inline std::string enrollRequest(Credential credential,
                                         const std::string& body,
                                         Headers extra = {},
                                         std::optional<std::string> version = std::string {"1"})
        {
            RequestSpec spec;
            spec.target = "/enroll";
            if (version)
            {
                spec.headers.emplace_back("protocol-version", *version);
            }
            if (const auto authorization = authorizationFor(credential))
            {
                spec.headers.emplace_back("Authorization", *authorization);
            }
            spec.headers.insert(spec.headers.end(), extra.begin(), extra.end());
            spec.body = body;
            if (body.empty())
            {
                spec.contentLength = "0";
            }
            return renderRequest(spec);
        }

        // --- zstd frames ----------------------------------------------------------------------------

        /// The enrollment body cap the expectations pin: 16 KiB, written here as a literal and not taken
        /// from production, so that a different cap in the server reaches the wire and shows there as a
        /// different answer instead of moving the generated sizes with it.
        constexpr std::size_t kEnrollCap {16384};

        /// One zstd frame holding @p content in a single raw (uncompressed) block: single segment, its
        /// content size declared in two bytes, no checksum. Checked by decoding it back.
        inline std::string storedFrame(const std::string& content)
        {
            if (content.size() < 256 || content.size() > 65535 + 256 || content.size() >= (1U << 21))
            {
                throw GenerationError("a stored frame here holds 256..65791 bytes");
            }
            std::string frame("\x28\xb5\x2f\xfd", 4);
            frame.push_back(static_cast<char>(0x60)); // FCS field of 2 bytes, single segment
            const auto fcs = static_cast<std::uint32_t>(content.size() - 256);
            frame.push_back(static_cast<char>(fcs & 0xFF));
            frame.push_back(static_cast<char>((fcs >> 8) & 0xFF));
            const auto header = static_cast<std::uint32_t>(1U | (0U << 1) | (content.size() << 3)); // last, raw
            frame.push_back(static_cast<char>(header & 0xFF));
            frame.push_back(static_cast<char>((header >> 8) & 0xFF));
            frame.push_back(static_cast<char>((header >> 16) & 0xFF));
            frame += content;

            ZSTD_frameHeader parsed {};
            if (ZSTD_getFrameHeader(&parsed, frame.data(), frame.size()) != 0 ||
                parsed.frameContentSize != content.size() || parsed.frameType != ZSTD_frame)
            {
                throw GenerationError("the stored frame's header does not declare its content");
            }
            std::string decoded(content.size() + 1, '\0');
            const auto size = ZSTD_decompress(decoded.data(), decoded.size(), frame.data(), frame.size());
            if (ZSTD_isError(size) || size != content.size() || decoded.compare(0, size, content) != 0)
            {
                throw GenerationError("the stored frame does not decode to its content");
            }
            return frame;
        }

        /// A zstd magic number and @p size bytes of 0x7F: the frame header's reserved bit is set, so the
        /// frame is corrupt before any content size could be read from it.
        inline std::string corruptHeaderFrame(std::size_t size)
        {
            return std::string("\x28\xb5\x2f\xfd", 4) + std::string(size, '\x7f');
        }

        /// A skippable frame (magic 0x184D2A50) with an 8-byte payload.
        inline std::string skippableFrame()
        {
            std::string frame("\x50\x2a\x4d\x18", 4);
            frame += std::string("\x08\x00\x00\x00", 4);
            frame += "wireskip";
            return frame;
        }

        /// The size zstd decodes @p frame to (the frame alone); throws when it does not decode.
        inline std::size_t decodedSize(const std::string& frame, std::size_t capacity)
        {
            std::string decoded(capacity, '\0');
            const auto size = ZSTD_decompress(decoded.data(), decoded.size(), frame.data(), frame.size());
            if (ZSTD_isError(size))
            {
                throw GenerationError(std::string("the frame does not decode: ") + ZSTD_getErrorName(size));
            }
            return size;
        }

        /// The five E3 cells, on the wire over kEnrollCap and under auth_max_body_size: the body and
        /// Content-Encoding of each, with the lengths and content the sub-row pins checked (and noted)
        /// before it is sent.
        struct Cell
        {
            std::string name;
            std::optional<std::string> encoding;
            std::function<std::string(const std::string& id)> body;
        };

        inline void noteLengths(const std::string& id, std::size_t wire, std::optional<std::size_t> decoded)
        {
            SubrowNotes::instance().set(id, "wire_bytes", std::to_string(wire));
            SubrowNotes::instance().set(id, "decoded_bytes", decoded ? std::to_string(*decoded) : std::string("-"));
        }

        inline std::string overCapOnTheWire(const std::string& id, std::string body, std::optional<std::size_t> decoded)
        {
            if (body.size() <= kEnrollCap || body.size() >= 5 * MiB)
            {
                throw GenerationError(id + ": " + std::to_string(body.size()) +
                                      " bytes on the wire, expected over the enrollment cap and under 5 MiB");
            }
            noteLengths(id, body.size(), decoded);
            return body;
        }

        /// The fifth cell: a valid enrollment of kEnrollCap - 1 bytes in one stored frame.
        inline std::string storedEnrollmentFrame(const std::string& id)
        {
            const auto content = paddedEnrollment(nameOf(id), kEnrollCap - 1);
            const auto frame = storedFrame(content);
            if (decodedSize(frame, kEnrollCap * 2) != kEnrollCap - 1)
            {
                throw GenerationError(id + ": the stored frame does not decode to kEnrollCap - 1 bytes");
            }
            const auto parsed = nlohmann::json::parse(content, nullptr, false);
            if (!parsed.is_object() || parsed.value("name", std::string {}) != nameOf(id))
            {
                throw GenerationError(id + ": the stored enrollment does not parse to its name");
            }
            return frame;
        }

        inline const std::vector<Cell>& e3Cells()
        {
            static const std::vector<Cell> cells {
                {"plain",
                 std::nullopt,
                 [](const std::string& id)
                 { return overCapOnTheWire(id, paddedEnrollment(nameOf(id), 20 * KiB), 20 * KiB); }},
                {"gzip",
                 std::string {"gzip"},
                 [](const std::string& id)
                 { return overCapOnTheWire(id, remoted::testutil::gzipCompress(noise(20 * KiB, 31)), std::nullopt); }},
                {"zstd_corrupt",
                 std::string {"zstd"},
                 [](const std::string& id)
                 { return overCapOnTheWire(id, corruptHeaderFrame(20 * KiB), std::nullopt); }},
                {"zstd_over_16k",
                 std::string {"zstd"},
                 [](const std::string& id)
                 {
                     const auto frame = remoted::testutil::zstdCompress(noise(kEnrollCap + 1, 32));
                     const auto decoded = decodedSize(frame, kEnrollCap * 2);
                     if (decoded != kEnrollCap + 1)
                     {
                         throw GenerationError(id + ": the frame does not decode to kEnrollCap + 1 bytes");
                     }
                     return overCapOnTheWire(id, frame, decoded);
                 }},
                {"zstd_stored",
                 std::string {"zstd"},
                 [](const std::string& id) { return overCapOnTheWire(id, storedEnrollmentFrame(id), kEnrollCap - 1); }},
            };
            return cells;
        }

        // --- Running the sub-rows -------------------------------------------------------------------

        /// What a sub-row's request made authd receive, in arrival order, as `forwarded`: the function,
        /// the agent name and the arguments with a non-zero integer `deadline_ms` reduced to its presence
        /// (any other value is kept as it came, so a zero or a malformed deadline stays visible).
        inline std::vector<ForwardedRequest> authdArrivals(AgentListenerHarness& harness, std::size_t before)
        {
            std::vector<ForwardedRequest> out;
            const auto requests = harness.authd().requests();
            for (std::size_t i = before; i < requests.size(); ++i)
            {
                auto arguments = requests[i].arguments;
                if (arguments.is_object() && requests[i].deadlineMs && *requests[i].deadlineMs != 0)
                {
                    arguments["deadline_ms"] = "<present>";
                }
                out.push_back({requests[i].function, requests[i].name, arguments.dump()});
            }
            return out;
        }

        /// Called after each sub-row with its harness and the authd arrivals counted before it ran.
        using Annotate = std::function<void(AgentListenerHarness&, const Subrow&, Observation&, std::size_t)>;

        inline void
        annotateAuthd(AgentListenerHarness& harness, const Subrow&, Observation& observation, std::size_t before)
        {
            observation.forwarded = authdArrivals(harness, before);
        }

        /// A rate bucket drained before the sub-row's request: the requests that drain it, in order,
        /// each on its own connection; when @p lastRefused, the last of them must have been refused
        /// with 429 (the bucket proven empty) for the sub-row to mean anything.
        struct BucketSequence
        {
            std::vector<std::function<std::string()>> drains;
            bool lastRefused {false};
        };

        /// A connection to @p port with its TLS handshake done; null when it did not complete.
        inline std::unique_ptr<WireTlsClient> openConnection(std::uint16_t port)
        {
            auto client = std::make_unique<WireTlsClient>(port);
            return client->connect() ? std::move(client) : nullptr;
        }

        /// Writes @p bytes on @p client (openConnection()'s; null counts as a failed exchange) and reads one
        /// whole response: its status, or -1.
        inline int exchangeStatus(WireTlsClient* client, const std::string& bytes)
        {
            if (client == nullptr || !client->write(bytes))
            {
                return -1;
            }
            const auto outcome = client->readResponse(Millis {5000});
            return outcome.status == ReadStatus::Complete ? outcome.response->status() : -1;
        }

        /// The instant the sub-row's last response was read (or its transport ended).
        inline SteadyClock::time_point lastReadAt(const Observation& observation)
        {
            if (const auto at = observation.at("response.0"))
            {
                return *at;
            }
            if (const auto at = observation.at("transport.end"))
            {
                return *at;
            }
            return SteadyClock::now();
        }

        /// One token's refill in a bucket of 1 request/s: a sequence measured within it cannot have seen a
        /// spent token come back.
        constexpr Millis kTokenRefill {1000};

        inline bool isDrainMark(const std::string& name)
        {
            return name.rfind("drain.", 0) == 0;
        }

        /// What a bucket sequence observed, in order: per observation, each `drain.<n>=<status>` milestone,
        /// then the status line of its first response ("none" without one).
        inline std::vector<std::string> observedSequence(const std::vector<const Observation*>& observations)
        {
            std::vector<std::string> out;
            for (const auto* observation : observations)
            {
                for (const auto& milestone : observation->milestones)
                {
                    if (isDrainMark(milestone.name))
                    {
                        out.push_back(milestone.name);
                    }
                }
                out.push_back(observation->responses.empty() ? std::string {"none"}
                                                             : observation->responses.front().wire.statusLine);
            }
            return out;
        }

        /// The same sequence as the frozen rows of @p ids under @p profile expect it; empty when one of them
        /// has no frozen row (no observed sequence is then the expected one).
        inline std::vector<std::string> frozenSequence(const BackendProfile& profile,
                                                       const std::vector<std::string>& ids)
        {
            std::vector<std::string> out;
            for (const auto& id : ids)
            {
                const auto* row = frozen::rowOf(profile, id);
                if (row == nullptr)
                {
                    return {};
                }
                for (const auto& name : row->milestones)
                {
                    if (isDrainMark(name))
                    {
                        out.push_back(name);
                    }
                }
                out.push_back(row->expect.kind == OutcomeKind::Response && !row->expect.responses.empty()
                                  ? row->expect.responses.front().statusLine
                                  : std::string {"none"});
            }
            return out;
        }

        /**
         * @brief Whether one attempt of a timed bucket sequence is ambiguous: it took longer than one
         *        token's refill, so a token may have come back in between, AND that could have changed what
         *        it shows. A sequence expected to end in the bucket's 429 proves the bucket stayed empty, so
         *        it is accepted whatever it took; one expected to end in any other answer only says the
         *        probe was not rate-limited, which a refilled token would also produce, so it must fit in
         *        the refill. Any sequence within the refill is a wire outcome.
         */
        inline bool ambiguousAttempt(const std::vector<std::string>& observed,
                                     const std::vector<std::string>& expected,
                                     Millis window)
        {
            if (window <= kTokenRefill)
            {
                return false;
            }
            const bool endsRateLimited = !expected.empty() && expected.back().find(" 429 ") != std::string::npos;
            return observed != expected || !endsRateLimited;
        }

        inline std::string inconclusiveWindow(Millis window)
        {
            return "inconclusive: the bucket sequence proves nothing about the bucket, it took " +
                   std::to_string(window.count()) + " ms on both attempts (over the " +
                   std::to_string(kTokenRefill.count()) + " ms refill of one token)";
        }

        /**
         * @brief A sub-row behind a drained rate bucket (1 request/s, burst 2), on a harness of its own:
         *        the drains, then the sub-row. Every connection is opened and every request generated
         *        first; then one window is measured on the monotonic clock, from before the first drain is
         *        written to the read of the sub-row's response. An ambiguous attempt (ambiguousAttempt())
         *        runs the whole sequence once more on a new harness, and is an inconclusive failure the
         *        second time, never a wire outcome.
         */
        inline Observation runBucketRow(const BackendProfile& profile,
                                        const Subrow& row,
                                        const BucketSequence& sequence,
                                        PersistenceMode mode,
                                        const Annotate& annotate)
        {
            const auto expected = frozenSequence(profile, {row.id});
            for (int attempt = 1; attempt <= 2; ++attempt)
            {
                std::string error;
                auto harness = detail::startHarness(profile, detail::configFor(row), error, row.enrollmentFiles);
                if (!harness)
                {
                    return detail::failed(row.id, "harness: " + error);
                }
                const auto guard = harness->releaseOnExit();
                std::vector<std::string> requests;
                try
                {
                    for (const auto& drain : sequence.drains)
                    {
                        requests.push_back(drain());
                    }
                }
                catch (const std::exception& e)
                {
                    return detail::failed(row.id, std::string("generation: ") + e.what());
                }
                std::vector<std::unique_ptr<WireTlsClient>> drains;
                for (std::size_t i = 0; i < requests.size(); ++i)
                {
                    drains.push_back(openConnection(harness->port()));
                }
                auto opened = openSubrow(*harness, row);

                Observation drained;
                const auto started = SteadyClock::now();
                drained.mark("bucket.start");
                int last = 0;
                for (std::size_t i = 0; i < requests.size(); ++i)
                {
                    last = exchangeStatus(drains[i].get(), requests[i]);
                    drained.mark("drain." + std::to_string(i + 1) + "=" + std::to_string(last));
                }
                const auto before = harness->authd().requests().size();
                auto observation = completeSubrow(*harness, row, mode, std::move(opened));
                const auto window = std::chrono::duration_cast<Millis>(lastReadAt(observation) - started);
                observation.milestones.insert(
                    observation.milestones.begin(), drained.milestones.begin(), drained.milestones.end());
                observation.mark("attempts=" + std::to_string(attempt));
                if (ambiguousAttempt(observedSequence({&observation}), expected, window))
                {
                    if (attempt == 1)
                    {
                        continue;
                    }
                    if (observation.failure.empty())
                    {
                        observation.failure = inconclusiveWindow(window);
                    }
                }
                if (sequence.lastRefused && last != 429 && observation.failure.empty())
                {
                    observation.failure =
                        "precondition (the drained bucket refused its last drain): status " + std::to_string(last);
                }
                if (annotate)
                {
                    annotate(*harness, row, observation, before);
                }
                return observation;
            }
            return detail::failed(row.id, "unreachable");
        }

        /**
         * @brief A case's sub-rows in table order: the ones behind a rate bucket each on a harness of its
         *        own (runBucketRow), the rest as runSharingHarness() runs them (consecutive sub-rows with
         *        the same configuration and enrollment files share a harness), each annotated after it
         *        ran. Asserts nothing.
         */
        inline std::vector<Observation> runCase(const BackendProfile& profile,
                                                const WireCase& wireCase,
                                                const ModeOf& modeOf,
                                                const std::map<std::string, BucketSequence>& buckets,
                                                const Annotate& annotate)
        {
            std::vector<Observation> out;
            std::unique_ptr<AgentListenerHarness> harness;
            std::unique_ptr<ReleaseGuard> guard;
            remoted_module_config_t current {};
            EnrollmentFiles currentFiles;
            std::string error;
            for (const auto& row : wireCase.subrows)
            {
                SubrowNotes::instance().clear(row.id);
                if (const auto bucket = buckets.find(row.id); bucket != buckets.end())
                {
                    guard.reset();
                    harness.reset();
                    out.push_back(runBucketRow(profile, row, bucket->second, modeOf(row.id), annotate));
                    continue;
                }
                const auto config = detail::configFor(row);
                if (!harness || row.freshHarness || std::memcmp(&config, &current, sizeof(config)) != 0 ||
                    !detail::sameFiles(row.enrollmentFiles, currentFiles))
                {
                    guard.reset();
                    harness.reset();
                    harness = detail::startHarness(profile, config, error, row.enrollmentFiles);
                    if (harness)
                    {
                        guard = harness->releaseOnExit();
                        current = config;
                        currentFiles = row.enrollmentFiles;
                    }
                }
                if (!harness)
                {
                    out.push_back(detail::failed(row.id, "harness: " + error));
                    continue;
                }
                const auto before = harness->authd().requests().size();
                auto observation = runSubrow(*harness, row, modeOf(row.id));
                if (annotate)
                {
                    annotate(*harness, row, observation, before);
                }
                out.push_back(std::move(observation));
            }
            guard.reset();
            return out;
        }

        inline CaseScript enrollScript(std::map<std::string, BucketSequence> buckets = {})
        {
            return [buckets = std::move(buckets)](
                       const BackendProfile& profile, const WireCase& wireCase, const ModeOf& modeOf)
            {
                return runCase(profile, wireCase, modeOf, buckets, &annotateAuthd);
            };
        }

        // --- Table helpers --------------------------------------------------------------------------

        /// An /enroll sub-row: its request generated when sent, its settings and enrollment files.
        inline Subrow enrollRow(std::string id,
                                std::string input,
                                EnrollSettings settings,
                                std::function<std::string(const std::string& id)> request,
                                EnrollmentFiles files = standardFiles())
        {
            auto r = detail::row(std::move(id), std::move(input), {});
            r.request = [request, id = r.id]
            {
                return one(request(id));
            };
            r.configure = configured(settings);
            r.enrollmentFiles = std::move(files);
            return r;
        }

        /// A valid enrollment of the sub-row's own name with @p credential.
        inline std::function<std::string(const std::string&)> validWith(Credential credential)
        {
            return [credential](const std::string& id)
            {
                return enrollRequest(credential, enrollmentJson(nameOf(id)));
            };
        }

        /// The drains of an /enroll bucket: @p count valid enrollments with @p credential.
        inline std::vector<std::function<std::string()>>
        drainsWith(const std::string& id, Credential credential, std::size_t count)
        {
            std::vector<std::function<std::string()>> drains;
            for (std::size_t i = 1; i <= count; ++i)
            {
                drains.push_back(
                    [id, credential, i]
                    { return enrollRequest(credential, enrollmentJson(nameOf(id) + ".drain" + std::to_string(i))); });
            }
            return drains;
        }

        inline std::string bucketPrecondition()
        {
            return "both /enroll buckets at 1 request/s, burst 2";
        }

        inline void markBucketRow(Subrow& r)
        {
            r.precondition = bucketPrecondition();
            const auto configure = r.configure;
            r.checkPrecondition = [configure](AgentListenerHarness&) -> std::string
            {
                auto config = baseModuleConfig();
                configure(config);
                const auto settings = remoted::endpoints::ratelimit::buildEnrollSettings(config);
                return settings.ratePerSecond == 1.0 && settings.burst == 2.0
                           ? std::string {}
                           : std::string {"the bucket is not 1/s, burst 2"};
            };
        }

        // --- E1 -------------------------------------------------------------------------------------

        inline WireCase e1()
        {
            std::vector<Subrow> rows;
            std::map<std::string, BucketSequence> buckets;

            {
                auto disabled = openMode();
                disabled.enabled = false;
                rows.push_back(enrollRow("E1.disabled",
                                         "enrollment disabled; a valid open enrollment",
                                         disabled,
                                         validWith(Credential::None)));
            }
            rows.push_back(
                enrollRow("E1.version_missing",
                          "no protocol-version",
                          openMode(),
                          [](const std::string& id)
                          { return enrollRequest(Credential::None, enrollmentJson(nameOf(id)), {}, std::nullopt); }));
            rows.push_back(enrollRow(
                "E1.version_2",
                "protocol-version: 2",
                openMode(),
                [](const std::string& id)
                { return enrollRequest(Credential::None, enrollmentJson(nameOf(id)), {}, std::string {"2"}); }));
            rows.push_back(
                enrollRow("E1.body_over_cap",
                          "a body of auth_max_body_size (5 MiB) + 1",
                          openMode(),
                          [](const std::string& id)
                          { return enrollRequest(Credential::None, paddedEnrollment(nameOf(id), 5 * MiB + 1)); }));
            rows.push_back(enrollRow("E1.gzip",
                                     "Content-Encoding: gzip on a valid open enrollment",
                                     openMode(),
                                     [](const std::string& id)
                                     {
                                         return enrollRequest(
                                             Credential::None,
                                             remoted::testutil::gzipCompress(enrollmentJson(nameOf(id))),
                                             {{"Content-Encoding", "gzip"}});
                                     }));
            rows.push_back(enrollRow(
                "E1.zstd_corrupt",
                "a zstd magic number followed by a frame header with its reserved bit set (no "
                "content size can be read from it)",
                openMode(),
                [](const std::string&)
                { return enrollRequest(Credential::None, corruptHeaderFrame(32), {{"Content-Encoding", "zstd"}}); }));
            rows.push_back(enrollRow("E1.zstd_over_16k",
                                     "a zstd frame decoding to the enrollment cap + 1 (16 385 B)",
                                     openMode(),
                                     [](const std::string& id)
                                     {
                                         const auto frame = remoted::testutil::zstdCompress(
                                             paddedEnrollment(nameOf(id), kEnrollCap + 1));
                                         return enrollRequest(Credential::None, frame, {{"Content-Encoding", "zstd"}});
                                     }));
            rows.push_back(enrollRow("E1.body_empty",
                                     "an empty body (Content-Length: 0)",
                                     openMode(),
                                     [](const std::string&)
                                     { return enrollRequest(Credential::None, std::string {}); }));
            rows.push_back(enrollRow("E1.json_unreadable",
                                     "a body that is not JSON",
                                     openMode(),
                                     [](const std::string&)
                                     { return enrollRequest(Credential::None, std::string {"{not json"}); }));
            rows.push_back(
                enrollRow("E1.name_missing",
                          "a JSON object without name",
                          openMode(),
                          [](const std::string&)
                          { return enrollRequest(Credential::None, std::string {R"({"version":"5.0.0"})"}); }));
            rows.push_back(enrollRow("E1.version_too_high",
                                     "agent version 6.0.0 (manager 5.0.0, allow_higher_versions false)",
                                     openMode(),
                                     [](const std::string& id)
                                     { return enrollRequest(Credential::None, enrollmentJson(nameOf(id), "6.0.0")); }));

            rows.push_back(enrollRow("E1.token_unknown",
                                     "password mode; a token bearer whose id is not in the store",
                                     passwordMode(),
                                     validWith(Credential::TokenUnknown)));
            rows.push_back(enrollRow("E1.token_expired",
                                     "password mode; the bearer of an expired token",
                                     passwordMode(),
                                     validWith(Credential::TokenExpired)));
            rows.push_back(enrollRow("E1.token_revoked",
                                     "password mode; the bearer of a revoked token",
                                     passwordMode(),
                                     validWith(Credential::TokenRevoked)));
            rows.push_back(enrollRow("E1.password.no_authorization",
                                     "password mode; no Authorization",
                                     passwordMode(),
                                     validWith(Credential::None)));
            rows.push_back(enrollRow("E1.password.no_bearer",
                                     "password mode; Authorization: Basic",
                                     passwordMode(),
                                     validWith(Credential::Basic)));
            rows.push_back(enrollRow("E1.password.foreign_signature",
                                     "password mode; a bearer signed with another password's key",
                                     passwordMode(),
                                     validWith(Credential::ForeignPassword)));
            rows.push_back(enrollRow("E1.password.stale_token",
                                     "password mode; a bearer issued an hour ago (max age 60 s, skew 30 s)",
                                     passwordMode(),
                                     validWith(Credential::StalePassword)));
            rows.push_back(enrollRow("E1.password.key_unavailable",
                                     "password mode without authd.pass; a valid-looking bearer",
                                     passwordMode(),
                                     validWith(Credential::Password),
                                     filesWithoutPassword()));

            {
                auto r = enrollRow("E1.open.unverified_bucket_exhausted",
                                   "open mode; two open enrollments drain the unverified bucket, then a third",
                                   openMode(1),
                                   validWith(Credential::None));
                markBucketRow(r);
                buckets[r.id] = {drainsWith(r.id, Credential::None, 2), false};
                rows.push_back(std::move(r));
            }
            {
                auto r = enrollRow("E1.verified_bucket_exhausted",
                                   "password mode; two verified enrollments drain the verified bucket, then a third",
                                   passwordMode(1),
                                   validWith(Credential::Password));
                markBucketRow(r);
                buckets[r.id] = {drainsWith(r.id, Credential::Password, 2), false};
                rows.push_back(std::move(r));
            }
            {
                auto r = enrollRow("E1.buckets.unverified_then_verified",
                                   "open mode; the unverified bucket drained and its 429 seen, then a live token "
                                   "(verified) on the same harness",
                                   openMode(1),
                                   validWith(Credential::TokenLive));
                markBucketRow(r);
                buckets[r.id] = {drainsWith(r.id, Credential::None, 3), true};
                rows.push_back(std::move(r));
            }
            {
                auto r = enrollRow("E1.buckets.verified_then_unverified",
                                   "open mode, a new harness; the verified bucket drained with a live token and its "
                                   "429 seen, then an open enrollment (unverified)",
                                   openMode(1),
                                   validWith(Credential::None));
                markBucketRow(r);
                buckets[r.id] = {drainsWith(r.id, Credential::TokenLive, 3), true};
                rows.push_back(std::move(r));
            }
            return {"E1", "AgentWireEnrollTest", "EachRejectionIsByteExact", rows, enrollScript(buckets)};
        }

        // --- E2 -------------------------------------------------------------------------------------

        inline WireCase e2()
        {
            std::vector<Subrow> rows;
            std::map<std::string, BucketSequence> buckets;
            {
                auto disabled = openMode();
                disabled.enabled = false;
                rows.push_back(enrollRow(
                    "E2.disabled_and_version",
                    "enrollment disabled and no protocol-version",
                    disabled,
                    [](const std::string& id)
                    { return enrollRequest(Credential::None, enrollmentJson(nameOf(id)), {}, std::nullopt); }));
            }
            rows.push_back(enrollRow(
                "E2.version_and_size",
                "no protocol-version and a body of auth_max_body_size (5 MiB) + 1",
                openMode(),
                [](const std::string& id)
                {
                    return enrollRequest(Credential::None, paddedEnrollment(nameOf(id), 5 * MiB + 1), {}, std::nullopt);
                }));
            rows.push_back(enrollRow(
                "E2.size_and_credential",
                "password mode; a body of auth_max_body_size (5 MiB) + 1 with a foreign signature",
                passwordMode(),
                [](const std::string& id)
                { return enrollRequest(Credential::ForeignPassword, paddedEnrollment(nameOf(id), 5 * MiB + 1)); }));
            {
                auto r = enrollRow("E2.credential_and_unverified_bucket",
                                   "open mode; the unverified bucket drained, then the bearer of an unknown token",
                                   openMode(1),
                                   validWith(Credential::TokenUnknown));
                markBucketRow(r);
                buckets[r.id] = {drainsWith(r.id, Credential::None, 2), false};
                rows.push_back(std::move(r));
            }
            {
                auto r = enrollRow("E2.unverified_bucket_and_gzip",
                                   "open mode; the unverified bucket drained, then Content-Encoding: gzip",
                                   openMode(1),
                                   [](const std::string& id)
                                   {
                                       return enrollRequest(Credential::None,
                                                            remoted::testutil::gzipCompress(enrollmentJson(nameOf(id))),
                                                            {{"Content-Encoding", "gzip"}});
                                   });
                markBucketRow(r);
                buckets[r.id] = {drainsWith(r.id, Credential::None, 2), false};
                rows.push_back(std::move(r));
            }
            rows.push_back(enrollRow("E2.gzip_and_agent_version",
                                     "Content-Encoding: gzip on a plain body whose agent version is 6.0.0",
                                     openMode(),
                                     [](const std::string& id)
                                     {
                                         return enrollRequest(Credential::None,
                                                              enrollmentJson(nameOf(id), "6.0.0"),
                                                              {{"Content-Encoding", "gzip"}});
                                     }));
            return {
                "E2", "AgentWireEnrollTest", "SimultaneousFailuresFollowTheEnrollOrder", rows, enrollScript(buckets)};
        }

        // --- E3 -------------------------------------------------------------------------------------

        inline WireCase e3()
        {
            std::vector<Subrow> rows;
            std::map<std::string, BucketSequence> buckets;
            for (const auto& cell : e3Cells())
            {
                const auto request = [cell](Credential credential)
                {
                    return [cell, credential](const std::string& id)
                    {
                        Headers extra;
                        if (cell.encoding)
                        {
                            extra.emplace_back("Content-Encoding", *cell.encoding);
                        }
                        return enrollRequest(credential, cell.body(id), extra);
                    };
                };
                rows.push_back(enrollRow("E3." + cell.name + ".accepted",
                                         "password mode, a valid bearer; cell " + cell.name,
                                         passwordMode(),
                                         request(Credential::Password)));
                rows.push_back(enrollRow("E3." + cell.name + ".invalid_credential",
                                         "password mode, a foreign signature; cell " + cell.name,
                                         passwordMode(),
                                         request(Credential::ForeignPassword)));
                auto r = enrollRow("E3." + cell.name + ".bucket_exhausted",
                                   "open mode, the unverified bucket drained; cell " + cell.name,
                                   openMode(1),
                                   request(Credential::None));
                markBucketRow(r);
                buckets[r.id] = {drainsWith(r.id, Credential::None, 2), false};
                rows.push_back(std::move(r));
            }
            rows.push_back(
                enrollRow("E3.window_64k",
                          "password mode, a valid bearer; a small enrollment in a zstd frame declaring a 64 KiB "
                          "window (wire and output under the cap)",
                          passwordMode(),
                          [](const std::string& id)
                          {
                              const auto plain = enrollmentJson(nameOf(id));
                              FrameSpec spec {"enroll.window16",
                                              FrameSpec::Shape::WindowLog16NoSize,
                                              [plain] { return plain; },
                                              64 * KiB,
                                              std::nullopt};
                              const auto frame = makeFrame(spec);
                              const auto check = checkFrame(spec, frame);
                              SubrowNotes::instance().set(id, "declared_window", std::to_string(check.window));
                              if (frame.size() >= kEnrollCap || plain.size() >= kEnrollCap)
                              {
                                  throw GenerationError(id + ": the frame or its output is not under the cap");
                              }
                              noteLengths(id, frame.size(), decodedSize(frame, kEnrollCap));
                              return enrollRequest(Credential::Password, frame, {{"Content-Encoding", "zstd"}});
                          }));
            rows.push_back(
                enrollRow("E3.zstd_stored_skippable",
                          "password mode, a valid bearer; the stored-frame enrollment followed by a skippable "
                          "frame",
                          passwordMode(),
                          [](const std::string& id)
                          {
                              const auto body =
                                  overCapOnTheWire(id, storedEnrollmentFrame(id) + skippableFrame(), kEnrollCap - 1);
                              return enrollRequest(Credential::Password, body, {{"Content-Encoding", "zstd"}});
                          }));
            for (const std::size_t size : {kEnrollCap, kEnrollCap + 1})
            {
                rows.push_back(enrollRow(
                    "E3.boundary.plain_" + std::to_string(size),
                    "password mode, a valid bearer; a valid plain enrollment of " + std::to_string(size) + " bytes",
                    passwordMode(),
                    [size](const std::string& id)
                    {
                        noteLengths(id, size, size);
                        return enrollRequest(Credential::Password, paddedEnrollment(nameOf(id), size));
                    }));
            }
            return {"E3", "AgentWireEnrollTest", "WireCellsAboveTheNewProfileCap", rows, enrollScript(buckets)};
        }

        // --- E4 -------------------------------------------------------------------------------------

        inline WireCase e4()
        {
            auto settings = passwordMode();
            settings.authMaxBody = static_cast<long long>(MiB);
            settings.httpMaxBody = static_cast<long>(2 * MiB);
            std::vector<Subrow> rows;
            for (const auto& [size, sizeName] :
                 std::vector<std::pair<std::size_t, std::string>> {{MiB, "exact"}, {MiB + 1, "over"}})
            {
                for (const auto& [credential, credentialName] : std::vector<std::pair<Credential, std::string>> {
                         {Credential::Password, "accepted"}, {Credential::ForeignPassword, "invalid_credential"}})
                {
                    auto r = enrollRow("E4." + sizeName + "." + credentialName,
                                       "auth_max_body_size 1 MiB, http_max_body_size 2 MiB; a plain body of " +
                                           std::to_string(size) + " bytes, " + credentialName,
                                       settings,
                                       [size = size, credential = credential](const std::string& id)
                                       { return enrollRequest(credential, paddedEnrollment(nameOf(id), size)); });
                    r.precondition = "the enrollment body cap resolves to 1 MiB and the transport cap to 2 MiB";
                    r.checkPrecondition = [configure = r.configure](AgentListenerHarness& harness) -> std::string
                    {
                        auto config = baseModuleConfig();
                        configure(config);
                        return remoted::enrollment::buildEnrollmentConfig(config).maxBodySize == MiB &&
                                       harness.httpConfig().maxBodySize == 2 * MiB
                                   ? ""
                                   : "the enrollment or transport cap is not 1 MiB / 2 MiB";
                    };
                    rows.push_back(std::move(r));
                }
            }
            return {"E4", "AgentWireEnrollTest", "AnAuthBodyCapOtherThanTheDefault", rows, enrollScript()};
        }

        // --- E5 -------------------------------------------------------------------------------------

        constexpr auto kGrantKey = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        constexpr auto kSyntheticReenrollSecret = "5ec7e75ec7e75ec7e75ec7e75ec7e75ec7e75ec7e75ec7e75ec7e75ec7e75ec7";

        inline WireCase e5()
        {
            std::vector<Subrow> rows;
            const std::vector<std::tuple<std::string, EnrollSettings, Credential>> modes {
                {"open", openMode(), Credential::None},
                {"password", passwordMode(), Credential::Password},
                {"token", passwordMode(), Credential::TokenLive}};
            for (const auto& [mode, settings, credential] : modes)
            {
                for (const bool withSecret : {false, true})
                {
                    auto r =
                        enrollRow("E5." + mode + (withSecret ? ".grant_with_secret" : ".grant"),
                                  mode + " credential; authd grants" +
                                      (withSecret ? " with a synthetic reenroll_secret" : " without a reenroll_secret"),
                                  settings,
                                  validWith(credential));
                    r.prepare = [withSecret, name = nameOf(r.id)](AgentListenerHarness& harness)
                    {
                        harness.authd().script(
                            name,
                            AuthdScript::grant("100",
                                               kGrantKey,
                                               withSecret ? std::optional<std::string> {kSyntheticReenrollSecret}
                                                          : std::nullopt));
                    };
                    rows.push_back(std::move(r));
                }
            }
            auto reenroll = enrollRow("E5.reenroll.unknown_agent",
                                      "password mode; the re-enrollment bearer of agent 001; authd answers 9026",
                                      passwordMode(),
                                      validWith(Credential::Reenroll));
            reenroll.prepare = [name = nameOf(reenroll.id)](AgentListenerHarness& harness)
            {
                harness.authd().script(name, AuthdScript::reject(9026, "Agent not found or no re-enrollment secret"));
            };
            rows.push_back(std::move(reenroll));
            return {"E5", "AgentWireEnrollTest", "SuccessIsByteExact", rows, enrollScript()};
        }

        // --- E6, E7, E8: deadlines ------------------------------------------------------------------

        inline std::int64_t wallMs()
        {
            return std::chrono::duration_cast<Millis>(WallClock::now().time_since_epoch()).count();
        }

        inline const AuthdRequestRecord* authdRecordOf(const std::vector<AuthdRequestRecord>& records,
                                                       const std::string& name)
        {
            for (const auto& record : records)
            {
                if (record.name == name)
                {
                    return &record;
                }
            }
            return nullptr;
        }

        /// Notes the deadline authd received for @p id ("absent" when it carried none); the suite bounds it.
        inline void noteDeadline(const std::string& id, std::optional<std::int64_t> deadline)
        {
            SubrowNotes::instance().set(
                id, "deadline_ms", deadline ? std::to_string(*deadline) : std::string("absent"));
        }

        /// E6: the head, a 3 s pause through a window of silence, then the body.
        inline std::vector<Observation>
        e6(const BackendProfile& profile, const WireCase& wireCase, const ModeOf& modeOf)
        {
            const auto& row = wireCase.subrows.front();
            SubrowNotes::instance().clear(row.id);
            std::string error;
            auto harness = detail::startHarness(profile, detail::configFor(row), error, row.enrollmentFiles);
            if (!harness)
            {
                return {detail::failed(row.id, "harness: " + error)};
            }
            const auto guard = harness->releaseOnExit();
            Observation observation;
            observation.id = row.id;
            detail::noteDeadlines(observation, *harness);
            const auto started = SteadyClock::now();
            const auto name = nameOf(row.id);
            const auto body = enrollmentJson(name);
            RequestSpec head;
            head.target = "/enroll";
            head.headers = {{"protocol-version", "1"}};
            head.contentLength = std::to_string(body.size());
            const auto headBytes = renderRequest(head);

            WireTlsClient client {harness->port()};
            observation.mark("before.handshake");
            if (!client.connect())
            {
                observation.failure = "connect: " + client.readSide().describe();
                return {observation};
            }
            observation.milestones.push_back({"tls.handshake", client.handshakeDoneAt()});
            observation.requestBytes = headBytes.size() + body.size();
            if (!client.write(headBytes))
            {
                observation.failure = "the head could not be written";
                detail::finish(observation, client, started);
                return {observation};
            }
            observation.mark("headers.sent");
            if (!detail::expectSilence(observation,
                                       client,
                                       Millis {3000},
                                       "pause.3s",
                                       "bytes arrived or the transport ended during the pause"))
            {
                detail::finish(observation, client, started);
                return {observation};
            }
            const auto a = wallMs();
            const auto sentAt = WallClock::now();
            if (client.write(body))
            {
                observation.mark("body.sent");
            }
            observation.kind = OutcomeKind::Response;
            if (detail::readOne(observation, client, Millis {5000}, sentAt))
            {
                detail::probePersistence(observation, client, modeOf(row.id), row.followUp);
            }
            detail::finish(observation, client, started);
            observation.forwarded = authdArrivals(*harness, 0);
            const auto records = harness->authd().requests();
            const auto* record = authdRecordOf(records, name);
            auto& notes = SubrowNotes::instance();
            notes.set(row.id, "a_wall_ms", std::to_string(a));
            notes.set(row.id, "b_wall_ms", record ? std::to_string(record->arrivalWallMs) : std::string("absent"));
            if (record)
            {
                noteDeadline(row.id, record->deadlineMs);
            }
            return {observation};
        }

        /// E7: the worker of a one-worker pool blocked while a counted enrollment waits for it.
        inline std::vector<Observation>
        e7(const BackendProfile& profile, const WireCase& wireCase, const ModeOf& modeOf)
        {
            const auto& control = wireCase.subrow("E7.control_probe");
            const auto& probe = wireCase.subrow("E7.budget_probe");
            const auto& enroll = wireCase.subrow("E7.enrollment");
            const auto failAll = [&](const std::string& why)
            {
                return std::vector<Observation> {
                    detail::failed(control.id, why), detail::failed(probe.id, why), detail::failed(enroll.id, why)};
            };
            for (int attempt = 1; attempt <= 2; ++attempt)
            {
                for (const auto* row : {&control, &probe, &enroll})
                {
                    SubrowNotes::instance().clear(row->id);
                }
                std::string error;
                auto harness = detail::startHarness(profile, detail::configFor(enroll), error, enroll.enrollmentFiles);
                if (!harness)
                {
                    return failAll("harness: " + error);
                }
                const auto guard = harness->releaseOnExit();

                // The control, with the worker free and before anything else.
                auto controlObservation = runSubrow(*harness, control, modeOf(control.id));
                controlObservation.forwarded = authdArrivals(*harness, 0);
                if (!harness->awaitCountedRequestsInFlight(0, Millis {3000}))
                {
                    return failAll("the budget still counted a request 3 s after the control");
                }

                auto blocker = openAndWrite(*harness, post(kBlockRoute, {}, R"({"ordinal":0})"));
                if (!blocker || !harness->awaitHeld(TestRoute::Block, 1, Millis {5000}))
                {
                    return failAll("the worker was never blocked");
                }

                Observation observation;
                observation.id = enroll.id;
                detail::noteDeadlines(observation, *harness);
                const auto started = SteadyClock::now();
                observation.mark("worker.blocked");
                std::vector<std::string> pieces;
                try
                {
                    pieces = enroll.request();
                }
                catch (const std::exception& e)
                {
                    return failAll(std::string("generation: ") + e.what());
                }
                WireTlsClient client {harness->port()};
                observation.mark("before.handshake");
                if (!client.connect())
                {
                    return failAll("connect: " + client.readSide().describe());
                }
                observation.milestones.push_back({"tls.handshake", client.handshakeDoneAt()});
                const auto sentWall = WallClock::now();
                const auto authdBefore = harness->authd().requests().size();
                detail::sendRequest(observation, client, pieces);
                const auto sentAt = SteadyClock::now();
                if (!harness->awaitCountedRequestsInFlight(1, Millis {5000}))
                {
                    observation.failure = "the enrollment was never counted in flight";
                }
                else
                {
                    observation.mark("enrollment.counted");
                }

                const auto probeBefore = harness->authd().requests().size();
                auto probeObservation = runSubrow(*harness, probe, modeOf(probe.id));
                probeObservation.forwarded = authdArrivals(*harness, probeBefore);
                probeObservation.milestones.insert(
                    probeObservation.milestones.begin(),
                    Milestone {"enrollment.counted", observation.at("enrollment.counted").value_or(sentAt)});

                if (observation.failure.empty())
                {
                    detail::expectSilence(observation,
                                          client,
                                          Millis {1000},
                                          "window.blocked",
                                          "bytes arrived on the enrollment connection while the worker was blocked");
                }
                const auto r = wallMs();
                harness->releaseBlocked();
                const auto released = harness->awaitBlockHandlerEnd(1, Millis {5000});
                if (!released)
                {
                    if (observation.failure.empty())
                    {
                        observation.failure = "the blocked worker never finished its handler";
                    }
                }
                else
                {
                    observation.milestones.push_back({"worker.released", *released});
                    const auto mount = std::chrono::duration_cast<Millis>(*released - sentAt);
                    if (mount > Millis {3000})
                    {
                        if (attempt == 1)
                        {
                            continue;
                        }
                        if (observation.failure.empty())
                        {
                            observation.failure = "inconclusive: the worker was released " +
                                                  std::to_string(mount.count()) +
                                                  " ms after the enrollment was sent, on both attempts (over 3000 ms)";
                        }
                    }
                }
                observation.kind = OutcomeKind::Response;
                if (detail::readOne(observation, client, Millis {6000}, sentWall))
                {
                    detail::probePersistence(observation, client, modeOf(enroll.id), enroll.followUp);
                }
                detail::finish(observation, client, started);
                observation.mark("attempts=" + std::to_string(attempt));
                blocker->readResponse(Millis {5000});

                observation.forwarded = authdArrivals(*harness, authdBefore);
                const auto records = harness->authd().requests();
                const auto* record = authdRecordOf(records, nameOf(enroll.id));
                auto& notes = SubrowNotes::instance();
                notes.set(enroll.id, "r_wall_ms", std::to_string(r));
                notes.set(
                    enroll.id, "b_wall_ms", record ? std::to_string(record->arrivalWallMs) : std::string("absent"));
                if (record)
                {
                    noteDeadline(enroll.id, record->deadlineMs);
                }
                return {controlObservation, probeObservation, observation};
            }
            return failAll("unreachable");
        }

        /// E8: authd's single worker held by the first enrollment while the second waits in its queue.
        inline std::vector<Observation>
        e8(const BackendProfile& profile, const WireCase& wireCase, const ModeOf& modeOf)
        {
            const auto& firstRow = wireCase.subrow("E8.first");
            const auto& secondRow = wireCase.subrow("E8.second");
            const auto failBoth = [&](const std::string& why)
            {
                return std::vector<Observation> {detail::failed(firstRow.id, why), detail::failed(secondRow.id, why)};
            };
            const auto firstName = nameOf(firstRow.id);
            const auto secondName = nameOf(secondRow.id);
            for (int attempt = 1; attempt <= 2; ++attempt)
            {
                SubrowNotes::instance().clear(firstRow.id);
                SubrowNotes::instance().clear(secondRow.id);
                const auto config = detail::configFor(secondRow);
                const auto enrollConfig = remoted::enrollment::buildEnrollmentConfig(config);
                std::string error;
                auto harness = detail::startHarness(profile, config, error, secondRow.enrollmentFiles);
                if (!harness)
                {
                    return failBoth("harness: " + error);
                }
                const auto guard = harness->releaseOnExit();
                if (enrollConfig.authdWorkerThreads != 1 || enrollConfig.authdResponseTimeoutMs != 5000 ||
                    harness->httpConfig().requestTimeoutSec != 4)
                {
                    return failBoth("precondition (" + secondRow.precondition + "): not in force");
                }
                std::vector<std::string> firstPieces;
                std::vector<std::string> secondPieces;
                try
                {
                    firstPieces = firstRow.request();
                    secondPieces = secondRow.request();
                }
                catch (const std::exception& e)
                {
                    return failBoth(std::string("generation: ") + e.what());
                }
                harness->authd().holdWhere(firstName);

                Observation first;
                first.id = firstRow.id;
                Observation second;
                second.id = secondRow.id;
                detail::noteDeadlines(first, *harness);
                detail::noteDeadlines(second, *harness);
                const auto started = SteadyClock::now();
                WireTlsClient firstClient {harness->port()};
                WireTlsClient secondClient {harness->port()};
                if (!firstClient.connect() || !secondClient.connect())
                {
                    return failBoth("connect failed");
                }
                const auto firstSentWall = WallClock::now();
                detail::sendRequest(first, firstClient, firstPieces);
                const auto firstSentAt = SteadyClock::now();
                if (!harness->authd().awaitHeldCount(firstName, 1, Millis {5000}))
                {
                    return failBoth("the first enrollment was never held by authd");
                }
                first.mark("authd.held");

                const auto s = wallMs();
                const auto secondSentWall = WallClock::now();
                detail::sendRequest(second, secondClient, secondPieces);
                if (!harness->awaitAuthdQueueDepth(1, Millis {5000}))
                {
                    second.failure = "the second enrollment never waited in the authd client's queue";
                }
                else
                {
                    second.mark("authd.queue=1");
                    // The window opens on that predicate: authd must receive nothing more during it.
                    if (harness->authd().awaitArrivals(secondName, 1, Millis {1000}))
                    {
                        second.failure = "window.authd_quiet: authd received the second enrollment while its worker "
                                         "was held";
                    }
                    else
                    {
                        second.mark("window.authd_quiet");
                    }
                }
                const auto r = wallMs();
                harness->authd().releaseWhere(firstName);
                const auto delivered = harness->authd().awaitReplyClosed(firstName, Millis {5000});
                if (!delivered)
                {
                    if (second.failure.empty())
                    {
                        second.failure = "authd's reply to the first enrollment was never delivered";
                    }
                }
                else
                {
                    first.milestones.push_back({"authd.reply.closed", *delivered});
                    const auto mount = std::chrono::duration_cast<Millis>(*delivered - firstSentAt);
                    if (mount > Millis {3000})
                    {
                        if (attempt == 1)
                        {
                            continue;
                        }
                        if (second.failure.empty())
                        {
                            second.failure = "inconclusive: authd's reply to the first was delivered " +
                                             std::to_string(mount.count()) +
                                             " ms after it was sent, on both attempts (over 3000 ms)";
                        }
                    }
                }
                first.kind = OutcomeKind::Response;
                if (detail::readOne(first, firstClient, Millis {6000}, firstSentWall))
                {
                    detail::probePersistence(first, firstClient, modeOf(firstRow.id), firstRow.followUp);
                }
                second.kind = OutcomeKind::Response;
                if (detail::readOne(second, secondClient, Millis {6000}, secondSentWall))
                {
                    detail::probePersistence(second, secondClient, modeOf(secondRow.id), secondRow.followUp);
                }
                detail::finish(first, firstClient, started);
                detail::finish(second, secondClient, started);
                first.mark("attempts=" + std::to_string(attempt));
                second.mark("attempts=" + std::to_string(attempt));

                const auto records = harness->authd().requests();
                std::vector<ForwardedRequest> firstArrivals;
                std::vector<ForwardedRequest> secondArrivals;
                for (const auto& arrival : authdArrivals(*harness, 0))
                {
                    (arrival.agentId == firstName ? firstArrivals : secondArrivals).push_back(arrival);
                }
                first.forwarded = firstArrivals;
                second.forwarded = secondArrivals;
                const auto* record = authdRecordOf(records, secondName);
                auto& notes = SubrowNotes::instance();
                notes.set(secondRow.id, "s_wall_ms", std::to_string(s));
                notes.set(secondRow.id, "r_wall_ms", std::to_string(r));
                if (record)
                {
                    noteDeadline(secondRow.id, record->deadlineMs);
                }
                return {first, second};
            }
            return failBoth("unreachable");
        }

        inline std::vector<WireCase> deadlineCases()
        {
            std::vector<WireCase> cases;
            {
                auto settings = openMode();
                settings.readTimeout = 10;
                settings.requestTimeout = 2;
                settings.authdResponseTimeout = 5;
                auto r =
                    enrollRow("E6.slow_upload",
                              "http_read_timeout 10 s, http_request_timeout 2 s; the head, 3 s of silence, then the "
                              "body of a valid open enrollment",
                              settings,
                              validWith(Credential::None));
                r.milestones = {
                    "before.handshake", "tls.handshake", "headers.sent", "pause.3s", "body.sent", "response.0"};
                cases.push_back({"E6", "AgentWireEnrollTest", "ASlowValidUploadStillEnrolls", {r}, &e6});
            }
            {
                auto settings = passwordMode();
                settings.httpWorkers = 1;
                settings.requestTimeout = 4;
                settings.authdResponseTimeout = 5;
                settings.httpMaxBody = static_cast<long>(64 * KiB);
                settings.maxInFlight = static_cast<long long>(68 * KiB);
                auto control =
                    enrollRow("E7.control_probe",
                              "a 64 KiB POST /stateless of agent A, the worker free",
                              settings,
                              [](const std::string&)
                              { return agentRequest(agentA(), "/stateless", statelessBodyOfSize(100, 64 * KiB)); });
                auto probe =
                    enrollRow("E7.budget_probe",
                              "the same probe on another connection while the enrollment is counted and waits "
                              "for the blocked worker",
                              settings,
                              [](const std::string&)
                              { return agentRequest(agentA(), "/stateless", statelessBodyOfSize(101, 64 * KiB)); });
                auto enroll = enrollRow("E7.enrollment",
                                        "password mode, a valid bearer, sent while the only worker is blocked",
                                        settings,
                                        validWith(Credential::Password));
                for (auto* r : {&control, &probe, &enroll})
                {
                    r->precondition = "one HTTP worker, request timeout 4 s, authd response timeout 5 s, budget 68 KiB";
                }
                cases.push_back({"E7",
                                 "AgentWireEnrollTest",
                                 "WaitingForAnHttpWorkerDoesNotConsumeTheAuthdDeadline",
                                 {control, probe, enroll},
                                 &e7});
            }
            {
                auto settings = openMode();
                settings.authdWorkers = 1;
                settings.requestTimeout = 4;
                settings.authdResponseTimeout = 5;
                auto first = enrollRow("E8.first",
                                       "a valid open enrollment, held by the fake authd",
                                       settings,
                                       validWith(Credential::None));
                auto second =
                    enrollRow("E8.second",
                              "a second valid open enrollment, sent while the first holds authd's only worker",
                              settings,
                              validWith(Credential::None));
                for (auto* r : {&first, &second})
                {
                    r->precondition = "authd_worker_threads 1, http_request_timeout 4 s, authd_response_timeout 5 s";
                }
                // What the script marks: both connections are opened before the first request is sent.
                first.milestones = {"request.sent", "authd.held", "authd.reply.closed", "response.0"};
                second.milestones = {"request.sent", "authd.queue=1", "window.authd_quiet", "response.0"};
                cases.push_back(
                    {"E8", "AgentWireEnrollTest", "WaitingForAuthdRunsAgainstTheDeadline", {first, second}, &e8});
            }
            return cases;
        }

        // --- E9 -------------------------------------------------------------------------------------

        constexpr auto kDiscardedText = "Enrollment request discarded: its deadline passed before authd applied it";

        inline WireCase e9()
        {
            std::vector<Subrow> rows;
            auto discarded = enrollRow(
                "E9.discarded_9032", "authd answers 9032 with a fixed text", openMode(), validWith(Credential::None));
            discarded.prepare = [name = nameOf(discarded.id)](AgentListenerHarness& harness)
            {
                harness.authd().script(name, AuthdScript::reject(9032, std::string("ERROR: ") + kDiscardedText));
            };
            rows.push_back(std::move(discarded));

            auto stopped = enrollRow(
                "E9.authd_stopped", "authd stopped (its socket gone)", openMode(), validWith(Credential::None));
            stopped.freshHarness = true;
            stopped.prepare = [](AgentListenerHarness& harness)
            {
                harness.stopService(FakeService::Authd);
            };
            rows.push_back(std::move(stopped));

            auto settings = openMode();
            settings.authdResponseTimeout = 1;
            auto silent = enrollRow("E9.authd_silent",
                                    "authd reads the request and never answers; authd_response_timeout 1 s",
                                    settings,
                                    validWith(Credential::None));
            silent.prepare = [name = nameOf(silent.id)](AgentListenerHarness& harness)
            {
                harness.authd().script(name, AuthdScript::silent());
            };
            rows.push_back(std::move(silent));
            return {"E9", "AgentWireEnrollTest", "AuthdOutcomesOnTheWire", rows, enrollScript()};
        }

        // --- /cacerts fixtures ----------------------------------------------------------------------

        /// One CA file of a /cacerts sub-row: where it is, the canonical bytes GET /cacerts serves for it
        /// (its certificates as PEM, written here with OpenSSL, without the publication block or anything
        /// else the file holds) and what its block says.
        struct CaBundle
        {
            std::string path;
            std::string canonical;
            std::optional<std::int64_t> publication;
            std::size_t certificates {0};
        };

        /// Base of the publications the bundles are stamped with (each bundle its own).
        constexpr std::int64_t kBundlePublicationBase {1791000000};

        /**
         * @brief The CA files of every /cacerts sub-row, built ONCE per process in a directory of their own
         *        (never the shared PKI's CA document): the certificates are generated here, the sized
         *        bundles found by a size search, and each count and size the table pins checked before
         *        anything is sent. When the build fails, `error` says why and every request of a /cacerts
         *        sub-row is a generation failure.
         */
        class CaFixtures
        {
        public:
            static const CaFixtures& instance()
            {
                static const CaFixtures fixtures;
                return fixtures;
            }

            ~CaFixtures()
            {
                if (!m_directory.empty())
                {
                    std::error_code ignored;
                    std::filesystem::remove_all(m_directory, ignored);
                }
            }

            const std::string& error() const
            {
                return m_error;
            }

            /// The bundle @p name; null when it was not built.
            const CaBundle* find(const std::string& name) const
            {
                const auto it = m_bundles.find(name);
                return it == m_bundles.end() ? nullptr : &it->second;
            }

            /// Its path, or a path that does not exist when the bundle was not built.
            std::string pathOf(const std::string& name) const
            {
                const auto* bundle = find(name);
                return bundle ? bundle->path : m_directory + "/missing-" + name;
            }

        private:
            using Certificates = std::vector<ca_bundle::X509Ptr>;

            CaFixtures()
            {
                char pattern[] = "/tmp/rmt_wire_cacerts_XXXXXX";
                const char* created = ::mkdtemp(pattern);
                if (created == nullptr)
                {
                    m_error = "cannot create the CA fixtures directory";
                    return;
                }
                m_directory = created;
                try
                {
                    build();
                }
                catch (const std::exception& e)
                {
                    m_error = e.what();
                }
            }

            static ca_bundle::X509Ptr dup(const X509* certificate)
            {
                ca_bundle::X509Ptr copy {X509_dup(const_cast<X509*>(certificate))};
                if (!copy)
                {
                    throw std::runtime_error("X509_dup failed");
                }
                return copy;
            }

            /// The content digest a publication block carries, computed here with OpenSSL alone: lowercase hex
            /// SHA-256 over the certificates' DER encodings, sorted by those bytes and concatenated.
            static std::string contentDigest(const Certificates& certificates)
            {
                std::vector<std::string> encodings;
                for (const auto& certificate : certificates)
                {
                    unsigned char* raw = nullptr;
                    const int length = i2d_X509(certificate.get(), &raw);
                    const std::unique_ptr<unsigned char, void (*)(unsigned char*)> owned {
                        raw, [](unsigned char* p) { OPENSSL_free(p); }};
                    if (length <= 0 || raw == nullptr)
                    {
                        throw std::runtime_error("i2d_X509 failed");
                    }
                    encodings.emplace_back(reinterpret_cast<const char*>(raw), static_cast<std::size_t>(length));
                }
                std::sort(encodings.begin(), encodings.end());
                std::string content;
                for (const auto& der : encodings)
                {
                    content += der;
                }
                unsigned char digest[EVP_MAX_MD_SIZE];
                unsigned int digestLength = 0;
                if (EVP_Digest(content.data(), content.size(), digest, &digestLength, EVP_sha256(), nullptr) != 1)
                {
                    throw std::runtime_error("EVP_Digest failed");
                }
                static constexpr char kHex[] = "0123456789abcdef";
                std::string hex;
                for (unsigned int i = 0; i < digestLength; ++i)
                {
                    hex.push_back(kHex[digest[i] >> 4]);
                    hex.push_back(kHex[digest[i] & 0x0F]);
                }
                return hex;
            }

            /// @p certificates as PEM, one PEM_write_bio_X509 each, in order: the bytes GET /cacerts must
            /// serve for them, built here with OpenSSL and not with the serializer the server uses.
            static std::string pemOf(const Certificates& certificates)
            {
                std::unique_ptr<BIO, decltype(&BIO_free)> bio {BIO_new(BIO_s_mem()), &BIO_free};
                if (!bio)
                {
                    throw std::runtime_error("BIO_new failed");
                }
                for (const auto& certificate : certificates)
                {
                    if (PEM_write_bio_X509(bio.get(), certificate.get()) != 1)
                    {
                        throw std::runtime_error("PEM_write_bio_X509 failed");
                    }
                }
                char* data = nullptr;
                const long length = BIO_get_mem_data(bio.get(), &data);
                return data != nullptr && length > 0 ? std::string {data, static_cast<std::size_t>(length)}
                                                     : std::string {};
            }

            static std::size_t pemSize(const X509* certificate)
            {
                Certificates one;
                one.push_back(dup(certificate));
                return pemOf(one).size();
            }

            /// A self-signed certificate carrying an nsComment of @p commentLength bytes: its size is
            /// what a bundle needs to reach an exact length.
            ca_bundle::X509Ptr padding(EVP_PKEY* key, std::size_t commentLength, int serial) const
            {
                ca_bundle::X509Ptr certificate {X509_new()};
                if (!certificate)
                {
                    throw std::runtime_error("X509_new failed");
                }
                X509_set_version(certificate.get(), 2);
                ASN1_INTEGER_set(X509_get_serialNumber(certificate.get()), serial);
                X509_gmtime_adj(X509_get_notBefore(certificate.get()), -3600);
                X509_gmtime_adj(X509_get_notAfter(certificate.get()), 86400);
                X509_NAME* name = X509_get_subject_name(certificate.get());
                const std::string cn = "wire-padding-" + std::to_string(serial);
                X509_NAME_add_entry_by_txt(
                    name, "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char*>(cn.c_str()), -1, -1, 0);
                X509_set_issuer_name(certificate.get(), name);
                X509_set_pubkey(certificate.get(), key);
                X509V3_CTX ctx;
                X509V3_set_ctx_nodb(&ctx);
                X509V3_set_ctx(&ctx, certificate.get(), certificate.get(), nullptr, nullptr, 0);
                const std::string comment(commentLength, 'p');
                X509_EXTENSION* extension = X509V3_EXT_conf_nid(nullptr, &ctx, NID_netscape_comment, comment.c_str());
                if (extension == nullptr)
                {
                    throw std::runtime_error("cannot build the padding comment");
                }
                X509_add_ext(certificate.get(), extension, -1);
                X509_EXTENSION_free(extension);
                if (X509_sign(certificate.get(), key, EVP_sha256()) == 0)
                {
                    throw std::runtime_error("cannot sign a padding certificate");
                }
                return certificate;
            }

            /// The leaf's CA followed by padding, serialized to exactly @p target bytes in @p maxCount
            /// certificates or fewer (a size search: two certificates are adjusted until the sum fits).
            Certificates sized(const X509* leafCa, EVP_PKEY* key, std::size_t target, std::size_t maxCount) const
            {
                const auto caSize = pemSize(leafCa);
                const std::size_t probeLength = 1000;
                const auto probeSize = pemSize(padding(key, probeLength, 90).get());
                const auto lengthFor = [&](long long pem) -> std::size_t
                {
                    const long long length =
                        static_cast<long long>(probeLength) +
                        static_cast<long long>((static_cast<double>(pem) - static_cast<double>(probeSize)) / 1.3542);
                    return static_cast<std::size_t>(std::max(16LL, length));
                };
                const std::size_t pads = maxCount - 1;
                if (pads < 2 || target <= caSize)
                {
                    throw std::runtime_error("a sized bundle needs at least two padding certificates");
                }
                // The fixed certificates move too, by up to a PEM line each: with every padding the same
                // length, the sum of the partial last lines -- and so the total's residue -- would barely
                // change from one attempt to the next.
                std::mt19937 jitter {static_cast<std::uint32_t>(target)};
                for (int attempt = 0; attempt < 400; ++attempt)
                {
                    Certificates certificates;
                    certificates.push_back(dup(leafCa));
                    std::size_t total = caSize;
                    const auto share = static_cast<long long>((target - caSize) / pads);
                    for (std::size_t i = 0; i + 2 < pads; ++i)
                    {
                        const auto length =
                            static_cast<long long>(lengthFor(share)) + static_cast<long long>(jitter() % 49);
                        certificates.push_back(
                            padding(key, static_cast<std::size_t>(length), static_cast<int>(10 + i)));
                        total += pemSize(certificates.back().get());
                    }
                    const auto rest = static_cast<long long>(target) - static_cast<long long>(total);
                    // Up to a whole PEM line either way: the line count, not only the base64 length, has to
                    // move for every residue of the total to be reachable.
                    const auto offset = static_cast<long long>(attempt % 121) - 60;
                    auto a = padding(
                        key, static_cast<std::size_t>(static_cast<long long>(lengthFor(rest / 2)) + offset), 20);
                    const auto restB = rest - static_cast<long long>(pemSize(a.get()));
                    for (long long d = -12; d <= 12; ++d)
                    {
                        auto b =
                            padding(key, static_cast<std::size_t>(static_cast<long long>(lengthFor(restB)) + d), 21);
                        if (static_cast<long long>(pemSize(b.get())) == restB)
                        {
                            certificates.push_back(std::move(a));
                            certificates.push_back(std::move(b));
                            if (pemOf(certificates).size() == target)
                            {
                                return certificates;
                            }
                            break;
                        }
                    }
                }
                throw std::runtime_error("no bundle of exactly " + std::to_string(target) + " bytes was found");
            }

            /**
             * @brief Writes the CA file @p name. Canonical: the publication block, when there is one, then
             *        the certificates' PEM. Not canonical (@p asAnOperatorLeftIt): a line of free text
             *        before the certificates and every line ended by CRLF, so a server that served the
             *        file as it is would not serve the canonical bytes.
             */
            void write(const std::string& name,
                       Certificates certificates,
                       std::optional<std::int64_t> publication,
                       bool asAnOperatorLeftIt = false)
            {
                CaBundle bundle;
                bundle.path = m_directory + "/" + name + ".pem";
                bundle.canonical = certificates.empty() ? std::string {} : pemOf(certificates);
                bundle.publication = publication;
                bundle.certificates = certificates.size();
                std::string document;
                if (publication)
                {
                    // The documented publication block, written out literally: eight `##` lines with the
                    // generation and the content digest (shape: src/shared_modules/ca_bundle/src/ca_bundle.cpp,
                    // renderBlock and the field constants above it).
                    document = "##\n"
                               "## Wazuh CA bundle\n"
                               "##\n"
                               "## Publication: " +
                               std::to_string(*publication) +
                               "\n"
                               "## Content-SHA256: " +
                               contentDigest(certificates) +
                               "\n"
                               "## Updated: 2026-12-13T00:00:00Z\n"
                               "## Written by: wire-tests\n"
                               "##\n";
                }
                document += bundle.canonical;
                if (asAnOperatorLeftIt)
                {
                    std::string crlf = "Exported from the operator's CA store\n" + document;
                    for (auto at = crlf.find('\n'); at != std::string::npos; at = crlf.find('\n', at + 2))
                    {
                        crlf.insert(at, 1, '\r');
                    }
                    document = std::move(crlf);
                }
                std::ofstream out {bundle.path, std::ios::binary | std::ios::trunc};
                out << document;
                if (!out)
                {
                    throw std::runtime_error("cannot write " + bundle.path);
                }
                m_bundles[name] = std::move(bundle);
            }

            Certificates copies(const X509* leafCa, const Certificates& rest, bool withLeafCa) const
            {
                Certificates out;
                if (withLeafCa)
                {
                    out.push_back(dup(leafCa));
                }
                for (const auto& certificate : rest)
                {
                    out.push_back(dup(certificate.get()));
                }
                return out;
            }

            void build()
            {
                const auto& pki = sharedWirePki();
                if (!pki.ok)
                {
                    throw std::runtime_error("the shared PKI was not built");
                }
                std::ifstream in {pki.caCertPath, std::ios::binary};
                const std::string caText {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
                std::unique_ptr<BIO, decltype(&BIO_free)> caBio {
                    BIO_new_mem_buf(caText.data(), static_cast<int>(caText.size())), &BIO_free};
                if (!caBio)
                {
                    throw std::runtime_error("BIO_new_mem_buf failed");
                }
                const ca_bundle::X509Ptr leafCa {PEM_read_bio_X509(caBio.get(), nullptr, nullptr, nullptr)};
                const ca_bundle::X509Ptr extra {PEM_read_bio_X509(caBio.get(), nullptr, nullptr, nullptr)};
                ERR_clear_error();
                if (!leafCa || extra)
                {
                    throw std::runtime_error("the shared PKI's CA file does not hold one certificate");
                }
                const auto key = remoted::test::makeTestKey();
                std::int64_t publication = kBundlePublicationBase;

                write("empty", {}, std::nullopt);
                {
                    const auto foreignKey = remoted::test::makeTestKey();
                    Certificates foreign;
                    foreign.push_back(remoted::test::makeCertificate(
                        "wire-foreign-ca", -3600, 86400, foreignKey.get(), foreignKey.get(), nullptr, nullptr, true));
                    write("foreign_ca", std::move(foreign), std::nullopt);
                }
                write("published", copies(leafCa.get(), {}, true), ++publication);
                write("unpublished", copies(leafCa.get(), {}, true), std::nullopt, /*asAnOperatorLeftIt=*/true);

                for (const std::size_t target : {std::size_t {8191}, std::size_t {8192}})
                {
                    auto certificates = sized(leafCa.get(), key.get(), target, ca_bundle::kMaxCertificates);
                    if (certificates.size() > ca_bundle::kMaxCertificates || pemOf(certificates).size() != target)
                    {
                        throw std::runtime_error("the bundle of " + std::to_string(target) + " bytes is not as pinned");
                    }
                    write("bundle_" + std::to_string(target), std::move(certificates), ++publication);
                }

                {
                    Certificates pads;
                    for (int i = 0; i < 15; ++i)
                    {
                        pads.push_back(padding(key.get(), 2830, 100 + i));
                    }
                    auto with = copies(leafCa.get(), pads, true);
                    const auto size = pemOf(with).size();
                    if (with.size() <= ca_bundle::kMaxCertificates || size < 60 * KiB || size > 68 * KiB)
                    {
                        throw std::runtime_error("the 64 KiB bundle is " + std::to_string(size) + " bytes in " +
                                                 std::to_string(with.size()) + " certificates");
                    }
                    write("bundle_64k", std::move(with), ++publication);
                    write("bundle_64k_without_leaf_ca", copies(leafCa.get(), pads, false), std::nullopt);
                }

                for (const std::size_t count : {std::size_t {6}, std::size_t {7}})
                {
                    Certificates compact;
                    compact.push_back(dup(leafCa.get()));
                    for (std::size_t i = 1; i < count; ++i)
                    {
                        const auto cn = "wire-compact-" + std::to_string(i);
                        compact.push_back(remoted::test::makeCertificate(
                            cn.c_str(), -3600, 86400, key.get(), key.get(), nullptr, nullptr, false));
                    }
                    if (compact.size() != count || pemOf(compact).size() > ca_bundle::kMaxSerializedBytes)
                    {
                        throw std::runtime_error("the compact bundle of " + std::to_string(count) +
                                                 " certificates is not as pinned");
                    }
                    write("compact_" + std::to_string(count), std::move(compact), ++publication);
                }
            }

            std::string m_directory;
            std::string m_error;
            std::map<std::string, CaBundle> m_bundles;
        };

        /// GET /cacerts sub-row settings: the CA file, the /cacerts rate (0: no limit), nothing enrolled.
        inline std::function<void(remoted_module_config_t&)> cacertsConfig(std::string bundle, int rate)
        {
            return [bundle = std::move(bundle), rate](remoted_module_config_t& config)
            {
                const auto path = CaFixtures::instance().pathOf(bundle);
                std::snprintf(config.ca_certificate_path, sizeof(config.ca_certificate_path), "%s", path.c_str());
                config.enrollment_enabled = false;
                config.rate_limit_set = 1;
                config.cacerts_rate_limit = rate;
                config.enroll_rate_limit = 0;
                config.http_read_timeout = 10;
                config.http_request_timeout = 10;
                config.http_worker_threads = 4;
            };
        }

        /// The bundle each /cacerts sub-row serves from.
        inline std::map<std::string, std::string>& bundleOfRow()
        {
            static std::map<std::string, std::string> rows;
            return rows;
        }

        inline Subrow cacertsRow(std::string id,
                                 std::string input,
                                 const std::string& bundle,
                                 std::function<std::string()> request,
                                 int rate = 0)
        {
            auto r = detail::row(std::move(id), std::move(input), {});
            r.request = [request]
            {
                if (!CaFixtures::instance().error().empty())
                {
                    throw GenerationError("CA fixtures: " + CaFixtures::instance().error());
                }
                return one(request());
            };
            r.configure = cacertsConfig(bundle, rate);
            bundleOfRow()[r.id] = bundle;
            return r;
        }

        inline CaseScript cacertsScript()
        {
            return [](const BackendProfile& profile, const WireCase& wireCase, const ModeOf& modeOf)
            {
                return runCase(profile, wireCase, modeOf, {}, {});
            };
        }

        /// Where one attempt of C3's burst runs: the instance's port, and how a sub-row's connection is
        /// opened on it (whatever the instance checks first, its request generated, its TLS handshake done).
        struct BurstTarget
        {
            std::uint16_t port {0};
            std::function<detail::OpenedSubrow(const Subrow&)> open;
        };

        /// Starts a fresh instance, runs @p body on it and stops it; returns why the instance did not start
        /// (empty when the body ran).
        using BurstInstance = std::function<std::string(const std::function<void(const BurstTarget&)>& body)>;

        /**
         * @brief C3's burst: the control, a second request on a connection of its own, then the probe. The
         *        three connections are opened first; the window covers the three exchanges only. An ambiguous
         *        attempt (ambiguousAttempt()) runs once more on a new instance, and is inconclusive the second
         *        time. The harness's script and the facade's check both run it, each on its own instances.
         */
        inline std::vector<Observation> c3Burst(const BackendProfile& profile,
                                                const Subrow& control,
                                                const Subrow& probe,
                                                const ModeOf& modeOf,
                                                const BurstInstance& instance)
        {
            const auto expected = frozenSequence(profile, {control.id, probe.id});
            for (int attempt = 1; attempt <= 2; ++attempt)
            {
                SubrowNotes::instance().clear(control.id);
                SubrowNotes::instance().clear(probe.id);
                std::vector<Observation> result;
                Millis window {0};
                const auto error = instance(
                    [&](const BurstTarget& target)
                    {
                        auto first = target.open(control);
                        auto drain = openConnection(target.port);
                        auto last = target.open(probe);
                        const auto started = SteadyClock::now();
                        if (first.ready)
                        {
                            detail::exchange(first, control, modeOf(control.id));
                        }
                        const auto drained = exchangeStatus(drain.get(), get("/cacerts"));
                        if (last.ready)
                        {
                            detail::exchange(last, probe, modeOf(probe.id));
                        }
                        window = std::chrono::duration_cast<Millis>(lastReadAt(last.observation) - started);
                        last.observation.milestones.insert(last.observation.milestones.begin(),
                                                           Milestone {"drain.2=" + std::to_string(drained), started});
                        for (auto* observation : {&first.observation, &last.observation})
                        {
                            observation->mark("attempts=" + std::to_string(attempt));
                        }
                        result.push_back(std::move(first.observation));
                        result.push_back(std::move(last.observation));
                    });
                if (!error.empty() || result.size() != 2)
                {
                    const auto why = error.empty() ? std::string {"the burst did not run"} : error;
                    return {detail::failed(control.id, why), detail::failed(probe.id, why)};
                }
                if (ambiguousAttempt(observedSequence({&result[0], &result[1]}), expected, window))
                {
                    if (attempt == 1)
                    {
                        continue;
                    }
                    for (auto& observation : result)
                    {
                        if (observation.failure.empty())
                        {
                            observation.failure = inconclusiveWindow(window);
                        }
                    }
                }
                return result;
            }
            return {detail::failed(control.id, "unreachable"), detail::failed(probe.id, "unreachable")};
        }

        /// C3 on the harness: c3Burst() on a harness configured by the control's row.
        inline std::vector<Observation>
        c3(const BackendProfile& profile, const WireCase& wireCase, const ModeOf& modeOf)
        {
            const auto& control = wireCase.subrow("C3.control");
            const auto& probe = wireCase.subrow("C3.probe");
            return c3Burst(
                profile,
                control,
                probe,
                modeOf,
                [&profile, &control](const std::function<void(const BurstTarget&)>& body) -> std::string
                {
                    std::string error;
                    auto harness = detail::startHarness(profile, detail::configFor(control), error);
                    if (!harness)
                    {
                        return "harness: " + error;
                    }
                    const auto guard = harness->releaseOnExit();
                    body({harness->port(), [&harness](const Subrow& row) { return openSubrow(*harness, row); }});
                    return {};
                });
        }

        /// C4: the budget held as in T5; a valid POST /stateless (the control), then GET /cacerts.
        inline std::vector<Observation>
        c4(const BackendProfile& profile, const WireCase& wireCase, const ModeOf& modeOf)
        {
            const auto& control = wireCase.subrow("C4.control");
            const auto& probe = wireCase.subrow("C4.probe");
            SubrowNotes::instance().clear(control.id);
            SubrowNotes::instance().clear(probe.id);
            std::string error;
            auto harness = detail::startHarness(profile, detail::configFor(probe), error);
            if (!harness)
            {
                return {detail::failed(control.id, "harness: " + error), detail::failed(probe.id, "harness: " + error)};
            }
            const auto guard = harness->releaseOnExit();
            Observation holdNote;
            const auto holder =
                scripts::holdBudget(*harness, 64 * KiB, holdNote, {{"Authorization", "Inert wire-budget-holder"}});
            std::vector<Observation> out;
            for (const auto* row : {&control, &probe})
            {
                if (!holder)
                {
                    out.push_back(detail::failed(row->id, holdNote.failure));
                    continue;
                }
                auto observation = runSubrow(*harness, *row, modeOf(row->id));
                if (harness->heldCount(TestRoute::Budget) == 1)
                {
                    observation.milestones.insert(
                        observation.milestones.begin(), holdNote.milestones.begin(), holdNote.milestones.end());
                }
                else
                {
                    markHeldAfter(observation, "budget.held", harness->heldCount(TestRoute::Budget));
                }
                out.push_back(std::move(observation));
            }
            return out;
        }

        inline std::vector<WireCase> cacertsCases()
        {
            const std::string suite = "AgentWireCacertsTest";
            std::vector<WireCase> cases;
            const auto plainGet = []
            {
                return get("/cacerts");
            };
            cases.push_back(
                {"C1",
                 suite,
                 "OutcomesAreByteExact",
                 {cacertsRow("C1.empty", "an empty CA file of its own", "empty", plainGet),
                  cacertsRow("C1.foreign_ca", "a CA that does not sign the listener's leaf", "foreign_ca", plainGet),
                  cacertsRow("C1.published", "the leaf's CA with its publication block", "published", plainGet),
                  cacertsRow("C1.trailing_slash",
                             "GET /cacerts/ on the published file",
                             "published",
                             [] { return get("/cacerts/"); }),
                  cacertsRow("C1.get_with_body",
                             "GET /cacerts with a 1 KiB body on the published file",
                             "published",
                             []
                             {
                                 RequestSpec spec;
                                 spec.method = "GET";
                                 spec.target = "/cacerts";
                                 spec.body = std::string(KiB, 'b');
                                 return renderRequest(spec);
                             }),
                  cacertsRow("C1.unpublished", "the leaf's CA without a publication block", "unpublished", plainGet)},
                 cacertsScript()});
            cases.push_back(
                {"C2",
                 suite,
                 "ABundleOverTheAgentLimitIsServedWhole",
                 {cacertsRow("C2.bundle_8191",
                             "the leaf's CA and padding: 8 191 serialized bytes, 6 certificates or fewer, published",
                             "bundle_8191",
                             plainGet),
                  cacertsRow("C2.bundle_8192",
                             "the leaf's CA and padding: 8 192 serialized bytes, 6 certificates or fewer, published",
                             "bundle_8192",
                             plainGet),
                  cacertsRow("C2.bundle_64k",
                             "the leaf's CA and padding: about 64 KiB in more than 6 certificates, published",
                             "bundle_64k",
                             plainGet),
                  cacertsRow("C2.compact_6",
                             "the leaf's CA and 5 compact certificates (8 191 bytes or fewer), published",
                             "compact_6",
                             plainGet),
                  cacertsRow("C2.compact_7",
                             "the leaf's CA and 6 compact certificates (8 191 bytes or fewer), published",
                             "compact_7",
                             plainGet),
                  cacertsRow("C2.bundle_64k_without_leaf_ca",
                             "the 64 KiB padding without the leaf's CA, unpublished",
                             "bundle_64k_without_leaf_ca",
                             plainGet)},
                 cacertsScript()});
            {
                auto control = cacertsRow(
                    "C3.control", "/cacerts at 1 request/s, burst 2: the first of the burst", "published", plainGet, 1);
                auto probe =
                    cacertsRow("C3.probe", "the third request, after the burst was spent", "published", plainGet, 1);
                for (auto* r : {&control, &probe})
                {
                    r->precondition = "the /cacerts bucket at 1 request/s, burst 2";
                    const auto configure = r->configure;
                    r->checkPrecondition = [configure](AgentListenerHarness&) -> std::string
                    {
                        auto config = baseModuleConfig();
                        configure(config);
                        const auto settings = remoted::endpoints::ratelimit::buildCacertsSettings(config);
                        return settings.ratePerSecond == 1.0 && settings.burst == 2.0
                                   ? std::string {}
                                   : std::string {"the bucket is not 1/s, burst 2"};
                    };
                }
                cases.push_back({"C3", suite, "TheRateLimiterAnswers429", {control, probe}, &c3});
            }
            {
                auto control = cacertsRow("C4.control",
                                          "a valid POST /stateless of agent A with 64 KiB held in /test/budget",
                                          "published",
                                          [] { return agentRequest(agentA(), "/stateless", statelessBody(100)); });
                auto probe =
                    cacertsRow("C4.probe", "GET /cacerts with 64 KiB held in /test/budget", "published", plainGet);
                for (auto* r : {&control, &probe})
                {
                    const auto cacerts = r->configure;
                    r->configure = [cacerts](remoted_module_config_t& config)
                    {
                        cacerts(config);
                        scripts::configureBudget(config);
                    };
                    r->precondition = "budget 68 KiB, 64 KiB held in /test/budget";
                }
                cases.push_back({"C4", suite, "IsExemptFromTheBudget", {control, probe}, &c4});
            }
            return cases;
        }
    } // namespace enrollment

    namespace detail
    {
        inline std::vector<WireCase> enrollmentCases()
        {
            std::vector<WireCase> cases {
                enrollment::e1(), enrollment::e2(), enrollment::e3(), enrollment::e4(), enrollment::e5()};
            for (auto& entry : enrollment::deadlineCases())
            {
                cases.push_back(std::move(entry));
            }
            cases.push_back(enrollment::e9());
            for (auto& entry : enrollment::cacertsCases())
            {
                cases.push_back(std::move(entry));
            }
            return cases;
        }
    } // namespace detail

} // namespace remoted::test::wire

#endif // _REMOTED_TEST_WIRE_CASES_ENROLL_HPP
