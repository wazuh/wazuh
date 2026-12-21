#pragma once

#include "query_types.hpp"

#include "json.hpp"

#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <variant>

namespace wazuh::container_instances::wire
{

    /// Version 2 renames the resolve key: `cgroup_id` becomes `key_kind` +
    /// `key`, because on a legacy cgroup hierarchy the number is a MOUNT
    /// NAMESPACE inode and a field called `cgroup_id` carrying one is exactly
    /// the silent lie this work exists to remove.
    inline constexpr int PROTOCOL_VERSION = 2;

    /// The oldest version still answered. The two sides cannot be upgraded
    /// atomically — modulesd and syscheckd are separate processes restarted by
    /// separate units — so for one release the server speaks both and answers
    /// each caller in the version it asked in. Raise this to 2 once no shipped
    /// consumer sends 1, and the alias below goes with it.
    inline constexpr int PROTOCOL_VERSION_MIN = 1;

    [[nodiscard]] inline std::string verdictReasonToString(VerdictReason reason)
    {
        switch (reason)
        {
            case VerdictReason::hostProcess: return "host_process";
            case VerdictReason::hostNamespace: return "host_namespace";
            case VerdictReason::cgroupnsHost: return "cgroupns_host";
            case VerdictReason::kata: return "kata";
        }
        return "host_process";
    }

    [[nodiscard]] inline std::string errorCodeToString(QueryResponse::ErrorCode code)
    {
        switch (code)
        {
            case QueryResponse::ErrorCode::badRequest: return "bad_request";
            case QueryResponse::ErrorCode::unsupportedVersion: return "unsupported_version";
            case QueryResponse::ErrorCode::internal: return "internal";
            case QueryResponse::ErrorCode::keyKindMismatch: return "key_kind_mismatch";
        }
        return "internal";
    }

    namespace detail
    {

        /// `version` is the one the CALLER asked in, so an error envelope is
        /// readable by the client that caused it. It defaults to the oldest
        /// version for the two cases where the request never got far enough to
        /// say: malformed JSON, and a version this build does not speak.
        [[nodiscard]] inline QueryResponse
        makeError(QueryResponse::ErrorCode code, std::string message, int version = PROTOCOL_VERSION_MIN)
        {
            QueryResponse response;
            response.status = QueryResponse::Status::error;
            response.version = version;
            response.errorCode = code;
            response.errorMessage = std::move(message);
            return response;
        }

        /// cgroup_id travels as a decimal string: st_ino is 64-bit and cJSON-based
        /// consumers parse JSON numbers as double (silent corruption above 2^53).
        /// Every 64-bit value on this protocol travels as a decimal STRING,
        /// because cJSON — which some clients use — parses JSON numbers as
        /// doubles and silently rounds above 2^53. Applies to cgroup inodes and
        /// to the journal's epoch and sequence alike.
        [[nodiscard]] inline std::optional<std::uint64_t> parseDecimalU64(const nlohmann::json& value)
        {
            if (!value.is_string())
            {
                return std::nullopt;
            }
            const auto& text = value.get_ref<const std::string&>();
            if (text.empty() || text.find_first_not_of("0123456789") != std::string::npos)
            {
                return std::nullopt;
            }
            try
            {
                return std::stoull(text);
            }
            catch (const std::exception&)
            {
                return std::nullopt;
            }
        }

    } // namespace detail

    /// One request line -> domain request, or an error response ready to send.
    /// Never throws: garbage in, error envelope out.
    [[nodiscard]] inline std::variant<QueryRequest, QueryResponse> parseRequest(std::string_view line)
    {
        const auto parsed = nlohmann::json::parse(line, nullptr, false);
        if (parsed.is_discarded() || !parsed.is_object())
        {
            return detail::makeError(QueryResponse::ErrorCode::badRequest, "malformed JSON");
        }

        if (!parsed.contains("version") || !parsed["version"].is_number_integer())
        {
            return detail::makeError(QueryResponse::ErrorCode::unsupportedVersion,
                                     "missing or unsupported protocol version");
        }

        // A RANGE, where this was strict equality. Equality meant the two sides
        // had to move in one step, which they cannot: a consumer may be
        // restarted minutes after the module, and in between every query it
        // makes is refused.
        const auto version = parsed["version"].get<int>();
        if (version < PROTOCOL_VERSION_MIN || version > PROTOCOL_VERSION)
        {
            return detail::makeError(QueryResponse::ErrorCode::unsupportedVersion,
                                     "missing or unsupported protocol version");
        }

        QueryRequest request;
        request.version = version;

        if (parsed.contains("op") && !parsed["op"].is_string())
        {
            return detail::makeError(QueryResponse::ErrorCode::badRequest, "unknown op", version);
        }
        const auto op = parsed.value("op", "");
        if (op == "status")
        {
            request.op = QueryRequest::Op::status;
            return request;
        }
        if (op == "list")
        {
            request.op = QueryRequest::Op::list;

            // Additive, and silently ignored by a server that predates it —
            // which is the whole reason the delta rides `list` rather than
            // arriving as a new op. An old server answers with the full set and
            // no epoch, and the client takes that as "deltas unavailable here"
            // without an error path on either side.
            //
            // Both halves must be present and well-formed to count: a cursor
            // with one half missing is a client bug, and serving it as "read
            // from the start" would quietly hand back a full set forever.
            if (parsed.contains("since_epoch") && parsed.contains("since_seq"))
            {
                const auto epoch = detail::parseDecimalU64(parsed["since_epoch"]);
                const auto seq = detail::parseDecimalU64(parsed["since_seq"]);

                if (!epoch || !seq)
                {
                    return detail::makeError(QueryResponse::ErrorCode::badRequest,
                                             "since_epoch and since_seq must be decimal strings",
                                             version);
                }
                request.since = LifecycleCursor {*epoch, *seq};
            }

            return request;
        }
        if (op != "resolve")
        {
            return detail::makeError(QueryResponse::ErrorCode::badRequest, "unknown op", version);
        }

        request.op = QueryRequest::Op::resolve;

        /* The key, in either spelling.
         *
         * v2 states which space the number is drawn from; v1 had no way to say
         * so because there was only ever one. The alias is not merely tolerated
         * — it is how a not-yet-upgraded consumer keeps working for one
         * release. It means `cgroup`, which is what v1 always meant, and the
         * store refuses it on a host keyed by anything else rather than
         * matching an unrelated number that happens to be in range.
         */
        if (parsed.contains("key"))
        {
            const auto key = detail::parseDecimalU64(parsed["key"]);
            if (!key)
            {
                return detail::makeError(QueryResponse::ErrorCode::badRequest, "key must be a decimal string", version);
            }
            request.hostKey = *key;

            if (!parsed.contains("key_kind") || !parsed["key_kind"].is_string() ||
                !keyKindFromName(parsed["key_kind"].get<std::string>(), request.keyKind))
            {
                // Never defaulted. A missing or unknown kind would be guessed
                // as `cgroup`, and on a legacy host that guess silently asks in
                // the wrong space — the exact confusion `key_kind` was added to
                // end.
                return detail::makeError(QueryResponse::ErrorCode::badRequest,
                                         "key requires a known key_kind (\"cgroup\" or \"mnt_ns\")",
                                         version);
            }
        }
        else if (parsed.contains("cgroup_id"))
        {
            const auto hostKey = detail::parseDecimalU64(parsed["cgroup_id"]);
            if (!hostKey)
            {
                return detail::makeError(
                    QueryResponse::ErrorCode::badRequest, "cgroup_id must be a decimal string", version);
            }
            request.hostKey = *hostKey;
            request.keyKind = KeyKind::cgroupInode;
        }
        else
        {
            return detail::makeError(QueryResponse::ErrorCode::badRequest, "key missing", version);
        }

        if (parsed.contains("container_id") && parsed["container_id"].is_string())
        {
            request.containerId = parsed["container_id"].get<std::string>();
        }
        if (parsed.contains("pod_uid") && parsed["pod_uid"].is_string())
        {
            request.podUid = parsed["pod_uid"].get<std::string>();
        }
        if (parsed.contains("container_name") && parsed["container_name"].is_string())
        {
            request.containerName = parsed["container_name"].get<std::string>();
        }

        return request;
    }

    /// Docker records omit the Kubernetes-only keys entirely (absent, not null).
    ///
    /// `admitted` is the synchronization decision for this reply, or null when
    /// the caller has none to give. Null OMITS the `synced` key rather than
    /// defaulting it, for the same reason `cgroup_id` is omitted below: a
    /// consumer that reads a key it was handed treats it as an answer, and the
    /// only honest thing to say on a reply that never consulted the decision is
    /// nothing. Only `list` replies carry it — every consumer takes admission
    /// from the list, and a `resolve` exists to attribute one event to one
    /// container, which is a question about identity rather than reporting.
    [[nodiscard]] inline nlohmann::json recordToJson(const ContainerRecord& record,
                                                     KeyKind keyKind,
                                                     const std::set<std::string>* admitted = nullptr)
    {
        nlohmann::json data;
        data["runtime"] = (record.runtime == ContainerRuntime::kubernetes) ? "kubernetes" : "docker";
        data["container_id"] = record.containerId;
        data["container_name"] = record.containerName;
        data["image"] = record.image;
        data["image_digest"] = record.imageDigest;
        data["restart_count"] = record.restartCount;

        // Additive, and omitted when the runtime did not report them rather
        // than sent empty: an absent key is how every optional field on this
        // protocol already reads, and a consumer that knows neither is
        // unaffected either way.
        if (!record.startedAt.empty())
        {
            data["started_at"] = record.startedAt;
        }
        if (record.pid != 0)
        {
            data["pid"] = record.pid;
        }
        data["node_name"] = record.nodeName;
        data["labels"] = record.labels;
        data["key"] = std::to_string(record.hostKey);

        /* `cgroup_id` is emitted ONLY when it is one.
         *
         * The obvious back-compat move is to keep writing it unconditionally,
         * and on a legacy host that writes a mount-namespace inode under a key
         * named `cgroup_id`. A v1 consumer would take it at face value, hand it
         * to the kernel allowlist, and monitor nothing — with every log line
         * reporting success. Omitting it instead makes such a consumer read 0,
         * which it already understands as "not resolved yet". */
        if (keyKind == KeyKind::cgroupInode)
        {
            data["cgroup_id"] = std::to_string(record.hostKey);
        }

        /* The container's other cgroups, under the same guard and for the same
         * reason as `cgroup_id`: on a legacy host these are not cgroup ids and
         * a consumer handing them to the kernel allowlist would admit unrelated
         * inodes. Omitted entirely when empty, which is the ordinary case, so
         * the common reply does not grow.
         *
         * Additive: a client that does not know the key reads the reply exactly
         * as before. */
        if (keyKind == KeyKind::cgroupInode && !record.extraHostKeys.empty())
        {
            auto extraKeys = nlohmann::json::array();

            for (const auto key : record.extraHostKeys)
            {
                extraKeys.push_back(std::to_string(key));
            }

            data["extra_cgroup_ids"] = std::move(extraKeys);
        }

        if (admitted != nullptr)
        {
            data["synced"] = admitted->count(record.containerId) != 0;
        }

        if (record.runtime == ContainerRuntime::kubernetes)
        {
            data["pod_uid"] = record.podUid;
            data["pod_name"] = record.podName;
            data["namespace"] = record.podNamespace;
            data["annotations"] = record.annotations;
            auto owners = nlohmann::json::array();
            for (const auto& owner : record.ownerRefs)
            {
                owners.push_back({{"kind", owner.kind}, {"name", owner.name}, {"uid", owner.uid}});
            }
            data["owner_refs"] = std::move(owners);
        }

        auto network = nlohmann::json::array();
        for (const auto& iface : record.network)
        {
            network.push_back({{"name", iface.name}, {"ip", iface.ip}});
        }
        data["network"] = std::move(network);

        auto mounts = nlohmann::json::array();
        for (const auto& mount : record.ociMounts)
        {
            mounts.push_back({{"source", mount.source}, {"destination", mount.destination}, {"ro", mount.readOnly}});
        }
        data["oci_mounts"] = std::move(mounts);

        return data;
    }

    /// Names rather than a bitmask integer, because a consumer that meets a
    /// class it does not know must be able to see that it did. An unrecognised
    /// NAME is visibly unrecognised; an unrecognised BIT in an integer silently
    /// reads as zero, and a consumer would skip the re-scan it owed.
    [[nodiscard]] inline nlohmann::json changeMaskToNames(unsigned int mask)
    {
        auto names = nlohmann::json::array();

        if ((mask & LIFECYCLE_IDENTITY) != 0)
            names.push_back("identity");
        if ((mask & LIFECYCLE_IMAGE) != 0)
            names.push_back("image");
        if ((mask & LIFECYCLE_MOUNTS) != 0)
            names.push_back("mounts");
        if ((mask & LIFECYCLE_NETWORK) != 0)
            names.push_back("network");
        if ((mask & LIFECYCLE_METADATA) != 0)
            names.push_back("metadata");
        if ((mask & LIFECYCLE_KEYS) != 0)
            names.push_back("keys");
        if ((mask & LIFECYCLE_RESOURCES) != 0)
            names.push_back("resources");

        return names;
    }

    [[nodiscard]] inline const char* lifecycleKindToString(LifecycleKind kind)
    {
        switch (kind)
        {
            case LifecycleKind::added: return "added";
            case LifecycleKind::changed: return "changed";
            case LifecycleKind::removed: return "removed";
        }
        return "changed";
    }

    /// Adds the delta keys to a `list` reply. Everything here is additive: a
    /// client that does not know these keys reads the reply exactly as before.
    inline void serialiseDelta(const LifecycleDelta& delta,
                               nlohmann::json& body,
                               KeyKind keyKind,
                               const std::set<std::string>* admitted = nullptr)
    {
        // The cursor to come back with. Decimal strings for the 2^53 reason
        // above; its presence is also how a client detects that this server
        // supports deltas at all.
        body["epoch"] = std::to_string(delta.cursor.epoch);
        body["seq"] = std::to_string(delta.cursor.seq);

        if (delta.resyncRequired)
        {
            // The full set already rode along in `containers`. Saying so
            // explicitly rather than letting the client infer it from an empty
            // event list, which is also what "nothing changed" looks like.
            body["resync_required"] = true;
            return;
        }

        auto events = nlohmann::json::array();

        for (const auto& event : delta.events)
        {
            nlohmann::json entry;
            entry["seq"] = std::to_string(event.seq);
            entry["kind"] = lifecycleKindToString(event.kind);
            entry["container_id"] = event.containerId;
            // Carried on every kind, removals included: a consumer cannot act
            // on a removal it cannot map back to the key it filed the
            // container under.
            entry["key"] = std::to_string(event.hostKey);
            if (keyKind == KeyKind::cgroupInode)
            {
                entry["cgroup_id"] = std::to_string(event.hostKey);
            }

            if (event.kind == LifecycleKind::changed)
            {
                entry["changed"] = changeMaskToNames(event.changed);
            }
            if (event.record)
            {
                entry["data"] = recordToJson(*event.record, keyKind, admitted);
            }

            events.push_back(std::move(entry));
        }

        body["events"] = std::move(events);
    }

    [[nodiscard]] inline std::string serializeResponse(const QueryResponse& response)
    {
        nlohmann::json body;
        // The version the CALLER asked in, not this build's newest.
        body["version"] = response.version;

        switch (response.status)
        {
            case QueryResponse::Status::resolved:
                body["status"] = "resolved";
                body["data"] =
                    response.record ? recordToJson(*response.record, response.keyKind) : nlohmann::json::object();
                break;
            case QueryResponse::Status::pending:
                body["status"] = "pending";
                body["retry_after_ms"] = response.retryAfterMs;
                break;
            case QueryResponse::Status::notContainer:
                body["status"] = "not_container";
                body["reason"] = verdictReasonToString(response.reason.value_or(VerdictReason::hostProcess));
                break;
            case QueryResponse::Status::ok:
            {
                body["status"] = "ok";
                nlohmann::json data;
                if (response.stats)
                {
                    data["records"] = response.stats->resolved;
                    data["pending"] = response.stats->pending;
                    data["verdicts"] = response.stats->verdicts;
                }
                data["connector"] = response.connectorName;

                // How a consumer learns which key to send, instead of probing
                // the host itself and risking a different answer.
                data["key_kind"] = keyKindName(response.keyKind);
                body["data"] = std::move(data);

                // Unconditional for a `list` reply, empty array included. A
                // client cannot distinguish "no containers" from "no connector"
                // on a key that is absent, so omitting it made every
                // container-free host look like a dead connector: both consumers
                // then suppressed their stale-row sweep (correctly, given what
                // they were told) and logged a fault that was not occurring.
                // C28. Not emitted for a `status` reply, which shares this
                // branch but says nothing about the container set.
                // Null while the store has no verdict, which omits `synced`
                // from every record and the whole set below. A reply that says
                // nothing about admission is the one a connector older than the
                // decision sends, and every consumer already keeps reporting on
                // it; an empty set would instead read as "refuse everything".
                const std::set<std::string>* admittedOrNone = response.admissionKnown ? &response.admitted : nullptr;

                // The difference between "this connector never decides" and
                // "this connector has not decided YET", which omission alone
                // cannot express.
                //
                // Both look identical on the wire -- no `admitted` key, no
                // per-record `synced` -- and a consumer must treat them
                // oppositely. Against a connector too old to decide, reporting
                // everything is right and permanent. Against this one it is
                // right only for a moment, and acting on it writes default-true
                // sync flags over refusals the store is about to re-issue: on a
                // modulesd restart the FIM drain re-admitted containers it had
                // correctly refused, and the rows were created on the manager
                // and deleted again a few seconds later.
                //
                // It also says the list is not authoritative about WHAT EXISTS.
                // A reply sent while only one source has enumerated omits the
                // other source's containers entirely, and `withheld`/
                // `known_unkeyed` describe only the resolver's backlog, so a
                // consumer reads such a reply as a complete node and sweeps
                // live containers' rows. See the client, which forces
                // `complete` and `unkeyedKnown` false on this key.
                //
                // Additive and emitted only when true, so an older client
                // ignores it and behaves exactly as before.
                if ((response.listReply || response.delta) && !response.admissionKnown)
                {
                    body["admission_pending"] = true;
                }

                // A DIFFERENT claim from `admission_pending`, and it outlives
                // it. The verdict settles on the grace whether or not every
                // source has spoken -- withholding it for ever would mean the
                // cap never applies at all -- so after a grace settle with one
                // runtime still silent, `admission_pending` is gone and the
                // reply looks authoritative about a node whose Kubernetes
                // containers are entirely absent from it. A consumer that
                // deletes on absence then deletes their rows and re-creates
                // them when that source finally lists.
                //
                // `withheld` and `known_unkeyed` cannot carry this: they
                // describe the RESOLVER's backlog, and a source that has never
                // enumerated contributes no records to have a backlog about.
                if ((response.listReply || response.delta) && !response.sourcesEnumerated)
                {
                    body["sources_pending"] = true;
                }

                if (response.listReply)
                {
                    auto containers = nlohmann::json::array();
                    for (const auto& record : response.containers)
                    {
                        if (record)
                        {
                            containers.push_back(recordToJson(*record, response.keyKind, admittedOrNone));
                        }
                    }
                    body["containers"] = std::move(containers);

                    // Additive, like the delta keys: a client that does not read
                    // this key behaves exactly as before. Non-zero says the list
                    // above omits that many running containers the resolver has
                    // not keyed yet, so absence from it does not mean removal and
                    // a stale-row sweep must wait for a later reply.
                    body["withheld"] = response.unkeyedIds.size();

                    // ...and WHICH ones, so the question a stale sweep actually
                    // asks -- does this container still exist? -- can be answered
                    // for a container the resolver cannot key. `withheld` alone
                    // could only say "do not trust the list yet", which on a node
                    // with one permanently unkeyable container means "never sweep
                    // again".
                    auto unkeyed = nlohmann::json::array();
                    for (const auto& id : response.unkeyedIds)
                    {
                        unkeyed.push_back(id);
                    }
                    body["known_unkeyed"] = std::move(unkeyed);

                    // The WHOLE admitted set, on every list reply including a
                    // delta one.
                    //
                    // Admission is deliberately not a field on the record and
                    // not a lifecycle event -- see admittedIds(), which explains
                    // that journalling it would make every admission shift look
                    // like a container change. The consequence is that a delta
                    // reply only tells a consumer about containers that HAVE an
                    // event, while recomputeAdmittedLocked() moves admission for
                    // containers that have none: readmit one because another
                    // freed a slot, and the only notice of it is here. Sending
                    // the set is what keeps "a separate query" from meaning "a
                    // question the delta stream can never answer".
                    if (admittedOrNone != nullptr)
                    {
                        auto admittedIds = nlohmann::json::array();
                        for (const auto& id : response.admitted)
                        {
                            admittedIds.push_back(id);
                        }
                        body["admitted"] = std::move(admittedIds);
                    }
                }

                if (response.delta)
                {
                    serialiseDelta(*response.delta, body, response.keyKind, admittedOrNone);
                }
                break;
            }
            case QueryResponse::Status::error:
                body["status"] = "error";
                body["error"] = {
                    {"code", errorCodeToString(response.errorCode.value_or(QueryResponse::ErrorCode::internal))},
                    {"message", response.errorMessage}};
                break;
        }

        return body.dump();
    }

} // namespace wazuh::container_instances::wire
