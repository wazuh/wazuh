/*
 * Wazuh remoted module (C++ worker bridge)
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifndef _REMOTED_TEST_WIRE_CASES_OUTCOMES_HPP
#define _REMOTED_TEST_WIRE_CASES_OUTCOMES_HPP

// The outcome sub-rows (O1-O4) of the single table of the agent listener's wire matrix, with the
// scripts that run them: the in-flight budget against every admission failure, the downstream
// failures as the agent sees them, a client that leaves while its request waits on a service, and a
// request whose client resets while it waits for a worker. Plus the one /enroll sub-row the facade's
// checks need and the table did not have (E4 in open mode). As in the rest of the table, NO expected
// outcome lives here.
//
// What a script measures besides the wire -- how many times a service received a request, whether the
// slot and deferred counters returned to zero, which ordinals a test route held at a given instant --
// goes to SubrowNotes, by sub-row ID; what authd received goes to `forwarded`.

#include "wireCases.hpp"
#include "wireCasesEnroll.hpp"

#include <algorithm>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

namespace remoted::test::wire
{
    namespace outcomes
    {
        using namespace cases;

        /// The Authorization field of T5's budget holder: no route interprets it.
        constexpr auto kInertHolder = "Inert wire-budget-holder";

        // --- Helpers --------------------------------------------------------------------------------

        inline Subrow outcomeRow(std::string id,
                                 std::string input,
                                 std::function<void(remoted_module_config_t&)> configure,
                                 std::function<std::string()> request)
        {
            auto r = detail::row(std::move(id), std::move(input), [request] { return one(request()); });
            r.configure = std::move(configure);
            return r;
        }

        /// The ordinal a sub-row's request carries, if any (generated afresh).
        inline std::optional<long> requestOrdinal(const Subrow& row)
        {
            try
            {
                const auto pieces = row.request();
                return pieces.empty() ? std::nullopt : ordinalOf(std::string {}, pieces.front());
            }
            catch (const std::exception&)
            {
                return std::nullopt;
            }
        }

        /// Notes, under @p key, how many requests carrying @p ordinal @p service has received so far.
        inline void noteArrivals(const std::string& id, const std::string& key, FakeHttpService& service, long ordinal)
        {
            const auto requests = service.requests();
            const auto count = std::count_if(requests.begin(),
                                             requests.end(),
                                             [ordinal](const RecordedRequest& request)
                                             { return request.ordinal && *request.ordinal == ordinal; });
            SubrowNotes::instance().set(id, key, std::to_string(count));
        }

        inline void clearNotes(const WireCase& wireCase)
        {
            for (const auto& row : wireCase.subrows)
            {
                SubrowNotes::instance().clear(row.id);
            }
        }

        inline void failAll(std::vector<Observation>& out, const std::vector<std::string>& ids, const std::string& why)
        {
            for (const auto& id : ids)
            {
                out.push_back(detail::failed(id, why));
            }
        }

        /// A sub-row run while /test/budget holds: T5's handling of the hold's milestone.
        inline Observation runWhileBudgetHeld(AgentListenerHarness& harness,
                                              const Subrow& row,
                                              PersistenceMode mode,
                                              const Observation& holdNote)
        {
            auto observation = runSubrow(harness, row, mode);
            if (harness.heldCount(TestRoute::Budget) == 1)
            {
                observation.milestones.insert(
                    observation.milestones.begin(), holdNote.milestones.begin(), holdNote.milestones.end());
            }
            else
            {
                markHeldAfter(observation, "budget.held", harness.heldCount(TestRoute::Budget));
            }
            return observation;
        }

        /// Answers the budget hold (ordinal 1), reads its response and waits until nothing is counted in
        /// flight. False when the reservations did not drain in time.
        inline bool releaseBudgetHold(AgentListenerHarness& harness, std::unique_ptr<WireTlsClient>& holder)
        {
            harness.sendHeld(TestRoute::Budget, 1, ordinalResponse(1));
            if (holder)
            {
                holder->readResponse(Millis {5000});
            }
            holder.reset();
            return harness.awaitCountedRequestsInFlight(0, Millis {5000});
        }

        /// A sub-row of agent A, run once the per-agent limiter has no slot taken.
        inline Observation
        runWhenSlotsFree(AgentListenerHarness& harness, const Subrow& row, const std::function<Observation()>& run)
        {
            if (!harness.awaitAgentSlotsReleased(Millis {3000}))
            {
                return detail::failed(row.id, "the per-agent limiter still had a slot taken after 3 s");
            }
            return run();
        }

        // --- O1 -------------------------------------------------------------------------------------

        /// T5's budget (64 KiB bodies, 68 KiB in flight) with a per-agent cap of 1.
        inline void budgetWithCap1(remoted_module_config_t& config)
        {
            scripts::configureBudget(config);
            config.max_requests_per_agent = 1;
        }

        /// The budget at a scale production can reach: 2 MiB bodies, 2 MiB + 4 KiB in flight, the
        /// authenticated cap at 1 MiB.
        inline void budgetAtScale(remoted_module_config_t& config)
        {
            config.http_max_body_size = static_cast<long>(2 * MiB);
            config.max_inflight_bytes = static_cast<long long>(2 * MiB + 4 * KiB);
            config.auth_max_body_size = static_cast<long long>(MiB);
        }

        /// /enroll's settings, then T5's budget on top.
        inline std::function<void(remoted_module_config_t&)> enrollWithBudget(enrollment::EnrollSettings settings)
        {
            return [settings](remoted_module_config_t& config)
            {
                enrollment::applySettings(settings, config);
                scripts::configureBudget(config);
            };
        }

        inline void requireBudget(Subrow& r, std::size_t maxBody, std::size_t budget, std::size_t cap = 0)
        {
            r.precondition = "maxBodySize " + std::to_string(maxBody) + " B, budget " + std::to_string(budget) + " B" +
                             (cap > 0 ? ", per-agent cap " + std::to_string(cap) : std::string {});
            r.checkPrecondition = [maxBody, budget, cap](AgentListenerHarness& harness) -> std::string
            {
                if (harness.httpConfig().maxBodySize != maxBody || harness.httpConfig().maxInFlightBytes != budget)
                {
                    return "maxBodySize/maxInFlightBytes are not as the sub-row sets them";
                }
                if (cap > 0 && harness.maxRequestsPerAgent() != cap)
                {
                    return "the per-agent cap is not as the sub-row sets it";
                }
                return {};
            };
        }

        struct StatelessProbe
        {
            std::string name;
            std::string input;
            std::function<std::string(long ordinal)> request;
        };

        /// The /stateless probes that run with the budget hold alone, each with the rejection its own row
        /// gives without the hold (G1, G2, G5).
        inline const std::vector<StatelessProbe>& o1StatelessProbes()
        {
            static const std::vector<StatelessProbe> probes {
                {"version_missing",
                 "POST /stateless without protocol-version (G1)",
                 [](long ordinal)
                 {
                     return post(
                         "/stateless", {{"Authorization", "Bearer " + bearerFor(agentA())}}, statelessBody(ordinal));
                 }},
                {"version_2",
                 "POST /stateless with protocol-version: 2 (G1)",
                 [](long ordinal)
                 {
                     return post("/stateless",
                                 {{"protocol-version", "2"}, {"Authorization", "Bearer " + bearerFor(agentA())}},
                                 statelessBody(ordinal));
                 }},
                {"no_authorization",
                 "POST /stateless without Authorization (G2)",
                 [](long ordinal) { return post("/stateless", {{"protocol-version", "1"}}, statelessBody(ordinal)); }},
                {"foreign_signature",
                 "POST /stateless with a bearer of A signed with B's key (G2)",
                 [](long ordinal)
                 {
                     return post(
                         "/stateless", withAuthorization(bearerFor(agentA().id, agentB().key)), statelessBody(ordinal));
                 }},
                {"gzip",
                 "a valid POST /stateless of A with Content-Encoding: gzip on a plain body (G5)",
                 [](long ordinal)
                 {
                     return agentRequest(
                         agentA(), "/stateless", statelessBody(ordinal), {{"Content-Encoding", "gzip"}});
                 }},
            };
            return probes;
        }

        inline std::string heldSuffix(bool held)
        {
            return held ? ".held" : ".control";
        }

        inline std::vector<Observation>
        o1Script(const BackendProfile& profile, const WireCase& wireCase, const ModeOf& modeOf)
        {
            clearNotes(wireCase);
            std::vector<Observation> out;

            // /stateless: the five probes without the hold, then with it; then agent A's slot taken.
            {
                std::vector<std::string> ids;
                for (const auto& probe : o1StatelessProbes())
                {
                    for (const bool held : {false, true})
                    {
                        ids.push_back("O1.stateless." + probe.name + heldSuffix(held));
                    }
                }
                ids.push_back("O1.stateless.slot_taken.control");
                ids.push_back("O1.stateless.slot_taken.held");
                std::string error;
                auto harness = detail::startHarness(profile, detail::configFor(wireCase.subrow(ids.front())), error);
                if (!harness)
                {
                    failAll(out, ids, "harness: " + error);
                }
                else
                {
                    const auto guard = harness->releaseOnExit();
                    for (const auto& probe : o1StatelessProbes())
                    {
                        const auto& row = wireCase.subrow("O1.stateless." + probe.name + ".control");
                        out.push_back(
                            runWhenSlotsFree(*harness, row, [&] { return runSubrow(*harness, row, modeOf(row.id)); }));
                    }
                    Observation holdNote;
                    auto holder = scripts::holdBudget(*harness, 64 * KiB, holdNote, {{"Authorization", kInertHolder}});
                    for (const auto& probe : o1StatelessProbes())
                    {
                        const auto& row = wireCase.subrow("O1.stateless." + probe.name + ".held");
                        if (!holder)
                        {
                            out.push_back(detail::failed(row.id, holdNote.failure));
                            continue;
                        }
                        out.push_back(runWhenSlotsFree(
                            *harness,
                            row,
                            [&] { return runWhileBudgetHeld(*harness, row, modeOf(row.id), holdNote); }));
                    }
                    const bool drained = holder ? releaseBudgetHold(*harness, holder) : true;

                    const auto& slotControl = wireCase.subrow("O1.stateless.slot_taken.control");
                    const auto& slotHeld = wireCase.subrow("O1.stateless.slot_taken.held");
                    if (!drained)
                    {
                        failAll(out,
                                {slotControl.id, slotHeld.id},
                                "the budget hold did not drain: requests still counted in flight after 5 s");
                    }
                    else if (auto holderA = scripts::holdAgentA(*harness, 1); !holderA)
                    {
                        failAll(out, {slotControl.id, slotHeld.id}, "agent A's request was never held by the engine");
                    }
                    else
                    {
                        auto control = runSubrow(*harness, slotControl, modeOf(slotControl.id));
                        markHeldAfter(control, "service.held", harness->engine().heldCount());
                        out.push_back(std::move(control));
                        Observation slotNote;
                        auto budget =
                            scripts::holdBudget(*harness, 64 * KiB, slotNote, {{"Authorization", kInertHolder}});
                        if (!budget)
                        {
                            out.push_back(detail::failed(slotHeld.id, slotNote.failure));
                        }
                        else
                        {
                            auto observation = runWhileBudgetHeld(*harness, slotHeld, modeOf(slotHeld.id), slotNote);
                            markHeldAfter(observation, "service.held", harness->engine().heldCount());
                            out.push_back(std::move(observation));
                            releaseBudgetHold(*harness, budget);
                        }
                        harness->engine().releaseWhere(scripts::agentAHeld());
                        holderA->readResponse(Millis {5000});
                        noteArrivals(slotControl.id, "engine.arrivals.this_ordinal", harness->engine(), 130);
                        noteArrivals(slotHeld.id, "engine.arrivals.this_ordinal", harness->engine(), 131);
                    }
                }
            }

            // A body over the authenticated cap, at a scale production can reach.
            {
                const auto& control = wireCase.subrow("O1.stateless.over_auth_cap_at_scale.control");
                const auto& held = wireCase.subrow("O1.stateless.over_auth_cap_at_scale.held");
                std::string error;
                auto harness = detail::startHarness(profile, detail::configFor(control), error);
                if (!harness)
                {
                    failAll(out, {control.id, held.id}, "harness: " + error);
                }
                else
                {
                    const auto guard = harness->releaseOnExit();
                    out.push_back(runSubrow(*harness, control, modeOf(control.id)));
                    Observation holdNote;
                    auto holder = scripts::holdBudget(*harness, 2 * MiB, holdNote, {{"Authorization", kInertHolder}});
                    out.push_back(holder ? runWhileBudgetHeld(*harness, held, modeOf(held.id), holdNote)
                                         : detail::failed(held.id, holdNote.failure));
                }
            }

            // POST /enroll: password mode (version, unknown token, a live token), then disabled.
            for (const auto& group :
                 std::vector<std::vector<std::string>> {{"version_missing", "token_unknown", "valid"}, {"disabled"}})
            {
                std::vector<std::string> ids;
                for (const auto& name : group)
                {
                    for (const bool held : {false, true})
                    {
                        ids.push_back("O1.enroll." + name + heldSuffix(held));
                    }
                }
                const auto& first = wireCase.subrow(ids.front());
                std::string error;
                auto harness = detail::startHarness(profile, detail::configFor(first), error, first.enrollmentFiles);
                if (!harness)
                {
                    failAll(out, ids, "harness: " + error);
                    continue;
                }
                const auto guard = harness->releaseOnExit();
                const auto annotated = [&](const Subrow& row, const std::function<Observation()>& run)
                {
                    const auto before = harness->authd().requests().size();
                    auto observation = run();
                    observation.forwarded = enrollment::authdArrivals(*harness, before);
                    return observation;
                };
                for (const auto& name : group)
                {
                    const auto& row = wireCase.subrow("O1.enroll." + name + ".control");
                    out.push_back(annotated(row, [&] { return runSubrow(*harness, row, modeOf(row.id)); }));
                }
                Observation holdNote;
                auto holder = scripts::holdBudget(*harness, 64 * KiB, holdNote, {{"Authorization", kInertHolder}});
                for (const auto& name : group)
                {
                    const auto& row = wireCase.subrow("O1.enroll." + name + ".held");
                    if (!holder)
                    {
                        out.push_back(detail::failed(row.id, holdNote.failure));
                        continue;
                    }
                    out.push_back(
                        annotated(row, [&] { return runWhileBudgetHeld(*harness, row, modeOf(row.id), holdNote); }));
                }
            }
            return out;
        }

        inline WireCase o1()
        {
            std::vector<Subrow> rows;
            long index = 0;
            for (const auto& probe : o1StatelessProbes())
            {
                for (const bool held : {false, true})
                {
                    const long ordinal = (held ? 120 : 110) + index;
                    auto r =
                        outcomeRow("O1.stateless." + probe.name + heldSuffix(held),
                                   probe.input + (held ? "; 64 KiB held in /test/budget (as T5)" : "; nothing held"),
                                   budgetWithCap1,
                                   [request = probe.request, ordinal] { return request(ordinal); });
                    requireBudget(r, 64 * KiB, 68 * KiB, 1);
                    rows.push_back(std::move(r));
                }
                ++index;
            }
            for (const bool held : {false, true})
            {
                const long ordinal = held ? 131 : 130;
                auto r = outcomeRow("O1.stateless.slot_taken" + heldSuffix(held),
                                    std::string("a valid POST /stateless of A while A's first request is held by the "
                                                "engine (G4)") +
                                        (held ? "; 64 KiB held in /test/budget" : "; nothing held in /test/budget"),
                                    budgetWithCap1,
                                    [ordinal] { return agentRequest(agentA(), "/stateless", statelessBody(ordinal)); });
                requireBudget(r, 64 * KiB, 68 * KiB, 1);
                rows.push_back(std::move(r));
            }
            for (const bool held : {false, true})
            {
                const long ordinal = held ? 141 : 140;
                auto r = outcomeRow(
                    "O1.stateless.over_auth_cap_at_scale" + heldSuffix(held),
                    std::string("a valid /stateless body of 1 MiB + 1 (G3); http_max_body_size 2 MiB, budget 2 MiB + "
                                "4 KiB, auth_max_body_size 1 MiB") +
                        (held ? "; 2 MiB held in /test/budget" : "; nothing held"),
                    budgetAtScale,
                    [ordinal] { return agentRequest(agentA(), "/stateless", statelessBodyOfSize(ordinal, MiB + 1)); });
                requireBudget(r, 2 * MiB, 2 * MiB + 4 * KiB);
                const auto budget = r.checkPrecondition;
                r.checkPrecondition = [budget](AgentListenerHarness& harness) -> std::string
                {
                    const auto error = budget(harness);
                    if (!error.empty())
                    {
                        return error;
                    }
                    return harness.authConfig().maxBodySize == MiB ? "" : "auth maxBodySize is not 1 MiB";
                };
                rows.push_back(std::move(r));
            }

            using enrollment::Credential;
            auto disabled = enrollment::openMode();
            disabled.enabled = false;
            const std::vector<std::tuple<std::string,
                                         std::string,
                                         enrollment::EnrollSettings,
                                         std::function<std::string(const std::string&)>>>
                enrollProbes {
                    {"version_missing",
                     "password mode; POST /enroll without protocol-version (E1)",
                     enrollment::passwordMode(),
                     [](const std::string& id)
                     {
                         return enrollment::enrollRequest(
                             Credential::None, enrollment::enrollmentJson(enrollment::nameOf(id)), {}, std::nullopt);
                     }},
                    {"token_unknown",
                     "password mode; the bearer of a token the store does not have (E1)",
                     enrollment::passwordMode(),
                     enrollment::validWith(Credential::TokenUnknown)},
                    {"valid",
                     "password mode; a valid enrollment with a live token, authd granting (E5)",
                     enrollment::passwordMode(),
                     enrollment::validWith(Credential::TokenLive)},
                    {"disabled",
                     "enrollment disabled; a valid open enrollment (E1)",
                     disabled,
                     enrollment::validWith(Credential::None)},
                };
            for (const auto& [name, input, settings, request] : enrollProbes)
            {
                for (const bool held : {false, true})
                {
                    auto r = enrollment::enrollRow(
                        "O1.enroll." + name + heldSuffix(held),
                        input + (held ? "; 64 KiB held in /test/budget (as T5)" : "; nothing held"),
                        settings,
                        request);
                    r.configure = enrollWithBudget(settings);
                    requireBudget(r, 64 * KiB, 68 * KiB);
                    rows.push_back(std::move(r));
                }
            }
            return {"O1", "AgentWireOutcomesTest", "BudgetExhaustionWinsOverEveryAdmissionFailure", rows, &o1Script};
        }

        // --- O2 -------------------------------------------------------------------------------------

        /// The body of every scripted downstream answer with status @p status.
        inline std::string downstreamBody(int status)
        {
            return R"({"error":"wire downstream )" + std::to_string(status) + R"("})";
        }

        inline std::string routeBody(long ordinal)
        {
            return "{\"ordinal\":" + std::to_string(ordinal) + "}";
        }

        /// A valid request of A to @p target carrying @p ordinal.
        inline std::function<std::string()> requestOfA(const std::string& target, long ordinal)
        {
            return [target, ordinal]
            {
                return agentRequest(
                    agentA(), target, target == "/stateless" ? statelessBody(ordinal) : routeBody(ordinal));
            };
        }

        inline void deferredOneCapTwo(remoted_module_config_t& config)
        {
            config.max_deferred_requests = 1;
            config.max_requests_per_agent = 2;
        }

        inline void deferredTwoCapTwo(remoted_module_config_t& config)
        {
            config.max_deferred_requests = 2;
            config.max_requests_per_agent = 2;
        }

        inline std::string wpkRequestBody()
        {
            return R"({"resource_type":"wpk","resource_id":"wire-agent.wpk"})";
        }

        /// The /download sub-row whose WPK authorization the task manager answers without a task_id.
        constexpr auto kWpkAuthorizerRow = "O2.download.wpk_authorizer_unusable";

        /// Notes what the task manager received since it had received @p before requests: how many, the
        /// path of the last one and the WPK authorization body (its JSON, re-serialized), for @p id.
        inline void noteTaskManager(const std::string& id, const FakeTaskServer& tasks, std::size_t before)
        {
            auto& notes = SubrowNotes::instance();
            notes.set(id, "task_manager.new_requests", std::to_string(tasks.requestCount() - before));
            notes.set(id, "task_manager.last_path", tasks.lastPath());
            const auto raw = tasks.lastWpkAuthorizationBody();
            const auto body = nlohmann::json::parse(raw, nullptr, false);
            notes.set(
                id, "task_manager.wpk_authorization_body", body.is_discarded() ? "unreadable: " + raw : body.dump());
        }

        /// Notes, after a sub-row, what each service received of its ordinal and releases their holds; for
        /// the WPK sub-row, also what the task manager received because of it.
        inline RowHook noteAndRelease()
        {
            return [](AgentListenerHarness& harness, const Subrow& row) -> std::function<void()>
            {
                const auto ordinal = requestOrdinal(row);
                const bool wpk = row.id == kWpkAuthorizerRow;
                const auto tasksBefore = wpk ? harness.taskManager().requestCount() : std::size_t {0};
                return [&harness, id = row.id, ordinal, wpk, tasksBefore]
                {
                    harness.engine().releaseAll();
                    harness.inventorySync().releaseAll();
                    if (ordinal)
                    {
                        noteArrivals(id, "engine.arrivals", harness.engine(), *ordinal);
                        noteArrivals(id, "inventory.arrivals", harness.inventorySync(), *ordinal);
                    }
                    if (wpk)
                    {
                        noteTaskManager(id, harness.taskManager(), tasksBefore);
                    }
                };
            };
        }

        inline std::vector<Observation>
        o2Script(const BackendProfile& profile, const WireCase& wireCase, const ModeOf& modeOf)
        {
            clearNotes(wireCase);
            std::vector<Observation> out;

            // (a) No deferred-work slot left: A held by the engine, then B; the control with two slots.
            for (const auto* id : {"O2.deferred_full.b_refused", "O2.deferred_full.control"})
            {
                const auto& row = wireCase.subrow(id);
                std::string error;
                auto harness = detail::startHarness(profile, detail::configFor(row), error);
                if (!harness)
                {
                    out.push_back(detail::failed(row.id, "harness: " + error));
                    continue;
                }
                const auto guard = harness->releaseOnExit();
                auto holder = scripts::holdAgentA(*harness, 1);
                if (!holder)
                {
                    out.push_back(detail::failed(row.id, "agent A's request was never held by the engine"));
                    continue;
                }
                auto observation = runSubrow(*harness, row, modeOf(row.id));
                markHeldAfter(observation, "service.held", harness->engine().heldCount());
                if (const auto ordinal = requestOrdinal(row))
                {
                    noteArrivals(row.id, "engine.arrivals.b", harness->engine(), *ordinal);
                }
                harness->engine().releaseWhere(scripts::agentAHeld());
                holder->readResponse(Millis {5000});
                noteArrivals(row.id, "engine.arrivals.a_held", harness->engine(), 1);
                out.push_back(std::move(observation));
            }

            // (b) A service stopped: the engine (and the cross control on inventory sync), then inventory
            // sync.
            const std::vector<std::pair<FakeService, std::vector<std::string>>> stopped {
                {FakeService::Engine, {"O2.engine_stopped.stateless", "O2.engine_stopped.stats_control"}},
                {FakeService::InventorySync,
                 {"O2.inventory_stopped.stats", "O2.inventory_stopped.config", "O2.inventory_stopped.stateful"}}};
            for (const auto& [service, ids] : stopped)
            {
                std::string error;
                auto harness = detail::startHarness(profile, detail::configFor(wireCase.subrow(ids.front())), error);
                if (!harness)
                {
                    failAll(out, ids, "harness: " + error);
                    continue;
                }
                const auto guard = harness->releaseOnExit();
                harness->stopService(service);
                for (const auto& id : ids)
                {
                    const auto& row = wireCase.subrow(id);
                    auto observation =
                        runWhenSlotsFree(*harness, row, [&] { return runSubrow(*harness, row, modeOf(id)); });
                    observation.milestones.insert(
                        observation.milestones.begin(),
                        Milestone {service == FakeService::Engine ? "engine.stopped" : "inventory_sync.stopped",
                                   observation.milestones.empty() ? SteadyClock::now()
                                                                  : observation.milestones.front().at});
                    if (const auto ordinal = requestOrdinal(row))
                    {
                        noteArrivals(id, "engine.arrivals", harness->engine(), *ordinal);
                        noteArrivals(id, "inventory.arrivals", harness->inventorySync(), *ordinal);
                    }
                    out.push_back(std::move(observation));
                }
            }

            // (c)-(g): scripted answers on shared harnesses, each request with an ordinal of its own; the
            // /stateful deadline sub-rows on harnesses of their own (their configuration differs).
            std::vector<Subrow> scripted;
            for (const auto& row : wireCase.subrows)
            {
                if (row.id.rfind("O2.deferred_full", 0) != 0 && row.id.rfind("O2.engine_stopped", 0) != 0 &&
                    row.id.rfind("O2.inventory_stopped", 0) != 0)
                {
                    scripted.push_back(row);
                }
            }
            auto observations = runSharingHarness(profile, scripted, modeOf, noteAndRelease());
            for (auto& observation : observations)
            {
                out.push_back(std::move(observation));
            }
            return out;
        }

        inline WireCase o2()
        {
            std::vector<Subrow> rows;
            {
                auto refused = outcomeRow("O2.deferred_full.b_refused",
                                          "max_deferred_requests 1, per-agent cap 2: A held by the engine, then a "
                                          "valid POST /stateless of B",
                                          deferredOneCapTwo,
                                          [] { return agentRequest(agentB(), "/stateless", statelessBody(102)); });
                auto control = outcomeRow("O2.deferred_full.control",
                                          "the same with max_deferred_requests 2",
                                          deferredTwoCapTwo,
                                          [] { return agentRequest(agentB(), "/stateless", statelessBody(103)); });
                for (auto* r : {&refused, &control})
                {
                    r->precondition = "per-agent cap 2; A's request held (awaitHeldCount(1))";
                    r->checkPrecondition = [](AgentListenerHarness& harness) -> std::string
                    {
                        return harness.maxRequestsPerAgent() == 2 ? "" : "the per-agent cap is not 2";
                    };
                    rows.push_back(std::move(*r));
                }
            }

            rows.push_back(outcomeRow("O2.engine_stopped.stateless",
                                      "the engine stopped (its socket gone); a valid POST /stateless",
                                      {},
                                      requestOfA("/stateless", 200)));
            rows.push_back(outcomeRow("O2.engine_stopped.stats_control",
                                      "the engine stopped; a valid POST /stats (inventory sync up)",
                                      {},
                                      requestOfA("/stats", 201)));
            rows.push_back(outcomeRow("O2.inventory_stopped.stats",
                                      "inventory sync stopped (its socket gone); a valid POST /stats",
                                      {},
                                      requestOfA("/stats", 202)));
            rows.push_back(outcomeRow("O2.inventory_stopped.config",
                                      "inventory sync stopped; a valid POST /config",
                                      {},
                                      requestOfA("/config", 203)));
            rows.push_back(outcomeRow("O2.inventory_stopped.stateful",
                                      "inventory sync stopped; a valid POST /stateful",
                                      {},
                                      requestOfA("/stateful", 204)));

            // (c)-(e): the service's scripted answer, by the request's ordinal.
            struct Scripted
            {
                std::string id;
                std::string target;
                long ordinal;
                ScriptedResponse response;
            };
            const std::vector<Scripted> answers {
                {"O2.status_500.stateless", "/stateless", 300, {500, downstreamBody(500)}},
                {"O2.status_500.stats", "/stats", 301, {500, downstreamBody(500)}},
                {"O2.status_500.config", "/config", 302, {500, downstreamBody(500)}},
                {"O2.status_500.stateful", "/stateful", 303, {500, downstreamBody(500)}},
                {"O2.status_404.stateful", "/stateful", 304, {404, downstreamBody(404)}},
                {"O2.status_400.stateless", "/stateless", 305, {400, downstreamBody(400)}},
                {"O2.status_400.stats", "/stats", 306, {400, downstreamBody(400)}},
                {"O2.status_400.config", "/config", 307, {400, downstreamBody(400)}},
                {"O2.status_413.stateless", "/stateless", 308, {413, downstreamBody(413)}},
                {"O2.status_413.stats", "/stats", 309, {413, downstreamBody(413)}},
                {"O2.status_413.config", "/config", 310, {413, downstreamBody(413)}},
                {"O2.stateful_409", "/stateful", 311, {409, downstreamBody(409)}},
                {"O2.stateful_503.retry_after_30",
                 "/stateful",
                 312,
                 {503, downstreamBody(503), "application/json", {{"Retry-After", "30"}}}},
                {"O2.stateful_503.retry_after_abc",
                 "/stateful",
                 313,
                 {503, downstreamBody(503), "application/json", {{"Retry-After", "abc"}}}},
            };
            for (const auto& answer : answers)
            {
                const auto& response = answer.response;
                std::string input = "a valid POST " + answer.target + "; the service answers " +
                                    std::to_string(response.status) + " " + response.body;
                for (const auto& [name, value] : response.headers)
                {
                    input += " with " + name + ": " + value;
                }
                auto r = outcomeRow(answer.id, input, {}, requestOfA(answer.target, answer.ordinal));
                const bool engine = answer.target == "/stateless";
                r.prepare = [engine, ordinal = answer.ordinal, response](AgentListenerHarness& harness)
                {
                    (engine ? harness.engine() : harness.inventorySync()).setResponseForOrdinal(ordinal, response);
                };
                rows.push_back(std::move(r));
            }

            // (g) /download of a WPK while the task manager gives no usable answer (no task_id).
            {
                auto r = outcomeRow(kWpkAuthorizerRow,
                                    "a valid POST /download of a WPK; the task manager answers {\"tasks\":[]} (no "
                                    "task_id); Retry-After compared by predicate: one integer from 20 to 40",
                                    {},
                                    [] { return agentRequest(agentA(), "/download", wpkRequestBody()); });
                r.prepare = [](AgentListenerHarness& harness)
                {
                    harness.taskManager().setBody(R"({"tasks":[]})");
                };
                rows.push_back(std::move(r));
            }

            // (f) /stateful without an answer within its deadline (1 s), Retry-After 20 and 0.
            for (const auto& [retryAfter, ordinal] : std::vector<std::pair<int, long>> {{20, 400}, {0, 401}})
            {
                auto r = outcomeRow(
                    "O2.stateful_timeout.retry_after_" + std::to_string(retryAfter),
                    "a valid POST /stateful the service holds; downstream_stateful_response_timeout 1, "
                    "downstream_stateful_retry_after " +
                        std::to_string(retryAfter),
                    [retryAfter = retryAfter](remoted_module_config_t& config)
                    {
                        config.downstream_stateful_response_timeout = 1;
                        config.downstream_stateful_retry_after = retryAfter;
                    },
                    requestOfA("/stateful", ordinal));
                r.prepare = [ordinal = ordinal](AgentListenerHarness& harness)
                {
                    harness.inventorySync().holdWhere([ordinal](const RecordedRequest& request)
                                                      { return request.ordinal && *request.ordinal == ordinal; });
                };
                rows.push_back(std::move(r));
            }
            return {"O2", "AgentWireOutcomesTest", "DownstreamFailuresAreByteExact", rows, &o2Script};
        }

        // --- O3 -------------------------------------------------------------------------------------

        inline void cap1Deferred1(remoted_module_config_t& config)
        {
            config.max_requests_per_agent = 1;
            config.max_deferred_requests = 1;
        }

        /// One way of leaving: the held client goes (reset or clean close), B is refused meanwhile, the
        /// engine lets go, both counters return to zero and a new request of A is served.
        inline std::vector<Observation> o3Variant(const BackendProfile& profile,
                                                  const WireCase& wireCase,
                                                  const ModeOf& modeOf,
                                                  const std::string& variant)
        {
            const auto& heldRow = wireCase.subrow("O3." + variant + ".held_client");
            const auto& refusedRow = wireCase.subrow("O3." + variant + ".b_refused");
            const auto& afterRow = wireCase.subrow("O3." + variant + ".a_after_release");
            std::string error;
            auto harness = detail::startHarness(profile, detail::configFor(heldRow), error);
            if (!harness)
            {
                return {detail::failed(heldRow.id, "harness: " + error),
                        detail::failed(refusedRow.id, "harness: " + error),
                        detail::failed(afterRow.id, "harness: " + error)};
            }
            const auto guard = harness->releaseOnExit();
            std::vector<Observation> out;

            Observation held;
            held.id = heldRow.id;
            detail::noteDeadlines(held, *harness);
            const auto started = SteadyClock::now();
            harness->engine().holdWhere(scripts::agentAHeld(1));
            WireTlsClient client {harness->port()};
            held.mark("before.handshake");
            if (!client.connect())
            {
                held.failure = "connect: " + client.readSide().describe();
            }
            else
            {
                held.milestones.push_back({"tls.handshake", client.handshakeDoneAt()});
                std::vector<std::string> pieces;
                try
                {
                    pieces = heldRow.request();
                }
                catch (const std::exception& e)
                {
                    held.failure = std::string("generation: ") + e.what();
                }
                if (held.failure.empty())
                {
                    detail::sendRequest(held, client, pieces);
                    if (!harness->engine().awaitArrivals(1, Millis {4000}) ||
                        !harness->engine().awaitHeldCount(1, Millis {4000}))
                    {
                        held.failure = "agent A's request was never held by the engine";
                    }
                    else if (!client.silentFor(Millis {300}))
                    {
                        // Driven before leaving, so nothing the listener already sent is discarded unseen.
                        held.failure = "the listener answered or ended the connection while the engine held the "
                                       "request (unread '" +
                                       client.unread() + "', end=" + toString(client.endCause()) + ")";
                    }
                    else if (!harness->awaitOpenConnections(1, Millis {5000}))
                    {
                        // From a stable count of A's connection alone, so the wait for zero below can
                        // only be the listener processing A's departure.
                        held.failure = "the listener never held A's connection alone (" +
                                       std::to_string(harness->openConnections()) + " open)";
                    }
                    else
                    {
                        held.mark("service.held");
                        if (variant == "reset")
                        {
                            client.abort();
                            held.mark("client.reset");
                        }
                        else if (client.closeClean())
                        {
                            // Marked only once close_notify was written: a clean close is the client's
                            // claim, and the claim needs that evidence. The row's end is this action of
                            // the client; what it shows of the server is the silence before it.
                            held.mark("client.closed");
                        }
                        else
                        {
                            held.failure = "the clean close did not write close_notify: " + client.closeNotifyFailure();
                        }
                        if (held.failure.empty())
                        {
                            held.kind = OutcomeKind::TransportEnd;
                        }
                    }
                }
            }
            // The end is the client's own action: no transport.end milestone (the client recorded none).
            held.endCause = client.endCause();
            held.read = client.readSide();
            held.write = client.writeSide();
            held.alpn = client.selectedAlpn();
            held.unreadBytes = client.unread();
            held.duration = std::chrono::duration_cast<Millis>(SteadyClock::now() - started);
            const bool holding = held.failure.empty();
            out.push_back(std::move(held));

            if (!holding)
            {
                out.push_back(detail::failed(refusedRow.id, out.back().failure));
                out.push_back(detail::failed(afterRow.id, out.back().failure));
                return out;
            }

            // B is sent only once the listener has processed A's departure, with the engine still
            // holding A's request: B's refusal then shows A's slot outlives A's connection, not that the
            // listener served B before it noticed A had gone.
            if (!harness->awaitOpenConnections(0, Millis {5000}))
            {
                const auto reason = "the listener never processed A's departure (" +
                                    std::to_string(harness->openConnections()) + " connections open)";
                out.push_back(detail::failed(refusedRow.id, reason));
                out.push_back(detail::failed(afterRow.id, reason));
                return out;
            }
            const auto aClosedAt = SteadyClock::now();
            auto refused = runSubrow(*harness, refusedRow, modeOf(refusedRow.id));
            refused.milestones.insert(refused.milestones.begin(), Milestone {"listener.a_closed", aClosedAt});
            markHeldAfter(refused, "service.held", harness->engine().heldCount());
            if (const auto ordinal = requestOrdinal(refusedRow))
            {
                noteArrivals(refusedRow.id, "engine.arrivals.b", harness->engine(), *ordinal);
            }
            out.push_back(std::move(refused));

            // B's own slot is returned after its refusal has been written, so the client may read the
            // refusal first: wait for that slot, then note the requests A still has open.
            for (const auto deadline = SteadyClock::now() + Millis {5000};
                 harness->agentLimiter().openRequests(agentB().canonical) != 0 && SteadyClock::now() < deadline;)
            {
                std::this_thread::yield();
            }
            SubrowNotes::instance().set(
                afterRow.id,
                "open_requests_before_release",
                "a=" + std::to_string(harness->agentLimiter().openRequests(agentA().canonical)) +
                    " b=" + std::to_string(harness->agentLimiter().openRequests(agentB().canonical)));
            harness->engine().releaseWhere(scripts::agentAHeld());
            const bool zero = harness->awaitAgentSlotsAndDeferredReleased(Millis {5000});
            const auto zeroAt = SteadyClock::now();
            SubrowNotes::instance().set(afterRow.id, "counters_zero", zero ? "yes" : "no");
            if (!zero)
            {
                out.push_back(detail::failed(
                    afterRow.id, "the agent slots or the deferred-work slots were still in use 5 s after the release"));
            }
            else
            {
                auto after = runSubrow(*harness, afterRow, modeOf(afterRow.id));
                after.milestones.insert(after.milestones.begin(), Milestone {"counters.zero", zeroAt});
                if (const auto ordinal = requestOrdinal(afterRow))
                {
                    noteArrivals(afterRow.id, "engine.arrivals.this_ordinal", harness->engine(), *ordinal);
                }
                out.push_back(std::move(after));
            }
            noteArrivals(heldRow.id, "engine.arrivals.held_ordinal", harness->engine(), 1);
            return out;
        }

        inline std::vector<Observation>
        o3Script(const BackendProfile& profile, const WireCase& wireCase, const ModeOf& modeOf)
        {
            clearNotes(wireCase);
            auto out = o3Variant(profile, wireCase, modeOf, "reset");
            for (auto& observation : o3Variant(profile, wireCase, modeOf, "clean_close"))
            {
                out.push_back(std::move(observation));
            }
            return out;
        }

        inline WireCase o3()
        {
            std::vector<Subrow> rows;
            for (const std::string variant : {"reset", "clean_close"})
            {
                const auto how = variant == "reset" ? std::string("with a reset (SO_LINGER 0)")
                                                    : std::string("cleanly (close_notify)");
                auto held = scripted("O3." + variant + ".held_client",
                                     "a valid POST /stateless of A held by the engine; the client leaves " + how,
                                     [] { return one(agentRequest(agentA(), "/stateless", statelessBody(1))); });
                held.milestones = {"before.handshake",
                                   "tls.handshake",
                                   "request.sent",
                                   "service.held",
                                   variant == "reset" ? "client.reset" : "client.closed"};
                auto refused = outcomeRow("O3." + variant + ".b_refused",
                                          "with the engine still holding A's request and A's connection already "
                                          "closed by the listener, a valid POST /stateless of B",
                                          cap1Deferred1,
                                          [] { return agentRequest(agentB(), "/stateless", statelessBody(102)); });
                refused.milestones.insert(refused.milestones.begin(), "listener.a_closed");
                auto after = outcomeRow("O3." + variant + ".a_after_release",
                                        "the engine released and both counters back to zero; a valid POST /stateless "
                                        "of A on a new connection",
                                        cap1Deferred1,
                                        [] { return agentRequest(agentA(), "/stateless", statelessBody(103)); });
                held.configure = cap1Deferred1;
                for (auto* r : {&held, &refused, &after})
                {
                    r->precondition = "per-agent cap 1, max_deferred_requests 1";
                    rows.push_back(std::move(*r));
                }
            }
            return {"O3", "AgentWireOutcomesTest", "AClientLeavingDuringADeferredResponse", rows, &o3Script};
        }

        // --- O4 -------------------------------------------------------------------------------------

        inline void oneWorkerAndBudget(remoted_module_config_t& config)
        {
            config.http_worker_threads = 1;
            scripts::configureBudget(config);
        }

        inline std::string heldList(const std::vector<long>& ordinals)
        {
            std::string out = "[";
            for (std::size_t i = 0; i < ordinals.size(); ++i)
            {
                out += (i == 0 ? "" : ",") + std::to_string(ordinals[i]);
            }
            return out + "]";
        }

        /// One run: the worker blocked, ordinal 1 (64 KiB) queued for it in the counting route, the wire
        /// probe answered by the transport, then -- with @p reset -- a reset of ordinal 1's connection;
        /// ordinal 2 to the pool route, the worker released, and what /test/budget holds when ordinal 2
        /// is answered.
        inline std::vector<Observation>
        o4Variant(const BackendProfile& profile, const WireCase& wireCase, const std::string& variant)
        {
            const bool reset = variant == "reset";
            const auto& probeRow = wireCase.subrow("O4." + variant + ".stateless_probe");
            const auto& poolRow = wireCase.subrow("O4." + variant + ".pool_ordinal_2");
            std::vector<std::string> ids {probeRow.id, poolRow.id};
            if (!reset)
            {
                ids.push_back("O4.no_reset.budget_ordinal_1");
            }
            std::vector<Observation> out;
            std::string error;
            auto harness = detail::startHarness(profile, detail::configFor(probeRow), error);
            if (!harness)
            {
                failAll(out, ids, "harness: " + error);
                return out;
            }
            const auto guard = harness->releaseOnExit();

            Observation note;
            auto blocker = openAndWrite(*harness, get(std::string(kBlockRoute) + "?ordinal=9"));
            if (!blocker || !harness->awaitHeld(TestRoute::Block, 1, Millis {5000}))
            {
                failAll(out, ids, "the only worker was never blocked");
                return out;
            }
            note.mark("worker.blocked");
            auto first = openAndWrite(*harness,
                                      post(std::string(kBudgetRoute) + "?ordinal=1",
                                           {{"Authorization", kInertHolder}},
                                           std::string(64 * KiB, 'b')));
            if (!first || !harness->awaitCountedRequestsInFlight(1, Millis {5000}))
            {
                failAll(out, ids, "ordinal 1 was never counted in flight");
                return out;
            }
            note.mark("counted.in_flight=1");

            auto probe = runSubrow(*harness, probeRow, PersistenceMode::Closes);
            probe.milestones.insert(probe.milestones.begin(), note.milestones.begin(), note.milestones.end());
            out.push_back(std::move(probe));

            Observation pool;
            pool.id = poolRow.id;
            detail::noteDeadlines(pool, *harness);
            const auto started = SteadyClock::now();
            if (reset)
            {
                // Ordinal 2 is opened only once the listener has processed ordinal 1's reset: from a
                // stable count of the blocker's and ordinal 1's connections down to the blocker's alone.
                if (!harness->awaitOpenConnections(2, Millis {5000}))
                {
                    pool.failure = "the listener never held exactly the blocker's and ordinal 1's connections (" +
                                   std::to_string(harness->openConnections()) + " open)";
                    out.push_back(std::move(pool));
                    return out;
                }
                first->abort();
                pool.mark("ordinal_1.reset");
                if (!harness->awaitOpenConnections(1, Millis {5000}))
                {
                    pool.failure = "the listener never processed ordinal 1's reset (" +
                                   std::to_string(harness->openConnections()) + " connections open)";
                    out.push_back(std::move(pool));
                    return out;
                }
            }
            auto second = openAndWrite(*harness, get(std::string(kPoolRoute) + "?ordinal=2"));
            if (!second)
            {
                pool.failure = "ordinal 2 could not be sent";
                out.push_back(std::move(pool));
                if (!reset)
                {
                    out.push_back(detail::failed("O4.no_reset.budget_ordinal_1", "ordinal 2 could not be sent"));
                }
                return out;
            }
            const auto sentAt = WallClock::now();
            pool.mark("ordinal_2.sent");
            const auto enteredBeforeRelease = harness->releaseBlocked();
            pool.mark("worker.released");
            pool.kind = OutcomeKind::Response;
            detail::readOne(pool, *second, Millis {5000}, sentAt);
            const auto heldNow = harness->heldOrdinals(TestRoute::Budget);
            const bool ran = std::find(heldNow.begin(), heldNow.end(), 1L) != heldNow.end();
            detail::finish(pool, *second, started);
            auto& notes = SubrowNotes::instance();
            notes.set(pool.id, "budget_held_at_ordinal_2_response", heldList(heldNow));
            notes.set(pool.id, "ordinal_1_handler_ran", ran ? "yes" : "no");
            notes.set(pool.id, "pool_entered_before_release", std::to_string(enteredBeforeRelease));
            out.push_back(std::move(pool));

            if (reset)
            {
                if (ran)
                {
                    notes.set(poolRow.id,
                              "send_to_reset_ordinal_1",
                              harness->sendHeld(TestRoute::Budget, 1, ordinalResponse(1)) ? "sent" : "not held");
                }
            }
            else
            {
                Observation answered;
                answered.id = "O4.no_reset.budget_ordinal_1";
                detail::noteDeadlines(answered, *harness);
                const auto answeredStarted = SteadyClock::now();
                if (!ran)
                {
                    answered.failure = "ordinal 1 was not held when ordinal 2 was answered";
                }
                else
                {
                    const auto answeredAt = WallClock::now();
                    harness->sendHeld(TestRoute::Budget, 1, ordinalResponse(1));
                    answered.mark("ordinal_1.sent_by_test");
                    answered.kind = OutcomeKind::Response;
                    detail::readOne(answered, *first, Millis {5000}, answeredAt);
                }
                detail::finish(answered, *first, answeredStarted);
                out.push_back(std::move(answered));
            }
            blocker->readResponse(Millis {5000});
            return out;
        }

        inline std::vector<Observation> o4Script(const BackendProfile& profile, const WireCase& wireCase, const ModeOf&)
        {
            clearNotes(wireCase);
            auto out = o4Variant(profile, wireCase, "reset");
            for (auto& observation : o4Variant(profile, wireCase, "no_reset"))
            {
                out.push_back(std::move(observation));
            }
            return out;
        }

        inline WireCase o4()
        {
            std::vector<Subrow> rows;
            for (const std::string variant : {"reset", "no_reset"})
            {
                const auto words = variant == "reset" ? std::string("; then ordinal 1's connection reset")
                                                      : std::string("; ordinal 1's connection left alive");
                auto probe =
                    outcomeRow("O4." + variant + ".stateless_probe",
                               "http_worker_threads 1 blocked by /test/block, budget as T5, ordinal 1 (64 KiB) "
                               "queued in /test/budget and counted in flight; a valid POST /stateless on "
                               "another connection" +
                                   words,
                               oneWorkerAndBudget,
                               [] { return agentRequest(agentA(), "/stateless", statelessBody(100)); });
                probe.precondition = "one HTTP worker, maxBodySize 64 KiB, budget 68 KiB";
                probe.checkPrecondition = expectHttp(
                    [](const remoted::http::HttpServerConfig& c)
                    { return c.workerThreads == 1 && c.maxBodySize == 64 * KiB && c.maxInFlightBytes == 68 * KiB; },
                    "workerThreads/maxBodySize/maxInFlightBytes are not 1/64 KiB/68 KiB");
                auto pool = scripted("O4." + variant + ".pool_ordinal_2",
                                     "GET /test/pool?ordinal=2 on a live connection, then the worker released; "
                                     "whether /test/budget holds ordinal 1 when ordinal 2 is answered" +
                                         words,
                                     [] { return one(get(std::string(kPoolRoute) + "?ordinal=2")); });
                pool.configure = oneWorkerAndBudget;
                pool.milestones = {"ordinal_2.sent", "worker.released", "response.0"};
                rows.push_back(std::move(probe));
                rows.push_back(std::move(pool));
            }
            auto answered = scripted("O4.no_reset.budget_ordinal_1",
                                     "ordinal 1's response, once the test answers it through /test/budget",
                                     []
                                     {
                                         return one(post(std::string(kBudgetRoute) + "?ordinal=1",
                                                         {{"Authorization", kInertHolder}},
                                                         std::string(64 * KiB, 'b')));
                                     });
            answered.configure = oneWorkerAndBudget;
            answered.milestones = {"ordinal_1.sent_by_test", "response.0"};
            rows.push_back(std::move(answered));
            return {"O4", "AgentWireOutcomesTest", "ARequestWhoseClientResetWhileQueuedStillRuns", rows, &o4Script};
        }

        // --- The facade's own /enroll sub-row -------------------------------------------------------

        /// E4 in open mode: the body over auth_max_body_size (1 MiB) with no credential, as the facade's
        /// fixture runs it (open mode, auth_max_body_size 1 MiB).
        inline Subrow e4OpenOver()
        {
            auto settings = enrollment::openMode();
            settings.authMaxBody = static_cast<long long>(MiB);
            settings.httpMaxBody = static_cast<long>(2 * MiB);
            auto r = enrollment::enrollRow(
                "E4.open.over",
                "open mode, auth_max_body_size 1 MiB, http_max_body_size 2 MiB; a plain body of 1 MiB + 1, no "
                "credential",
                settings,
                [](const std::string& id)
                {
                    return enrollment::enrollRequest(enrollment::Credential::None,
                                                     enrollment::paddedEnrollment(enrollment::nameOf(id), MiB + 1));
                });
            r.precondition = "the enrollment body cap resolves to 1 MiB and the transport cap is above 1 MiB + 1";
            r.checkPrecondition = [configure = r.configure](AgentListenerHarness& harness) -> std::string
            {
                auto config = baseModuleConfig();
                configure(config);
                return remoted::enrollment::buildEnrollmentConfig(config).maxBodySize == MiB &&
                               harness.httpConfig().maxBodySize > MiB + 1
                           ? ""
                           : "the enrollment cap is not 1 MiB or the transport cap is not above 1 MiB + 1";
            };
            return r;
        }
    } // namespace outcomes

    namespace detail
    {
        inline std::vector<WireCase> outcomeCases()
        {
            return {outcomes::o1(), outcomes::o2(), outcomes::o3(), outcomes::o4()};
        }

        inline void addFacadeRows(std::vector<WireCase>& table)
        {
            for (auto& entry : table)
            {
                if (entry.id == "E4")
                {
                    entry.subrows.push_back(outcomes::e4OpenOver());
                }
            }
        }
    } // namespace detail

} // namespace remoted::test::wire

#endif // _REMOTED_TEST_WIRE_CASES_OUTCOMES_HPP
