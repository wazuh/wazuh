/* Copyright (C) 2015, Wazuh Inc.
 * All rights reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include "container_list_refresh.hpp"

#include <map>
#include <set>
#include <string>
#include <utility>
#include <vector>

namespace container_attribution
{

    namespace
    {
    /* While the verdict is pending every synced flag defaults to true, so keep
     * what is already known and hold anything new at not-admitted. */
    void setAdmission(std::map<std::string, bool>& view,
                      const std::string& containerId,
                      bool admitted,
                      bool admissionPending)
    {
        if (admissionPending)
        {
            view.emplace(containerId, false); /* Only if absent; never overwrites. */
            return;
        }

        view[containerId] = admitted;
    }
    } // namespace

    /* An incomplete list is applied as upserts: an omitted container may still be
     * running, and reading it as not admitted would retract its rows. */
    std::map<std::string, bool> mergeAdmissionView(
        const std::map<std::string, bool>& current,
        const std::vector<wazuh::container_instances_client::ContainerRef>& refs,
        bool complete,
        bool admissionPending)
    {
        std::map<std::string, bool> refreshed;

        if (!complete)
        {
            refreshed = current;
        }

        for (const auto& ref : refs)
        {
            setAdmission(refreshed, ref.containerId, ref.synced, admissionPending);
        }

        return refreshed;
    }

    /* Admission can change with no event of its own (a freed synced_limit slot).
     * Absence from the set means refused only when the reply enumerates. */
    void applyAdmittedSet(std::map<std::string, bool>& view,
                          const std::set<std::string>& admitted,
                          bool admittedKnown,
                          bool enumerated)
    {
        if (!admittedKnown)
        {
            return; /* A server too old to send it; leave the view as it was. */
        }

        for (auto& [containerId, isAdmitted] : view)
        {
            if (admitted.contains(containerId))
            {
                isAdmitted = true;
            }
            else if (enumerated)
            {
                isAdmitted = false;
            }
        }
    }

    /* An unkeyed container's verdict lives only in the admitted set. A server too
     * old to send the set gives no verdict, so admit it rather than retract rows. */
    namespace
    {
    void foldUnkeyedIntoView(std::map<std::string, bool>& view,
                             const std::set<std::string>& unkeyed,
                             const std::set<std::string>& admitted,
                             bool admittedKnown,
                             bool admissionPending)
    {
        for (const auto& containerId : unkeyed)
        {
            setAdmission(view, containerId, !admittedKnown || admitted.contains(containerId), admissionPending);
        }
    }
    } // namespace

    /* Defer while the baseline transaction is open, or while the reply cannot say
     * what it omits. `unpublished` installs a change absorbed while deferred. */
    AdmissionPublish decideAdmissionPublish(bool changed, bool unpublished, bool released, bool enumerated,
                                            bool sourcesPending)
    {
        if (!changed && !unpublished)
        {
            return AdmissionPublish::nothing;
        }

        if (!released || (!enumerated && !sourcesPending))
        {
            return AdmissionPublish::defer;
        }

        return AdmissionPublish::install;
    }

    ListRefreshPlan planListRefresh(const wazuh::container_instances_client::ContainerDelta& delta,
                                    const std::map<std::string, bool>& currentView,
                                    const std::set<std::string>& mappedContainers,
                                    const std::set<std::string>& previousUnkeyed)
    {
        ListRefreshPlan plan;
        plan.complete = delta.complete;

        /* Admission needs every container named, keyed or not. A connector too old
         * to report its unkeyed ids leaves `complete` as the only evidence. */
        plan.enumerated = delta.complete || delta.unkeyedKnown;

        /* Without enumeration an empty set means an old connector, not departures. */
        plan.unkeyed = plan.enumerated ? delta.unkeyed : previousUnkeyed;

        /* Nothing was obtained: keep the map, since installing an empty list would
         * un-attribute every container. */
        if (!delta.available)
        {
            return plan;
        }

        plan.act = true;

        /* An older connector that ignores the cursor, or a cursor from another
         * store lifetime: the reply carries the whole set. */
        if (!delta.deltaSupported || delta.resyncRequired)
        {
            plan.installWholeList = delta.complete;
            plan.containers.reserve(delta.containers.size());

            if (!delta.complete)
            {
                plan.events.reserve(delta.containers.size());
            }

            for (const auto& ref : delta.containers)
            {
                plan.containers.emplace_back(ref.cgroupId, ref.containerId);

                if (!delta.complete)
                {
                    /* applyDelta() touches only this container, so a partial reply is safe. */
                    auto& upsert            = plan.events.emplace_back();
                    upsert.kind             = CgroupDeltaEvent::Kind::changed;
                    upsert.cgroup_id        = ref.cgroupId;
                    upsert.container_id     = ref.containerId;
                    upsert.extra_cgroup_ids = ref.extraCgroupIds;
                }

                /* The kernel filter matches cgroup ids by equality, so every unit
                 * cgroup the container occupies needs its own entry. */
                for (const auto extra : ref.extraCgroupIds)
                {
                    plan.containers.emplace_back(extra, ref.containerId);
                }
            }

            /* Upserts never remove, so name each departure. Only when the reply
             * enumerates: otherwise gone and not mentioned look the same. */
            std::set<std::string> present = delta.unkeyed;

            for (const auto& ref : delta.containers)
            {
                present.insert(ref.containerId);
            }

            if (!plan.installWholeList && plan.enumerated)
            {
                for (const auto& containerId : mappedContainers)
                {
                    if (present.contains(containerId))
                    {
                        continue;
                    }

                    auto& gone        = plan.events.emplace_back();
                    gone.kind         = CgroupDeltaEvent::Kind::removed;
                    gone.container_id = containerId;
                }
            }

            plan.admissionView =
                mergeAdmissionView(currentView, delta.containers, delta.complete, delta.admissionPending);
            foldUnkeyedIntoView(
                plan.admissionView, delta.unkeyed, delta.admitted, delta.admittedKnown, delta.admissionPending);

            /* An incomplete reply merges, so departures leave the view here or never:
             * a departed id would stay admitted and the view would grow unbounded. */
            if (!delta.complete && plan.enumerated)
            {
                for (auto it = plan.admissionView.begin(); it != plan.admissionView.end();)
                {
                    if (!present.contains(it->first))
                    {
                        it = plan.admissionView.erase(it);
                    }
                    else
                    {
                        ++it;
                    }
                }
            }

            applyAdmittedSet(plan.admissionView, delta.admitted, delta.admittedKnown, plan.enumerated);
            return plan;
        }

        plan.events.reserve(delta.events.size());

        for (const auto& event : delta.events)
        {
            auto& translated            = plan.events.emplace_back();
            translated.container_id     = event.containerId;
            translated.cgroup_id        = event.cgroupId;
            translated.extra_cgroup_ids = event.extraCgroupIds;

            switch (event.kind)
            {
                    using Kind = wazuh::container_instances_client::ContainerEventRef::Kind;

                case Kind::added:
                    translated.kind = CgroupDeltaEvent::Kind::added;
                    break;

                case Kind::removed:
                    translated.kind = CgroupDeltaEvent::Kind::removed;
                    break;

                case Kind::changed:
                default:
                    translated.kind = CgroupDeltaEvent::Kind::changed;
                    break;
            }
        }

        /* A delta describes transitions: an unmentioned container is unchanged,
         * and a removed one leaves the view. */
        std::map<std::string, bool> updated {currentView};

        /* No event ever removes an unkeyed container, so retire those the reply no
         * longer names. Before the events, so a newly keyed one comes back keyed. */
        if (plan.enumerated)
        {
            for (const auto& containerId : previousUnkeyed)
            {
                if (!delta.unkeyed.contains(containerId))
                {
                    updated.erase(containerId);
                }
            }
        }

        for (const auto& event : delta.events)
        {
            if (event.containerId.empty()) continue;

            using Kind = wazuh::container_instances_client::ContainerEventRef::Kind;

            if (event.kind == Kind::removed)
            {
                updated.erase(event.containerId);
            }
            else
            {
                setAdmission(updated, event.containerId, event.synced, delta.admissionPending);
            }
        }

        /* ...then the containers no event can describe, because the connector
         * cannot key them... */
        foldUnkeyedIntoView(updated, delta.unkeyed, delta.admitted, delta.admittedKnown, delta.admissionPending);

        /* ...and then the set, which is the only place an admission change with
         * no event of its own can reach this view. */
        applyAdmittedSet(updated, delta.admitted, delta.admittedKnown, plan.enumerated);

        plan.admissionView = std::move(updated);
        return plan;
    }

} // namespace container_attribution
