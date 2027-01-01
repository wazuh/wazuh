// SPDX-License-Identifier: AGPL-3.0-or-later
#ifndef WAZUH_ENGINE_DATE_HPP
#define WAZUH_ENGINE_DATE_HPP

#include <chrono>

#include <date/date.h>

namespace hlp::parsers
{

/**
 * @brief Fill in the year of a timestamp that does not carry one.
 *
 * Picks the latest year that puts the timestamp at most one day in the future
 * relative to @p now. The day of slack covers time zone differences. A
 * "Dec 31" line received just after New Year therefore gets the old year and
 * a "Jan 1" line received just before it the new one, while an older log line
 * is never moved into the future.
 *
 * @param month Parsed month
 * @param day Parsed day of the month
 * @param timeOfDay Parsed time of day
 * @param offset UTC offset of the parsed timestamp, zero when it has none
 * @param now Current time the year is resolved against
 * @return The resolved date
 */
inline date::year_month_day fillMissingYear(date::month month,
                                            date::day day,
                                            std::chrono::milliseconds timeOfDay,
                                            std::chrono::minutes offset,
                                            date::sys_time<std::chrono::milliseconds> now)
{
    const auto currentYear = date::year_month_day {date::floor<date::days>(now)}.year();
    // The current or the previous year always qualifies, except for
    // February 29, whose latest occurrence can be a few years back
    for (int delta = 1; delta >= -8; --delta)
    {
        const auto candidate = (currentYear + date::years {delta}) / month / day;
        if (!candidate.ok())
        {
            continue;
        }
        const auto candidateTime = date::sys_days(candidate) + timeOfDay - offset;
        if (candidateTime <= now + date::days {1})
        {
            return candidate;
        }
    }
    return currentYear / month / day;
}

} // namespace hlp::parsers

#endif // WAZUH_ENGINE_DATE_HPP
