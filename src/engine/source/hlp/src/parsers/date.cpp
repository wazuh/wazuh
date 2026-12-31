// SPDX-License-Identifier: AGPL-3.0-or-later
#include <chrono>
#include <locale>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

#include <curl/curl.h>
#include <date/date.h>
#include <date/tz.h>

#include <base/logging.hpp>

#include "hlp.hpp"
#include "syntax.hpp"

namespace
{
using namespace hlp;
using namespace hlp::parser;

constexpr std::string_view LOG_MODULE_NAME = "hlp::timezone"; ///< Log module name for timezone parser

/// The dates the parser writes: the years 0000 to 9999, the ones a four-digit year can spell and the range
/// epoch_to_date() and date_to_epoch() convert. END_DATE is the first instant after it.
const date::sys_days MIN_DATE {date::year {0} / date::January / 1};
const date::sys_days END_DATE {date::year {10000} / date::January / 1};

Mapper getMapper(std::string&& parsed, std::string_view targetField)
{
    return [parsed = std::move(parsed), targetField](json::Json& event)
    {
        event.setString(parsed, targetField);
    };
}

SemParser getSemParser(std::string_view targetField,
                       date::fields<std::chrono::nanoseconds> fds,
                       const std::locale& outputLocale,
                       std::string&& abbrev,
                       std::string_view name,
                       std::chrono::minutes offset)
{

    return [targetField, fds, outputLocale, abbrev = std::move(abbrev), name, offset](
               std::string_view, bool enableTrace) -> std::variant<hlp::parser::Mapper, base::Error>
    {
        // If no year is parsed (for example a syslog timestamp such as "Jan  1 00:00:05"), fill in the
        // year that puts the timestamp closest to now. Always using the current year would put a
        // "Jan  1" line received just before New Year a year in the past, and a "Dec 31" line received
        // just after it a year in the future.
        date::year_month_day ymd = fds.ymd;
        if (!fds.ymd.year().ok())
        {
            const auto now = date::floor<std::chrono::milliseconds>(std::chrono::system_clock::now());
            const auto currentYear = date::year_month_day {date::floor<date::days>(now)}.year();

            bool found = false;
            std::chrono::milliseconds bestDiff {};
            for (const int delta : {-1, 0, 1})
            {
                const auto candidate = (currentYear + date::years {delta}) / fds.ymd.month() / fds.ymd.day();
                if (!candidate.ok())
                {
                    // For example February 29 in a year that is not a leap year
                    continue;
                }
                const auto candidateTime = date::sys_days(candidate)
                                           + date::floor<std::chrono::milliseconds>(fds.tod.to_duration()) - offset;
                const auto diff = candidateTime > now ? candidateTime - now : now - candidateTime;
                if (!found || diff < bestDiff)
                {
                    found = true;
                    bestDiff = diff;
                    ymd = candidate;
                }
            }
        }

        // Milliseconds are the precision of the output. A nanosecond time point only holds the years 1677 to 2262,
        // so a date outside them would wrap into another date instead of failing.
        const auto tms = date::sys_days(ymd) + date::floor<std::chrono::milliseconds>(fds.tod.to_duration());

        // If we have a time zone name (%Z), the parsed fields are a local time in that zone: transform it to UTC.
        // Else, subtract the parsed UTC offset (%z), which defaults to 0 (UTC).
        date::sys_time<std::chrono::milliseconds> utc {};
        if (!abbrev.empty())
        {
            // TODO: evaluate this function as it can be expensive
            // we might consider restrict the abbrev supported
            try
            {
                const auto* tz = date::locate_zone(abbrev);
                // A local time in a DST gap or fold resolves to the earliest instant instead of failing
                utc = tz->to_sys(date::local_time<std::chrono::milliseconds> {tms.time_since_epoch()},
                                 date::choose::earliest);
            }
            catch (std::exception& e)
            {
                if (enableTrace)
                {
                    return base::Error {fmt::format("{} failed to set timezone: {}", name, e.what())};
                }
                return base::Error {};
            }
        }
        else
        {
            utc = tms - offset;
        }

        if (utc < MIN_DATE || utc >= END_DATE)
        {
            if (enableTrace)
            {
                return base::Error {
                    fmt::format("{} date out of the range [0000-01-01T00:00:00Z, 9999-12-31T23:59:59.999Z]", name)};
            }
            return base::Error {};
        }

        // Format to strict_date_optional_time
        std::ostringstream out {};
        out.imbue(outputLocale);
        date::to_stream(out, "%Y-%m-%dT%H:%M:%SZ", utc);

        if (targetField.empty())
        {
            return noMapper();
        }
        return getMapper(out.str(), targetField);
    };
}

/**
 * Supported formats, this will be injected by the config module in due time
 */
const std::vector<std::tuple<std::string, std::string>> TIME_FORMAT {
    {"ANSIC", "%a %b %d %T %Y"},        // Mon Jan _2 15:04:05 2006
    {"UnixDate", "%a %b %d %T %Z %Y"},  // Mon Jan _2 15:04:05 MST 2006
    {"RubyDate", "%a %b %d %T %z %Y"},  // Mon Jan 02 15:04:05 -0700 2006
    {"RFC822", "%d %b %y %R %Z"},       // 02 Jan 06 15:04 MST
    {"RFC822Z", "%d %b %y %R %z"},      // 02 Jan 06 15:04 -0000
    {"RFC850", "%A, %d-%b-%y %T %Z"},   // Monday, 02-Jan-06 15:04:05 MST
    {"RFC1123", "%a, %d %b %Y %T %Z"},  // Mon, 02 Jan 2006 15:04:05 MST
    {"RFC1123Z", "%a, %d %b %Y %T %z"}, // Mon, 02 Jan 2006 15:04:05 -0700
    {"RFC3339", "%FT%TZ%Ez"},           // 2006-01-02T15:04:05Z07:00
    {"RFC3164", "%b %d %R:%6S %Z"},     // Mar  1 18:48:50.483 UTC
    {"SYSLOG", "%b %d %T"},             // Jun 14 15:16:01
    {"ISO8601", "%FT%T%Ez"},            // 2018-08-14T14:30:02.203151+02:00
    {"ISO8601Z", "%FT%TZ"},             // 2018-08-14T14:30:02.203151Z
    {"HTTPDATE", "%d/%b/%Y:%T %z"},     // 26/Dec/2016:16:22:14 +0000
    // HTTP-date = rfc1123-date |rfc850-date | asctime-date
    {"NGINX_ERROR", "%Y/%m/%d %T"},  // 2019/10/30 23:26:34
    {"POSTGRES", "%F %H:%M:%6S %Z"}, // 2021-02-14 10:45:33 UTC
};

/**
 * @brief Get the date format in snprintf format of the sample date string.
 *
 * i.e. 2020-01-01T00:00:00Z returns %Y-%m-%dT%H:%M:%SZ </br>
 * If the sample date string is not valid or matches with more than one format,
 * an base::Error with description is returned.
 *
 * @param dateSample
 * @return std::variant<std::string, base::Error>
 */
// TODO: Delete option for locale
std::string formatDateFromSample(const std::string& dateSample)
{

    // Check if the dateSample matches with more than one format
    std::vector<std::string> matchingFormats {};
    for (const auto& [name, format] : TIME_FORMAT)
    {
        auto p = hlp::parsers::getDateParser({.options = {format}});
        auto res = p(dateSample);

        if (res.success())
        {
            if (!res.remaining().empty())
            {
                throw std::runtime_error(
                    fmt::format("Failed to parse '{}', remaining: '{}'", dateSample, res.remaining()));
            }

            matchingFormats.push_back(format);
        }
    }

    if (matchingFormats.empty())
    {
        throw std::runtime_error(fmt::format("Failed to parse '{}', no matching format found", dateSample));
    }
    else if (matchingFormats.size() > 1)
    {
        throw std::runtime_error(fmt::format(
            "Failed to parse '{}'. Multiple formats match: {}", dateSample, fmt::join(matchingFormats, ", ")));
    }

    // Return the matching format
    return matchingFormats[0];
}
} // namespace

namespace hlp
{

namespace
{
/**
 * @brief Try load and check if the timezone database needs to be updated.
 *
 * @param version Required version
 * @param autoUpdate if true, check if the database needs to be updated
 * @return False if the database needs to be downloaded and installed/updated.
 * @return True if the database is loaded correctly and no update is needed.
 */
bool loadTimeZoneDB(const std::string& version, bool autoUpdate)
{
    try
    {
        const auto& db = date::get_tzdb();
        LOG_DEBUG("[{}] Loaded timezone database version: '{}'", LOG_MODULE_NAME, db.version);
        return !(autoUpdate && db.version != version);
    }
    catch (std::exception& e)
    {
        LOG_WARNING("[{}] Failed to load timezone database: '{}', try to download it", LOG_MODULE_NAME, e.what());
        return false;
    }
}

/**
 * @brief Download and install the timezone database.
 *
 * @param version The version to download
 * @throw std::runtime_error if the download or installation fails.
 *
 * @note Date library is compiled with AUTO_DOWNLOAD=0 and HAS_REMOTE_API=1
 */
void downloadAndInstallTimeZoneDB(const std::string& version)
{
    std::array<char, CURL_ERROR_SIZE> errorBuffer {};
    LOG_TRACE("Downloading timezone database");

    if (!date::remote_download(version, errorBuffer.data()))
    {
        throw std::runtime_error(fmt::format("Failed to download timezone database: '{}'", errorBuffer.data()));
    }

    if (!date::remote_install(version))
    {
        throw std::runtime_error("Failed to install timezone database");
    }

    date::reload_tzdb();
}
} // namespace

void initTZDB(const std::string& path, bool autoUpdate, const std::string& forceVersion)

{
    date::set_install(path);
    std::string rv {"Unknown"};

    if (autoUpdate)
    {
        LOG_INFO("[{}] Auto-update for timezone database is enabled", LOG_MODULE_NAME);
        rv = date::remote_version();
    }
    LOG_DEBUG("[{}] Remote timezone database version: '{}'", LOG_MODULE_NAME, rv);

    if (!forceVersion.empty())
    {
        LOG_INFO("[{}] Forcing timezone database version: '{}'", LOG_MODULE_NAME, forceVersion);
        rv = forceVersion;
        autoUpdate = true;
    }

    if (loadTimeZoneDB(rv, autoUpdate))
    {
        return;
    }

    if (!autoUpdate)
    {
        throw std::runtime_error("Timezone database not found and auto-update is disabled");
    }

    downloadAndInstallTimeZoneDB(rv);
    const auto& db = date::get_tzdb(); // Check if the database is loaded correctly
    LOG_INFO("[{}] Timezone database updated to version: '{}'", LOG_MODULE_NAME, db.version);
}

namespace parsers
{
Parser getDateParser(const Params& params)
{

    if (params.options.empty() || (params.options.size() > 2))
    {
        throw std::runtime_error("Date parser requires the first parameter to be a date sample or format. "
                                 "Additionally, it can be specified the \"locale\" as the second parameter, "
                                 "otherwise \"C/POSIX\" will be used by default");
    }

    std::string format = params.options[0];
    auto localeStr = params.options.size() > 1 ? params.options[1] : "_auto";

    std::locale parserLocale;                          // Used for parsing the date
    std::locale outputLocale = std::locale::classic(); // Used for outputting the date
    try
    {
        // Use the C/POSIX locale.
        parserLocale = localeStr == "_auto" ? std::locale::classic() : std::locale(localeStr);
    }
    catch (std::exception& e)
    {
        throw std::runtime_error(fmt::format("Can't build date parser, locale '{}' not found", localeStr));
    }

    // If not disabled automat then check if the format is a sample date
    if (format.find('%') == std::string::npos)
    {
        auto it = std::find_if(TIME_FORMAT.begin(),
                               TIME_FORMAT.end(),
                               [format](const std::tuple<std::string, std::string>& tuple)
                               { return std::get<0>(tuple) == format; });
        if (it != TIME_FORMAT.end())
        {
            format = std::get<1>(*it);
        }
        else
        {
            format = formatDateFromSample(format);
        }
    }

    const auto target = params.targetField.empty() ? std::string {} : params.targetField;

    return [format, parserLocale, outputLocale, name = params.name, target](std::string_view text)
    {
        auto ss = std::istringstream(std::string(text));
        ss.imbue(parserLocale);

        std::string abbrev {};
        std::chrono::minutes offset {0};
        date::fields<std::chrono::nanoseconds> fds {};
        ss >> date::parse(format, fds, abbrev, offset);

        if (ss.fail())
        {
            return abs::makeFailure<ResultT>(text, name);
        }

        auto pos = (ss.tellg() == -1) ? text.size() : static_cast<std::size_t>(ss.tellg());

        return abs::makeSuccess(
            SemToken {text.substr(0, pos), getSemParser(target, fds, outputLocale, std::move(abbrev), name, offset)},
            text.substr(pos));
    };
}

} // namespace parsers
} // namespace hlp
