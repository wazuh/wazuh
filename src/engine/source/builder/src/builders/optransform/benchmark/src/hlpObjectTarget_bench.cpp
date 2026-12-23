// SPDX-License-Identifier: AGPL-3.0-or-later
#include <benchmark/benchmark.h>

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include <base/baseTypes.hpp>
#include <base/json.hpp>
#include <builder/allowedFields.hpp>
#include <fmt/format.h>
#include <schemf/schema.hpp>

#include "builders/argument.hpp"
#include "builders/buildCtx.hpp"
#include "builders/builders.hpp"
#include "builders/optransform/hlp.hpp"

namespace
{

using namespace builder::builders;

/**
 * @brief A schema with the members of "url", "file" and "dns" the parsed texts below carry, typed as in the schema
 * the engine ships.
 */
std::shared_ptr<schemf::Schema> makeSchema()
{
    using ST = schemf::Type;
    auto schema = std::make_shared<schemf::Schema>();

    for (const auto* member :
         {"url.original", "url.scheme", "url.domain", "url.path", "url.query", "url.fragment", "url.username"})
    {
        schema->addField(member, schemf::Field::Parameters {.type = ST::KEYWORD});
    }
    schema->addField("url.port", schemf::Field::Parameters {.type = ST::LONG});

    for (const auto* member : {"file.path", "file.directory", "file.name", "file.extension", "file.drive_letter"})
    {
        schema->addField(member, schemf::Field::Parameters {.type = ST::KEYWORD});
    }

    for (const auto* member : {"dns.id", "dns.op_code", "dns.response_code", "dns.question.name", "dns.question.type"})
    {
        schema->addField(member, schemf::Field::Parameters {.type = ST::KEYWORD});
    }
    schema->addField("dns.resolved_ip", schemf::Field::Parameters {.type = ST::IP});
    schema->addField("dns.answers", schemf::Field::Parameters {.type = ST::NESTED});
    for (const auto* member : {"dns.answers.name", "dns.answers.type", "dns.answers.class", "dns.answers.data"})
    {
        schema->addField(member, schemf::Field::Parameters {.type = ST::KEYWORD});
    }
    schema->addField("dns.answers.ttl", schemf::Field::Parameters {.type = ST::LONG});

    return schema;
}

/**
 * @brief A DNS object as text.
 *
 * @param answers Number of items of "answers" (each one adds about 90 bytes).
 */
std::string dnsJson(int answers)
{
    std::string items;
    for (auto i = 0; i < answers; ++i)
    {
        items +=
            fmt::format(R"({}{{"name":"host{}.example.com","type":"A","class":"IN","ttl":{},"data":"192.0.2.{}"}})",
                        i == 0 ? "" : ",",
                        i,
                        300 + i,
                        i % 250);
    }

    return fmt::format(
        R"({{"id":"62505","op_code":"QUERY","response_code":"NOERROR","question":{{"name":"example.com","type":"A"}},)"
        R"("resolved_ip":"192.0.2.10","answers":[{}]}})",
        items);
}

/// A fresh event replaces the measured one every this many iterations: a JSON document keeps the memory of the
/// values that were overwritten, so an event reused without limit grows with the length of the run.
constexpr int64_t REFRESH_PERIOD = 256;

/**
 * @brief Measure one event through the operation a parse helper builds, outside test mode.
 *
 * The operation is first run in test mode on an event of its own and must write the expected member (a failure
 * reports its trace); the timed loop then counts the operations that fail and reports an error if any does.
 *
 * @param state Benchmark state.
 * @param builder Builder of the helper.
 * @param target Target field: a schema object field is validated before it is written, any other is not.
 * @param text Text the helper parses.
 * @param member Path, below the target, of a string the helper must write.
 * @param expected Value of that member.
 */
void runParse(benchmark::State& state,
              const TransformBuilder& builder,
              const std::string& target,
              const std::string& text,
              const std::string& member,
              const std::string& expected)
{
    Context ctx {};
    ctx.assetName = "decoder/bench/0";
    ctx.opName = "bench";
    const auto schema = makeSchema();
    const auto build = [&](bool testMode)
    {
        auto buildCtx = std::make_shared<BuildCtx>(
            testMode, ctx, nullptr, nullptr, schema, std::make_shared<builder::AllowedFields>(), nullptr, false);
        return builder(Reference {target}, {std::make_shared<Reference>("_s")}, buildCtx);
    };

    json::Json original;
    original.setObject();
    original.setString(text, "/_s");

    // The probe runs in test mode, so that a failure says why
    {
        auto probe = std::make_shared<json::Json>(original);
        const auto result = build(true)(probe);
        if (!result.success())
        {
            state.SkipWithError(fmt::format("the operation fails: {}", result.trace()).c_str());
            return;
        }

        std::string written;
        if (probe->getString(written, Reference {target}.jsonPath() + member) != json::RetGet::Success
            || written != expected)
        {
            state.SkipWithError("the operation does not write the expected value into its target");
            return;
        }
    }

    auto op = build(false);
    base::Event event;
    int64_t counter = 0;
    int64_t failures = 0;
    for (auto _ : state)
    {
        if (counter++ % REFRESH_PERIOD == 0)
        {
            state.PauseTiming();
            event = std::make_shared<json::Json>(original);
            state.ResumeTiming();
        }
        auto result = op(event);
        failures += result.success() ? 0 : 1;
        benchmark::DoNotOptimize(result);
    }

    if (failures != 0)
    {
        state.SkipWithError("the operation failed during the measurement");
        return;
    }
    state.SetItemsProcessed(state.iterations());
    state.SetBytesProcessed(static_cast<int64_t>(state.iterations()) * static_cast<int64_t>(text.size()));
}

const std::string URI = "https://user@example.com:8080/path/to/login.php?session=1&lang=en#top";
const std::string UNIX_PATH = "/usr/local/share/application/bin/program.sh";

void BM_ParseUri_SchemaObject(benchmark::State& state)
{
    runParse(state, optransform::uriParseBuilder, "url", URI, "/domain", "example.com");
}

void BM_ParseUri_Temporary(benchmark::State& state)
{
    runParse(state, optransform::uriParseBuilder, "_tmp", URI, "/domain", "example.com");
}

void BM_ParseFile_SchemaObject(benchmark::State& state)
{
    runParse(state, optransform::filePathParseBuilder, "file", UNIX_PATH, "/extension", "sh");
}

void BM_ParseFile_Temporary(benchmark::State& state)
{
    runParse(state, optransform::filePathParseBuilder, "_tmp", UNIX_PATH, "/ext", "sh");
}

// range(0) is the number of items of "answers"
void BM_ParseJson_SchemaObject(benchmark::State& state)
{
    runParse(state,
             optransform::jsonParseBuilder,
             "dns",
             dnsJson(static_cast<int>(state.range(0))),
             "/question/name",
             "example.com");
}

void BM_ParseJson_Temporary(benchmark::State& state)
{
    runParse(state,
             optransform::jsonParseBuilder,
             "_tmp",
             dnsJson(static_cast<int>(state.range(0))),
             "/question/name",
             "example.com");
}

BENCHMARK(BM_ParseUri_SchemaObject);
BENCHMARK(BM_ParseUri_Temporary);
BENCHMARK(BM_ParseFile_SchemaObject);
BENCHMARK(BM_ParseFile_Temporary);
BENCHMARK(BM_ParseJson_SchemaObject)->Arg(0)->Arg(2)->Arg(24);
BENCHMARK(BM_ParseJson_Temporary)->Arg(0)->Arg(2)->Arg(24);

} // namespace
