// SPDX-License-Identifier: AGPL-3.0-or-later
#include <gtest/gtest.h>

#include <string>

#include <fmt/format.h>

#include <base/utils/generator.hpp>
#include <cmstore/detail.hpp>

namespace
{

const std::string TYPE = "Decoder";

std::string validUUID()
{
    return base::utils::generators::generateUUIDv4();
}

std::string toUpperUUID(const std::string& uuid)
{
    std::string upper = uuid;
    for (char& c : upper)
    {
        c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    }
    return upper;
}

} // namespace

TEST(DetailTest, ValidAndUniqueUUIDsDoNotThrow)
{
    const std::vector<std::string> uuids = {validUUID(), validUUID(), validUUID()};
    EXPECT_NO_THROW(cm::store::detail::findDuplicateOrInvalidUUID(uuids, TYPE));
}

TEST(DetailTest, EmptyListDoesNotThrow)
{
    EXPECT_NO_THROW(cm::store::detail::findDuplicateOrInvalidUUID({}, TYPE));
}

TEST(DetailTest, NonV4UUIDsDoNotThrow)
{
    // The identifier is opaque to the engine: any UUID version or format is accepted
    const std::vector<std::string> uuids = {"6093809a-6285-5cf8-9284-63bd68f796e9", // v5
                                            "00000000-0000-0000-0000-000000000000", // nil
                                            "0199a9f4-1b1e-7c3b-8f2a-2f9a1c0d4e5f", // v7
                                            "not-a-uuid"};
    EXPECT_NO_THROW(cm::store::detail::findDuplicateOrInvalidUUID(uuids, TYPE));
}

TEST(DetailTest, EmptyUUIDThrows)
{
    const std::vector<std::string> uuids = {""};
    EXPECT_THROW(cm::store::detail::findDuplicateOrInvalidUUID(uuids, TYPE), std::runtime_error);
}

TEST(DetailTest, EmptyUUIDErrorMessageContainsType)
{
    try
    {
        cm::store::detail::findDuplicateOrInvalidUUID({""}, TYPE);
        FAIL() << "Expected std::runtime_error";
    }
    catch (const std::runtime_error& e)
    {
        EXPECT_NE(std::string(e.what()).find(TYPE), std::string::npos);
        EXPECT_NE(std::string(e.what()).find("not a valid identifier"), std::string::npos);
    }
}

TEST(DetailTest, ControlCharacterUUIDThrows)
{
    EXPECT_THROW(cm::store::detail::findDuplicateOrInvalidUUID({validUUID(), "bad\nid"}, TYPE), std::runtime_error);
    EXPECT_THROW(cm::store::detail::findDuplicateOrInvalidUUID({"bad\tid"}, TYPE), std::runtime_error);
}

TEST(DetailTest, OversizedUUIDThrows)
{
    const std::string oversized(base::utils::generators::MAX_RESOURCE_ID_LENGTH + 1, 'a');
    EXPECT_THROW(cm::store::detail::findDuplicateOrInvalidUUID({oversized}, TYPE), std::runtime_error);
}

TEST(DetailTest, DuplicateUUIDThrows)
{
    const std::string uuid = validUUID();
    const std::vector<std::string> uuids = {uuid, uuid};
    EXPECT_THROW(cm::store::detail::findDuplicateOrInvalidUUID(uuids, TYPE), std::runtime_error);
}

TEST(DetailTest, DuplicateUUIDErrorMessageContainsDuplicateValue)
{
    const std::string uuid = validUUID();
    try
    {
        cm::store::detail::findDuplicateOrInvalidUUID({uuid, uuid}, TYPE);
        FAIL() << "Expected std::runtime_error";
    }
    catch (const std::runtime_error& e)
    {
        EXPECT_NE(std::string(e.what()).find(uuid), std::string::npos);
    }
}

TEST(DetailTest, IdsDifferingOnlyByCaseAreDistinct)
{
    // Identifiers are opaque and compared byte by byte: no case folding is applied
    const std::string lower = validUUID();
    const std::string upper = toUpperUUID(lower);
    ASSERT_NE(lower, upper);
    EXPECT_NO_THROW(cm::store::detail::findDuplicateOrInvalidUUID({lower, upper}, TYPE));
    EXPECT_NO_THROW(cm::store::detail::findDuplicateOrInvalidUUID({"ABC", "abc", "Abc"}, TYPE));
}

TEST(DetailTest, DuplicateNonUUIDIdentifierThrows)
{
    EXPECT_THROW(cm::store::detail::findDuplicateOrInvalidUUID({"custom/id_1", "custom/id_1"}, TYPE),
                 std::runtime_error);
}

// A normalize block takes one parse| key: a second one fails the import instead of being dropped, which
// would store a decoder that does less than the one that was written.
TEST(DetailTest, DecoderNormalizeBlockWithTwoParseKeysThrows)
{
    const json::Json decoder {R"json({
        "name": "decoder/two-parse/0",
        "enabled": true,
        "normalize": [
            {"parse|event.original": ["<event.kind> <event.action>"], "parse|event.action": ["<_a>-<_b>"]}
        ]
    })json"};

    try
    {
        cm::store::detail::adaptDecoder(decoder);
        FAIL() << "Expected std::runtime_error";
    }
    catch (const std::runtime_error& e)
    {
        EXPECT_NE(std::string(e.what()).find("multiple parse| keys (2)"), std::string::npos) << e.what();
    }
}

TEST(DetailTest, DecoderNormalizeBlockWithOneParseKeyIsKept)
{
    const json::Json decoder {R"json({
        "name": "decoder/one-parse/0",
        "enabled": true,
        "normalize": [
            {"map": [{"event.kind": "event"}], "parse|event.original": ["<event.action>"], "check": "exists($event.original)"}
        ]
    })json"};

    json::Json adapted;
    ASSERT_NO_THROW(adapted = cm::store::detail::adaptDecoder(decoder));
    EXPECT_TRUE(adapted.exists("/normalize/0/parse|event.original"));
    EXPECT_TRUE(adapted.exists("/normalize/0/map"));
    EXPECT_TRUE(adapted.exists("/normalize/0/check"));
}

namespace
{
// Runs an adapter and returns what it refused with, or an empty string when it accepted the document
template<typename Adapter>
std::string refusal(Adapter&& adapter)
{
    try
    {
        adapter();
    }
    catch (const std::runtime_error& e)
    {
        return e.what();
    }
    return {};
}
} // namespace

// A key the asset type does not take is refused instead of dropped: the stored asset would do less than
// the one that was written.
TEST(DetailTest, FilterWithAStageItDoesNotTakeIsRefused)
{
    for (const auto* stage : {R"s("normalize": [{"map": [{"event.kind": "event"}]}])s",
                              R"s("parse|event.original": ["<event.action>"])s",
                              R"s("chek": "exists($event.original)")s"})
    {
        const json::Json filter {fmt::format(R"json({{
            "name": "filter/extra/0", "id": "f1", "enabled": true, "type": "pre-filter",
            "metadata": {{"title": "t"}}, "check": "exists($event.original)", {}
        }})json",
                                             stage)
                                     .c_str()};

        const auto error = refusal([&]() { cm::store::detail::adaptFilter(filter); });
        EXPECT_NE(error.find("Filter document has the unsupported key"), std::string::npos) << stage << ": " << error;
        EXPECT_NE(error.find("supported: name, id, enabled, type, metadata, parents, definitions, check"),
                  std::string::npos)
            << error;
    }
}

TEST(DetailTest, FilterWithItsOwnKeysIsKept)
{
    const json::Json filter {R"json({
        "name": "filter/plain/0", "id": "f1", "enabled": true, "type": "post-filter",
        "metadata": {"title": "t"}, "definitions": {"A": "b"}, "check": "exists($event.original)"
    })json"};

    json::Json adapted;
    ASSERT_NO_THROW(adapted = cm::store::detail::adaptFilter(filter));
    EXPECT_TRUE(adapted.exists("/check"));
    EXPECT_FALSE(adapted.exists("/metadata"));
}

TEST(DetailTest, DecoderWithAnUnknownKeyIsRefused)
{
    const json::Json topLevel {R"json({
        "name": "decoder/extra/0", "enabled": true, "outputs": [{"file": {}}]
    })json"};
    EXPECT_NE(refusal([&]() { cm::store::detail::adaptDecoder(topLevel); })
                  .find("Decoder document has the unsupported key 'outputs'"),
              std::string::npos);

    const json::Json block {R"json({
        "name": "decoder/extra/0", "enabled": true,
        "normalize": [{"map": [{"event.kind": "event"}], "mapp": [{"event.type": "info"}]}]
    })json"};
    const auto error = refusal([&]() { cm::store::detail::adaptDecoder(block); });
    EXPECT_NE(error.find("Decoder normalize block has the unsupported key 'mapp'"), std::string::npos) << error;
    EXPECT_NE(error.find("supported: check, map, parse|<field>"), std::string::npos) << error;
}

TEST(DetailTest, OutputWithAnUnknownKeyIsRefused)
{
    const json::Json topLevel {R"json({
        "name": "output/extra/0", "enabled": true, "check": "exists($event.original)",
        "outputs": [{"file": {"path": "/tmp/x"}}]
    })json"};
    EXPECT_NE(refusal([&]() { cm::store::detail::adaptOutput(topLevel); })
                  .find("Output document has the unsupported key 'check'"),
              std::string::npos);

    const json::Json branch {R"json({
        "name": "output/extra/0", "enabled": true,
        "outputs": [{"first_of": [{"check": "exists($a)", "then": [{"file": {}}], "else": [{"file": {}}]}]}]
    })json"};
    EXPECT_NE(refusal([&]() { cm::store::detail::adaptOutput(branch); })
                  .find("Output first_of branch has the unsupported key 'else'"),
              std::string::npos);
}

TEST(DetailTest, OutputFirstOfElementWithAnotherKeyIsRefused)
{
    const json::Json output {R"json({
        "name": "output/extra/0", "enabled": true,
        "outputs": [{"first_of": [{"check": "exists($a)", "then": [{"file": {}}]}], "file": {"path": "/tmp/x"}}]
    })json"};
    EXPECT_NE(refusal([&]() { cm::store::detail::adaptOutput(output); })
                  .find("Output first_of element has the unsupported key 'file'"),
              std::string::npos);
    EXPECT_NO_THROW(cm::store::detail::adaptOutput(output, /*strictKeys:*/ false));
}

// The refused key is the caller's text: the message carries its start, not all of it
TEST(DetailTest, LongUnsupportedKeyIsCutInTheMessage)
{
    json::Json filter {R"json({
        "name": "filter/long/0", "id": "f1", "enabled": true, "type": "pre-filter", "check": "exists($a)"
    })json"};
    filter.setString("v", "/" + std::string(20000, 'k'));

    const auto error = refusal([&]() { cm::store::detail::adaptFilter(filter); });
    EXPECT_NE(error.find("has the unsupported key 'kkkk"), std::string::npos);
    EXPECT_NE(error.find("(20000 bytes)"), std::string::npos);
    EXPECT_LT(error.size(), 1000u);
}

// Content synchronized from the indexer and the output files keep the tolerant reading
TEST(DetailTest, TolerantReadingDropsTheUnknownKey)
{
    const json::Json filter {R"json({
        "name": "filter/extra/0", "id": "f1", "enabled": true, "type": "pre-filter",
        "check": "exists($event.original)", "date": "2025-10-06T13:32:19Z"
    })json"};
    json::Json adapted;
    ASSERT_NO_THROW(adapted = cm::store::detail::adaptFilter(filter, /*strictKeys:*/ false));
    EXPECT_FALSE(adapted.exists("/date"));

    const json::Json decoder {R"json({
        "name": "decoder/extra/0", "enabled": true, "author": "a",
        "normalize": [{"map": [{"event.kind": "event"}], "note": "n"}]
    })json"};
    ASSERT_NO_THROW(adapted = cm::store::detail::adaptDecoder(decoder, /*strictKeys:*/ false));
    EXPECT_FALSE(adapted.exists("/author"));
    EXPECT_FALSE(adapted.exists("/normalize/0/note"));

    const json::Json output {R"json({
        "name": "output/extra/0", "enabled": true, "check": "exists($a)", "outputs": [{"file": {}}]
    })json"};
    EXPECT_NO_THROW(cm::store::detail::adaptOutput(output, /*strictKeys:*/ false));
}
