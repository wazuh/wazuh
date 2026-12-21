// SPDX-License-Identifier: AGPL-3.0-or-later
#include <gtest/gtest.h>

#include <pthread.h>

#include <cstdio>
#include <cstdlib>
#include <functional>
#include <initializer_list>
#include <iostream>
#include <limits>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <base/dotPath.hpp>
#include <base/json.hpp>
#include <base/logging.hpp>
#include <base/utils/sanitizers.hpp>

#define GTEST_COUT std::cerr << "[          ] [ INFO ] "

using namespace std;
using namespace json;
class JsonBase : public ::testing::Test
{
protected:
    void SetUp() override { logging::testInit(); }
    void TearDown() override {}
};

class JsonStatic : public ::testing::Test
{
protected:
    void SetUp() override { logging::testInit(); }
    void TearDown() override {}
};

class JsonBuildtime : public ::testing::Test
{
protected:
    void SetUp() override { logging::testInit(); }
    void TearDown() override {}
};

class JsonRuntime : public ::testing::Test
{
protected:
    void SetUp() override { logging::testInit(); }
    void TearDown() override {}
};

class JsonQueryTest : public ::testing::Test
{
protected:
    void SetUp() override { logging::testInit(); }
    void TearDown() override {}
};

class JsonGettersTest : public ::testing::Test
{
protected:
    void SetUp() override { logging::testInit(); }
    void TearDown() override {}
};

class JsonSettersTest : public ::testing::Test
{
protected:
    void SetUp() override { logging::testInit(); }
    void TearDown() override {}
};

class getJsonTest : public ::testing::Test
{
protected:
    void SetUp() override { logging::testInit(); }
    void TearDown() override {}
};

TEST_F(JsonBase, InitializeDefault)
{
    ASSERT_NO_THROW(Json doc;);
    ASSERT_NO_THROW(Json doc {};);
}

TEST_F(JsonBase, InitializeCopy)
{
    Json doc;
    ASSERT_NO_THROW(Json doc2 {doc};);
}

TEST_F(JsonBase, AssignmentCopy)
{
    Json doc;
    ASSERT_NO_THROW(Json doc2 = doc;);
}

TEST_F(JsonBase, InitializeJsonString)
{
    ASSERT_NO_THROW(Json doc {"{\"key\":\"value\"}"};);
    ASSERT_NO_THROW(Json doc {"{}"};);
    ASSERT_THROW(Json doc {"{\"key\":\"value\"}}"};, std::runtime_error);
}

TEST_F(JsonBase, InitializeJsonStringView)
{
    const std::string rawJson = R"({"key":"value"})";
    const std::string_view rawJsonView {rawJson};
    ASSERT_NO_THROW(Json doc {rawJsonView};);

    const std::string rawJsonWithGarbage = std::string {R"({"key":"value"})"} + " trailing";
    const std::string_view boundedView {rawJsonWithGarbage.data(), std::string_view {R"({"key":"value"})"}.size()};
    ASSERT_NO_THROW(Json doc {boundedView};);

    const std::string_view invalidJsonView {R"({"key":"value"}})"};
    ASSERT_THROW(Json doc {invalidJsonView};, std::runtime_error);
}

// TODO: Add more use cases, and add cases once operators and arrays are implemented.
TEST_F(JsonStatic, FormatJsonPath)
{
    auto dotPath = "key.value";
    std::string pointerPath;
    ASSERT_NO_THROW(pointerPath = Json::formatJsonPath(dotPath););
    ASSERT_EQ(pointerPath, "/key/value");

    dotPath = ".key.value";
    ASSERT_NO_THROW(pointerPath = Json::formatJsonPath(dotPath););
    ASSERT_EQ(pointerPath, "/key/value");

    dotPath = ".";
    ASSERT_NO_THROW(pointerPath = Json::formatJsonPath(dotPath););
    ASSERT_EQ(pointerPath, "");

    dotPath = "field.~tmp.field.~tmp";
    ASSERT_NO_THROW(pointerPath = Json::formatJsonPath(dotPath););
    ASSERT_EQ(pointerPath, "/field/~0tmp/field/~0tmp");

    dotPath = "field./tmp.field./tmp";
    ASSERT_NO_THROW(pointerPath = Json::formatJsonPath(dotPath););
    ASSERT_EQ(pointerPath, "/field/~1tmp/field/~1tmp");

    dotPath = "field.~tmp./field./tmp";
    ASSERT_NO_THROW(pointerPath = Json::formatJsonPath(dotPath););
    ASSERT_EQ(pointerPath, "/field/~0tmp/~1field/~1tmp");

    dotPath = "field\\.with.dot";
    ASSERT_NO_THROW(pointerPath = Json::formatJsonPath(dotPath););
    ASSERT_EQ(pointerPath, "/field.with/dot");
}

TEST_F(JsonStatic, FormatJsonPathEscapeParity)
{
    // An escaped backslash is a literal backslash, and the dot after it still separates
    EXPECT_EQ(Json::formatJsonPath("a\\\\.b"), "/a\\/b");
    EXPECT_EQ(Json::formatJsonPath("a\\\\\\.b"), "/a\\.b");
    EXPECT_EQ(Json::formatJsonPath("a\\\\\\\\.b"), "/a\\\\/b");
    EXPECT_EQ(Json::formatJsonPath("a\\.b\\\\.c"), "/a.b\\/c");
    EXPECT_EQ(Json::formatJsonPath("a\\\\"), "/a\\");

    // Other characters need no escape; a trailing lone backslash is dropped
    EXPECT_EQ(Json::formatJsonPath("x.Group(s)"), "/x/Group(s)");
    EXPECT_EQ(Json::formatJsonPath("x.key/part"), "/x/key~1part");
    EXPECT_EQ(Json::formatJsonPath("x.nodes[0]"), "/x/nodes[0]");
    EXPECT_EQ(Json::formatJsonPath("a\\"), "/a");

    // Without dot splitting the input is a raw field name: backslashes are kept
    EXPECT_EQ(Json::formatJsonPath("a\\\\.b", true), "/a\\\\.b");
}

TEST_F(JsonStatic, SetStringOnEscapedBackslashPath)
{
    Json doc {"{}"};
    doc.setString("v", Json::formatJsonPath("a\\\\.b"));
    EXPECT_EQ(doc.str(), R"({"a\\":{"b":"v"}})");

    Json escapedDot {"{}"};
    escapedDot.setString("v", Json::formatJsonPath("a\\.b"));
    EXPECT_EQ(escapedDot.str(), R"({"a.b":"v"})");
}

namespace
{
// Verbatim copy of json::Json::formatJsonPath at 0dfa50613c, used as an oracle; do not modify
std::string legacyFormatJsonPath(std::string_view dotPath, bool skipDot)
{
    // TODO: Handle array indices and pointer path operators.
    std::string ptrPath {dotPath};

    // Some helpers may indicate that the field is root element
    // In this case the path will be defined as "."
    if (!skipDot && "." == ptrPath)
    {
        ptrPath = "";
    }
    else
    {
        // Replace ~ with ~0
        for (auto pos = ptrPath.find('~'); pos != std::string::npos; pos = ptrPath.find('~', pos + 2))
        {
            ptrPath.replace(pos, 1, "~0");
        }

        // Replace / with ~1
        for (auto pos = ptrPath.find('/'); pos != std::string::npos; pos = ptrPath.find('/', pos + 2))
        {
            ptrPath.replace(pos, 1, "~1");
        }

        // Replace . with /
        if (!skipDot)
        {
            std::string result;
            result.reserve(ptrPath.size()); // To avoid unnecessary relocations
            bool prevCharWasSlash = false;

            for (char c : ptrPath)
            {
                if (c == '.' && !prevCharWasSlash)
                {
                    result += '/';
                }
                else if (c != '\\' || ((c == '.' || c == '\\') && prevCharWasSlash))
                {
                    result += c;
                }
                prevCharWasSlash = (c == '\\');
            }
            ptrPath = std::move(result);
        }

        // Add / at the beginning
        if (ptrPath.empty())
        {
            ptrPath = "/";
        }
        else if (ptrPath.front() != '/')
        {
            ptrPath.insert(0, "/");
        }
    }

    return ptrPath;
}

std::string toHex(std::string_view input)
{
    static constexpr char digits[] = "0123456789abcdef";
    std::string out;
    for (unsigned char c : input)
    {
        out += digits[c >> 4];
        out += digits[c & 0x0F];
    }
    return out;
}

// Reference model of formatJsonPath: JSON Pointer escaping, then a backslash escapes the next character
std::string parityFormatJsonPath(std::string_view dotPath, bool skipDot)
{
    if (!skipDot && dotPath == ".")
    {
        return "";
    }

    std::string pointerEscaped;
    for (char c : dotPath)
    {
        pointerEscaped += (c == '~') ? std::string("~0") : (c == '/') ? std::string("~1") : std::string(1, c);
    }

    std::string out = "/";
    if (skipDot)
    {
        out += pointerEscaped;
    }
    else
    {
        for (std::size_t i = 0; i < pointerEscaped.size(); ++i)
        {
            if (pointerEscaped[i] == '\\')
            {
                if (++i < pointerEscaped.size())
                {
                    out += pointerEscaped[i];
                }
            }
            else
            {
                out += (pointerEscaped[i] == '.') ? '/' : pointerEscaped[i];
            }
        }
    }

    // The input may already start with a separator
    return (out.size() > 1 && out[1] == '/') ? out.substr(1) : out;
}

bool hasDoubleBackslash(std::string_view input)
{
    return input.find("\\\\") != std::string_view::npos;
}

// Calls fn with every string of length 0..maxLen over the alphabet
void forEachString(std::string_view alphabet, std::size_t maxLen, const std::function<void(const std::string&)>& fn)
{
    std::vector<std::string> current {""};
    for (std::size_t len = 0; len <= maxLen; ++len)
    {
        std::vector<std::string> next;
        for (const auto& input : current)
        {
            fn(input);
            if (len < maxLen)
            {
                for (char c : alphabet)
                {
                    next.push_back(input + c);
                }
            }
        }
        current = std::move(next);
    }
}
} // namespace

TEST_F(JsonStatic, FormatJsonPathMatchesParityModelExhaustive)
{
    std::size_t cases = 0;
    std::size_t diffs = 0;

    forEachString("a.\\/~",
                  7,
                  [&](const std::string& input)
                  {
                      for (bool skipDot : {false, true})
                      {
                          ++cases;
                          const auto expected = parityFormatJsonPath(input, skipDot);
                          const auto obtained = Json::formatJsonPath(input, skipDot);
                          if (expected != obtained && ++diffs <= 5)
                          {
                              ADD_FAILURE() << "input(hex)=" << toHex(input) << " skipDot=" << skipDot << " expected=["
                                            << expected << "] obtained=[" << obtained << "]";
                          }
                      }
                  });

    ASSERT_EQ(cases, 195312u);
    EXPECT_EQ(diffs, 0u);
}

TEST_F(JsonStatic, FormatJsonPathMatchesLegacyWithoutDoubleBackslash)
{
    std::size_t unchangedDiffs = 0;
    std::size_t changed = 0;

    forEachString("a.\\/~",
                  7,
                  [&](const std::string& input)
                  {
                      for (bool skipDot : {false, true})
                      {
                          if (Json::formatJsonPath(input, skipDot) == legacyFormatJsonPath(input, skipDot))
                          {
                              continue;
                          }

                          // Only paths with an escaped backslash may read differently than before
                          if (hasDoubleBackslash(input) && !skipDot)
                          {
                              ++changed;
                          }
                          else if (++unchangedDiffs <= 5)
                          {
                              ADD_FAILURE() << "input(hex)=" << toHex(input) << " skipDot=" << skipDot;
                          }
                      }
                  });

    EXPECT_EQ(unchangedDiffs, 0u);
    EXPECT_GT(changed, 0u);
}

TEST_F(JsonStatic, FormatJsonPathAgreesWithDotPath)
{
    std::size_t compared = 0;

    forEachString("a.\\",
                  7,
                  [&](const std::string& input)
                  {
                      // Only paths written with the escapes both readers define: "\." and "\\"
                      for (std::size_t i = 0; i < input.size(); ++i)
                      {
                          if (input[i] == '\\')
                          {
                              if (i + 1 == input.size() || (input[i + 1] != '.' && input[i + 1] != '\\'))
                              {
                                  return;
                              }
                              ++i;
                          }
                      }

                      std::optional<DotPath> dotPath;
                      try
                      {
                          dotPath.emplace(input);
                      }
                      catch (const std::runtime_error&)
                      {
                          return;
                      }

                      if (input == ".")
                      {
                          return;
                      }

                      std::string expected;
                      for (const auto& part : dotPath->parts())
                      {
                          expected += "/" + part;
                      }
                      expected = expected.empty() ? "/" : expected;

                      ++compared;
                      EXPECT_EQ(Json::formatJsonPath(input), expected) << "input(hex)=" << toHex(input);
                  });

    EXPECT_GT(compared, 0u);
}

TEST_F(JsonStatic, FormatJsonPathEscapesSpecials)
{
    EXPECT_EQ(Json::formatJsonPath("a/b~c", true), "/a~1b~0c");
    EXPECT_EQ(Json::formatJsonPath("~1", true), "/~01");
    EXPECT_EQ(Json::formatJsonPath("", false), "/");
    EXPECT_EQ(Json::formatJsonPath("", true), "/");
    EXPECT_EQ(Json::formatJsonPath(".", true), "/.");
    EXPECT_EQ(Json::formatJsonPath("a/b.c~d", false), "/a~1b/c~0d");

    const std::string input("a\0/b\xff", 5);
    const std::string expected("/a\0~1b\xff", 7);
    EXPECT_EQ(Json::formatJsonPath(input, true), expected);
}

TEST_F(JsonStatic, FormatJsonPathLargeInputsMatchLegacy)
{
    constexpr std::size_t n = 65536;

    auto repeatTo = [](std::string_view unit, std::size_t size)
    {
        std::string out;
        out.reserve(size + unit.size());
        while (out.size() < size)
        {
            out += unit;
        }
        out.resize(size);
        return out;
    };

    const std::string slashes(n, '/');
    const std::string tildes(n, '~');
    const std::vector<std::string> inputs {slashes, tildes, repeatTo("~/", n), repeatTo("a./~", n)};

    for (const auto& input : inputs)
    {
        for (bool skipDot : {false, true})
        {
            EXPECT_EQ(Json::formatJsonPath(input, skipDot), legacyFormatJsonPath(input, skipDot))
                << "skipDot=" << skipDot << " prefix(hex)=" << toHex(std::string_view {input}.substr(0, 8));
        }
    }

    EXPECT_EQ(Json::formatJsonPath(slashes, true).size(), 1 + 2 * n);
    EXPECT_EQ(Json::formatJsonPath(tildes, true).size(), 1 + 2 * n);
}

TEST_F(JsonBuildtime, Size)
{
    // Empty object
    Json emptyObj {"{}"};
    ASSERT_EQ(emptyObj.size(), 0);

    // Empty array
    Json emptyArr {"[]"};
    ASSERT_EQ(emptyArr.size(), 0);

    // Object
    Json obj {"{\"key\":\"value\"}"};
    ASSERT_EQ(obj.size(), 1);

    // Array
    Json arr {"[\"value\"]"};
    ASSERT_EQ(arr.size(), 1);

    // None object or array
    Json none {"null"};
    ASSERT_THROW(none.size(), std::runtime_error);
}

TEST_F(JsonBuildtime, Null)
{
    Json none {"null"};
    ASSERT_TRUE(none.isNull());
}

TEST_F(JsonBuildtime, Bool)
{
    Json trueVal {"true"};
    ASSERT_TRUE(trueVal.isBool());
    ASSERT_TRUE(trueVal.getBool().value());

    Json falseVal {"false"};
    ASSERT_TRUE(falseVal.isBool());
    ASSERT_FALSE(falseVal.getBool().value());
}

TEST_F(JsonBuildtime, Number)
{
    Json integer {"123"};
    ASSERT_TRUE(integer.isNumber());
    ASSERT_EQ(integer.getInt(), 123);

    Json real {"123.456"};
    ASSERT_TRUE(real.isNumber());
    ASSERT_EQ(real.getDouble(), 123.456);

    Json intAsDouble {"123"};
    ASSERT_TRUE(intAsDouble.isNumber());
    ASSERT_EQ(intAsDouble.getNumberAsDouble(), 123.0);

    Json doubleAsDouble {"123.456"};
    ASSERT_TRUE(doubleAsDouble.isNumber());
    ASSERT_EQ(doubleAsDouble.getNumberAsDouble(), 123.456);
}

TEST_F(JsonBuildtime, String)
{
    Json str {"\"value\""};
    ASSERT_TRUE(str.isString());
    std::string strTmp;
    ASSERT_EQ(json::RetGet::Success, str.getString(strTmp));
    ASSERT_EQ("value", strTmp);
}

TEST_F(JsonBuildtime, Array)
{
    Json arr {"[\"value\"]"};
    ASSERT_TRUE(arr.isArray());
    ASSERT_EQ(arr.size(), 1);
    std::string arrTmp;
    ASSERT_EQ(json::RetGet::Success, arr.getArray().value()[0].getString(arrTmp));
    ASSERT_EQ("value", arrTmp);
}

TEST_F(JsonBuildtime, Object)
{
    Json obj {"{\"key\":\"value\"}"};
    ASSERT_TRUE(obj.isObject());
    ASSERT_EQ(obj.size(), 1);
    ASSERT_EQ(std::get<0>(obj.getObject().value()[0]), "key");
    std::string objTmp;
    ASSERT_EQ(json::RetGet::Success, std::get<1>(obj.getObject().value()[0]).getString(objTmp));
    ASSERT_EQ("value", objTmp);
}

TEST_F(JsonRuntime, InitializeCopyMove)
{
    Json doc;
    ASSERT_NO_THROW(Json doc2 {std::move(doc)};);
}

TEST_F(JsonRuntime, AssignmentCopyMove)
{
    Json doc;
    ASSERT_NO_THROW(Json doc2 = std::move(doc););
}

TEST_F(JsonRuntime, ExistsReportsTheInvalidPointer)
{
    const Json doc {R"({"key":"value"})"};

    try
    {
        doc.exists("key");
        FAIL() << "An invalid pointer did not throw";
    }
    catch (const std::runtime_error& e)
    {
        EXPECT_STREQ(e.what(), "Invalid pointer path 'key'");
    }
}

TEST_F(JsonRuntime, Exists)
{
    // One level deep
    Json doc {"{\"key\":\"value\"}"};
    ASSERT_TRUE(doc.exists("/key"));
    ASSERT_FALSE(doc.exists("/key2"));
    ASSERT_THROW(doc.exists("key"), std::runtime_error);
    ASSERT_THROW(doc.exists(".key"), std::runtime_error);

    // Two levels deep
    doc = Json {"{\"key\":{\"key2\":\"value\"}}"};
    ASSERT_TRUE(doc.exists("/key/key2"));
    ASSERT_FALSE(doc.exists("/key/key3"));
    ASSERT_THROW(doc.exists("key/key2/key3"), std::runtime_error);
    ASSERT_THROW(doc.exists(".key/key2/key3"), std::runtime_error);

    // Three levels deep
    doc = Json {"{\"key\":{\"key2\":{\"key3\":\"value\"}}}"};
    ASSERT_TRUE(doc.exists("/key/key2/key3"));
    ASSERT_FALSE(doc.exists("/key/key2/key4"));
    ASSERT_THROW(doc.exists("key/key2/key3/key4"), std::runtime_error);
    ASSERT_THROW(doc.exists(".key/key2/key3/key4"), std::runtime_error);
}

TEST_F(JsonRuntime, EqualsValue)
{
    Json doc {R"({
        "object": {
            "key": "value"
        },
        "array": [
            "value"
        ],
        "int": 123,
        "real": 123.456,
        "boolT": true,
        "boolF": false,
        "null": null,
        "string": "value",
        "nested": {
            "object": {
                "key": "value"
            },
            "array": [
                "value"
            ],
            "int": 123,
            "real": 123.456,
            "boolT": true,
            "boolF": false,
            "null": null,
            "string": "value"
        }
    })"};

    Json value;

    // Object
    value = Json {"{\"key\":\"value\"}"};
    ASSERT_TRUE(doc.equals("/object", value));
    ASSERT_TRUE(doc.equals("/nested/object", value));

    // Array
    value = Json {"[\"value\"]"};
    ASSERT_TRUE(doc.equals("/array", value));
    ASSERT_TRUE(doc.equals("/nested/array", value));

    // Integer
    value = Json {"123"};
    ASSERT_TRUE(doc.equals("/int", value));
    ASSERT_TRUE(doc.equals("/nested/int", value));

    // Real
    value = Json {"123.456"};
    ASSERT_TRUE(doc.equals("/real", value));
    ASSERT_TRUE(doc.equals("/nested/real", value));

    // Boolean
    value = Json {"true"};
    ASSERT_TRUE(doc.equals("/boolT", value));
    ASSERT_TRUE(doc.equals("/nested/boolT", value));

    value = Json {"false"};
    ASSERT_TRUE(doc.equals("/boolF", value));
    ASSERT_TRUE(doc.equals("/nested/boolF", value));

    // Null
    value = Json {"null"};
    ASSERT_TRUE(doc.equals("/null", value));
    ASSERT_TRUE(doc.equals("/nested/null", value));

    // String
    value = Json {"\"value\""};
    ASSERT_TRUE(doc.equals("/string", value));

    // Wrong pointer
    ASSERT_THROW(doc.equals("object/key", value), std::runtime_error);

    // Non-existent pointer
    ASSERT_FALSE(doc.equals("/non-existent", value));

    // False cases
    // TODO: Iterative comparation of all types
    value = Json {"\"value2\""};
    ASSERT_FALSE(doc.equals("/object", value));
    ASSERT_FALSE(doc.equals("/array", value));
    ASSERT_FALSE(doc.equals("/int", value));
    ASSERT_FALSE(doc.equals("/real", value));
    ASSERT_FALSE(doc.equals("/boolT", value));
    ASSERT_FALSE(doc.equals("/boolF", value));
    ASSERT_FALSE(doc.equals("/null", value));
    ASSERT_FALSE(doc.equals("/string", value));
    ASSERT_FALSE(doc.equals("/nested/object", value));
}

TEST_F(JsonRuntime, EqualsReference)
{
    Json doc {R"({
        "object": {
            "key": "value"
        },
        "array": [
            "value"
        ],
        "int": 123,
        "real": 123.456,
        "boolT": true,
        "boolF": false,
        "null": null,
        "string": "value",
        "nested": {
            "object": {
                "key": "value"
            },
            "array": [
                "value"
            ],
            "int": 123,
            "real": 123.456,
            "boolT": true,
            "boolF": false,
            "null": null,
            "string": "value"
        }
    })"};

    Json value;

    // Object
    ASSERT_TRUE(doc.equals("/object", "/nested/object"));
    ASSERT_TRUE(doc.equals("/nested/object", "/object"));

    // Array
    ASSERT_TRUE(doc.equals("/array", "/nested/array"));
    ASSERT_TRUE(doc.equals("/nested/array", "/array"));

    // Integer
    ASSERT_TRUE(doc.equals("/int", "/nested/int"));
    ASSERT_TRUE(doc.equals("/nested/int", "/int"));

    // Real
    ASSERT_TRUE(doc.equals("/real", "/nested/real"));
    ASSERT_TRUE(doc.equals("/nested/real", "/real"));

    // Boolean
    ASSERT_TRUE(doc.equals("/boolT", "/nested/boolT"));
    ASSERT_TRUE(doc.equals("/nested/boolT", "/boolT"));

    ASSERT_TRUE(doc.equals("/boolF", "/nested/boolF"));
    ASSERT_TRUE(doc.equals("/nested/boolF", "/boolF"));

    // Null
    ASSERT_TRUE(doc.equals("/null", "/nested/null"));
    ASSERT_TRUE(doc.equals("/nested/null", "/null"));

    // String
    ASSERT_TRUE(doc.equals("/string", "/nested/string"));
    ASSERT_TRUE(doc.equals("/nested/string", "/string"));

    // Wrong pointer
    ASSERT_THROW(doc.equals("object/key", "/nested/object"), std::runtime_error);
    ASSERT_THROW(doc.equals("/object", "object/key"), std::runtime_error);

    // Non-existent pointer
    ASSERT_FALSE(doc.equals("/nonexistent", "/nested/object"));
    ASSERT_FALSE(doc.equals("/nested/object", "/nonexistent"));

    // False cases
    // TODO: Iterative comparation of all types
    ASSERT_FALSE(doc.equals("/object", "/array"));
    ASSERT_FALSE(doc.equals("/array", "/object"));
    ASSERT_FALSE(doc.equals("/int", "/real"));
    ASSERT_FALSE(doc.equals("/real", "/int"));
    ASSERT_FALSE(doc.equals("/boolT", "/boolF"));
    ASSERT_FALSE(doc.equals("/boolF", "/boolT"));
    ASSERT_FALSE(doc.equals("/null", "/string"));
    ASSERT_FALSE(doc.equals("/string", "/null"));
    ASSERT_FALSE(doc.equals("/object", "/nested/int"));
    ASSERT_FALSE(doc.equals("/nested/int", "/object"));
}

TEST_F(JsonRuntime, SetValue)
{
    Json expected {R"({
        "object": {
        "key": "value"
        },
        "nested": {
            "object": {
                "key": "value"
            },
            "array": [
                "value"
            ],
            "int": 123,
            "real": 123.456,
            "boolT": true,
            "boolF": false,
            "null": null,
            "string": "value"
        },
        "array": [
            "value"
        ],
        "int": 123,
        "real": 123.456,
        "boolT": true,
        "boolF": false,
        "null": null,
        "string": "value"
    })"};
    Json doc {"{}"};

    // Object
    doc.set("/object", Json {"{\"key\": \"value\"}"});
    ASSERT_TRUE(doc.equals("/object", Json {"{\"key\": \"value\"}"}));
    doc.set("/nested/object", Json {"{\"key\": \"value\"}"});
    ASSERT_TRUE(doc.equals("/nested/object", Json {"{\"key\": \"value\"}"}));

    // Array
    doc.set("/array", Json {"[\"value\"]"});
    ASSERT_TRUE(doc.equals("/array", Json {"[\"value\"]"}));
    doc.set("/nested/array", Json {"[\"value\"]"});
    ASSERT_TRUE(doc.equals("/nested/array", Json {"[\"value\"]"}));

    // Integer
    doc.set("/int", Json {"123"});
    ASSERT_TRUE(doc.equals("/int", Json {"123"}));
    doc.set("/nested/int", Json {"123"});
    ASSERT_TRUE(doc.equals("/nested/int", Json {"123"}));

    // Real
    doc.set("/real", Json {"123.456"});
    ASSERT_TRUE(doc.equals("/real", Json {"123.456"}));
    doc.set("/nested/real", Json {"123.456"});
    ASSERT_TRUE(doc.equals("/nested/real", Json {"123.456"}));

    // Boolean
    doc.set("/boolT", Json {"true"});
    ASSERT_TRUE(doc.equals("/boolT", Json {"true"}));
    doc.set("/nested/boolT", Json {"true"});
    ASSERT_TRUE(doc.equals("/nested/boolT", Json {"true"}));

    doc.set("/boolF", Json {"false"});
    ASSERT_TRUE(doc.equals("/boolF", Json {"false"}));
    doc.set("/nested/boolF", Json {"false"});
    ASSERT_TRUE(doc.equals("/nested/boolF", Json {"false"}));

    // Null
    doc.set("/null", Json {"null"});
    ASSERT_TRUE(doc.equals("/null", Json {"null"}));
    doc.set("/nested/null", Json {"null"});
    ASSERT_TRUE(doc.equals("/nested/null", Json {"null"}));

    // String
    doc.set("/string", Json {"\"value\""});
    ASSERT_TRUE(doc.equals("/string", Json {"\"value\""}));
    doc.set("/nested/string", Json {"\"value\""});
    ASSERT_TRUE(doc.equals("/nested/string", Json {"\"value\""}));

    // Expected
    ASSERT_EQ(expected.str(), doc.str());

    // Wrong pointer
    ASSERT_THROW(doc.set("object/key", Json {"\"value\""}), std::runtime_error);
}

TEST_F(JsonRuntime, SetReference)
{
    Json doc1 {R"({
        "nested": {
            "object": {
                "key": "value"
            },
            "array": [
                "value"
            ],
            "int": 123,
            "real": 123.456,
            "boolT": true,
            "boolF": false,
            "null": null,
            "string": "value"
        }
    })"};

    Json doc2 {R"({
        "nested": {},
        "object": {
            "key": "value"
        },
        "array": [
            "value"
        ],
        "int": 123,
        "real": 123.456,
        "boolT": true,
        "boolF": false,
        "null": null,
        "string": "value"
    })"};

    // Object
    doc1.set("/object", "/nested/object");
    ASSERT_TRUE(doc1.equals("/object", "/nested/object"));
    doc2.set("/nested/object", "/object");
    ASSERT_TRUE(doc2.equals("/nested/object", "/object"));

    // Array
    doc1.set("/array", "/nested/array");
    ASSERT_TRUE(doc1.equals("/array", "/nested/array"));
    doc2.set("/nested/array", "/array");
    ASSERT_TRUE(doc2.equals("/nested/array", "/array"));

    // Integer
    doc1.set("/int", "/nested/int");
    ASSERT_TRUE(doc1.equals("/int", "/nested/int"));
    doc2.set("/nested/int", "/int");
    ASSERT_TRUE(doc2.equals("/nested/int", "/int"));

    // Real
    doc1.set("/real", "/nested/real");
    ASSERT_TRUE(doc1.equals("/real", "/nested/real"));
    doc2.set("/nested/real", "/real");
    ASSERT_TRUE(doc2.equals("/nested/real", "/real"));

    // Boolean
    doc1.set("/boolT", "/nested/boolT");
    ASSERT_TRUE(doc1.equals("/boolT", "/nested/boolT"));
    doc2.set("/nested/boolT", "/boolT");
    ASSERT_TRUE(doc2.equals("/nested/boolT", "/boolT"));

    doc1.set("/boolF", "/nested/boolF");
    ASSERT_TRUE(doc1.equals("/boolF", "/nested/boolF"));
    doc2.set("/nested/boolF", "/boolF");
    ASSERT_TRUE(doc2.equals("/nested/boolF", "/boolF"));

    // Null
    doc1.set("/null", "/nested/null");
    ASSERT_TRUE(doc1.equals("/null", "/nested/null"));
    doc2.set("/nested/null", "/null");
    ASSERT_TRUE(doc2.equals("/nested/null", "/null"));

    // String
    doc1.set("/string", "/nested/string");
    ASSERT_TRUE(doc1.equals("/string", "/nested/string"));
    doc2.set("/nested/string", "/string");
    ASSERT_TRUE(doc2.equals("/nested/string", "/string"));

    // Expected
    ASSERT_EQ(doc1.str(), doc2.str());

    // Wrong pointer
    ASSERT_THROW(doc1.set("object/key", "/nested/object"), std::runtime_error);
    ASSERT_THROW(doc1.set("/object", "object/key"), std::runtime_error);

    // Reference to non-existent object, maps to null
    doc1.set("/object", "/non-existent");
    ASSERT_TRUE(doc1.equals("/object", Json {"null"}));
}

TEST_F(JsonRuntime, PrettyStr)
{
    std::string expected = R"({
    "nested": {
        "object": {
            "key": "value"
        },
        "array": [
            "value"
        ],
        "int": 123,
        "real": 123.456,
        "boolT": true,
        "boolF": false,
        "null": null,
        "string": "value"
    }
})";

    Json doc {expected.c_str()};

    ASSERT_EQ(expected, doc.prettyStr());
}

TEST_F(JsonRuntime, Str)
{
    std::string expected = "{\"nested\":{\"object\":{\"key\":\"value\"},\"array\":["
                           "\"value\"],\"int\":123,\"real\":123.456,\"boolT\":true,"
                           "\"boolF\":false,\"null\":null,\"string\":\"value\"}}";

    Json doc {expected.c_str()};

    ASSERT_EQ(expected, doc.str());
}

/****************************************************************************************/
// Output validity: str()/prettyStr()/str(path) always emit JSON that re-parses
/****************************************************************************************/
namespace
{
// Builds a string from explicit byte values (avoids greedy "\x.." escapes swallowing hex letters).
std::string bytes(std::initializer_list<unsigned int> values)
{
    std::string out;
    out.reserve(values.size());
    for (const auto v : values)
    {
        out.push_back(static_cast<char>(static_cast<unsigned char>(v)));
    }
    return out;
}

// U+FFFD REPLACEMENT CHARACTER encoded in UTF-8: EF BF BD.
const std::string REPLACEMENT = bytes({0xEF, 0xBF, 0xBD});

size_t countReplacements(const std::string& value)
{
    size_t count = 0;
    for (auto pos = value.find(REPLACEMENT); pos != std::string::npos; pos = value.find(REPLACEMENT, pos + 3))
    {
        ++count;
    }
    return count;
}

std::string repeat(const std::string& unit, size_t times)
{
    std::string out;
    out.reserve(unit.size() * times);
    for (size_t i = 0; i < times; ++i)
    {
        out += unit;
    }
    return out;
}
} // namespace

struct SanitizeValueParams
{
    std::string name;
    std::string input;         // raw bytes stored in /s
    size_t inputLen;           // expected fixture length (guards against escape mistakes)
    size_t expectedFffd;       // U+FFFD occurrences in the re-parsed /s
    std::string expectedValue; // exact re-parsed /s
};

class JsonSanitizeValue : public ::testing::TestWithParam<SanitizeValueParams>
{
protected:
    void SetUp() override { logging::testInit(); }
};

TEST_P(JsonSanitizeValue, StrReparses)
{
    const auto& p = GetParam();
    ASSERT_EQ(p.input.size(), p.inputLen);

    Json doc;
    doc.setString(p.input, "/s");
    doc.setInt(1, "/keep");

    const auto out = doc.str();
    std::optional<Json> parsed;
    ASSERT_NO_THROW(parsed.emplace(out)) << "output: " << out;

    ASSERT_EQ(parsed->getInt("/keep"), 1);
    std::string value;
    ASSERT_EQ(RetGet::Success, parsed->getString(value, "/s"));
    EXPECT_EQ(countReplacements(value), p.expectedFffd);
    EXPECT_EQ(value, p.expectedValue);
}

INSTANTIATE_TEST_SUITE_P(
    Json,
    JsonSanitizeValue,
    ::testing::Values(
        // 63 61 66 E9: Latin-1 e-acute is a lone lead byte
        SanitizeValueParams {"LatinOneTail", bytes({0x63, 0x61, 0x66, 0xE9}), 4, 1, "caf" + REPLACEMENT},
        // E2 41 42: 3-byte lead followed by ASCII; the ASCII bytes survive
        SanitizeValueParams {"LeadThenAscii", bytes({0xE2, 0x41, 0x42}), 3, 1, REPLACEMENT + "AB"},
        // ED A0 80: UTF-16 surrogate encoded in UTF-8 (CESU), every byte invalid
        SanitizeValueParams {"Surrogate", bytes({0xED, 0xA0, 0x80}), 3, 3, repeat(REPLACEMENT, 3)},
        // C0 80: overlong encoding of NUL
        SanitizeValueParams {"OverlongNul", bytes({0xC0, 0x80}), 2, 2, repeat(REPLACEMENT, 2)},
        // BB 41: lone continuation byte then ASCII
        SanitizeValueParams {"LoneContinuation", bytes({0xBB, 0x41}), 2, 1, REPLACEMENT + "A"},
        // EF 41: truncated 3-byte sequence then ASCII
        SanitizeValueParams {"TruncatedThenAscii", bytes({0xEF, 0x41}), 2, 1, REPLACEMENT + "A"},
        // BF: lone continuation byte alone
        SanitizeValueParams {"LoneContinuationOnly", bytes({0xBF}), 1, 1, REPLACEMENT},
        // E2 82 AC: valid euro sign, control case, unchanged
        SanitizeValueParams {"ValidEuroUnchanged", bytes({0xE2, 0x82, 0xAC}), 3, 0, bytes({0xE2, 0x82, 0xAC})}),
    [](const ::testing::TestParamInfo<SanitizeValueParams>& info) { return info.param.name; });

TEST(JsonSanitizeKey, StrReparsesWithReplacedKey)
{
    logging::testInit();

    // The key bytes 6B FF go in through a raw JSON Pointer token ("/k" + FF): json::Pointer does not
    // validate UTF-8 in plain (non URI-fragment) pointers, so the member name is stored unvalidated.
    const std::string rawPointer = std::string {"/k"} + bytes({0xFF});
    ASSERT_EQ(rawPointer.size(), 3u);
    const std::string rawKey = bytes({0x6B, 0xFF});

    Json doc;
    doc.setInt(1, rawPointer);
    doc.setInt(2, "/ok");

    // Fixture sanity: the invalid key really is in the document
    const auto fields = doc.getFields();
    ASSERT_TRUE(fields.has_value());
    ASSERT_EQ(fields.value(), (std::vector<std::string> {rawKey, "ok"}));

    const auto out = doc.str();
    std::optional<Json> parsed;
    ASSERT_NO_THROW(parsed.emplace(out)) << "output: " << out;

    const std::string sanitizedKey = "k" + REPLACEMENT;
    ASSERT_EQ(sanitizedKey, bytes({0x6B, 0xEF, 0xBF, 0xBD}));
    const auto parsedFields = parsed->getFields();
    ASSERT_TRUE(parsedFields.has_value());
    EXPECT_EQ(parsedFields.value(), (std::vector<std::string> {sanitizedKey, "ok"}));
    EXPECT_EQ(parsed->getInt("/" + sanitizedKey), 1);
    EXPECT_EQ(parsed->getInt("/ok"), 2);
}

// A sanitized key that would duplicate a sibling name drops its member (value included): the output never carries
// duplicate keys, and a valid key is never renamed or dropped.
class JsonSanitizeKeyCollision : public ::testing::Test
{
protected:
    const std::string sanitizedKey = "k" + REPLACEMENT; // k EF BF BD, what both raw keys sanitize to
    const std::string rawPointerFF = std::string {"/k"} + bytes({0xFF});
    const std::string rawPointerFE = std::string {"/k"} + bytes({0xFE});
    const std::string validPointer = "/" + sanitizedKey;

    void SetUp() override { logging::testInit(); }

    static Json reparse(const std::string& out)
    {
        std::optional<Json> parsed;
        EXPECT_NO_THROW(parsed.emplace(out)) << "output: " << out;
        return parsed.value_or(Json {});
    }

    static std::vector<std::string> fieldsOf(const Json& doc)
    {
        const auto fields = doc.getFields();
        EXPECT_TRUE(fields.has_value());
        return fields.value_or(std::vector<std::string> {});
    }

    static std::string stringAt(const Json& doc, const std::string& path)
    {
        std::string out;
        EXPECT_EQ(doc.getString(out, path), json::RetGet::Success) << path;
        return out;
    }
};

TEST_F(JsonSanitizeKeyCollision, TwoInvalidKeysKeepTheFirst)
{
    Json doc;
    doc.setInt(1, rawPointerFF);
    doc.setInt(2, rawPointerFE);
    doc.setInt(3, "/ok");
    ASSERT_EQ(fieldsOf(doc).size(), 3u);

    const auto parsed = reparse(doc.str());
    EXPECT_EQ(fieldsOf(parsed), (std::vector<std::string> {sanitizedKey, "ok"}));
    EXPECT_EQ(parsed.getInt(validPointer), 1);
    EXPECT_EQ(parsed.getInt("/ok"), 3);
}

TEST_F(JsonSanitizeKeyCollision, ValidKeyBeforeInvalidOneWins)
{
    Json doc;
    doc.setInt(1, validPointer);
    doc.setInt(2, rawPointerFF);
    doc.setInt(3, "/ok");

    const auto parsed = reparse(doc.str());
    EXPECT_EQ(fieldsOf(parsed), (std::vector<std::string> {sanitizedKey, "ok"}));
    EXPECT_EQ(parsed.getInt(validPointer), 1);
    EXPECT_EQ(parsed.getInt("/ok"), 3);
}

TEST_F(JsonSanitizeKeyCollision, ValidKeyAfterInvalidOneWins)
{
    Json doc;
    doc.setInt(1, rawPointerFF);
    doc.setInt(2, validPointer);
    doc.setInt(3, "/ok");

    // The valid key comes later in the object: the sanitized one is still the one dropped
    const auto parsed = reparse(doc.str());
    EXPECT_EQ(fieldsOf(parsed), (std::vector<std::string> {sanitizedKey, "ok"}));
    EXPECT_EQ(parsed.getInt(validPointer), 2);
    EXPECT_EQ(parsed.getInt("/ok"), 3);
}

TEST_F(JsonSanitizeKeyCollision, DroppedMemberSkipsItsNestedValue)
{
    Json doc;
    doc.setInt(0, "/first");
    // The dropped member carries an object with an array and a nested object, all of it must be skipped
    doc.set(rawPointerFF, Json {R"({"a":[1,{"b":2}],"c":"x"})"});
    doc.setInt(5, validPointer);
    doc.setString(bytes({0x63, 0x61, 0x66, 0xE9}), "/last"); // a sanitized value after the dropped member

    const auto parsed = reparse(doc.str());
    EXPECT_EQ(fieldsOf(parsed), (std::vector<std::string> {"first", sanitizedKey, "last"}));
    EXPECT_EQ(parsed.getInt("/first"), 0);
    EXPECT_EQ(parsed.getInt(validPointer), 5);
    EXPECT_EQ(stringAt(parsed, "/last"), "caf" + REPLACEMENT);
    EXPECT_FALSE(parsed.exists("/a"));
    EXPECT_FALSE(parsed.exists(validPointer + "/a"));
}

TEST_F(JsonSanitizeKeyCollision, CollisionOnlyWithinTheSameObject)
{
    Json doc;
    doc.setInt(1, rawPointerFF);
    doc.setInt(2, "/nested" + rawPointerFF); // same raw key in a child object: no collision across objects
    doc.setInt(3, "/nested" + validPointer); // the valid sibling of the nested one wins there

    const auto parsed = reparse(doc.str());
    // getFields() flattens nested members as dotted paths: the nested object keeps a single member
    EXPECT_EQ(fieldsOf(parsed), (std::vector<std::string> {sanitizedKey, "nested." + sanitizedKey}));
    EXPECT_EQ(parsed.getInt(validPointer), 1);
    EXPECT_EQ(parsed.getInt("/nested" + validPointer), 3);
}

TEST_F(JsonSanitizeKeyCollision, PrettyStrAndPathStrDropTheSameMember)
{
    Json doc;
    doc.setInt(1, "/obj" + rawPointerFF);
    doc.setInt(2, "/obj" + rawPointerFE);
    doc.setInt(3, "/obj/ok");

    const auto pretty = reparse(doc.prettyStr());
    EXPECT_EQ(fieldsOf(pretty.getJson("/obj").value_or(Json {})), (std::vector<std::string> {sanitizedKey, "ok"}));
    EXPECT_EQ(pretty.getInt("/obj" + validPointer), 1);

    const auto byPath = doc.str("/obj");
    ASSERT_TRUE(byPath.has_value());
    const auto sub = reparse(byPath.value());
    EXPECT_EQ(fieldsOf(sub), (std::vector<std::string> {sanitizedKey, "ok"}));
    EXPECT_EQ(sub.getInt(validPointer), 1);
    EXPECT_EQ(sub.getInt("/ok"), 3);
}

TEST_F(JsonSanitizeKeyCollision, ObjectsInsideADroppedMemberKeepTheIndexInStep)
{
    // The dropped member holds an object and an array of objects; the objects after it must still be checked
    // against their own sibling names (a desynchronised index would use the skipped objects' sets)
    Json doc;
    doc.set(rawPointerFF, Json {R"({"inner":{"deep":1},"list":[{"a":1},{"b":2}]})"});
    doc.setInt(0, validPointer);
    doc.setInt(1, "/next" + rawPointerFF); // collides with the valid sibling below: dropped
    doc.setInt(2, "/next" + validPointer);
    doc.setInt(3, "/next/keep");
    doc.setInt(4, "/tail" + rawPointerFF); // no valid sibling: kept, sanitized
    doc.setInt(5, "/tail/other");

    for (const auto& out : {doc.str(), doc.prettyStr()})
    {
        const auto parsed = reparse(out);
        EXPECT_EQ(fieldsOf(parsed),
                  (std::vector<std::string> {
                      sanitizedKey, "next." + sanitizedKey, "next.keep", "tail." + sanitizedKey, "tail.other"}))
            << out;
        EXPECT_EQ(parsed.getInt(validPointer), 0);
        EXPECT_EQ(parsed.getInt("/next" + validPointer), 2);
        EXPECT_EQ(parsed.getInt("/next/keep"), 3);
        EXPECT_EQ(parsed.getInt("/tail" + validPointer), 4);
        EXPECT_EQ(parsed.getInt("/tail/other"), 5);
    }
}

TEST_F(JsonSanitizeKeyCollision, DroppedEmptyAndLastMembers)
{
    // Empty containers as the dropped value, and a dropped member in last position, close the skip cleanly
    Json doc;
    doc.setObject("/a" + rawPointerFF);
    doc.setObject("/a" + validPointer);
    doc.setArray("/b" + rawPointerFF);
    doc.setInt(1, "/b" + validPointer);
    doc.setInt(2, "/c/keep");
    doc.set("/c" + rawPointerFF, Json {R"([{"x":[]},[]])"});
    doc.setInt(3, "/c" + validPointer);

    const auto parsed = reparse(doc.str());
    // getFields() lists leaves only: the kept empty object under "a" is checked with isObject()
    EXPECT_EQ(fieldsOf(parsed), (std::vector<std::string> {"b." + sanitizedKey, "c.keep", "c." + sanitizedKey}));
    EXPECT_TRUE(parsed.isObject("/a" + validPointer));
    EXPECT_EQ(parsed.getInt("/b" + validPointer), 1);
    EXPECT_EQ(parsed.getInt("/c/keep"), 2);
    EXPECT_EQ(parsed.getInt("/c" + validPointer), 3);
}

TEST_F(JsonSanitizeKeyCollision, DuplicateValidKeysAreNotTouched)
{
    // Two valid duplicate keys (possible in a parsed document) stay as they were: only sanitized keys are policed
    const std::string raw = R"({"d":1,"d":2,"v":"caf)" + bytes({0xE9}) + R"("})";
    const Json doc {raw};
    ASSERT_EQ(fieldsOf(doc), (std::vector<std::string> {"d", "d", "v"}));

    const auto out = doc.str();
    EXPECT_NE(out.find(R"("d":1,"d":2)"), std::string::npos) << out;
    const auto parsed = reparse(out);
    EXPECT_EQ(stringAt(parsed, "/v"), "caf" + REPLACEMENT);
}

TEST_F(JsonRuntime, PrettyStrAndPathStrSanitize)
{
    const auto input = bytes({0x63, 0x61, 0x66, 0xE9});
    ASSERT_EQ(input.size(), 4u);
    const std::string expected = "caf" + REPLACEMENT;

    Json doc;
    doc.setString(input, "/a");

    // prettyStr()
    const auto pretty = doc.prettyStr();
    std::optional<Json> parsedPretty;
    ASSERT_NO_THROW(parsedPretty.emplace(pretty)) << "output: " << pretty;
    std::string value;
    ASSERT_EQ(RetGet::Success, parsedPretty->getString(value, "/a"));
    EXPECT_EQ(value, expected);

    // str(path)
    const auto atPath = doc.str("/a");
    ASSERT_TRUE(atPath.has_value());
    std::optional<Json> parsedPath;
    ASSERT_NO_THROW(parsedPath.emplace(atPath.value())) << "output: " << atPath.value();
    std::string scalar;
    ASSERT_EQ(RetGet::Success, parsedPath->getString(scalar));
    EXPECT_EQ(scalar, expected);
}

TEST_F(JsonRuntime, StrNonFiniteDoubleAsNull)
{
    Json doc;
    doc.setDouble(std::numeric_limits<double>::infinity(), "/p");
    doc.setDouble(-std::numeric_limits<double>::infinity(), "/n");
    doc.setDouble(std::numeric_limits<double>::quiet_NaN(), "/q");
    doc.setDouble(1.5, "/d");

    const auto out = doc.str();
    std::optional<Json> parsed;
    ASSERT_NO_THROW(parsed.emplace(out)) << "output: " << out;

    EXPECT_TRUE(parsed->isNull("/p"));
    EXPECT_TRUE(parsed->isNull("/n"));
    EXPECT_TRUE(parsed->isNull("/q"));
    ASSERT_TRUE(parsed->getDouble("/d").has_value());
    EXPECT_EQ(parsed->getDouble("/d").value(), 1.5);
}

struct TruncatedTailParams
{
    std::string name;
    std::string tail; // incomplete multibyte sequence at the very end of the string
    size_t tailLen;
};

// One lead byte per rapidjson UTF8 range type (2, 3, 4, 5, 6, 10, 11) plus partial continuations, so every entry of
// the continuation-length table is exercised. The string is 65535 bytes so its copy lands at the edge of a fresh
// 64 KiB allocator chunk: with the base writer, ASAN reports the overread for every tail that needs more bytes than
// the terminator.
const std::vector<TruncatedTailParams> TRUNCATED_TAILS {
    {"C3", bytes({0xC3}), 1},
    {"E2", bytes({0xE2}), 1},
    {"E2_82", bytes({0xE2, 0x82}), 2},
    {"F0", bytes({0xF0}), 1},
    {"F0_9F", bytes({0xF0, 0x9F}), 2},
    {"F0_9F_98", bytes({0xF0, 0x9F, 0x98}), 3},
    {"E0", bytes({0xE0}), 1},
    {"ED", bytes({0xED}), 1},
    {"EF", bytes({0xEF}), 1},
    {"F1", bytes({0xF1}), 1},
    {"F4", bytes({0xF4}), 1},
    {"F4_8F", bytes({0xF4, 0x8F}), 2},
};

constexpr size_t TRUNCATED_TOTAL_LEN = 65535;

std::string truncatedTailName(const ::testing::TestParamInfo<TruncatedTailParams>& info)
{
    return info.param.name;
}

class JsonSanitizeTruncatedTail : public ::testing::TestWithParam<TruncatedTailParams>
{
protected:
    void SetUp() override { logging::testInit(); }
};

TEST_P(JsonSanitizeTruncatedTail, StrReparses)
{
    const auto& p = GetParam();
    ASSERT_EQ(p.tail.size(), p.tailLen);

    const std::string body(TRUNCATED_TOTAL_LEN - p.tailLen, 'a');
    const std::string input = body + p.tail;
    ASSERT_EQ(input.size(), TRUNCATED_TOTAL_LEN);

    // Fresh document whose only string value is the input: its copy lands at the edge of a fresh 64 KiB chunk.
    Json doc;
    doc.setString(input, "/s");

    const auto out = doc.str();
    std::optional<Json> parsed;
    ASSERT_NO_THROW(parsed.emplace(out));

    std::string value;
    ASSERT_EQ(RetGet::Success, parsed->getString(value, "/s"));
    EXPECT_EQ(countReplacements(value), p.tailLen);
    EXPECT_EQ(value, body + repeat(REPLACEMENT, p.tailLen));
}

INSTANTIATE_TEST_SUITE_P(Json, JsonSanitizeTruncatedTail, ::testing::ValuesIn(TRUNCATED_TAILS), truncatedTailName);

// Same tails as member names: the engine builds keys from event content (parse_kv, kvdb, rename), and the writer
// decodes keys exactly like values.
class JsonSanitizeTruncatedKeyTail : public ::testing::TestWithParam<TruncatedTailParams>
{
protected:
    void SetUp() override { logging::testInit(); }
};

TEST_P(JsonSanitizeTruncatedKeyTail, StrReparses)
{
    const auto& p = GetParam();
    ASSERT_EQ(p.tail.size(), p.tailLen);

    const std::string body(TRUNCATED_TOTAL_LEN - p.tailLen, 'a');
    const std::string key = body + p.tail;
    ASSERT_EQ(key.size(), TRUNCATED_TOTAL_LEN);

    // The raw pointer token is copied as the member name: the first allocation of a fresh document.
    Json doc;
    doc.setInt(1, "/" + key);
    const auto fields = doc.getFields();
    ASSERT_TRUE(fields.has_value());
    ASSERT_EQ(fields.value(), (std::vector<std::string> {key}));

    const auto out = doc.str();
    std::optional<Json> parsed;
    ASSERT_NO_THROW(parsed.emplace(out));

    const auto parsedFields = parsed->getFields();
    ASSERT_TRUE(parsedFields.has_value());
    ASSERT_EQ(parsedFields->size(), 1u);
    EXPECT_EQ(countReplacements(parsedFields->front()), p.tailLen);
    EXPECT_EQ(parsedFields->front(), body + repeat(REPLACEMENT, p.tailLen));
}

INSTANTIATE_TEST_SUITE_P(Json, JsonSanitizeTruncatedKeyTail, ::testing::ValuesIn(TRUNCATED_TAILS), truncatedTailName);

TEST_F(JsonRuntime, StrValidUnchanged)
{
    // Leading BOM (EF BB BF) + "x" + euro (E2 82 AC), valid UTF-8 that must not be altered.
    const std::string validString = bytes({0xEF, 0xBB, 0xBF, 0x78, 0xE2, 0x82, 0xAC});
    ASSERT_EQ(validString.size(), 7u);

    Json doc;
    doc.setString(validString, "/s");
    doc.setInt(42, "/i");
    doc.setInt(-7, "/neg");
    doc.setDouble(1.5, "/d");
    doc.setDouble(-0.25, "/nested/d");
    doc.setString("plain", "/nested/obj/k");
    doc.appendString("first", "/nested/arr");
    doc.appendString("second", "/nested/arr");
    doc.setBool(true, "/nested/t");
    doc.setNull("/nested/z");

    // The writer targets ASCII, so non-ASCII code points are emitted as \uXXXX (uppercase hex).
    const std::string expected =
        R"({"s":"\uFEFFx\u20AC","i":42,"neg":-7,"d":1.5,)"
        R"("nested":{"d":-0.25,"obj":{"k":"plain"},"arr":["first","second"],"t":true,"z":null}})";

    EXPECT_EQ(doc.str(), expected);
}

TEST_F(JsonRuntime, StrValidAfterFallback)
{
    // Euro (E2 82 AC) + BOM (EF BB BF): valid UTF-8 in a document that also needs the fallback (non-finite double).
    const std::string validString = bytes({0xE2, 0x82, 0xAC, 0xEF, 0xBB, 0xBF});
    ASSERT_EQ(validString.size(), 6u);

    Json doc;
    doc.setDouble(std::numeric_limits<double>::infinity(), "/x");
    doc.setString(validString, "/s");

    const auto out = doc.str();
    std::optional<Json> parsed;
    ASSERT_NO_THROW(parsed.emplace(out)) << "output: " << out;

    EXPECT_TRUE(parsed->isNull("/x"));
    std::string value;
    ASSERT_EQ(RetGet::Success, parsed->getString(value, "/s"));
    EXPECT_EQ(value, validString);
}
// Checking basic functionality of str from path method
TEST_F(JsonRuntime, strFromPath)
{
    std::string expected =
        R"({
            "field": "value",
            "nested": {
                "object": {
                    "key": "value"
                },
                "array": [
                    "value1",
                    "value2",
                    "value3",
                    "value4"
                ],
                "int": 123,
                "float": 123.456,
                "boolT": true,
                "boolF": false,
                "null": null
            }
        })";

    Json doc {expected.c_str()};

    ASSERT_EQ(doc.str("/field"), "\"value\"");
    ASSERT_EQ(doc.str("/nested/object"), "{\"key\":\"value\"}");
    ASSERT_EQ(doc.str("/nested/array"), "[\"value1\",\"value2\",\"value3\",\"value4\"]");
    ASSERT_EQ(doc.str("/nested/int"), "123");
    ASSERT_EQ(doc.str("/nested/float"), "123.456");
    ASSERT_EQ(doc.str("/nested/boolT"), "true");
    ASSERT_EQ(doc.str("/nested/boolF"), "false");
    ASSERT_EQ(doc.str("/nested/null"), "null");
}

// Cheking that returns nullopt when no present but correct field format
TEST_F(JsonRuntime, strFromPathNotPresentField)
{
    std::string expected =
        R"({
            "NotSearchedField": "value",
            "nested":
            {
                "object": {"SearchedField": "value"},
                "array": ["SearchedField"]
            }
        })";

    Json doc {expected.c_str()};

    ASSERT_EQ(doc.str("/SearchedField"), std::nullopt);
    ASSERT_EQ(doc.str("/nested/object/SearchedField"), "\"value\"");
}

// Cheking that throws runtime_error when no valid pointer
TEST_F(JsonRuntime, strFromPathNotCorrectPointer)
{
    std::string expected =
        R"({
            "Field": "value"
        })";

    Json doc {expected.c_str()};

    ASSERT_THROW(doc.str("Field"), std::runtime_error);
    ASSERT_THROW(doc.str("-/Field"), std::runtime_error);
    ASSERT_THROW(doc.str("-Field"), std::runtime_error);
    ASSERT_EQ(doc.str("/Field"), "\"value\"");
}

// return various stages of nested objects
TEST_F(JsonRuntime, strFromPathNestedObjects)
{
    std::string expected =
        R"({
            "A":
            {
                "B":
                {
                    "C":
                    {
                        "D":
                        {
                            "key": "value"
                        }
                    }
                }
            }
        })";

    Json doc {expected.c_str()};

    ASSERT_EQ(doc.str("/A"), "{\"B\":{\"C\":{\"D\":{\"key\":\"value\"}}}}");
    ASSERT_EQ(doc.str("/A/B"), "{\"C\":{\"D\":{\"key\":\"value\"}}}");
    ASSERT_EQ(doc.str("/A/B/C"), "{\"D\":{\"key\":\"value\"}}");
    ASSERT_EQ(doc.str("/A/B/C/D"), "{\"key\":\"value\"}");
    ASSERT_EQ(doc.str("/D"), std::nullopt);
}

/****************************************************************************************/
// QUERY
/****************************************************************************************/
TEST_F(JsonQueryTest, TypeName)
{
    // Root objs
    Json nullObj {"null"};
    Json boolObj {"true"};
    Json numberObj {"123"};
    Json stringObj {"\"string\""};
    Json arrayObj {"[1, 2, 3]"};
    Json objectObj {"{\"key\": \"value\"}"};

    ASSERT_EQ(nullObj.typeName(), "null");
    ASSERT_EQ(boolObj.typeName(), "bool");
    ASSERT_EQ(numberObj.typeName(), "number");
    ASSERT_EQ(stringObj.typeName(), "string");
    ASSERT_EQ(arrayObj.typeName(), "array");
    ASSERT_EQ(objectObj.typeName(), "object");
    // Nested objs
    Json nestedNullObj {"{\"key\": null}"};
    Json nestedBoolObj {"{\"key\": true}"};
    Json nestedNumberObj {"{\"key\": 123}"};
    Json nestedStringObj {"{\"key\": \"string\"}"};
    Json nestedArrayObj {"{\"key\": [1, 2, 3]}"};
    Json nestedObjectObj {"{\"key\": {\"key\": \"value\"}}"};

    ASSERT_EQ(nestedNullObj.typeName("/key"), "null");
    ASSERT_EQ(nestedBoolObj.typeName("/key"), "bool");
    ASSERT_EQ(nestedNumberObj.typeName("/key"), "number");
    ASSERT_EQ(nestedStringObj.typeName("/key"), "string");
    ASSERT_EQ(nestedArrayObj.typeName("/key"), "array");
    ASSERT_EQ(nestedObjectObj.typeName("/key"), "object");

    // Invalid pointers
    ASSERT_THROW(nestedNullObj.typeName("key"), std::runtime_error);
    // Field not found
    ASSERT_THROW(nestedNullObj.typeName("/notFound"), std::runtime_error);
}

TEST_F(JsonQueryTest, Type)
{
    // Root objs
    Json nullObj {"null"};
    Json boolObj {"true"};
    Json numberObj {"123"};
    Json stringObj {"\"string\""};
    Json arrayObj {"[1, 2, 3]"};
    Json objectObj {"{\"key\": \"value\"}"};

    ASSERT_EQ(nullObj.type(), Json::Type::Null);
    ASSERT_EQ(boolObj.type(), Json::Type::Boolean);
    ASSERT_EQ(numberObj.type(), Json::Type::Number);
    ASSERT_EQ(stringObj.type(), Json::Type::String);
    ASSERT_EQ(arrayObj.type(), Json::Type::Array);
    ASSERT_EQ(objectObj.type(), Json::Type::Object);

    // Nested objs
    Json nestedNullObj {"{\"key\": null}"};
    Json nestedBoolObj {"{\"key\": true}"};
    Json nestedNumberObj {"{\"key\": 123}"};
    Json nestedStringObj {"{\"key\": \"string\"}"};
    Json nestedArrayObj {"{\"key\": [1, 2, 3]}"};
    Json nestedObjectObj {"{\"key\": {\"key\": \"value\"}}"};

    ASSERT_EQ(nestedNullObj.type("/key"), Json::Type::Null);
    ASSERT_EQ(nestedBoolObj.type("/key"), Json::Type::Boolean);
    ASSERT_EQ(nestedNumberObj.type("/key"), Json::Type::Number);
    ASSERT_EQ(nestedStringObj.type("/key"), Json::Type::String);
    ASSERT_EQ(nestedArrayObj.type("/key"), Json::Type::Array);
    ASSERT_EQ(nestedObjectObj.type("/key"), Json::Type::Object);

    // Invalid pointer
    ASSERT_THROW(nestedObjectObj.type("invalid"), std::runtime_error);
    // field not found
    ASSERT_THROW(nestedObjectObj.type("/invalid"), std::runtime_error);
}

TEST_F(JsonQueryTest, validate)
{
    // Schema
    Json validSchema {R"({"type": "object"})"};
    Json invalidSchema {R"({"type": "invalid"})"};

    // Valid
    Json validObj {"{\"key\": \"value\"}"};
    Json invalidObj {"[\"key\"]"};

    std::optional<base::Error> error;
    ASSERT_NO_THROW(error = validObj.validate(validSchema));
    ASSERT_FALSE(error.has_value());

    ASSERT_NO_THROW(error = invalidObj.validate(validSchema));
    ASSERT_TRUE(error.has_value());

    // Invalid schema
    ASSERT_NO_THROW(error = validObj.validate(invalidSchema));
    ASSERT_TRUE(error.has_value());
}

/****************************************************************************************/
// GETTERS
/****************************************************************************************/
TEST_F(JsonGettersTest, GetString)
{
    // Success cases
    Json jObjStr {R"({
        "nested": "value"
    })"};
    Json jStr {"\"value\""};
    std::string got;
    ASSERT_EQ(json::RetGet::Success, jObjStr.getString(got, "/nested"));
    ASSERT_EQ("value", got);
    ASSERT_EQ(json::RetGet::Success, jStr.getString(got));
    ASSERT_EQ("value", got);

    // Failure cases
    std::vector<Json> failureCases = {Json {R"({
                "nested": 123
            })"},
                                      Json {"123"},
                                      Json {R"({
                "nested": 123.456
            })"},
                                      Json {"123.456"},
                                      Json {R"({
                "nested": true
            })"},
                                      Json {"true"},
                                      Json {R"({
                "nested": false
            })"},
                                      Json {"false"},
                                      Json {R"({
                "nested": null
            })"},
                                      Json {"null"},
                                      Json {R"({
                "nested": {
                    "key": "value"
                }
            })"},
                                      Json {R"({
                "key": "value"
            })"},
                                      Json {R"({
                "nested": [
                    "value"
                ]
            })"},
                                      Json {"[\"value\"]"}};

    for (auto i = 0; i < failureCases.size(); i++)
    {
        if (i % 2 == 0)
        {
            ASSERT_NE(json::RetGet::Success, failureCases[i].getString(got, "/nested"));
        }
        else
        {
            ASSERT_NE(json::RetGet::Success, failureCases[i].getString(got));
        }
    }

    // Wrong pointer
    ASSERT_THROW(json::PointerPath("object/key"), std::runtime_error);
}

TEST_F(JsonGettersTest, GetStringTemplateStringView)
{
    Json doc {R"({"name": "hello", "num": 42, "nested": {"key": "world"}, "empty": ""})"};

    // Success: top-level string
    {
        std::string_view out;
        PointerPath path("/name");
        ASSERT_EQ(RetGet::Success, doc.getString(out, path));
        ASSERT_EQ("hello", out);
    }

    // Success: nested string
    {
        std::string_view out;
        PointerPath path("/nested/key");
        ASSERT_EQ(RetGet::Success, doc.getString(out, path));
        ASSERT_EQ("world", out);
    }

    // Success: empty string
    {
        std::string_view out;
        PointerPath path("/empty");
        ASSERT_EQ(RetGet::Success, doc.getString(out, path));
        ASSERT_TRUE(out.empty());
    }

    // NotFound: path does not exist
    {
        std::string_view out;
        PointerPath path("/nonexistent");
        ASSERT_EQ(RetGet::NotFound, doc.getString(out, path));
    }

    // WrongType: path points to a number
    {
        std::string_view out;
        PointerPath path("/num");
        ASSERT_EQ(RetGet::WrongType, doc.getString(out, path));
    }

    // Zero-copy check: string_view points into the document's buffer
    {
        std::string_view out;
        PointerPath path("/name");
        doc.getString(out, path);
        ASSERT_NE(nullptr, out.data());
        ASSERT_EQ(out.size(), 5u);
    }
}

TEST_F(JsonGettersTest, GetStringTemplateString)
{
    Json doc {R"({"name": "hello", "num": 42, "nested": {"key": "world"}, "empty": ""})"};

    // Success: top-level string
    {
        std::string out;
        PointerPath path("/name");
        ASSERT_EQ(RetGet::Success, doc.getString(out, path));
        ASSERT_EQ("hello", out);
    }

    // Success: nested string
    {
        std::string out;
        PointerPath path("/nested/key");
        ASSERT_EQ(RetGet::Success, doc.getString(out, path));
        ASSERT_EQ("world", out);
    }

    // Success: empty string
    {
        std::string out;
        PointerPath path("/empty");
        ASSERT_EQ(RetGet::Success, doc.getString(out, path));
        ASSERT_TRUE(out.empty());
    }

    // NotFound: path does not exist
    {
        std::string out;
        PointerPath path("/nonexistent");
        ASSERT_EQ(RetGet::NotFound, doc.getString(out, path));
    }

    // WrongType: path points to a number
    {
        std::string out;
        PointerPath path("/num");
        ASSERT_EQ(RetGet::WrongType, doc.getString(out, path));
    }

    // Out is an independent copy (modifying it doesn't affect the document)
    {
        std::string out;
        PointerPath path("/name");
        doc.getString(out, path);
        out[0] = 'X';
        std::string original;
        ASSERT_EQ(json::RetGet::Success, doc.getString(original, "/name"));
        ASSERT_EQ("hello", original);
    }
}

TEST_F(JsonGettersTest, GetStringTemplateWrongTypes)
{
    Json doc {R"({"bool": true, "null": null, "arr": [1,2], "obj": {"a":1}, "num": 3.14})"};

    // All non-string types should return WrongType
    std::vector<std::string> paths = {"/bool", "/null", "/arr", "/obj", "/num"};
    for (const auto& p : paths)
    {
        PointerPath pp(p);

        std::string_view sv;
        ASSERT_EQ(RetGet::WrongType, doc.getString(sv, pp)) << "string_view failed for " << p;

        std::string s;
        ASSERT_EQ(RetGet::WrongType, doc.getString(s, pp)) << "string failed for " << p;
    }
}

TEST_F(JsonGettersTest, GetInt)
{
    // Success cases
    Json jObjInt {R"({
        "nested": 123
    })"};
    Json jInt {"123"};
    std::optional<int> got;
    ASSERT_NO_THROW(got = jObjInt.getInt("/nested"));
    ASSERT_TRUE(got.has_value());
    ASSERT_EQ(123, got.value());
    ASSERT_NO_THROW(got = jInt.getInt());
    ASSERT_TRUE(got.has_value());
    ASSERT_EQ(123, got.value());

    // Failure cases
    std::vector<Json> failureCases = {Json {R"({
                "nested": "value"
            })"},
                                      Json {"\"value\""},
                                      Json {R"({
                "nested": 123.456
            })"},
                                      Json {"123.456"},
                                      Json {R"({
                "nested": true
            })"},
                                      Json {"true"},
                                      Json {R"({
                "nested": false
            })"},
                                      Json {"false"},
                                      Json {R"({
                "nested": null
            })"},
                                      Json {"null"},
                                      Json {R"({
                "nested": {
                    "key": "value"
                }
            })"},
                                      Json {R"({
                "key": "value"
            })"},
                                      Json {R"({
                "nested": [
                    "value"
                ]
            })"},
                                      Json {"[\"value\"]"}};

    for (auto i = 0; i < failureCases.size(); i++)
    {
        if (i % 2 == 0)
        {
            ASSERT_NO_THROW(got = failureCases[i].getInt("/nested"));
            ASSERT_FALSE(got.has_value());
        }
        else
        {
            ASSERT_NO_THROW(got = failureCases[i].getInt());
            ASSERT_FALSE(got.has_value());
        }
    }

    // Wrong pointer
    ASSERT_THROW(jObjInt.getInt("object/key"), std::runtime_error);
}

TEST_F(JsonGettersTest, GetInt64)
{
    // Success cases
    Json jObjInt64 {R"({
        "nested": 123
    })"};
    Json jInt64 {"123"};
    std::optional<int64_t> got;
    ASSERT_NO_THROW(got = jObjInt64.getInt64("/nested"));
    ASSERT_TRUE(got.has_value());
    ASSERT_EQ(123, got.value());
    ASSERT_NO_THROW(got = jInt64.getInt64());
    ASSERT_TRUE(got.has_value());
    ASSERT_EQ(123, got.value());

    // Failure cases
    std::vector<Json> failureCases = {Json {R"({
                "nested": "value"
            })"},
                                      Json {"\"value\""},
                                      Json {R"({
                "nested": 123.456
            })"},
                                      Json {"123.456"},
                                      Json {R"({
                "nested": true
            })"},
                                      Json {"true"},
                                      Json {R"({
                "nested": false
            })"},
                                      Json {"false"},
                                      Json {R"({
                "nested": null
            })"},
                                      Json {"null"},
                                      Json {R"({
                "nested": {
                    "key": "value"
                }
            })"},
                                      Json {R"({
                "key": "value"
            })"},
                                      Json {R"({
                "nested": [
                    "value"
                ]
            })"},
                                      Json {"[\"value\"]"}};

    for (auto i = 0; i < failureCases.size(); i++)
    {
        if (i % 2 == 0)
        {
            ASSERT_NO_THROW(got = failureCases[i].getInt64("/nested"));
            ASSERT_FALSE(got.has_value());
        }
        else
        {
            ASSERT_NO_THROW(got = failureCases[i].getInt64());
            ASSERT_FALSE(got.has_value());
        }
    }

    // Wrong pointer
    ASSERT_THROW(jObjInt64.getInt64("object/key"), std::runtime_error);
}

// Test parameter for check if path if empty [should pass, input json str, path]
class IntAsInt64 : public ::testing::TestWithParam<int64_t>
{
};

TEST_P(IntAsInt64, IntAsInt64)
{
    auto number = GetParam();
    Json inputJson {fmt::format(R"({{"a":{}}})", number).c_str()};

    ASSERT_TRUE(inputJson.isNumber("/a"));
    if (number > std::numeric_limits<int>::max() || number < std::numeric_limits<int>::min())
    {
        ASSERT_TRUE(inputJson.getInt64("/a").has_value());
        ASSERT_EQ(inputJson.getInt64("/a").value(), number);
    }
    else
    {
        ASSERT_TRUE(inputJson.getInt("/a").has_value());
        ASSERT_EQ(inputJson.getInt("/a").value(), number);
    }

    ASSERT_TRUE(inputJson.getIntAsInt64("/a").has_value());
    ASSERT_EQ(inputJson.getIntAsInt64("/a").value(), number);
}

INSTANTIATE_TEST_SUITE_P(Json,
                         IntAsInt64,
                         ::testing::Values(0,
                                           1,
                                           2,
                                           3,
                                           static_cast<int64_t>(std::numeric_limits<int32_t>::max()) + 10,
                                           static_cast<int64_t>(std::numeric_limits<int32_t>::min()) - 10));

TEST_F(JsonGettersTest, GetFloat)
{
    // Success cases
    Json jObjReal {R"({
        "nested": 123.456
    })"};
    Json jReal {"123.456"};
    std::optional<float_t> got;
    ASSERT_NO_THROW(got = jObjReal.getFloat("/nested"));
    ASSERT_TRUE(got.has_value());
    ASSERT_EQ(float_t(123.456), got.value());
    ASSERT_NO_THROW(got = jReal.getFloat());
    ASSERT_TRUE(got.has_value());
    ASSERT_EQ(float_t(123.456), got.value());

    // Failure cases
    std::vector<Json> failureCases = {Json {R"({
                "nested": "value"
            })"},
                                      Json {"\"value\""},
                                      Json {R"({
                "nested": 123
            })"},
                                      Json {"123"},
                                      Json {R"({
                "nested": true
            })"},
                                      Json {"true"},
                                      Json {R"({
                "nested": false
            })"},
                                      Json {"false"},
                                      Json {R"({
                "nested": null
            })"},
                                      Json {"null"},
                                      Json {R"({
                "nested": {
                    "key": "value"
                }
            })"},
                                      Json {R"({
                "key": "value"
            })"},
                                      Json {R"({
                "nested": [
                    "value"
                ]
            })"},
                                      Json {"[\"value\"]"}};

    for (auto i = 0; i < failureCases.size(); i++)
    {
        if (i % 2 == 0)
        {
            ASSERT_NO_THROW(got = failureCases[i].getFloat("/nested"));
            ASSERT_FALSE(got.has_value());
        }
        else
        {
            ASSERT_NO_THROW(got = failureCases[i].getFloat());
            ASSERT_FALSE(got.has_value());
        }
    }

    // Wrong pointer
    ASSERT_THROW(jObjReal.getDouble("object/key"), std::runtime_error);
}

TEST_F(JsonGettersTest, GetDouble)
{
    // Success cases
    Json jObjReal {R"({
        "nested": 123.456
    })"};
    Json jReal {"123.456"};
    std::optional<double_t> got;
    ASSERT_NO_THROW(got = jObjReal.getDouble("/nested"));
    ASSERT_TRUE(got.has_value());
    ASSERT_EQ(123.456, got.value());
    ASSERT_NO_THROW(got = jReal.getDouble());
    ASSERT_TRUE(got.has_value());
    ASSERT_EQ(123.456, got.value());

    // Failure cases
    std::vector<Json> failureCases = {Json {R"({
                "nested": "value"
            })"},
                                      Json {"\"value\""},
                                      Json {R"({
                "nested": 123
            })"},
                                      Json {"123"},
                                      Json {R"({
                "nested": true
            })"},
                                      Json {"true"},
                                      Json {R"({
                "nested": false
            })"},
                                      Json {"false"},
                                      Json {R"({
                "nested": null
            })"},
                                      Json {"null"},
                                      Json {R"({
                "nested": {
                    "key": "value"
                }
            })"},
                                      Json {R"({
                "key": "value"
            })"},
                                      Json {R"({
                "nested": [
                    "value"
                ]
            })"},
                                      Json {"[\"value\"]"}};

    for (auto i = 0; i < failureCases.size(); i++)
    {
        if (i % 2 == 0)
        {
            ASSERT_NO_THROW(got = failureCases[i].getDouble("/nested"));
            ASSERT_FALSE(got.has_value());
        }
        else
        {
            ASSERT_NO_THROW(got = failureCases[i].getDouble());
            ASSERT_FALSE(got.has_value());
        }
    }

    // Wrong pointer
    ASSERT_THROW(jObjReal.getDouble("object/key"), std::runtime_error);
}

TEST_F(JsonGettersTest, GetBool)
{
    // Success cases
    Json jObjBool {R"({
        "nested": true
    })"};
    Json jBool {"true"};
    std::optional<bool> got;
    ASSERT_NO_THROW(got = jObjBool.getBool("/nested"));
    ASSERT_TRUE(got.has_value());
    ASSERT_TRUE(got.value());
    ASSERT_NO_THROW(got = jBool.getBool());
    ASSERT_TRUE(got.has_value());
    ASSERT_TRUE(got.value());

    Json jObjBool2 {R"({
        "nested": false
    })"};
    Json jBool2 {"false"};
    ASSERT_NO_THROW(got = jObjBool2.getBool("/nested"));
    ASSERT_TRUE(got.has_value());
    ASSERT_FALSE(got.value());
    ASSERT_NO_THROW(got = jBool2.getBool());
    ASSERT_TRUE(got.has_value());
    ASSERT_FALSE(got.value());

    // Failure cases
    std::vector<Json> failureCases = {Json {R"({
                "nested": "value"
            })"},
                                      Json {"\"value\""},
                                      Json {R"({
                "nested": 123
            })"},
                                      Json {"123"},
                                      Json {R"({
                "nested": 123.456
            })"},
                                      Json {"123.456"},
                                      Json {R"({
                "nested": {
                    "key": "value"
                }
            })"},
                                      Json {R"({
                "key": "value"
            })"},
                                      Json {R"({
                "nested": [
                    "value"
                ]
            })"},
                                      Json {"[\"value\"]"}};

    for (auto i = 0; i < failureCases.size(); i++)
    {
        if (i % 2 == 0)
        {
            ASSERT_NO_THROW(got = failureCases[i].getBool("/nested"));
            ASSERT_FALSE(got.has_value());
        }
        else
        {
            ASSERT_NO_THROW(got = failureCases[i].getBool());
            ASSERT_FALSE(got.has_value());
        }
    }

    // Wrong pointer
    ASSERT_THROW(jObjBool.getBool("object/key"), std::runtime_error);
}

TEST_F(JsonGettersTest, GetArray)
{
    // Success cases
    Json jObjArray {R"({
        "nested": [
            "value1",
            "value2"
        ]
    })"};
    Json jArray {"[\"value1\", \"value2\"]"};
    std::optional<std::vector<Json>> got;
    ASSERT_NO_THROW(got = jObjArray.getArray("/nested"));
    ASSERT_TRUE(got.has_value());
    ASSERT_EQ(2, got.value().size());
    std::string tmp;
    ASSERT_EQ(json::RetGet::Success, got.value()[0].getString(tmp));
    ASSERT_EQ("value1", tmp);
    ASSERT_EQ(json::RetGet::Success, got.value()[1].getString(tmp));
    ASSERT_EQ("value2", tmp);
    ASSERT_NO_THROW(got = jArray.getArray());
    ASSERT_TRUE(got.has_value());
    ASSERT_EQ(2, got.value().size());
    ASSERT_EQ(json::RetGet::Success, got.value()[0].getString(tmp));
    ASSERT_EQ("value1", tmp);
    ASSERT_EQ(json::RetGet::Success, got.value()[1].getString(tmp));
    ASSERT_EQ("value2", tmp);

    // Failure cases
    std::vector<Json> failureCases = {Json {R"({
                "nested": "value"
            })"},
                                      Json {"\"value\""},
                                      Json {R"({
                "nested": 123
            })"},
                                      Json {"123"},
                                      Json {R"({
                "nested": 123.456
            })"},
                                      Json {"123.456"},
                                      Json {R"({
                "nested": true
            })"},
                                      Json {"true"},
                                      Json {R"({
                "nested": false
            })"},
                                      Json {"false"},
                                      Json {R"({
                "nested": null
            })"},
                                      Json {"null"},
                                      Json {R"({
                "nested": {
                    "key": "value"
                }
            })"},
                                      Json {R"({
                "key": "value"
            })"}};

    for (auto i = 0; i < failureCases.size(); i++)
    {
        if (i % 2 == 0)
        {
            ASSERT_NO_THROW(got = failureCases[i].getArray("/nested"));
            ASSERT_FALSE(got.has_value());
        }
        else
        {
            ASSERT_NO_THROW(got = failureCases[i].getArray());
            ASSERT_FALSE(got.has_value());
        }
    }

    // Wrong pointer
    ASSERT_THROW(jObjArray.getArray("object/key"), std::runtime_error);
}

TEST_F(JsonGettersTest, GetObject)
{
    // Success cases
    Json jObjObject {R"({
        "nested": {
            "key1": "value1",
            "key2": "value2"
        }
    })"};
    Json jObject {R"({
        "key1": "value1",
        "key2": "value2"
    })"};
    std::optional<std::vector<std::tuple<std::string, Json>>> got;
    ASSERT_NO_THROW(got = jObjObject.getObject("/nested"));
    ASSERT_TRUE(got.has_value());
    ASSERT_EQ(2, got.value().size());
    ASSERT_EQ("key1", std::get<0>(got.value()[0]));
    std::string tmp;
    ASSERT_EQ(json::RetGet::Success, std::get<1>(got.value()[0]).getString(tmp));
    ASSERT_EQ("value1", tmp);
    ASSERT_EQ("key2", std::get<0>(got.value()[1]));
    ASSERT_EQ(json::RetGet::Success, std::get<1>(got.value()[1]).getString(tmp));
    ASSERT_EQ("value2", tmp);
    ASSERT_NO_THROW(got = jObject.getObject());
    ASSERT_TRUE(got.has_value());
    ASSERT_EQ(2, got.value().size());
    ASSERT_EQ("key1", std::get<0>(got.value()[0]));
    ASSERT_EQ(json::RetGet::Success, std::get<1>(got.value()[0]).getString(tmp));
    ASSERT_EQ("value1", tmp);
    ASSERT_EQ("key2", std::get<0>(got.value()[1]));
    ASSERT_EQ(json::RetGet::Success, std::get<1>(got.value()[1]).getString(tmp));
    ASSERT_EQ("value2", tmp);

    // Failure cases
    std::vector<Json> failureCases = {Json {R"({
                "nested": "value"
            })"},
                                      Json {"\"value\""},
                                      Json {R"({
                "nested": 123
            })"},
                                      Json {"123"},
                                      Json {R"({
                "nested": 123.456
            })"},
                                      Json {"123.456"},
                                      Json {R"({
                "nested": true
            })"},
                                      Json {"true"},
                                      Json {R"({
                "nested": false
            })"},
                                      Json {"false"},
                                      Json {R"({
                "nested": null
            })"},
                                      Json {"null"},
                                      Json {R"({
                "nested": ["value"]
            })"},
                                      Json {R"([
                "value"
            ])"}};

    for (auto i = 0; i < failureCases.size(); i++)
    {
        if (i % 2 == 0)
        {
            ASSERT_NO_THROW(got = failureCases[i].getObject("/nested"));
            ASSERT_FALSE(got.has_value());
        }
        else
        {
            ASSERT_NO_THROW(got = failureCases[i].getObject());
            ASSERT_FALSE(got.has_value());
        }
    }

    // Wrong pointer
    ASSERT_THROW(jObjObject.getObject("object/key"), std::runtime_error);
}

TEST_F(JsonGettersTest, GetJson)
{
    // Success cases
    Json source(R"({
        "string": "value",
        "number": 123,
        "bool": true,
        "null": null,
        "array": ["value1", "value2"],
        "object": {
            "key1": "value1",
            "key2": "value2"
        }
    })");

    Json expected;
    std::optional<Json> got;

    // String
    ASSERT_NO_THROW(got = source.getJson("/string"));
    ASSERT_TRUE(got.has_value());
    expected = Json("\"value\"");
    ASSERT_EQ(expected, got.value());

    // Number
    ASSERT_NO_THROW(got = source.getJson("/number"));
    ASSERT_TRUE(got.has_value());
    expected = Json("123");
    ASSERT_EQ(expected, got.value());

    // Boolean
    ASSERT_NO_THROW(got = source.getJson("/bool"));
    ASSERT_TRUE(got.has_value());
    expected = Json("true");
    ASSERT_EQ(expected, got.value());

    // Null
    ASSERT_NO_THROW(got = source.getJson("/null"));
    ASSERT_TRUE(got.has_value());
    expected = Json("null");
    ASSERT_EQ(expected, got.value());

    // Array
    ASSERT_NO_THROW(got = source.getJson("/array"));
    ASSERT_TRUE(got.has_value());
    expected = Json(R"([
        "value1",
        "value2"
    ])");
    ASSERT_EQ(expected, got.value());

    // Object
    ASSERT_NO_THROW(got = source.getJson("/object"));
    ASSERT_TRUE(got.has_value());
    expected = Json(R"({
        "key1": "value1",
        "key2": "value2"
    })");
    ASSERT_EQ(expected, got.value());

    // Root
    ASSERT_NO_THROW(got = source.getJson());
    ASSERT_TRUE(got.has_value());
    expected = json::Json {source};
    ASSERT_EQ(expected, got.value());

    // Non-existing pointer
    ASSERT_NO_THROW(got = source.getJson("/nonexistent"));
    ASSERT_FALSE(got.has_value());

    // Wrong pointer
    ASSERT_THROW(source.getJson("object/key"), std::runtime_error);
}

/****************************************************************************************/
// SETTERS
/****************************************************************************************/
// Every token is a member name: an all-digit token is never an array index, also on a new document (Null root)
TEST(JsonMemberSettersTest, NumericTokensAreMembers)
{
    Json doc;
    doc.setStringAsMembers("v", "/123");
    doc.setStringAsMembers("w", "/a/0");
    doc.setNullAsMembers("/a/7/b");
    EXPECT_EQ(doc, Json {R"({"123":"v","a":{"0":"w","7":{"b":null}}})"});

    // The same path through setString takes the token as an index
    Json indexed;
    indexed.setString("v", "/3");
    EXPECT_TRUE(indexed.isArray());
}

TEST(JsonMemberSettersTest, NamesBehaveAsSetString)
{
    for (const auto* path : {"/a", "/a/b", "/a~1b/c~0d", "/0123"})
    {
        Json members;
        Json plain;
        members.setStringAsMembers("v", path);
        plain.setString("v", path);
        EXPECT_EQ(members, plain) << path;
    }
}

// Like setString with a name token: an existing object keeps its members, a scalar on the way becomes an object
TEST(JsonMemberSettersTest, ExistingNodes)
{
    Json doc {R"({"a":{"x":"1"},"s":"scalar"})"};
    doc.setStringAsMembers("2", "/a/5");
    doc.setNullAsMembers("/s/9");
    EXPECT_EQ(doc, Json {R"({"a":{"x":"1","5":"2"},"s":{"9":null}})"});

    Json root {R"("scalar")"};
    root.setStringAsMembers("v", "/1");
    EXPECT_EQ(root, Json {R"({"1":"v"})"});
}

// "-" keeps its JSON Pointer meaning on an existing array (append); on any other node it is a member name
TEST(JsonMemberSettersTest, DashToken)
{
    Json doc {R"({"arr":[1]})"};
    doc.setStringAsMembers("v", "/arr/-");
    doc.setStringAsMembers("w", "/obj/-");
    EXPECT_EQ(doc, Json {R"({"arr":[1,"v"],"obj":{"-":"w"}})"});
}

TEST(JsonMemberSettersTest, InvalidPathThrows)
{
    Json doc;
    EXPECT_THROW(doc.setStringAsMembers("v", "/a/~2"), std::runtime_error);
    EXPECT_THROW(doc.setNullAsMembers("a"), std::runtime_error);
    EXPECT_EQ(doc, Json {});
}

TEST_F(JsonSettersTest, SetString)
{
    Json jObjString {R"({
        "nested": "value"
    })"};
    Json jString {"\"value\""};
    Json jEmpty {};
    Json jObjEmpty {};
    std::string tmp;
    ASSERT_NO_THROW(jObjString.setString("newValue", "/nested"));
    ASSERT_EQ(json::RetGet::Success, jObjString.getString(tmp, "/nested"));
    ASSERT_EQ("newValue", tmp);
    ASSERT_NO_THROW(jString.setString("newValue"));
    ASSERT_EQ(json::RetGet::Success, jString.getString(tmp));
    ASSERT_EQ("newValue", tmp);
    ASSERT_NO_THROW(jEmpty.setString("newValue"));
    ASSERT_EQ(json::RetGet::Success, jEmpty.getString(tmp));
    ASSERT_EQ("newValue", tmp);
    ASSERT_NO_THROW(jObjEmpty.setString("newValue", "/nested"));
    ASSERT_EQ(json::RetGet::Success, jObjEmpty.getString(tmp, "/nested"));
    ASSERT_EQ("newValue", tmp);
    ASSERT_NO_THROW(jObjString.setString("newValue", ""));
    ASSERT_EQ(json::RetGet::Success, jObjString.getString(tmp));
    ASSERT_EQ("newValue", tmp);

    // Invalid pointer
    ASSERT_THROW(jObjString.setString("newValue", "object/key"), std::runtime_error);
}

TEST_F(JsonSettersTest, SetInt)
{
    Json jObjInt {R"({
        "nested": 123
    })"};
    Json jInt {"123"};
    Json jEmpty {};
    Json jObjEmpty {};
    ASSERT_NO_THROW(jObjInt.setInt(456, "/nested"));
    ASSERT_EQ(456, jObjInt.getInt("/nested").value());
    ASSERT_NO_THROW(jInt.setInt(456));
    ASSERT_EQ(456, jInt.getInt().value());
    ASSERT_NO_THROW(jEmpty.setInt(456));
    ASSERT_EQ(456, jEmpty.getInt().value());
    ASSERT_NO_THROW(jObjEmpty.setInt(456, "/nested"));
    ASSERT_EQ(456, jObjEmpty.getInt("/nested").value());

    // Invalid pointer
    ASSERT_THROW(jObjInt.setInt(456, "object/key"), std::runtime_error);
}

TEST_F(JsonSettersTest, SetInt64)
{
    Json jObjInt64 {R"({
        "nested": 9223372036854775807
    })"};
    Json jInt {"9223372036854775807"};
    Json jEmpty {};
    Json jObjEmpty {};
    ASSERT_NO_THROW(jObjInt64.setInt64(9223372036854775807, "/nested"));
    ASSERT_EQ(9223372036854775807, jObjInt64.getInt64("/nested").value());
    ASSERT_NO_THROW(jInt.setInt64(9223372036854775807));
    ASSERT_EQ(9223372036854775807, jInt.getInt64().value());
    ASSERT_NO_THROW(jEmpty.setInt64(9223372036854775807));
    ASSERT_EQ(9223372036854775807, jEmpty.getInt64().value());
    ASSERT_NO_THROW(jObjEmpty.setInt64(9223372036854775807, "/nested"));
    ASSERT_EQ(9223372036854775807, jObjEmpty.getInt64("/nested").value());

    // Invalid pointer
    ASSERT_THROW(jObjInt64.setInt64(9223372036854775808ull, "object/key"), std::runtime_error);
}

TEST_F(JsonSettersTest, SetUint64)
{
    Json jObjUint64 {R"({
        "nested": 18446744073709551615
    })"};
    Json jUint {"18446744073709551615"};
    Json jEmpty {};
    Json jObjEmpty {};

    // Maximum uint64_t value
    ASSERT_NO_THROW(jObjUint64.setUint64(18446744073709551615ULL, "/nested"));
    ASSERT_EQ(18446744073709551615ULL, jObjUint64.getUint64("/nested").value());
    ASSERT_NO_THROW(jUint.setUint64(18446744073709551615ULL));
    ASSERT_EQ(18446744073709551615ULL, jUint.getUint64().value());
    ASSERT_NO_THROW(jEmpty.setUint64(18446744073709551615ULL));
    ASSERT_EQ(18446744073709551615ULL, jEmpty.getUint64().value());
    ASSERT_NO_THROW(jObjEmpty.setUint64(18446744073709551615ULL, "/nested"));
    ASSERT_EQ(18446744073709551615ULL, jObjEmpty.getUint64("/nested").value());

    // Zero value
    ASSERT_NO_THROW(jObjUint64.setUint64(0, "/nested"));
    ASSERT_EQ(0ULL, jObjUint64.getUint64("/nested").value());

    // Invalid pointer
    ASSERT_THROW(jObjUint64.setUint64(12345, "object/key"), std::runtime_error);
}

TEST_F(JsonSettersTest, SetFloat)
{
    Json jObjFloat {R"({
        "nested": 123.456
    })"};
    Json jDouble {"123.456"};
    Json jEmpty {};
    Json jObjEmpty {};
    ASSERT_NO_THROW(jObjFloat.setFloat(789.012, "/nested"));
    ASSERT_EQ(float_t(789.012), jObjFloat.getFloat("/nested").value());
    ASSERT_NO_THROW(jObjFloat.setFloat(789.012));
    ASSERT_EQ(float_t(789.012), jObjFloat.getFloat().value());
    ASSERT_NO_THROW(jEmpty.setFloat(789.012));
    ASSERT_EQ(float_t(789.012), jEmpty.getFloat().value());
    ASSERT_NO_THROW(jObjEmpty.setFloat(789.012, "/nested"));
    ASSERT_EQ(float_t(789.012), jObjEmpty.getFloat("/nested").value());

    // Invalid pointer
    ASSERT_THROW(jObjFloat.setFloat(789.012, "object/key"), std::runtime_error);
}

TEST_F(JsonSettersTest, SetDouble)
{
    Json jObjDouble {R"({
        "nested": 123.456
    })"};
    Json jDouble {"123.456"};
    Json jEmpty {};
    Json jObjEmpty {};
    ASSERT_NO_THROW(jObjDouble.setDouble(789.012, "/nested"));
    ASSERT_EQ(789.012, jObjDouble.getDouble("/nested").value());
    ASSERT_NO_THROW(jDouble.setDouble(789.012));
    ASSERT_EQ(789.012, jDouble.getDouble().value());
    ASSERT_NO_THROW(jEmpty.setDouble(789.012));
    ASSERT_EQ(789.012, jEmpty.getDouble().value());
    ASSERT_NO_THROW(jObjEmpty.setDouble(789.012, "/nested"));
    ASSERT_EQ(789.012, jObjEmpty.getDouble("/nested").value());

    // Invalid pointer
    ASSERT_THROW(jObjDouble.setDouble(789.012, "object/key"), std::runtime_error);
}

TEST_F(JsonSettersTest, SetBool)
{
    Json jObjBool {R"({
        "nested": true
    })"};
    Json jBool {"true"};
    Json jEmpty {};
    Json jObjEmpty {};
    ASSERT_NO_THROW(jObjBool.setBool(false, "/nested"));
    ASSERT_EQ(false, jObjBool.getBool("/nested").value());
    ASSERT_NO_THROW(jBool.setBool(false));
    ASSERT_EQ(false, jBool.getBool().value());
    ASSERT_NO_THROW(jEmpty.setBool(false));
    ASSERT_EQ(false, jEmpty.getBool().value());
    ASSERT_NO_THROW(jObjEmpty.setBool(false, "/nested"));
    ASSERT_EQ(false, jObjEmpty.getBool("/nested").value());

    // Invalid pointer
    ASSERT_THROW(jObjBool.setBool(false, "object/key"), std::runtime_error);
}

TEST_F(JsonSettersTest, SetArray)
{
    Json jObjArray {R"({
        "nested": ["value"]
    })"};
    Json jArray {R"([
        "value"
    ])"};
    Json jEmpty {};
    Json jObjEmpty {};
    ASSERT_NO_THROW(jObjArray.setArray("/nested"));
    ASSERT_TRUE(jObjArray.isArray("/nested"));
    ASSERT_EQ(0, jObjArray.size("/nested"));
    ASSERT_NO_THROW(jArray.setArray());
    ASSERT_TRUE(jArray.isArray());
    ASSERT_EQ(0, jArray.size());
    ASSERT_NO_THROW(jEmpty.setArray());
    ASSERT_TRUE(jEmpty.isArray());
    ASSERT_EQ(0, jEmpty.size());
    ASSERT_NO_THROW(jObjEmpty.setArray("/nested"));
    ASSERT_TRUE(jObjEmpty.isArray("/nested"));
    ASSERT_EQ(0, jObjEmpty.size("/nested"));

    // Invalid pointer
    ASSERT_THROW(jObjArray.setArray("object/key"), std::runtime_error);
}

TEST_F(JsonSettersTest, SetObject)
{
    Json jObjObject {R"({
        "nested": {
            "key": "value"
        }
    })"};
    Json jObject {R"({
        "key": "value"
    })"};
    Json jEmpty {};
    Json jObjEmpty {};
    ASSERT_NO_THROW(jObjObject.setObject("/nested"));
    ASSERT_TRUE(jObjObject.isObject("/nested"));
    ASSERT_EQ(0, jObjObject.size("/nested"));
    ASSERT_NO_THROW(jObject.setObject());
    ASSERT_TRUE(jObject.isObject());
    ASSERT_EQ(0, jObject.size());
    ASSERT_NO_THROW(jEmpty.setObject());
    ASSERT_TRUE(jEmpty.isObject());
    ASSERT_EQ(0, jEmpty.size());
    ASSERT_NO_THROW(jObjEmpty.setObject("/nested"));
    ASSERT_TRUE(jObjEmpty.isObject("/nested"));
    ASSERT_EQ(0, jObjEmpty.size("/nested"));

    // Invalid pointer
    ASSERT_THROW(jObjObject.setObject("object/key"), std::runtime_error);
}

TEST_F(JsonSettersTest, AppendString)
{
    Json jObjString {R"({
        "nested": ["value"]
    })"};
    Json jObjStringOverwrite {R"({
        "nested": 1
    })"};
    Json jString {"[\"value\"]"};
    Json jStringOverwrite {"1"};
    Json jEmpty {};
    Json jObjEmpty {};
    ASSERT_NO_THROW(jObjString.appendString("value2", "/nested"));
    ASSERT_EQ(jObjString.size("/nested"), 2);
    std::string tmp;
    ASSERT_EQ(json::RetGet::Success, jObjString.getString(tmp, "/nested/0"));
    ASSERT_EQ("value", tmp);
    ASSERT_EQ(json::RetGet::Success, jObjString.getString(tmp, "/nested/1"));
    ASSERT_EQ("value2", tmp);
    ASSERT_NO_THROW(jObjStringOverwrite.appendString("value2", "/nested"));
    ASSERT_EQ(jObjStringOverwrite.size("/nested"), 1);
    ASSERT_EQ(json::RetGet::Success, jObjStringOverwrite.getString(tmp, "/nested/0"));
    ASSERT_EQ("value2", tmp);
    ASSERT_NO_THROW(jString.appendString("value2"));
    ASSERT_EQ(jString.size(), 2);
    ASSERT_EQ(json::RetGet::Success, jString.getString(tmp, "/0"));
    ASSERT_EQ("value", tmp);
    ASSERT_EQ(json::RetGet::Success, jString.getString(tmp, "/1"));
    ASSERT_EQ("value2", tmp);
    ASSERT_NO_THROW(jStringOverwrite.appendString("value2"));
    ASSERT_EQ(jStringOverwrite.size(), 1);
    ASSERT_EQ(json::RetGet::Success, jStringOverwrite.getString(tmp, "/0"));
    ASSERT_EQ("value2", tmp);
    ASSERT_NO_THROW(jEmpty.appendString("value2"));
    ASSERT_EQ(jEmpty.size(), 1);
    ASSERT_EQ(json::RetGet::Success, jEmpty.getString(tmp, "/0"));
    ASSERT_EQ("value2", tmp);
    ASSERT_NO_THROW(jObjEmpty.appendString("value2", "/nested"));
    ASSERT_EQ(jObjEmpty.size("/nested"), 1);
    ASSERT_EQ(json::RetGet::Success, jObjEmpty.getString(tmp, "/nested/0"));
    ASSERT_EQ("value2", tmp);

    // Invalid pointer
    ASSERT_THROW(jObjString.appendString("object/key", "value2"), std::runtime_error);
}

TEST_F(JsonSettersTest, Append)
{
    Json jString {"\"value\""};
    Json jNumber {"1"};
    Json jBool {"true"};
    Json jArray {"[\"value\"]"};
    Json jObject {"{\"key\": \"value\"}"};
    Json jEmpty {"null"};

    Json source {"[]"};
    Json sourceNested {"{\"nested\": []}"};

    // String
    ASSERT_NO_THROW(source.appendJson(jString));
    ASSERT_EQ(source.size(), 1);
    std::string tmp;
    ASSERT_EQ(json::RetGet::Success, source.getString(tmp, "/0"));
    ASSERT_EQ("value", tmp);
    ASSERT_NO_THROW(sourceNested.appendJson(jString, "/nested"));
    ASSERT_EQ(sourceNested.size("/nested"), 1);
    ASSERT_EQ(json::RetGet::Success, sourceNested.getString(tmp, "/nested/0"));
    ASSERT_EQ("value", tmp);

    // Number
    ASSERT_NO_THROW(source.appendJson(jNumber));
    ASSERT_EQ(source.size(), 2);
    ASSERT_EQ(source.getInt("/1").value(), 1);
    ASSERT_NO_THROW(sourceNested.appendJson(jNumber, "/nested"));
    ASSERT_EQ(sourceNested.size("/nested"), 2);
    ASSERT_EQ(sourceNested.getInt("/nested/1").value(), 1);

    // Bool
    ASSERT_NO_THROW(source.appendJson(jBool));
    ASSERT_EQ(source.size(), 3);
    ASSERT_EQ(source.getBool("/2").value(), true);
    ASSERT_NO_THROW(sourceNested.appendJson(jBool, "/nested"));
    ASSERT_EQ(sourceNested.size("/nested"), 3);
    ASSERT_EQ(sourceNested.getBool("/nested/2").value(), true);

    // Array
    ASSERT_NO_THROW(source.appendJson(jArray));
    ASSERT_EQ(source.size(), 4);
    ASSERT_EQ(source.getArray("/3").value(), jArray.getArray().value());
    ASSERT_NO_THROW(sourceNested.appendJson(jArray, "/nested"));
    ASSERT_EQ(sourceNested.size("/nested"), 4);
    ASSERT_EQ(sourceNested.getArray("/nested/3").value(), jArray.getArray().value());

    // Object
    ASSERT_NO_THROW(source.appendJson(jObject));
    ASSERT_EQ(source.size(), 5);
    ASSERT_EQ(source.getObject("/4").value(), jObject.getObject().value());
    ASSERT_NO_THROW(sourceNested.appendJson(jObject, "/nested"));
    ASSERT_EQ(sourceNested.size("/nested"), 5);
    ASSERT_EQ(sourceNested.getObject("/nested/4").value(), jObject.getObject().value());

    // Empty
    ASSERT_NO_THROW(source.appendJson(jEmpty));
    ASSERT_EQ(source.size(), 6);
    ASSERT_EQ(source.getJson("/5").value(), jEmpty);
    ASSERT_NO_THROW(sourceNested.appendJson(jEmpty, "/nested"));
    ASSERT_EQ(sourceNested.size("/nested"), 6);
    ASSERT_EQ(sourceNested.getJson("/nested/5").value(), jEmpty);

    // Non-existing pointer
    ASSERT_NO_THROW(source.appendJson(jString, "/non-existing"));
    ASSERT_EQ(source.size("/non-existing"), 1);
    ASSERT_EQ(json::RetGet::Success, source.getString(tmp, "/non-existing/0"));
    ASSERT_EQ("value", tmp);

    // Invalid pointer
    ASSERT_THROW(source.appendJson(jString, "invalid"), std::runtime_error);
}

TEST_F(JsonSettersTest, Erase)
{
    Json jObj {R"({
        "nested": {
            "key": "value"
        }
    })"};
    ASSERT_TRUE(jObj.erase("/nested/key"));
    ASSERT_EQ(jObj.size("/nested"), 0);
    ASSERT_FALSE(jObj.erase("/nested/key"));
    ASSERT_TRUE(jObj.erase());
    ASSERT_TRUE(jObj.isNull());

    // Invalid pointer
    ASSERT_THROW(jObj.erase("object/key"), std::runtime_error);
}

TEST_F(JsonSettersTest, EraseTakesTheWholeLastTokenAsTheMemberName)
{
    using namespace std::string_view_literals;

    // Compared as text: Json equality matches each member by name and does not see a duplicated one
    Json jObj {R"({"a":1,"a\u0000b":2,"c\u0000d":4,"nested":{"a":1,"a\u0000b":2},"arr":[0,1,2],"objs":[{"k":1,"j":2}],)"
               R"("zero":{"0":1},"":3})"};
    auto state = jObj.str();
    const auto erased = [&jObj, &state](std::string_view path, const char* after)
    {
        EXPECT_TRUE(jObj.erase(path)) << path;
        EXPECT_EQ(jObj.str(), Json {after}.str()) << path;
        state = jObj.str();
    };
    // A failed erase returns false and leaves the document as it was
    const auto kept = [&jObj, &state](std::string_view path)
    {
        EXPECT_FALSE(jObj.erase(path)) << path;
        EXPECT_EQ(jObj.str(), state) << path;
    };

    erased(
        "/a\0b"sv,
        R"({"a":1,"c\u0000d":4,"nested":{"a":1,"a\u0000b":2},"arr":[0,1,2],"objs":[{"k":1,"j":2}],"zero":{"0":1},"":3})");
    // The member named by the part before the NUL is not a match
    kept("/a\0b"sv);
    erased("/nested/a\0b"sv,
           R"({"a":1,"c\u0000d":4,"nested":{"a":1},"arr":[0,1,2],"objs":[{"k":1,"j":2}],"zero":{"0":1},"":3})");
    // A URI fragment decodes %00 to a NUL inside the name
    erased("#/c%00d", R"({"a":1,"nested":{"a":1},"arr":[0,1,2],"objs":[{"k":1,"j":2}],"zero":{"0":1},"":3})");
    // The root fragment has no token to erase
    kept("#");

    // Tokens without a NUL and array indexes behave as before
    erased("/arr/1", R"({"a":1,"nested":{"a":1},"arr":[0,2],"objs":[{"k":1,"j":2}],"zero":{"0":1},"":3})");
    kept("/arr/2");
    kept("/arr/-");
    kept("/arr/x");
    kept("/a/b");
    kept("/missing/a");
    erased("/zero/0", R"({"a":1,"nested":{"a":1},"arr":[0,2],"objs":[{"k":1,"j":2}],"zero":{},"":3})");
    erased("/nested/a", R"({"a":1,"nested":{},"arr":[0,2],"objs":[{"k":1,"j":2}],"zero":{},"":3})");
    erased("/objs/0/k", R"({"a":1,"nested":{},"arr":[0,2],"objs":[{"j":2}],"zero":{},"":3})");
    erased("/", R"({"a":1,"nested":{},"arr":[0,2],"objs":[{"j":2}],"zero":{}})");
    erased("/arr/0", R"({"a":1,"nested":{},"arr":[2],"objs":[{"j":2}],"zero":{}})");
    erased("/arr/0", R"({"a":1,"nested":{},"arr":[],"objs":[{"j":2}],"zero":{}})");
}

TEST_F(JsonSettersTest, MergeObjRootRecursive)
{
    Json jObjSrc {R"({
        "event": {
            "category": ["network", "other_type"],
            "kind": "alert"
        }
    })"};

    Json jObjDst {R"({
        "event": {
            "category": ["networkOne"],
            "end": "yesteday",
            "kind": "event",
            "module": "suricata",
            "severity": "low",
            "start": "yesteday"
        }
    })"};

    Json jObjExpected {R"({
        "event": {
            "category": ["networkOne", "network", "other_type"],
            "end": "yesteday",
            "kind": "alert",
            "module": "suricata",
            "severity": "low",
            "start": "yesteday"
        }
    })"};

    ASSERT_NO_THROW(jObjDst.merge(json::RECURSIVE, jObjSrc));
    ASSERT_EQ(jObjDst, jObjExpected);
}

TEST_F(JsonSettersTest, MergeObjRootWithoutRecursive)
{
    Json jObjSrc {R"({
        "event": {
            "category": ["network", "other_type"],
            "kind": "alert"
        }
    })"};

    Json jObjDst {R"({
        "event": {
            "category": ["networkOne"],
            "end": "yesteday",
            "kind": "event",
            "module": "suricata",
            "severity": "low",
            "start": "yesteday"
        }
    })"};

    Json jObjExpected {R"({
        "event": {
            "category": ["network", "other_type"],
            "kind": "alert"
        }
    })"};

    ASSERT_NO_THROW(jObjDst.merge(json::NOT_RECURSIVE, jObjSrc));
    ASSERT_EQ(jObjDst, jObjExpected);
}

TEST_F(JsonSettersTest, MergeObjEventRef)
{
    Json jObjSrc {R"({
        "category": ["network", "other_type"],
        "kind": "alert"
    })"};

    Json jObjDst {R"({
        "event": {
            "category": ["networkOne"],
            "end": "yesteday",
            "kind": "event",
            "module": "suricata",
            "severity": "low",
            "start": "yesteday"
        }
    })"};

    Json jObjExpected {R"({
        "event": {
            "category": ["network", "other_type"],
            "end": "yesteday",
            "kind": "alert",
            "module": "suricata",
            "severity": "low",
            "start": "yesteday"
        }
    })"};

    ASSERT_NO_THROW(jObjDst.merge(json::NOT_RECURSIVE, jObjSrc, "/event"));
    ASSERT_EQ(jObjDst, jObjExpected);
}

TEST_F(JsonSettersTest, MergeObjNested)
{
    Json jObjSrc {R"({
        "key1": "newValue1",
        "key3": "newValue3",
        "key4": {
            "key5": "newValue5"
        }
    })"};

    Json jObjDst {R"({
        "key1": "value1",
        "key2": "value2",
        "key6": {
            "key7": "value7"
        }
    })"};

    Json jObjExpected {R"({
        "key1": "value1",
        "key2": "value2",
        "key6": {
            "key1": "newValue1",
            "key3": "newValue3",
            "key4": {
                "key5": "newValue5"
            },
            "key7": "value7"
        }
    })"};

    ASSERT_NO_THROW(jObjDst.merge(json::NOT_RECURSIVE, jObjSrc, "/key6"));
    ASSERT_EQ(jObjDst, jObjExpected);
}

TEST_F(JsonSettersTest, MergeArrayRoot)
{
    Json jArraySrc {R"([
        "newValue1",
        "value2",
        "newValue3",
        {
            "key5": "newValue5"
        }
    ])"};

    Json jArrayDst {R"([
        "value1",
        "value2",
        {
            "key7": "value7"
        }
    ])"};

    Json jArrayExpected {R"([
        "value1",
        "value2",
        {
            "key7": "value7"
        },
        "newValue1",
        "newValue3",
        {
            "key5": "newValue5"
        }
    ])"};

    ASSERT_NO_THROW(jArrayDst.merge(json::NOT_RECURSIVE, jArraySrc));
    ASSERT_EQ(jArrayDst, jArrayExpected);
}

TEST_F(JsonSettersTest, MergeArrayNested)
{
    Json jArraySrc {R"([
        "newValue1",
        "value2",
        "newValue3",
        {
            "key5": "newValue5"
        }
    ])"};

    Json jArrayDst {R"({
        "key1": [
            "value1",
            "value2",
            {
                "key7": "value7"
            }
        ]
    })"};

    Json jArrayExpected {R"({
        "key1": [
            "value1",
            "value2",
            {
                "key7": "value7"
            },
            "newValue1",
            "newValue3",
            {
                "key5": "newValue5"
            }
        ]
    })"};

    ASSERT_NO_THROW(jArrayDst.merge(json::NOT_RECURSIVE, jArraySrc, "/key1"));
    ASSERT_EQ(jArrayDst, jArrayExpected);
}

TEST_F(JsonSettersTest, MergeFailCases)
{

    Json jObjSrc {R"({
        "key1": "newValue1",
        "key3": "newValue3",
        "key4": {
            "key5": "newValue5"
        }
    })"};

    Json jArrSrc {R"([
        "newValue1",
        "newValue3"
    ])"};

    Json jObjDst {R"({
        "key1": "value1",
        "key2": "value2",
        "key6": {
            "key7": "value7"
        }
    })"};

    Json jArrDst {R"([
        "value1",
        "value2"
    ])"};

    Json jOtherSrc {R"("value")"};
    Json jOtherDst {R"("value")"};

    // Invalid pointer
    ASSERT_THROW(jObjDst.merge(json::NOT_RECURSIVE, jObjSrc, "object/key"), std::runtime_error);

    // Different types
    ASSERT_THROW(jObjDst.merge(json::NOT_RECURSIVE, jArrSrc), std::runtime_error);
    ASSERT_THROW(jArrDst.merge(json::NOT_RECURSIVE, jObjSrc), std::runtime_error);

    // Merging into a non-object non-array
    ASSERT_THROW(jOtherDst.merge(json::NOT_RECURSIVE, jOtherSrc), std::runtime_error);
}

TEST_F(JsonSettersTest, MergeObjRootRef)
{
    Json jObjDst {R"({
        "key1": "value1",
        "key2": "value2",
        "key6": {
            "key7": "value7"
        },
        "to_merge": {
            "key1": "newValue1",
            "key3": "newValue3",
            "key4": {
                "key5": "newValue5"
            }
        }
    })"};

    Json jObjExpected {R"({
        "key1": "newValue1",
        "key2": "value2",
        "key3": "newValue3",
        "key4": {
            "key5": "newValue5"
        },
        "key6": {
            "key7": "value7"
        }
    })"};

    ASSERT_NO_THROW(jObjDst.merge(json::NOT_RECURSIVE, "/to_merge"));
}

TEST_F(JsonSettersTest, MergeObjNestedRef)
{
    Json jObjDst {R"({
        "key1": "value1",
        "key2": "value2",
        "key6": {
            "key7": "value7"
        },
        "to_merge": {
            "key1": "newValue1",
            "key3": "newValue3",
            "key4": {
                "key5": "newValue5"
            }
        }
    })"};

    Json jObjExpected {R"({
        "key1": "value1",
        "key2": "value2",
        "key6": {
            "key1": "newValue1",
            "key3": "newValue3",
            "key4": {
                "key5": "newValue5"
            },
            "key7": "value7"
        }
    })"};

    ASSERT_NO_THROW(jObjDst.merge(json::NOT_RECURSIVE, "/to_merge", "/key6"));
    ASSERT_EQ(jObjDst, jObjExpected);
}

TEST_F(JsonSettersTest, MergeArrayRootRef)
{
    Json jArrayDst {R"([
        "value1",
        "value2",
        {
            "key7": "value7"
        },
        {"to_merge": [
            "newValue1",
            "value2",
            "newValue3",
            {
                "key5": "newValue5"
            }
        ]}
    ])"};

    ASSERT_THROW(jArrayDst.merge(json::NOT_RECURSIVE, "/to_merge"), std::runtime_error);
}

TEST_F(JsonSettersTest, MergeArrayNestedRef)
{
    Json jArrayDst {R"({
        "key1": [
            "value1",
            "value2",
            {
                "key7": "value7"
            }
        ],
        "to_merge": [
            "newValue1",
            "value2",
            "newValue3",
            {
                "key5": "newValue5"
            }
        ]
    })"};

    Json jArrayExpected {R"({
        "key1": [
            "value1",
            "value2",
            {
                "key7": "value7"
            },
            "newValue1",
            "newValue3",
            {
                "key5": "newValue5"
            }
        ]
    })"};

    ASSERT_NO_THROW(jArrayDst.merge(json::NOT_RECURSIVE, "/to_merge", "/key1"));
    ASSERT_EQ(jArrayDst, jArrayExpected);
}

TEST_F(JsonSettersTest, MergeRefFailCases)
{
    Json jObjDst {R"({
        "key1": "value1",
        "key2": "value2",
        "key6": {
            "key7": "value7"
        },
        "to_merge_obj": {
            "key1": "newValue1",
            "key3": "newValue3",
            "key4": {
                "key5": "newValue5"
            }
        },
        "to_merge_arr": [
            "newValue1",
            "newValue3"
        ]
    })"};

    // Invalid pointer
    ASSERT_THROW(jObjDst.merge(json::NOT_RECURSIVE, "/object/key"), std::runtime_error);

    // Destination not found
    ASSERT_THROW(jObjDst.merge(json::NOT_RECURSIVE, "/to_non_merge_obj"), std::runtime_error);

    // Different types
    ASSERT_THROW(jObjDst.merge(json::NOT_RECURSIVE, "/to_merge_arr"), std::runtime_error);

    // Merging into a non-object non-array
    ASSERT_THROW(jObjDst.merge(json::NOT_RECURSIVE, "/to_merge_obj", "/key1"), std::runtime_error);
}

TEST_F(JsonSettersTest, MergeRefErrorsNameTheSourcePointer)
{
    const std::string original = R"({"dst":{"a":1}})";
    const auto expectError = [&original](std::string_view source, const std::string& message)
    {
        Json jObj {original.c_str()};
        try
        {
            jObj.merge(json::NOT_RECURSIVE, source, "/dst");
            ADD_FAILURE() << "No error for source " << source;
        }
        catch (const std::runtime_error& e)
        {
            EXPECT_EQ(std::string(e.what()), message);
        }
        EXPECT_EQ(jObj.str(), original) << source;
    };

    expectError("/missing", "Path '/missing' not found");
    expectError("missing", "Invalid pointer path 'missing'");
}

TEST_F(JsonSettersTest, MergeRefErasesTheWholeSourceName)
{
    using namespace std::string_view_literals;

    // The source is erased by its whole name, not by the part before the NUL
    Json jObj {R"({"src":{"a":1},"src\u0000x":{"b":2},"dst":{"c":3}})"};
    jObj.merge(json::NOT_RECURSIVE, "/src\0x"sv, "/dst");
    EXPECT_EQ(jObj.str(), R"({"src":{"a":1},"dst":{"c":3,"b":2}})");
}

// json getJson test
TEST_F(getJsonTest, getObjectOk)
{
    Json j {R"({
        "key1": "value1",
        "key2": "value2",
        "key3": {
            "key4": "value4"
        }
    })"};

    Json jExpected {R"({
        "key4": "value4"
    })"};

    ASSERT_EQ(j.getJson("/key3"), jExpected);
}

TEST_F(getJsonTest, getFields)
{
    Json j {R"({
        "key1": "value1",
        "key5": {
            "key6": {
                "key7": "value7"
            }
        },
        "key2": "value2",
        "key3": {
            "key4": "value4"
        }
    })"};

    std::vector<std::string> expectedFields = {"key1", "key5.key6.key7", "key2", "key3.key4"};

    ASSERT_EQ(j.getFields().value(), expectedFields);
}

TEST_F(getJsonTest, getFieldsNotObject)
{
    Json j {R"([
        "value1",
        "value2",
        "value3"
    ])"};

    ASSERT_FALSE(j.getFields().has_value());
}

TEST_F(getJsonTest, getFieldsEmpty)
{
    Json j {"{}"};

    ASSERT_EQ(j.getFields().value(), std::vector<std::string>());
}

TEST_F(getJsonTest, getArrayOk)
{
    Json j {R"({
        "key1": "value1",
        "key2": "value2",
        "key3": [1, 2, 3]
    })"};

    Json jExpected {R"(
        [1, 2, 3]
    )"};

    ASSERT_EQ(j.getJson("/key3"), jExpected);
}

TEST_F(getJsonTest, getIntOk)
{
    Json j {R"({
        "key1": "value1",
        "key2": "value2",
        "key3": 100
    })"};

    Json jExpected {R"(
        100
    )"};

    ASSERT_EQ(j.getJson("/key3"), jExpected);
}

TEST_F(getJsonTest, getStringOk)
{
    Json j {R"({
        "key1": "value1",
        "key2": "value2",
        "key3": "test value 3"
    })"};

    Json jExpected {R"(
        "test value 3"
    )"};

    ASSERT_EQ(j.getJson("/key3"), jExpected);
}

TEST_F(getJsonTest, getBoolOk)
{
    Json j {R"({
        "key1": "value1",
        "key2": "value2",
        "key3": true
    })"};

    Json jExpected {R"(
        true
    )"};

    ASSERT_EQ(j.getJson("/key3"), jExpected);
}

TEST_F(getJsonTest, getNullOk)
{
    Json j {R"({
        "key1": "value1",
        "key2": "value2",
        "key3": null
    })"};

    Json jExpected {R"(
        null
    )"};

    ASSERT_EQ(j.getJson("/key3"), jExpected);
}

TEST_F(getJsonTest, pathNotFound)
{
    Json j {R"({
        "key1": "value1",
        "key2": "value2",
        "key3": null
    })"};

    ASSERT_EQ(j.getJson("/key4"), std::optional<Json>());
}

TEST_F(getJsonTest, invalidPath)
{
    Json j {R"({
        "key1": "value1",
        "key2": "value2",
        "key3": null
    })"};

    ASSERT_THROW(j.getJson("key3~"), std::runtime_error);
}

TEST_F(getJsonTest, getFieldsAtRootPath)
{
    Json j {R"({
        "key1": "value1",
        "key5": { "key6": { "key7": "value7" } },
        "key2": "value2",
        "key3": { "key4": "value4" }
    })"};

    std::vector<std::string> expected = {"key1", "key5", "key2", "key3"};
    ASSERT_TRUE(j.getFields("").has_value());
    ASSERT_EQ(j.getFields("").value(), expected);
}

TEST_F(getJsonTest, getFieldsAtNestedObject)
{
    Json j {R"({
        "key5": { "key6": { "key7": "value7" } }
    })"};

    std::vector<std::string> expected = {"key7"};
    ASSERT_TRUE(j.getFields("/key5/key6").has_value());
    ASSERT_EQ(j.getFields("/key5/key6").value(), expected);
}

TEST_F(getJsonTest, getFieldsAtScalarReturnsNullopt)
{
    Json j {R"({ "key1": "value1", "obj": { "a": 1 } })"};

    ASSERT_FALSE(j.getFields("/key1").has_value());
}

TEST_F(getJsonTest, getFieldsAtArrayReturnsNullopt)
{
    Json j {R"({ "arr": [1,2,3] })"};
    ASSERT_FALSE(j.getFields("/arr").has_value());
}

TEST_F(getJsonTest, getFieldsPathNotFoundReturnsNullopt)
{
    Json j {R"({ "a": { "b": 1 } })"};
    ASSERT_FALSE(j.getFields("/missing").has_value());
    ASSERT_FALSE(j.getFields("/a/missing").has_value());
}

TEST_F(getJsonTest, getFieldsInvalidPointerThrows)
{
    Json j {R"({ "a": 1 })"};
    EXPECT_THROW(j.getFields("a"), std::runtime_error);
}

TEST_F(getJsonTest, getFieldsEmptyObjectAtPath)
{
    Json j {R"({ "empty": {} })"};
    auto res = j.getFields("/empty");
    ASSERT_TRUE(res.has_value());
    ASSERT_TRUE(res->empty());
}

TEST_F(getJsonTest, getFieldsOnRootWhenRootIsArrayReturnsNullopt)
{
    Json j {R"([1,2,3])"};
    ASSERT_FALSE(j.getFields("").has_value());
}

TEST_F(getJsonTest, getFieldsWithSpecialKeysTildeAndSlash)
{
    Json j {R"({
        "o": {
            "a~b": 1,
            "c/d": 2
        }
    })"};

    std::vector<std::string> expected = {"a~b", "c/d"};
    auto res = j.getFields("/o");
    ASSERT_TRUE(res.has_value());
    ASSERT_EQ(res.value(), expected);
}

TEST_F(JsonSettersTest, MergeRecursiveObjRoot)
{
    Json jObjDst {R"({
        "field1": {
            "field11": 11,
            "field12": "value12",
            "field13": {
                "field131": "value131",
                "field132": [404, true, null, "arrayValue132"]
            }
        },
        "field3": {
            "field31": {
                "field311": "value311",
                "field312": 3.12,
                "field313": {
                    "field3131": true,
                    "field3133": 10071992,
                    "field3134": [911, true, null],
                    "field3135": {
                        "field31351": "value31351",
                        "field31352": 31352,
                        "field31353": [31353]
                    }
                }
            }
        },
        "field4": {
            "field41": 41
        }
    })"};

    Json jObjSrc {R"({
        "field1": {
            "field12": "new_value12",
            "field13": {
                "field131": "value131",
                "field132": [404, null, "newArrayValue132", false, 0.07],
                "field133": null
            },
            "field14": "value14"
        },
        "field2": {
            "field21": "value21"
        },
        "field3": {
            "field31": {
                "field311": "new_value311",
                "field313": {
                    "field3132": "value3132",
                    "field3133": 91218,
                    "field3134": [null, "arrayValue3134"],
                    "field3135": {
                        "field31351": "newValue31351",
                        "field31352": 31352,
                        "field31353": [31353, true]
                    }
                }
            }
        }
    })"};

    Json jObjExpected {R"({
            "field1": {
                "field11": 11,
                "field12": "new_value12",
                "field13": {
                    "field131": "value131",
                    "field132": [404, true, null, "arrayValue132", "newArrayValue132", false, 0.07],
                    "field133": null
                },
                "field14": "value14"
            },
            "field2": {
                "field21": "value21"
            },
            "field3": {
                "field31": {
                    "field311": "new_value311",
                    "field312": 3.12,
                    "field313": {
                        "field3131": true,
                        "field3132": "value3132",
                        "field3133": 91218,
                        "field3134": [911, true, null, "arrayValue3134"],
                        "field3135": {
                            "field31351": "newValue31351",
                            "field31352": 31352,
                            "field31353": [31353, true]
                        }
                    }
                }
            },
            "field4": {
                "field41": 41
            }
    })"};

    ASSERT_NO_THROW(jObjDst.merge(json::RECURSIVE, jObjSrc));
    ASSERT_EQ(jObjDst, jObjExpected);
}

TEST_F(JsonSettersTest, MergesCopiesMergedSubtree)
{
    json::Json source {R"({
        "key": ["value1", "value2", "value3"]
    })"};
    json::Json destination {R"({
    })"};
    json::Json expected {R"({
        "key": ["value1", "value2", "value3"]
    })"};

    ASSERT_NO_THROW(destination.merge(false, source));
    source.appendString("value4", "/key");
    ASSERT_EQ(destination, expected);
}

// --- A member name is one JSON Pointer token, and must be escaped as such ----------------------
//
// merge() recurses by building a pointer from the member name it descends into. Pasted in raw, a
// name containing '/' stops being one token and becomes two, so the merge lands on a different node
// than the member it came from; read as a C-string, a name is cut short at an embedded NUL for the
// same reason. Either way a member name can retarget the write.
//
// Each case needs the hostile name TWICE, because the recursive branch only runs for a name the
// destination already holds -- the first occurrence is merely AddMember'd.

TEST_F(JsonSettersTest, MergeDoesNotLetASlashInAMemberNameRetargetThePointer)
{
    json::Json destination {R"({"wazuh":{"agent":{"id":"001"}}})"};
    json::Json source {R"({"wazuh/agent":{},"wazuh/agent":{"id":"002"}})"};
    // "wazuh/agent" is ONE member name: it must stay a literal sibling and must not reach
    // /wazuh/agent, whose id has to survive untouched.
    json::Json expected {R"({"wazuh":{"agent":{"id":"001"}},"wazuh/agent":{"id":"002"}})"};

    ASSERT_NO_THROW(destination.merge(true, source));
    ASSERT_EQ(destination, expected);
}

TEST_F(JsonSettersTest, MergeDoesNotLetATildeInAMemberNameRetargetThePointer)
{
    // '~' is the other RFC 6901 metacharacter: unescaped, "a~1b" would be read back as "a/b".
    json::Json destination {R"({"a/b":{"keep":"yes"},"a~1b":{}})"};
    json::Json source {R"({"a~1b":{},"a~1b":{"keep":"no"}})"};
    json::Json expected {R"({"a/b":{"keep":"yes"},"a~1b":{"keep":"no"}})"};

    ASSERT_NO_THROW(destination.merge(true, source));
    ASSERT_EQ(destination, expected);
}

TEST_F(JsonSettersTest, MergeDoesNotTruncateAMemberNameAtAnEmbeddedNul)
{
    json::Json destination {R"({"wazuh":{"agent":{"id":"001"}}})"};
    json::Json source {R"({"wazuh\u0000x":{},"wazuh\u0000x":{"agent":{"id":"002"}}})"};
    // The other half of the defect: the pointer token used to be read from GetString() as a
    // C-string, so "wazuh<NUL>x" was cut down to "wazuh" and the merge walked into the REAL wazuh
    // object and overwrote its id. Taking the name by length keeps the 7-character name distinct
    // from the 5-character one, so it stays a literal sibling.
    json::Json expected {R"({"wazuh":{"agent":{"id":"001"}},"wazuh\u0000x":{"agent":{"id":"002"}}})"};

    ASSERT_NO_THROW(destination.merge(true, source));
    ASSERT_EQ(destination, expected);
}

TEST_F(JsonSettersTest, MergeKeepsADottedMemberNameWhole)
{
    // Guards against "fixing" this with a dot-path type: '.' is an ordinary character in a JSON
    // member name and must not split the pointer into two tokens.
    json::Json destination {R"({"a":{"b":{"keep":"yes"}},"a.b":{}})"};
    json::Json source {R"({"a.b":{},"a.b":{"keep":"no"}})"};
    json::Json expected {R"({"a":{"b":{"keep":"yes"}},"a.b":{"keep":"no"}})"};

    ASSERT_NO_THROW(destination.merge(true, source));
    ASSERT_EQ(destination, expected);
}

TEST_F(JsonSettersTest, MergeHandlesAnEmptyMemberName)
{
    // "" is a legal member name; per RFC 6901 its pointer token is empty, i.e. the pointer "/".
    json::Json destination {R"({"":{"keep":"yes"}})"};
    json::Json source {R"({"":{"added":"x"}})"};
    json::Json expected {R"({"":{"keep":"yes","added":"x"}})"};

    ASSERT_NO_THROW(destination.merge(true, source));
    ASSERT_EQ(destination, expected);
}

TEST(JsonTest, eraseIfKeyInvalidPointer)
{
    Json json {R"({
        "key1": "value1",
        "key2": "value2"
    })"};
    // Erase with an invalid pointer
    ASSERT_THROW(json.eraseIfKey([](const std::string& key) { return true; }, false, "a"), std::runtime_error);
}

TEST(JsonTest, eraseIfKeyPassesTheFullMemberNameToThePredicate)
{
    Json json {R"({"key":1,"key\u0000suffix":2})"};
    const Json expected {R"({"key\u0000suffix":2})"};

    EXPECT_TRUE(json.eraseIfKey([](const std::string& key) { return key == "key"; }));
    EXPECT_EQ(json, expected);

    const std::string nulKey {"key\0suffix", 10};
    EXPECT_TRUE(json.eraseIfKey([&nulKey](const std::string& key) { return key == nulKey; }));
    EXPECT_EQ(json, Json {R"({})"});
}

// Test parameters for eraseIfKey [json object, recursive, path, expected json]
using ParamsJEraseIfKey = std::tuple<std::string, bool, std::string, std::string>;

class EraseIfKey : public ::testing::TestWithParam<ParamsJEraseIfKey>
{
};

// Test delete all fields if key starts with "key"
TEST_P(EraseIfKey, deleteSomeFields)
{
    auto [jsonStr, recursive, path, expectedStr] = GetParam();
    Json json {jsonStr.c_str()};
    Json expected {expectedStr.c_str()};

    json.eraseIfKey([](const std::string& key) { return key.substr(0, 3) == std::string {"key"}; }, recursive, path);

    ASSERT_EQ(json, expected) << json.prettyStr();
}

INSTANTIATE_TEST_SUITE_P(
    JsonEraseIfKey,
    EraseIfKey,
    ::testing::Values(
        ParamsJEraseIfKey(R"({"a/b":{"key":1,"keep":2},"a":{"b":{"keep":3}}})",
                          true,
                          "",
                          R"({"a/b":{"keep":2},"a":{"b":{"keep":3}}})"),
        ParamsJEraseIfKey(R"({"a~1b":{"key":1},"a/b":{"keep":2},"a~b":{"key":3}})",
                          true,
                          "",
                          R"({"a~1b":{},"a/b":{"keep":2},"a~b":{}})"),
        ParamsJEraseIfKey(
            R"({"a":{"keep":1},"a\u0000x":{"key":2,"keep":3}})", true, "", R"({"a":{"keep":1},"a\u0000x":{"keep":3}})"),
        ParamsJEraseIfKey(R"({"a.b":{"key":1},"a":{"b":{"keep":2}},"":{"key":3}})",
                          true,
                          "",
                          R"({"a.b":{},"a":{"b":{"keep":2}},"":{}})"),
        ParamsJEraseIfKey(R"({"outer/~":{"a\u0000/~.b":{"key":1,"keep":2}},"key":3})",
                          true,
                          "/outer~1~0",
                          R"({"outer/~":{"a\u0000/~.b":{"keep":2}},"key":3})"),
        ParamsJEraseIfKey(R"({"key1" : "value1", "key2" : "value2", "NO_key3" : "value3", "NO_key4" : "value4"})",
                          false,
                          "",
                          R"({"NO_key3" : "value3", "NO_key4" : "value4"})"),
        ParamsJEraseIfKey(
            {R"({"key1":"value1","key2":"value2","key3":{"key31":"value31","key32":"value32"},"no_key4":{"key41":"value41","key42":"value42"},"no_key5":"value5"})",
             false,
             "",
             R"({"no_key4":{"key41":"value41","key42":"value42"},"no_key5":"value5"})"}),
        ParamsJEraseIfKey(
            {R"({"key1":"value1","key2":"value2","key3":{"key31":"value31","key32":"value32"},"no_key4":{"key41":"value41","key42":"value42"},"no_key5":"value5","no_key6":{"key61":"value61","key62":"value62","key63":{"key631":"value631","key632":"value632"},"no_key64":{"key641":"value641","key642":"value642","no_key643":{"key6431":"value6431","key6432":"value6432"}}}})",
             true,
             "",
             R"({"no_key4":{},"no_key5":"value5","no_key6":{"no_key64":{"no_key643":{}}}  })"}),
        ParamsJEraseIfKey({R"({"key":123,"key2":"hi","key3":{}})", false, "", R"({})"}),
        ParamsJEraseIfKey({R"({"no_key":123,"no_key2":"hi","no_key3":{}})",
                           true,
                           "",
                           R"({"no_key":123,"no_key2":"hi","no_key3":{}})"}),
        ParamsJEraseIfKey(
            {R"({"key1":"value1","key2":"value2","key3":{"key31":"value31","key32":"value32"},"no_key4":{"key41":"value41","key42":"value42"},"no_key5":"value5","no_key6":{"key61":"value61","key62":"value62","key63":{"key631":"value631","key632":"value632"},"no_key64":{"key641":"value641","key642":"value642","no_key643":{"key6431":"value6431","no_key6432":"value6432"}}}})",
             true,
             "/no_key6",
             R"({"key1":"value1","key2":"value2","key3":{"key31":"value31","key32":"value32"},"no_key4":{"key41":"value41","key42":"value42"},"no_key5":"value5","no_key6":{"no_key64":{"no_key643":{"no_key6432":"value6432"}}}})"})));

// eraseIfKey over repeated object-member names: every occurrence is evaluated and, when kept, descended into on its
// own. Documents are compared as text, since Json equality matches each member by name and does not see a duplicate.
namespace
{
struct EraseRun
{
    bool result = false;
    std::vector<std::string> calls;
    std::string doc;
};

bool underscored(const std::string& name)
{
    return !name.empty() && name.front() == '_';
}

EraseRun runEraseIfKey(const std::string& text,
                       const std::function<bool(const std::string&)>& func,
                       bool recursive = true,
                       const std::string& path = "")
{
    EraseRun run;
    Json doc {text.c_str()};
    run.result = doc.eraseIfKey(
        [&](const std::string& name)
        {
            run.calls.push_back(name);
            return func(name);
        },
        recursive,
        path);
    run.doc = doc.str();
    return run;
}

std::string compact(const std::string& text)
{
    return Json {text.c_str()}.str();
}

using Calls = std::vector<std::string>;
} // namespace

TEST(JsonEraseIfKeyRepeatedNames, EveryOccurrenceIsDescendedInto)
{
    const auto run = runEraseIfKey(R"({"host":{"a":{"_tmp":1,"keep":10},"a":{"_tmp":2,"keep":20}}})", underscored);
    EXPECT_TRUE(run.result);
    EXPECT_EQ(run.doc, compact(R"({"host":{"a":{"keep":10},"a":{"keep":20}}})"));
    EXPECT_EQ(run.calls, (Calls {"host", "a", "_tmp", "keep", "a", "_tmp", "keep"}));
}

TEST(JsonEraseIfKeyRepeatedNames, ScalarOrArrayFirstOccurrenceDoesNotStopALaterObject)
{
    auto run = runEraseIfKey(R"({"a":7,"a":{"_tmp":1}})", underscored);
    EXPECT_TRUE(run.result);
    EXPECT_EQ(run.doc, compact(R"({"a":7,"a":{}})"));
    EXPECT_EQ(run.calls, (Calls {"a", "a", "_tmp"}));

    // Arrays are not traversed: the object inside the first occurrence keeps its member
    run = runEraseIfKey(R"({"a":[{"_tmp":1}],"a":{"_tmp":2}})", underscored);
    EXPECT_TRUE(run.result);
    EXPECT_EQ(run.doc, compact(R"({"a":[{"_tmp":1}],"a":{}})"));
    EXPECT_EQ(run.calls, (Calls {"a", "a", "_tmp"}));
}

TEST(JsonEraseIfKeyRepeatedNames, DuplicatesAtSeveralDepths)
{
    const auto run = runEraseIfKey(
        R"({"o":{"a":{"_x":1,"k":1},"a":{"_x":2}},"o":{"a":{"_x":3},"_x":4},"p":{"o":{"_x":5}}})", underscored);
    EXPECT_TRUE(run.result);
    EXPECT_EQ(run.doc, compact(R"({"o":{"a":{"k":1},"a":{}},"o":{"a":{}},"p":{"o":{}}})"));
    EXPECT_EQ(run.calls, (Calls {"o", "a", "_x", "k", "a", "_x", "o", "a", "_x", "_x", "p", "o", "_x"}));
}

TEST(JsonEraseIfKeyRepeatedNames, MatchingDuplicatesAreErasedWithoutVisitingTheirMembers)
{
    const auto run = runEraseIfKey(R"({"_d":{"_x":1},"k":1,"_d":{"_y":2},"_d":3})", underscored);
    EXPECT_TRUE(run.result);
    EXPECT_EQ(run.doc, compact(R"({"k":1})"));
    EXPECT_EQ(run.calls, (Calls {"_d", "k", "_d", "_d"}));
}

TEST(JsonEraseIfKeyRepeatedNames, SurvivingMembersKeepTheirOrderAndDuplicates)
{
    const auto run = runEraseIfKey(R"({"b":1,"a":{"x":1},"_e":0,"a":2,"b":{"_z":0},"a":{"_z":1,"y":2}})", underscored);
    EXPECT_TRUE(run.result);
    EXPECT_EQ(run.doc, compact(R"({"b":1,"a":{"x":1},"a":2,"b":{},"a":{"y":2}})"));
}

TEST(JsonEraseIfKeyRepeatedNames, NothingErasedReturnsFalse)
{
    const auto run = runEraseIfKey(R"({"a":{"x":1},"a":{"x":2}})", underscored);
    EXPECT_FALSE(run.result);
    EXPECT_EQ(run.doc, compact(R"({"a":{"x":1},"a":{"x":2}})"));
    EXPECT_EQ(run.calls, (Calls {"a", "x", "a", "x"}));
}

TEST(JsonEraseIfKeyRepeatedNames, StatefulPredicateDecidesEachOccurrence)
{
    // Erases on call 4 only: the "x" of the second occurrence of "a", not the first
    size_t call = 0;
    const auto run =
        runEraseIfKey(R"({"a":{"x":1,"y":2},"a":{"x":3,"y":4}})", [&call](const std::string&) { return call++ == 4; });
    EXPECT_TRUE(run.result);
    EXPECT_EQ(run.doc, compact(R"({"a":{"x":1,"y":2},"a":{"y":4}})"));
    EXPECT_EQ(run.calls, (Calls {"a", "x", "y", "a", "x", "y"}));
}

TEST(JsonEraseIfKeyRepeatedNames, NonRecursiveVisitsOnlyTheTarget)
{
    const auto run = runEraseIfKey(R"({"a":{"_x":1},"_y":1,"a":{"_x":2}})", underscored, false);
    EXPECT_TRUE(run.result);
    EXPECT_EQ(run.doc, compact(R"({"a":{"_x":1},"a":{"_x":2}})"));
    EXPECT_EQ(run.calls, (Calls {"a", "_y", "a"}));
}

TEST(JsonEraseIfKeyRepeatedNames, SubtreePath)
{
    const std::string text = R"({"_r":1,"host":{"a":{"_t":1},"a":{"_t":2}},"host":{"a":{"_t":3}}})";
    // A pointer resolves to the first occurrence of each name; below it, every occurrence is descended into
    const auto run = runEraseIfKey(text, underscored, true, "/host");
    EXPECT_TRUE(run.result);
    EXPECT_EQ(run.doc, compact(R"({"_r":1,"host":{"a":{},"a":{}},"host":{"a":{"_t":3}}})"));
    EXPECT_EQ(run.calls, (Calls {"a", "_t", "a", "_t"}));
}

TEST(JsonEraseIfKeyRepeatedNames, MissingOrNonObjectTargetIsLeftAlone)
{
    const std::string text = R"({"s":"v","arr":[{"_x":1}],"o":{"_x":1}})";
    for (const std::string path : {"/missing", "/s", "/arr", "/o/_x"})
    {
        const auto run = runEraseIfKey(text, underscored, true, path);
        EXPECT_FALSE(run.result) << path;
        EXPECT_TRUE(run.calls.empty()) << path;
        EXPECT_EQ(run.doc, compact(text)) << path;
    }
}

TEST(JsonEraseIfKeyRepeatedNames, PathWithAnEmbeddedNulSelectsItsOwnMember)
{
    // The whole path is resolved, not just the part before the NUL
    const auto run = runEraseIfKey(R"({"a":{"_x":1},"a\u0000x":{"_x":2}})", underscored, true, std::string("/a\0x", 4));
    EXPECT_TRUE(run.result);
    EXPECT_EQ(run.doc, compact(R"({"a":{"_x":1},"a\u0000x":{}})"));
    EXPECT_EQ(run.calls, (Calls {"_x"}));
}

TEST(JsonEraseIfKeyRepeatedNames, ThrowingPredicateKeepsCompletedErasures)
{
    const std::string text = R"({"host":{"a":{"_tmp":1,"keep":10},"a":{"_tmp":2,"keep":20}},"_r":0})";
    Json doc {text.c_str()};
    Calls calls;
    const auto throwOnSecondTmp = [&calls](const std::string& name)
    {
        calls.push_back(name);
        if (calls.size() == 6)
        {
            throw std::runtime_error("predicate threw");
        }
        return underscored(name);
    };
    EXPECT_THROW(doc.eraseIfKey(throwOnSecondTmp, true), std::runtime_error);
    EXPECT_EQ(calls, (Calls {"host", "a", "_tmp", "keep", "a", "_tmp"}));
    EXPECT_EQ(doc.str(), compact(R"({"host":{"a":{"keep":10},"a":{"_tmp":2,"keep":20}},"_r":0})"));

    // The document stays usable: the erase repeated without a failure finishes the work
    EXPECT_TRUE(doc.eraseIfKey(underscored, true));
    EXPECT_EQ(doc.str(), compact(R"({"host":{"a":{"keep":10},"a":{"keep":20}}})"));
}

TEST(JsonEraseIfKeyRepeatedNames, AnyExceptionTypeKeepsCompletedErasures)
{
    // The predicate throws a type that is not a std::exception, inside a nested object, after erasing in the parent and
    // in the child
    Json doc {R"({"_p":1,"o":{"_c":1,"k":1,"_stop":0,"_d":2},"_q":3})"};
    const auto throwOnStop = [](const std::string& name)
    {
        if (name == "_stop")
        {
            throw 42;
        }
        return underscored(name);
    };
    EXPECT_THROW(doc.eraseIfKey(throwOnStop, true), int);
    EXPECT_EQ(doc.str(), compact(R"({"o":{"k":1,"_stop":0,"_d":2},"_q":3})"));

    EXPECT_TRUE(doc.eraseIfKey(underscored, true));
    EXPECT_EQ(doc.str(), compact(R"({"o":{"k":1}})"));
}

TEST(JsonEraseIfKeyRepeatedNames, FragmentAndPointerSelectTheSameDescent)
{
    // Below the starting object the names are names: not percent-decoded, and not checked as fragment text
    const std::string text =
        R"({"a":{"%41":{"_x":1},"A":{"_x":2},"x/y":{"_x":3},"t~":{"_x":4},"sp ace":{"_x":5},"t~":{"_x":6}}})";
    const std::string expected = R"({"a":{"%41":{},"A":{},"x/y":{},"t~":{},"sp ace":{},"t~":{}}})";
    const Calls calls {"%41", "_x", "A", "_x", "x/y", "_x", "t~", "_x", "sp ace", "_x", "t~", "_x"};
    for (const std::string path : {"/a", "#/a"})
    {
        const auto run = runEraseIfKey(text, underscored, true, path);
        EXPECT_TRUE(run.result) << path;
        EXPECT_EQ(run.doc, compact(expected)) << path;
        EXPECT_EQ(run.calls, calls) << path;
    }
}

// Test parameter for erase with prefix [input json str, expected json str, prefix, path]
using ErasePrefixT = std::tuple<bool, std::string, std::string, char, std::string>;
class ErasePrefixTest : public ::testing::TestWithParam<ErasePrefixT>
{
};

TEST_P(ErasePrefixTest, Erase)
{
    auto [shouldPass, inputJsonStr, expectedJsonStr, prefix, path] = GetParam();
    Json inputJson {inputJsonStr.c_str()};
    Json expectedJson {expectedJsonStr.c_str()};

    auto ifPrefix = [p = prefix](const std::string& key)
    {
        return key[0] == p;
    };

    if (shouldPass)
    {
        ASSERT_NO_THROW(inputJson.eraseIfKey(ifPrefix, false, path));
        ASSERT_EQ(inputJson, expectedJson);
    }
    else
    {
        ASSERT_THROW(inputJson.eraseIfKey(ifPrefix, false, path), std::runtime_error);
    }
}

INSTANTIATE_TEST_SUITE_P(
    Json,
    ErasePrefixTest,
    ::testing::Values(
        ErasePrefixT(true, R"({})", R"({})", 'a', ""),
        ErasePrefixT(true, R"({"a":1})", R"({})", 'a', ""),
        ErasePrefixT(true, R"({"a":1})", R"({"a":1})", 'b', ""),
        ErasePrefixT(false, R"({})", R"({})", 'a', "invalid"),
        ErasePrefixT(true, R"({"a":1})", R"({"a":1})", 'a', "/b"),
        ErasePrefixT(true, R"({"a":1})", R"({"a":1})", '1', "/a"),
        ErasePrefixT(true, R"({"a":1, "_a":1, "b":1, "_b":1})", R"({"a":1, "b":1})", '_', ""),
        ErasePrefixT(true, R"({"a":1, "_a":1, "b":1, "_b":1, "c":1})", R"({"a":1, "b":1, "c":1})", '_', ""),
        ErasePrefixT(
            true, R"({"a": {"a":1, "_a":1, "b":1, "_b":1, "c":1}})", R"({"a": {"a":1, "b":1, "c":1}})", '_', "/a")));

// Test parameter for check if path if empty [should pass, input json str, path]
using isEmptyT = std::tuple<bool, std::string, std::string>;
class isEmptyTest : public ::testing::TestWithParam<isEmptyT>
{
};

TEST_P(isEmptyTest, Erase)
{
    auto [shouldPass, inputJsonStr, path] = GetParam();
    Json inputJson {inputJsonStr.c_str()};

    if (shouldPass)
    {
        ASSERT_TRUE(inputJson.isEmpty(path)) << inputJson.str(path).value_or("Not found the path");
    }
    else
    {
        ASSERT_FALSE(inputJson.isEmpty(path)) << inputJson.str(path).value_or("Not found the pat");
    }
}

INSTANTIATE_TEST_SUITE_P(Json,
                         isEmptyTest,
                         ::testing::Values(isEmptyT(true, R"({})", ""),
                                           isEmptyT(true, R"([])", ""),
                                           isEmptyT(true, R"("")", ""),
                                           isEmptyT(true, R"(0)", ""),
                                           isEmptyT(true, R"(false)", ""),
                                           isEmptyT(true, R"(null)", ""),
                                           isEmptyT(false, R"({})", "/a"),
                                           isEmptyT(false, R"([])", "/0"),
                                           isEmptyT(false, R"("")", "/0"),
                                           isEmptyT(false, R"(0)", "/0"),
                                           isEmptyT(false, R"(false)", "/0"),
                                           isEmptyT(false, R"(null)", "/0"),
                                           isEmptyT(true, R"({"a":{}})", "/a"),
                                           isEmptyT(true, R"({"a":[]})", "/a"),
                                           isEmptyT(true, R"({"a":""})", "/a"),
                                           isEmptyT(true, R"({"a":0})", "/a"),
                                           isEmptyT(true, R"({"a":false})", "/a"),
                                           isEmptyT(true, R"({"a":null})", "/a"),
                                           isEmptyT(false, R"({"a":{}})", "/a/b"),
                                           isEmptyT(false, R"({"a":[]})", "/a/0"),
                                           isEmptyT(false, R"({"a":""})", "/a/0"),
                                           isEmptyT(false, R"({"a":0})", "/a/0"),
                                           isEmptyT(false, R"({"a":false})", "/a/0"),
                                           isEmptyT(false, R"({"a":null})", "/a/0")));

class JsonDuplicateKeyTest : public ::testing::TestWithParam<std::tuple<std::string, size_t, std::string>>
{
};

TEST_P(JsonDuplicateKeyTest, CheckAndRemoveDuplicateKeys)
{
    const auto& [jsonInput, expectedDups, expectedJson] = GetParam();

    // Construction should NOT throw even with duplicates
    json::Json doc {jsonInput.c_str()};

    // checkDuplicateKeys detects them
    auto error = doc.checkDuplicateKeys();
    if (expectedDups > 0)
    {
        ASSERT_TRUE(error.has_value());
    }
    else
    {
        ASSERT_FALSE(error.has_value());
    }

    // removeDuplicateKeys removes them and returns count
    size_t removed = doc.removeDuplicateKeys();
    ASSERT_EQ(removed, expectedDups);

    // After removal, no more duplicates
    ASSERT_FALSE(doc.checkDuplicateKeys().has_value());

    // Verify resulting JSON matches expected
    if (expectedDups > 0)
    {
        json::Json expected {expectedJson.c_str()};
        ASSERT_EQ(doc, expected);
    }
}

INSTANTIATE_TEST_SUITE_P(
    CheckDuplicateKey,
    JsonDuplicateKeyTest,
    ::testing::Values(
        // No duplicates
        std::make_tuple(R"({"check": "$event.id == 2"})", size_t(0), R"({"check": "$event.id == 2"})"),
        // Nested duplicate
        std::make_tuple(R"({"a": 1, "b": 2, "c": {"c": 3, "c": 4}})", size_t(1), R"({"a":1,"b":2,"c":{"c":3}})"),
        // Root duplicate (a appears twice)
        std::make_tuple(R"({"a": 1, "b": 3, "a": 2})", size_t(1), R"({"a":1,"b":3})"),
        // Root duplicate (different order)
        std::make_tuple(R"({"b": 1, "a": 3, "a": 2})", size_t(1), R"({"b":1,"a":3})"),
        // Only duplicates
        std::make_tuple(R"({"a": 3, "a": 2})", size_t(1), R"({"a":3})"),
        // Duplicate with complex values
        std::make_tuple(R"({"check": "$event == 2", "check": "$event.id == 2"})",
                        size_t(1),
                        R"({"check":"$event == 2"})"),
        // Duplicate with same values
        std::make_tuple(R"({"level": "5", "level": "5"})", size_t(1), R"({"level":"5"})"),
        // Duplicate with object values
        std::make_tuple(R"({"a": {"x": 1}, "a": {"x": 1}})", size_t(1), R"({"a":{"x":1}})"),
        // Duplicate inside array element
        std::make_tuple(R"({"items": [{"id": 1, "id": 2}, {"name": "foo"}]})",
                        size_t(1),
                        R"({"items":[{"id":1},{"name":"foo"}]})"),
        // Duplicate inside second array element
        std::make_tuple(R"({"items": [{"name": "foo"}, {"id": 1, "id": 1}]})",
                        size_t(1),
                        R"({"items":[{"name":"foo"},{"id":1}]})")));

// ---------- Functors (templated-friendly) ----------
struct Identity
{
    void operator()(std::string_view s, std::string& out) const { out = s; }
};

struct Snake
{
    void operator()(std::string_view in, std::string& out) const
    {
        bool lastU = false;
        for (unsigned char c : std::string(in))
        {
            if (c >= 'A' && c <= 'Z')
                c = static_cast<unsigned char>(c + 32);
            if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9'))
            {
                out.push_back(static_cast<char>(c));
                lastU = false;
            }
            else
            {
                if (!out.empty() && !lastU)
                {
                    out.push_back('_');
                    lastU = true;
                }
            }
        }
        if (!out.empty() && out.back() == '_')
            out.pop_back();
        if (out.empty())
            out = "_";
    }
};

struct EmptyTransform
{
    void operator()(std::string_view, std::string&) const {}
};

struct Prefix
{
    void operator()(std::string_view s, std::string& out) const
    {
        out += "p__";
        out.append(s.begin(), s.end());
    }
};

struct DigitGuard
{
    void operator()(std::string_view sv, std::string& out) const noexcept
    {
        if (!sv.empty() && std::isdigit(static_cast<unsigned char>(sv.front())))
        {
            out.push_back('_');
        }
        out.append(sv.begin(), sv.end());
    }
};

enum class TK
{
    Identity,
    Basic,
    Snake,
    Empty,
    Prefix,
    DigitGuard
};
struct RenameCase
{
    const char* input_json;
    std::string_view path;
    bool recursive;
    TK tk;
    bool expect_throw;
    const char* expect_json;
};

class RenameKeysFastTest : public ::testing::TestWithParam<RenameCase>
{
};

// ---------- Test ----------
TEST_P(RenameKeysFastTest, RunsTemplated)
{
    const auto& P = GetParam();
    json::Json J(P.input_json);

    auto call = [&](auto&& transformer)
    {
        if (P.expect_throw)
        {
            EXPECT_THROW({ (void)J.renameIfKey(transformer, P.recursive, P.path); }, std::exception);
        }
        else
        {
            EXPECT_NO_THROW({
                bool changed = J.renameIfKey(transformer, P.recursive, P.path);
                (void)changed;
            });
            EXPECT_EQ(J.str(), std::string(P.expect_json));
        }
    };

    switch (P.tk)
    {
        case TK::Identity: call(Identity {}); break;
        case TK::Basic: call(sanitizer::basicNormalize); break;
        case TK::Snake: call(Snake {}); break;
        case TK::Empty: call(EmptyTransform {}); break;
        case TK::Prefix: call(Prefix {}); break;
        case TK::DigitGuard: call(DigitGuard {}); break;
    }
}

static const RenameCase kCases[] = {
    // 1) Standalone string: basic normalization
    {R"("HELLO  world")", "", true, TK::Snake, false, R"("hello_world")"},
    {R"("A\\B:C D")", "", true, TK::Basic, false, R"("a_b_c_d")"},
    {R"("a\\\\b///c::d  e")", "", true, TK::Basic, false, R"("a_b_c_d_e")"},
    {R"("hello_world")", "", true, TK::Identity, false, R"("hello_world")"},

    // 2) Digit guard (only string allowed)
    {R"("123abc")", "", true, TK::DigitGuard, false, R"("_123abc")"},

    // 3) Trailing separator trimmed
    {R"("name:")", "", true, TK::Snake, false, R"("name")"},

    // 4) Backslash and colon become underscores
    {R"("HELLO-world\\TEST")", "", true, TK::Snake, false, R"("hello_world_test")"},
    {R"("A\\B:C")", "", true, TK::Snake, false, R"("a_b_c")"},

    // 5) Becomes empty after normalization -> fail
    {R"("::::")", "", true, TK::Snake, false, R"("_")"},
    {R"(" .-/\\ ")", "", true, TK::Basic, true, "{}"},

    // 6) Using path to select a string inside an object
    {R"({"msg":"HELLO-world"})", "/msg", true, TK::Snake, false, R"({"msg":"hello_world"})"},

    // 7) Using path to select a string inside an array
    {R"(["HELLO world","x"])", "/0", true, TK::Snake, false, R"(["hello_world","x"])"},
    {R"(["A\\B:C D","keep_me"])", "/0", true, TK::Basic, false, R"(["a_b_c_d","keep_me"])"},

    // 8) Path errors / type errors (must target string)
    {R"({"a":123,"b":"HELLO world"})", "/a", true, TK::Snake, true, "{}"}, // not a string at /a
    {R"({"a":"HELLO world"})", "/noexiste", true, TK::Snake, true, "{}"},  // path not found
    {R"(["HELLO world", {"k":"v"}])", "", true, TK::Snake, false, R"(["hello_world",{"k":"v"}])"},

    // 9) Empty transform policy (produces empty -> fail)
    {R"("X")", "", true, TK::Empty, true, "{}"}};

INSTANTIATE_TEST_SUITE_P(RenameKeysFast_Matrix, RenameKeysFastTest, ::testing::ValuesIn(kCases));

TEST(JsonTest, eraseRootKeysByPrefixRemovesOnlyRootMatches)
{
    Json input {R"({"_tmp":1,"_a":{"x":1},"event":{"_tmp":2},"ok":3})"};
    Json expected {R"({"event":{"_tmp":2},"ok":3})"};

    ASSERT_NO_THROW(input.eraseRootKeysByPrefix("_"));
    ASSERT_EQ(input, expected);
}

TEST(JsonTest, eraseRootKeysByPrefixNoMatchesNoThrow)
{
    Json input {R"({"event":1,"ok":2})"};
    Json expected {R"({"event":1,"ok":2})"};

    ASSERT_NO_THROW(input.eraseRootKeysByPrefix("_"));
    ASSERT_EQ(input, expected);
}

TEST(JsonTest, eraseRootKeysByPrefixEmptyPrefixThrows)
{
    Json input {R"({"_tmp":1,"ok":2})"};

    ASSERT_THROW(input.eraseRootKeysByPrefix(""), std::runtime_error);
}

TEST(JsonTest, eraseRootKeysByPrefixAllMatchLeavesEmptyObject)
{
    Json input {R"({"_a":1,"_b":2})"};
    Json expected {R"({})"};

    ASSERT_NO_THROW(input.eraseRootKeysByPrefix("_"));
    ASSERT_EQ(input, expected);
}

/****************************************************************************************/
// Compact documents (small allocator)
/****************************************************************************************/

namespace
{
// Typical agent metadata header (the flagship compact-document use case).
constexpr std::string_view AGENT_HEADER =
    R"({"wazuh":{"agent":{"id":"001","name":"agent-one","version":"5.0.0","host":{"hostname":"host1","os":{"name":"Ubuntu","platform":"linux"}}}}})";
} // namespace

class JsonCompact : public ::testing::Test
{
protected:
    void SetUp() override { logging::testInit(); }
    void TearDown() override {}
};

TEST_F(JsonCompact, CompactParse_SmallDocFitsInitialBlock)
{
    const Json normal {AGENT_HEADER};
    const Json compacted = Json::compact(AGENT_HEADER);

    // Same content...
    ASSERT_EQ(normal, compacted);
    std::string_view id;
    ASSERT_EQ(compacted.getString(id, "/wazuh/agent/id"), RetGet::Success);
    ASSERT_EQ(id, "001");

    // ...but a fraction of the memory: initial block vs the default 64 KB chunk.
    ASSERT_LE(compacted.getAllocatedMemory(), Json::COMPACT_INITIAL_CAPACITY);
    ASSERT_GT(compacted.getAllocatedMemory(), 0u);
    ASSERT_GE(normal.getAllocatedMemory(), 64u * 1024u);
}

TEST_F(JsonCompact, CompactParse_InvalidJson_Throws)
{
    ASSERT_THROW(Json::compact(R"({not valid json)"), std::runtime_error);
}

TEST_F(JsonCompact, CompactCopy_EqualsOriginal)
{
    const Json original {AGENT_HEADER};
    const Json compacted = original.compact();

    ASSERT_EQ(original, compacted);
    ASSERT_LE(compacted.getAllocatedMemory(), Json::COMPACT_INITIAL_CAPACITY);

    // Original untouched (still standard allocator, same content).
    ASSERT_GE(original.getAllocatedMemory(), 64u * 1024u);
    ASSERT_EQ(original, Json {AGENT_HEADER});
}

TEST_F(JsonCompact, Memory_UsedLeqAllocated)
{
    const Json normal {AGENT_HEADER};
    const Json compacted = Json::compact(AGENT_HEADER);

    ASSERT_GT(normal.getUsedMemory(), 0u);
    ASSERT_LE(normal.getUsedMemory(), normal.getAllocatedMemory());
    ASSERT_GT(compacted.getUsedMemory(), 0u);
    ASSERT_LE(compacted.getUsedMemory(), compacted.getAllocatedMemory());

    // Empty document: nothing used yet.
    const Json empty;
    ASSERT_EQ(empty.getUsedMemory(), 0u);
}

TEST_F(JsonCompact, Compact_MoveSemantics)
{
    // Move constructor: the moved-to document must remain valid after the source dies.
    std::vector<Json> holder;
    {
        Json src = Json::compact(AGENT_HEADER);
        holder.push_back(std::move(src));
    } // src destroyed here

    std::string_view id;
    ASSERT_EQ(holder[0].getString(id, "/wazuh/agent/id"), RetGet::Success);
    ASSERT_EQ(id, "001");
    ASSERT_LE(holder[0].getAllocatedMemory(), Json::COMPACT_INITIAL_CAPACITY);

    // Force vector reallocation (each element move-constructed again).
    for (int i = 0; i < 20; ++i)
    {
        holder.push_back(Json::compact(AGENT_HEADER));
    }
    ASSERT_EQ(holder[0].getString(id, "/wazuh/agent/id"), RetGet::Success);
    ASSERT_EQ(id, "001");

    // Move assignment over a compact document (its old pool must be released safely).
    Json target = Json::compact(R"({"other":"doc"})");
    target = Json::compact(AGENT_HEADER);
    ASSERT_EQ(target.getString(id, "/wazuh/agent/id"), RetGet::Success);
    ASSERT_EQ(id, "001");

    // Move assignment over a standard document.
    Json standard {R"({"a":1})"};
    standard = Json::compact(AGENT_HEADER);
    ASSERT_EQ(standard.getString(id, "/wazuh/agent/id"), RetGet::Success);
    ASSERT_LE(standard.getAllocatedMemory(), Json::COMPACT_INITIAL_CAPACITY);
}

TEST_F(JsonCompact, Compact_GrowsInSmallChunks)
{
    Json doc = Json::compact(R"({"arr":[]})");
    const auto initialAllocated = doc.getAllocatedMemory();
    ASSERT_LE(initialAllocated, Json::COMPACT_INITIAL_CAPACITY);

    // Append data until the pool must grow past the initial block.
    const std::string filler(64, 'x');
    for (int i = 0; i < 200; ++i)
    {
        doc.appendString(filler, "/arr");
    }

    ASSERT_GT(doc.getAllocatedMemory(), initialAllocated);
    ASSERT_LE(doc.getUsedMemory(), doc.getAllocatedMemory());
    // Still far below one default 64 KB chunk.
    ASSERT_LT(doc.getAllocatedMemory(), 64u * 1024u);
    // Document is still fully valid.
    ASSERT_EQ(doc.size("/arr"), 200u);
}

TEST_F(JsonCompact, Compact_HintRounding)
{
    // hint=4500 -> initial block rounded up to 5 KB (5120 bytes).
    const Json doc = Json::compact(R"({"a":1})", 4500);
    ASSERT_LE(doc.getAllocatedMemory(), 5u * 1024u);
    ASSERT_GT(doc.getAllocatedMemory(), 4u * 1024u);
}

TEST_F(JsonCompact, Compact_SharedPtrConstFlow)
{
    // The agentcache flow: parse -> compact -> shared_ptr<const Json>. The move must
    // preserve the compact allocator (a copy would fall back to 64 KB chunks).
    const Json parsed {AGENT_HEADER};
    auto header = std::make_shared<const Json>(parsed.compact());

    std::string_view id;
    ASSERT_EQ(header->getString(id, "/wazuh/agent/id"), RetGet::Success);
    ASSERT_EQ(id, "001");
    ASSERT_LE(header->getAllocatedMemory(), Json::COMPACT_INITIAL_CAPACITY);
}

/************************************************************************************/
// Bounded parsing: documents built from text are capped at Json::MAX_DEPTH levels
/************************************************************************************/

/// open×n + leaf + close×n (arrays: "[" / "]"; objects: "{\"a\":" / "}").
static std::string nested(std::string_view open, std::string_view close, std::size_t n, std::string_view leaf = "1")
{
    std::string text;
    text.reserve((open.size() + close.size()) * n + leaf.size());
    for (std::size_t i = 0; i < n; ++i)
    {
        text.append(open);
    }
    text.append(leaf);
    for (std::size_t i = 0; i < n; ++i)
    {
        text.append(close);
    }
    return text;
}

TEST_F(JsonBase, MaxDepthArraysParse)
{
    const auto text = nested("[", "]", Json::MAX_DEPTH);
    const Json fromChars {text.c_str()};
    const Json fromView {std::string_view {text}};
    const Json fromCompact = Json::compact(text);
    for (const Json* doc : {&fromChars, &fromView, &fromCompact})
    {
        EXPECT_TRUE(doc->isArray());
        EXPECT_EQ(doc->str(), text);
    }

    // The depth is the open containers at any point, not their total: two sibling chains of
    // MAX_DEPTH - 1 inside the root reach MAX_DEPTH, and parse.
    const auto siblings =
        "[" + nested("[", "]", Json::MAX_DEPTH - 1) + "," + nested("[", "]", Json::MAX_DEPTH - 1) + "]";
    const Json fromSiblings {std::string_view {siblings}};
    EXPECT_EQ(fromSiblings.str(), siblings);
}

TEST_F(JsonBase, MaxDepthObjectsParse)
{
    const auto text = nested("{\"a\":", "}", Json::MAX_DEPTH);
    const Json fromChars {text.c_str()};
    const Json fromView {std::string_view {text}};
    const Json fromCompact = Json::compact(text);
    for (const Json* doc : {&fromChars, &fromView, &fromCompact})
    {
        EXPECT_TRUE(doc->isObject());
        EXPECT_EQ(doc->str(), text);
    }

    // Mirror of the array siblings case: pins the EndObject decrement (two object chains of MAX_DEPTH - 1
    // under the root reach MAX_DEPTH only if the counter comes back down after the first one).
    const auto siblings = "{\"a\":" + nested("{\"a\":", "}", Json::MAX_DEPTH - 1)
                          + ",\"b\":" + nested("{\"a\":", "}", Json::MAX_DEPTH - 1) + "}";
    const Json fromSiblings {std::string_view {siblings}};
    EXPECT_EQ(fromSiblings.str(), siblings);
}

// Alternating object -> array -> object chain of n containers around a scalar leaf.
static std::string mixedNested(std::size_t n)
{
    std::string text;
    for (std::size_t i = 0; i < n; ++i)
    {
        text.append(i % 2 == 0 ? "{\"a\":" : "[");
    }
    text.append("1");
    for (std::size_t i = n; i > 0; --i)
    {
        text.append((i - 1) % 2 == 0 ? "}" : "]");
    }
    return text;
}

TEST_F(JsonBase, MaxDepthMixedChain)
{
    const auto ok = mixedNested(Json::MAX_DEPTH);
    EXPECT_EQ(Json(ok.c_str()).str(), ok);
    EXPECT_EQ(Json(std::string_view {ok}).str(), ok);
    EXPECT_EQ(Json::compact(ok).str(), ok);

    // One level more is rejected by every text entry point with the depth message.
    const auto tooDeep = mixedNested(Json::MAX_DEPTH + 1);
    const auto rejects = [&tooDeep](const std::function<void()>& build)
    {
        try
        {
            build();
            FAIL() << "expected the depth cap to reject a mixed chain of " << Json::MAX_DEPTH + 1 << " levels";
        }
        catch (const std::runtime_error& e)
        {
            EXPECT_NE(std::string_view {e.what()}.find(Json::DEPTH_ERROR_MSG), std::string_view::npos) << e.what();
        }
    };
    rejects([&tooDeep]() { Json {tooDeep.c_str()}; });
    rejects([&tooDeep]() { Json {std::string_view {tooDeep}}; });
    rejects([&tooDeep]() { Json::compact(tooDeep); });
}

// Pins the cap itself: a silent change of MAX_DEPTH must break this test (the other cases derive their depths from
// the constant, so they would adapt). 256 is the value signed in the design (N5); revisit here if it changes.
TEST_F(JsonBase, MaxDepthIs256)
{
    ASSERT_EQ(Json::MAX_DEPTH, 256u);
    ASSERT_NO_THROW(Json(nested("[", "]", 256).c_str()));
    ASSERT_THROW(Json(nested("[", "]", 257).c_str()), std::runtime_error);
}

TEST_F(JsonBase, DepthAboveMaxThrows)
{
    const auto expectDepthError = [](const std::function<void()>& build, const std::string& what)
    {
        try
        {
            build();
            ADD_FAILURE() << "no exception for " << what;
        }
        catch (const std::runtime_error& e)
        {
            const std::string message {e.what()};
            EXPECT_NE(message.find(Json::DEPTH_ERROR_MSG), std::string::npos) << what << ": " << message;
            EXPECT_NE(message.find(std::to_string(Json::MAX_DEPTH)), std::string::npos) << what << ": " << message;
        }
    };

    const std::vector<std::pair<std::string, std::string>> cases {
        {"arrays", nested("[", "]", Json::MAX_DEPTH + 1)},
        {"objects", nested("{\"a\":", "}", Json::MAX_DEPTH + 1)},
    };
    for (const auto& [name, text] : cases)
    {
        expectDepthError([&]() { Json doc {text.c_str()}; }, name + " via Json(const char*)");
        expectDepthError([&]() { Json doc {std::string_view {text}}; }, name + " via Json(std::string_view)");
        expectDepthError([&]() { auto doc = Json::compact(text); }, name + " via Json::compact");
    }
}

TEST_F(JsonBase, SyntaxErrorMessagesUnchanged)
{
    const std::vector<std::pair<std::string, std::string>> cases {
        {"{not valid json", "JSON document could not be parsed: Missing a name for object member."},
        {"[1,2", "JSON document could not be parsed: Missing a comma or ']' after an array element."},
    };
    for (const auto& [text, expected] : cases)
    {
        try
        {
            Json doc {text.c_str()};
            ADD_FAILURE() << "no exception for " << text;
        }
        catch (const std::runtime_error& e)
        {
            ASSERT_STREQ(e.what(), expected.c_str());
        }
        try
        {
            Json doc {std::string_view {text}};
            ADD_FAILURE() << "no exception for " << text;
        }
        catch (const std::runtime_error& e)
        {
            ASSERT_STREQ(e.what(), expected.c_str());
        }
        try
        {
            auto doc = Json::compact(text);
            ADD_FAILURE() << "no exception for " << text;
        }
        catch (const std::runtime_error& e)
        {
            ASSERT_STREQ(e.what(), expected.c_str());
        }
    }
}

TEST_F(JsonBase, ParseBoundedRequiresNullDocument)
{
    // PRECONDITION of Json::parseBounded(): the target document is fresh (null), because
    // rapidjson's Document::Populate keeps the previous value when the parse fails. It is
    // checked with RAPIDJSON_ASSERT (= assert()), which aborts in debug builds; in NDEBUG
    // builds nothing is checked and EXPECT_DEBUG_DEATH only runs the statement.
    EXPECT_DEBUG_DEATH(
        {
            json::Document doc;
            doc.SetObject();
            rapidjson::StringStream stream("[1]");
            static_cast<void>(Json::parseBounded(doc, stream));
        },
        "IsNull");
}

/************************************************************************************/
// Stack probe (RNF-4): one deep operation on a thread with a chosen stack size.
//
// Driven by the environment (read at run time, skipped when WAZUH_STACK_PROBE_OP is unset):
//   WAZUH_STACK_PROBE_OP     parse|copy|set|append|str|eq|merge|mergearr|erase|getfields|rename
//   WAZUH_STACK_PROBE_SHAPE  obj (default) | arr | mix
//   WAZUH_STACK_PROBE_DEPTH  nesting depth of the fixture (default 4096)
//   WAZUH_STACK_PROBE_KIB    stack size of the probe thread in KiB (default 4096)
// Prints PROBE_EFFECTIVE_KIB=<n> (read inside the thread) and PROBE_RESULT=PASS|FAIL.
/************************************************************************************/
namespace
{
/// Level 0 is the root. obj: every level is {"s":1,"k":<child>}; arr: [<child>]; mix: object, array, object...
bool isObjectLevel(std::string_view shape, std::size_t level)
{
    return shape == "obj" || (shape == "mix" && level % 2 == 0);
}

struct DeepText
{
    std::string text;     ///< JSON text of the levels [from, depth) around the leaf.
    std::string leafPath; ///< JSON Pointer from the first of those levels to the leaf.
};

DeepText deepText(std::string_view shape, std::size_t from, std::size_t depth, std::string_view leaf)
{
    DeepText out;
    for (auto level = from; level < depth; ++level)
    {
        const bool isObj = isObjectLevel(shape, level);
        out.text += isObj ? R"({"s":1,"k":)" : "[";
        out.leafPath += isObj ? "/k" : "/0";
    }
    out.text += leaf;
    for (auto level = depth; level-- > from;)
    {
        out.text += isObjectLevel(shape, level) ? "}" : "]";
    }
    return out;
}

struct DeepFixture
{
    Json value;
    std::string leafPath;
};

/// Builds a @p depth-level document without ever parsing more than 64 levels: parses the innermost
/// levels and wraps them one level at a time with set()/appendJson().
DeepFixture buildDeep(std::string_view shape, std::size_t depth, std::string_view leaf)
{
    constexpr std::size_t PARSED_LEVELS = 64;
    const std::size_t from = depth > PARSED_LEVELS ? depth - PARSED_LEVELS : 0;
    auto inner = deepText(shape, from, depth, leaf);
    DeepFixture fixture {Json {std::string_view {inner.text}}, std::move(inner.leafPath)};
    for (auto level = from; level-- > 0;)
    {
        if (isObjectLevel(shape, level))
        {
            Json wrapper {R"({"s":1})"};
            wrapper.set("/k", fixture.value);
            fixture.value = std::move(wrapper);
            fixture.leafPath.insert(0, "/k");
        }
        else
        {
            Json wrapper {"[]"};
            wrapper.appendJson(fixture.value);
            fixture.value = std::move(wrapper);
            fixture.leafPath.insert(0, "/0");
        }
    }
    return fixture;
}

std::size_t envSize(const char* name, std::size_t fallback)
{
    const char* raw = std::getenv(name);
    return (raw == nullptr || *raw == '\0') ? fallback : static_cast<std::size_t>(std::stoull(raw));
}

struct ProbeContext
{
    std::function<void()> op;
    std::string error;
    std::size_t effectiveKiB {0};
    int attrRc {-1};
};

void* runProbe(void* arg)
{
    auto* ctx = static_cast<ProbeContext*>(arg);
    pthread_attr_t attr;
    ctx->attrRc = pthread_getattr_np(pthread_self(), &attr);
    if (ctx->attrRc == 0)
    {
        std::size_t stackSize {0};
        ctx->attrRc = pthread_attr_getstacksize(&attr, &stackSize);
        pthread_attr_destroy(&attr);
        ctx->effectiveKiB = stackSize / 1024;
    }
    std::printf("PROBE_EFFECTIVE_KIB=%zu\n", ctx->effectiveKiB);
    std::fflush(stdout);
    try
    {
        ctx->op();
    }
    catch (const std::exception& e)
    {
        ctx->error = e.what();
    }
    catch (...)
    {
        ctx->error = "unknown exception";
    }
    return nullptr;
}
} // namespace

TEST_F(JsonBase, DeepOps_StackProbe)
{
    const char* opEnv = std::getenv("WAZUH_STACK_PROBE_OP");
    if (opEnv == nullptr || *opEnv == '\0')
    {
        GTEST_SKIP() << "WAZUH_STACK_PROBE_OP is not set";
    }
    const std::string op {opEnv};
    const char* shapeEnv = std::getenv("WAZUH_STACK_PROBE_SHAPE");
    const std::string shape {(shapeEnv == nullptr || *shapeEnv == '\0') ? "obj" : shapeEnv};
    const auto depth = envSize("WAZUH_STACK_PROBE_DEPTH", 4096);
    const auto kib = envSize("WAZUH_STACK_PROBE_KIB", 4096);
    ASSERT_TRUE(shape == "obj" || shape == "arr" || shape == "mix") << "unknown shape " << shape;
    ASSERT_GE(depth, 1u);
    std::printf("PROBE_CASE op=%s shape=%s depth=%zu kib=%zu\n", op.c_str(), shape.c_str(), depth, kib);
    std::fflush(stdout);

    const bool objectRoot = shape != "arr";
    if ((op == "merge" && !objectRoot) || (op == "mergearr" && shape != "arr") || (op == "erase" && !objectRoot)
        || (op == "getfields" && shape != "obj"))
    {
        GTEST_SKIP() << "operation " << op << " does not apply to shape " << shape;
    }

    const auto report = [](bool pass, const std::string& detail)
    {
        std::printf("PROBE_RESULT=%s\n", pass ? "PASS" : "FAIL");
        std::fflush(stdout);
        EXPECT_TRUE(pass) << detail;
    };

    // parse above the cap: rejected before any DOM exists, no thread needed.
    if (op == "parse" && depth > Json::MAX_DEPTH)
    {
        const auto text = deepText(shape, 0, depth, R"("x")").text;
        std::string message;
        try
        {
            Json doc {std::string_view {text}};
        }
        catch (const std::runtime_error& e)
        {
            message = e.what();
        }
        report(message.find(Json::DEPTH_ERROR_MSG) != std::string::npos, "expected a depth error, got: " + message);
        return;
    }

    // Fixture and every input of the operation are built here, on the main thread.
    std::string text;
    std::string leafPath;
    std::optional<DeepFixture> source;
    std::optional<Json> other;
    if (op == "parse")
    {
        auto deep = deepText(shape, 0, depth, R"("x")");
        text = std::move(deep.text);
        leafPath = std::move(deep.leafPath);
    }
    else
    {
        source.emplace(buildDeep(shape, depth, R"("x")"));
        leafPath = source->leafPath;
        if (op == "set" || op == "append")
        {
            other.emplace("{}");
        }
        else if (op == "eq")
        {
            other.emplace(source->value);
        }
        else if (op == "merge" || op == "mergearr")
        {
            other.emplace(std::move(buildDeep(shape, depth, R"("y")").value)); // same keys, different leaf
        }
    }

    // Results, written by the probe thread and checked after the join.
    std::optional<Json> parsed;
    std::optional<Json> copied;
    std::optional<std::vector<std::string>> fields;
    std::size_t strSize {0};
    bool flag {false};

    ProbeContext ctx;
    std::function<bool()> check;
    if (op == "parse")
    {
        ctx.op = [&]()
        {
            parsed.emplace(std::string_view {text});
        };
        check = [&]()
        {
            return parsed && parsed->equalsString(leafPath, "x");
        };
    }
    else if (op == "copy")
    {
        ctx.op = [&]()
        {
            copied.emplace(source->value);
        };
        check = [&]()
        {
            return copied && copied->exists(leafPath);
        };
    }
    else if (op == "set")
    {
        ctx.op = [&]()
        {
            other->set("/a", source->value);
        };
        check = [&]()
        {
            return other->exists("/a" + leafPath);
        };
    }
    else if (op == "append")
    {
        ctx.op = [&]()
        {
            other->appendJson(source->value, "/arr");
        };
        check = [&]()
        {
            return other->exists("/arr/0" + leafPath);
        };
    }
    else if (op == "str")
    {
        ctx.op = [&]()
        {
            strSize = source->value.str().size();
        };
        check = [&]()
        {
            // str() of the fixture is exactly the composed text (same member order, no whitespace).
            return strSize == deepText(shape, 0, depth, R"("x")").text.size();
        };
    }
    else if (op == "eq")
    {
        ctx.op = [&]()
        {
            flag = (*other == source->value);
        };
        check = [&]()
        {
            return flag;
        };
    }
    else if (op == "merge")
    {
        ctx.op = [&]()
        {
            other->merge(json::RECURSIVE, source->value, "");
        };
        // obj: the source leaf wins; mix: the first array keeps both elements, the leaf path still resolves.
        check = [&]()
        {
            return shape == "obj" ? other->equalsString(leafPath, "x") : other->exists(leafPath);
        };
    }
    else if (op == "mergearr")
    {
        ctx.op = [&]()
        {
            other->merge(json::RECURSIVE, source->value, "");
        };
        check = [&]()
        {
            return other->size() == 2;
        };
    }
    else if (op == "erase")
    {
        ctx.op = [&]()
        {
            flag = source->value.eraseIfKey([](const std::string&) { return false; }, true, "");
        };
        check = [&]()
        {
            return !flag && source->value.exists(leafPath);
        };
    }
    else if (op == "getfields")
    {
        ctx.op = [&]()
        {
            fields = source->value.getFields();
        };
        check = [&]()
        {
            return fields && fields->size() >= depth;
        };
    }
    else if (op == "rename")
    {
        ctx.op = [&]()
        {
            flag = source->value.renameIfKey([](std::string_view in, std::string& out) { out.assign(in); }, true, "");
        };
        check = [&]()
        {
            return !flag && source->value.equalsString(leafPath, "x");
        };
    }
    else
    {
        FAIL() << "unknown operation " << op;
    }

    pthread_attr_t attr;
    ASSERT_EQ(pthread_attr_init(&attr), 0);
    const int stackRc = pthread_attr_setstacksize(&attr, kib * 1024);
    if (stackRc != 0)
    {
        pthread_attr_destroy(&attr);
        FAIL() << "pthread_attr_setstacksize(" << kib << " KiB) failed: " << stackRc;
    }
    pthread_t thread;
    const int createRc = pthread_create(&thread, &attr, runProbe, &ctx);
    pthread_attr_destroy(&attr);
    ASSERT_EQ(createRc, 0) << "pthread_create failed";
    ASSERT_EQ(pthread_join(thread, nullptr), 0) << "pthread_join failed";
    EXPECT_EQ(ctx.attrRc, 0) << "pthread_getattr_np/pthread_attr_getstacksize failed";

    report(ctx.error.empty() && check(), ctx.error.empty() ? "check failed" : "operation threw: " + ctx.error);
}

TEST_F(JsonBase, GetUniqueStringRejectsRepeatedIdentitySteps)
{
    for (const auto text : {R"({"wazuh":{"agent":{"id":"001","id":"001"}}})",
                            R"({"wazuh":{"agent":{"id":"001"},"agent":{"id":"002"}}})",
                            R"({"wazuh":{"agent":{"id":"001"}},"wazuh":{"agent":{"id":"002"}}})",
                            R"({"wazuh":{"agent":{"id":"001"}},"\u0077azuh":{"agent":{"id":"001"}}})",
                            R"({"wazuh":{"agent":{"id":"001","\u0069d":"001"}}})"})
    {
        SCOPED_TRACE(text);
        Json doc {text};
        std::string_view out = "unchanged";
        EXPECT_EQ(doc.getUniqueString(out, "/wazuh/agent/id"), RetGet::NotFound);
        EXPECT_EQ(out, "unchanged");
    }
}

TEST_F(JsonBase, GetUniqueStringUsesDecodedNamesAndLengths)
{
    Json doc {
        R"({"\u0077azuh":{"agent":{"id":"001","name":1,"name":2}},"wazuh\u0000x":{},"wazuh/agent":{},"a/b":{"~":"ok"},"0":"numeric key"})"};
    std::string_view out;
    ASSERT_EQ(doc.getUniqueString(out, "/wazuh/agent/id"), RetGet::Success);
    EXPECT_EQ(out, "001");
    ASSERT_EQ(doc.getUniqueString(out, "/a~1b/~0"), RetGet::Success);
    EXPECT_EQ(out, "ok");
    ASSERT_EQ(doc.getUniqueString(out, "/0"), RetGet::Success);
    EXPECT_EQ(out, "numeric key");
    Json scalar {R"("a\u0000b")"};
    ASSERT_EQ(scalar.getUniqueString(out, ""), RetGet::Success);
    EXPECT_EQ(out, std::string_view("a\0b", 3));
}

TEST_F(JsonBase, GetUniqueStringRejectsWrongTypesAndMissingSteps)
{
    for (const auto text :
         {R"([])", R"({"wazuh":null})", R"({"wazuh":{"agent":[]}})", R"({"wazuh":{"agent":{"id":123}}})"})
    {
        Json doc {text};
        std::string_view out = "unchanged";
        EXPECT_EQ(doc.getUniqueString(out, "/wazuh/agent/id"), RetGet::WrongType) << text;
        EXPECT_EQ(out, "unchanged");
    }
    for (const auto text : {R"({})", R"({"wazuh":{}})", R"({"wazuh":{"agent":{}}})"})
    {
        Json doc {text};
        std::string_view out = "unchanged";
        EXPECT_EQ(doc.getUniqueString(out, "/wazuh/agent/id"), RetGet::NotFound) << text;
        EXPECT_EQ(out, "unchanged");
    }
}

TEST(JsonMemberNames, VisitsOnlySelectedObjectNamesWithoutTruncatingThem)
{
    const Json value {R"({"a.b":null,"nested":{"key":1,"key":2,"key\u0000x":3,"\u0065scaped":4},"scalar":1})"};
    std::vector<std::string> names;
    EXPECT_FALSE(value.anyMemberName(
        [&](std::string_view name)
        {
            names.emplace_back(name);
            return false;
        },
        PointerPath {"/nested"}));
    EXPECT_EQ(names, (std::vector<std::string> {"key", "key", std::string("key\0x", 5), "escaped"}));
    int visited = 0;
    EXPECT_TRUE(value.anyMemberName(
        [&](std::string_view name)
        {
            ++visited;
            return name == "a.b";
        }));
    EXPECT_EQ(visited, 1); // Stop at the first match; do not inspect values or nested objects.
    EXPECT_FALSE(value.anyMemberName([](std::string_view) { return true; }, PointerPath {"/missing"}));
    EXPECT_FALSE(value.anyMemberName([](std::string_view) { return true; }, PointerPath {"/scalar"}));
    EXPECT_FALSE(Json {R"([])"}.anyMemberName([](std::string_view) { return true; }));
}

TEST(JsonMemberNames, GetObjectReturnsNamesWithoutTruncatingThem)
{
    const Json value {R"({"a\u0000b":1,"plain":2,"":3})"};

    const auto members = value.getObject();
    ASSERT_TRUE(members.has_value());
    ASSERT_EQ(members->size(), 3);
    EXPECT_EQ(std::get<0>(members->at(0)), std::string("a\0b", 3));
    EXPECT_EQ(std::get<0>(members->at(1)), "plain");
    EXPECT_EQ(std::get<0>(members->at(2)), "");
}
