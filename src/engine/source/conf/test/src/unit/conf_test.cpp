// SPDX-License-Identifier: AGPL-3.0-or-later
#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include <conf/conf.hpp>
#include <conf/keys.hpp>
#include <iockvdb/types.hpp>

#include "mockFileLoader.hpp"
#include "utils.hpp"

namespace conf::mocks
{
std::shared_ptr<MockFileLoader> createMockFileLoader(const OptionMap& configMap)
{
    auto mockFileLoader = std::make_shared<MockFileLoader>();

    try
    {
        EXPECT_CALL(*mockFileLoader, load()).WillOnce(testing::Return(configMap));
    }
    catch (const std::exception& e)
    {
        throw std::runtime_error(fmt::format("Error creating the mock file loader: '{}'", e.what()));
    }
    return mockFileLoader;
}
} // namespace conf::mocks
namespace
{

/************************************************************************
 *                              Build Test
 ************************************************************************/
TEST(ConfTest, BuildConf)
{
    // Success
    conf::Conf conf(std::make_shared<conf::mocks::MockFileLoader>());

    // Failure
    EXPECT_THROW(conf::Conf(nullptr), std::invalid_argument);
}

/************************************************************************
 *                       Add Unit Test
 ************************************************************************/

TEST(AddUnit, success)
{
    conf::Conf conf(std::make_shared<conf::mocks::MockFileLoader>());

    // Success
    EXPECT_NO_THROW(conf.addUnit("TEST", "TEST_ENV", 10));
    EXPECT_NO_THROW(conf.addUnit("TEST_1", "TEST_ENV_1", static_cast<int64_t>(std::numeric_limits<int64_t>::min())));
    EXPECT_NO_THROW(conf.addUnit("TEST_2", "TEST_ENV_2", std::string("test")));
    EXPECT_NO_THROW(conf.addUnit("TEST_3", "TEST_ENV_3", std::vector<std::string> {"hello", "world"}));
    EXPECT_NO_THROW(conf.addUnit("TEST_4", "TEST_ENV_4", false));
}

TEST(AddUnit, duplicateOrEmpty)
{
    conf::Conf conf(std::make_shared<conf::mocks::MockFileLoader>());

    // Failure, duplicate
    EXPECT_NO_THROW(conf.addUnit("TEST_DUPLICATE", "TEST_ENV_DUPLICATE", 10));
    EXPECT_THROW(conf.addUnit("TEST_DUPLICATE", "TEST_ENV_DUPLICATE", 10), std::invalid_argument);

    // Same Key
    EXPECT_NO_THROW(conf.addUnit("TEST_SAME_KEY", "TEST_SAME_KEY_0", 10));
    EXPECT_THROW(conf.addUnit("TEST_SAME_KEY", "TEST_SAME_KEY_1", 10), std::invalid_argument);

    // Same Environment variable
    EXPECT_NO_THROW(conf.addUnit("TEST_SAME_ENV_0", "TEST_SAME_ENV", 10));
    EXPECT_THROW(conf.addUnit("TEST_SAME_ENV_1", "TEST_SAME_ENV", 10), std::invalid_argument);

    // Empty key
    EXPECT_THROW(conf.addUnit("", "TEST_EMPTY", 10), std::invalid_argument);

    // Empty environment variable
    EXPECT_THROW(conf.addUnit("TEST_EMPTY", "", 10), std::invalid_argument);

    // Empty key and environment variable
    EXPECT_THROW(conf.addUnit("", "", 10), std::invalid_argument);
}

TEST(AddUnit, addBeforeLoad)
{
    conf::OptionMap configMap;
    configMap["analysisd.example"] = "true";
    auto mockFileLoader = conf::mocks::createMockFileLoader(configMap);
    conf::Conf conf(mockFileLoader);

    // Success
    EXPECT_NO_THROW(conf.addUnit("/TEST", "TEST_ENV", 10));

    // Load
    EXPECT_NO_THROW(conf.load());

    // Failure, add after load
    EXPECT_THROW(conf.addUnit("/TEST_1", "TEST_ENV_1", 10), std::logic_error);
}

/************************************************************************
 *                       Load And Validate Test
 ************************************************************************/
TEST(LoadTest, Multiload)
{
    conf::OptionMap configMap;
    configMap["analysisd.example"] = "true";
    auto mockFileLoader = conf::mocks::createMockFileLoader(configMap);
    conf::Conf conf(mockFileLoader);

    // Success
    EXPECT_NO_THROW(conf.load());
    EXPECT_THROW(conf.load(), std::logic_error);
}

/**
 * Test fixture for the Conf class.
 * the parameters are:
 * 1. JSON Returned from the API
 * 2. Expected failure
 */
class CustomConfValidate : public ::testing::TestWithParam<std::tuple<conf::OptionMap, bool>>
{
protected:
    std::shared_ptr<conf::mocks::MockFileLoader> m_fileLoader;
    std::shared_ptr<conf::Conf> m_conf;

    void SetUp() override
    {
        auto m_fileLoader = conf::mocks::createMockFileLoader(std::get<0>(GetParam()));
        m_conf = std::make_shared<conf::Conf>(m_fileLoader);

        // Add the configuration units
        m_conf->addUnit("TEST.INT", "TEST_ENV_INT", static_cast<int>(std::numeric_limits<int>::min()));
        m_conf->addUnit("TEST.INT64", "TEST_ENV_INT64", static_cast<int64_t>(std::numeric_limits<int64_t>::min()));
        m_conf->addUnit("TEST.STRING", "TEST_ENV_STRING", std::string("test"));
        m_conf->addUnit("TEST.STRING_LIST", "TEST_ENV_STRING_LIST", std::vector<std::string> {"hello", "world"});
        m_conf->addUnit("TEST.BOOL", "TEST_ENV_BOOL", false);
        m_conf->addUnit("TEST.SIZE", "TEST_ENV_SIZE", size_t {0});
    }

    void TearDown() override
    {
        // check pending expectations
        EXPECT_TRUE(testing::Mock::VerifyAndClearExpectations(m_fileLoader.get()));

        m_conf.reset();
        m_fileLoader.reset();
    }
};

TEST_P(CustomConfValidate, LoadAndValidate)
{
    const auto& expectThrow = std::get<1>(GetParam());
    if (expectThrow)
    {
        EXPECT_THROW(m_conf->load(), std::runtime_error);
    }
    else
    {
        EXPECT_NO_THROW(m_conf->load());
    }
}

INSTANTIATE_TEST_SUITE_P(
    ConfLoadAndValidate,
    CustomConfValidate,
    ::testing::Values(
        // Success
        // std::make_tuple(conf::OptionMap {}, false),
        std::make_tuple(conf::OptionMap {{"TEST.INT", "10"}}, false),
        std::make_tuple(conf::OptionMap {{"TEST.INT64", "10"}}, false),
        std::make_tuple(conf::OptionMap {{"TEST.STRING", "test"}}, false),
        std::make_tuple(conf::OptionMap {{"TEST.STRING_LIST", "hello"}}, false), // Single value on list
        std::make_tuple(conf::OptionMap {{"TEST.STRING_LIST", "123"}}, false),   // Single numeric string value on list
        std::make_tuple(conf::OptionMap {{"TEST.STRING_LIST", "hello, world"}}, false),
        std::make_tuple(conf::OptionMap {{"TEST.BOOL", "true"}}, false),
        std::make_tuple(conf::OptionMap {{"TEST.BOOL", "false"}}, false),
        std::make_tuple(conf::OptionMap {{"TEST.INT", "-2147483648"}}, false),
        std::make_tuple(conf::OptionMap {{"TEST.SIZE", "0"}}, false),
        std::make_tuple(conf::OptionMap {{"TEST.SIZE", "18446744073709551615"}}, false),

        // Failure
        // Invalid int
        std::make_tuple(conf::OptionMap {{"TEST.INT", "invalid"}}, true),
        std::make_tuple(conf::OptionMap {{"TEST.INT", "10.0"}}, true),
        std::make_tuple(conf::OptionMap {{"TEST.INT", "9223372036854775808"}}, true), // Out of range
        std::make_tuple(conf::OptionMap {{"TEST.INT", "true"}}, true),
        std::make_tuple(conf::OptionMap {{"TEST.INT", "10, 11"}}, true),
        std::make_tuple(conf::OptionMap {{"TEST.INT", "2147483648"}}, true),  // Fits int64, not int
        std::make_tuple(conf::OptionMap {{"TEST.INT", "-2147483649"}}, true), // Fits int64, not int
        std::make_tuple(conf::OptionMap {{"TEST.INT", " 10"}}, true),         // Leading whitespace
        std::make_tuple(conf::OptionMap {{"TEST.INT", "+10"}}, true),
        std::make_tuple(conf::OptionMap {{"TEST.INT", ""}}, true),
        // Invalid int64
        std::make_tuple(conf::OptionMap {{"TEST.INT64", "invalid"}}, true),
        std::make_tuple(conf::OptionMap {{"TEST.INT64", "10.0"}}, true),
        std::make_tuple(conf::OptionMap {{"TEST.INT64", "9223372036854775808"}}, true), // Out of range
        std::make_tuple(conf::OptionMap {{"TEST.INT64", "true"}}, true),
        std::make_tuple(conf::OptionMap {{"TEST.INT64", "10, 11"}}, true),
        std::make_tuple(conf::OptionMap {{"TEST.INT64", " -10"}}, true), // Leading whitespace
        // Invalid size_t
        std::make_tuple(conf::OptionMap {{"TEST.SIZE", "-1"}}, true), // Negative for an unsigned key
        std::make_tuple(conf::OptionMap {{"TEST.SIZE", "-0"}}, true),
        std::make_tuple(conf::OptionMap {{"TEST.SIZE", " 5"}}, true),
        std::make_tuple(conf::OptionMap {{"TEST.SIZE", "18446744073709551616"}}, true), // Out of range
        std::make_tuple(conf::OptionMap {{"TEST.SIZE", "5abc"}}, true),
        // Invalid string list
        std::make_tuple(conf::OptionMap {{"TEST.STRING_LIST", "[hello, world]"}}, true),
        // Invalid bool
        std::make_tuple(conf::OptionMap {{"TEST.BOOL", "invalid"}}, true),
        std::make_tuple(conf::OptionMap {{"TEST.BOOL", "10"}}, true),
        std::make_tuple(conf::OptionMap {{"TEST.BOOL", "[true]"}}, true),
        std::make_tuple(conf::OptionMap {{"TEST.BOOL", "true, false"}}, true)));

/************************************************************************
 *                       Priority Test
 ************************************************************************/
/**
 * Test fixture for the Conf class, testing the priority order, no validation of the API.
 * the parameters are:
 * 1. Default value
 * 2. JSON Returned from the API
 * 3. Optional environment variable value
 * 4. Expected value from the configuration
 * 5. Expected failure
 */

enum class ExpFailType
{
    ON_FILE_LOAD, ///< Expected failure on load (Data validation of the file and environment values)
    ON_GET,       ///< Expected failure on get (Data validation)
    NONE          ///< No expected failure
};

template<typename T>
class CustomConfPriorityTypeT
    : public ::testing::TestWithParam<std::tuple<T, conf::OptionMap, std::optional<std::string>, T, ExpFailType>>
{
protected:
    std::shared_ptr<conf::IFileLoader> m_fileLoader;
    std::shared_ptr<conf::Conf> m_conf;

    void SetUp() override
    {
        logging::testInit();
        // Unset standalone mode to ensure file loader is called
        unsetenv(base::process::ENV_ENGINE_STANDALONE);

        const auto& optionMap = std::get<1>(this->GetParam());
        m_fileLoader = conf::mocks::createMockFileLoader(optionMap);
        m_conf = std::make_shared<conf::Conf>(m_fileLoader);

        // Add the configuration units
        m_conf->addUnit("TEST", "TEST_ENV", std::get<0>(this->GetParam()));

        // Set the environment variable
        if (std::get<2>(this->GetParam()))
        {
            setEnv("TEST_ENV", *std::get<2>(this->GetParam()));
        }

        // Load the configuration
        if (std::get<4>(this->GetParam()) == ExpFailType::ON_FILE_LOAD)
        {
            EXPECT_THROW(m_conf->load(), std::runtime_error);
            // End the test
            SUCCEED();
        }
        else
        {
            m_conf->load();
        }
    }

    void TearDown() override
    {
        // check pending expectations
        EXPECT_TRUE(testing::Mock::VerifyAndClearExpectations(m_fileLoader.get()));

        // Unset the environment variable
        unsetEnv("TEST_ENV");

        // Restore standalone mode for other tests
        setenv(base::process::ENV_ENGINE_STANDALONE, "true", 1);

        m_conf.reset();
        m_fileLoader.reset();
    }

    void runTest()
    {
        const auto& expectException = std::get<4>(this->GetParam());

        switch (expectException)
        {
            case ExpFailType::ON_FILE_LOAD: return;
            case ExpFailType::ON_GET: EXPECT_THROW(m_conf->get<T>("TEST"), std::runtime_error); break;
            case ExpFailType::NONE: EXPECT_EQ(m_conf->get<T>("TEST"), std::get<3>(this->GetParam())); break;
            default: FAIL() << "Unexpected expected failure";
        }
    }
};

using CustomConfPriorityInt = CustomConfPriorityTypeT<int>;
TEST_P(CustomConfPriorityInt, PriorityInt)
{
    runTest();
}

INSTANTIATE_TEST_SUITE_P(
    ConfPriorityInt,
    CustomConfPriorityInt,
    ::testing::Values(
        // Default value | Option map | Environment variable | Expected value | Expected failure
        // Success
        std::make_tuple(10, conf::OptionMap {}, std::nullopt, 10, ExpFailType::NONE),
        std::make_tuple(10, conf::OptionMap {}, "20", 20, ExpFailType::NONE),
        std::make_tuple(10, conf::OptionMap {{"TEST", "20"}}, std::nullopt, 20, ExpFailType::NONE),
        std::make_tuple(10, conf::OptionMap {{"TEST", "20"}}, "30", 30, ExpFailType::NONE),
        // Failure on load the configuration (Data validation): an environment value that does not parse is refused
        std::make_tuple(10, conf::OptionMap {}, "invalid", 10, ExpFailType::ON_FILE_LOAD),
        std::make_tuple(10, conf::OptionMap {{"TEST", "20"}}, "invalid", 20, ExpFailType::ON_FILE_LOAD),
        std::make_tuple(10, conf::OptionMap {{"TEST", "invalid"}}, std::nullopt, 10, ExpFailType::ON_FILE_LOAD),
        std::make_tuple(10, conf::OptionMap {{"TEST", "false"}}, std::nullopt, 10, ExpFailType::ON_FILE_LOAD)
        // END
        ));

using CustomConfPriorityInt64 = CustomConfPriorityTypeT<int64_t>;
TEST_P(CustomConfPriorityInt64, PriorityInt64)
{
    runTest();
}

INSTANTIATE_TEST_SUITE_P(
    ConfPriorityInt64,
    CustomConfPriorityInt64,
    ::testing::Values(
        // Default value | Option Map | Environment variable | Expected value | Expected failure
        // Success
        std::make_tuple(10, conf::OptionMap {}, std::nullopt, 10, ExpFailType::NONE),
        std::make_tuple(10, conf::OptionMap {}, "20", 20, ExpFailType::NONE),
        std::make_tuple(10, conf::OptionMap {{"TEST", "20"}}, std::nullopt, 20, ExpFailType::NONE),
        std::make_tuple(10, conf::OptionMap {{"TEST", "20"}}, "30", 30, ExpFailType::NONE),
        std::make_tuple(std::numeric_limits<int64_t>::min(),
                        conf::OptionMap {},
                        std::nullopt,
                        std::numeric_limits<int64_t>::min(),
                        ExpFailType::NONE),
        std::make_tuple(std::numeric_limits<int64_t>::min(),
                        conf::OptionMap {{"TEST", "9223372036854775807"}},
                        std::nullopt,
                        9223372036854775807,
                        ExpFailType::NONE),
        // Failure on load the configuration (Data validation): an environment value that does not parse is refused
        std::make_tuple(10, conf::OptionMap {}, "invalid", 10, ExpFailType::ON_FILE_LOAD),
        std::make_tuple(10, conf::OptionMap {{"TEST", "20"}}, "invalid", 20, ExpFailType::ON_FILE_LOAD),
        std::make_tuple(10, conf::OptionMap {{"TEST", "invalid"}}, std::nullopt, 10, ExpFailType::ON_FILE_LOAD),
        std::make_tuple(10, conf::OptionMap {{"TEST", "false"}}, std::nullopt, 10, ExpFailType::ON_FILE_LOAD)
        // END
        ));

using CustomConfPriorityStringList = CustomConfPriorityTypeT<std::vector<std::string>>;

TEST_P(CustomConfPriorityStringList, PriorityStringList)
{
    runTest();
}

INSTANTIATE_TEST_SUITE_P(ConfPriorityStringList,
                         CustomConfPriorityStringList,
                         ::testing::Values(
                             // Default value | Option Map | Environment variable | Expected value | Expected failure
                             // Success
                             std::make_tuple(std::vector<std::string> {"hello", "world"},
                                             conf::OptionMap {},
                                             std::nullopt,
                                             std::vector<std::string> {"hello", "world"},
                                             ExpFailType::NONE),
                             std::make_tuple(std::vector<std::string> {"hello", "world"},
                                             conf::OptionMap {},
                                             "hello,world",
                                             std::vector<std::string> {"hello", "world"},
                                             ExpFailType::NONE),
                             std::make_tuple(std::vector<std::string> {"hello", "world"},
                                             conf::OptionMap {{"TEST", "hello, world2"}},
                                             std::nullopt,
                                             std::vector<std::string> {"hello", "world2"},
                                             ExpFailType::NONE),
                             std::make_tuple(std::vector<std::string> {"hello", "world"},
                                             conf::OptionMap {{"TEST", "hello, world"}},
                                             "world,hello,yes",
                                             std::vector<std::string> {"world", "hello", "yes"},
                                             ExpFailType::NONE),
                             std::make_tuple(std::vector<std::string> {"hello", "world"},
                                             conf::OptionMap {},
                                             "hello",
                                             std::vector<std::string> {"hello"},
                                             ExpFailType::NONE),
                             std::make_tuple(std::vector<std::string> {"hello", "world"},
                                             conf::OptionMap {},
                                             "hello,10",
                                             std::vector<std::string> {"hello", "10"},
                                             ExpFailType::NONE),
                             std::make_tuple(std::vector<std::string> {"hello", "world"},
                                             conf::OptionMap {},
                                             R"(hello[],world)",
                                             std::vector<std::string> {"hello[]", "world"},
                                             ExpFailType::NONE),
                             // Bracket notation in the environment fails the load
                             std::make_tuple(std::vector<std::string> {"hello", "world"},
                                             conf::OptionMap {},
                                             R"([hello,world])",
                                             std::vector<std::string> {"hello", "world"},
                                             ExpFailType::ON_FILE_LOAD),
                             std::make_tuple(std::vector<std::string> {"hello", "world"},
                                             conf::OptionMap {{"TEST", "hello"}},
                                             std::nullopt,
                                             std::vector<std::string> {"hello"},
                                             ExpFailType::NONE)
                             // END
                             ));

using CustomConfPriorityBool = CustomConfPriorityTypeT<bool>;

TEST_P(CustomConfPriorityBool, PriorityBool)
{
    runTest();
}

INSTANTIATE_TEST_SUITE_P(
    ConfPriorityBool,
    CustomConfPriorityBool,
    ::testing::Values(
        // Default value | Option Map | Environment variable | Expected value | Expected failure
        // Success
        std::make_tuple(false, conf::OptionMap {}, std::nullopt, false, ExpFailType::NONE),
        std::make_tuple(false, conf::OptionMap {}, "true", true, ExpFailType::NONE),
        std::make_tuple(false, conf::OptionMap {{"TEST", "true"}}, std::nullopt, true, ExpFailType::NONE),
        std::make_tuple(false, conf::OptionMap {{"TEST", "true"}}, "false", false, ExpFailType::NONE),
        std::make_tuple(true, conf::OptionMap {{"TEST", "true"}}, "false", false, ExpFailType::NONE),
        // Failure on load the configuration (Data validation): an environment value that does not parse is refused
        std::make_tuple(false, conf::OptionMap {}, "invalid", false, ExpFailType::ON_FILE_LOAD),
        std::make_tuple(false, conf::OptionMap {{"TEST", "true"}}, "invalid", true, ExpFailType::ON_FILE_LOAD),
        std::make_tuple(false, conf::OptionMap {{"TEST", "invalid"}}, std::nullopt, false, ExpFailType::ON_FILE_LOAD),
        std::make_tuple(false, conf::OptionMap {{"TEST", "10"}}, std::nullopt, false, ExpFailType::ON_FILE_LOAD),
        std::make_tuple(false, conf::OptionMap {{"TEST", "null"}}, std::nullopt, false, ExpFailType::ON_FILE_LOAD)
        // END
        ));

TEST(ConfGet, invalidType)
{
    logging::testInit();
    // Bad type, should throw a logic error, add INT get DOUBLE
    conf::Conf conf(std::make_shared<conf::mocks::MockFileLoader>());
    conf.addUnit("/TEST", "TEST_ENV", 10);
    EXPECT_THROW(conf.get<double>("/TEST"), std::logic_error);
}

TEST(ConfGet, badKey)
{

    conf::Conf conf(std::make_shared<conf::mocks::MockFileLoader>());

    EXPECT_THROW(conf.get<int>("/TEST"), std::runtime_error);
}

/************************************************************************
 *                       Ranged units
 ************************************************************************/
TEST(ConfRange, AddUnitRejectsABadRange)
{
    conf::Conf conf(std::make_shared<conf::mocks::MockFileLoader>());

    // Empty range
    EXPECT_THROW(conf.addUnit<int>("TEST.RANGE_EMPTY", "TEST_ENV_RANGE_EMPTY", 5, conf::Range {10, 1}),
                 std::logic_error);
    // Negative bound for an unsigned unit
    EXPECT_THROW(conf.addUnit<size_t>("TEST.RANGE_NEG", "TEST_ENV_RANGE_NEG", 5, conf::Range {-1, 10}),
                 std::logic_error);
    // Default outside the range
    EXPECT_THROW(conf.addUnit<int>("TEST.RANGE_DEFAULT", "TEST_ENV_RANGE_DEFAULT", 50, conf::Range {0, 10}),
                 std::logic_error);
    // Valid
    EXPECT_NO_THROW(conf.addUnit<int>("TEST.RANGE_OK", "TEST_ENV_RANGE_OK", 5, conf::Range {0, 10}));
    ASSERT_TRUE(conf.getRange("TEST.RANGE_OK").has_value());
    EXPECT_EQ(conf.getRange("TEST.RANGE_OK")->min, 0);
    EXPECT_EQ(conf.getRange("TEST.RANGE_OK")->max, 10);
    EXPECT_FALSE(conf.getRange("TEST.RANGE_UNKNOWN").has_value());
}

/**
 * Parameters: file map, environment value ("" = unset), expected failure.
 */
class ConfRangeLoad : public ::testing::TestWithParam<std::tuple<conf::OptionMap, std::string, bool>>
{
protected:
    void TearDown() override
    {
        unsetEnv("TEST_ENV_RANGED_INT");
        unsetEnv("TEST_ENV_RANGED_SIZE");
    }
};

// These tests load a file, so they run outside standalone mode, where load() skips the file loader. No
// logging::testInit(): it sets standalone mode and primes isStandaloneModeEnable()'s cache for the process.
TEST_P(ConfRangeLoad, LoadChecksTheEffectiveValue)
{
    unsetenv(base::process::ENV_ENGINE_STANDALONE);
    const auto& [fileMap, envValue, expectThrow] = GetParam();

    unsetEnv("TEST_ENV_RANGED_INT");
    if (!envValue.empty())
    {
        setEnv("TEST_ENV_RANGED_INT", envValue);
    }

    conf::Conf conf(conf::mocks::createMockFileLoader(fileMap));
    conf.addUnit<int>("TEST.RANGED_INT", "TEST_ENV_RANGED_INT", 0, conf::Range {0, 128});
    conf.addUnit<size_t>("TEST.RANGED_SIZE", "TEST_ENV_RANGED_SIZE", 20, conf::Range {1, 3600});

    if (expectThrow)
    {
        EXPECT_THROW(conf.load(), std::runtime_error);
    }
    else
    {
        EXPECT_NO_THROW(conf.load());
    }
}

INSTANTIATE_TEST_SUITE_P(ConfRange,
                         ConfRangeLoad,
                         ::testing::Values(
                             // Defaults are in range
                             std::make_tuple(conf::OptionMap {}, "", false),
                             // File values at the bounds
                             std::make_tuple(conf::OptionMap {{"TEST.RANGED_INT", "0"}}, "", false),
                             std::make_tuple(conf::OptionMap {{"TEST.RANGED_INT", "128"}}, "", false),
                             std::make_tuple(conf::OptionMap {{"TEST.RANGED_SIZE", "1"}}, "", false),
                             std::make_tuple(conf::OptionMap {{"TEST.RANGED_SIZE", "3600"}}, "", false),
                             // File values outside
                             std::make_tuple(conf::OptionMap {{"TEST.RANGED_INT", "999"}}, "", true),
                             std::make_tuple(conf::OptionMap {{"TEST.RANGED_INT", "-1"}}, "", true),
                             std::make_tuple(conf::OptionMap {{"TEST.RANGED_SIZE", "0"}}, "", true),
                             std::make_tuple(conf::OptionMap {{"TEST.RANGED_SIZE", "3601"}}, "", true),
                             // The environment wins over the file, in both directions
                             std::make_tuple(conf::OptionMap {{"TEST.RANGED_INT", "999"}}, "64", false),
                             std::make_tuple(conf::OptionMap {{"TEST.RANGED_INT", "64"}}, "999", true),
                             // An environment value that does not parse is refused, even over a valid file value
                             std::make_tuple(conf::OptionMap {{"TEST.RANGED_INT", "999"}}, "abc", true),
                             std::make_tuple(conf::OptionMap {{"TEST.RANGED_INT", "64"}}, "abc", true),
                             std::make_tuple(conf::OptionMap {{"TEST.RANGED_INT", "64"}}, "2147483648", true),
                             // A file value that does not parse is refused, not replaced by the in-range default
                             std::make_tuple(conf::OptionMap {{"TEST.RANGED_SIZE", "-1"}}, "", true),
                             std::make_tuple(conf::OptionMap {{"TEST.RANGED_SIZE", " 20"}}, "", true),
                             std::make_tuple(conf::OptionMap {{"TEST.RANGED_INT", "64x"}}, "", true)));

TEST(ConfRange, ErrorNamesTheKeySourceAndRange)
{
    unsetenv(base::process::ENV_ENGINE_STANDALONE);
    unsetEnv("TEST_ENV_RANGED_MSG");

    conf::Conf conf(conf::mocks::createMockFileLoader({{"TEST.RANGED_MSG", "999"}}));
    conf.addUnit<int>("TEST.RANGED_MSG", "TEST_ENV_RANGED_MSG", 0, conf::Range {0, 128});

    try
    {
        conf.load();
        FAIL() << "load() accepted an out-of-range value";
    }
    catch (const std::runtime_error& e)
    {
        const std::string msg = e.what();
        EXPECT_NE(msg.find("'TEST.RANGED_MSG'"), std::string::npos) << msg;
        EXPECT_NE(msg.find("internal options file"), std::string::npos) << msg;
        EXPECT_NE(msg.find("'999'"), std::string::npos) << msg;
        EXPECT_NE(msg.find("0 to 128"), std::string::npos) << msg;
    }
}

TEST(ConfRange, ErrorNamesTheEnvironmentVariable)
{
    unsetenv(base::process::ENV_ENGINE_STANDALONE);
    setEnv("TEST_ENV_RANGED_MSG_ENV", "999");

    conf::Conf conf(conf::mocks::createMockFileLoader({}));
    conf.addUnit<int>("TEST.RANGED_MSG_ENV", "TEST_ENV_RANGED_MSG_ENV", 0, conf::Range {0, 128});

    try
    {
        conf.load();
        FAIL() << "load() accepted an out-of-range value";
    }
    catch (const std::runtime_error& e)
    {
        EXPECT_NE(std::string(e.what()).find("environment variable 'TEST_ENV_RANGED_MSG_ENV'"), std::string::npos)
            << e.what();
    }

    unsetEnv("TEST_ENV_RANGED_MSG_ENV");
}

// The engine's own ranges: the documented bounds of the keys whose bad value used to stop only a start
TEST(ConfRange, EngineKeysHaveTheirDocumentedRanges)
{
    conf::Conf conf(std::make_shared<conf::mocks::MockFileLoader>());

    const auto expectRange = [&](std::string_view key, int64_t min, int64_t max)
    {
        const auto range = conf.getRange(key);
        ASSERT_TRUE(range.has_value()) << key;
        EXPECT_EQ(range->min, min) << key;
        EXPECT_EQ(range->max, max) << key;
    };

    expectRange(conf::key::ORCHESTRATOR_THREADS, 0, 128);
    expectRange(conf::key::INDEXER_BULK_MAX_BYTES, 64 * 1024, 100 * 1024 * 1024);
    expectRange(conf::key::INDEXER_FLUSH_INTERVAL, 1, 3600);
    expectRange(conf::key::INDEXER_LOGGER_QUEUE_SIZE, 1, 1024);
    expectRange(conf::key::INDEXER_LOGGER_THREADS, 1, 16);
    expectRange(conf::key::INDEXER_MAX_RETRY_DELAY, 1, 3600);
    expectRange(conf::key::INDEXER_REQUEST_TIMEOUT, 0, 3600);
    expectRange(conf::key::INDEXER_MONITORING_INTERVAL, 1, 3600);
    expectRange(conf::key::CM_SYNC_RETRY_INTERVAL, 0, 3600);
    expectRange(conf::key::EVENT_QUEUE_SIZE, 8192, std::numeric_limits<int>::max());
    expectRange(conf::key::AGENT_METADATA_CACHE_TTL, 1, 86400);
    expectRange(conf::key::SERVER_API_TIMEOUT, 1, std::numeric_limits<int>::max());
    expectRange(conf::key::STREAMLOG_COMPRESSION_LEVEL, 1, 9);
    expectRange(conf::key::IOC_KVDB_BLOCK_CACHE_BYTES, 0, int64_t {4} << 30);
}

TEST(ConfRange, OrchestratorThreadsOutOfRangeFailsTheLoad)
{
    unsetenv(base::process::ENV_ENGINE_STANDALONE);
    unsetenv("WAZUH_ORCHESTRATOR_THREADS");

    conf::Conf conf(conf::mocks::createMockFileLoader({{std::string(conf::key::ORCHESTRATOR_THREADS), "999"}}));
    EXPECT_THROW(conf.load(), std::runtime_error);
}

TEST(ConfRange, IocKvdbBlockCacheOutOfRangeFailsTheLoad)
{
    unsetenv(base::process::ENV_ENGINE_STANDALONE);
    ScopedEnv cacheEnv("WAZUH_IOC_KVDB_BLOCK_CACHE_BYTES");

    // 4 GiB is the inclusive upper bound
    conf::Conf atLimit(
        conf::mocks::createMockFileLoader({{std::string(conf::key::IOC_KVDB_BLOCK_CACHE_BYTES), "4294967296"}}));
    EXPECT_NO_THROW(atLimit.load());

    conf::Conf overLimit(
        conf::mocks::createMockFileLoader({{std::string(conf::key::IOC_KVDB_BLOCK_CACHE_BYTES), "4294967297"}}));
    EXPECT_THROW(overLimit.load(), std::runtime_error);
}

/************************************************************************
 *                 Values that do not parse as their type
 ************************************************************************/
/**
 * Load a Conf with one unsigned and one int unit, no range, outside standalone mode, and return the error of
 * load() ("" when it accepts the values).
 */
std::string loadTypeError(const conf::OptionMap& fileMap)
{
    unsetenv(base::process::ENV_ENGINE_STANDALONE);

    conf::Conf conf(conf::mocks::createMockFileLoader(fileMap));
    conf.addUnit<size_t>("TEST.TYPE_SIZE", "TEST_ENV_TYPE_SIZE", 5);
    conf.addUnit<int>("TEST.TYPE_INT", "TEST_ENV_TYPE_INT", 5);

    try
    {
        conf.load();
    }
    catch (const std::runtime_error& e)
    {
        return e.what();
    }
    return "";
}

// The reported case: a negative value for an unsigned key used to fall back to the default with a warning
TEST(ConfType, NegativeUnsignedFileValueFailsTheLoad)
{
    unsetEnv("TEST_ENV_TYPE_SIZE");
    unsetEnv("TEST_ENV_TYPE_INT");

    const auto msg = loadTypeError({{"TEST.TYPE_SIZE", "-1"}});
    ASSERT_FALSE(msg.empty()) << "load() accepted a negative value for an unsigned key";
    EXPECT_NE(msg.find("'TEST.TYPE_SIZE'"), std::string::npos) << msg;
    EXPECT_NE(msg.find("internal options file"), std::string::npos) << msg;
    EXPECT_NE(msg.find("'-1'"), std::string::npos) << msg;
    EXPECT_NE(msg.find("Expected an integer from 0 to 18446744073709551615"), std::string::npos) << msg;
}

TEST(ConfType, SpacePrefixedFileValueFailsTheLoad)
{
    unsetEnv("TEST_ENV_TYPE_SIZE");
    unsetEnv("TEST_ENV_TYPE_INT");

    EXPECT_FALSE(loadTypeError({{"TEST.TYPE_SIZE", " 5"}}).empty());
    EXPECT_FALSE(loadTypeError({{"TEST.TYPE_INT", " 5"}}).empty());
}

TEST(ConfType, OverflowingIntFileValueFailsTheLoad)
{
    unsetEnv("TEST_ENV_TYPE_SIZE");
    unsetEnv("TEST_ENV_TYPE_INT");

    const auto msg = loadTypeError({{"TEST.TYPE_INT", "2147483648"}});
    ASSERT_FALSE(msg.empty()) << "load() accepted a value an int cannot hold";
    EXPECT_NE(msg.find("'TEST.TYPE_INT'"), std::string::npos) << msg;
    EXPECT_NE(msg.find("'2147483648'"), std::string::npos) << msg;
    EXPECT_NE(msg.find("Expected an integer from -2147483648 to 2147483647"), std::string::npos) << msg;
}

// An environment value used to be converted without a sign check (unsigned) or skipped with a warning (int)
TEST(ConfType, NegativeUnsignedEnvValueFailsTheLoad)
{
    setEnv("TEST_ENV_TYPE_SIZE", "-1");
    unsetEnv("TEST_ENV_TYPE_INT");

    const auto msg = loadTypeError({});
    unsetEnv("TEST_ENV_TYPE_SIZE");

    ASSERT_FALSE(msg.empty()) << "load() accepted a negative environment value for an unsigned key";
    EXPECT_NE(msg.find("'TEST.TYPE_SIZE'"), std::string::npos) << msg;
    EXPECT_NE(msg.find("environment variable 'TEST_ENV_TYPE_SIZE'"), std::string::npos) << msg;
    EXPECT_NE(msg.find("'-1'"), std::string::npos) << msg;
}

TEST(ConfType, OverflowingIntEnvValueFailsTheLoad)
{
    unsetEnv("TEST_ENV_TYPE_SIZE");
    setEnv("TEST_ENV_TYPE_INT", "2147483648");

    const auto msg = loadTypeError({{"TEST.TYPE_INT", "7"}});
    unsetEnv("TEST_ENV_TYPE_INT");

    ASSERT_FALSE(msg.empty()) << "load() accepted an environment value an int cannot hold";
    EXPECT_NE(msg.find("environment variable 'TEST_ENV_TYPE_INT'"), std::string::npos) << msg;
}

TEST(ConfType, ValidValuesLoad)
{
    unsetEnv("TEST_ENV_TYPE_SIZE");
    setEnv("TEST_ENV_TYPE_INT", "-7");

    const auto msg = loadTypeError({{"TEST.TYPE_SIZE", "0"}, {"TEST.TYPE_INT", "7"}});
    unsetEnv("TEST_ENV_TYPE_INT");

    EXPECT_TRUE(msg.empty()) << msg;
}

// The engine's own unsigned ranged key, as an operator would set it
TEST(ConfType, EngineUnsignedKeyRefusesANegativeValue)
{
    unsetenv(base::process::ENV_ENGINE_STANDALONE);
    unsetenv("WAZUH_INDEXER_BULK_MAX_BYTES");

    conf::Conf conf(conf::mocks::createMockFileLoader({{std::string(conf::key::INDEXER_BULK_MAX_BYTES), "-1"}}));
    EXPECT_THROW(conf.load(), std::runtime_error);
}
// Conf::load() reads the file only outside standalone mode, and that mode is cached for the whole
// process on first use (logging::testInit() primes it to true). A test that needs the file must skip,
// not fail, when an earlier step of this process already cached standalone mode.
#define SKIP_UNLESS_FILE_IS_LOADED()                                                                                   \
    if (base::process::isStandaloneModeEnable())                                                                       \
    {                                                                                                                  \
        GTEST_SKIP() << "standalone mode is cached for this process: the configuration file is not read";              \
    }

TEST(ConfTest, AgentCacheDefaultsAndOverrides)
{
    SKIP_UNLESS_FILE_IS_LOADED();
    logging::testInit();
    ScopedEnv entriesEnv("WAZUH_AGENT_METADATA_CACHE_MAX_ENTRIES");
    ScopedEnv bytesEnv("WAZUH_AGENT_METADATA_CACHE_MAX_BYTES");
    conf::Conf defaults(std::make_shared<conf::mocks::MockFileLoader>());
    EXPECT_EQ(defaults.get<size_t>(conf::key::AGENT_METADATA_CACHE_MAX_ENTRIES), 50000u);
    EXPECT_EQ(defaults.get<size_t>(conf::key::AGENT_METADATA_CACHE_MAX_BYTES), 134217728u);

    conf::Conf configured(
        conf::mocks::createMockFileLoader({{std::string(conf::key::AGENT_METADATA_CACHE_MAX_ENTRIES), "17"},
                                           {std::string(conf::key::AGENT_METADATA_CACHE_MAX_BYTES), "8192"}}));
    configured.load();
    EXPECT_EQ(configured.get<size_t>(conf::key::AGENT_METADATA_CACHE_MAX_ENTRIES), 17u);
    EXPECT_EQ(configured.get<size_t>(conf::key::AGENT_METADATA_CACHE_MAX_BYTES), 8192u);
    setEnv("WAZUH_AGENT_METADATA_CACHE_MAX_ENTRIES", "23");
    setEnv("WAZUH_AGENT_METADATA_CACHE_MAX_BYTES", "16384");
    EXPECT_EQ(configured.get<size_t>(conf::key::AGENT_METADATA_CACHE_MAX_ENTRIES), 23u);
    EXPECT_EQ(configured.get<size_t>(conf::key::AGENT_METADATA_CACHE_MAX_BYTES), 16384u);
    EXPECT_EQ(defaults.get<size_t>(conf::key::AGENT_METADATA_CACHE_MAX_ENTRIES), 23u);
    EXPECT_EQ(defaults.get<size_t>(conf::key::AGENT_METADATA_CACHE_MAX_BYTES), 16384u);
}

TEST(ConfTest, IocKvdbBlockCacheDefaultsAndOverrides)
{
    SKIP_UNLESS_FILE_IS_LOADED();
    logging::testInit();
    ScopedEnv cacheEnv("WAZUH_IOC_KVDB_BLOCK_CACHE_BYTES");
    conf::Conf defaults(std::make_shared<conf::mocks::MockFileLoader>());
    EXPECT_EQ(defaults.get<size_t>(conf::key::IOC_KVDB_BLOCK_CACHE_BYTES), 67108864u);

    conf::Conf configured(
        conf::mocks::createMockFileLoader({{std::string(conf::key::IOC_KVDB_BLOCK_CACHE_BYTES), "8388608"}}));
    configured.load();
    EXPECT_EQ(configured.get<size_t>(conf::key::IOC_KVDB_BLOCK_CACHE_BYTES), 8388608u);
    setEnv("WAZUH_IOC_KVDB_BLOCK_CACHE_BYTES", "0");
    EXPECT_EQ(configured.get<size_t>(conf::key::IOC_KVDB_BLOCK_CACHE_BYTES), 0u);
}

TEST(ConfTest, IocKvdbBlockCacheDefaultIsTheManagerDefault)
{
    ScopedEnv cacheEnv("WAZUH_IOC_KVDB_BLOCK_CACHE_BYTES");
    // The documented key and default: an operator sets this name, and 64 MiB is what the docs promise
    EXPECT_EQ(conf::key::IOC_KVDB_BLOCK_CACHE_BYTES, "analysisd.ioc_kvdb_block_cache_bytes");
    EXPECT_EQ(ioc::kvdb::kDefaultBlockCacheBytes, 64ULL * 1024 * 1024);

    conf::Conf defaults(std::make_shared<conf::mocks::MockFileLoader>());
    EXPECT_EQ(defaults.get<size_t>(conf::key::IOC_KVDB_BLOCK_CACHE_BYTES), ioc::kvdb::kDefaultBlockCacheBytes);
}

TEST(ConfTest, IngestServerDefaultsAndOverrides)
{
    SKIP_UNLESS_FILE_IS_LOADED();
    logging::testInit();
    ScopedEnv bodyEnv("WAZUH_SERVER_ENRICHED_EVENTS_MAX_BODY_BYTES");
    ScopedEnv connectionsEnv("WAZUH_SERVER_ENRICHED_EVENTS_MAX_CONNECTIONS");
    ScopedEnv budgetEnv("WAZUH_SERVER_ENRICHED_EVENTS_MAX_INFLIGHT_BYTES");
    conf::Conf defaults(std::make_shared<conf::mocks::MockFileLoader>());
    EXPECT_EQ(defaults.get<size_t>(conf::key::SERVER_ENRICHED_EVENTS_MAX_BODY_BYTES), 67108864u);
    EXPECT_EQ(defaults.get<size_t>(conf::key::SERVER_ENRICHED_EVENTS_MAX_CONNECTIONS), 1024u);
    EXPECT_EQ(defaults.get<size_t>(conf::key::SERVER_ENRICHED_EVENTS_MAX_INFLIGHT_BYTES), 268435456u);

    conf::Conf configured(conf::mocks::createMockFileLoader(
        {{std::string(conf::key::SERVER_ENRICHED_EVENTS_MAX_BODY_BYTES), "33554432"},
         {std::string(conf::key::SERVER_ENRICHED_EVENTS_MAX_CONNECTIONS), "2048"},
         {std::string(conf::key::SERVER_ENRICHED_EVENTS_MAX_INFLIGHT_BYTES), "536870912"}}));
    configured.load();
    EXPECT_EQ(configured.get<size_t>(conf::key::SERVER_ENRICHED_EVENTS_MAX_BODY_BYTES), 33554432u);
    EXPECT_EQ(configured.get<size_t>(conf::key::SERVER_ENRICHED_EVENTS_MAX_CONNECTIONS), 2048u);
    EXPECT_EQ(configured.get<size_t>(conf::key::SERVER_ENRICHED_EVENTS_MAX_INFLIGHT_BYTES), 536870912u);
    setEnv("WAZUH_SERVER_ENRICHED_EVENTS_MAX_CONNECTIONS", "4096");
    EXPECT_EQ(configured.get<size_t>(conf::key::SERVER_ENRICHED_EVENTS_MAX_CONNECTIONS), 4096u)
        << "the environment wins over the file";
}

TEST(ConfTest, AgentCacheZeroLimits)
{
    SKIP_UNLESS_FILE_IS_LOADED();
    logging::testInit();
    ScopedEnv entriesEnv("WAZUH_AGENT_METADATA_CACHE_MAX_ENTRIES");
    ScopedEnv bytesEnv("WAZUH_AGENT_METADATA_CACHE_MAX_BYTES");
    conf::Conf configured(
        conf::mocks::createMockFileLoader({{std::string(conf::key::AGENT_METADATA_CACHE_MAX_ENTRIES), "0"},
                                           {std::string(conf::key::AGENT_METADATA_CACHE_MAX_BYTES), "0"}}));
    configured.load();
    EXPECT_EQ(configured.get<size_t>(conf::key::AGENT_METADATA_CACHE_MAX_ENTRIES), 0u);
    EXPECT_EQ(configured.get<size_t>(conf::key::AGENT_METADATA_CACHE_MAX_BYTES), 0u);
    conf::Conf defaults(std::make_shared<conf::mocks::MockFileLoader>());
    setEnv("WAZUH_AGENT_METADATA_CACHE_MAX_ENTRIES", "0");
    EXPECT_EQ(defaults.get<size_t>(conf::key::AGENT_METADATA_CACHE_MAX_ENTRIES), 0u);
    EXPECT_EQ(defaults.get<size_t>(conf::key::AGENT_METADATA_CACHE_MAX_BYTES), 134217728u);
    unsetEnv("WAZUH_AGENT_METADATA_CACHE_MAX_ENTRIES");
    setEnv("WAZUH_AGENT_METADATA_CACHE_MAX_BYTES", "0");
    EXPECT_EQ(defaults.get<size_t>(conf::key::AGENT_METADATA_CACHE_MAX_ENTRIES), 50000u);
    EXPECT_EQ(defaults.get<size_t>(conf::key::AGENT_METADATA_CACHE_MAX_BYTES), 0u);
    setEnv("WAZUH_AGENT_METADATA_CACHE_MAX_ENTRIES", "0");
    EXPECT_EQ(defaults.get<size_t>(conf::key::AGENT_METADATA_CACHE_MAX_ENTRIES), 0u);
    EXPECT_EQ(defaults.get<size_t>(conf::key::AGENT_METADATA_CACHE_MAX_BYTES), 0u);
}

TEST(ConfTest, UnsignedFileRangeGuard)
{
    SKIP_UNLESS_FILE_IS_LOADED();
    logging::testInit();
    ScopedEnv env("TEST_ENV_UNSIGNED_FILE");
    const auto wide = std::numeric_limits<int64_t>::max();
    for (const auto& value : {std::string("0"), std::to_string(wide), std::string("18446744073709551615")})
    {
        SCOPED_TRACE(value);
        conf::Conf configured(conf::mocks::createMockFileLoader({{"analysisd.unsigned_file", value}}));
        configured.addUnit<size_t>("analysisd.unsigned_file", "TEST_ENV_UNSIGNED_FILE", 7);
        // The whole unsigned range validates, not only up to the signed maximum
        ASSERT_NO_THROW(configured.load());
        EXPECT_EQ(configured.get<size_t>("analysisd.unsigned_file"), static_cast<size_t>(std::stoull(value)));
    }
}

// A negative value cannot mean anything for an unsigned setting: rather than falling back to the
// default (so "-1" meant as "unlimited" silently became the default limit), the file is refused.
TEST(ConfTest, NegativeUnsignedFileValueFailsValidation)
{
    SKIP_UNLESS_FILE_IS_LOADED();
    logging::testInit();
    for (const auto* value : {"-1", " -5", "-18446744073709551615"})
    {
        SCOPED_TRACE(value);
        conf::Conf configured(
            conf::mocks::createMockFileLoader({{std::string(conf::key::AGENT_METADATA_CACHE_MAX_BYTES), value}}));
        try
        {
            configured.load();
            ADD_FAILURE() << "load() accepted a negative unsigned value";
        }
        catch (const std::runtime_error& e)
        {
            EXPECT_THAT(e.what(), testing::HasSubstr("Expected an integer from 0 to"));
        }
    }
}

// Signed settings keep accepting negative values in the file.
TEST(ConfTest, NegativeSignedFileValueStillValidates)
{
    SKIP_UNLESS_FILE_IS_LOADED();
    logging::testInit();
    ScopedEnv env("TEST_ENV_SIGNED_FILE");
    conf::Conf configured(conf::mocks::createMockFileLoader({{"analysisd.signed_file", "-3"}}));
    configured.addUnit<int64_t>("analysisd.signed_file", "TEST_ENV_SIGNED_FILE", 7);
    ASSERT_NO_THROW(configured.load());
    EXPECT_EQ(configured.get<int64_t>("analysisd.signed_file"), -3);
}

TEST(ConfTest, InvalidUnsignedEnvironmentFallsBack)
{
    SKIP_UNLESS_FILE_IS_LOADED();
    logging::testInit();
    ScopedEnv env("WAZUH_AGENT_METADATA_CACHE_MAX_ENTRIES");
    conf::Conf configured(
        conf::mocks::createMockFileLoader({{std::string(conf::key::AGENT_METADATA_CACHE_MAX_ENTRIES), "31"}}));
    configured.load();
    conf::Conf defaults(std::make_shared<conf::mocks::MockFileLoader>());
    for (const auto invalid : {"-1", "-18446744073709551615", " 1", "1x", "18446744073709551616"})
    {
        SCOPED_TRACE(invalid);
        setEnv("WAZUH_AGENT_METADATA_CACHE_MAX_ENTRIES", invalid);
        EXPECT_EQ(configured.get<size_t>(conf::key::AGENT_METADATA_CACHE_MAX_ENTRIES), 31u);
        EXPECT_EQ(defaults.get<size_t>(conf::key::AGENT_METADATA_CACHE_MAX_ENTRIES), 50000u);
    }
}

/************************************************************************
 *                       Indexer TLS verification key
 ************************************************************************/
TEST(ConfIndexerVerify, DefaultsToTrue)
{
    logging::testInit();
    unsetEnv("WAZUH_INDEXER_SSL_VERIFY_CERTIFICATES");

    conf::Conf conf(std::make_shared<conf::mocks::MockFileLoader>());

    EXPECT_TRUE(conf.get<bool>(conf::key::INDEXER_SSL_VERIFY_CERTIFICATES));
}

TEST(ConfIndexerVerify, EnvOverride)
{
    logging::testInit();

    // The key is registered under `analysisd.indexer_ssl_verify_certificates`; standalone (what testInit enables)
    // reads the environment only.
    EXPECT_EQ(conf::key::INDEXER_SSL_VERIFY_CERTIFICATES, "analysisd.indexer_ssl_verify_certificates");

    for (const auto* value : {"true", "false"})
    {
        setEnv("WAZUH_INDEXER_SSL_VERIFY_CERTIFICATES", value);
        conf::Conf conf(std::make_shared<conf::mocks::MockFileLoader>());
        EXPECT_EQ(conf.get<bool>(conf::key::INDEXER_SSL_VERIFY_CERTIFICATES), std::string(value) == "true");
    }

    unsetEnv("WAZUH_INDEXER_SSL_VERIFY_CERTIFICATES");
}
} // namespace
