#include <gtest/gtest.h>

#include <sca_policy_check.hpp>

#include "logging_helper.hpp"

template<typename T>
bool IsInstanceOf(const std::unique_ptr<IRuleEvaluator>& evaluator)
{
    return dynamic_cast<T*>(evaluator.get()) != nullptr;
}

TEST(RuleEvaluatorFactoryTest, FileRuleWithoutPattern)
{
    auto evaluator = RuleEvaluatorFactory::CreateEvaluator("f:/etc/motd", 30, false, sca::RegexEngineType::PCRE2, nullptr, nullptr);
    ASSERT_NE(evaluator, nullptr);
    EXPECT_TRUE(IsInstanceOf<FileRuleEvaluator>(evaluator));
}

TEST(RuleEvaluatorFactoryTest, FileRuleWithPattern)
{
    auto evaluator = RuleEvaluatorFactory::CreateEvaluator("f:/etc/passwd -> root", 30, false, sca::RegexEngineType::PCRE2, nullptr, nullptr);
    ASSERT_NE(evaluator, nullptr);
    EXPECT_TRUE(IsInstanceOf<FileRuleEvaluator>(evaluator));
}

TEST(RuleEvaluatorFactoryTest, NegatedFileRule)
{
    auto evaluator = RuleEvaluatorFactory::CreateEvaluator("not f:/etc/shadow", 30, false, sca::RegexEngineType::PCRE2, nullptr, nullptr);
    ASSERT_NE(evaluator, nullptr);
    EXPECT_TRUE(IsInstanceOf<FileRuleEvaluator>(evaluator));
}

TEST(RuleEvaluatorFactoryTest, DirRule)
{
    auto evaluator = RuleEvaluatorFactory::CreateEvaluator("d:/etc/audit", 30, false, sca::RegexEngineType::PCRE2, nullptr, nullptr);
    ASSERT_NE(evaluator, nullptr);
    EXPECT_TRUE(IsInstanceOf<DirRuleEvaluator>(evaluator));
}

TEST(RuleEvaluatorFactoryTest, DirRuleWithPattern)
{
    auto evaluator = RuleEvaluatorFactory::CreateEvaluator("d:/etc/audit -> something", 30, false, sca::RegexEngineType::PCRE2, nullptr, nullptr);
    ASSERT_NE(evaluator, nullptr);
    EXPECT_TRUE(IsInstanceOf<DirRuleEvaluator>(evaluator));
}

TEST(RuleEvaluatorFactoryTest, ProcessRule)
{
    auto evaluator = RuleEvaluatorFactory::CreateEvaluator("p:sshd", 30, false, sca::RegexEngineType::PCRE2, nullptr, nullptr);
    ASSERT_NE(evaluator, nullptr);
    EXPECT_TRUE(IsInstanceOf<ProcessRuleEvaluator>(evaluator));
}

TEST(RuleEvaluatorFactoryTest, NegatedProcessRule)
{
    auto evaluator = RuleEvaluatorFactory::CreateEvaluator("not p:cron", 30, false, sca::RegexEngineType::PCRE2, nullptr, nullptr);
    ASSERT_NE(evaluator, nullptr);
    EXPECT_TRUE(IsInstanceOf<ProcessRuleEvaluator>(evaluator));
}

TEST(RuleEvaluatorFactoryTest, CommandRule)
{
    auto evaluator = RuleEvaluatorFactory::CreateEvaluator("c:whoami", 30, false, sca::RegexEngineType::PCRE2, nullptr, nullptr);
    ASSERT_NE(evaluator, nullptr);
    EXPECT_TRUE(IsInstanceOf<CommandRuleEvaluator>(evaluator));
}

TEST(RuleEvaluatorFactoryTest, CommandRuleWithPattern)
{
    auto evaluator = RuleEvaluatorFactory::CreateEvaluator("c:ls -> root", 30, false, sca::RegexEngineType::PCRE2, nullptr, nullptr);
    ASSERT_NE(evaluator, nullptr);
    EXPECT_TRUE(IsInstanceOf<CommandRuleEvaluator>(evaluator));
}

/// A rule no evaluator can be built for is kept as one that is always Invalid, with a reason and its source.
static void ExpectUnresolvable(const std::string& input, const std::string& reason)
{
    LoggingHelper::setLogCallback([](const modules_log_level_t /* level */, const char* /* log */) {});

    auto evaluator = RuleEvaluatorFactory::CreateEvaluator(input, 30, false, sca::RegexEngineType::PCRE2, nullptr, nullptr);
    ASSERT_NE(evaluator, nullptr);
    ASSERT_TRUE(IsInstanceOf<UnresolvableRuleEvaluator>(evaluator));
    EXPECT_EQ(evaluator->GetUnresolvedReason(), reason);
    EXPECT_EQ(evaluator->GetContext().source, input);
    EXPECT_EQ(evaluator->Evaluate(), RuleResult::Invalid);
    EXPECT_EQ(evaluator->GetUnresolvedReason(), reason);
}

TEST(RuleEvaluatorFactoryTest, InvalidType)
{
    ExpectUnresolvable("x:/invalid", "Rule 'x:/invalid' has a missing or unknown type");
}

TEST(RuleEvaluatorFactoryTest, MissingColon)
{
    ExpectUnresolvable("not invalid", "Rule 'not invalid' has a missing or unknown type");
}

TEST(RuleEvaluatorFactoryTest, IncompleteRule)
{
    ExpectUnresolvable(":", "Rule ':' has a missing or unknown type");
}

TEST(RuleEvaluatorFactoryTest, EmptyInput)
{
    ExpectUnresolvable("", "Rule '' has a missing or unknown type");
}

TEST(RuleEvaluatorFactoryTest, RuleWithoutTarget)
{
    ExpectUnresolvable("f:", "Rule 'f:' has no target");
    ExpectUnresolvable("not c: -> r:root", "Rule 'not c: -> r:root' has no target");
}

TEST(RuleEvaluatorFactoryTest, NegatedUnresolvableRuleStaysInvalid)
{
    ExpectUnresolvable("not x:/invalid", "Rule 'not x:/invalid' has a missing or unknown type");
}

#ifndef _WIN32
TEST(RuleEvaluatorFactoryTest, RegistryRuleOutsideWindowsIsUnresolvable)
{
    ExpectUnresolvable("r:HKEY_LOCAL_MACHINE\\Software\\QA -> anything",
                       "Registry rule 'r:HKEY_LOCAL_MACHINE\\Software\\QA -> anything' can only be evaluated on Windows");
    ExpectUnresolvable("not r:HKEY_LOCAL_MACHINE\\Software\\QA",
                       "Registry rule 'not r:HKEY_LOCAL_MACHINE\\Software\\QA' can only be evaluated on Windows");
}
#endif

TEST(RuleEvaluatorFactoryTest, UppercaseNotNegatesTheRule)
{
    auto evaluator = RuleEvaluatorFactory::CreateEvaluator("NOT f:/etc/shadow", 30, false, sca::RegexEngineType::PCRE2, nullptr, nullptr);
    ASSERT_NE(evaluator, nullptr);
    ASSERT_TRUE(IsInstanceOf<FileRuleEvaluator>(evaluator));
    EXPECT_TRUE(evaluator->GetContext().isNegated);
    EXPECT_EQ(evaluator->GetContext().rule, "/etc/shadow");
}

TEST(RuleEvaluatorFactoryTest, MixedCaseNotIsNotANegation)
{
    // 4.x accepted only "not " and "NOT "
    ExpectUnresolvable("Not f:/etc/shadow", "Rule 'Not f:/etc/shadow' has a missing or unknown type");
}

TEST(RuleEvaluatorFactoryTest, FileRuleWithoutPattern_ParsesCorrectContext)
{
    auto evaluator = RuleEvaluatorFactory::CreateEvaluator("f:/etc/motd", 30, false, sca::RegexEngineType::PCRE2, nullptr, nullptr);
    ASSERT_NE(evaluator, nullptr);
    ASSERT_TRUE(IsInstanceOf<FileRuleEvaluator>(evaluator));

    auto* base = dynamic_cast<RuleEvaluator*>(evaluator.get());
    ASSERT_NE(base, nullptr); // ensure cast succeeded

    const auto& ctx = base->GetContext();
    EXPECT_EQ(ctx.rule, "/etc/motd");
    EXPECT_FALSE(ctx.pattern.has_value());
    EXPECT_FALSE(ctx.isNegated);
}

TEST(RuleEvaluatorFactoryTest, FileRuleWithPattern_ParsesCorrectContext)
{
    auto evaluator = RuleEvaluatorFactory::CreateEvaluator("f:/etc/passwd -> root", 30, false, sca::RegexEngineType::PCRE2, nullptr, nullptr);
    ASSERT_NE(evaluator, nullptr);
    ASSERT_TRUE(IsInstanceOf<FileRuleEvaluator>(evaluator));

    auto* base = dynamic_cast<RuleEvaluator*>(evaluator.get());
    ASSERT_NE(base, nullptr);

    const auto& ctx = base->GetContext();
    EXPECT_EQ(ctx.rule, "/etc/passwd");
    ASSERT_TRUE(ctx.pattern.has_value());
    EXPECT_EQ(ctx.pattern.value(), "root"); // NOLINT(bugprone-unchecked-optional-access)
    EXPECT_FALSE(ctx.isNegated);
}

TEST(RuleEvaluatorFactoryTest, NegatedFileRule_ParsesCorrectContext)
{
    auto evaluator = RuleEvaluatorFactory::CreateEvaluator("not f:/etc/shadow", 30, false, sca::RegexEngineType::PCRE2, nullptr, nullptr);
    ASSERT_NE(evaluator, nullptr);
    ASSERT_TRUE(IsInstanceOf<FileRuleEvaluator>(evaluator));

    auto* base = dynamic_cast<RuleEvaluator*>(evaluator.get());
    ASSERT_NE(base, nullptr);

    const auto& ctx = base->GetContext();
    EXPECT_EQ(ctx.rule, "/etc/shadow");
    EXPECT_FALSE(ctx.pattern.has_value());
    EXPECT_TRUE(ctx.isNegated);
}

TEST(RuleEvaluatorFactoryTest, ContextKeepsTheRuleAsWritten)
{
    const std::string rule = "not c:sshd -T -> r:^\\s*permitrootlogin\\s+yes";
    auto evaluator = RuleEvaluatorFactory::CreateEvaluator(rule, 30, true, sca::RegexEngineType::PCRE2, nullptr, nullptr);
    ASSERT_NE(evaluator, nullptr);

    EXPECT_EQ(evaluator->GetContext().source, rule);
}

TEST(RuleEvaluatorFactoryTest, ContextKeepsTheRuleUntrimmedLikeThePolicyStoresIt)
{
    const std::string rule = "  f:/etc/motd  ";
    auto evaluator = RuleEvaluatorFactory::CreateEvaluator(rule, 30, false, sca::RegexEngineType::PCRE2, nullptr, nullptr);
    ASSERT_NE(evaluator, nullptr);

    EXPECT_EQ(evaluator->GetContext().rule, "/etc/motd");
    EXPECT_EQ(evaluator->GetContext().source, rule);
}
