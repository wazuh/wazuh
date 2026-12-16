#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include <sca_policy_check.hpp>

#include <mock_file_io_utils.hpp>
#include <mock_filesystem_wrapper.hpp>

#include "logging_helper.hpp"

#include <filesystem>
#include <memory>

namespace
{
    // Makes the file read succeed with the given content
    auto ReturnContent(const std::string& content)
    {
        return ::testing::DoAll(::testing::SetArgReferee<2>(content), ::testing::Return(RegularFileStatus::Read));
    }

    // Makes the line-by-line read succeed, passing the lines until the callback stops it
    auto ReturnLines(std::vector<std::string> lines)
    {
        return [lines = std::move(lines)](const std::filesystem::path& /*filePath*/,
                                          bool /*followSymlinks*/,
                                          const std::function<bool(const std::string&)>& callback)
        {
            for (const auto& line : lines)
            {
                if (!callback(line))
                {
                    break;
                }
            }

            return RegularFileStatus::Read;
        };
    }
} // namespace

class DirRuleEvaluatorTest : public ::testing::Test
{
    protected:
        PolicyEvaluationContext m_ctx;
        std::unique_ptr<MockFileSystemWrapper> m_fsMock;
        std::unique_ptr<MockFileIOUtils> m_ioMock;
        MockFileSystemWrapper* m_rawFsMock = nullptr;
        MockFileIOUtils* m_rawIoMock = nullptr;

        void SetUp() override
        {
            // Set up the logging callback to avoid "Log callback not set" errors
            LoggingHelper::setLogCallback([](const modules_log_level_t /* level */, const char* /* log */)
            {
                // Mock logging callback that does nothing
            });

            m_fsMock = std::make_unique<MockFileSystemWrapper>();
            m_rawFsMock = m_fsMock.get();
            m_ioMock = std::make_unique<MockFileIOUtils>();
            m_rawIoMock = m_ioMock.get();

            EXPECT_CALL(*m_rawFsMock, canonical(::testing::_))
            .Times(::testing::AnyNumber())
            .WillRepeatedly([](const std::filesystem::path & p)
            {
                return std::filesystem::path(p);
            });

            EXPECT_CALL(*m_rawFsMock, is_symlink(::testing::_))
            .Times(::testing::AnyNumber())
            .WillRepeatedly([](const std::filesystem::path&)
            {
                return false;
            });
        }

        DirRuleEvaluator CreateEvaluator()
        {
            return {m_ctx, std::move(m_fsMock), std::move(m_ioMock)};
        }
};

TEST_F(DirRuleEvaluatorTest, DirectoryDoesNotExistReturnsNotFound)
{
    m_ctx.pattern = std::nullopt;
    m_ctx.rule = "dir/";

    EXPECT_CALL(*m_rawFsMock, exists(std::filesystem::path("dir/"))).WillOnce(::testing::Return(false));

    auto evaluator = CreateEvaluator();
    EXPECT_EQ(evaluator.Evaluate(), RuleResult::NotFound);
}

TEST_F(DirRuleEvaluatorTest, ExistsButNotDirectoryReturnsNotFound)
{
    m_ctx.pattern = std::nullopt;
    m_ctx.rule = "dir/";

    EXPECT_CALL(*m_rawFsMock, exists(std::filesystem::path("dir/"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*m_rawFsMock, is_directory(std::filesystem::path("dir/"))).WillOnce(::testing::Return(false));

    auto evaluator = CreateEvaluator();
    EXPECT_EQ(evaluator.Evaluate(), RuleResult::NotFound);
}

TEST_F(DirRuleEvaluatorTest, ExceptionOnDirectoryCheckReturnsInvalid)
{
    m_ctx.pattern = std::nullopt;
    m_ctx.rule = "dir/";

    EXPECT_CALL(*m_rawFsMock, exists(std::filesystem::path("dir/"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*m_rawFsMock, is_directory(std::filesystem::path("dir/")))
    .WillOnce(::testing::Throw(std::runtime_error("I/O error")));

    auto evaluator = CreateEvaluator();
    EXPECT_EQ(evaluator.Evaluate(), RuleResult::Invalid);
}

TEST_F(DirRuleEvaluatorTest, NoPatternValidDirectoryReturnsFound)
{
    m_ctx.pattern = std::nullopt;
    m_ctx.rule = "dir/";

    EXPECT_CALL(*m_rawFsMock, exists(std::filesystem::path("dir/"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*m_rawFsMock, is_directory(std::filesystem::path("dir/"))).WillOnce(::testing::Return(true));

    auto evaluator = CreateEvaluator();
    EXPECT_EQ(evaluator.Evaluate(), RuleResult::Found);
}

TEST_F(DirRuleEvaluatorTest, RegexPatternMatchesFileReturnsFound)
{
    m_ctx.pattern = std::string("r:foo");
    m_ctx.rule = "dir/";

    EXPECT_CALL(*m_rawFsMock, exists(std::filesystem::path("dir/"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*m_rawFsMock, is_directory(std::filesystem::path("dir/"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*m_rawFsMock, list_directory(std::filesystem::path("dir/")))
    .WillOnce(::testing::Return(std::vector<std::filesystem::path> {"foo.txt", "bar.txt"}));
    EXPECT_CALL(*m_rawFsMock, is_symlink(std::filesystem::path("foo.txt"))).WillOnce(::testing::Return(false));
    EXPECT_CALL(*m_rawFsMock, is_directory(std::filesystem::path("foo.txt"))).WillOnce(::testing::Return(false));

    auto evaluator = CreateEvaluator();
    EXPECT_EQ(evaluator.Evaluate(), RuleResult::Found);
}

TEST_F(DirRuleEvaluatorTest, RegexPatternNoMatchReturnsNotFound)
{
    m_ctx.pattern = std::string("r:nomatch");
    m_ctx.rule = "dir/";

    EXPECT_CALL(*m_rawFsMock, exists(std::filesystem::path("dir/"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*m_rawFsMock, is_directory(std::filesystem::path("dir/"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*m_rawFsMock, list_directory(std::filesystem::path("dir/")))
    .WillOnce(::testing::Return(std::vector<std::filesystem::path> {"file1", "file2"}));
    EXPECT_CALL(*m_rawFsMock, is_directory(std::filesystem::path("file1"))).WillOnce(::testing::Return(false));
    EXPECT_CALL(*m_rawFsMock, is_directory(std::filesystem::path("file2"))).WillOnce(::testing::Return(false));

    auto evaluator = CreateEvaluator();
    EXPECT_EQ(evaluator.Evaluate(), RuleResult::NotFound);
}

TEST_F(DirRuleEvaluatorTest, PatternWithArrowMatchesFileContentReturnsFound)
{
    m_ctx.pattern = std::string("target.txt -> hello");
    m_ctx.rule = "dir/";

    EXPECT_CALL(*m_rawFsMock, exists(std::filesystem::path("dir/"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*m_rawFsMock, is_directory(std::filesystem::path("dir/"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*m_rawFsMock, list_directory(std::filesystem::path("dir/")))
    .WillOnce(::testing::Return(std::vector<std::filesystem::path> {"target.txt"}));
    EXPECT_CALL(*m_rawFsMock, is_directory(std::filesystem::path("target.txt"))).WillOnce(::testing::Return(false));
    EXPECT_CALL(*m_rawIoMock, readRegularFileLineByLine(std::filesystem::path("target.txt"), false, ::testing::_))
    .WillOnce(ReturnLines({"not this", "hello"}));

    auto evaluator = CreateEvaluator();
    EXPECT_EQ(evaluator.Evaluate(), RuleResult::Found);
}

TEST_F(DirRuleEvaluatorTest, PatternWithArrowMatchesRegexFileContentReturnsFound)
{
    m_ctx.pattern = std::string("target.txt -> r:hello");
    m_ctx.rule = "dir/";

    EXPECT_CALL(*m_rawFsMock, exists(std::filesystem::path("dir/"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*m_rawFsMock, is_directory(std::filesystem::path("dir/"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*m_rawFsMock, list_directory(std::filesystem::path("dir/")))
    .WillOnce(::testing::Return(std::vector<std::filesystem::path> {"target.txt"}));
    EXPECT_CALL(*m_rawFsMock, is_directory(std::filesystem::path("target.txt"))).WillOnce(::testing::Return(false));
    EXPECT_CALL(*m_rawIoMock, getRegularFileContent(std::filesystem::path("target.txt"), false, ::testing::_)).WillOnce(ReturnContent("hello"));

    auto evaluator = CreateEvaluator();
    EXPECT_EQ(evaluator.Evaluate(), RuleResult::Found);
}

TEST_F(DirRuleEvaluatorTest, PatternWithArrowMatchesRegexFileContentReturnsNotFound)
{
    m_ctx.pattern = std::string("target.txt -> r:hello");
    m_ctx.rule = "dir/";

    EXPECT_CALL(*m_rawFsMock, exists(std::filesystem::path("dir/"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*m_rawFsMock, is_directory(std::filesystem::path("dir/"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*m_rawFsMock, list_directory(std::filesystem::path("dir/")))
    .WillOnce(::testing::Return(std::vector<std::filesystem::path> {"target.txt"}));
    EXPECT_CALL(*m_rawFsMock, is_directory(std::filesystem::path("target.txt"))).WillOnce(::testing::Return(false));
    EXPECT_CALL(*m_rawIoMock, getRegularFileContent(std::filesystem::path("target.txt"), false, ::testing::_)).WillOnce(ReturnContent("bye"));

    auto evaluator = CreateEvaluator();
    EXPECT_EQ(evaluator.Evaluate(), RuleResult::NotFound);
}

TEST_F(DirRuleEvaluatorTest, ExactPatternMatchesFileNameReturnsFound)
{
    m_ctx.pattern = std::string("match.txt");
    m_ctx.rule = "dir/";

    EXPECT_CALL(*m_rawFsMock, exists(std::filesystem::path("dir/"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*m_rawFsMock, is_directory(std::filesystem::path("dir/"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*m_rawFsMock, list_directory(std::filesystem::path("dir/")))
    .WillOnce(::testing::Return(std::vector<std::filesystem::path> {"foo", "match.txt"}));
    EXPECT_CALL(*m_rawFsMock, is_directory(std::filesystem::path("foo"))).WillOnce(::testing::Return(false));
    EXPECT_CALL(*m_rawFsMock, is_directory(std::filesystem::path("match.txt"))).WillOnce(::testing::Return(false));

    auto evaluator = CreateEvaluator();
    EXPECT_EQ(evaluator.Evaluate(), RuleResult::Found);
}

TEST_F(DirRuleEvaluatorTest, PatternSearchOnMissingDirectoryReturnsInvalid)
{
    m_ctx.pattern = std::string("match.txt");
    m_ctx.rule = "dir/";

    EXPECT_CALL(*m_rawFsMock, exists(std::filesystem::path("dir/"))).WillOnce(::testing::Return(false));

    auto evaluator = CreateEvaluator();
    EXPECT_EQ(evaluator.Evaluate(), RuleResult::Invalid);
}

TEST_F(DirRuleEvaluatorTest, PatternSearchOnMissingFileReturnsNotFound)
{
    m_ctx.pattern = std::string("match.txt -> hello");
    m_ctx.rule = "dir/";

    EXPECT_CALL(*m_rawFsMock, exists(std::filesystem::path("dir/"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*m_rawFsMock, is_directory(std::filesystem::path("dir/"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*m_rawFsMock, list_directory(std::filesystem::path("dir/")))
    .WillOnce(::testing::Return(std::vector<std::filesystem::path> {}));

    auto evaluator = CreateEvaluator();
    EXPECT_EQ(evaluator.Evaluate(), RuleResult::NotFound);
}

TEST_F(DirRuleEvaluatorTest, RegexPatternSearchOnMissingFileReturnsNotFound)
{
    m_ctx.pattern = std::string("match.txt -> r:hello");
    m_ctx.rule = "dir/";

    EXPECT_CALL(*m_rawFsMock, exists(std::filesystem::path("dir/"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*m_rawFsMock, is_directory(std::filesystem::path("dir/"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*m_rawFsMock, list_directory(std::filesystem::path("dir/")))
    .WillOnce(::testing::Return(std::vector<std::filesystem::path> {"nomatchfile"}));
    EXPECT_CALL(*m_rawFsMock, is_directory(std::filesystem::path("nomatchfile"))).WillOnce(::testing::Return(false));

    auto evaluator = CreateEvaluator();
    EXPECT_EQ(evaluator.Evaluate(), RuleResult::NotFound);
}

TEST_F(DirRuleEvaluatorTest, CantGetCanonicalPathReturnsInvalid)
{
    m_ctx.pattern = std::string("match.txt");
    m_ctx.rule = "dir/";

    EXPECT_CALL(*m_rawFsMock, exists(std::filesystem::path("dir/"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*m_rawFsMock, canonical(std::filesystem::path("dir/")))
    .WillOnce(::testing::Throw(
                  std::filesystem::filesystem_error("canonical failed",
                                                    std::filesystem::path("dir/"),
                                                    std::make_error_code(std::errc::too_many_symbolic_link_levels))));

    auto evaluator = CreateEvaluator();
    EXPECT_EQ(evaluator.Evaluate(), RuleResult::Invalid);
}

TEST_F(DirRuleEvaluatorTest, SymlinkInDirectoryIsSkipped)
{
    m_ctx.pattern = std::string("match.txt");
    m_ctx.rule = "dir/";

    EXPECT_CALL(*m_rawFsMock, exists(std::filesystem::path("dir/"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*m_rawFsMock, canonical(std::filesystem::path("dir/"))).WillOnce(::testing::Return("dir/"));
    EXPECT_CALL(*m_rawFsMock, is_directory(std::filesystem::path("dir/"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*m_rawFsMock, list_directory(std::filesystem::path("dir/")))
    .WillOnce(::testing::Return(std::vector<std::filesystem::path> {"link.txt"}));
    EXPECT_CALL(*m_rawFsMock, is_symlink(std::filesystem::path("link.txt"))).WillOnce(::testing::Return(true));

    auto evaluator = CreateEvaluator();
    EXPECT_EQ(evaluator.Evaluate(), RuleResult::NotFound);
}

TEST_F(DirRuleEvaluatorTest, CanonicalChangesPathAndIsUsed)
{
    m_ctx.pattern = std::string("match.txt");
    m_ctx.rule = "dir/";

    EXPECT_CALL(*m_rawFsMock, exists(std::filesystem::path("dir/"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*m_rawFsMock, canonical(std::filesystem::path("dir/"))).WillOnce(::testing::Return("/real/dir"));
    EXPECT_CALL(*m_rawFsMock, is_directory(std::filesystem::path("/real/dir"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*m_rawFsMock, list_directory(std::filesystem::path("/real/dir")))
    .WillOnce(::testing::Return(std::vector<std::filesystem::path> {"match.txt"}));
    EXPECT_CALL(*m_rawFsMock, is_symlink(std::filesystem::path("match.txt"))).WillOnce(::testing::Return(false));
    EXPECT_CALL(*m_rawFsMock, is_directory(std::filesystem::path("match.txt"))).WillOnce(::testing::Return(false));

    auto evaluator = CreateEvaluator();
    EXPECT_EQ(evaluator.Evaluate(), RuleResult::Found);
}

TEST_F(DirRuleEvaluatorTest, FileFoundInSubdirectory)
{
    m_ctx.pattern = std::string("match.txt");
    m_ctx.rule = "dir/";

    // Top-level directory exists and is canonicalized
    EXPECT_CALL(*m_rawFsMock, exists(std::filesystem::path("dir/"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*m_rawFsMock, canonical(std::filesystem::path("dir/"))).WillOnce(::testing::Return("dir/"));
    EXPECT_CALL(*m_rawFsMock, is_directory(std::filesystem::path("dir/"))).WillOnce(::testing::Return(true));

    // Top-level contains one subdirectory
    EXPECT_CALL(*m_rawFsMock, list_directory(std::filesystem::path("dir/")))
    .WillOnce(::testing::Return(std::vector<std::filesystem::path> {"sub"}));
    EXPECT_CALL(*m_rawFsMock, is_symlink(std::filesystem::path("sub"))).WillOnce(::testing::Return(false));
    EXPECT_CALL(*m_rawFsMock, is_directory(std::filesystem::path("sub"))).WillOnce(::testing::Return(true));

    // Subdirectory contains "match.txt"
    EXPECT_CALL(*m_rawFsMock, list_directory(std::filesystem::path("sub")))
    .WillOnce(::testing::Return(std::vector<std::filesystem::path> {"match.txt"}));
    EXPECT_CALL(*m_rawFsMock, is_symlink(std::filesystem::path("match.txt"))).WillOnce(::testing::Return(false));
    EXPECT_CALL(*m_rawFsMock, is_directory(std::filesystem::path("match.txt"))).WillOnce(::testing::Return(false));

    auto evaluator = CreateEvaluator();
    EXPECT_EQ(evaluator.Evaluate(), RuleResult::Found);
}

TEST_F(DirRuleEvaluatorTest, ExistsThrowsReturnsInvalid)
{
    m_ctx.pattern = std::nullopt;
    m_ctx.rule = "dir/";

    EXPECT_CALL(*m_rawFsMock, exists(std::filesystem::path("dir/")))
    .WillOnce(::testing::Throw(std::runtime_error("Permission denied")));

    auto evaluator = CreateEvaluator();
    EXPECT_EQ(evaluator.Evaluate(), RuleResult::Invalid);
}

TEST_F(DirRuleEvaluatorTest, IsDirectoryThrowsReturnsInvalid)
{
    m_ctx.pattern = std::nullopt;
    m_ctx.rule = "dir/";

    EXPECT_CALL(*m_rawFsMock, exists(std::filesystem::path("dir/"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*m_rawFsMock, is_directory(std::filesystem::path("dir/")))
    .WillOnce(::testing::Throw(std::runtime_error("Filesystem error")));

    auto evaluator = CreateEvaluator();
    EXPECT_EQ(evaluator.Evaluate(), RuleResult::Invalid);
}

TEST_F(DirRuleEvaluatorTest, ListDirectoryThrowsReturnsInvalid)
{
    m_ctx.pattern = std::string("match.txt");
    m_ctx.rule = "dir/";

    EXPECT_CALL(*m_rawFsMock, exists(std::filesystem::path("dir/"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*m_rawFsMock, is_directory(std::filesystem::path("dir/"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*m_rawFsMock, list_directory(std::filesystem::path("dir/")))
    .WillOnce(::testing::Throw(std::runtime_error("Access denied")));

    auto evaluator = CreateEvaluator();
    EXPECT_EQ(evaluator.Evaluate(), RuleResult::Invalid);
}

TEST_F(DirRuleEvaluatorTest, SubEntryIsDirectoryThrowsReturnsInvalid)
{
    m_ctx.pattern = std::string("match.txt");
    m_ctx.rule = "dir/";

    EXPECT_CALL(*m_rawFsMock, exists(std::filesystem::path("dir/"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*m_rawFsMock, is_directory(std::filesystem::path("dir/"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*m_rawFsMock, list_directory(std::filesystem::path("dir/")))
    .WillOnce(::testing::Return(std::vector<std::filesystem::path> {"match.txt"}));
    EXPECT_CALL(*m_rawFsMock, is_directory(std::filesystem::path("match.txt")))
    .WillOnce(::testing::Throw(std::runtime_error("Broken stat")));

    auto evaluator = CreateEvaluator();
    EXPECT_EQ(evaluator.Evaluate(), RuleResult::Invalid);
}

TEST_F(DirRuleEvaluatorTest, FileContentThrowsReturnsInvalid)
{
    m_ctx.pattern = std::string("target.txt -> r:hello");
    m_ctx.rule = "dir/";

    EXPECT_CALL(*m_rawFsMock, exists(std::filesystem::path("dir/"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*m_rawFsMock, is_directory(std::filesystem::path("dir/"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*m_rawFsMock, list_directory(std::filesystem::path("dir/")))
    .WillOnce(::testing::Return(std::vector<std::filesystem::path> {"target.txt"}));
    EXPECT_CALL(*m_rawFsMock, is_directory(std::filesystem::path("target.txt"))).WillOnce(::testing::Return(false));
    EXPECT_CALL(*m_rawIoMock, getRegularFileContent(std::filesystem::path("target.txt"), false, ::testing::_))
    .WillOnce(::testing::Throw(std::runtime_error("Read failure")));

    auto evaluator = CreateEvaluator();
    EXPECT_EQ(evaluator.Evaluate(), RuleResult::Invalid);
}

TEST_F(DirRuleEvaluatorTest, PathDoesNotExistHasReasonString)
{
    m_ctx.pattern = std::string("r:foo");
    m_ctx.rule = "nonexistent/";

    EXPECT_CALL(*m_rawFsMock, exists(std::filesystem::path("nonexistent/"))).WillOnce(::testing::Return(false));

    auto evaluator = CreateEvaluator();
    EXPECT_EQ(evaluator.Evaluate(), RuleResult::Invalid);
    EXPECT_FALSE(evaluator.GetUnresolvedReason().empty());
    EXPECT_THAT(evaluator.GetUnresolvedReason(), ::testing::HasSubstr("nonexistent/"));
    EXPECT_THAT(evaluator.GetUnresolvedReason(), ::testing::HasSubstr("does not exist"));
}

TEST_F(DirRuleEvaluatorTest, CannotResolvePathHasReasonString)
{
    m_ctx.pattern = std::string("r:foo");
    m_ctx.rule = "dir/";

    EXPECT_CALL(*m_rawFsMock, exists(std::filesystem::path("dir/"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*m_rawFsMock, canonical(std::filesystem::path("dir/")))
    .WillOnce(::testing::Throw(std::runtime_error("Cannot resolve")));

    auto evaluator = CreateEvaluator();
    EXPECT_EQ(evaluator.Evaluate(), RuleResult::Invalid);
    EXPECT_FALSE(evaluator.GetUnresolvedReason().empty());
    EXPECT_THAT(evaluator.GetUnresolvedReason(), ::testing::HasSubstr("dir/"));
    EXPECT_THAT(evaluator.GetUnresolvedReason(), ::testing::HasSubstr("could not be resolved"));
}

TEST_F(DirRuleEvaluatorTest, PathNotDirectoryHasReasonString)
{
    m_ctx.pattern = std::string("r:foo");
    m_ctx.rule = "notadir";

    EXPECT_CALL(*m_rawFsMock, exists(std::filesystem::path("notadir"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*m_rawFsMock, is_directory(std::filesystem::path("notadir"))).WillOnce(::testing::Return(false));

    auto evaluator = CreateEvaluator();
    EXPECT_EQ(evaluator.Evaluate(), RuleResult::Invalid);
    EXPECT_FALSE(evaluator.GetUnresolvedReason().empty());
    EXPECT_THAT(evaluator.GetUnresolvedReason(), ::testing::HasSubstr("notadir"));
    EXPECT_THAT(evaluator.GetUnresolvedReason(), ::testing::HasSubstr("not a directory"));
}

TEST_F(DirRuleEvaluatorTest, CannotListDirectoryHasReasonString)
{
    m_ctx.pattern = std::string("r:foo");
    m_ctx.rule = "dir/";

    EXPECT_CALL(*m_rawFsMock, exists(std::filesystem::path("dir/"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*m_rawFsMock, is_directory(std::filesystem::path("dir/"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*m_rawFsMock, list_directory(std::filesystem::path("dir/")))
    .WillOnce(::testing::Throw(std::runtime_error("Access denied")));

    auto evaluator = CreateEvaluator();
    EXPECT_EQ(evaluator.Evaluate(), RuleResult::Invalid);
    EXPECT_FALSE(evaluator.GetUnresolvedReason().empty());
    EXPECT_THAT(evaluator.GetUnresolvedReason(), ::testing::HasSubstr("dir/"));
    EXPECT_THAT(evaluator.GetUnresolvedReason(), ::testing::HasSubstr("could not be listed"));
}

TEST_F(DirRuleEvaluatorTest, InvalidRegexPatternHasReasonString)
{
    m_ctx.pattern = std::string("r:***invalid***");
    m_ctx.rule = "dir/";

    EXPECT_CALL(*m_rawFsMock, exists(std::filesystem::path("dir/"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*m_rawFsMock, is_directory(std::filesystem::path("dir/"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*m_rawFsMock, list_directory(std::filesystem::path("dir/")))
    .WillOnce(::testing::Return(std::vector<std::filesystem::path> {"file.txt"}));
    EXPECT_CALL(*m_rawFsMock, is_directory(std::filesystem::path("file.txt"))).WillOnce(::testing::Return(false));

    auto evaluator = CreateEvaluator();
    EXPECT_EQ(evaluator.Evaluate(), RuleResult::Invalid);
    EXPECT_FALSE(evaluator.GetUnresolvedReason().empty());
    EXPECT_THAT(evaluator.GetUnresolvedReason(), ::testing::HasSubstr("dir/"));
    EXPECT_THAT(evaluator.GetUnresolvedReason(), ::testing::HasSubstr("Invalid pattern"));
}

TEST_F(DirRuleEvaluatorTest, RegexMatchBelowADirectoryWithoutFilesIsFound)
{
    m_ctx.pattern = std::string("r:\\.conf$ -> r:blacklist");
    m_ctx.rule = "dir/";

    EXPECT_CALL(*m_rawFsMock, exists(std::filesystem::path("dir/"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*m_rawFsMock, is_directory(std::filesystem::path("dir/"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*m_rawFsMock, list_directory(std::filesystem::path("dir/")))
    .WillOnce(::testing::Return(std::vector<std::filesystem::path> {"sub"}));
    EXPECT_CALL(*m_rawFsMock, is_directory(std::filesystem::path("sub"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*m_rawFsMock, list_directory(std::filesystem::path("sub")))
    .WillOnce(::testing::Return(std::vector<std::filesystem::path> {"a.conf"}));
    EXPECT_CALL(*m_rawFsMock, is_directory(std::filesystem::path("a.conf"))).WillOnce(::testing::Return(false));
    EXPECT_CALL(*m_rawIoMock, getRegularFileContent(std::filesystem::path("a.conf"), false, ::testing::_))
    .WillOnce(ReturnContent(std::string("blacklist foo\n")));

    auto evaluator = CreateEvaluator();
    EXPECT_EQ(evaluator.Evaluate(), RuleResult::Found);
}

TEST_F(DirRuleEvaluatorTest, RegexOverADirectoryWithOnlySymlinksIsNotFound)
{
    m_ctx.pattern = std::string("r:\\.conf$ -> r:blacklist");
    m_ctx.rule = "dir/";

    EXPECT_CALL(*m_rawFsMock, exists(std::filesystem::path("dir/"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*m_rawFsMock, is_directory(std::filesystem::path("dir/"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*m_rawFsMock, list_directory(std::filesystem::path("dir/")))
    .WillOnce(::testing::Return(std::vector<std::filesystem::path> {"l1.conf"}));
    EXPECT_CALL(*m_rawFsMock, is_symlink(std::filesystem::path("l1.conf"))).WillOnce(::testing::Return(true));

    auto evaluator = CreateEvaluator();
    EXPECT_EQ(evaluator.Evaluate(), RuleResult::NotFound);
    EXPECT_TRUE(evaluator.GetUnresolvedReason().empty());
}


TEST_F(DirRuleEvaluatorTest, RegexFilenameWithArrowAndSimpleContentFound)
{
    // Pattern starts with a regex for filename and then includes a content pattern after '->'.
    m_ctx.pattern = std::string("r:. -> r:hello world");
    m_ctx.rule = "dir/";

    EXPECT_CALL(*m_rawFsMock, exists(std::filesystem::path("dir/"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*m_rawFsMock, is_directory(std::filesystem::path("dir/"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*m_rawFsMock, list_directory(std::filesystem::path("dir/")))
    .WillOnce(::testing::Return(std::vector<std::filesystem::path> {"file"}));
    EXPECT_CALL(*m_rawFsMock, is_symlink(std::filesystem::path("file"))).WillOnce(::testing::Return(false));
    EXPECT_CALL(*m_rawFsMock, is_directory(std::filesystem::path("file"))).WillOnce(::testing::Return(false));

    // Expect the file content to be read and evaluated
    EXPECT_CALL(*m_rawIoMock, getRegularFileContent(std::filesystem::path("file"), false, ::testing::_)).WillOnce(ReturnContent(std::string("hello world\n")));

    auto evaluator = CreateEvaluator();
    EXPECT_EQ(evaluator.Evaluate(), RuleResult::Found);
}

TEST_F(DirRuleEvaluatorTest, NegatedRegexFilenameWithArrowAndComplexContentFound)
{
    // Pattern starts with a regex for filename and then includes a content pattern after '->'.
    m_ctx.pattern = std::string("r:.+ -> !r:hello && r:world");
    m_ctx.rule = "dir/";
    m_ctx.isNegated = true;

    EXPECT_CALL(*m_rawFsMock, exists(std::filesystem::path("dir/"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*m_rawFsMock, is_directory(std::filesystem::path("dir/"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*m_rawFsMock, list_directory(std::filesystem::path("dir/")))
    .WillOnce(::testing::Return(std::vector<std::filesystem::path> {"file"}));
    EXPECT_CALL(*m_rawFsMock, is_symlink(std::filesystem::path("file"))).WillOnce(::testing::Return(false));
    EXPECT_CALL(*m_rawFsMock, is_directory(std::filesystem::path("file"))).WillOnce(::testing::Return(false));

    // Expect the file content to be read and evaluated
    EXPECT_CALL(*m_rawIoMock, getRegularFileContent(std::filesystem::path("file"), false, ::testing::_)).WillOnce(ReturnContent(std::string("hello world\n")));

    auto evaluator = CreateEvaluator();
    EXPECT_EQ(evaluator.Evaluate(), RuleResult::Found);
}

TEST_F(DirRuleEvaluatorTest, NegatedRegexFilenameWithArrowAndSimpleContentFound)
{
    // Pattern starts with a regex for filename and then includes a content pattern after '->'.
    m_ctx.pattern = std::string("r:.+ -> !r:hello");
    m_ctx.rule = "dir/";
    m_ctx.isNegated = true;

    EXPECT_CALL(*m_rawFsMock, exists(std::filesystem::path("dir/"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*m_rawFsMock, is_directory(std::filesystem::path("dir/"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*m_rawFsMock, list_directory(std::filesystem::path("dir/")))
    .WillOnce(::testing::Return(std::vector<std::filesystem::path> {"file"}));
    EXPECT_CALL(*m_rawFsMock, is_symlink(std::filesystem::path("file"))).WillOnce(::testing::Return(false));
    EXPECT_CALL(*m_rawFsMock, is_directory(std::filesystem::path("file"))).WillOnce(::testing::Return(false));

    // Expect the file content to be read and evaluated
    EXPECT_CALL(*m_rawIoMock, getRegularFileContent(std::filesystem::path("file"), false, ::testing::_)).WillOnce(ReturnContent(std::string("hello world\n")));

    auto evaluator = CreateEvaluator();
    EXPECT_EQ(evaluator.Evaluate(), RuleResult::Found);
}

TEST_F(DirRuleEvaluatorTest, ContentFilenameWithArrowAndComplexContentFound)
{
    // Pattern starts with filename and then includes a content pattern after '->'.
    m_ctx.pattern = std::string("file -> !r:hello && r:world");
    m_ctx.rule = "dir/";

    EXPECT_CALL(*m_rawFsMock, exists(std::filesystem::path("dir/"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*m_rawFsMock, is_directory(std::filesystem::path("dir/"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*m_rawFsMock, list_directory(std::filesystem::path("dir/")))
    .WillOnce(::testing::Return(std::vector<std::filesystem::path> {"file"}));
    EXPECT_CALL(*m_rawFsMock, is_symlink(std::filesystem::path("file"))).WillOnce(::testing::Return(false));
    EXPECT_CALL(*m_rawFsMock, is_directory(std::filesystem::path("file"))).WillOnce(::testing::Return(false));

    // For exact filename + content pattern, evaluator should read and evaluate file content.
    EXPECT_CALL(*m_rawIoMock, getRegularFileContent(std::filesystem::path("file"), false, ::testing::_))
    .WillOnce(ReturnContent(
                  std::string("goodbye world\n")
              ));

    auto evaluator = CreateEvaluator();
    EXPECT_EQ(evaluator.Evaluate(), RuleResult::Found);
}

TEST_F(DirRuleEvaluatorTest, NegatedContentFilenameWithArrowAndComplexContentNotFound)
{
    // Pattern starts with filename and then includes a content pattern after '->'.
    m_ctx.pattern = std::string("file -> !r:hello && r:world");
    m_ctx.rule = "dir/";
    m_ctx.isNegated = true;

    EXPECT_CALL(*m_rawFsMock, exists(std::filesystem::path("dir/"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*m_rawFsMock, is_directory(std::filesystem::path("dir/"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*m_rawFsMock, list_directory(std::filesystem::path("dir/")))
    .WillOnce(::testing::Return(std::vector<std::filesystem::path> {"file"}));
    EXPECT_CALL(*m_rawFsMock, is_symlink(std::filesystem::path("file"))).WillOnce(::testing::Return(false));
    EXPECT_CALL(*m_rawFsMock, is_directory(std::filesystem::path("file"))).WillOnce(::testing::Return(false));

    // For exact filename + content pattern, evaluator should read and evaluate file content.
    EXPECT_CALL(*m_rawIoMock, getRegularFileContent(std::filesystem::path("file"), false, ::testing::_))
    .WillOnce(ReturnContent(
                  std::string("goodbye world\n")
              ));

    auto evaluator = CreateEvaluator();
    EXPECT_EQ(evaluator.Evaluate(), RuleResult::NotFound);
}

TEST_F(DirRuleEvaluatorTest, RegexFilenameWithArrowAndNumericContentFound)
{
    // Pattern starts with filename and then includes a content pattern after '->'.
    m_ctx.pattern = std::string("r:. -> n:hola (\\d+) compare == 10");
    m_ctx.rule = "dir/";

    EXPECT_CALL(*m_rawFsMock, exists(std::filesystem::path("dir/"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*m_rawFsMock, is_directory(std::filesystem::path("dir/"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*m_rawFsMock, list_directory(std::filesystem::path("dir/")))
    .WillOnce(::testing::Return(std::vector<std::filesystem::path> {"file"}));
    EXPECT_CALL(*m_rawFsMock, is_symlink(std::filesystem::path("file"))).WillOnce(::testing::Return(false));
    EXPECT_CALL(*m_rawFsMock, is_directory(std::filesystem::path("file"))).WillOnce(::testing::Return(false));

    // For exact filename + content pattern, evaluator should read and evaluate file content.
    EXPECT_CALL(*m_rawIoMock, getRegularFileContent(std::filesystem::path("file"), false, ::testing::_))
    .WillOnce(ReturnContent(
                  std::string("hola 10\n")
              ));

    auto evaluator = CreateEvaluator();
    EXPECT_EQ(evaluator.Evaluate(), RuleResult::Found);
}

TEST_F(DirRuleEvaluatorTest, RegexFilenameWithArrowAndComplexNumericContentFound)
{
    // Pattern starts with filename and then includes a content pattern after '->'.
    m_ctx.pattern = std::string("r:. -> r:hola && n:mundo (\\d+) compare == 10");
    m_ctx.rule = "dir/";

    EXPECT_CALL(*m_rawFsMock, exists(std::filesystem::path("dir/"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*m_rawFsMock, is_directory(std::filesystem::path("dir/"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*m_rawFsMock, list_directory(std::filesystem::path("dir/")))
    .WillOnce(::testing::Return(std::vector<std::filesystem::path> {"file"}));
    EXPECT_CALL(*m_rawFsMock, is_symlink(std::filesystem::path("file"))).WillOnce(::testing::Return(false));
    EXPECT_CALL(*m_rawFsMock, is_directory(std::filesystem::path("file"))).WillOnce(::testing::Return(false));

    // For exact filename + content pattern, evaluator should read and evaluate file content.
    EXPECT_CALL(*m_rawIoMock, getRegularFileContent(std::filesystem::path("file"), false, ::testing::_))
    .WillOnce(ReturnContent(
                  std::string("hola mundo 10\n")
              ));

    auto evaluator = CreateEvaluator();
    EXPECT_EQ(evaluator.Evaluate(), RuleResult::Found);
}

TEST_F(DirRuleEvaluatorTest, PatternFailureOnAnEarlierFileDoesNotExplainALaterMatch)
{
    // A directory scan stops at the first match, and a file that cannot be evaluated only skips
    // to the next one. Here "first" holds a non-numeric value where the comparison expects a
    // number, which records a reason, and "second" then matches. The rule is Found, so the reason
    // left behind by "first" must not be reported as the explanation of that result.
    m_ctx.pattern = std::string("r:. -> n:value=(\\w+) compare == 10");
    m_ctx.rule = "dir/";

    EXPECT_CALL(*m_rawFsMock, exists(std::filesystem::path("dir/"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*m_rawFsMock, is_directory(std::filesystem::path("dir/"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*m_rawFsMock, list_directory(std::filesystem::path("dir/")))
    .WillOnce(::testing::Return(std::vector<std::filesystem::path> {"first", "second"}));
    EXPECT_CALL(*m_rawFsMock, is_symlink(std::filesystem::path("first"))).WillOnce(::testing::Return(false));
    EXPECT_CALL(*m_rawFsMock, is_directory(std::filesystem::path("first"))).WillOnce(::testing::Return(false));
    EXPECT_CALL(*m_rawFsMock, is_symlink(std::filesystem::path("second"))).WillOnce(::testing::Return(false));
    EXPECT_CALL(*m_rawFsMock, is_directory(std::filesystem::path("second"))).WillOnce(::testing::Return(false));

    EXPECT_CALL(*m_rawIoMock, getRegularFileContent(std::filesystem::path("first"), false, ::testing::_)).WillOnce(ReturnContent(std::string("value=abc\n")));
    EXPECT_CALL(*m_rawIoMock, getRegularFileContent(std::filesystem::path("second"), false, ::testing::_)).WillOnce(ReturnContent(std::string("value=10\n")));

    auto evaluator = CreateEvaluator();
    EXPECT_EQ(evaluator.Evaluate(), RuleResult::Found);
    EXPECT_TRUE(evaluator.GetUnresolvedReason().empty());
}

TEST_F(DirRuleEvaluatorTest, UnevaluableFileWithNoLaterMatchIsUnresolved)
{
    // Same shape as the test above, except no file ever matches. The scan cannot say the pattern is
    // absent when it could not read one of the files, so the rule is unresolved and keeps its reason.
    m_ctx.pattern = std::string("r:. -> n:value=(\\w+) compare == 10");
    m_ctx.rule = "dir/";

    EXPECT_CALL(*m_rawFsMock, exists(std::filesystem::path("dir/"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*m_rawFsMock, is_directory(std::filesystem::path("dir/"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*m_rawFsMock, list_directory(std::filesystem::path("dir/")))
    .WillOnce(::testing::Return(std::vector<std::filesystem::path> {"first", "second"}));
    EXPECT_CALL(*m_rawFsMock, is_symlink(std::filesystem::path("first"))).WillOnce(::testing::Return(false));
    EXPECT_CALL(*m_rawFsMock, is_directory(std::filesystem::path("first"))).WillOnce(::testing::Return(false));
    EXPECT_CALL(*m_rawFsMock, is_symlink(std::filesystem::path("second"))).WillOnce(::testing::Return(false));
    EXPECT_CALL(*m_rawFsMock, is_directory(std::filesystem::path("second"))).WillOnce(::testing::Return(false));

    EXPECT_CALL(*m_rawIoMock, getRegularFileContent(std::filesystem::path("first"), false, ::testing::_)).WillOnce(ReturnContent(std::string("value=abc\n")));
    EXPECT_CALL(*m_rawIoMock, getRegularFileContent(std::filesystem::path("second"), false, ::testing::_)).WillOnce(ReturnContent(std::string("value=7\n")));

    auto evaluator = CreateEvaluator();
    EXPECT_EQ(evaluator.Evaluate(), RuleResult::Invalid);
    EXPECT_FALSE(evaluator.GetUnresolvedReason().empty());
}

TEST_F(DirRuleEvaluatorTest, NegatedRuleWithAnUnevaluableFileIsUnresolved)
{
    // A negated rule must not turn an unread file into a pass either.
    m_ctx.pattern = std::string("r:. -> n:value=(\\w+) compare == 10");
    m_ctx.rule = "dir/";
    m_ctx.isNegated = true;

    EXPECT_CALL(*m_rawFsMock, exists(std::filesystem::path("dir/"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*m_rawFsMock, is_directory(std::filesystem::path("dir/"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*m_rawFsMock, list_directory(std::filesystem::path("dir/")))
    .WillOnce(::testing::Return(std::vector<std::filesystem::path> {"first"}));
    EXPECT_CALL(*m_rawFsMock, is_symlink(std::filesystem::path("first"))).WillOnce(::testing::Return(false));
    EXPECT_CALL(*m_rawFsMock, is_directory(std::filesystem::path("first"))).WillOnce(::testing::Return(false));

    EXPECT_CALL(*m_rawIoMock, getRegularFileContent(std::filesystem::path("first"), false, ::testing::_)).WillOnce(ReturnContent(std::string("value=abc\n")));

    auto evaluator = CreateEvaluator();
    EXPECT_EQ(evaluator.Evaluate(), RuleResult::Invalid);
    EXPECT_FALSE(evaluator.GetUnresolvedReason().empty());
}

TEST_F(DirRuleEvaluatorTest, ReasonFromAPreviousEvaluationDoesNotSurvive)
{
    // The same rule object is evaluated on every scan. A reason recorded when the directory was
    // missing must not still be attached once the directory is there and the pattern matches.
    m_ctx.pattern = std::string("r:foo");
    m_ctx.rule = "dir/";

    EXPECT_CALL(*m_rawFsMock, exists(std::filesystem::path("dir/")))
    .WillOnce(::testing::Return(false))
    .WillOnce(::testing::Return(true));
    EXPECT_CALL(*m_rawFsMock, is_directory(std::filesystem::path("dir/"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*m_rawFsMock, list_directory(std::filesystem::path("dir/")))
    .WillOnce(::testing::Return(std::vector<std::filesystem::path> {"foo.txt"}));
    EXPECT_CALL(*m_rawFsMock, is_symlink(std::filesystem::path("foo.txt"))).WillOnce(::testing::Return(false));
    EXPECT_CALL(*m_rawFsMock, is_directory(std::filesystem::path("foo.txt"))).WillOnce(::testing::Return(false));

    auto evaluator = CreateEvaluator();

    EXPECT_EQ(evaluator.Evaluate(), RuleResult::Invalid);
    EXPECT_THAT(evaluator.GetUnresolvedReason(), ::testing::HasSubstr("does not exist"));

    EXPECT_EQ(evaluator.Evaluate(), RuleResult::Found);
    EXPECT_TRUE(evaluator.GetUnresolvedReason().empty());
}

TEST_F(DirRuleEvaluatorTest, NamedPipeInDirectoryIsUnresolved)
{
    // A named pipe is not a symbolic link nor a directory, so it reaches the content check, which must
    // report it instead of reading it
    m_ctx.pattern = std::string("r:. -> r:hello");
    m_ctx.rule = "dir/";

    EXPECT_CALL(*m_rawFsMock, exists(std::filesystem::path("dir/"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*m_rawFsMock, is_directory(std::filesystem::path("dir/"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*m_rawFsMock, list_directory(std::filesystem::path("dir/")))
    .WillOnce(::testing::Return(std::vector<std::filesystem::path> {"pipe"}));
    EXPECT_CALL(*m_rawFsMock, is_directory(std::filesystem::path("pipe"))).WillOnce(::testing::Return(false));
    EXPECT_CALL(*m_rawIoMock, getRegularFileContent(std::filesystem::path("pipe"), false, ::testing::_))
    .WillOnce(::testing::Return(RegularFileStatus::NotRegular));

    auto evaluator = CreateEvaluator();
    EXPECT_EQ(evaluator.Evaluate(), RuleResult::Invalid);
    EXPECT_THAT(evaluator.GetUnresolvedReason(), ::testing::HasSubstr("pipe"));
    EXPECT_THAT(evaluator.GetUnresolvedReason(), ::testing::HasSubstr("not a regular file"));
}

TEST_F(DirRuleEvaluatorTest, NamedPipeDoesNotHideALaterMatch)
{
    m_ctx.pattern = std::string("r:. -> r:hello");
    m_ctx.rule = "dir/";

    EXPECT_CALL(*m_rawFsMock, exists(std::filesystem::path("dir/"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*m_rawFsMock, is_directory(std::filesystem::path("dir/"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*m_rawFsMock, list_directory(std::filesystem::path("dir/")))
    .WillOnce(::testing::Return(std::vector<std::filesystem::path> {"pipe", "file"}));
    EXPECT_CALL(*m_rawFsMock, is_directory(std::filesystem::path("pipe"))).WillOnce(::testing::Return(false));
    EXPECT_CALL(*m_rawFsMock, is_directory(std::filesystem::path("file"))).WillOnce(::testing::Return(false));
    EXPECT_CALL(*m_rawIoMock, getRegularFileContent(std::filesystem::path("pipe"), false, ::testing::_))
    .WillOnce(::testing::Return(RegularFileStatus::NotRegular));
    EXPECT_CALL(*m_rawIoMock, getRegularFileContent(std::filesystem::path("file"), false, ::testing::_))
    .WillOnce(ReturnContent("hello\n"));

    auto evaluator = CreateEvaluator();
    EXPECT_EQ(evaluator.Evaluate(), RuleResult::Found);
    EXPECT_TRUE(evaluator.GetUnresolvedReason().empty());
}

TEST_F(DirRuleEvaluatorTest, NamedPipeWithAnExactFileNameIsUnresolved)
{
    m_ctx.pattern = std::string("target.txt -> hello");
    m_ctx.rule = "dir/";

    EXPECT_CALL(*m_rawFsMock, exists(std::filesystem::path("dir/"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*m_rawFsMock, is_directory(std::filesystem::path("dir/"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*m_rawFsMock, list_directory(std::filesystem::path("dir/")))
    .WillOnce(::testing::Return(std::vector<std::filesystem::path> {"target.txt"}));
    EXPECT_CALL(*m_rawFsMock, is_directory(std::filesystem::path("target.txt"))).WillOnce(::testing::Return(false));
    EXPECT_CALL(*m_rawIoMock, readRegularFileLineByLine(std::filesystem::path("target.txt"), false, ::testing::_))
    .WillOnce(::testing::Return(RegularFileStatus::NotRegular));

    auto evaluator = CreateEvaluator();
    EXPECT_EQ(evaluator.Evaluate(), RuleResult::Invalid);
    EXPECT_THAT(evaluator.GetUnresolvedReason(), ::testing::HasSubstr("not a regular file"));
}

TEST_F(DirRuleEvaluatorTest, ExactFileNameReadsTheListedEntry)
{
    // The directory listing gives full paths: the content must be read from the listed entry, not
    // from the bare file name of the pattern, which would be looked up in the working directory
    m_ctx.pattern = std::string("target.txt -> hello");
    m_ctx.rule = "dir/";

    EXPECT_CALL(*m_rawFsMock, exists(std::filesystem::path("dir/"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*m_rawFsMock, is_directory(std::filesystem::path("dir/"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*m_rawFsMock, list_directory(std::filesystem::path("dir/")))
    .WillOnce(::testing::Return(std::vector<std::filesystem::path> {"dir/target.txt"}));
    EXPECT_CALL(*m_rawFsMock, is_directory(std::filesystem::path("dir/target.txt"))).WillOnce(::testing::Return(false));
    EXPECT_CALL(*m_rawIoMock, readRegularFileLineByLine(std::filesystem::path("dir/target.txt"), false, ::testing::_))
    .WillOnce(ReturnLines({"hello"}));

    auto evaluator = CreateEvaluator();
    EXPECT_EQ(evaluator.Evaluate(), RuleResult::Found);
}

TEST_F(DirRuleEvaluatorTest, SymbolicLinkFoundOnOpenIsSkipped)
{
    // The link check by path did not see the link (as happens on Windows), but opening without
    // following links does: the entry is skipped, not read, and leaves no reason behind
    m_ctx.pattern = std::string("r:\\.conf$ -> r:secret");
    m_ctx.rule = "dir/";

    EXPECT_CALL(*m_rawFsMock, exists(std::filesystem::path("dir/"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*m_rawFsMock, is_directory(std::filesystem::path("dir/"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*m_rawFsMock, list_directory(std::filesystem::path("dir/")))
    .WillOnce(::testing::Return(std::vector<std::filesystem::path> {"link.conf", "file.conf"}));
    EXPECT_CALL(*m_rawFsMock, is_directory(std::filesystem::path("link.conf"))).WillOnce(::testing::Return(false));
    EXPECT_CALL(*m_rawFsMock, is_directory(std::filesystem::path("file.conf"))).WillOnce(::testing::Return(false));
    EXPECT_CALL(*m_rawIoMock, getRegularFileContent(std::filesystem::path("link.conf"), false, ::testing::_))
    .WillOnce(::testing::Return(RegularFileStatus::SymbolicLink));
    EXPECT_CALL(*m_rawIoMock, getRegularFileContent(std::filesystem::path("file.conf"), false, ::testing::_))
    .WillOnce(ReturnContent("other\n"));

    auto evaluator = CreateEvaluator();
    EXPECT_EQ(evaluator.Evaluate(), RuleResult::NotFound);
    EXPECT_TRUE(evaluator.GetUnresolvedReason().empty());
}

TEST_F(DirRuleEvaluatorTest, SymbolicLinkFoundOnOpenDoesNotHideALaterMatch)
{
    m_ctx.pattern = std::string("r:\\.conf$ -> r:secret");
    m_ctx.rule = "dir/";

    EXPECT_CALL(*m_rawFsMock, exists(std::filesystem::path("dir/"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*m_rawFsMock, is_directory(std::filesystem::path("dir/"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*m_rawFsMock, list_directory(std::filesystem::path("dir/")))
    .WillOnce(::testing::Return(std::vector<std::filesystem::path> {"link.conf", "file.conf"}));
    EXPECT_CALL(*m_rawFsMock, is_directory(std::filesystem::path("link.conf"))).WillOnce(::testing::Return(false));
    EXPECT_CALL(*m_rawFsMock, is_directory(std::filesystem::path("file.conf"))).WillOnce(::testing::Return(false));
    EXPECT_CALL(*m_rawIoMock, getRegularFileContent(std::filesystem::path("link.conf"), false, ::testing::_))
    .WillOnce(::testing::Return(RegularFileStatus::SymbolicLink));
    EXPECT_CALL(*m_rawIoMock, getRegularFileContent(std::filesystem::path("file.conf"), false, ::testing::_))
    .WillOnce(ReturnContent("secret\n"));

    auto evaluator = CreateEvaluator();
    EXPECT_EQ(evaluator.Evaluate(), RuleResult::Found);
}

TEST_F(DirRuleEvaluatorTest, SymbolicLinkFoundOnOpenGivesTheSameResultAsTheLinkCheck)
{
    // With the link as the only entry, the result must be the one the link check by path gives
    const auto evaluate = [this](bool linkSeenByPath)
    {
        m_fsMock = std::make_unique<MockFileSystemWrapper>();
        m_rawFsMock = m_fsMock.get();
        m_ioMock = std::make_unique<MockFileIOUtils>();
        m_rawIoMock = m_ioMock.get();
        m_ctx.pattern = std::string("r:\\.conf$ -> r:secret");
        m_ctx.rule = "dir/";

        EXPECT_CALL(*m_rawFsMock, canonical(::testing::_)).WillRepeatedly(::testing::ReturnArg<0>());
        EXPECT_CALL(*m_rawFsMock, exists(std::filesystem::path("dir/"))).WillOnce(::testing::Return(true));
        EXPECT_CALL(*m_rawFsMock, is_directory(std::filesystem::path("dir/"))).WillOnce(::testing::Return(true));
        EXPECT_CALL(*m_rawFsMock, list_directory(std::filesystem::path("dir/")))
        .WillOnce(::testing::Return(std::vector<std::filesystem::path> {"link.conf"}));
        EXPECT_CALL(*m_rawFsMock, is_symlink(std::filesystem::path("link.conf"))).WillOnce(::testing::Return(linkSeenByPath));

        if (!linkSeenByPath)
        {
            EXPECT_CALL(*m_rawFsMock, is_directory(std::filesystem::path("link.conf"))).WillOnce(::testing::Return(false));
            EXPECT_CALL(*m_rawIoMock, getRegularFileContent(std::filesystem::path("link.conf"), false, ::testing::_))
            .WillOnce(::testing::Return(RegularFileStatus::SymbolicLink));
        }

        auto evaluator = CreateEvaluator();
        const auto result = evaluator.Evaluate();
        return std::make_pair(result, evaluator.GetUnresolvedReason());
    };

    const auto byPath = evaluate(true);
    const auto onOpen = evaluate(false);

    EXPECT_EQ(onOpen.first, byPath.first);
    EXPECT_EQ(onOpen.second, byPath.second);
}

TEST_F(DirRuleEvaluatorTest, SymbolicLinkWithAnExactFileNameFoundOnOpenIsSkipped)
{
    // The link is skipped, so the file with the same name in a subdirectory decides the result
    m_ctx.pattern = std::string("target.txt -> hello");
    m_ctx.rule = "dir/";

    EXPECT_CALL(*m_rawFsMock, exists(std::filesystem::path("dir/"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*m_rawFsMock, is_directory(std::filesystem::path("dir/"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*m_rawFsMock, list_directory(std::filesystem::path("dir/")))
    .WillOnce(::testing::Return(std::vector<std::filesystem::path> {"dir/target.txt", "dir/sub"}));
    EXPECT_CALL(*m_rawFsMock, is_directory(std::filesystem::path("dir/target.txt"))).WillOnce(::testing::Return(false));
    EXPECT_CALL(*m_rawFsMock, is_directory(std::filesystem::path("dir/sub"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*m_rawFsMock, list_directory(std::filesystem::path("dir/sub")))
    .WillOnce(::testing::Return(std::vector<std::filesystem::path> {"dir/sub/target.txt"}));
    EXPECT_CALL(*m_rawFsMock, is_directory(std::filesystem::path("dir/sub/target.txt"))).WillOnce(::testing::Return(false));
    EXPECT_CALL(*m_rawIoMock, readRegularFileLineByLine(std::filesystem::path("dir/target.txt"), false, ::testing::_))
    .WillOnce(::testing::Return(RegularFileStatus::SymbolicLink));
    EXPECT_CALL(*m_rawIoMock, readRegularFileLineByLine(std::filesystem::path("dir/sub/target.txt"), false, ::testing::_))
    .WillOnce(ReturnLines({"hello"}));

    auto evaluator = CreateEvaluator();
    EXPECT_EQ(evaluator.Evaluate(), RuleResult::Found);
}

TEST_F(DirRuleEvaluatorTest, ListIsFoundWhenALaterDirectoryExists)
{
    m_ctx.pattern = std::nullopt;
    m_ctx.rule = "/etc/httpd/conf.d, /etc/httpd/modsecurity.d";

    EXPECT_CALL(*m_rawFsMock, exists(std::filesystem::path("/etc/httpd/conf.d"))).WillOnce(::testing::Return(false));
    EXPECT_CALL(*m_rawFsMock, exists(std::filesystem::path("/etc/httpd/modsecurity.d")))
    .WillOnce(::testing::Return(true));
    EXPECT_CALL(*m_rawFsMock, is_directory(std::filesystem::path("/etc/httpd/modsecurity.d")))
    .WillOnce(::testing::Return(true));

    auto evaluator = CreateEvaluator();
    EXPECT_EQ(evaluator.Evaluate(), RuleResult::Found);
}

TEST_F(DirRuleEvaluatorTest, NegatedListPassesWhenNoDirectoryExists)
{
    m_ctx.pattern = std::nullopt;
    m_ctx.isNegated = true;
    m_ctx.rule = "dir1/,dir2/";

    EXPECT_CALL(*m_rawFsMock, exists(std::filesystem::path("dir1/"))).WillOnce(::testing::Return(false));
    EXPECT_CALL(*m_rawFsMock, exists(std::filesystem::path("dir2/"))).WillOnce(::testing::Return(false));

    auto evaluator = CreateEvaluator();
    EXPECT_EQ(evaluator.Evaluate(), RuleResult::Found);
}

TEST_F(DirRuleEvaluatorTest, ListContentMatchInTheSecondDirectoryIsFound)
{
    m_ctx.pattern = std::string("conf -> r:^Listen");
    m_ctx.rule = "dir1/,dir2/";

    EXPECT_CALL(*m_rawFsMock, exists(std::filesystem::path("dir1/"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*m_rawFsMock, is_directory(std::filesystem::path("dir1/"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*m_rawFsMock, list_directory(std::filesystem::path("dir1/")))
    .WillOnce(::testing::Return(std::vector<std::filesystem::path> {"dir1/conf"}));
    EXPECT_CALL(*m_rawFsMock, is_directory(std::filesystem::path("dir1/conf"))).WillOnce(::testing::Return(false));
    EXPECT_CALL(*m_rawIoMock, getRegularFileContent(std::filesystem::path("dir1/conf"), false, ::testing::_))
    .WillOnce(ReturnContent("ServerName x"));

    EXPECT_CALL(*m_rawFsMock, exists(std::filesystem::path("dir2/"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*m_rawFsMock, is_directory(std::filesystem::path("dir2/"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*m_rawFsMock, list_directory(std::filesystem::path("dir2/")))
    .WillOnce(::testing::Return(std::vector<std::filesystem::path> {"dir2/conf"}));
    EXPECT_CALL(*m_rawFsMock, is_directory(std::filesystem::path("dir2/conf"))).WillOnce(::testing::Return(false));
    EXPECT_CALL(*m_rawIoMock, getRegularFileContent(std::filesystem::path("dir2/conf"), false, ::testing::_))
    .WillOnce(ReturnContent("Listen 80"));

    auto evaluator = CreateEvaluator();
    EXPECT_EQ(evaluator.Evaluate(), RuleResult::Found);
}

TEST_F(DirRuleEvaluatorTest, ListWithoutMatchAndAMissingDirectoryIsUnresolved)
{
    m_ctx.pattern = std::string("conf -> r:^Listen");
    m_ctx.rule = "missing/,dir2/";

    EXPECT_CALL(*m_rawFsMock, exists(std::filesystem::path("missing/"))).WillOnce(::testing::Return(false));
    EXPECT_CALL(*m_rawFsMock, exists(std::filesystem::path("dir2/"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*m_rawFsMock, is_directory(std::filesystem::path("dir2/"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*m_rawFsMock, list_directory(std::filesystem::path("dir2/")))
    .WillOnce(::testing::Return(std::vector<std::filesystem::path> {"dir2/conf"}));
    EXPECT_CALL(*m_rawFsMock, is_directory(std::filesystem::path("dir2/conf"))).WillOnce(::testing::Return(false));
    EXPECT_CALL(*m_rawIoMock, getRegularFileContent(std::filesystem::path("dir2/conf"), false, ::testing::_))
    .WillOnce(ReturnContent("ServerName x"));

    auto evaluator = CreateEvaluator();
    EXPECT_EQ(evaluator.Evaluate(), RuleResult::Invalid);
    EXPECT_EQ(evaluator.GetUnresolvedReason(), "Path 'missing/' does not exist");
}

TEST_F(DirRuleEvaluatorTest, ListWithSeveralUnresolvedDirectoriesReportsTheFirstReason)
{
    m_ctx.pattern = std::string("conf -> r:^Listen");
    m_ctx.rule = "missing1/,missing2/";

    EXPECT_CALL(*m_rawFsMock, exists(std::filesystem::path("missing1/"))).WillOnce(::testing::Return(false));
    EXPECT_CALL(*m_rawFsMock, exists(std::filesystem::path("missing2/"))).WillOnce(::testing::Return(false));

    auto evaluator = CreateEvaluator();
    EXPECT_EQ(evaluator.Evaluate(), RuleResult::Invalid);
    EXPECT_EQ(evaluator.GetUnresolvedReason(), "Path 'missing1/' does not exist");
}
