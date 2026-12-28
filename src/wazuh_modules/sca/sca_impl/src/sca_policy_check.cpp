#include <sca_policy_check.hpp>

#include <sca_utils.hpp>
#include <sca_impl.hpp>
#include <wmodules.h>

#include <file_io_utils.hpp>
#include <filesystem_wrapper.hpp>
#include <stringHelper.h>
#include <sysInfo.hpp>
#include <sysInfoInterface.h>

#include "logging_helper.hpp"

#include <stack>
#include <stdexcept>

namespace
{
    template<typename Func>
    auto TryFunc(Func&& func) -> std::optional<decltype(func())>
    {
        try
        {
            return std::forward<Func>(func)();
        }
        catch (const std::exception&)
        {
            return std::nullopt;
        }
    }

    RuleResult FindContentInFile(const std::unique_ptr<IFileIOUtils>& fileUtils,
                                 const std::string& filePath,
                                 const std::string& pattern,
                                 const PolicyEvaluationContext& ctx,
                                 std::string& unresolvedReason,
                                 bool followSymlinks,
                                 bool& isSymbolicLink)
    {
        bool matchFound = false;
        isSymbolicLink = false;

        // The file type is checked on the opened file, so a named pipe or device put in place of a regular
        // file is reported instead of blocking or exhausting the scan. Regex and numeric patterns need the
        // whole content; an exact line is looked for while reading, which stops at the first match.
        const auto isRegexOrNumeric = sca::IsRegexOrNumericPattern(pattern);
        std::string fileContent;
        const auto status = isRegexOrNumeric
                            ? fileUtils->getRegularFileContent(filePath, followSymlinks, fileContent)
                            : fileUtils->readRegularFileLineByLine(filePath,
                                                                   followSymlinks,
                                                                   [&pattern, &matchFound](const std::string & line)
        {
            if (line == pattern)
            {
                matchFound = true;
                return false;
            }

            return true;
        });

        // Only returned when links are not followed; the caller decides what a link means
        if (status == RegularFileStatus::SymbolicLink)
        {
            isSymbolicLink = true;
            LoggingHelper::getInstance().log(LOG_DEBUG, "File '" + filePath + "' is a symbolic link");
            return RuleResult::NotFound;
        }

        if (status == RegularFileStatus::NotRegular)
        {
            unresolvedReason = "File '" + filePath + "' is not a regular file";
            LoggingHelper::getInstance().log(LOG_DEBUG, unresolvedReason);
            return RuleResult::Invalid;
        }

        if (isRegexOrNumeric)
        {
            // A file that cannot be opened is matched as empty, as it has always been for these patterns
            if (const auto patternMatch = sca::PatternMatches(fileContent, pattern, ctx.regexEngine))
            {
                matchFound = patternMatch.value();
            }
            else
            {
                unresolvedReason = "Invalid pattern '" + pattern + "' for file '" + filePath + "'";
                LoggingHelper::getInstance().log(LOG_DEBUG, unresolvedReason);
                return RuleResult::Invalid;
            }
        }
        else
        {
            // A file that could not be read is not evaluated. A match stops reading, so it is never followed by this.
            if (status == RegularFileStatus::OpenFailed)
            {
                throw std::runtime_error("Could not open file");
            }
        }

        LoggingHelper::getInstance().log(LOG_DEBUG, "Pattern '" + pattern + "' " + (matchFound ? "was" : "was not") + " found in file '" + filePath + "'");
        return matchFound ? RuleResult::Found : RuleResult::NotFound;
    }

    /// Splits a file/directory rule target on commas (trimmed, empties dropped); a target with no usable element is kept whole.
    std::vector<std::string> SplitPathList(const std::string& target)
    {
        std::vector<std::string> paths;
        std::string::size_type start = 0;

        while (start <= target.size())
        {
            auto end = target.find(',', start);

            if (end == std::string::npos)
            {
                end = target.size();
            }

            auto path = Utils::trim(target.substr(start, end - start), " \t");

            if (!path.empty())
            {
                paths.emplace_back(std::move(path));
            }

            start = end + 1;
        }

        if (paths.empty())
        {
            paths.emplace_back(target);
        }

        return paths;
    }

    /// Combines per-path results as 4.x did: Found on the first found path, else Invalid/NotRun, else NotFound.
    /// Invalid outranks NotRun; the reason is that of the path that set the result (first on a tie).
    /// Negation applies once to the combined result.
    template<typename CheckPathFunc>
    RuleResult EvaluatePathList(const PolicyEvaluationContext& ctx,
                                std::string& unresolvedReason,
                                CheckPathFunc&& checkPath)
    {
        auto combined = RuleResult::NotFound;
        std::string combinedReason;

        for (const auto& path : SplitPathList(ctx.rule))
        {
            unresolvedReason.clear();
            const auto result = checkPath(path);

            if (result == RuleResult::Found)
            {
                combined = RuleResult::Found;
                break;
            }

            if (result == RuleResult::Invalid || result == RuleResult::NotRun)
            {
                if (combined == RuleResult::NotFound || (combined == RuleResult::NotRun && result == RuleResult::Invalid))
                {
                    combined = result;
                    combinedReason = unresolvedReason;
                }
            }
        }

        if (combined == RuleResult::Invalid || combined == RuleResult::NotRun)
        {
            unresolvedReason = std::move(combinedReason);
            return combined;
        }

        unresolvedReason.clear();

        if (ctx.isNegated)
        {
            return combined == RuleResult::Found ? RuleResult::NotFound : RuleResult::Found;
        }

        return combined;
    }
} // namespace

RuleEvaluator::RuleEvaluator(PolicyEvaluationContext ctx,
                             std::unique_ptr<IFileSystemWrapper> fileSystemWrapper)
    : m_fileSystemWrapper(fileSystemWrapper ? std::move(fileSystemWrapper)
                          : std::make_unique<file_system::FileSystemWrapper>())
    , m_ctx(std::move(ctx))
{
    if (m_ctx.rule.empty())
    {
        throw std::invalid_argument("Rule cannot be empty");
    }
}

const PolicyEvaluationContext& RuleEvaluator::GetContext() const
{
    return m_ctx;
}

FileRuleEvaluator::FileRuleEvaluator(PolicyEvaluationContext ctx,
                                     std::unique_ptr<IFileSystemWrapper> fileSystemWrapper,
                                     std::unique_ptr<IFileIOUtils> fileUtils)
    : RuleEvaluator(std::move(ctx), std::move(fileSystemWrapper))
    , m_fileUtils(std::move(fileUtils))
{
}

RuleResult FileRuleEvaluator::Evaluate()
{
    // A previous evaluation of this rule must not explain this one
    m_lastUnresolvedReason.clear();

    return EvaluatePathList(m_ctx, m_lastUnresolvedReason, [this](const std::string & path)
    {
        return m_ctx.pattern ? CheckFileForContents(path) : CheckFileExistence(path);
    });
}

RuleResult FileRuleEvaluator::CheckFileForContents(const std::string& path)
{
    const auto& pattern = *m_ctx.pattern; // NOLINT(bugprone-unchecked-optional-access)

    LoggingHelper::getInstance().log(LOG_DEBUG, "Processing file rule. Checking contents of file: '" + path + "' against pattern:  " + pattern);

    if (TryFunc(
                [&]
{ return !m_fileSystemWrapper->exists(path) || !m_fileSystemWrapper->is_regular_file(path); })
    .value_or(false))
    {
        LoggingHelper::getInstance().log(LOG_DEBUG, "File '" + path + "' does not exist or is not a regular file");
        m_lastUnresolvedReason = "File '" + path + "' does not exist or is not a regular file";
        return RuleResult::Invalid; // Keep simple return for file not found - this is expected behavior
    }

    // Policies rely on file rules following symbolic links (e.g. /etc/os-release is one on many systems)
    bool isSymbolicLink = false;
    const auto result = TryFunc([&]
    {
        return FindContentInFile(m_fileUtils, path, pattern, m_ctx, m_lastUnresolvedReason, true, isSymbolicLink);
    });

    if (result.has_value())
    {
        return result.value();
    }

    m_lastUnresolvedReason = "Failed to read file contents for '" + path + "'";
    return RuleResult::Invalid; // File access error or other exception
}

RuleResult FileRuleEvaluator::CheckFileExistence(const std::string& path)
{
    LoggingHelper::getInstance().log(LOG_DEBUG, "Processing file rule. Checking existence of file: '" + path + "'");

    if (const auto fileOk = TryFunc(
                                [&]
{ return m_fileSystemWrapper->exists(path) && m_fileSystemWrapper->is_regular_file(path); }))
    {
        if (fileOk.value())
        {
            LoggingHelper::getInstance().log(LOG_DEBUG, "File '" + path + "' exists");
            return RuleResult::Found;
        }

        LoggingHelper::getInstance().log(LOG_DEBUG, "File '" + path + "' does not exist or is not a regular file");
        return RuleResult::NotFound;
    }

    LoggingHelper::getInstance().log(LOG_DEBUG, "An error occured and file rule '" + path + "' could not be resolved");
    m_lastUnresolvedReason = "File system access error for '" + path + "'";
    return RuleResult::Invalid; // File system access error
}

CommandRuleEvaluator::CommandRuleEvaluator(PolicyEvaluationContext ctx,
                                           std::unique_ptr<IFileSystemWrapper> fileSystemWrapper,
                                           CommandExecFunc commandExecFunc)
    : RuleEvaluator(std::move(ctx), std::move(fileSystemWrapper))
{
    if (commandExecFunc)
    {
        m_commandExecFunc = std::move(commandExecFunc);
    }
    else
    {
        // LCOV_EXCL_START
        m_commandExecFunc = [timeout = m_ctx.commandsTimeout](const std::string & command) -> std::optional<ExecResult>
        {
            auto wmExecCallback = SecurityConfigurationAssessment::GetGlobalWmExecFunction();

            if (!wmExecCallback)
            {
                return std::nullopt;
            }

            char* cmdOutput = nullptr;
            int resultCode = 0;

            const auto wmExecResult = wmExecCallback(const_cast<char*>(command.c_str()), &cmdOutput, &resultCode, timeout, nullptr);

            ExecResult execResult;
            execResult.StdOut = cmdOutput ? std::string(cmdOutput) : "";
            execResult.StdErr = ""; // wm_exec doesn't provide stderr separately
            execResult.ExitCode = resultCode;

            if (cmdOutput)
            {
                free(cmdOutput);
            }

            if (wmExecResult == 0)
            {
                return execResult;
            }
            else if (wmExecResult == WM_ERROR_TIMEOUT)
            {
                execResult.TimedOut = true;
                return execResult;
            }
            else
            {
                return std::nullopt;
            }
        };
        // LCOV_EXCL_STOP
    }
}

RuleResult CommandRuleEvaluator::Evaluate()
{
    // A previous evaluation of this rule must not explain this one
    m_lastUnresolvedReason.clear();

    LoggingHelper::getInstance().log(LOG_DEBUG, "Processing command rule: '" + m_ctx.rule + "'");

    if (!m_ctx.commandsEnabled)
    {
        m_lastUnresolvedReason = "Remote commands are disabled for this policy";
        LoggingHelper::getInstance().log(LOG_DEBUG, "Policy is remote and remote commands are disabled. Skipping command rule.");
        return RuleResult::Invalid;
    }

    auto result = RuleResult::NotFound;

    if (!m_ctx.rule.empty())
    {
        if (auto execResult = m_commandExecFunc(m_ctx.rule))
        {
            if (execResult->TimedOut)
            {
                m_lastUnresolvedReason = "Command timed out after " + std::to_string(m_ctx.commandsTimeout) +
                                         " seconds: " + m_ctx.rule;
                LoggingHelper::getInstance().log(LOG_DEBUG, "Command rule '" + m_ctx.rule + "' timed out after " +
                                                 std::to_string(m_ctx.commandsTimeout) + " seconds");
                return RuleResult::NotRun;
            }

            if (m_ctx.pattern)
            {
                // Trim ending lines if any (command output may have trailing newlines)
                execResult->StdOut = Utils::trim(execResult->StdOut, "\n");
                execResult->StdErr = Utils::trim(execResult->StdErr, "\n");

                if (sca::IsRegexOrNumericPattern(*m_ctx.pattern))
                {
                    const auto outputPatternMatch = sca::PatternMatches(execResult->StdOut, *m_ctx.pattern, m_ctx.regexEngine);
                    const auto errorPatternMatch = sca::PatternMatches(execResult->StdErr, *m_ctx.pattern, m_ctx.regexEngine);

                    if (outputPatternMatch || errorPatternMatch)
                    {
                        result = outputPatternMatch.value_or(false) || errorPatternMatch.value_or(false)
                                 ? RuleResult::Found
                                 : RuleResult::NotFound;
                    }
                    else
                    {
                        m_lastUnresolvedReason = "Invalid pattern '" + *m_ctx.pattern + "' for command rule";
                        LoggingHelper::getInstance().log(LOG_DEBUG, "Invalid pattern '" + *m_ctx.pattern + "' for command rule evaluation");
                        return RuleResult::Invalid;
                    }
                }
                else if (execResult->StdOut == m_ctx.pattern.value() || execResult->StdErr == m_ctx.pattern.value())
                {
                    result = RuleResult::Found;
                }
            }
            else
            {
                result = RuleResult::Found;
            }
        }
        else
        {
            m_lastUnresolvedReason = "Command execution failed: " + m_ctx.rule;
            LoggingHelper::getInstance().log(LOG_DEBUG, "Command rule '" + m_ctx.rule + "' execution failed");
            return RuleResult::Invalid;
        }
    }
    else
    {
        LoggingHelper::getInstance().log(LOG_DEBUG, "Command rule is empty");
    }

    LoggingHelper::getInstance().log(LOG_DEBUG, "Command rule evaluation result: " + m_ctx.rule + "' pattern '" + m_ctx.pattern.value_or("") + "' was " +
                                     (result == RuleResult::Found ? "found" : "not found"));

    return m_ctx.isNegated ? (result == RuleResult::Found ? RuleResult::NotFound : RuleResult::Found) : result;
}

DirRuleEvaluator::DirRuleEvaluator(PolicyEvaluationContext ctx,
                                   std::unique_ptr<IFileSystemWrapper> fileSystemWrapper,
                                   std::unique_ptr<IFileIOUtils> fileUtils)
    : RuleEvaluator(std::move(ctx), std::move(fileSystemWrapper))
    , m_fileUtils(std::move(fileUtils))
{
}

RuleResult DirRuleEvaluator::Evaluate()
{
    // A previous evaluation of this rule must not explain this one
    m_lastUnresolvedReason.clear();

    return EvaluatePathList(m_ctx, m_lastUnresolvedReason, [this](const std::string & path)
    {
        return m_ctx.pattern ? CheckDirectoryForContents(path) : CheckDirectoryExistence(path);
    });
}

RuleResult DirRuleEvaluator::CheckDirectoryForContents(const std::string& path)
{
    LoggingHelper::getInstance().log(LOG_DEBUG,  "Processing directory rule:  '" + path + "'");

    if (!TryFunc([&] { return m_fileSystemWrapper->exists(path); }).value_or(false))
    {
        LoggingHelper::getInstance().log(LOG_DEBUG, "Path '" + path + "' does not exist");
        m_lastUnresolvedReason = "Path '" + path + "' does not exist";
        return RuleResult::Invalid;
    }

    auto resolved = TryFunc([&] { return m_fileSystemWrapper->canonical(path); });

    if (!resolved)
    {
        LoggingHelper::getInstance().log(LOG_DEBUG, "Directory '" + path + "' could not be resolved");
        m_lastUnresolvedReason = "Directory '" + path + "' could not be resolved";
        return RuleResult::Invalid;
    }

    const auto& rootPath = *resolved;

    if (!TryFunc([&] { return m_fileSystemWrapper->is_directory(rootPath); }).value_or(false))
    {
        LoggingHelper::getInstance().log(LOG_DEBUG, "Path '" + rootPath.string() + "' is not a directory");
        m_lastUnresolvedReason = "Path '" + rootPath.string() + "' is not a directory";
        return RuleResult::Invalid;
    }

    const auto& pattern = *m_ctx.pattern; // NOLINT(bugprone-unchecked-optional-access)

    std::stack<std::filesystem::path> dirs;
    dirs.emplace(rootPath);

    std::string unresolvedFileReason;

    while (!dirs.empty())
    {
        auto currentDir = std::move(dirs.top());
        dirs.pop();

        const auto filesOpt = TryFunc([&] { return m_fileSystemWrapper->list_directory(currentDir); });

        if (!filesOpt)
        {
            LoggingHelper::getInstance().log(LOG_DEBUG, "Directory '" + currentDir.string() + "' could not be listed");
            m_lastUnresolvedReason = "Directory '" + currentDir.string() + "' could not be listed";
            return RuleResult::Invalid;
        }

        if (filesOpt->empty())
        {
            continue;
        }

        bool hadValue = false;
        const auto& files = *filesOpt;

        // Check if pattern is a regex
        const auto isRegex = sca::IsRegexPattern(pattern);

        // Check if pattern has content
        const auto content = sca::GetPattern(pattern);

        for (const auto& file : files)
        {
            if (const auto isSymlink = TryFunc([&] { return m_fileSystemWrapper->is_symlink(file); }))
            {
                if (isSymlink.value())
                {
                    continue;
                }
            }
            else
            {
                LoggingHelper::getInstance().log(LOG_DEBUG, "Symlink check failed for file '" + file.string() + "'");
                m_lastUnresolvedReason = "Symlink check failed for file '" + file.string() + "'";
                return RuleResult::Invalid;
            }

            if (const auto isDirectory = TryFunc([&] { return m_fileSystemWrapper->is_directory(file); }))
            {
                if (isDirectory.value())
                {
                    dirs.emplace(file);
                    continue;
                }
            }
            else
            {
                LoggingHelper::getInstance().log(LOG_DEBUG,  "Directory check failed for file '" + file.string() + "'");
                m_lastUnresolvedReason = "Directory check failed for file '" + file.string() + "'";
                return RuleResult::Invalid;
            }

            if (isRegex)
            {
                // For regex patterns, we need to extract the filename part (before "->")
                auto filenamePattern = pattern;

                if (content.has_value())
                {
                    const auto arrowPos = pattern.find(" -> ");

                    if (arrowPos != std::string::npos)
                    {
                        filenamePattern = pattern.substr(0, arrowPos);
                    }
                }

                const auto patternMatch =
                    sca::PatternMatches(file.filename().string(), filenamePattern, m_ctx.regexEngine);

                if (patternMatch.has_value())
                {
                    const auto hadValueBeforeEntry = hadValue;
                    hadValue = true;

                    if (patternMatch.value())
                    {
                        // If we have content pattern, check file contents; otherwise just return found
                        if (content.has_value())
                        {
                            // Symbolic links are skipped above; not following them on open applies the same rule
                            // to the file that is actually read, also where the check above cannot see links
                            bool isSymbolicLink = false;
                            const auto result = TryFunc([&]
                            {
                                return FindContentInFile(m_fileUtils,
                                                         file.string(),
                                                         content.value(),
                                                         m_ctx,
                                                         m_lastUnresolvedReason,
                                                         false,
                                                         isSymbolicLink);
                            });

                            if (result.has_value() && isSymbolicLink)
                            {
                                // Skipped as if the check above had caught it, so it does not count as evaluated
                                hadValue = hadValueBeforeEntry;
                                continue;
                            }

                            if (result.has_value())
                            {
                                if (result.value() == RuleResult::Found)
                                {
                                    LoggingHelper::getInstance().log(
                                        LOG_DEBUG,
                                        "Pattern '" + pattern + "' was found in directory '" + rootPath.string() + "'");
                                    return RuleResult::Found;
                                }

                                // A file that could not be evaluated is remembered, not reported yet:
                                // a later file may still match, and only if none does can the scan
                                // say the pattern is absent. Its reason must not explain that match.
                                if (result.value() == RuleResult::Invalid)
                                {
                                    unresolvedFileReason = std::move(m_lastUnresolvedReason);
                                }

                                m_lastUnresolvedReason.clear();
                            }
                            else
                            {
                                m_lastUnresolvedReason = "Failed to read contents of file '" + file.string() +
                                                         "' in directory '" + rootPath.string() + "'";
                                return RuleResult::Invalid;
                            }
                        }
                        else
                        {
                            LoggingHelper::getInstance().log(LOG_DEBUG,
                                                             "Pattern '" + pattern + "' was found in directory '" +
                                                             rootPath.string() + "'");
                            return RuleResult::Found;
                        }
                    }
                }
            }
            else if (content.has_value())
            {
                const auto fileName = pattern.substr(0, pattern.find(" -> "));

                if (file.filename().string() == fileName)
                {
                    bool isSymbolicLink = false;
                    const auto result = TryFunc([&]
                    {
                        return FindContentInFile(m_fileUtils,
                                                 file.string(),
                                                 content.value(),
                                                 m_ctx,
                                                 m_lastUnresolvedReason,
                                                 false,
                                                 isSymbolicLink);
                    });

                    // Skipped as if the symbolic link check above had caught it
                    if (result.has_value() && isSymbolicLink)
                    {
                        continue;
                    }

                    if (result.has_value())
                    {
                        return result.value();
                    }
                    else
                    {
                        m_lastUnresolvedReason = "Failed to read contents of file '" + file.string() + "' in directory '" + rootPath.string() + "'";
                        return RuleResult::Invalid;
                    }
                }
            }
            else
            {
                if (file.filename().string() == pattern)
                {
                    LoggingHelper::getInstance().log(LOG_DEBUG, "Pattern '" + pattern + "' was found in directory '" + rootPath.string() + "'");
                    return RuleResult::Found;
                }
            }
        }

        if (isRegex && !hadValue)
        {
            LoggingHelper::getInstance().log(LOG_DEBUG, "Invalid pattern '" + pattern + "' for directory '" + rootPath.string() + "'");
            m_lastUnresolvedReason = "Invalid pattern '" + pattern + "' for directory '" + rootPath.string() + "'";
            return RuleResult::Invalid;
        }
    }

    if (!unresolvedFileReason.empty())
    {
        m_lastUnresolvedReason = unresolvedFileReason;
        return RuleResult::Invalid;
    }

    LoggingHelper::getInstance().log(LOG_DEBUG, "Pattern '" + pattern + "' was not found in directory '" + rootPath.string() + "'");
    return RuleResult::NotFound;
}

RuleResult DirRuleEvaluator::CheckDirectoryExistence(const std::string& path)
{
    LoggingHelper::getInstance().log(LOG_DEBUG, "Processing directory rule. Checking existence of directory: '" + path + "'");

    if (const auto dirOk = TryFunc(
                               [&] { return m_fileSystemWrapper->exists(path) && m_fileSystemWrapper->is_directory(path); }))
    {
        if (dirOk.value())
        {
            LoggingHelper::getInstance().log(LOG_DEBUG, "Directory '" + path + "' exists");
            return RuleResult::Found;
        }

        LoggingHelper::getInstance().log(LOG_DEBUG, "Directory '" + path + "' does not exist or is not a directory");
        return RuleResult::NotFound;
    }

    LoggingHelper::getInstance().log(LOG_DEBUG, "An error occured and directory rule '" + path + "' could not be resolved");
    m_lastUnresolvedReason = "Directory access error for '" + path + "'";
    return RuleResult::Invalid;
}

ProcessRuleEvaluator::ProcessRuleEvaluator(PolicyEvaluationContext ctx,
                                           std::unique_ptr<IFileSystemWrapper> fileSystemWrapper,
                                           std::unique_ptr<ISysInfo> sysInfo,
                                           GetProcessesFunc getProcesses)
    : RuleEvaluator(std::move(ctx), std::move(fileSystemWrapper))
    , m_sysInfo(std::move(sysInfo))
    , m_getProcesses(getProcesses ? std::move(getProcesses) : [this]()
{
    std::vector<std::string> processNames;

    m_sysInfo->processNames(
        [&processNames](const ProcessNames & process)
    {
        if (!process.name.empty())
        {
            processNames.emplace_back(process.name);
        }

        if (!process.commandLine.empty() && process.commandLine != "none")
        {
            processNames.emplace_back(process.commandLine);
        }

        // The inventory name comes from argv[0], which a process can rewrite (nginx)
        // or which names the interpreter of a script (firewalld runs as python3), so
        // also match the kernel task name, as the ps-based 4.x check did.
        if (!process.comm.empty() && process.comm != process.name)
        {
            processNames.emplace_back(process.comm);
        }
    });

    return processNames;
})
{
}

RuleResult ProcessRuleEvaluator::Evaluate()
{
    // A previous evaluation of this rule must not explain this one
    m_lastUnresolvedReason.clear();

    LoggingHelper::getInstance().log(LOG_DEBUG, "Processing process rule: '" + m_ctx.rule + "'");

    // A process rule has no content to apply a pattern to; refuse it instead of
    // silently evaluating only the part before "->".
    if (m_ctx.pattern)
    {
        LoggingHelper::getInstance().log(LOG_DEBUG, "Process rule '" + m_ctx.rule + "' has a pattern, which process rules do not support");
        m_lastUnresolvedReason = "Patterns ('->') are not supported in process rule '" + m_ctx.rule + "'";
        return RuleResult::Invalid;
    }

    // As in 4.x, the value is a pattern (r:, n:, a ! negation, &&) matched against each name, and plain
    // values, alone or inside &&, are compared case-insensitively. Names are not lowercased, so
    // r:(?-i) keeps a regex case-sensitive.
    auto result = RuleResult::NotFound;

    if (const auto processes = TryFunc([this] { return m_getProcesses(); }))
    {
        for (const auto& process : processes.value())
        {
            const auto patternMatch = sca::PatternMatches(process, m_ctx.rule, m_ctx.regexEngine, true);

            if (!patternMatch)
            {
                LoggingHelper::getInstance().log(LOG_DEBUG, "Invalid pattern '" + m_ctx.rule + "' for process rule evaluation");
                m_lastUnresolvedReason = "Invalid pattern '" + m_ctx.rule + "' for process rule";
                return RuleResult::Invalid;
            }

            if (*patternMatch)
            {
                result = RuleResult::Found;
                break;
            }
        }
    }
    else
    {
        LoggingHelper::getInstance().log(LOG_DEBUG, "Process rule '" + m_ctx.rule + "' execution failed");
        m_lastUnresolvedReason = "Failed to get process list for rule '" + m_ctx.rule + "'";
        return RuleResult::Invalid;
    }

    LoggingHelper::getInstance().log(LOG_DEBUG, "Process '" + m_ctx.rule + "' was " + (result == RuleResult::Found ? "found" : "not found"));
    return m_ctx.isNegated ? (result == RuleResult::Found ? RuleResult::NotFound : RuleResult::Found) : result;
}

UnresolvableRuleEvaluator::UnresolvableRuleEvaluator(PolicyEvaluationContext ctx, std::string reason)
    : m_ctx(std::move(ctx))
    , m_reason(std::move(reason))
{
}

RuleResult UnresolvableRuleEvaluator::Evaluate()
{
    LoggingHelper::getInstance().log(LOG_DEBUG, m_reason);
    return RuleResult::Invalid;
}

const PolicyEvaluationContext& UnresolvableRuleEvaluator::GetContext() const
{
    return m_ctx;
}

std::string UnresolvableRuleEvaluator::GetUnresolvedReason() const
{
    return m_reason;
}

std::unique_ptr<IRuleEvaluator>
RuleEvaluatorFactory::CreateEvaluator(const std::string& input,
                                      const int commandsTimeout,
                                      const bool commandsEnabled,
                                      sca::RegexEngineType regexEngine,
                                      std::unique_ptr<IFileSystemWrapper> fileSystemWrapper,
                                      std::unique_ptr<IFileIOUtils> fileUtils,
                                      std::unique_ptr<ISysInfo> sysInfo)
{
    if (!fileSystemWrapper)
    {
        fileSystemWrapper = std::make_unique<file_system::FileSystemWrapper>();
    }

    if (!fileUtils)
    {
        fileUtils = std::make_unique<file_io::FileIOUtils>();
    }

    if (!sysInfo)
    {
        sysInfo = std::make_unique<SysInfo>();
    }

#ifdef _WIN32
    auto ruleInput = Utils::trim(sca::win::ExpandEnvironmentVariables(input), " \t");
#else
    auto ruleInput = Utils::trim(input, " \t");
#endif
    auto isNegated = false;

    // Policies written for 4.x negate a rule with either spelling
    if (ruleInput.size() >= 4 && (ruleInput.compare(0, 4, "not ") == 0 || ruleInput.compare(0, 4, "NOT ") == 0))
    {
        isNegated = true;
        ruleInput = Utils::trim(ruleInput.substr(4), " \t");
    }

    const auto pattern = sca::GetPattern(ruleInput);

    if (pattern.has_value())
    {
        ruleInput = Utils::trim(ruleInput.substr(0, ruleInput.find("->")), " \t");
    }

    const auto unresolvable = [&](const std::string & reason)
    {
        return std::make_unique<UnresolvableRuleEvaluator>(
                   PolicyEvaluationContext {ruleInput, pattern, isNegated, commandsTimeout, commandsEnabled, regexEngine, input},
                   reason);
    };

    const auto ruleTypeAndValue = sca::ParseRuleType(ruleInput);

    if (!ruleTypeAndValue.has_value())
    {
        return unresolvable("Rule '" + input + "' has a missing or unknown type");
    }

    auto [ruleType, cleanedRule] = ruleTypeAndValue.value();

    // The evaluators refuse an empty target; that would skip the whole check instead of this rule only
    if (cleanedRule.empty())
    {
        return unresolvable("Rule '" + input + "' has no target");
    }

    PolicyEvaluationContext ctx {std::move(cleanedRule), pattern, isNegated, commandsTimeout, commandsEnabled, regexEngine, input};

    switch (ruleType)
    {
        case sca::WM_SCA_TYPE_FILE:
            return std::make_unique<FileRuleEvaluator>(std::move(ctx), std::move(fileSystemWrapper), std::move(fileUtils));
#ifdef _WIN32

        case sca::WM_SCA_TYPE_REGISTRY:
            return std::make_unique<RegistryRuleEvaluator>(std::move(ctx));
#else

        case sca::WM_SCA_TYPE_REGISTRY:
            return unresolvable("Registry rule '" + input + "' can only be evaluated on Windows");
#endif

        case sca::WM_SCA_TYPE_PROCESS:
            return std::make_unique<ProcessRuleEvaluator>(std::move(ctx), std::move(fileSystemWrapper), std::move(sysInfo));

        case sca::WM_SCA_TYPE_DIR:
            return std::make_unique<DirRuleEvaluator>(std::move(ctx), std::move(fileSystemWrapper), std::move(fileUtils));

        case sca::WM_SCA_TYPE_COMMAND:
            return std::make_unique<CommandRuleEvaluator>(std::move(ctx), std::move(fileSystemWrapper));

        // LCOV_EXCL_START - UNREACHABLE: ParseRuleType only returns the types above
        default:
            return unresolvable("Rule '" + input + "' has a missing or unknown type");
            // LCOV_EXCL_STOP
    }
}
