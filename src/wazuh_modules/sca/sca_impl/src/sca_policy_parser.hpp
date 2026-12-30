#pragma once

#include <isca_policy.hpp>
#include <json.hpp>

#include <filesystem>
#include <functional>
#include <memory>
#include <string>
#include <unordered_map>
#include <unordered_set>

/// @brief Compares two strings based on their length and then alphabetical order.
struct StringLengthGreater
{
    bool operator()(const std::string& a, const std::string& b) const
    {
        return a.length() > b.length() || (a.length() == b.length() && a < b);
    }
};

/// @brief A map for storing variables extracted from the YAML file, utilized for variable substitution during policy
/// parsing.
/// The map keys are the variable names, while the values are the corresponding substitutions. The map uses custom
/// comparator that prioritizes longer strings and, if equal in length, sorts the strings alphabetically.
using PolicyVariables = std::map<std::string, std::string, StringLengthGreater>;

/// @brief Function type for YAML to JSON conversion.
using YamlToJsonFunc = std::function<nlohmann::json(const std::string&)>;

class IRuleEvaluator;

/// Errors of the rules that could not be parsed, by policy file, as of the last time each file was loaded.
using RuleErrorsByFile = std::unordered_map<std::string, std::unordered_set<std::string>>;

/// @brief Parses and processes SCA policy files defined in YAML format.
///
/// This class is responsible for reading an SCA policy YAML file,
/// resolving variables, and converting it into an internal `SCAPolicy`
/// representation. It also extracts and transforms policy and check
/// data into JSON for further use.
class PolicyParser
{
    public:
        /// @brief Constructs a PolicyParser and loads the YAML file.
        /// @param filename Path to the YAML policy file.
        /// @param commandsTimeout Timeout for command execution.
        /// @param commandsEnabled Flag indicating whether commands are enabled.
        /// @param yamlToJsonFunc Function to convert YAML files to JSON strings.
        /// @param knownRuleErrors Rule errors already logged by an earlier load of this file.
        explicit PolicyParser(const std::filesystem::path& filename, const int commandsTimeout, const bool commandsEnabled, YamlToJsonFunc yamlToJsonFunc,
                              std::unordered_set<std::string> knownRuleErrors = {});

        /// @brief Parses the loaded policy file and extracts a SCAPolicy object.
        ///
        /// The method also populates the given JSON object with detailed
        /// information on policies and checks for reporting usage.
        ///
        /// @param policiesAndChecks JSON object to be filled with extracted data.
        /// @return A populated SCAPolicy object.
        std::unique_ptr<ISCAPolicy> ParsePolicy(nlohmann::json& policiesAndChecks);

        /// @brief Whether the last ParsePolicy call returned null because the policy id was already loaded.
        bool SkippedAsDuplicate() const
        {
            return m_skippedAsDuplicate;
        }

        /// @brief Errors of the rules that ParsePolicy() could not parse, the already known ones included.
        const std::unordered_set<std::string>& RuleErrors() const
        {
            return m_ruleErrors;
        }

    private:
        /// @brief Builds the evaluator of a rule. A rule that cannot be evaluated is logged as an error, or as a
        /// debug message if it is one of the known errors.
        std::unique_ptr<IRuleEvaluator> BuildRule(const nlohmann::json& rule, std::string& ruleText, const std::string& owner);

        /// @brief Rule errors already logged by an earlier load of this file.
        std::unordered_set<std::string> m_knownRuleErrors;

        /// @brief Rule errors found by this load.
        std::unordered_set<std::string> m_ruleErrors;

        /// @brief Replaces variables in the JSON document with their values.
        /// @param jsonNode The JSON object to process.
        void ReplaceVariablesInJson(nlohmann::json& jsonNode);

        /// @brief Document loaded and converted from the YAML file.
        nlohmann::json m_jsonDocument;

        /// @brief Path to the original YAML file.
        std::filesystem::path m_filename;

        /// @brief Timeout for commands execution
        int m_commandsTimeout;

        /// @brief Flag indicating whether remote is enabled
        bool m_commandsEnabled;

        /// @brief Set when the policy file was skipped for repeating an already loaded policy id.
        bool m_skippedAsDuplicate = false;

        /// @brief Map of variables found in the YAML file, used for substitution.
        PolicyVariables m_variablesMap;

        /// @brief Function to convert YAML files to JSON strings.
        YamlToJsonFunc m_yamlToJsonFunc;
};
