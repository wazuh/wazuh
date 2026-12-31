#include <sca_policy_parser.hpp>

#include <sca_policy.hpp>
#include <sca_policy_check.hpp>
#include <sca_utils.hpp>

#include <cstdint>
#include <fstream>
#include <iostream>
#include <memory>
#include <json.hpp>
#include <sstream>
#include <unordered_map>
#include <unordered_set>

#include "logging_helper.hpp"

namespace
{
    /// Builds the evaluator of one rule of a check or of the policy requirements, and the rule's text as it is
    /// stored. A rule that cannot be evaluated is kept, as a rule that is never resolved: leaving it out would
    /// evaluate its condition over the other rules only, and could pass a check that was never fully evaluated.
    std::unique_ptr<IRuleEvaluator> BuildRuleEvaluator(const nlohmann::json& rule,
                                                       std::string& ruleText,
                                                       const int commandsTimeout,
                                                       const bool commandsEnabled,
                                                       const std::string& owner,
                                                       const std::filesystem::path& filename)
    {
        std::unique_ptr<IRuleEvaluator> evaluator;

        if (rule.is_string())
        {
            ruleText = rule.get<std::string>();
            evaluator = RuleEvaluatorFactory::CreateEvaluator(ruleText, commandsTimeout, commandsEnabled);
        }
        else
        {
            ruleText = rule.dump();
            PolicyEvaluationContext ctx;
            ctx.rule = ruleText;
            ctx.source = ruleText;
            evaluator = std::make_unique<UnresolvableRuleEvaluator>(std::move(ctx), "Rule " + ruleText + " is not a string");
        }

        if (dynamic_cast<const UnresolvableRuleEvaluator*>(evaluator.get()) != nullptr)
        {
            LoggingHelper::getInstance().log(LOG_ERROR,
                                             "Failed to parse rule of " + owner + " in policy file '" + filename.string() +
                                             "': " + evaluator->GetUnresolvedReason() +
                                             ". It is kept, and reported as not evaluable.");
        }

        return evaluator;
    }

    void ValidateConditionString(const std::string& value)
    {
        if (!(value == "any" || value == "none" || value == "all"))
        {
            throw std::invalid_argument("Invalid condition: " + value);
        }
    }

    const std::unordered_set<std::string> ALLOWED_COMPLIANCE_KEYS =
    {
        "cmmc", "fedramp", "gdpr", "hipaa", "iso_27001",
        "nis2", "nist_800_171", "nist_800_53", "pci_dss", "tsc"
    };

    void ValidateComplianceKeys(nlohmann::json& checkJson, const std::string& checkId)
    {
        if (!checkJson.contains("compliance"))
        {
            return;
        }

        if (checkJson["compliance"].is_object())
        {
            std::vector<std::string> keysToRemove;

            for (const auto& [key, val] : checkJson["compliance"].items())
            {
                if (ALLOWED_COMPLIANCE_KEYS.find(key) == ALLOWED_COMPLIANCE_KEYS.end())
                {
                    LoggingHelper::getInstance().log(
                        LOG_WARNING,
                        "Invalid compliance key '" + key + "' in check " + checkId + ", ignoring");
                    keysToRemove.push_back(key);
                }
            }

            for (const auto& key : keysToRemove)
            {
                checkJson["compliance"].erase(key);
            }
        }
        else if (!checkJson["compliance"].is_null())
        {
            LoggingHelper::getInstance().log(
                LOG_WARNING,
                "Unexpected compliance format in check " + checkId + ", ignoring");
            checkJson.erase("compliance");
        }
    }
} // namespace

PolicyParser::PolicyParser(const std::filesystem::path& filename, const int commandsTimeout, const bool commandsEnabled, YamlToJsonFunc yamlToJsonFunc)
    : m_filename(filename)
    , m_commandsTimeout(commandsTimeout)
    , m_commandsEnabled(commandsEnabled)
    , m_yamlToJsonFunc(std::move(yamlToJsonFunc))
{
    try
    {
        m_jsonDocument = m_yamlToJsonFunc(filename.string());

        // Process variables if they exist
        if (m_jsonDocument.contains("variables") && m_jsonDocument["variables"].is_object())
        {
            for (const auto& [key, val] : m_jsonDocument["variables"].items())
            {
                if (key.empty())
                {
                    LoggingHelper::getInstance().log(
                        LOG_WARNING,
                        "Ignoring a variable with an empty name (policy file '" + m_filename.string() + "').");
                    continue;
                }

                if (val.is_string())
                {
                    m_variablesMap[key] = val.get<std::string>();
                }
            }

            ReplaceVariablesInJson(m_jsonDocument);
        }
    }
    catch (const std::exception& e)
    {
        LoggingHelper::getInstance().log(LOG_ERROR, std::string("Error parsing YAML file: ") + e.what());
        m_jsonDocument = nlohmann::json{};
    }
}

std::unique_ptr<ISCAPolicy> PolicyParser::ParsePolicy(nlohmann::json& policiesAndChecks)
{
    std::vector<Check> checks;
    Check requirements;

    std::string policyId;

    if (m_jsonDocument.contains("policy") && m_jsonDocument["policy"].is_object())
    {
        try
        {
            const auto& policyNode = m_jsonDocument["policy"];

            // Policies are stored by id. A policy without one cannot be stored, and would stop the synchronization of
            // the policies loaded after it. An id that is not a string would be stored as an empty one, shared by every
            // policy with such an id.
            if (const auto idNode = policyNode.find("id"); idNode != policyNode.end() && idNode->is_string())
            {
                policyId = idNode->get<std::string>();
            }

            if (policyId.empty())
            {
                LoggingHelper::getInstance().log(LOG_ERROR,
                                                 "Policy file '" + m_filename.string() +
                                                 "' does not contain a valid policy id: it must be a non-empty string, "
                                                 "and a number must be quoted");
                return nullptr;
            }

            LoggingHelper::getInstance().log(LOG_DEBUG, "Policy parsed.");
        }
        catch (const std::exception& e)
        {
            LoggingHelper::getInstance().log(LOG_ERROR, std::string("Failed to parse policy: ") + e.what());
        }
    }
    else
    {
        LoggingHelper::getInstance().log(LOG_ERROR, "Policy file does not contain policy");
        return nullptr;
    }

    // Policies and checks are keyed by id alone; the first policy file loaded keeps a repeated id.
    if (const auto loadedPolicies = policiesAndChecks.find("policies");
            !policyId.empty() && loadedPolicies != policiesAndChecks.end() && loadedPolicies->is_array())
    {
        for (const auto& loadedPolicy : *loadedPolicies)
        {
            if (loadedPolicy.contains("id") && loadedPolicy["id"].is_string() && loadedPolicy["id"] == policyId)
            {
                LoggingHelper::getInstance().log(LOG_WARNING,
                                                 "Duplicate policy id '" + policyId +
                                                 "': already used by another policy file. Skipping policy file '" +
                                                 m_filename.string() + "'.");
                m_skippedAsDuplicate = true;
                return nullptr;
            }
        }
    }

    // Check id -> id of the policy that defines it, for the checks of the policies loaded before this one
    std::unordered_map<std::string, std::string> loadedCheckIds;

    if (const auto loadedChecks = policiesAndChecks.find("checks");
            loadedChecks != policiesAndChecks.end() && loadedChecks->is_array())
    {
        for (const auto& loadedCheck : *loadedChecks)
        {
            if (loadedCheck.contains("id") && loadedCheck["id"].is_string())
            {
                const auto loadedPolicyId = loadedCheck.contains("policy_id") && loadedCheck["policy_id"].is_string()
                                            ? loadedCheck["policy_id"].get<std::string>()
                                            : std::string {};
                loadedCheckIds.emplace(loadedCheck["id"].get<std::string>(), loadedPolicyId);
            }
        }
    }

    if (m_jsonDocument.contains("requirements") && m_jsonDocument["requirements"].is_object())
    {
        try
        {
            const auto& requirementsNode = m_jsonDocument["requirements"];

            if (requirementsNode.contains("condition") && requirementsNode["condition"].is_string())
            {
                requirements.condition = requirementsNode["condition"].get<std::string>();
                ValidateConditionString(requirements.condition);
            }
            else if (requirementsNode.contains("rules") && requirementsNode["rules"].is_array() &&
                     !requirementsNode["rules"].empty())
            {
                // Requirements rules cannot be evaluated without a condition, so the policy is rejected here
                // instead of failing when the scan reaches it.
                throw std::invalid_argument("Missing or invalid condition");
            }

            nlohmann::json requirementsOutput;

            if (requirementsNode.contains("rules") && requirementsNode["rules"].is_array())
            {
                for (const auto& rule : requirementsNode["rules"])
                {
                    std::string ruleText;
                    requirements.rules.push_back(BuildRuleEvaluator(
                                                     rule, ruleText, m_commandsTimeout, m_commandsEnabled, "the requirements", m_filename));
                    requirementsOutput["rules"].push_back(ruleText);
                }
            }

            LoggingHelper::getInstance().log(LOG_DEBUG, "Requirements parsed.");

            if (!requirements.rules.empty() || !requirements.condition.empty())
            {
                // Support both 'name' (preferred) and 'title' (legacy) for backward compatibility
                if (requirementsNode.contains("name") && requirementsNode["name"].is_string())
                {
                    requirementsOutput["name"] = requirementsNode["name"];
                }
                else if (requirementsNode.contains("title") && requirementsNode["title"].is_string())
                {
                    requirementsOutput["name"] = requirementsNode["title"];
                }

                if (!requirements.condition.empty())
                {
                    requirementsOutput["condition"] = requirements.condition;
                }

                policiesAndChecks["requirements"] = requirementsOutput;
            }
        }
        catch (const std::exception& e)
        {
            LoggingHelper::getInstance().log(LOG_ERROR,
                                             "Failed to parse the requirements of policy file '" + m_filename.string() +
                                             "'. Error: " + e.what());
            return nullptr;
        }
    }

    if (m_jsonDocument.contains("checks") && m_jsonDocument["checks"].is_array())
    {
        for (const auto& checkNode : m_jsonDocument["checks"])
        {
            std::string checkLabel = "without a valid id";

            try
            {
                Check check;
                std::string checkId;

                // The scan reports every result under the check id and evaluates the check with its condition, so a
                // check missing either one is skipped here rather than reaching the scan. A numeric id must be an
                // integer: a fractional one would be truncated onto another check's id.
                const auto idNode = checkNode.find("id");

                if (idNode != checkNode.end() && idNode->is_string())
                {
                    checkId = idNode->get<std::string>();
                }
                else if (idNode != checkNode.end() && idNode->is_number_unsigned())
                {
                    checkId = std::to_string(idNode->get<std::uint64_t>());
                }
                else if (idNode != checkNode.end() && idNode->is_number_integer())
                {
                    checkId = std::to_string(idNode->get<std::int64_t>());
                }
                else
                {
                    throw std::invalid_argument("Missing or invalid id");
                }

                check.id = checkId;
                checkLabel = "'" + checkId + "'";

                // A repeated check id would share the first check's state, so it is skipped.
                if (const auto loadedCheck = loadedCheckIds.find(checkId); loadedCheck != loadedCheckIds.end())
                {
                    LoggingHelper::getInstance().log(LOG_WARNING,
                                                     "Duplicate check id '" + checkId + "': already used by policy '" +
                                                     loadedCheck->second + "'. Skipping it in policy '" + policyId +
                                                     "' (policy file '" + m_filename.string() + "').");
                    continue;
                }

                if (checkNode.contains("condition") && checkNode["condition"].is_string())
                {
                    check.condition = checkNode["condition"].get<std::string>();
                    ValidateConditionString(check.condition);
                }
                else
                {
                    throw std::invalid_argument("Missing or invalid condition");
                }

                // Copy of the check node for output; its rules are rebuilt as stored, every rule included
                nlohmann::json checkOutput = checkNode;
                checkOutput["rules"] = nlohmann::json::array();

                // Ensure the output JSON always has a string ID
                checkOutput["id"] = checkId;

                if (checkNode.contains("rules") && checkNode["rules"].is_array())
                {
                    for (const auto& rule : checkNode["rules"])
                    {
                        std::string ruleText;
                        check.rules.push_back(BuildRuleEvaluator(
                                                  rule, ruleText, m_commandsTimeout, m_commandsEnabled, "check '" + checkId + "'", m_filename));
                        checkOutput["rules"].push_back(ruleText);
                    }
                }

                LoggingHelper::getInstance().log(LOG_DEBUG, "Check " + checkId + " parsed.");

                ValidateComplianceKeys(checkOutput, checkId);

                checks.push_back(std::move(check));
                loadedCheckIds.emplace(checkId, policyId);
                checkOutput["policy_id"] = policyId;
                policiesAndChecks["checks"].push_back(checkOutput);
            }
            catch (const std::exception& e)
            {
                LoggingHelper::getInstance().log(LOG_ERROR,
                                                 "Failed to parse check " + checkLabel + " of policy file '" +
                                                 m_filename.string() + "'. Skipping it. Error: " + e.what());
                continue;
            }
        }
    }
    else
    {
        LoggingHelper::getInstance().log(LOG_ERROR, "Policy file does not contain checks");
        return nullptr;
    }

    // Recorded only for a policy that is returned: a rejected one is not scanned, so it must not be stored either.
    policiesAndChecks["policies"].push_back(m_jsonDocument["policy"]);

    return std::make_unique<SCAPolicy>(policyId, std::move(requirements), std::move(checks));
}

// NOLINTNEXTLINE(misc-no-recursion)
void PolicyParser::ReplaceVariablesInJson(nlohmann::json& jsonNode)
{
    if (jsonNode.is_string())
    {
        std::string value = jsonNode.get<std::string>();

        for (const auto& pair : m_variablesMap)
        {
            // An empty name matches at every position, so the loop below would never end.
            if (pair.first.empty())
            {
                continue;
            }

            size_t pos = 0;

            while ((pos = value.find(pair.first, pos)) != std::string::npos)
            {
                value.replace(pos, pair.first.length(), pair.second);
                pos += pair.second.length();
            }
        }

        jsonNode = value;
    }
    else if (jsonNode.is_object())
    {
        for (auto& [key, node] : jsonNode.items())
        {
            ReplaceVariablesInJson(node);
        }
    }
    else if (jsonNode.is_array())
    {
        for (auto& item : jsonNode)
        {
            ReplaceVariablesInJson(item);
        }
    }
}
