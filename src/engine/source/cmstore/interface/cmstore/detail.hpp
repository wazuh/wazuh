// SPDX-License-Identifier: AGPL-3.0-or-later
#ifndef _CMSTORE_ICMSTORE_DETAIL
#define _CMSTORE_ICMSTORE_DETAIL

#include <algorithm>
#include <cctype>
#include <functional>
#include <initializer_list>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <unordered_set>

#include <base/json.hpp>
#include <base/name.hpp>
#include <base/utils/generator.hpp>
#include <base/utils/stringUtils.hpp>

namespace
{
/**
 * @brief Check asset name validity according to its type.
 *
 * TODO: This function will be remove when support traceable for any name.
 * @param name Name to check
 * @param prefix Expected prefix for the asset type
 * @throw std::logic_error if the type is not supported for name validation
 */
inline void checkAssetName(const std::string& name, std::string_view prefix)
{
    const auto assetName = [&]() -> base::Name
    {
        try
        {
            return base::Name {name};
        }
        catch (const std::runtime_error& e)
        {
            throw std::runtime_error(fmt::format("Invalid {} name '{}': {}", prefix, name, e.what()));
        }
    }();

    if (assetName.parts().size() != 3)
    {
        throw std::runtime_error(
            fmt::format("Asset name '{}' must have exactly 3 parts '{}/<name>/<version>'", name, prefix));
    }

    if (assetName.parts()[0] != prefix)
    {
        throw std::runtime_error(fmt::format("Asset name '{}' must start with prefix '{}'", name, prefix));
    }
}

} // namespace

namespace cm::store::detail
{

/**
 * @brief Checks a list of resource identifiers.
 *
 * Every identifier must satisfy base::utils::generators::isValidResourceId() and the list must
 * not contain duplicates. Identifiers are opaque and compared byte by byte: no case folding or
 * any other normalization is applied, so two identifiers that only differ in case are distinct.
 *
 * @param uuids Identifiers to check
 * @param type Resource type used in the error messages (e.g. "Decoder")
 * @throw std::runtime_error if an identifier is not valid or appears more than once
 */
inline void findDuplicateOrInvalidUUID(const std::vector<std::string>& uuids, const std::string& type)
{
    std::unordered_set<std::string> seen;
    seen.reserve(uuids.size());

    for (const auto& uuid : uuids)
    {
        if (!base::utils::generators::isValidResourceId(uuid))
        {
            throw std::runtime_error(
                fmt::format("{} UUID is not a valid identifier: {}", type, base::utils::generators::RESOURCE_ID_RULES));
        }

        if (!seen.insert(uuid).second)
        {
            throw std::runtime_error("Duplicate " + type + " UUID: " + uuid);
        }
    }
}

/**
 * @brief Refuses the keys an asset, or one of its blocks, does not take.
 *
 * The adapters copy only the keys they know, so a key they do not know would be dropped without a word and
 * the asset stored would do less than the one that was written (a filter with a normalize stage, a
 * misspelt stage name). A value that is not an object is left to the caller's own checks.
 *
 * @param object Asset document or block to check
 * @param what How the error names it (e.g. "Filter document")
 * @param allowed Keys it takes
 * @param allowParse Whether it also takes a `parse|<field>` key
 * @throw std::runtime_error naming the first key that is not taken and the ones that are
 */
inline void refuseUnsupportedKeys(const json::Json& object,
                                  std::string_view what,
                                  std::initializer_list<std::string_view> allowed,
                                  bool allowParse = false)
{
    const auto members = object.getObject();
    if (!members.has_value())
    {
        return;
    }

    for (const auto& [key, value] : *members)
    {
        if (std::find(allowed.begin(), allowed.end(), std::string_view {key}) != allowed.end())
        {
            continue;
        }
        if (allowParse && key.find("parse|") == 0)
        {
            continue;
        }

        std::string supported;
        for (const auto& name : allowed)
        {
            supported += supported.empty() ? "" : ", ";
            supported += name;
        }
        if (allowParse)
        {
            supported += ", parse|<field>";
        }
        // The key is the caller's text: a long one is cut in the message
        throw std::runtime_error(fmt::format("{} has the unsupported key '{}' (supported: {})",
                                             what,
                                             base::utils::string::truncateForMessage(key),
                                             supported));
    }
}

/**
 * @param strictKeys Refuse the keys a decoder does not take, at the top level and in a normalize block.
 *        Content that comes from the indexer (a synchronized space, a forced import) passes false and has
 *        them dropped, as before.
 */
inline json::Json adaptDecoder(const json::Json& document, bool strictKeys = true)
{
    if (strictKeys)
    {
        refuseUnsupportedKeys(document,
                              "Decoder document",
                              {"name", "id", "enabled", "metadata", "parents", "definitions", "check", "normalize"},
                              /*allowParse:*/ true);
    }

    json::Json result;
    result.setObject();

    // Order: name, parent, definitions, parse|${XX}, normalize

    // 1. name (from /payload/document/name)
    // TODO: In the future this will be from /payload/document/metadata/title
    if (document.exists("/name"))
    {
        std::string name;
        if (document.getString(name, "/name") == json::RetGet::Success)
        {
            result.setString(name, "/name");
        }
        else
        {
            throw std::runtime_error("Decoder document /name is not a string");
        }

        checkAssetName(name, "decoder");
    }

    // parents
    if (document.exists("/parents"))
    {
        auto defsOpt = document.getJson("/parents");
        if (defsOpt.has_value())
        {
            result.set("/parents", *defsOpt);
        }
    }

    // 2. definitions
    if (auto defJsonOpt = document.getJson("/definitions"); defJsonOpt.has_value())
    {
        result.set("/definitions", *defJsonOpt);
    }

    // Copy /check
    if (document.exists("/check"))
    {
        auto checkOpt = document.getJson("/check");
        if (checkOpt.has_value())
        {
            result.set("/check", *checkOpt);
        }
    }

    // 3. parse|${XXX} (from /parse|\W+)
    {
        const auto fullDocOpt = document.getObject();
        if (!fullDocOpt.has_value())
        {
            throw std::runtime_error("Decoder document is not a valid JSON object");
        }

        size_t parseKeyCount = 0;
        std::string parseKey;

        for (const auto& [key, value] : *fullDocOpt)
        {
            if (key.find("parse|") == 0)
            {
                ++parseKeyCount;
                if (parseKeyCount == 1)
                {
                    parseKey = key;
                    result.set(fmt::format("/{}", key), value);
                }
            }
        }

        if (parseKeyCount > 1)
        {
            throw std::runtime_error(
                fmt::format("Decoder document contains multiple parse| keys ({}). Only one is allowed", parseKeyCount));
        }
    }

    // 4. normalize
    if (const auto normalizeOpt = document.getArray("/normalize"); normalizeOpt.has_value())
    {
        result.setArray("/normalize");
        const auto& normalizeArray = *normalizeOpt;
        for (const auto& element : normalizeArray)
        {
            if (element.isObject())
            {
                if (strictKeys)
                {
                    refuseUnsupportedKeys(element, "Decoder normalize block", {"check", "map"}, /*allowParse:*/ true);
                }

                json::Json orderedObj;
                orderedObj.setObject();

                // Order keys check, parse|.*, map
                if (element.exists("/check"))
                {
                    auto checkOpt = element.getJson("/check");
                    if (checkOpt.has_value())
                    {
                        orderedObj.set("/check", *checkOpt);
                    }
                }

                {
                    const auto fullElemOpt = element.getObject();
                    if (!fullElemOpt.has_value())
                    {
                        throw std::runtime_error("Decoder normalize array contains invalid element, not an object");
                    }
                    // Only one parse|XXX is allowed per block. A second one is refused, as it is at the
                    // top level of the decoder: keeping the first and dropping the rest would store a
                    // decoder that silently does less than the one that was written.
                    size_t blockParseKeyCount = 0;
                    for (const auto& [key, value] : *fullElemOpt)
                    {
                        if (key.find("parse|") == 0)
                        {
                            ++blockParseKeyCount;
                            if (blockParseKeyCount == 1)
                            {
                                orderedObj.set(fmt::format("/{}", key), value);
                            }
                        }
                    }

                    if (blockParseKeyCount > 1)
                    {
                        throw std::runtime_error(fmt::format(
                            "Decoder normalize block contains multiple parse| keys ({}). Only one is allowed",
                            blockParseKeyCount));
                    }
                }

                if (element.exists("/map"))
                {
                    auto mapOpt = element.getJson("/map");
                    if (mapOpt.has_value())
                    {
                        orderedObj.set("/map", *mapOpt);
                    }
                }

                result.appendJson(orderedObj, "/normalize");
            }
            else
            {
                throw std::runtime_error(
                    "Decoder normalize array contains invalid element type, expected string or object");
            }
        }
    }

    // 5. enabled
    auto enabledOpt = document.getBool("/enabled");
    if (!enabledOpt.has_value())
    {
        throw std::runtime_error("Decoder document /enabled is not a boolean or does not exist");
    }
    result.setBool(*enabledOpt, "/enabled");

    // 6. id
    if (document.exists("/id"))
    {
        std::string id;
        if (document.getString(id, "/id") != json::RetGet::Success)
        {
            throw std::runtime_error("Decoder document /id is not a string");
        }
        result.setString(id, "/id");
    }
    return result;
}

/**
 * @param strictKeys Refuse the keys a filter does not take. Content that comes from the indexer (a
 *        synchronized space, a forced import) passes false and has them dropped, as before.
 */
inline json::Json adaptFilter(const json::Json& document, bool strictKeys = true)
{
    if (strictKeys)
    {
        refuseUnsupportedKeys(document,
                              "Filter document",
                              {"name", "id", "enabled", "type", "metadata", "parents", "definitions", "check"});
    }

    json::Json result;
    result.setObject();

    // Order: name, check, type

    // 1. name (from /payload/document/name)
    // TODO: In the future this will be from /payload/document/metadata/title
    if (document.exists("/name"))
    {
        std::string name;
        if (document.getString(name, "/name") == json::RetGet::Success)
        {
            result.setString(name, "/name");
        }
        else
        {
            throw std::runtime_error("Filter document /name is not a string");
        }
        checkAssetName(name, "filter");
    }

    // 2. parents
    if (document.exists("/parents"))
    {
        auto defsOpt = document.getJson("/parents");
        if (defsOpt.has_value())
        {
            result.set("/parents", *defsOpt);
        }
    }

    // 3. definitions
    if (auto defJsonOpt = document.getJson("/definitions"); defJsonOpt.has_value())
    {
        result.set("/definitions", *defJsonOpt);
    }

    // 4. type
    std::string type;
    if (document.getString(type, "/type") != json::RetGet::Success)
    {
        throw std::runtime_error("Filter document /type is not a string or does not exist");
    }
    result.setString(type, "/type");

    // 5. Copy /check
    if (document.exists("/check"))
    {
        auto checkOpt = document.getJson("/check");
        if (checkOpt.has_value())
        {
            result.set("/check", *checkOpt);
        }
    }

    // 6. enabled
    auto enabledOpt = document.getBool("/enabled");
    if (!enabledOpt.has_value())
    {
        throw std::runtime_error("Filter document /enabled is not a boolean or does not exist");
    }
    result.setBool(*enabledOpt, "/enabled");

    // 7. id
    if (document.exists("/id"))
    {
        std::string id;
        if (document.getString(id, "/id") != json::RetGet::Success)
        {
            throw std::runtime_error("Filter document /id is not a string");
        }
        result.setString(id, "/id");
    }
    return result;
}

/**
 * @param strictKeys Refuse the keys an output stored through the content API does not take. An output file
 *        is built from the file as written, so the builder judges its keys and it passes false, as a forced
 *        import does.
 */
inline json::Json adaptOutput(const json::Json& document, bool strictKeys = true)
{
    if (strictKeys)
    {
        refuseUnsupportedKeys(
            document, "Output document", {"name", "id", "enabled", "metadata", "parents", "definitions", "outputs"});
    }

    json::Json result;
    result.setObject();

    // Order: name, outputs (with first_of, check, then)

    // 1. name (from /name)
    if (document.exists("/name"))
    {
        std::string name;
        if (document.getString(name, "/name") == json::RetGet::Success)
        {
            result.setString(name, "/name");
        }
        else
        {
            throw std::runtime_error("Output document /name is not a string");
        }
        checkAssetName(name, "output");
    }

    // 2. parents
    if (document.exists("/parents"))
    {
        auto defsOpt = document.getJson("/parents");
        if (defsOpt.has_value())
        {
            result.set("/parents", *defsOpt);
        }
    }

    // 3. definitions
    if (auto defJsonOpt = document.getJson("/definitions"); defJsonOpt.has_value())
    {
        result.set("/definitions", *defJsonOpt);
    }

    // 4. outputs array (contains the first_of logic with check and then blocks)
    if (const auto outputsArrayOpt = document.getArray("/outputs"); outputsArrayOpt.has_value())
    {
        result.setArray("/outputs");
        const auto& outputsArray = *outputsArrayOpt;

        for (const auto& outputElement : outputsArray)
        {
            if (outputElement.isObject())
            {
                // Check if it has first_of array
                if (outputElement.exists("/first_of"))
                {
                    // Only the first_of of such an element is stored
                    if (strictKeys)
                    {
                        refuseUnsupportedKeys(outputElement, "Output first_of element", {"first_of"});
                    }
                    const auto firstOfArrayOpt = outputElement.getArray("/first_of");
                    if (firstOfArrayOpt.has_value())
                    {
                        json::Json orderedOutput;
                        orderedOutput.setObject();
                        orderedOutput.setArray("/first_of");
                        const auto& firstOfArray = *firstOfArrayOpt;

                        for (const auto& firstOfElement : firstOfArray)
                        {
                            if (firstOfElement.isObject())
                            {
                                if (strictKeys)
                                {
                                    refuseUnsupportedKeys(firstOfElement, "Output first_of branch", {"check", "then"});
                                }
                                json::Json orderedFirstOf;
                                orderedFirstOf.setObject();

                                // Order: check, then
                                if (firstOfElement.exists("/check"))
                                {
                                    auto checkOpt = firstOfElement.getJson("/check");
                                    if (checkOpt.has_value())
                                    {
                                        orderedFirstOf.set("/check", *checkOpt);
                                    }
                                }

                                if (firstOfElement.exists("/then"))
                                {
                                    auto thenOpt = firstOfElement.getJson("/then");
                                    if (thenOpt.has_value())
                                    {
                                        orderedFirstOf.set("/then", *thenOpt);
                                    }
                                }

                                orderedOutput.appendJson(orderedFirstOf, "/first_of");
                            }
                            else
                            {
                                throw std::runtime_error(
                                    "Output first_of array contains invalid element type, expected object");
                            }
                        }

                        result.appendJson(orderedOutput, "/outputs");
                    }
                }
                else
                {
                    // If no first_of, copy the element as-is
                    result.appendJson(outputElement, "/outputs");
                }
            }
            else
            {
                throw std::runtime_error("Output outputs array contains invalid element type, expected object");
            }
        }
    }

    // 5. enabled
    auto enabledOpt = document.getBool("/enabled");
    if (!enabledOpt.has_value())
    {
        throw std::runtime_error("Output document /enabled is not a boolean or does not exist");
    }
    result.setBool(*enabledOpt, "/enabled");

    // 6. id (optional)
    if (document.exists("/id"))
    {
        std::string id;
        if (document.getString(id, "/id") != json::RetGet::Success)
        {
            throw std::runtime_error("Output document /id is not a string");
        }
        result.setString(id, "/id");
    }

    return result;
}

} // namespace cm::store::detail

#endif // _CMSTORE_ICMSTORE_DETAIL
