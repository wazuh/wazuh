// SPDX-License-Identifier: AGPL-3.0-or-later
#ifndef _JSON_H
#define _JSON_H

#include <algorithm>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <functional>
#include <iostream>
#include <memory>
#include <new>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <type_traits>
#include <unordered_map>
#include <vector>

#include <fmt/format.h>
#include <rapidjson/document.h>
#include <rapidjson/error/en.h>
#include <rapidjson/pointer.h>
#include <rapidjson/prettywriter.h>
#include <rapidjson/stringbuffer.h>
#include <rapidjson/writer.h>

#include <base/error.hpp>

namespace json
{

/**
 * @brief Base allocator of every engine JSON document: rapidjson's CrtAllocator, but an allocation failure throws
 * std::bad_alloc instead of returning a null block that rapidjson would write through.
 */
struct BaseAllocator : rapidjson::CrtAllocator
{
    /**
     * @brief Test hook: when non-zero, the n-th allocation of the calling thread fails with std::bad_alloc
     * (1 = the next one) and the counter goes back to zero. Only tests set it.
     */
    static inline thread_local std::size_t failAt = 0;

    void* Malloc(size_t size)
    {
        if (size != 0 && injectedFailure())
        {
            throw std::bad_alloc();
        }
        void* block = rapidjson::CrtAllocator::Malloc(size);
        if (block == nullptr && size != 0)
        {
            throw std::bad_alloc();
        }
        return block;
    }

    void* Realloc(void* originalPtr, size_t originalSize, size_t newSize)
    {
        if (newSize != 0 && injectedFailure())
        {
            throw std::bad_alloc();
        }
        void* block = rapidjson::CrtAllocator::Realloc(originalPtr, originalSize, newSize);
        if (block == nullptr && newSize != 0)
        {
            throw std::bad_alloc();
        }
        return block;
    }

private:
    static bool injectedFailure() noexcept { return failAt != 0 && --failAt == 0; }
};

/**
 * @brief The base allocator every pool and pointer is built with. It is stateless, so one instance serves all threads;
 * passing it saves the base allocator rapidjson otherwise heap-allocates per document and per pointer, and the leak
 * of that object when the constructor that created it throws.
 */
inline BaseAllocator& baseAllocator() noexcept
{
    static BaseAllocator allocator;
    return allocator;
}

/// Pool allocator of the engine documents: rapidjson's pool on the shared base allocator.
class Allocator : public rapidjson::MemoryPoolAllocator<BaseAllocator>
{
public:
    explicit Allocator(size_t chunkSize = RAPIDJSON_ALLOCATOR_DEFAULT_CHUNK_CAPACITY)
        : MemoryPoolAllocator(chunkSize, &baseAllocator())
    {
    }

    Allocator(void* buffer, size_t size, size_t chunkSize = RAPIDJSON_ALLOCATOR_DEFAULT_CHUNK_CAPACITY)
        : MemoryPoolAllocator(buffer, size, chunkSize, &baseAllocator())
    {
    }
};

using Document = rapidjson::GenericDocument<rapidjson::UTF8<>, Allocator, BaseAllocator>;
using Value = rapidjson::GenericValue<rapidjson::UTF8<>, Allocator>;
using Pointer = rapidjson::GenericPointer<Value, BaseAllocator>; ///< Token storage on the throwing allocator too.

/// Builds a pointer from a path: the tokens live on the throwing allocator, an allocation failure throws
/// std::bad_alloc.
inline Pointer makePointer(std::string_view path)
{
    return Pointer(path.data(), path.size(), &baseAllocator());
}
using Reader = rapidjson::GenericReader<rapidjson::UTF8<>, rapidjson::UTF8<>, BaseAllocator>;
using StringBuffer = rapidjson::GenericStringBuffer<rapidjson::UTF8<>, BaseAllocator>;

} // namespace json

namespace rapidjson
{
/// rapidjson specialises PutN() (indentation of PrettyWriter) with memset only for its default StringBuffer
inline void PutN(json::StringBuffer& stream, char c, size_t n)
{
    std::memset(stream.Push(n), c, n * sizeof(c));
}
} // namespace rapidjson

namespace json
{

class PointerPath
{
private:
    json::Pointer m_pointer; ///< RapidJSON pointer object, used for JSON access. Initialized from m_path.

public:
    /**
     * @brief Construct a new PointerPath object from a JSON pointer path string.
     * @param path The JSON pointer path string (e.g. "/a/b/c"). Must be a valid JSON pointer according to RFC 6901.
     * @throws std::runtime_error If the provided path is not a valid JSON pointer.
     */
    PointerPath(std::string_view path)
        : m_pointer(path.data(), path.size(), &json::baseAllocator())
    {
        if (!m_pointer.IsValid())
        {
            throw std::runtime_error(fmt::format("Invalid pointer path '{}'", std::string(path)));
        }
    }

    // Enable direct implicit conversion from const char* and std::string
    // (avoids the two-step implicit conversion: const char* -> string_view -> PointerPath)
    PointerPath(const char* path)
        : PointerPath(std::string_view(path))
    {
    }
    PointerPath(const std::string& path)
        : PointerPath(std::string_view(path))
    {
    }

    // Copies allocate the tokens and may throw std::bad_alloc; the assignment copies first and swaps, so a failure
    // leaves both objects as they were (rapidjson's own assignment frees the old tokens before allocating the new
    // ones). Moves swap: json::Pointer has no move constructor, and a defaulted move would copy and could throw.
    PointerPath(const PointerPath& other)
        : m_pointer(other.m_pointer, &json::baseAllocator())
    {
    }
    PointerPath& operator=(const PointerPath& other)
    {
        PointerPath copy(other);
        m_pointer.Swap(copy.m_pointer);
        return *this;
    }
    PointerPath(PointerPath&& other) noexcept { m_pointer.Swap(other.m_pointer); }
    PointerPath& operator=(PointerPath&& other) noexcept
    {
        m_pointer.Swap(other.m_pointer);
        return *this;
    }

    // Implicit conversion to json::Pointer
    operator const json::Pointer&() const { return m_pointer; }
    // Explicit getter for the json::Pointer, if needed.
    const json::Pointer& getPointer() const { return m_pointer; }
};

inline const PointerPath ROOT_PP {""}; ///< Constant PointerPath representing the root of the JSON document.

/**
 * @brief Return type for get methods that output via reference parameter.
 */
enum class RetGet
{
    Success = 0, ///< The value was successfully retrieved and assigned to the output parameter.
    NotFound,    ///< The specified path was not found in the JSON document.
    WrongType    ///< The specified path was found but the value is not of the expected type.
};

constexpr bool RECURSIVE {true};
constexpr bool NOT_RECURSIVE {false};

class PathWriter;

/**
 * @brief JSON document wrapper around RapidJSON.
 *
 * Provides a high-level, type-safe API for creating, querying and manipulating
 * JSON documents.  Internally uses a `json::Document` for storage.
 * Paths are expressed as JSON Pointer strings (e.g. "/a/b/0").
 */
class Json
{
    friend class PathWriter;

public:
    enum class Type
    {
        Null,
        Object,
        Array,
        String,
        Number,
        Boolean,
        Unknown
    };

    /**
     * @brief Stream insertion operator for Json::Type.
     *
     * @param os Output stream.
     * @param type The Json type to print.
     * @return std::ostream& The output stream.
     */
    friend std::ostream& operator<<(std::ostream& os, Type type)
    {
        switch (type)
        {
            case Type::Null: os << "null"; break;
            case Type::Object: os << "object"; break;
            case Type::Array: os << "array"; break;
            case Type::String: os << "string"; break;
            case Type::Number: os << "number"; break;
            case Type::Boolean: os << "boolean"; break;
        }

        return os;
    }

    /**
     * @brief Convert a Json::Type to its string representation.
     *
     * @param type The Json type.
     * @return constexpr const char* String name of the type.
     */
    static constexpr auto typeToStr(Type type)
    {
        switch (type)
        {
            case Type::Null: return "null";
            case Type::Object: return "object";
            case Type::Array: return "array";
            case Type::String: return "string";
            case Type::Number: return "number";
            case Type::Boolean: return "boolean";
            default: return "unknown";
        }
    }

    /**
     * @brief Convert a string to a Json::Type.
     *
     * @param str The type name string (e.g. "null", "object", "array", "string", "number", "boolean").
     * @return constexpr Type The corresponding Json type.
     * @throws std::runtime_error If the string does not match any known type.
     */
    static constexpr Type strToType(const char* str)
    {
        if (strcmp(str, "null") == 0)
        {
            return Type::Null;
        }
        else if (strcmp(str, "object") == 0)
        {
            return Type::Object;
        }
        else if (strcmp(str, "array") == 0)
        {
            return Type::Array;
        }
        else if (strcmp(str, "string") == 0)
        {
            return Type::String;
        }
        else if (strcmp(str, "number") == 0)
        {
            return Type::Number;
        }
        else if (strcmp(str, "boolean") == 0)
        {
            return Type::Boolean;
        }
        else
        {
            throw std::runtime_error("Unknown type");
        }
    }

private:
    // Declaration order is CRITICAL: members are destroyed in reverse order, so the
    // document (which references the allocator) goes first, then the allocator, then
    // the buffer the allocator lives in. Both pointers are null for standard documents.
    std::unique_ptr<uint8_t[]> m_compactBuffer; ///< Initial memory block of a compact document (null otherwise).
    std::unique_ptr<json::Allocator>
        m_ownAllocator; ///< Heap-stable small-chunk allocator of a compact document (null otherwise).
    json::Document m_document;

    /// Tag to select the compact-document constructor.
    struct CompactTag
    {
    };

    /**
     * @brief Construct an empty compact Json document.
     *
     * Allocates an initial block of max(COMPACT_INITIAL_CAPACITY, capacityHint rounded up
     * to COMPACT_CHUNK_CAPACITY) bytes and binds the document to a small-chunk allocator
     * living in it, so further growth happens in COMPACT_CHUNK_CAPACITY steps instead of
     * the rapidjson default (64 KB chunks).
     *
     * @param capacityHint Estimated bytes needed by the document (0 = minimum block).
     */
    Json(CompactTag, size_t capacityHint);

    /// Tag to select the exact-size document constructor.
    struct ExactTag
    {
    };

    /**
     * @brief Construct an empty document whose pool holds exactly @p poolBytes.
     *
     * Allocates one block of the allocator bookkeeping header plus @p poolBytes bytes and binds
     * the document to a small-chunk allocator living in it. Unlike Json(CompactTag, size_t) it
     * never rounds up to COMPACT_INITIAL_CAPACITY; if the document later outgrows the block,
     * the pool grows in COMPACT_CHUNK_CAPACITY steps.
     *
     * @param poolBytes Bytes the document will allocate from its pool (0 = header only).
     */
    Json(ExactTag, size_t poolBytes);

    /**
     * @brief Construct a new Json object from a json::Value.
     * Deep-copies the value into a pool sized exactly to it (const strings are copied too), so
     * the new document is independent of the source and reserves no more than it uses.
     *
     * @param value The json::Value to copy.
     */
    explicit Json(const json::Value& value);

    /**
     * @brief Construct a new Json object form a rapidjason::GenericObject.
     * Copies the object.
     *
     * @param object The rapidjson::GenericObject to copy.
     */
    Json(const rapidjson::GenericObject<true, json::Value>& object);

    /**
     * @brief Get Json type from internal rapidjson type.
     *
     * @param t rapidjson::Type to convert.
     * @return constexpr Type The converted type.
     *
     * @throw std::runtime_error if the type is not supported.
     */
    constexpr static Type rapidTypeToJsonType(rapidjson::Type t)
    {
        switch (t)
        {
            case rapidjson::kNullType: return Type::Null;
            case rapidjson::kObjectType: return Type::Object;
            case rapidjson::kArrayType: return Type::Array;
            case rapidjson::kStringType: return Type::String;
            case rapidjson::kNumberType: return Type::Number;
            case rapidjson::kFalseType:
            case rapidjson::kTrueType: return Type::Boolean;
            default: throw std::runtime_error("Unknown rapidjson::Type");
        }
    }

    /**
     * @brief Merge a RapidJSON value into this document at the given path.
     *
     * @param isRecursive If true, merge recursively into nested objects.
     * @param source The RapidJSON value to merge.
     * @param path JSON pointer path to the target node.
     */
    void merge(const bool isRecursive, const json::Value& source, std::string_view path);

public:
    /**
     * @brief Construct a new Json empty json object.
     *
     */
    Json();
    // ---------------------------------------------------------------------------------------------
    // Bounded parsing.
    //
    // A document built from text goes through parseBounded() — the text constructors below,
    // Json::compact() and the helper-argument literal parser of the builder — so a JSON text nested
    // deeper than MAX_DEPTH never becomes a DOM and the recursions that walk a DOM afterwards
    // (copy on Pointer::Set, Writer::Accept, merge, ...) are bounded by construction.
    // ---------------------------------------------------------------------------------------------

    /**
     * @brief Maximum nesting depth (open objects + arrays at any point) of a document built from text.
     *
     * Depth 1 is the root container: a text with MAX_DEPTH nested containers parses, one with
     * MAX_DEPTH + 1 is a parse error. It is the single engine-wide nesting limit: parsers that build
     * structure from untrusted text without rapidjson (the containers built from an XML document, paths
     * from event keys) use it too.
     */
    static constexpr std::size_t MAX_DEPTH = 256;

    /**
     * merge() between objects scans the destination for each member of the source. Once the scans of one merge have
     * visited more than MERGE_INDEX_SCAN_FACTOR times the number of members of the destination, the rest of its
     * lookups go through a local index of the destination members instead. Building the index costs a small fraction
     * of the scanning already done by then, so a merge is never noticeably slower than plain scanning and the cost of
     * merging wide objects grows almost linearly. It is public so that tests and benchmarks size their inputs from
     * it; it is not configuration.
     */
    static constexpr std::size_t MERGE_INDEX_SCAN_FACTOR = 512;

    /**
     * merge() between arrays compares each element of the source with the elements of the destination, and adds it
     * when none is equal. Once the comparisons of one merge exceed MERGE_ARRAY_INDEX_SCAN_FACTOR times the number of
     * elements of the destination, the rest of the source is looked up through a local hash index of the destination
     * instead, with the same result. It is public so that tests and benchmarks size their inputs from it; it is not
     * configuration.
     */
    static constexpr std::size_t MERGE_ARRAY_INDEX_SCAN_FACTOR = 512;

    /**
     * Comparing two objects looks each member of the left one up in the right one by scanning it, as rapidjson does.
     * Once the names compared for one object exceed EQUALS_INDEX_SCAN_FACTOR times its number of members, the rest of
     * its members are looked up through a local index of the right object instead, with the same result. It is public
     * so that tests and benchmarks size their inputs from it; it is not configuration.
     */
    static constexpr std::size_t EQUALS_INDEX_SCAN_FACTOR = 512;

    /// Text of the depth-cap failure, as it appears in exceptions and parser traces ("... (256)" when formatted).
    static constexpr std::string_view DEPTH_ERROR_MSG = "nesting depth exceeds the limit";

    /**
     * @brief Parse @p is into @p doc rejecting any nesting deeper than MAX_DEPTH.
     *
     * PRECONDITION: @p doc is a fresh (null) document. rapidjson's Document::Populate keeps a
     * previous value when the generator fails, so parsing into a used document is not supported
     * (asserted in debug builds). On failure @p doc stays null.
     *
     * The returned result is the Reader's: Populate never sets doc.HasParseError(), so callers MUST
     * use this ParseResult. Its code is kParseErrorTermination when — and only when — the depth cap
     * fired (json::Document's own handler never returns false); see isDepthError().
     *
     * @tparam parseFlags rapidjson parse flags (e.g. kParseStopWhenDoneFlag). kParseInsituFlag is not supported.
     * @param doc Fresh document that receives the value (its allocator is used, so a compact document keeps its pool).
     * @param is Input stream (StringStream, EncodedInputStream<UTF8<>, MemoryStream>, ...).
     */
    template<unsigned parseFlags = rapidjson::kParseNoFlags, typename InputStream>
    static rapidjson::ParseResult parseBounded(json::Document& doc, InputStream& is)
    {
        static_assert(!(parseFlags & rapidjson::kParseInsituFlag), "in-situ parsing is not supported by parseBounded");
        RAPIDJSON_ASSERT(doc.IsNull());
        rapidjson::ParseResult result;
        auto generator = [&](json::Document& handler) -> bool
        {
            BoundedHandler<json::Document> guard {handler, MAX_DEPTH};
            json::Reader reader;
            result = reader.Parse<parseFlags>(is, guard);
            return static_cast<bool>(result);
        };
        doc.Populate(generator); // lvalue generator: Populate takes Generator&
        return result;
    }

    /// @return true iff @p result is the depth-cap failure produced by parseBounded().
    static bool isDepthError(const rapidjson::ParseResult& result)
    {
        return result.Code() == rapidjson::kParseErrorTermination;
    }

private:
    /**
     * @brief rapidjson Handler that forwards every SAX event to @p H and aborts the parse once the
     * nesting depth exceeds @p maxDepth (returning false makes the Reader stop with kParseErrorTermination).
     */
    template<typename H>
    class BoundedHandler
    {
    public:
        using Ch = typename H::Ch;

        BoundedHandler(H& inner, std::size_t maxDepth)
            : m_inner(inner)
            , m_maxDepth(maxDepth)
        {
        }

        bool Null() { return m_inner.Null(); }
        bool Bool(bool b) { return m_inner.Bool(b); }
        bool Int(int i) { return m_inner.Int(i); }
        bool Uint(unsigned u) { return m_inner.Uint(u); }
        bool Int64(int64_t i) { return m_inner.Int64(i); }
        bool Uint64(uint64_t u) { return m_inner.Uint64(u); }
        bool Double(double d) { return m_inner.Double(d); }
        bool RawNumber(const Ch* str, rapidjson::SizeType length, bool copy)
        {
            return m_inner.RawNumber(str, length, copy);
        }
        bool String(const Ch* str, rapidjson::SizeType length, bool copy) { return m_inner.String(str, length, copy); }
        bool Key(const Ch* str, rapidjson::SizeType length, bool copy) { return m_inner.Key(str, length, copy); }
        bool StartObject() { return enter() && m_inner.StartObject(); }
        bool EndObject(rapidjson::SizeType memberCount)
        {
            --m_depth;
            return m_inner.EndObject(memberCount);
        }
        bool StartArray() { return enter() && m_inner.StartArray(); }
        bool EndArray(rapidjson::SizeType elementCount)
        {
            --m_depth;
            return m_inner.EndArray(elementCount);
        }

    private:
        /// Counts one more open container; false (abort) when the cap is exceeded.
        bool enter() { return ++m_depth <= m_maxDepth; }

        H& m_inner;
        std::size_t m_maxDepth;
        std::size_t m_depth {0};
    };

public:
    /**
     * @brief Construct a new Json object from a rapidjason Document.
     * Moves the document.
     *
     * @param document The json::Document to move.
     */
    explicit Json(json::Document&& document);

    /**
     * @brief Construct a new Json object from a json string
     *
     * @param json The json string to parse.
     */
    explicit Json(const char* json);

    /**
     * @brief Construct a new Json object from a json string view.
     *
     * @param json The json string view to parse.
     */
    explicit Json(std::string_view json);

    /************************************************************************************/
    // Compact documents (small allocator)
    //
    // A standard json::Document allocates memory in 64 KB chunks. For small,
    // long-lived documents (cached agent headers, helper-function values) that wastes
    // RSS. A compact Json starts with a small initial block and grows in small steps.
    /************************************************************************************/

    static constexpr size_t COMPACT_INITIAL_CAPACITY = 2 * 1024; ///< Minimum initial block of a compact document.
    static constexpr size_t COMPACT_CHUNK_CAPACITY = 1 * 1024;   ///< Growth chunk multiple of a compact document.

    /**
     * @brief Parse a JSON string into a compact document.
     *
     * The initial block is max(COMPACT_INITIAL_CAPACITY, capacityHint rounded up to a
     * COMPACT_CHUNK_CAPACITY multiple); if the document outgrows it, the pool grows in
     * COMPACT_CHUNK_CAPACITY steps. A small allocator bookkeeping header (56 bytes on LP64)
     * lives inside the initial block.
     *
     * @param src The JSON string to parse.
     * @param capacityHint Estimated bytes needed (0 = use src.size() as estimate).
     * @return Json Compact document. Moveable: `std::make_shared<const Json>(Json::compact(s))`
     *         keeps the compact allocator (the copy constructor would not — see Json(const Json&)).
     * @throws std::runtime_error If src is not valid JSON.
     */
    static Json compact(std::string_view src, size_t capacityHint = 0);

    /**
     * @brief Return a compact deep copy of this document (initial block sized from
     * getUsedMemory()).
     *
     * Mutating the returned document is safe: its pool simply grows in
     * COMPACT_CHUNK_CAPACITY steps.
     *
     * @return Json Compact copy. Moveable (see compact(std::string_view, size_t)).
     */
    Json compact() const;

    /**
     * @brief Bytes of the document's memory pool currently in use.
     */
    size_t getUsedMemory() const;

    /**
     * @brief Bytes actually allocated by the document's memory pool (its capacity).
     * For a standard document this is a multiple of 64 KB once anything is allocated;
     * for a compact one, the initial block plus COMPACT_CHUNK_CAPACITY-sized chunks; for an
     * element copied by getArray(), getObject() or getJson(), exactly its content (plus
     * COMPACT_CHUNK_CAPACITY-sized chunks if it is mutated later).
     */
    size_t getAllocatedMemory() const;

    /**
     * @brief Copy constructs a new Json object.
     * Value is copied.
     *
     * @note The copy always uses a standard (64 KB-chunk) allocator, even when copying a
     * compact document. Use compact() to obtain a compact copy.
     *
     * @param other The Json to copy.
     */
    Json(const Json& other);

    /**
     * @brief Copy assignment operator.
     * Value is copied.
     *
     * @param other The Json to copy.
     * @return Json& The new Json object.
     */
    Json& operator=(const Json& other) = delete;

    /**
     * @brief Equality comparison operator.
     *
     * @param lhs Left-hand side Json.
     * @param rhs Right-hand side Json.
     * @return true if the underlying documents are equal, as rapidjson's operator== compares them.
     * @return false otherwise.
     */
    friend bool operator==(const Json& lhs, const Json& rhs);

    /**
     * @brief Inequality comparison operator.
     *
     * @param lhs Left-hand side Json.
     * @param rhs Right-hand side Json.
     * @return true if the underlying documents are not equal.
     * @return false otherwise.
     */
    friend bool operator!=(const Json& lhs, const Json& rhs) { return !(lhs == rhs); }

    /************************************************************************************/
    // Static Helpers
    /************************************************************************************/

    /**
     * @brief Convert a dot-notation path or a raw field name into a JSON Pointer string (RFC 6901).
     *
     * When @p skipDot is false (default), the input is interpreted as a dot-separated path
     * (e.g. "a.b.c" → "/a/b/c"). The special value "." represents the root document and
     * is converted to an empty string. A backslash escapes the next character: "a\\.b" → "/a.b",
     * and a literal backslash is written as "\\\\", so a dot after it still separates
     * ("a\\\\.b" → "/a\\/b"). A trailing lone backslash is dropped.
     *
     * When @p skipDot is true, dots are **not** treated as separators; the input is taken as
     * a single raw field name. Only JSON Pointer escaping is applied ('~' → '~0', '/' → '~1')
     * and a leading '/' is prepended. This is useful when a field name itself contains dots
     * (e.g. "host.name" → "/host.name").
     *
     * In both modes the JSON Pointer special characters '~' and '/' in the input are escaped
     * to '~0' and '~1' respectively before any other transformation.
     *
     * @param dotPath The input path: a dot-separated path (skipDot=false) or a raw field name (skipDot=true).
     * @param skipDot If true, skip dot-to-slash conversion and the root "." shortcut, treating the input
     *                as a literal field name rather than a hierarchical dot path. Defaults to false.
     * @return std::string The resulting JSON Pointer string (e.g. "/a/b/c").
     */
    static std::string formatJsonPath(std::string_view dotPath, bool skipDot = false);

    /************************************************************************************/
    // Runtime functionality, used only by our operations.
    // TODO: Move runtime functionality to separate class.
    /************************************************************************************/

    /**
     * @brief Move copy constructor.
     * Value is moved.
     *
     * @param other The Json to move, which is left in an empty state.
     */
    Json(Json&& other) noexcept;

    /**
     * @brief Move copy assignment operator.
     * Value is moved.
     *
     * @param other The Json to move, which is left in an empty state.
     * @return Json& The new Json object.
     */
    Json& operator=(Json&& other) noexcept;

    /**
     * @brief Check if the Json contains a field with the given pointer path.
     *
     * @param pointerPath The pointer path to check.
     * @return true The Json contains the field.
     * @return false The Json does not contain the field.
     *
     * @throws std::runtime_error If the pointer path is invalid.
     */
    bool exists(std::string_view pointerPath) const;

    /**
     * @brief Test decoded member names at one object without copying or traversing member values.
     *
     * Calls predicate with a length-aware view of each name, including repeated names, until it
     * returns true. Views are valid while this document remains alive and unmodified.
     * Returns false for an absent path, a non-object, or no match. Predicate exceptions propagate.
     */
    bool anyMemberName(const std::function<bool(std::string_view)>& predicate, const PointerPath& path = ROOT_PP) const;

    /**
     * @brief Check if the Json contains a field with the given dot path, and if so, with
     * the given value.
     *
     * @param pointerPath
     * @param value
     * @return true The Json contains the field with the given value.
     * @return false The Json does not contain the field with the given value.
     *
     * @throws std::runtime_error If the pointer path is invalid.
     */
    bool equals(std::string_view pointerPath, const Json& value) const;

    /**
     * @brief Check if a field's string value equals the given string.
     * Returns false if the field is not found or is not a string type.
     *
     * @param pointerPath The pointer path to the field.
     * @param str The string to compare against.
     * @return true The field exists and its string value equals str.
     * @return false Otherwise.
     *
     * @throws std::runtime_error If the pointer path is invalid.
     */
    bool equalsString(std::string_view pointerPath, std::string_view str) const;

    /**
     * @brief Check if basePointerPath field's value is equal to referencePointerPath
     * field's value. If basePointerPath or referencePointerPath is not found, returns
     * false.
     *
     * @param basePointerPath The base pointer path to check.
     * @param referencePointerPath The reference pointer path to check.
     * @return true The base field's value is equal to the reference field's value.
     * @return false The base field's value is not equal to the reference field's value.
     *
     * @throws std::runtime_error If any pointer path is invalid.
     */
    bool equals(std::string_view basePointerPath, std::string_view referencePointerPath) const;

    /**
     * @brief Set the value of the field with the given pointer path.
     * Overwrites previous value.
     *
     * @param pointerPath The pointer path to set.
     * @param value The value to set.
     *
     * @throws std::runtime_error If the pointer path is invalid.
     */
    void set(std::string_view pointerPath, const Json& value);

    /**
     * @brief Set the value of the base field with the value of the reference field.
     * Overwrites previous value. If reference field is not found, sets base field to
     * null.
     *
     * @param basePointerPath The base pointer path to set.
     * @param referencePointerPath The reference pointer path.
     *
     * @throws std::runtime_error If any pointer path is invalid.
     */
    void set(std::string_view basePointerPath, std::string_view referencePointerPath);

    /************************************************************************************/
    // Getters
    /************************************************************************************/

    /**
     * @brief Get the string field at the given path, output via reference parameter.
     *
     * @tparam T Must be std::string_view (zero-copy) or std::string (copy).
     * @param out Output parameter to store the string value.
     * @param path JSON pointer path to the field.
     *
     * @return RetGet::Success, RetGet::NotFound, or RetGet::WrongType.
     *
     * @warning When T is std::string_view, the caller must ensure the Json object
     * remains alive and unmodified while using the output.
     * @note out its only assigned if the field is found and is a string; in all other cases it is left unchanged.
     */
    template<typename T>
    RetGet getString(T& out, const PointerPath& path = ROOT_PP) const noexcept(std::is_same_v<T, std::string_view>)
    {
        static_assert(std::is_same_v<T, std::string_view> || std::is_same_v<T, std::string>,
                      "T must be std::string_view or std::string");
        const auto* value = path.getPointer().Get(m_document);
        if (!value)
        {
            return RetGet::NotFound;
        }
        if (!value->IsString())
        {
            return RetGet::WrongType;
        }
        if constexpr (std::is_same_v<T, std::string_view>)
        {
            out = std::string_view(value->GetString(), value->GetStringLength());
        }
        else
        {
            out.assign(value->GetString(), value->GetStringLength());
        }
        return RetGet::Success;
    }

    /**
     * @brief Get a string through a unique path of object members.
     *
     * Each decoded pointer token must match exactly one member, comparing both bytes and length.
     * Arrays are not traversed; numeric tokens are object member names. An empty path selects the root.
     * Off-path members are not traversed or checked for uniqueness.
     *
     * @return Success, NotFound (absent or repeated member), or WrongType (non-object intermediate
     *         or non-string leaf). The output is assigned only on success.
     * @warning The returned view is valid only while this document remains alive and unmodified.
     */
    RetGet getUniqueString(std::string_view& out, const PointerPath& path = ROOT_PP) const noexcept;

    /**
     * @brief Get the value of the int field at the given path.
     *
     * @param path JSON pointer path to the field (default: root).
     * @return std::optional<int> The int value, or std::nullopt if not found or not an int.
     * @throws std::runtime_error If the pointer path is invalid.
     */
    std::optional<int> getInt(std::string_view path = "") const;

    /**
     * @brief Get the value of the int64 field at the given path.
     *
     * @param path JSON pointer path to the field (default: root).
     * @return std::optional<int64_t> The int64 value, or std::nullopt if not found or not an int64.
     * @throws std::runtime_error If the pointer path is invalid.
     */
    std::optional<int64_t> getInt64(std::string_view path = "") const;

    /**
     * @brief Get the value of the uint64 field at the given path.
     *
     * @param path JSON pointer path to the field (default: root).
     * @return std::optional<uint64_t> The uint64 value, or std::nullopt if not found or not a uint64.
     * @throws std::runtime_error If the pointer path is invalid.
     */
    std::optional<uint64_t> getUint64(std::string_view path = "") const;

    /**
     * @brief Get the value of the int or int64 field as int64.
     *
     * @param path The path to the field.
     * @return std::optional<int64_t> The value of the field or nothing if the path not found.
     * @throws std::runtime_error If the path is invalid.
     */
    std::optional<int64_t> getIntAsInt64(std::string_view path = "") const;

    /**
     * @brief Get the value of the float field at the given path.
     *
     * @param path JSON pointer path to the field (default: root).
     * @return std::optional<float_t> The float value, or std::nullopt if not found or not a float.
     * @throws std::runtime_error If the pointer path is invalid.
     */
    std::optional<float_t> getFloat(std::string_view path = "") const;

    /**
     * @brief Get the value of the double field at the given path.
     *
     * @param path JSON pointer path to the field (default: root).
     * @return std::optional<double_t> The double value, or std::nullopt if not found or not a double.
     * @throws std::runtime_error If the pointer path is invalid.
     */
    std::optional<double_t> getDouble(std::string_view path = "") const;

    /**
     * @brief Get the value of a number field (double or int) as a double.
     *
     * @param path JSON pointer path to the field (default: root).
     * @return std::optional<double> The numeric value as double, or std::nullopt if not found or not a number.
     * @throws std::runtime_error If the pointer path is invalid.
     * @todo Develop tests for this method.
     */
    std::optional<double> getNumberAsDouble(std::string_view path = "") const;

    /**
     * @brief Get the value of the bool field at the given path.
     *
     * @param path JSON pointer path to the field (default: root).
     * @return std::optional<bool> The boolean value, or std::nullopt if not found or not a bool.
     * @throws std::runtime_error If the pointer path is invalid.
     */
    std::optional<bool> getBool(std::string_view path = "") const;

    /**
     * @brief Get the value of the array field at the given path.
     *
     * Each element is an independent document whose pool is sized exactly to its content: it is
     * meant to be read or copied into another document. To mutate one heavily, copy it with
     * Json(const Json&), which yields a standard (64 KB-chunk) document.
     *
     * @param path JSON pointer path to the field (default: root).
     * @return std::optional<std::vector<Json>> The array elements, or std::nullopt if not found or not an array.
     * @throws std::runtime_error If the pointer path is invalid.
     */
    std::optional<std::vector<Json>> getArray(std::string_view path = "") const;

    /**
     * @brief get the value of the object field.
     *
     * Each member value is an independent document whose pool is sized exactly to its content: it
     * is meant to be read or copied into another document. To mutate one heavily, copy it with
     * Json(const Json&), which yields a standard (64 KB-chunk) document.
     *
     * @param path The base pointer path to get.
     *
     * @return T The value of the field.
     *
     * @throws std::runtime_error If any pointer path is invalid.
     */
    std::optional<std::vector<std::tuple<std::string, Json>>> getObject(std::string_view path = "") const;

    /**
     * @brief Extract all top-level members of this JSON object by swapping (zero-copy).
     *
     * Each member value is moved out of this document via Value::Swap, avoiding
     * expensive deep copies (CopyFrom / SetStringRaw). After extraction, this
     * object's members are left in a null/moved-from state.
     *
     * IMPORTANT: The returned Json values reference string data stored in this
     * object's allocator. This object MUST remain alive for as long as any of
     * the returned Json values are in use.
     *
     * @return unordered_map of member name → Json (zero-copy swapped values).
     * @throws std::runtime_error If this Json is not an object.
     */
    std::unordered_map<std::string, Json> extractObjectMembers();

    /**
     * @brief Get a list of fields from a json object.
     *
     * @return std::optional<std::vector<std::string>> The list of fields or nothing if the Json is not an object.
     */
    std::optional<std::vector<std::string>> getFields() const;

    /**
     * @brief Get a list of fields from a JSON object at the given pointer path.
     *
     * If the path points to an object, returns the immediate member names (non-recursive).
     * Returns std::nullopt if the path does not exist or is not an object.
     *
     * @param path The JSON Pointer path. Empty string or "/" refers to the root.
     * @return std::optional<std::vector<std::string>> The list of field names, or std::nullopt.
     *
     * @throws std::runtime_error If the pointer path is invalid.
     */
    std::optional<std::vector<std::string>> getFields(std::string_view path) const;

    /**
     * @brief Get Json prettyfied string.
     *
     * @return std::string The Json prettyfied string.
     */
    std::string prettyStr() const;

    /**
     * @brief Get Json string.
     *
     * @return std::string The Json string.
     */
    std::string str() const;

    /**
     * @brief Get Json string from an object.
     *
     * @param path The path to the object.
     * @return std::string The Json string or nothing if the path not found.
     * @throws std::runtime_error If the path is invalid.
     */
    std::optional<std::string> str(std::string_view path) const;

    /**
     * @brief Get a copy of the Json object or nothing if the path not found.
     *
     * The copy is an independent document whose pool is sized exactly to its content: it is meant
     * to be read or copied into another document. To mutate it heavily, copy it with
     * Json(const Json&), which yields a standard (64 KB-chunk) document.
     *
     * @param path The path to the object, default value is root object ("").
     * @return std::optional<Json> The Json object if it exists, std::nullopt otherwise.
     * @throw std::runtime_error If path is invalid.
     */
    std::optional<Json> getJson(std::string_view path = "") const;

    /**
     * @brief Stream insertion operator for Json.
     *
     * @param os Output stream.
     * @param json The Json object to print.
     * @return std::ostream& The output stream.
     */
    friend std::ostream& operator<<(std::ostream& os, const Json& json);

    /************************************************************************************/
    // Query
    /************************************************************************************/

    /**
     * @brief Get number of elements.
     * If array get number of elements. If object get number of pairs (key, value).
     *
     * @return size_t The number of elements.
     *
     * @throws std::runtime_error If the Json is not an array or object.
     */
    size_t size(std::string_view path = "") const;

    /**
     * @brief Check if the Json described by the path is Null.
     *
     * Ensure that the path exists before calling this function.
     *
     *
     * @param path The path to the object, default value is root object ("").
     * @return true if Json is Null.
     * @return false if Json is not Null.
     *
     * @throws std::runtime_error If path is invalid or cannot be found.
     */
    bool isNull(std::string_view path = "") const;

    /**
     * @brief Check if the Json described by the path is Bool.
     *
     * Ensure that the path exists before calling this function.
     *
     *
     * @param path The path to the object, default value is root object ("").
     * @return true if Json is Bool.
     * @return false if Json is not Bool.
     *
     * @throws std::runtime_error If path is invalid or cannot be found.
     */
    bool isBool(std::string_view path = "") const;

    /**
     * @brief Check if the Json described by the path is Number.
     *
     * Ensure that the path exists before calling this function.
     *
     *
     * @param path The path to the object, default value is root object ("").
     * @return true if Json is Number.
     * @return false if Json is not Number.
     *
     * @throws std::runtime_error If path is invalid or cannot be found.
     */
    bool isNumber(std::string_view path = "") const;

    /**
     * @brief Check if the Json described by the path is integer.
     *
     * Ensure that the path exists before calling this function.
     *
     *
     * @param path The path to the object, default value is root object ("").
     * @return true if Json is Int.
     * @return false if Json is not Int.
     *
     * @throws std::runtime_error If path is invalid or cannot be found.
     */
    bool isInt(std::string_view path = "") const;

    /**
     * @brief Check if the Json described by the path is uint64.
     *
     * Ensure that the path exists before calling this function.
     *
     * @param path The path to the object, default value is root object ("").
     * @return true if Json is uint64.
     * @return false if Json is not uint64.
     *
     * @throws std::runtime_error If path is invalid or cannot be found.
     */
    bool isUint64(std::string_view path = "") const;

    /**
     * @brief Check if the Json described by the path is int64.
     *
     * Ensure that the path exists before calling this function.
     *
     *
     * @param path The path to the object, default value is root object ("").
     * @return true if Json is int64.
     * @return false if Json is not int64.
     *
     * @throws std::runtime_error If path is invalid or cannot be found.
     */
    bool isInt64(std::string_view path = "") const;

    /**
     * @brief Check if the Json described by the path is float.
     *
     * Ensure that the path exists before calling this function.
     *
     *
     * @param path The path to the object, default value is root object ("").
     * @return true if Json is float.
     * @return false if Json is not float.
     *
     * @throws std::runtime_error If path is invalid or cannot be found.
     */
    bool isFloat(std::string_view path = "") const;

    /**
     * @brief Check if the Json described by the path is double.
     *
     * Ensure that the path exists before calling this function.
     *
     *
     * @param path The path to the object, default value is root object ("").
     * @return true if Json is Double.
     * @return false if Json is not Double.
     *
     * @throws std::runtime_error If path is invalid or cannot be found.
     */
    bool isDouble(std::string_view path = "") const;

    /**
     * @brief Check if the Json described by the path is String.
     *
     * Ensure that the path exists before calling this function.
     *
     *
     * @param path The path to the object, default value is root object ("").
     * @return true if Json is String.
     * @return false if Json is not String.
     *
     * @throws std::runtime_error If path is invalid or cannot be found.
     */
    bool isString(std::string_view path = "") const;

    /**
     * @brief Check if the Json described by the path is Array.
     *
     * Ensure that the path exists before calling this function.
     *
     *
     * @param path The path to the object, default value is root object ("").
     * @return true if Json is Array.
     * @return false if Json is not Array.
     *
     * @throws std::runtime_error If path is invalid or cannot be found.
     */
    bool isArray(std::string_view path = "") const;

    /**
     * @brief Check if the Json described by the path is Object.
     *
     * Ensure that the path exists before calling this function.
     *
     *
     * @param path The path to the object, default value is root object ("").
     * @return true if Json is Object.
     * @return false if Json is not Object.
     *
     * @throws std::runtime_error If path is invalid or cannot be found.
     */
    bool isObject(std::string_view path = "") const;

    /**
     * @brief Check if the Json described by the path is empty.
     *
     * Ensure that the path exists before calling this function.
     * If the Json is an array or object, check if it is empty.
     * If the Json is a string, check if it is empty.
     * If the Json is a number, check if it is 0.
     * If the Json is a boolean, check if it is false.
     * If the Json is null, return true.
     * @param path
     * @return true
     * @return false
     */
    bool isEmpty(std::string_view path = "") const;

    /**
     * @brief Get the type name of the Json.
     *
     * @return std::string The type name of the Json.
     */
    std::string typeName(std::string_view path = "") const;

    /**
     * @brief Get Type of the Json.
     *
     * @param path The path to the object, default value is root object ("").
     * @return Type The type of the Json.
     *
     * @throws std::runtime_error If:
     * - path is invalid or cannot be found.
     * - internal json type is not supported.
     */
    Type type(std::string_view path = "") const;

    /**
     * @brief Validate the Json agains the schema.
     *
     * @param schema The schema to validate against.
     * @return std::optional<base::Error> Error message if validation failed or could not be completed (an
     * allocation failure while compiling the schema or validating is reported here), std::nullopt otherwise.
     * @note rapidjson's schema machinery keeps a few internal buffers on its default allocator (schema.h,
     * GenericStringBuffer<EncodingType>); an allocation failure inside those is not reported by this method.
     */
    std::optional<base::Error> validate(const Json& schema) const;

    /**
     * @brief Check if the Json has duplicate keys.
     *
     * @return std::optional<base::Error> If the Json has duplicate keys, return the error
     */
    std::optional<base::Error> checkDuplicateKeys() const;

    /**
     * @brief Remove duplicate keys from the Json document, keeping the first occurrence.
     * Operates recursively on nested objects and arrays.
     *
     * @return size_t The number of duplicate keys that were removed.
     */
    size_t removeDuplicateKeys();

    /************************************************************************************/
    // Setters
    /************************************************************************************/

    /**
     * @brief Set the Null object at the path.
     * Parents objects are created if they do not exist.
     *
     * @param path The path to the object, default value is root object ("").
     *
     * @throws std::runtime_error If path is invalid.
     */
    void setNull(std::string_view path = "");

    /**
     * @brief Set the Boolean object at the path.
     * Parents objects are created if they do not exist.
     *
     * @param value The value to set.
     * @param path The path to the object, default value is root object ("").
     *
     * @throws std::runtime_error If path is invalid.
     */
    void setBool(bool value, std::string_view path = "");

    /**
     * @brief Set the Integer object at the path.
     * Parents objects are created if they do not exist.
     *
     * @param value The value to set.
     * @param path The path to the object, default value is root object ("").
     *
     * @throws std::runtime_error If path is invalid.
     */
    void setInt(int value, std::string_view path = "");

    /**
     * @brief Set the Integer object at the path.
     * Parents objects are created if they do not exist.
     *
     * @param value The value to set.
     * @param path The path to the object, default value is root object ("").
     *
     * @throws std::runtime_error If path is invalid.
     */
    void setInt64(int64_t value, std::string_view path = "");

    /**
     * @brief Set the Unsigned Integer object at the path.
     * Parents objects are created if they do not exist.
     *
     * @param value The value to set.
     * @param path The path to the object, default value is root object ("").
     *
     * @throws std::runtime_error If path is invalid.
     */
    void setUint64(uint64_t value, std::string_view path = "");

    /**
     * @brief Set the Double object at the path.
     * Parents objects are created if they do not exist.
     *
     * @param value The value to set.
     * @param path The path to the object, default value is root object ("").
     *
     * @throws std::runtime_error If path is invalid.
     */
    void setDouble(double_t value, std::string_view path = "");

    /**
     * @brief Set the Double object at the path.
     * Parents objects are created if they do not exist.
     *
     * @param value The value to set.
     * @param path The path to the object, default value is root object ("").
     *
     * @throws std::runtime_error If path is invalid.
     */
    void setFloat(float_t value, std::string_view path = "");

    /**
     * @brief Set the String object at the path.
     * Parents objects are created if they do not exist.
     *
     * @param value The value to set.
     * @param path The path to the object, default value is root object ("").
     *
     * @throws std::runtime_error If path is invalid.
     */
    void setString(std::string_view value, std::string_view path = "");

    /**
     * @brief Set the String object at the path, reading every token of the path as an object member name.
     * Unlike setString, a token made only of digits is never an array index: every node on the way that is not an
     * object becomes one, so the cost does not depend on the value of a numeric token. Use it when the path comes
     * from event data. As in JSON Pointer, a "-" token on an existing array still appends to it.
     *
     * @param value The value to set.
     * @param path The path to the object.
     *
     * @throws std::runtime_error If path is invalid.
     */
    void setStringAsMembers(std::string_view value, std::string_view path);

    /**
     * @brief Set the Null object at the path, reading every token of the path as an object member name.
     * @see setStringAsMembers
     *
     * @param path The path to the object.
     *
     * @throws std::runtime_error If path is invalid.
     */
    void setNullAsMembers(std::string_view path);

    /**
     * @brief Set the Array object at the path.
     * Parents objects are created if they do not exist.
     *
     * @param path The path to the object, default value is root object ("").
     *
     * @throws std::runtime_error If path is invalid.
     */
    void setArray(std::string_view path = "");

    /**
     * @brief Set the Object object at the path.
     * Parents objects are created if they do not exist.
     *
     * @param path The path to the object, default value is root object ("").
     *
     * @throws std::runtime_error If path is invalid.
     */
    void setObject(std::string_view path = "");

    /**
     * @brief Append string to the Array object at the path.
     * Parents objects are created if they do not exist.
     * If the object is not an Array, it is converted to an Array.
     *
     * @param value The string to append.
     * @param path The path to the object, default value is root object ("").
     *
     * @throws std::runtime_error If path is invalid.
     */
    void appendString(std::string_view value, std::string_view path = "");

    /**
     * @brief Append Json to the Array object at the path.
     *
     * @param value The Json to append.
     * @param path The path to the object, default value is root object ("").
     *
     * @throws std::runtime_error If path is invalid.
     */
    void appendJson(const Json& value, std::string_view path = "");

    /**
     * @brief Erase Json object at the path.
     *
     * @param path The path to the object, default value is root object (""). The empty path sets the root to null and
     * returns true; the root fragment "#" erases nothing and returns false.
     * @return true if object was erased, false if object was not found.
     *
     * @throws std::runtime_error If path is invalid.
     */
    bool erase(std::string_view path = "");

    /**
     * @brief Merge the Json Value at the path with the given Json Value.
     *
     * Objects are merged, arrays are appended.
     * Merges only first level of the Json Value.
     *
     * @param other The Json Value to merge.
     * @param path  The path to the object, default value is root object ("").
     *
     * @throws std::runtime_error On the following conditions:
     * - If path is invalid.
     * - If either Json Values are not Object or Array.
     * - If Json Values are not the same type.
     */
    void merge(const bool isRecursive, const Json& other, std::string_view path = "");

    /**
     * @brief Merge the Json Value at the path with the given Json Value at reference
     * path.
     *
     * Merges only first level of the Json Value.
     * Reference value is deleted after merge.
     *
     * @param other The Json path pointing to the value to be merged.
     * @param path  The path to the object, default value is root object ("").
     *
     * @throws std::runtime_error On the following conditions:
     * - If either path are invalid or not found; the message names the path that is.
     * - If either Json Values are not Object or Array.
     * - If Json Values are not the same type.
     */
    void merge(const bool isRecursive, std::string_view other, std::string_view path = "");

    /**
     * @brief Erases all the members of the JSON object that satisfy the given condition in the given Key (No the full
     * path)
     *
     * @param func A function that takes a string and returns a boolean indicating whether the member should be
     * erased. The string is the key of the member (No the full path)
     * @param recursive If true, the function will recursively erase members of nested objects.
     * @param path The path to the JSON object to modify.
     * @return true if any member was erased, false otherwise (also when path is missing or not an object).
     *
     * func is called once per member, in member order, repeated names included; in recursive mode each kept member
     * whose value is an object is visited, before the next member of its parent. An erased member is not descended
     * into, and arrays are not traversed. Once path is resolved, the descent does not go through paths again, so a
     * name containing '~', '/' or '%' is just a name. func may keep state of its own but must not read or change the
     * document: the kept members move forward while an object is passed through, and its tail is dropped when the pass
     * ends, also when func throws. If func throws, the members erased before the call that threw stay erased, the
     * others keep their relative order, and the exception propagates.
     *
     * @throws std::runtime_error if the given path is invalid.
     */
    bool eraseIfKey(const std::function<bool(const std::string&)>&, bool recursive = false, const std::string& = "");

    /**
     * @brief Erase root object members whose key starts with the given prefix.
     *
     * This is a convenience method for the common case of erasing members from the root object based on a key prefix.
     *
     * @param prefix Prefix used to match root keys.
     *
     * @throws std::runtime_error if prefix is empty.
     * @throws std::runtime_error if the current document root is not an object.
     */
    void eraseRootKeysByPrefix(std::string_view prefix);

    /**
     * @brief Erase the members of an object whose value equals the given one, in a single pass.
     *
     * Member values are compared like equals(pointerPath, value) does. The members that are kept stay in their order.
     * When a member name is repeated inside the object, an occurrence is erased only if its value is equal and no
     * earlier member with the same name holds a different value: the leading run of equal occurrences of each name
     * is erased and the first occurrence that differs keeps the later ones. Names are compared with their whole
     * length.
     *
     * @param path The path of the object to modify.
     * @param value The value to compare each member with.
     * @return The number of members erased; 0, leaving the document untouched, if the path does not exist or is not
     * an object.
     *
     * @throws std::runtime_error if the given path is invalid.
     */
    size_t eraseMembersEqualTo(std::string_view path, const Json& value);

    /**
     * @brief In-place transformation of JSON keys and/or string values at a node selected by a RapidJSON Pointer.
     *
     * @tparam Transform Callable with signature `void(std::string_view in, std::string& out)` used to produce
     *                   the transformed key/value text into @p out.
     *
     * @param transform  Function/lambda applied to: (1) every key of an object, (2) every string inside an array
     *                   (recursively when @p recursive is true), or (3) the node itself if it is a string.
     * @param recursive  When true, recursively traverses nested objects/arrays beneath the target node to apply
     *                   the transformation.
     * @param path       RapidJSON Pointer to the target node (e.g., "", "/a/b/0"). Empty string selects the root.
     *
     * @return true if at least one key or string value was modified; false otherwise.
     *
     * @throws std::runtime_error If:
     *         - @p path is not a valid RapidJSON Pointer.
     *         - @p path does not resolve to any node in the document.
     *         - The target node is not an object, array, or string.
     *         - A transformed key becomes empty.
     *         - Two distinct keys transform to the same resulting key (collision).
     *         - An array contains an unsupported element type (non-object/array/string) when processing arrays.
     *         - A transformed string becomes empty.
     */
    template<typename Transform>
    bool renameIfKey(Transform&& transform, bool recursive, std::string_view path)
    {
        static_assert(std::is_invocable_v<Transform&, std::string_view, std::string&>,
                      "Transform must be callable as void(std::string_view, std::string&).");

        const json::Pointer pp = json::makePointer(path);
        if (!pp.IsValid())
        {
            throw std::runtime_error(fmt::format("Invalid pointer path '{}'", std::string(path)));
        }

        auto* node = const_cast<json::Value*>(pp.Get(m_document));
        if (!node)
        {
            throw std::runtime_error(fmt::format("Path '{}' not found", std::string(path)));
        }

        auto& alloc = m_document.GetAllocator();

        struct StringEdit
        {
            json::Value* v;
            std::string text;
        };
        struct KeyEdit
        {
            json::Value* name;
            std::string text;
        };

        std::vector<StringEdit> stringEdits;
        std::vector<KeyEdit> keyEdits;
        stringEdits.reserve(64);
        keyEdits.reserve(64);

        std::string scratch;
        scratch.reserve(128);

        auto apply_to_scratch = [&](std::string_view sv) -> std::string_view
        {
            scratch.clear();
            if (scratch.capacity() < sv.size())
                scratch.reserve(sv.size());
            transform(sv, scratch);
            return std::string_view {scratch.data(), scratch.size()};
        };

        auto bytes_equal = [](std::string_view a, std::string_view b) noexcept
        {
            return a.size() == b.size() && std::equal(a.begin(), a.end(), b.begin());
        };

        // Validation DFS + edit collection (without writing to the DOM)
        // array_is_obj_value: true if the current array is an object value (do not transform its strings)
        auto preflight = [&](auto&& self, json::Value& v, bool array_is_obj_value) -> bool
        {
            bool changed = false;

            if (v.IsObject())
            {
                const auto count = v.MemberCount();
                if (count == 0)
                {
                    return false;
                }

                // Transform keys and check for collisions (without writing yet)
                std::vector<std::string_view> oldNames;
                oldNames.reserve(count);
                std::vector<std::string> newNames;
                newNames.reserve(count);
                std::unordered_map<std::string, std::string> seen; // newName -> first oldName
                seen.reserve(count * 2);

                for (auto it = v.MemberBegin(); it != v.MemberEnd(); ++it)
                {
                    std::string_view oldName(it->name.GetString(), it->name.GetStringLength());
                    oldNames.emplace_back(oldName);

                    const auto out = apply_to_scratch(oldName);
                    if (out.empty())
                    {
                        throw std::runtime_error(fmt::format("Sanitized key for '{}' is empty.", std::string(oldName)));
                    }

                    newNames.emplace_back(out.data(), out.size());

                    auto [slot, inserted] = seen.emplace(newNames.back(), std::string(oldName));
                    if (!inserted)
                    {
                        const std::string& other = slot->second;
                        if (other != oldName)
                        {
                            throw std::runtime_error(fmt::format("Key collision: '{}' and '{}' both map to '{}'",
                                                                 other,
                                                                 std::string(oldName),
                                                                 newNames.back()));
                        }
                    }
                }

                // Schedule key edits
                size_t idx = 0;
                for (auto it = v.MemberBegin(); it != v.MemberEnd(); ++it, ++idx)
                {
                    if (!bytes_equal(newNames[idx], oldNames[idx]))
                    {
                        keyEdits.push_back(KeyEdit {&it->name, std::move(newNames[idx])});
                        changed = true;
                    }
                }

                // Recursion: go down to objects/arrays only (NOT object value strings)
                if (recursive)
                {
                    for (auto it = v.MemberBegin(); it != v.MemberEnd(); ++it)
                    {
                        auto& child = it->value;
                        if (child.IsObject())
                        {
                            changed |= self(self, child, /*array_is_obj_value=*/false);
                        }
                        else if (child.IsArray())
                        {
                            // This array is the value of an object → do not transform its strings
                            changed |= self(self, child, /*array_is_obj_value=*/true);
                        }
                    }
                }
            }
            else if (v.IsArray())
            {
                const auto n = v.Size();
                if (n == 0)
                {
                    return false;
                }

                for (rapidjson::SizeType i = 0; i < n; ++i)
                {
                    auto& el = v[i];

                    if (el.IsString())
                    {
                        // Transform strings ONLY if the array is NOT an object value
                        if (!array_is_obj_value)
                        {
                            std::string_view sv(el.GetString(), el.GetStringLength());
                            const auto out = apply_to_scratch(sv);
                            if (out.empty())
                            {
                                throw std::runtime_error(fmt::format("Sanitized string at array index {} became empty",
                                                                     static_cast<size_t>(i)));
                            }

                            if (!bytes_equal(out, sv))
                            {
                                stringEdits.push_back(StringEdit {&el, std::string(out.data(), out.size())});
                                changed = true;
                            }
                        }
                    }
                    else if (el.IsObject())
                    {
                        changed |= self(self, el, /*array_is_obj_value=*/false);
                    }
                    else if (el.IsArray())
                    {
                        // Array inside array: not object value → transform strings inside
                        changed |= self(self, el, /*array_is_obj_value=*/false);
                    }
                    else
                    {
                        throw std::runtime_error(
                            fmt::format("Array element at index {} has unsupported type", static_cast<size_t>(i)));
                    }
                }
            }
            else if (v.IsString())
            {
                // Only if the Pointer points directly to a string
                std::string_view sv(v.GetString(), v.GetStringLength());
                const auto out = apply_to_scratch(sv);
                if (out.empty())
                {
                    throw std::runtime_error("Sanitized string became empty.");
                }

                if (!bytes_equal(out, sv))
                {
                    stringEdits.push_back(StringEdit {&v, std::string(out.data(), out.size())});
                    changed = true;
                }
            }
            else
            {
                throw std::runtime_error("Target must be object, array, or string");
            }

            return changed;
        };

        // PRE: if launched, nothing is written (atomicity)
        bool changed = preflight(preflight, *node, /*array_is_obj_value=*/false);
        if (!changed)
        {
            return false;
        }

        // Every replacement string is allocated before the first node is touched: an allocation failure leaves the
        // document as it was, and the assignments below cannot fail
        std::vector<json::Value> newKeys;
        newKeys.reserve(keyEdits.size());
        for (const auto& k : keyEdits)
        {
            newKeys.emplace_back(k.text.c_str(), static_cast<rapidjson::SizeType>(k.text.size()), alloc);
        }
        std::vector<json::Value> newStrings;
        newStrings.reserve(stringEdits.size());
        for (const auto& s : stringEdits)
        {
            newStrings.emplace_back(s.text.c_str(), static_cast<rapidjson::SizeType>(s.text.size()), alloc);
        }

        for (size_t i = 0; i < keyEdits.size(); ++i)
        {
            *keyEdits[i].name = newKeys[i];
        }
        for (size_t i = 0; i < stringEdits.size(); ++i)
        {
            *stringEdits[i].v = newStrings[i];
        }

        return true;
    }

    /**
     * @brief Create a Json object with a single key-value pair.
     *
     * @param key The key string.
     * @param value The Json value associated with the key.
     * @return Json A new Json object containing the key-value pair.
     */
    static Json makeObjectJson(const std::string& key, const json::Json& value);
};

} // namespace json

#endif // _JSON_H
