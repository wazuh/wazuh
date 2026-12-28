#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

namespace wazuh::container_baseline {

/// @brief Hex digests of a file. A field is empty when that digest was not
/// requested, or when the file could not be read.
struct FileHashes
{
    std::string md5;
    std::string sha1;
    std::string sha256;
};

/// @brief Which digests to compute. Mirrors FIM's CHECK_MD5SUM / CHECK_SHA1SUM
/// / CHECK_SHA256SUM options, so a container walk pays for exactly the digests
/// the configuration asked for instead of always computing all three.
struct HashSelection
{
    bool md5{true};
    bool sha1{true};
    bool sha256{true};

    [[nodiscard]] bool any() const noexcept { return md5 || sha1 || sha256; }
};

/// @brief Compute the requested digests over the WHOLE file, in a single pass.
///
/// A file over `maxBytes` gets no digest rather than one of its first bytes: that
/// value would match no other reader's, and would collide for any two files that
/// start the same. Host FIM does the same with syscheck.file_max_size.
///
/// The container can replace the file at any time, so it is opened without
/// following a link or waiting on a pipe, and only a regular file is read.
///
/// @param path Host-side path to read (for containers, under /proc/<pid>/root).
/// @param out Receives the hex digests; requested-but-uncomputable digests stay empty.
/// @param selection Which digests to compute.
/// @param maxBytes A file that turns out larger gets no digest; 0 for no limit.
/// @return false if the file could not be read, is over the limit, or no digest
///         was requested.
bool HashFile(const std::string& path, FileHashes& out, const HashSelection& selection = {},
              std::uint64_t maxBytes = 0);

} // namespace wazuh::container_baseline
