/*
 * Wazuh indexer client
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms of either the GNU General Public License, version 2, or
 * the GNU Affero General Public License, version 3 or (at your option) any
 * later version, both as published by the Free Software Foundation.
 *
 * SPDX-License-Identifier: GPL-2.0-only OR AGPL-3.0-or-later
 */

#ifndef _INDEXER_CLIENT_CHUNKING_HPP
#define _INDEXER_CLIENT_CHUNKING_HPP

// Consumer-side helpers to cut writes into Groups by quota. Header-only: nothing here is
// exported by the library. The consumers keep their own staging machines (barriers, deadlines); only the arithmetic
// they shared lives here.

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "types.hpp"

namespace indexer_client
{
    /// Upper bound of an action line's fixed bytes (`{"update":{"_index":"` + `","_id":"` + `"}}\n` = 34,
    /// or 58 with `,"retry_on_conflict":` and its at most 3 digits; `src/write/encoding.cpp`
    /// INDEX/DELETE/UPDATE_PREFIX, ID_INFIX, ACTION_SUFFIX, ID_CLOSE, RETRY_INFIX, RETRY_ACTION_SUFFIX), with room to
    /// spare. Checked by a static_assert in `encoding.cpp`.
    constexpr std::size_t CHUNK_ACTION_FRAME_BYTES {64};

    /// Upper bound of the scripted line's fixed bytes of an IndexVersionedScript with WriteMode::Replace or
    /// WriteMode::SkipUnchanged (`encoding.cpp` SCRIPT_OPEN, the source, SCRIPT_PARAMS, SCRIPT_VERSION, SCRIPT_DOC,
    /// SCRIPT_UPSERT, SCRIPT_TAIL: 272 B with V1_GUARD_SOURCE, 473 B with SKIP_UNCHANGED_SOURCE). Checked by a
    /// static_assert in `encoding.cpp`.
    constexpr std::size_t CHUNK_VERSIONED_FRAME_BYTES {512};

    /// Upper bound of the scripted line's fixed bytes of a WriteMode::ReplacePreserving write, either kind: the
    /// longest Painless source of a write without WriteMode::createValues (`src/write/encoding.hpp`
    /// PRESERVE_VERSIONED_SOURCE) and the script frame with `"doc_version":`, the `,` before `"paths":`, and the
    /// empty upsert `{}` (953 B). The paths, the version digits, the skip request (CHUNK_SKIP_BYTES) and what create
    /// values add (CHUNK_CREATE_STATEMENT_BYTES, createValuesSize) are not included. Checked by a static_assert in
    /// `encoding.cpp`.
    constexpr std::size_t CHUNK_PRESERVING_FRAME_BYTES {1024};

    /// `,"skip":true`, which a write with WriteMode::skipUnchanged carries. Checked by a static_assert in
    /// `encoding.cpp`.
    constexpr std::size_t CHUNK_SKIP_BYTES {12};

    /**
     * @brief Per-worker chunk cap: 0.8 · quota / (2 · lanes), so every lane can hold an open and a pending chunk.
     *
     * @param quotaBytes The bucket's quota.
     * @param lanes Workers sharing the bucket; 0 counts as 1.
     * @return The cap, never below 1.
     */
    inline std::size_t chunkCap(std::size_t quotaBytes, std::size_t lanes)
    {
        const auto share =
            static_cast<double>(quotaBytes) * 0.8 / (2.0 * static_cast<double>(std::max<std::size_t>(lanes, 1)));
        return std::max<std::size_t>(static_cast<std::size_t>(share), 1);
    }

    /// The `_id` as `encoding.cpp` escapes it, bounded from above: `"` and `\` take 2 bytes, any other control
    /// character at most 6 (`\u00XX`).
    inline std::size_t escapedSizeBound(std::string_view id)
    {
        std::size_t size = 0;
        for (const char c : id)
        {
            if (c == '"' || c == '\\')
            {
                size += 2;
            }
            else if (static_cast<unsigned char>(c) < 0x20)
            {
                size += 6;
            }
            else
            {
                ++size;
            }
        }
        return size;
    }

    /// What the source of a write with WriteMode::createValues adds to the source of its kind: one statement.
    /// Checked by a static_assert in `encoding.cpp`.
    constexpr std::size_t CHUNK_CREATE_STATEMENT_BYTES {125};

    /// The frame of `params.create` (`,"create":[` and `]`). Checked by a static_assert in `encoding.cpp`.
    constexpr std::size_t CHUNK_CREATE_OPEN_BYTES {11};
    constexpr std::size_t CHUNK_CREATE_CLOSE_BYTES {1};

    /// `,"create":[v0,v1]` as the encoder frames WriteMode::createValues (the values verbatim, a comma between two);
    /// 0 without values.
    inline std::size_t createValuesSize(const std::vector<std::string>& values)
    {
        if (values.empty())
        {
            return 0;
        }
        std::size_t size = CHUNK_CREATE_OPEN_BYTES + (values.size() - 1) + CHUNK_CREATE_CLOSE_BYTES;
        for (const auto& value : values)
        {
            size += value.size();
        }
        return size;
    }

    /// `params.paths` as the encoder frames it (`[["a","b"],["c"]]`), bounded from above: each path escaped, its
    /// `[""]`, a comma, and every `.` turned into `","`.
    inline std::size_t preservedPathsSizeBound(const std::vector<std::string>& paths)
    {
        std::size_t size = 2; // The outer [].
        for (const auto& path : paths)
        {
            const auto dots = static_cast<std::size_t>(std::count(path.begin(), path.end(), '.'));
            size += 5 + escapedSizeBound(path) + 2 * dots;
        }
        return size;
    }

    /**
     * @brief What the library will charge for @p op (payload + the per-op result reserve), never less.
     *
     * Every kind pays the action line, `retry_on_conflict` at its widest included. Then:
     * - Delete: nothing else.
     * - IndexVersionedScript with WriteMode::Replace: everything lives in the head, the version, the v1 script and
     *   the document twice (`params.doc` and the upsert).
     * - WriteMode::ReplacePreserving (Index or IndexVersionedScript): everything lives in the head, the document
     *   once (the upsert is `{}`), the longest preserving script, the framed paths, the framed create values and
     *   the version. A plain Index may instead be sent as a plain `index` line (the too-large fallback; never with
     *   create values, but the estimate does not depend on it), charged as the default below: it pays the larger of
     *   both.
     * - Any other kind: action line + body + '\n' + the body's heap slack (taken as its whole capacity).
     *
     * @param op The operation, as it will be added.
     * @param resultReserve Bytes the library charges per op besides its payload (`src/write/bucket.hpp`
     *                      RESULT_RESERVE).
     */
    inline std::size_t estimateCharge(const Op& op, std::uint64_t resultReserve)
    {
        std::size_t bytes = CHUNK_ACTION_FRAME_BYTES + op.index.size() + escapedSizeBound(op.id) +
                            static_cast<std::size_t>(resultReserve);
        const std::size_t plain = op.body.capacity() + 1;
        if (op.mode.kind == WriteMode::Kind::ReplacePreserving &&
            (op.kind == Op::Kind::Index || op.kind == Op::Kind::IndexVersionedScript))
        {
            const std::size_t scripted = CHUNK_PRESERVING_FRAME_BYTES + op.version.size() +
                                         (op.mode.skipUnchanged ? CHUNK_SKIP_BYTES : 0) +
                                         preservedPathsSizeBound(op.mode.preservedPaths) +
                                         (op.mode.createValues.empty() ? 0 : CHUNK_CREATE_STATEMENT_BYTES) +
                                         createValuesSize(op.mode.createValues) + op.body.size();
            return bytes + (op.kind == Op::Kind::Index ? std::max(scripted, plain) : scripted);
        }
        switch (op.kind)
        {
            case Op::Kind::Delete: break;
            case Op::Kind::IndexVersionedScript:
                bytes += CHUNK_VERSIONED_FRAME_BYTES + op.version.size() + 2 * op.body.size();
                break;
            default: bytes += plain; break;
        }
        return bytes;
    }
} // namespace indexer_client

#endif // _INDEXER_CLIENT_CHUNKING_HPP
