/* Copyright (C) Wazuh Inc.
 * All rights reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation
 */

#pragma once

#include "ipersistent_queue.hpp"

#include <ostream>

// Without it gmock prints IntegrityProgress as raw bytes, padding included,
// which valgrind reports as a read of uninitialized memory.
inline void PrintTo(const IntegrityProgress& progress, std::ostream* os)
{
    *os << "{mismatches: " << progress.mismatches << ", lastMismatchMs: " << progress.lastMismatchMs << "}";
}
