/*
 * Wazuh inventory synchronization
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms of either the GNU General Public License, version 2, or
 * the GNU Affero General Public License, version 3 or (at your option) any
 * later version, both as published by the Free Software Foundation.
 *
 * SPDX-License-Identifier: GPL-2.0-only OR AGPL-3.0-or-later
 */

#ifndef _VD_FEED_NOT_READY_HPP
#define _VD_FEED_NOT_READY_HPP

/// The `error` member of the 503 the manager's inventory sync answers while its vulnerability feed is
/// still loading. The agent tells that 503 apart from every other one by this text and resends the
/// session on its next cycle, so both read it from here: a literal, so the manager can build its
/// response body at compile time.
#define VD_FEED_NOT_READY_ERROR "vulnerability feed not ready"

#endif // _VD_FEED_NOT_READY_HPP
