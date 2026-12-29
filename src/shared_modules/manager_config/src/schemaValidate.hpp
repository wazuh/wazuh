/*
 * Copyright (C) Wazuh Inc.
 * This program is free software; you can redistribute it and/or modify it
 * under the terms of either the GNU General Public License, version 2, or
 * the GNU Affero General Public License, version 3 or (at your option) any
 * later version, both as published by the Free Software Foundation.
 *
 * SPDX-License-Identifier: GPL-2.0-only OR AGPL-3.0-or-later
 */
#pragma once

#include <rapidjson/document.h>

#include <optional>
#include <vector>

#include "manager_config/manager_config.hpp"

namespace manager_config::detail
{

    /// The embedded schema parsed once (draft-04). Throws std::runtime_error if the embedded text is broken.
    const rapidjson::Document& schemaDocument();

    /// Validate a raw document against the embedded schema. The error carries the JSON pointer of the
    /// offending value and the violated keyword ("/remote/https/port: does not satisfy 'maximum'"); its hints are
    /// written for the language the document was read from (`format`).
    std::optional<Error> validateAgainstSchema(const rapidjson::Document& document, Format format = Format::Xml);

    /// Every violation of the embedded schema in one pass (rapidjson's kValidateContinueOnErrorFlag), each worded
    /// as validateAgainstSchema() words its single error, in the order of the document (a missing option after
    /// the other problems of the object that misses it). Empty when the document is valid.
    std::vector<Error> validateAgainstSchemaAll(const rapidjson::Document& document, Format format = Format::Xml);

} // namespace manager_config::detail
