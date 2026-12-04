/* Copyright (C) 2015, Wazuh Inc.
 * All rights reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#pragma once

#include <stdexcept>

namespace browser_extensions
{
    // An incomplete snapshot must not be interpreted as removed inventory.
    class InventoryScanStatus
    {
        public:
            void markIncomplete() noexcept
            {
                m_complete = false;
            }

            void requireComplete() const
            {
                if (!m_complete)
                {
                    throw std::runtime_error("Incomplete Windows browser inventory; reconciliation skipped");
                }
            }

        private:
            bool m_complete {true};
    };
}
