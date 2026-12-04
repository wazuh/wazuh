/*
 * Copyright (C) 2015, Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifndef WM_SCA_WINERROR_UTF8_H
#define WM_SCA_WINERROR_UTF8_H

#include <windows.h>
#include <stdio.h>

/* Render localized Win32 diagnostic messages without passing through ACP. */
static inline void wm_sca_winerror_utf8(DWORD code, char *out, size_t capacity) {
    WCHAR wide[1025];
    if (!out || !capacity) {
        return;
    }

    DWORD count = FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS
                                 | FORMAT_MESSAGE_MAX_WIDTH_MASK,
                                 NULL, code, MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT),
                                 wide, sizeof(wide) / sizeof(wide[0]), NULL);
    if (count > 0 && count < sizeof(wide) / sizeof(wide[0])) {
        int needed = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS,
                                         wide, (int)count, NULL, 0, NULL, NULL);
        if (needed > 0 && (size_t)needed < capacity &&
            WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS,
                                wide, (int)count, out, needed, NULL, NULL) == needed) {
            out[needed] = '\0';
            return;
        }
    }

    /* Preserve the original error code if formatting or conversion fails. */
    snprintf(out, capacity, "Win32 error %lu (message unavailable)", (unsigned long)code);
}

#endif
