/* inet_pton/inet_ntop for NT 5.x: strict dotted quad for IPv4, Winsock's own parser for IPv6 */
#define _WIN32_WINNT 0x0600
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <stdio.h>
#include <string.h>


INT WINAPI xp_inet_pton(INT family, PCSTR text, PVOID out) {
    if (family == AF_INET) {
        unsigned char b[4]; const char *p = text;
        for (int i = 0; i < 4; i++) {
            int v = 0, digits = 0; const char *start = p;
            while (*p >= '0' && *p <= '9' && digits < 4) { v = v * 10 + (*p++ - '0'); digits++; }
            if (!digits || v > 255 || digits > 3 || (digits > 1 && *start == '0')) return 0;
            b[i] = (unsigned char)v;
            if (i < 3 && *p++ != '.') return 0;
        }
        if (*p) return 0;
        memcpy(out, b, 4);
        return 1;
    }
    if (family == AF_INET6) {
        unsigned short w[8] = {0}; int n = 0, gap = -1; const char *p = text;
        if (*p == ':') { if (*++p != ':') return 0; }
        while (*p) {
            if (*p == ':') { if (gap >= 0) return 0; gap = n; p++; if (!*p) break; continue; }
            const char *start = p; unsigned v = 0; int digits = 0, d;
            while ((d = *p >= '0' && *p <= '9' ? *p - '0' : (*p | 32) >= 'a' && (*p | 32) <= 'f' ? (*p | 32) - 'a' + 10 : -1) >= 0) { if (++digits > 4) return 0; v = v << 4 | (unsigned)d; p++; }
            if (*p == '.') {
                unsigned char b[4];
                if (n > 6 || xp_inet_pton(AF_INET, start, b) != 1) return 0;
                w[n++] = (unsigned short)(b[0] << 8 | b[1]); w[n++] = (unsigned short)(b[2] << 8 | b[3]);
                break;
            }
            if (!digits || n > 7) return 0;
            w[n++] = (unsigned short)v;
            if (!*p) break;
            if (*p++ != ':' || !*p) return 0;
        }
        if (gap < 0 ? n != 8 : n > 7) return 0;
        if (gap >= 0) { memmove(w + 8 - (n - gap), w + gap, (size_t)(n - gap) * 2); memset(w + gap, 0, (size_t)(8 - n) * 2); }
        for (int i = 0; i < 8; i++) { ((unsigned char *)out)[2 * i] = (unsigned char)(w[i] >> 8); ((unsigned char *)out)[2 * i + 1] = (unsigned char)w[i]; }
        return 1;
    }
    return -1;
}

PCSTR WINAPI xp_inet_ntop(INT family, PVOID in, PSTR out, size_t size) {
    if (family == AF_INET) {
        const unsigned char *b = in; char t[16];
        int n = snprintf(t, sizeof t, "%u.%u.%u.%u", b[0], b[1], b[2], b[3]);
        if ((size_t)n >= size) return NULL;
        return strcpy(out, t);
    }
    if (family == AF_INET6) {
        const unsigned char *b = in; unsigned w[8]; int best = -1, len = 0; char t[48], *q = t;
        for (int i = 0; i < 8; i++) w[i] = (unsigned)b[2 * i] << 8 | b[2 * i + 1];
        for (int i = 0; i < 8; i++) { int k = i; while (k < 8 && !w[k]) k++; if (k - i > len && k - i > 1) { best = i; len = k - i; } if (k > i) i = k; }
        int v4 = best == 0 && (len == 6 || (len == 5 && w[5] == 0xffff));
        for (int i = 0; i < (v4 ? 6 : 8); i++) {
            if (i == best) { q += sprintf(q, "::"); i += len - 1; continue; }
            q += sprintf(q, "%s%x", i && q[-1] != ':' ? ":" : "", w[i]);
        }
        if (v4) sprintf(q, "%s%u.%u.%u.%u", q[-1] == ':' ? "" : ":", b[12], b[13], b[14], b[15]);
        return strlen(t) < size ? strcpy(out, t) : NULL;
    }
    return NULL;
}
