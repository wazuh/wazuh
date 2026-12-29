/* NT 5.x proof of concept: replaces the Vista+ imports of the agent. Every function uses the real one
 * when this Windows has it, otherwise an NT 5.x fallback. The __imp_ symbols are defined here, so the
 * linker never takes the import from the system import library. */
#define _WIN32_WINNT 0x0600
#include <winsock2.h>
#include <windows.h>
#include <stdlib.h>
#include <time.h>
#include <stdint.h>

typedef LONG NTST;
typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } USTR;
typedef struct { union { NTST Status; PVOID Pointer; } u; ULONG_PTR Information; } IOSB;

static FARPROC sym(const char *dll, const char *name) {
    HMODULE m = GetModuleHandleA(dll);
    return m ? GetProcAddress(m, name) : NULL;
}

static ULONGLONG WINAPI xp_GetTickCount64(void) {
    static ULONGLONG (WINAPI *volatile real)(void);
    static volatile LONG looked, lock;
    static DWORD last, wraps;
    ULONGLONG r;
    if (!looked) { real = (ULONGLONG (WINAPI *)(void))sym("kernel32.dll", "GetTickCount64"); InterlockedExchange(&looked, 1); }
    if (real) return real();
    while (InterlockedExchange(&lock, 1)) Sleep(0);
    DWORD now = GetTickCount();
    if (now < last) wraps++;
    last = now;
    r = ((ULONGLONG)wraps << 32) | now;
    InterlockedExchange(&lock, 0);
    return r;
}

/* NT object name of the open handle, turned into the \\?\X:\ form the real function returns */
static DWORD WINAPI xp_GetFinalPathNameByHandleW(HANDLE h, LPWSTR out, DWORD cch, DWORD flags) {
    typedef DWORD (WINAPI *real_t)(HANDLE, LPWSTR, DWORD, DWORD);
    typedef NTST (NTAPI *query_t)(HANDLE, int, PVOID, ULONG, PULONG);
    real_t real = (real_t)sym("kernel32.dll", "GetFinalPathNameByHandleW");
    if (real) return real(h, out, cch, flags);
    query_t query = (query_t)sym("ntdll.dll", "NtQueryObject");
    ULONG size = sizeof(USTR) + 65536, need = 0;
    USTR *name = malloc(size + sizeof(WCHAR));
    DWORD ret = 0, err = ERROR_PATH_NOT_FOUND;
    if (!name) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    if (!query || query(h, 1, name, size, &need) < 0 || !name->Buffer) { err = ERROR_INVALID_HANDLE; goto end; }
    name->Buffer[name->Length / sizeof(WCHAR)] = 0;
    WCHAR drive[3] = L"A:", dev[512];
    const WCHAR *prefix = L"", *head = L"", *tail = name->Buffer;
    if (!(flags & VOLUME_NAME_NT)) {
        for (; drive[0] <= L'Z'; drive[0]++) {
            if (!QueryDosDeviceW(drive, dev, 512)) continue;
            size_t n = wcslen(dev);
            if (!_wcsnicmp(name->Buffer, dev, n) && name->Buffer[n] == L'\\') { prefix = L"\\\\?\\"; head = drive; tail = name->Buffer + n; break; }
        }
        if (!*head) goto end;
    }
    size_t total = wcslen(prefix) + wcslen(head) + wcslen(tail);
    if (total + 1 > cch) { ret = (DWORD)total + 1; err = 0; goto end; }
    wcscpy(out, prefix); wcscat(out, head); wcscat(out, tail);
    ret = (DWORD)total; err = 0;
end:
    free(name);
    if (err) SetLastError(err);
    return ret;
}

static BOOL WINAPI xp_GetFileInformationByHandleEx(HANDLE h, int cls, LPVOID buf, DWORD len) {
    typedef BOOL (WINAPI *real_t)(HANDLE, int, LPVOID, DWORD);
    typedef NTST (NTAPI *query_t)(HANDLE, IOSB *, PVOID, ULONG, int);
    real_t real = (real_t)sym("kernel32.dll", "GetFileInformationByHandleEx");
    if (real) return real(h, cls, buf, len);
    query_t query = (query_t)sym("ntdll.dll", "NtQueryInformationFile");
    IOSB io;
    if (cls == 9 /* FileAttributeTagInfo */ && query && query(h, &io, buf, len, 35 /* FileAttributeTagInformation */) >= 0) return TRUE;
    SetLastError(ERROR_INVALID_PARAMETER);
    return FALSE;
}

static DWORD WINAPI xp_GetThreadId(HANDLE h) {
    typedef DWORD (WINAPI *real_t)(HANDLE);
    typedef NTST (NTAPI *query_t)(HANDLE, int, PVOID, ULONG, PULONG);
    struct { NTST ExitStatus; PVOID Teb; HANDLE Pid, Tid; ULONG_PTR Affinity; LONG Prio, Base; } tbi;
    real_t real = (real_t)sym("kernel32.dll", "GetThreadId");
    if (real) return real(h);
    query_t query = (query_t)sym("ntdll.dll", "NtQueryInformationThread");
    if (query && query(h, 0, &tbi, sizeof tbi, NULL) >= 0) return (DWORD)(ULONG_PTR)tbi.Tid;
    SetLastError(ERROR_INVALID_HANDLE);
    return 0;
}

/* only what the agent uses: a REG_SZ value, optionally below a subkey */
static LONG WINAPI xp_RegGetValueW(HKEY key, LPCWSTR sub, LPCWSTR value, DWORD flags, LPDWORD type, PVOID data, LPDWORD size) {
    typedef LONG (WINAPI *real_t)(HKEY, LPCWSTR, LPCWSTR, DWORD, LPDWORD, PVOID, LPDWORD);
    real_t real = (real_t)sym("advapi32.dll", "RegGetValueW");
    if (real) return real(key, sub, value, flags, type, data, size);
    HKEY k = key;
    DWORD t = 0, have = size ? *size : 0, n = have;
    LONG r;
    if (sub && *sub && (r = RegOpenKeyExW(key, sub, 0, KEY_QUERY_VALUE, &k)) != ERROR_SUCCESS) return r;
    r = RegQueryValueExW(k, value, NULL, &t, data, &n);
    if (k != key) RegCloseKey(k);
    if (type) *type = t;
    if (r == ERROR_SUCCESS || r == ERROR_MORE_DATA) {
        /* the real one expands REG_EXPAND_SZ unless told not to, and then reports it as REG_SZ */
        if (t == REG_EXPAND_SZ && (flags & RRF_RT_REG_SZ)) {
            WCHAR *raw = calloc(1, n + 2 * sizeof(WCHAR)), *exp = NULL;
            DWORD m = n, chars;
            if (!raw) return ERROR_OUTOFMEMORY;
            r = RegQueryValueExW(key, value, NULL, &t, (LPBYTE)raw, &m);
            if (r == ERROR_SUCCESS) {
                chars = ExpandEnvironmentStringsW(raw, NULL, 0);
                exp = calloc(chars + 1, sizeof(WCHAR));
                if (exp) ExpandEnvironmentStringsW(raw, exp, chars);
                n = chars * sizeof(WCHAR);
                if (data && exp) { if (have >= n) memcpy(data, exp, n); else r = ERROR_MORE_DATA; }
                free(exp);
            }
            free(raw);
            if (type) *type = REG_SZ;
        } else if (t != REG_SZ) {
            return ERROR_UNSUPPORTED_TYPE;
        } else if (data && r == ERROR_SUCCESS && (n < sizeof(WCHAR) || ((WCHAR *)data)[n / sizeof(WCHAR) - 1])) {
            if (n + sizeof(WCHAR) > have) r = ERROR_MORE_DATA;
            else ((WCHAR *)data)[n / sizeof(WCHAR)] = 0;
            n += sizeof(WCHAR);
        } else if (!data) {
            n += sizeof(WCHAR);
        }
    }
    if (size) *size = n;
    return r;
}

static ULONG WINAPI xp_if_nametoindex(const char *name) {
    typedef ULONG (WINAPI *real_t)(const char *);
    HMODULE m = LoadLibraryA("iphlpapi.dll");
    real_t real = m ? (real_t)GetProcAddress(m, "if_nametoindex") : NULL;
    return real ? real(name) : 0; /* 0 = no such interface: a named IPv6 zone is not supported on NT 5.x */
}

static __time32_t __cdecl xp_mkgmtime32(struct tm *t) {
    SYSTEMTIME s = {0};
    FILETIME f;
    ULARGE_INTEGER u;
    int months = t->tm_year * 12 + t->tm_mon;
    s.wYear = (WORD)(1900 + months / 12); s.wMonth = (WORD)(months % 12 + 1); s.wDay = 1;
    if (!SystemTimeToFileTime(&s, &f)) return -1;
    u.LowPart = f.dwLowDateTime; u.HighPart = f.dwHighDateTime;
    LONGLONG sec = (LONGLONG)(u.QuadPart / 10000000ULL) - 11644473600LL;
    sec += (LONGLONG)(t->tm_mday - 1) * 86400 + t->tm_hour * 3600LL + t->tm_min * 60LL + t->tm_sec;
    if (sec < 0 || sec > 0x7fffffffLL) return -1;
    /* the CRT also normalizes the struct */
    ULARGE_INTEGER v; v.QuadPart = (ULONGLONG)(sec + 11644473600LL) * 10000000ULL;
    f.dwLowDateTime = v.LowPart; f.dwHighDateTime = v.HighPart;
    if (FileTimeToSystemTime(&f, &s)) { t->tm_year = s.wYear - 1900; t->tm_mon = s.wMonth - 1; t->tm_mday = s.wDay; t->tm_hour = s.wHour; t->tm_min = s.wMinute; t->tm_sec = s.wSecond; t->tm_wday = s.wDayOfWeek; }
    return (__time32_t)sec;
}

#define IMP(asmname, fn) void *const imp_##fn __asm__(asmname) = (void *)fn
IMP("__imp__GetTickCount64@0", xp_GetTickCount64);
IMP("__imp__GetFinalPathNameByHandleW@16", xp_GetFinalPathNameByHandleW);
IMP("__imp__GetFileInformationByHandleEx@16", xp_GetFileInformationByHandleEx);
IMP("__imp__GetThreadId@4", xp_GetThreadId);
IMP("__imp__RegGetValueW@28", xp_RegGetValueW);
IMP("__imp__if_nametoindex@4", xp_if_nametoindex);
IMP("__imp___mkgmtime32", xp_mkgmtime32);

/* calls made without dllimport go through a plain thunk symbol */
__asm__(".text\n"
        ".globl _GetTickCount64@0\n_GetTickCount64@0: jmp *__imp__GetTickCount64@0\n"
        ".globl _GetFinalPathNameByHandleW@16\n_GetFinalPathNameByHandleW@16: jmp *__imp__GetFinalPathNameByHandleW@16\n"
        ".globl _GetFileInformationByHandleEx@16\n_GetFileInformationByHandleEx@16: jmp *__imp__GetFileInformationByHandleEx@16\n"
        ".globl _GetThreadId@4\n_GetThreadId@4: jmp *__imp__GetThreadId@4\n"
        ".globl _RegGetValueW@28\n_RegGetValueW@28: jmp *__imp__RegGetValueW@28\n"
        ".globl _if_nametoindex@4\n_if_nametoindex@4: jmp *__imp__if_nametoindex@4\n"
        ".globl __mkgmtime32\n__mkgmtime32: jmp *__imp___mkgmtime32\n");

/* Stack protector runtime: mingw-w64 only ships it from version 11 on */
uintptr_t __stack_chk_guard = 0xff0a0d00u;
void __attribute__((noreturn)) __stack_chk_fail(void) { TerminateProcess(GetCurrentProcess(), 0xC0000409u); for (;;) ; }
static void __attribute__((constructor(101))) xp_guard_init(void) {
    LARGE_INTEGER c; FILETIME f;
    QueryPerformanceCounter(&c); GetSystemTimeAsFileTime(&f);
    __stack_chk_guard ^= ((uintptr_t)c.LowPart * 2654435761u ^ f.dwLowDateTime ^ GetCurrentThreadId()) & ~(uintptr_t)0xff;
}
