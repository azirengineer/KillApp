/*
 * killapp.c - see killapp.h.
 *
 * How it works
 *   1. The target path is made canonical and identified (file ID); a
 *      directory target matches everything under it; "C:\" and "/" are
 *      refused.
 *   2. Every process is opened once (handle on Windows, pidfd on Linux),
 *      matched and killed through that same handle, so a PID reused by
 *      another program meanwhile can never be hit.
 *   3. A process matches if its executable is the target: same file ID
 *      when both are known (sees hard links, subst, short names), else
 *      the same canonical path (deleted image on Linux, network file).
 *   4. Windows: a rundll32 process matches if it runs the target DLL,
 *      seen in its loaded modules or in its command line (DLL not loaded
 *      yet); a relative DLL argument is resolved against that process's
 *      own current directory, the rundll32 directory and the Windows
 *      directory, as LoadLibrary does (not its PATH).
 *   5. Never killed: the caller, PID 0/4, Windows critical processes,
 *      init. Scans repeat (up to KILL_MAX_PASSES) while new matches
 *      appear, to catch children started during the kill.
 *   Processes that cannot be inspected (other users' processes without
 *   admin rights) are skipped: they cannot be matched.
 *
 * Coding rules: C99, no goto (every helper frees what it allocated),
 * sizes checked for overflow, retry loops bounded, data read from other
 * processes treated as untrusted.
 */
#if !defined(_WIN32)
#  define _GNU_SOURCE 1   /* syscall(), O_CLOEXEC */
#endif

#if defined(_WIN32)
#  ifndef WIN32_LEAN_AND_MEAN
#    define WIN32_LEAN_AND_MEAN
#  endif
#  include <windows.h>
#  include <tlhelp32.h>
#  include <psapi.h>
#  if defined(_MSC_VER)
#    pragma comment(lib, "psapi.lib")
#    pragma comment(lib, "advapi32.lib")
#  endif
#else
#  include <dirent.h>
#  include <errno.h>
#  include <fcntl.h>
#  include <poll.h>
#  include <signal.h>
#  include <sys/syscall.h>
#  include <sys/types.h>
#  include <time.h>
#  include <unistd.h>
#endif

#include <limits.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "killapp.h"
#include "ka_error.h"
#include "ka_path.h"
#include "ka_utf8.h"

#define KILL_MAX_PASSES 5
#define KILL_WAIT_MS    5000ul    /* wait for each killed process to exit */
#define KA_KILL_MAX_CANDIDATES 8  /* paths tried for one rundll32 DLL argument */

/* Process rights for ka_proc_open(). */
#define KA_PROC_QUERY 0x1u  /* image path / identity (always included)      */
#define KA_PROC_KILL  0x2u  /* terminate and wait                            */
#define KA_PROC_READ  0x4u  /* Windows: modules, command line, current dir  */

typedef unsigned long ka_pid;
typedef struct ka_proc ka_proc;  /* one opened process, defined per OS */

/* Counters of one kill_process_from_path() call: they decide the return
   value, and `matched` tells whether another scan is needed. */
typedef struct kill_counts {
    size_t matched;     /* processes running from the path          */
    size_t killed;      /* matched and terminated                   */
    size_t failed;      /* matched but not terminated               */
    int    first_error; /* code of the first failure, KA_OK if none */
} kill_counts;

#define KA_PROC_MAX_PIDS    (1u << 22)  /* sanity cap on a PID snapshot   */
#define KA_PROC_MAX_MODULES 16384u
#define KA_PROC_RETRIES     8

/* ===================================================== processes: common */

static void ka_proc_list_free(ka_pid **pids)
{
    if (pids != NULL) {
        free(*pids);
        *pids = NULL;
    }
}

#if defined(_WIN32)
static void ka_proc_strings_free(char ***strings, size_t count)
{
    size_t i;

    if (strings == NULL || *strings == NULL)
        return;
    for (i = 0; i < count; ++i)
        free((*strings)[i]);
    free(*strings);
    *strings = NULL;
}
#endif

/* malloc(n * size) with an overflow check. */
static void *alloc_n(size_t n, size_t size)
{
    if (size != 0 && n > SIZE_MAX / size)
        return NULL;
    return malloc(n * size == 0 ? 1 : n * size);
}

/* Appends one PID, growing the array geometrically. */
static int pids_push(ka_pid **arr, size_t *count, size_t *cap, ka_pid pid)
{
    ka_pid *grown;
    size_t ncap;

    if (*count == *cap) {
        if (*cap >= KA_PROC_MAX_PIDS)
            return KA_ERR_TOO_LONG;
        ncap = (*cap == 0) ? 256 : *cap * 2;
        grown = (ka_pid *)alloc_n(ncap, sizeof(*grown));
        if (grown == NULL)
            return KA_ERR_NO_MEMORY;
        if (*count != 0)
            memcpy(grown, *arr, *count * sizeof(*grown));
        free(*arr);
        *arr = grown;
        *cap = ncap;
    }
    (*arr)[(*count)++] = pid;
    return KA_OK;
}

#if defined(_WIN32)
/* ===================================================== Windows section */

struct ka_proc {
    ka_pid   pid;
    unsigned rights;
    HANDLE   h;
};

/* Native API pieces, resolved at run time (documented in winternl.h,
   not exported by an import library everywhere). */
/* UNICODE_STRING of winternl.h, native layout. */
typedef struct ka_ustring {
    USHORT Length;          /* bytes, without terminator */
    USHORT MaximumLength;
    PWSTR  Buffer;
} ka_ustring;

typedef LONG (NTAPI *ka_nt_query_fn)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef BOOL (WINAPI *ka_is_critical_fn)(HANDLE, PBOOL);

#define KA_PROCESS_BASIC_INFORMATION    0u
#define KA_PROCESS_WOW64_INFORMATION    26u
#define KA_PROCESS_COMMAND_LINE_INFO    60u
#define KA_STATUS_INFO_LENGTH_MISMATCH  ((LONG)0xC0000004L)
#define KA_STATUS_BUFFER_OVERFLOW       ((LONG)0x80000005L)
#define KA_STATUS_BUFFER_TOO_SMALL      ((LONG)0xC0000023L)

static ka_nt_query_fn nt_query_fn(void)
{
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    FARPROC fp;

    if (ntdll == NULL)
        return NULL;
    fp = GetProcAddress(ntdll, "NtQueryInformationProcess");
    return (ka_nt_query_fn)(void (*)(void))fp;
}

/* Maps the last Win32 error to a KA_ERR_* code, never KA_OK. */
static int last_error_code(void)
{
    int st = ka_err_from_os(ka_os_error_last());
    return st == KA_OK ? KA_ERR_SYSTEM : st;
}

/* Wide (possibly not NUL-terminated) -> new UTF-8 string. Stops at the
   first NUL: data from another process may contain one. */
static int wide_n_to_utf8(const wchar_t *w, size_t n, char **out)
{
    size_t len = 0;

    while (len < n && w[len] != L'\0')
        ++len;
    return ka_utf8_from_wide_n(w, len, out);
}

static ka_pid ka_proc_self(void)
{
    return (ka_pid)GetCurrentProcessId();
}

static int ka_proc_list(ka_pid **pids, size_t *count)
{
    PROCESSENTRY32W pe;
    HANDLE snap;
    ka_pid *arr = NULL;
    size_t n = 0, cap = 0;
    int st = KA_OK;
    BOOL more;

    if (pids == NULL || count == NULL)
        return KA_ERR_INVALID_ARG;
    *pids = NULL;
    *count = 0;

    snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE)
        return last_error_code();

    pe.dwSize = (DWORD)sizeof(pe);
    for (more = Process32FirstW(snap, &pe); more && st == KA_OK;
         more = Process32NextW(snap, &pe))
        st = pids_push(&arr, &n, &cap, (ka_pid)pe.th32ProcessID);
    CloseHandle(snap);

    if (st != KA_OK) {
        free(arr);
        return st;
    }
    *pids = arr;
    *count = n;
    return KA_OK;
}

static int ka_proc_open(ka_pid pid, unsigned rights, ka_proc **out)
{
    DWORD access = PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE;
    ka_proc *p;
    HANDLE h;
    DWORD err;

    if (out == NULL)
        return KA_ERR_INVALID_ARG;
    *out = NULL;
    if (pid > 0xFFFFFFFFUL || (rights & ~(KA_PROC_QUERY | KA_PROC_KILL | KA_PROC_READ)) != 0)
        return KA_ERR_INVALID_ARG;
    rights |= KA_PROC_QUERY;

    if (rights & KA_PROC_KILL)
        access |= PROCESS_TERMINATE;
    if (rights & KA_PROC_READ)
        access |= PROCESS_QUERY_INFORMATION | PROCESS_VM_READ;

    h = OpenProcess(access, FALSE, (DWORD)pid);
    if (h == NULL) {
        err = GetLastError();
        /* OpenProcess reports a PID that does not exist (any more) as an
           invalid parameter. */
        if (err == ERROR_INVALID_PARAMETER)
            return KA_ERR_NOT_FOUND;
        SetLastError(err);
        return last_error_code();
    }

    p = (ka_proc *)malloc(sizeof(*p));
    if (p == NULL) {
        CloseHandle(h);
        return KA_ERR_NO_MEMORY;
    }
    p->pid = pid;
    p->rights = rights;
    p->h = h;
    *out = p;
    return KA_OK;
}

static void ka_proc_close(ka_proc **p)
{
    if (p == NULL || *p == NULL)
        return;
    CloseHandle((*p)->h);
    free(*p);
    *p = NULL;
}

static int ka_proc_image_path(ka_proc *p, char **out, int *deleted)
{
    DWORD size = MAX_PATH;
    DWORD len;
    wchar_t *buf;
    int st = KA_ERR_SYSTEM;
    int tries;

    if (out != NULL)
        *out = NULL;
    if (deleted != NULL)
        *deleted = 0;          /* a running image cannot be deleted here */
    if (p == NULL || out == NULL)
        return KA_ERR_INVALID_ARG;

    for (tries = 0; tries < KA_PROC_RETRIES; ++tries) {
        buf = (wchar_t *)alloc_n(size, sizeof(*buf));
        if (buf == NULL)
            return KA_ERR_NO_MEMORY;
        len = size;
        if (QueryFullProcessImageNameW(p->h, 0, buf, &len)) {
            st = ka_utf8_from_wide_n(buf, (size_t)len, out);
            free(buf);
            return st;
        }
        st = last_error_code();
        free(buf);
        if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || size >= 32768)
            break;
        size *= 2;
    }
    /* "System", "Registry", "Memory Compression", ...: no image file. */
    if (st == KA_ERR_SYSTEM || st == KA_ERR_INVALID_ARG)
        st = KA_ERR_NOT_FOUND;
    return st;
}

static int ka_proc_image_id(ka_proc *p, ka_file_id *out)
{
    char *path = NULL;
    int st;

    if (out != NULL)
        memset(out, 0, sizeof(*out));
    if (p == NULL || out == NULL)
        return KA_ERR_INVALID_ARG;
    st = ka_proc_image_path(p, &path, NULL);
    if (st == KA_OK)
        st = ka_path_file_id(path, out);
    ka_path_free(&path);
    return st;
}

static int ka_proc_is_protected(ka_proc *p)
{
    HMODULE k32;
    ka_is_critical_fn is_critical;
    BOOL critical = FALSE;

    if (p == NULL)
        return 1;
    if (p->pid == 0 || p->pid == 4 || p->pid == ka_proc_self())
        return 1;

    /* IsProcessCritical: Windows 8.1+, looked up so Windows 7 still runs. */
    k32 = GetModuleHandleW(L"kernel32.dll");
    is_critical = (k32 == NULL) ? NULL
        : (ka_is_critical_fn)(void (*)(void))GetProcAddress(k32, "IsProcessCritical");
    if (is_critical != NULL && is_critical(p->h, &critical) && critical)
        return 1;
    return 0;
}

static int ka_proc_terminate(ka_proc *p, unsigned long wait_ms)
{
    DWORD w;
    DWORD timeout;

    if (p == NULL)
        return KA_ERR_INVALID_ARG;
    if (!(p->rights & KA_PROC_KILL))
        return KA_ERR_ACCESS_DENIED;

    /* Already gone: the handle still names that very process. */
    if (WaitForSingleObject(p->h, 0) == WAIT_OBJECT_0)
        return KA_OK;

    if (!TerminateProcess(p->h, 1)) {
        int st = last_error_code();
        if (WaitForSingleObject(p->h, 0) == WAIT_OBJECT_0)
            return KA_OK;      /* exited on its own meanwhile */
        return st;
    }
    if (wait_ms == 0)
        return KA_OK;

    timeout = (wait_ms >= (unsigned long)INFINITE) ? INFINITE - 1 : (DWORD)wait_ms;
    w = WaitForSingleObject(p->h, timeout);
    if (w == WAIT_OBJECT_0)
        return KA_OK;
    if (w == WAIT_TIMEOUT)
        return KA_ERR_TIMEOUT;
    return last_error_code();
}

static int ka_proc_is_wow64(ka_proc *p, int *wow64)
{
    BOOL b = FALSE;

    if (wow64 != NULL)
        *wow64 = 0;
    if (p == NULL || wow64 == NULL)
        return KA_ERR_INVALID_ARG;
    if (!IsWow64Process(p->h, &b))
        return last_error_code();
    *wow64 = b ? 1 : 0;
    return KA_OK;
}

/*
 * NT device path ("\Device\HarddiskVolume3\x\y.dll") -> Win32 path
 * ("C:\x\y.dll"), by asking every drive letter for its device name.
 * Network files come as "\Device\Mup\server\share\..." -> "\\server\share\...".
 */
static int device_to_dos(const wchar_t *dev, char **out)
{
    static const wchar_t mup[] = L"\\Device\\Mup\\";
    const size_t mup_len = (sizeof(mup) / sizeof(mup[0])) - 1;
    wchar_t target[MAX_PATH];
    wchar_t drive[3] = { L'A', L':', L'\0' };
    wchar_t *joined;
    size_t tlen, dlen = wcslen(dev);
    int st;

    if (dlen >= mup_len && _wcsnicmp(dev, mup, mup_len) == 0) {
        joined = (wchar_t *)alloc_n(dlen - mup_len + 3, sizeof(*joined));
        if (joined == NULL)
            return KA_ERR_NO_MEMORY;
        joined[0] = L'\\';
        joined[1] = L'\\';
        memcpy(joined + 2, dev + mup_len, (dlen - mup_len + 1) * sizeof(*joined));
        st = ka_utf8_from_wide(joined, out);
        free(joined);
        return st;
    }

    for (; drive[0] <= L'Z'; ++drive[0]) {
        if (QueryDosDeviceW(drive, target, MAX_PATH) == 0)
            continue;
        target[MAX_PATH - 1] = L'\0';
        tlen = wcslen(target);
        if (tlen == 0 || tlen >= dlen || dev[tlen] != L'\\'
            || _wcsnicmp(dev, target, tlen) != 0)
            continue;
        joined = (wchar_t *)alloc_n(dlen - tlen + 3, sizeof(*joined));
        if (joined == NULL)
            return KA_ERR_NO_MEMORY;
        joined[0] = drive[0];
        joined[1] = L':';
        memcpy(joined + 2, dev + tlen, (dlen - tlen + 1) * sizeof(*joined));
        st = ka_utf8_from_wide(joined, out);
        free(joined);
        return st;
    }
    return KA_ERR_NOT_FOUND;
}

/* Path of one module: the file really mapped, else the loader's name. */
static int module_path(HANDLE h, HMODULE mod, char **out)
{
    wchar_t buf[MAX_PATH * 4];
    const DWORD cap = (DWORD)(sizeof(buf) / sizeof(buf[0]));
    DWORD len;
    int st = KA_ERR_NOT_FOUND;

    *out = NULL;
    len = GetMappedFileNameW(h, (LPVOID)mod, buf, cap);
    if (len != 0 && len < cap) {
        buf[len] = L'\0';
        st = device_to_dos(buf, out);
    }
    if (st == KA_OK || st == KA_ERR_NO_MEMORY)
        return st;

    len = GetModuleFileNameExW(h, mod, buf, cap);
    if (len == 0 || len >= cap)
        return last_error_code();
    return ka_utf8_from_wide_n(buf, (size_t)len, out);
}

static int ka_proc_modules(ka_proc *p, char ***paths, size_t *count)
{
    HMODULE *mods = NULL;
    DWORD needed = 0;
    DWORD bytes = 256 * (DWORD)sizeof(HMODULE);
    char **list;
    size_t n = 0, i, total;
    int st = KA_ERR_SYSTEM;
    int tries;

    if (paths != NULL)
        *paths = NULL;
    if (count != NULL)
        *count = 0;
    if (p == NULL || paths == NULL || count == NULL)
        return KA_ERR_INVALID_ARG;
    if (!(p->rights & KA_PROC_READ))
        return KA_ERR_ACCESS_DENIED;

    /* A starting process may not have its loader list ready yet
       (ERROR_PARTIAL_COPY): retry a few times; grow on a bigger list. */
    for (tries = 0; tries < KA_PROC_RETRIES; ++tries) {
        mods = (HMODULE *)malloc(bytes);
        if (mods == NULL)
            return KA_ERR_NO_MEMORY;
        if (EnumProcessModulesEx(p->h, mods, bytes, &needed, LIST_MODULES_ALL)) {
            if (needed <= bytes) {
                st = KA_OK;
                break;
            }
            if (needed > KA_PROC_MAX_MODULES * (DWORD)sizeof(HMODULE)) {
                free(mods);
                return KA_ERR_TOO_LONG;
            }
            bytes = needed + 16 * (DWORD)sizeof(HMODULE);
        } else {
            st = last_error_code();
            if (GetLastError() != ERROR_PARTIAL_COPY) {
                free(mods);
                return st;
            }
            Sleep(10);
        }
        free(mods);
        mods = NULL;
    }
    if (st != KA_OK)
        return st;

    total = needed / sizeof(HMODULE);
    list = (char **)alloc_n(total, sizeof(*list));
    if (list == NULL) {
        free(mods);
        return KA_ERR_NO_MEMORY;
    }
    for (i = 0; i < total; ++i) {
        char *one = NULL;
        int ms = module_path(p->h, mods[i], &one);
        if (ms == KA_ERR_NO_MEMORY) {
            st = ms;
            break;
        }
        if (ms == KA_OK)
            list[n++] = one;   /* modules unloaded meanwhile are skipped */
    }
    free(mods);

    if (st != KA_OK) {
        ka_proc_strings_free(&list, n);
        return st;
    }
    *paths = list;
    *count = n;
    return KA_OK;
}

static int ka_proc_command_line(ka_proc *p, char **out)
{
    ka_nt_query_fn query = nt_query_fn();
    ULONG size = 1024;
    ULONG ret = 0;
    BYTE *buf;
    LONG status;
    int st = KA_ERR_SYSTEM;
    int tries;

    if (out != NULL)
        *out = NULL;
    if (p == NULL || out == NULL)
        return KA_ERR_INVALID_ARG;
    if (query == NULL)
        return KA_ERR_UNSUPPORTED;

    for (tries = 0; tries < KA_PROC_RETRIES; ++tries) {
        buf = (BYTE *)malloc(size);
        if (buf == NULL)
            return KA_ERR_NO_MEMORY;
        status = query(p->h, KA_PROCESS_COMMAND_LINE_INFO, buf, size, &ret);
        if (status >= 0) {
            const ka_ustring *us = (const ka_ustring *)(void *)buf;
            const BYTE *begin = (const BYTE *)us->Buffer;
            /* The string is returned inside our buffer: check that. */
            if (us->Length == 0) {
                st = ka_utf8_from_wide_n(L"", 0, out);
            } else if (begin >= buf + sizeof(*us) && begin <= buf + size
                       && (size_t)us->Length <= (size_t)(buf + size - begin)) {
                st = wide_n_to_utf8(us->Buffer, us->Length / sizeof(wchar_t), out);
            } else {
                st = KA_ERR_SYSTEM;
            }
            free(buf);
            return st;
        }
        free(buf);
        if (status == KA_STATUS_INFO_LENGTH_MISMATCH || status == KA_STATUS_BUFFER_OVERFLOW
            || status == KA_STATUS_BUFFER_TOO_SMALL) {
            if (ret <= size || ret > 1024UL * 1024UL)
                return KA_ERR_TOO_LONG;
            size = ret;
            continue;
        }
        /* STATUS_INVALID_INFO_CLASS before Windows 8.1. */
        return ((ULONG)status == 0xC0000003UL) ? KA_ERR_UNSUPPORTED : KA_ERR_ACCESS_DENIED;
    }
    return st;
}

/* Reads exactly `size` bytes at `addr` of the process. */
static int read_exact(HANDLE h, ULONG_PTR addr, void *dst, size_t size)
{
    SIZE_T got = 0;

    if (addr == 0)
        return KA_ERR_SYSTEM;
    if (!ReadProcessMemory(h, (LPCVOID)addr, dst, size, &got))
        return last_error_code();
    return (got == size) ? KA_OK : KA_ERR_SYSTEM;
}

/* Reads a UNICODE_STRING body (len bytes at addr) and converts it. */
static int read_ustring(HANDLE h, ULONG_PTR addr, USHORT len, char **out)
{
    wchar_t *w;
    int st;

    if (len == 0 || (len % sizeof(wchar_t)) != 0)
        return KA_ERR_SYSTEM;
    w = (wchar_t *)malloc(len);
    if (w == NULL)
        return KA_ERR_NO_MEMORY;
    st = read_exact(h, addr, w, len);
    if (st == KA_OK)
        st = wide_n_to_utf8(w, len / sizeof(wchar_t), out);
    free(w);
    return st;
}

/*
 * PEB -> RTL_USER_PROCESS_PARAMETERS -> CurrentDirectory.DosPath.
 * Offsets of these documented-by-practice structures (stable since XP):
 *              PEB.ProcessParameters   Params.CurrentDirectory
 *   64-bit     0x20                    0x38
 *   32-bit     0x10                    0x24
 * Params.Flags (offset 8) bit 0 = RTL_USER_PROC_PARAMS_NORMALIZED: until
 * the process has initialized (e.g. created suspended), string buffers
 * hold offsets from the start of the parameter block, not addresses.
 * The target controls this memory: lengths are bounded and the result is
 * only a hint used to resolve a relative path, never trusted alone.
 */
#define KA_PARAMS_NORMALIZED 0x1u
static int ka_proc_current_dir(ka_proc *p, char **out)
{
    ka_nt_query_fn query = nt_query_fn();
    int target_wow64 = 0;
    BOOL self_wow64 = FALSE;
    int st;

    if (out != NULL)
        *out = NULL;
    if (p == NULL || out == NULL)
        return KA_ERR_INVALID_ARG;
    if (!(p->rights & KA_PROC_READ))
        return KA_ERR_ACCESS_DENIED;
    if (query == NULL)
        return KA_ERR_UNSUPPORTED;

    st = ka_proc_is_wow64(p, &target_wow64);
    if (st != KA_OK)
        return st;
    (void)IsWow64Process(GetCurrentProcess(), &self_wow64);

#if defined(_WIN64)
    if (target_wow64) {
        /* 64-bit tool, 32-bit target: its 32-bit PEB. */
        ULONG_PTR peb32 = 0;
        ULONG params32 = 0;
        ULONG flags32 = 0;
        ULONG_PTR addr;
        struct { USHORT len; USHORT max; ULONG buf; } us32 = { 0, 0, 0 };

        if (query(p->h, KA_PROCESS_WOW64_INFORMATION, &peb32, (ULONG)sizeof(peb32), NULL) < 0)
            return KA_ERR_ACCESS_DENIED;
        st = read_exact(p->h, peb32 + 0x10, &params32, sizeof(params32));
        if (st == KA_OK)
            st = read_exact(p->h, (ULONG_PTR)params32 + 8, &flags32, sizeof(flags32));
        if (st == KA_OK)
            st = read_exact(p->h, (ULONG_PTR)params32 + 0x24, &us32, sizeof(us32));
        if (st == KA_OK) {
            addr = (ULONG_PTR)us32.buf;
            if (!(flags32 & KA_PARAMS_NORMALIZED))
                addr += (ULONG_PTR)params32;
            st = read_ustring(p->h, addr, us32.len, out);
        }
        return st;
    }
    (void)self_wow64;
    {
        const ULONG_PTR off_params = 0x20;
        const ULONG_PTR off_curdir = 0x38;
#else
    if (self_wow64 && !target_wow64)
        return KA_ERR_UNSUPPORTED; /* 32-bit tool cannot read a 64-bit PEB */
    {
        const ULONG_PTR off_params = 0x10;
        const ULONG_PTR off_curdir = 0x24;
#endif
        /* Same bitness: native layout. */
        struct { LONG exit_status; PVOID peb; ULONG_PTR rest[4]; } pbi;
        ULONG_PTR params = 0;
        ULONG flags = 0;
        ULONG_PTR addr;
        ka_ustring us = { 0, 0, NULL };

        memset(&pbi, 0, sizeof(pbi));
        if (query(p->h, KA_PROCESS_BASIC_INFORMATION, &pbi, (ULONG)sizeof(pbi), NULL) < 0)
            return KA_ERR_ACCESS_DENIED;
        st = read_exact(p->h, (ULONG_PTR)pbi.peb + off_params, &params, sizeof(params));
        if (st == KA_OK)
            st = read_exact(p->h, params + 8, &flags, sizeof(flags));
        if (st == KA_OK)
            st = read_exact(p->h, params + off_curdir, &us, sizeof(us));
        if (st == KA_OK) {
            addr = (ULONG_PTR)us.Buffer;
            if (!(flags & KA_PARAMS_NORMALIZED))
                addr += params;
            st = read_ustring(p->h, addr, us.Length, out);
        }
        return st;
    }
}


#else
/* ======================================================= Linux section */

/* -DKA_HAVE_PIDFD=0 forces the fallback (tests of kernels before 5.3). */
#if !defined(KA_HAVE_PIDFD)
#  if defined(SYS_pidfd_open) && defined(SYS_pidfd_send_signal)
#    define KA_HAVE_PIDFD 1
#  else
#    define KA_HAVE_PIDFD 0
#  endif
#endif

struct ka_proc {
    ka_pid             pid;
    unsigned           rights;
    int                pidfd;       /* -1 without pidfd support          */
    unsigned long long start_time;  /* /proc/<pid>/stat field 22         */
};

/* Saves errno, maps it, never returns KA_OK. */
static int errno_code(void)
{
    int st = ka_err_from_os(ka_os_error_last());
    return st == KA_OK ? KA_ERR_SYSTEM : st;
}

static int proc_file(char *buf, size_t size, ka_pid pid, const char *leaf)
{
    int n = snprintf(buf, size, "/proc/%lu/%s", pid, leaf);
    return (n > 0 && (size_t)n < size) ? KA_OK : KA_ERR_TOO_LONG;
}

/* Start time (clock ticks since boot): with the PID, identifies one
   process for its whole life. 0 when unreadable. */
static unsigned long long read_start_time(ka_pid pid)
{
    char path[64];
    char buf[1024];
    const char *s;
    char *end;
    size_t n;
    FILE *f;
    int field;

    if (proc_file(path, sizeof(path), pid, "stat") != KA_OK)
        return 0;
    f = fopen(path, "re");
    if (f == NULL)
        return 0;
    n = fread(buf, 1, sizeof(buf) - 1, f);
    (void)fclose(f);
    buf[n] = '\0';

    /* "pid (comm) S ...": comm may contain spaces and ')' -> last ')'. */
    s = strrchr(buf, ')');
    if (s == NULL)
        return 0;
    ++s;
    for (field = 3; field < 22 && *s != '\0'; ++field) {
        while (*s == ' ')
            ++s;
        while (*s != ' ' && *s != '\0')
            ++s;
    }
    if (field != 22)
        return 0;
    errno = 0;
    {
        unsigned long long v = strtoull(s, &end, 10);
        return (errno != 0 || end == s) ? 0 : v;
    }
}

/* 1 while the process this object was opened on is still running. */
static int still_same(const ka_proc *p)
{
#if KA_HAVE_PIDFD
    if (p->pidfd >= 0) {
        struct pollfd pfd;
        pfd.fd = p->pidfd;
        pfd.events = POLLIN;   /* readable once the process has exited */
        pfd.revents = 0;
        return poll(&pfd, 1, 0) == 0;
    }
#endif
    return p->start_time != 0 && read_start_time(p->pid) == p->start_time;
}

static ka_pid ka_proc_self(void)
{
    return (ka_pid)getpid();
}

static int ka_proc_list(ka_pid **pids, size_t *count)
{
    DIR *d;
    struct dirent *e;
    ka_pid *arr = NULL;
    size_t n = 0, cap = 0;
    int st = KA_OK;

    if (pids == NULL || count == NULL)
        return KA_ERR_INVALID_ARG;
    *pids = NULL;
    *count = 0;

    d = opendir("/proc");
    if (d == NULL)
        return errno_code();
    while (st == KA_OK && (e = readdir(d)) != NULL) {
        const char *c = e->d_name;
        unsigned long v = 0;
        int ok = (*c != '\0');
        for (; ok && *c != '\0'; ++c) {
            if (*c < '0' || *c > '9' || v > (ULONG_MAX - 9) / 10)
                ok = 0;
            else
                v = v * 10 + (unsigned long)(*c - '0');
        }
        if (ok && v != 0)
            st = pids_push(&arr, &n, &cap, (ka_pid)v);
    }
    (void)closedir(d);

    if (st != KA_OK) {
        free(arr);
        return st;
    }
    *pids = arr;
    *count = n;
    return KA_OK;
}

static int ka_proc_open(ka_pid pid, unsigned rights, ka_proc **out)
{
    ka_proc *p;
    int st = KA_OK;

    if (out == NULL)
        return KA_ERR_INVALID_ARG;
    *out = NULL;
    if (pid == 0 || pid > (ka_pid)INT_MAX
        || (rights & ~(KA_PROC_QUERY | KA_PROC_KILL | KA_PROC_READ)) != 0)
        return KA_ERR_INVALID_ARG;

    p = (ka_proc *)malloc(sizeof(*p));
    if (p == NULL)
        return KA_ERR_NO_MEMORY;
    p->pid = pid;
    p->rights = rights | KA_PROC_QUERY;
    p->pidfd = -1;
    p->start_time = 0;

#if KA_HAVE_PIDFD
    {
        long fd = syscall(SYS_pidfd_open, (pid_t)pid, 0u);
        if (fd >= 0)
            p->pidfd = (int)fd;
        else if (errno != ENOSYS)
            st = errno_code();   /* ESRCH -> KA_ERR_NOT_FOUND */
    }
#endif
    /* Read after the pidfd exists, so that the start time belongs to the
       process the pidfd refers to (checked again by still_same()). */
    if (st == KA_OK) {
        p->start_time = read_start_time(pid);
        if (p->start_time == 0)
            st = KA_ERR_NOT_FOUND;
    }

    /* Check the kill right now, as OpenProcess() does on Windows. */
    if (st == KA_OK && (rights & KA_PROC_KILL)) {
        long rc;
#if KA_HAVE_PIDFD
        if (p->pidfd >= 0)
            rc = syscall(SYS_pidfd_send_signal, p->pidfd, 0, NULL, 0u);
        else
#endif
            rc = kill((pid_t)pid, 0);
        if (rc != 0)
            st = errno_code();
    }

    if (st != KA_OK) {
        if (p->pidfd >= 0)
            (void)close(p->pidfd);
        free(p);
        return st;
    }
    *out = p;
    return KA_OK;
}

static void ka_proc_close(ka_proc **p)
{
    if (p == NULL || *p == NULL)
        return;
    if ((*p)->pidfd >= 0)
        (void)close((*p)->pidfd);
    free(*p);
    *p = NULL;
}

static int ka_proc_image_path(ka_proc *p, char **out, int *deleted)
{
    static const char suffix[] = " (deleted)";
    const size_t slen = sizeof(suffix) - 1;
    char link[64];
    size_t size = 256;
    char *buf;
    ssize_t n;
    int st = KA_ERR_TOO_LONG;
    int tries;

    if (out != NULL)
        *out = NULL;
    if (deleted != NULL)
        *deleted = 0;
    if (p == NULL || out == NULL)
        return KA_ERR_INVALID_ARG;
    st = proc_file(link, sizeof(link), p->pid, "exe");
    if (st != KA_OK)
        return st;

    for (tries = 0; tries < KA_PROC_RETRIES; ++tries) {
        buf = (char *)malloc(size);
        if (buf == NULL)
            return KA_ERR_NO_MEMORY;
        n = readlink(link, buf, size);
        if (n < 0) {
            st = errno_code();     /* kernel thread: ENOENT -> NOT_FOUND */
            free(buf);
            return st;
        }
        if ((size_t)n < size) {
            buf[n] = '\0';
            /* Only trust what was read if the PID still names our process. */
            if (!still_same(p)) {
                free(buf);
                return KA_ERR_NOT_FOUND;
            }
            /* The kernel appends " (deleted)" for an unlinked image. It is
               ambiguous with a file really named so: confirm with stat()
               that no file exists at the shown path. */
            if ((size_t)n > slen && strcmp(buf + n - slen, suffix) == 0
                && access(buf, F_OK) != 0) {
                buf[(size_t)n - slen] = '\0';
                if (deleted != NULL)
                    *deleted = 1;
            }
            *out = buf;
            return KA_OK;
        }
        free(buf);
        if (size > (size_t)KA_PATH_MAX_LEN)
            return KA_ERR_TOO_LONG;
        size *= 2;
    }
    return KA_ERR_TOO_LONG;
}

static int ka_proc_image_id(ka_proc *p, ka_file_id *out)
{
    char link[64];
    int st;

    if (out != NULL)
        memset(out, 0, sizeof(*out));
    if (p == NULL || out == NULL)
        return KA_ERR_INVALID_ARG;
    st = proc_file(link, sizeof(link), p->pid, "exe");
    if (st == KA_OK)
        st = ka_path_file_id(link, out);   /* the inode actually running */
    if (st == KA_OK && !still_same(p)) {
        memset(out, 0, sizeof(*out));
        st = KA_ERR_NOT_FOUND;
    }
    return st;
}

static int ka_proc_is_protected(ka_proc *p)
{
    if (p == NULL)
        return 1;
    return p->pid <= 1 || p->pid == ka_proc_self();
}

/* Waits for exit up to wait_ms without a pidfd: polls the state. */
static int wait_exit_polling(const ka_proc *p, unsigned long wait_ms)
{
    struct timespec step = { 0, 10L * 1000L * 1000L }; /* 10 ms */
    unsigned long waited = 0;
    char path[64], buf[512];
    FILE *f;
    size_t n;
    const char *s;

    for (;;) {
        if (!still_same(p))
            return KA_OK;
        /* A zombie keeps its start time: dead for our purpose. */
        if (proc_file(path, sizeof(path), p->pid, "stat") == KA_OK
            && (f = fopen(path, "re")) != NULL) {
            n = fread(buf, 1, sizeof(buf) - 1, f);
            (void)fclose(f);
            buf[n] = '\0';
            s = strrchr(buf, ')');
            if (s != NULL && (s[1] == ' ') && (s[2] == 'Z' || s[2] == 'X'))
                return KA_OK;
        }
        if (waited >= wait_ms)
            return KA_ERR_TIMEOUT;
        (void)nanosleep(&step, NULL);
        waited += 10;
    }
}

static int ka_proc_terminate(ka_proc *p, unsigned long wait_ms)
{
    long rc;

    if (p == NULL)
        return KA_ERR_INVALID_ARG;
    if (!(p->rights & KA_PROC_KILL))
        return KA_ERR_ACCESS_DENIED;
    if (!still_same(p))
        return KA_OK;             /* exited; the PID may already be reused */

#if KA_HAVE_PIDFD
    if (p->pidfd >= 0) {
        struct pollfd pfd;
        int timeout = (wait_ms > (unsigned long)INT_MAX) ? INT_MAX : (int)wait_ms;
        int pr;

        rc = syscall(SYS_pidfd_send_signal, p->pidfd, SIGKILL, NULL, 0u);
        if (rc != 0)
            return (errno == ESRCH) ? KA_OK : errno_code();
        if (wait_ms == 0)
            return KA_OK;
        pfd.fd = p->pidfd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        do {
            pr = poll(&pfd, 1, timeout);
        } while (pr < 0 && errno == EINTR);
        if (pr > 0)
            return KA_OK;
        return (pr == 0) ? KA_ERR_TIMEOUT : errno_code();
    }
#endif
    /* No pidfd: still_same() was just checked; a reuse window of
       microseconds remains between that check and kill(). */
    rc = kill((pid_t)p->pid, SIGKILL);
    if (rc != 0)
        return (errno == ESRCH) ? KA_OK : errno_code();
    return (wait_ms == 0) ? KA_OK : wait_exit_polling(p, wait_ms);
}

#endif /* _WIN32 */

/* ------------------------------------------------------- common getters */

static unsigned ka_proc_rights(const ka_proc *p)
{
    return p != NULL ? p->rights : 0u;
}

/* ========================================================= kill: helpers */

typedef struct ka_target {
    char      *canon;   /* canonical path                          */
    ka_file_id id;
    int        has_id;  /* the file exists and could be identified */
    int        is_dir;
} ka_target;

/* PIDs already matched in an earlier pass (not matched twice). */
typedef struct ka_pid_set {
    ka_pid *items;
    size_t  count;
    size_t  cap;
} ka_pid_set;

static int pid_set_has(const ka_pid_set *s, ka_pid pid)
{
    size_t i;
    for (i = 0; i < s->count; ++i)
        if (s->items[i] == pid)
            return 1;
    return 0;
}

static int pid_set_add(ka_pid_set *s, ka_pid pid)
{
    ka_pid *grown;
    size_t ncap;

    if (s->count == s->cap) {
        ncap = (s->cap == 0) ? 32 : s->cap * 2;
        if (ncap > SIZE_MAX / sizeof(*grown))
            return KA_ERR_NO_MEMORY;
        grown = (ka_pid *)realloc(s->items, ncap * sizeof(*grown));
        if (grown == NULL)
            return KA_ERR_NO_MEMORY;
        s->items = grown;
        s->cap = ncap;
    }
    s->items[s->count++] = pid;
    return KA_OK;
}

/*
 * Does `path` (an executable or DLL seen in a process) refer to the target?
 *   known_id : identity of that file if the caller already has it, or NULL
 *   force_str: compare strings even if both identities are known
 *              (image deleted and maybe replaced at the same path)
 * Returns 1 / 0. Never fails: unresolvable paths simply do not match.
 */
static int path_matches(const ka_target *t, const char *path,
                        const ka_file_id *known_id, int force_str)
{
    ka_file_id id;
    const ka_file_id *pid_id = known_id;
    char *canon = NULL;
    int match = 0;

    if (path == NULL || path[0] == '\0')
        return 0;

    if (!t->is_dir) {
        if (pid_id == NULL && t->has_id && ka_path_file_id(path, &id) == KA_OK)
            pid_id = &id;
        if (t->has_id && pid_id != NULL) {
            if (ka_file_id_equal(&t->id, pid_id))
                return 1;
            if (!force_str)
                return 0;   /* identities decide: e.g. case-sensitive dirs */
        }
    }

    if (ka_path_canonical(path, &canon) != KA_OK)
        return 0;
    match = t->is_dir ? ka_path_is_under(t->canon, canon) : ka_path_equal(t->canon, canon);
    ka_path_free(&canon);
    return match;
}

#if defined(_WIN32)
/* ------------------------------------------------- rundll32 (Windows) */

static char *dup_range(const char *begin, const char *end)
{
    size_t n = (size_t)(end - begin);
    char *r = (char *)malloc(n + 1);
    if (r != NULL) {
        memcpy(r, begin, n);
        r[n] = '\0';
    }
    return r;
}

static int is_space(char c)
{
    return c == ' ' || c == '\t';
}

/* ------------------------------------------------- rundll32 arguments */

/*
 * DLL argument candidates of a rundll32 command line, as rundll32 reads them:
 *     rundll32.exe "C:\Program Files\x.dll",Entry args -> C:\Program Files\x.dll
 *     rundll32 C:\dir\x.dll,Entry                       -> C:\dir\x.dll
 *     rundll32 shell32.dll Control_RunDLL                -> shell32.dll
 * Unquoted with a space before the comma: both readings (0..2 results).
 */
static int parse_rundll32_args(const char *cmd, char *out[2], size_t *count)
{
    const char *s;
    const char *s_end;     /* end of the whole command line          */
    const char *comma;     /* first ',' of the argument, or NULL     */
    const char *word_end;  /* first blank of the argument, or s_end  */
    const char *a_end;
    const char *q;
    char *a = NULL;
    char *b = NULL;

    if (out != NULL) {
        out[0] = NULL;
        out[1] = NULL;
    }
    if (count != NULL)
        *count = 0;
    if (cmd == NULL || out == NULL || count == NULL)
        return KA_ERR_INVALID_ARG;
    if (strlen(cmd) > (size_t)KA_PATH_MAX_LEN * 2)
        return KA_ERR_TOO_LONG;
    s_end = cmd + strlen(cmd);

    /* Program name, CreateProcess rules: quoted, or up to whitespace. */
    s = cmd;
    while (is_space(*s))
        ++s;
    if (*s == '"') {
        q = strchr(s + 1, '"');
        if (q == NULL)
            return KA_OK;
        s = q + 1;
    } else {
        while (*s != '\0' && !is_space(*s))
            ++s;
    }
    while (is_space(*s))
        ++s;
    if (*s == '\0' || *s == '-')
        return KA_OK;          /* no argument, or "-sta {CLSID}" & co. */

    if (*s == '"') {
        q = strchr(s + 1, '"');
        if (q == NULL)
            q = s_end;
        if (q == s + 1)
            return KA_OK;
        a = dup_range(s + 1, q);
        if (a == NULL)
            return KA_ERR_NO_MEMORY;
        out[0] = a;
        *count = 1;
        return KA_OK;
    }

    comma = strchr(s, ',');
    word_end = s;
    while (word_end < s_end && !is_space(*word_end))
        ++word_end;

    if (comma != NULL) {
        a_end = comma;
        while (a_end > s && is_space(a_end[-1]))
            --a_end;
    } else {
        a_end = word_end;
    }
    if (a_end > s) {
        a = dup_range(s, a_end);
        if (a == NULL)
            return KA_ERR_NO_MEMORY;
    }
    /* "C:\Program Files\x.dll,E": also the reading up to the first space. */
    if (comma != NULL && word_end < a_end) {
        b = dup_range(s, word_end);
        if (b == NULL) {
            free(a);
            return KA_ERR_NO_MEMORY;
        }
    }

    if (a != NULL)
        out[(*count)++] = a;
    if (b != NULL)
        out[(*count)++] = b;
    return KA_OK;
}


/* New string a + b (+ c), any of them may be "". NULL on overflow / OOM. */
static char *concat3(const char *a, const char *b, const char *c)
{
    size_t la = strlen(a), lb = strlen(b), lc = strlen(c);
    char *r;

    if (la > SIZE_MAX - lb - 1 || la + lb > SIZE_MAX - lc - 1)
        return NULL;
    r = (char *)malloc(la + lb + lc + 1);
    if (r == NULL)
        return NULL;
    memcpy(r, a, la);
    memcpy(r + la, b, lb);
    memcpy(r + la + lb, c, lc + 1);
    return r;
}

typedef struct ka_rundll {
    ka_file_id ids[2];  /* System32 / SysWOW64 rundll32.exe */
    size_t     n_ids;
    char      *windir;  /* "C:\Windows\"                     */
} ka_rundll;

static void rundll_free(ka_rundll *r)
{
    ka_path_free(&r->windir);
}

/* Directory from a WinAPI getter, as UTF-8 ending with '\'. */
static char *system_dir(UINT (WINAPI *getter)(LPWSTR, UINT))
{
    wchar_t buf[MAX_PATH + 1];
    char *utf8 = NULL;
    char *withsep;
    UINT n = getter(buf, MAX_PATH);

    if (n == 0 || n >= MAX_PATH)
        return NULL;
    buf[n] = L'\0';
    if (ka_utf8_from_wide(buf, &utf8) != KA_OK)
        return NULL;
    withsep = concat3(utf8, "\\", "");
    ka_utf8_free(&utf8);
    return withsep;
}

static void rundll_init(ka_rundll *r)
{
    UINT (WINAPI *getters[2])(LPWSTR, UINT);
    size_t i;

    memset(r, 0, sizeof(*r));
    getters[0] = GetSystemDirectoryW;
    getters[1] = GetSystemWow64DirectoryW;   /* fails on 32-bit Windows */
    for (i = 0; i < 2; ++i) {
        char *dir = system_dir(getters[i]);
        char *exe = (dir != NULL) ? concat3(dir, "rundll32.exe", "") : NULL;
        if (exe != NULL && ka_path_file_id(exe, &r->ids[r->n_ids]) == KA_OK)
            ++r->n_ids;
        free(exe);
        free(dir);
    }
    r->windir = system_dir(GetWindowsDirectoryW);
}

static int is_rundll32(const ka_rundll *r, const char *image, const ka_file_id *image_id)
{
    size_t i;

    if (image != NULL && ka_path_equal(ka_path_basename(image), "rundll32.exe"))
        return 1;
    /* Hard link to the system rundll32 under another name. */
    for (i = 0; image_id != NULL && i < r->n_ids; ++i)
        if (ka_file_id_equal(&r->ids[i], image_id))
            return 1;
    return 0;
}

/* Any mapped module of the process is the target? */
static int modules_match(const ka_target *t, ka_proc *p)
{
    char **mods = NULL;
    size_t n = 0, i;
    int match = 0;

    if (ka_proc_modules(p, &mods, &n) != KA_OK)
        return 0;
    for (i = 1; i < n && !match; ++i)        /* [0] is the EXE itself */
        match = path_matches(t, mods[i], NULL, 0);
    ka_proc_strings_free(&mods, n);
    return match;
}

/* "x" -> "x.dll" when the name has no extension, as LoadLibrary does. */
static char *with_dll_ext(const char *arg)
{
    const char *base = ka_path_basename(arg);
    if (base == NULL)
        return NULL;
    if (strchr(base, '.') != NULL)
        return concat3(arg, "", "");
    return concat3(arg, ".dll", "");
}

/*
 * One DLL argument of the command line: builds the paths LoadLibrary
 * would try, in its order (application dir, Windows dir, current dir of
 * the process), and decides with the first one that exists. If none
 * exists any more (deleted after loading), any string match counts.
 */
static int dll_arg_matches(const ka_target *t, const ka_rundll *r, const char *arg,
                           const char *image, const char *cwd)
{
    char *name = with_dll_ext(arg);
    char *cand[KA_KILL_MAX_CANDIDATES];
    size_t n = 0, i;
    int match = 0;
    int decided = 0;
    ka_file_id id;

    if (name == NULL)
        return 0;

    if (ka_path_is_absolute(name)) {
        cand[n++] = concat3(name, "", "");
    } else if ((name[0] == '\\' || name[0] == '/') && cwd != NULL && cwd[0] != '\0'
               && cwd[1] == ':') {
        char drive[3] = { cwd[0], ':', '\0' };      /* "\dir\x.dll" */
        cand[n++] = concat3(drive, name, "");
    } else if (!(name[0] != '\0' && name[1] == ':')) { /* skip "D:x.dll" */
        int bare = strchr(name, '\\') == NULL && strchr(name, '/') == NULL;
        if (bare && image != NULL) {
            const char *base = ka_path_basename(image);
            char *dir = (base != NULL) ? dup_range(image, base) : NULL;
            cand[n++] = (dir != NULL) ? concat3(dir, name, "") : NULL;
            free(dir);
        }
        if (bare && r->windir != NULL)
            cand[n++] = concat3(r->windir, name, "");
        if (cwd != NULL)
            cand[n++] = concat3(cwd, name, "");
    }
    free(name);

    for (i = 0; i < n && !decided; ++i) {
        if (cand[i] != NULL && ka_path_file_id(cand[i], &id) == KA_OK) {
            decided = 1;
            match = path_matches(t, cand[i], &id, 0);
        }
    }
    for (i = 0; i < n && !decided && !match; ++i)
        match = (cand[i] != NULL) && path_matches(t, cand[i], NULL, 1);

    for (i = 0; i < n; ++i)
        free(cand[i]);
    return match;
}

static int command_line_matches(const ka_target *t, const ka_rundll *r, ka_proc *p,
                                const char *image)
{
    char *cmd = NULL;
    char *cwd = NULL;
    char *args[2];
    size_t n = 0, i;
    int match = 0;

    if (ka_proc_command_line(p, &cmd) != KA_OK)
        return 0;
    if (parse_rundll32_args(cmd, args, &n) == KA_OK && n > 0) {
        (void)ka_proc_current_dir(p, &cwd);  /* best effort */
        for (i = 0; i < n && !match; ++i)
            match = dll_arg_matches(t, r, args[i], image, cwd);
        for (i = 0; i < n; ++i)
            ka_path_free(&args[i]);
        ka_path_free(&cwd);
    }
    ka_path_free(&cmd);
    return match;
}
#endif /* _WIN32 */

/* ----------------------------------------------------------- matching */

typedef struct ka_scan {
    const ka_target *t;
#if defined(_WIN32)
    ka_rundll        rundll;
#endif
} ka_scan;

enum { KA_NO_MATCH = 0, KA_MATCH = 1, KA_UNREADABLE = 2 };

static int match_process(const ka_scan *sc, ka_proc *p)
{
    char *image = NULL;
    ka_file_id image_id;
    int have_id;
    int deleted = 0;
    int st;
    int result = KA_NO_MATCH;

    st = ka_proc_image_path(p, &image, &deleted);
    if (st != KA_OK)
        return (st == KA_ERR_NOT_FOUND) ? KA_NO_MATCH : KA_UNREADABLE;
    have_id = ka_proc_image_id(p, &image_id) == KA_OK;

    if (path_matches(sc->t, image, have_id ? &image_id : NULL, deleted))
        result = KA_MATCH;

#if defined(_WIN32)
    if (result == KA_NO_MATCH
        && is_rundll32(&sc->rundll, image, have_id ? &image_id : NULL)) {
        if (modules_match(sc->t, p) || command_line_matches(sc->t, &sc->rundll, p, image))
            result = KA_MATCH;
    }
#endif
    ka_path_free(&image);
    return result;
}

/* Opens with as many rights as granted: kill+read, kill, query. */
static int open_best(ka_pid pid, ka_proc **p)
{
    static const unsigned tries[3] = {
        KA_PROC_QUERY | KA_PROC_KILL | KA_PROC_READ,
        KA_PROC_QUERY | KA_PROC_KILL,
        KA_PROC_QUERY
    };
    int st = KA_ERR_SYSTEM;
    size_t i;

    for (i = 0; i < 3; ++i) {
        st = ka_proc_open(pid, tries[i], p);
        if (st != KA_ERR_ACCESS_DENIED)
            break;
    }
    return st;
}

/* ------------------------------------------------------------- driver */

/* Resolves and identifies the target; refuses filesystem roots. */
static int target_init(const char *path, ka_target *t)
{
    const char *base;
    int st;

    memset(t, 0, sizeof(*t));
    st = ka_path_canonical(path, &t->canon);
    if (st != KA_OK)
        return st;
    t->is_dir = ka_path_is_dir(t->canon);
    t->has_id = ka_path_file_id(t->canon, &t->id) == KA_OK;

    /* "C:\" or "/": every process on the machine would match. */
    base = ka_path_basename(t->canon);
    if (t->is_dir && (base == NULL || base[0] == '\0' || strcmp(t->canon, "/") == 0)) {
        ka_path_free(&t->canon);
        return KA_ERR_INVALID_ARG;
    }
    return KA_OK;
}

/* Kills one matched process. Returns KA_OK or the failure. */
static int kill_one(ka_proc *p)
{
    if (ka_proc_is_protected(p) || !(ka_proc_rights(p) & KA_PROC_KILL))
        return KA_ERR_ACCESS_DENIED;
    return ka_proc_terminate(p, KILL_WAIT_MS);
}

/* Records the outcome of killing one matched process. */
static void count_kill(kill_counts *res, int st)
{
    if (st == KA_OK) {
        ++res->killed;
        return;
    }
    ++res->failed;
    if (res->first_error == KA_OK)
        res->first_error = st;
}

/* 0 if every matched process was killed (or none matched), KA_ERR_PARTIAL
   if only some were, else the code of the first failure. */
static int final_status(const kill_counts *res)
{
    if (res->failed == 0)
        return KA_OK;
    return (res->killed > 0) ? KA_ERR_PARTIAL : res->first_error;
}

/* One scan of all processes; processes already in `seen` are skipped. */
static int scan_once(const ka_scan *sc, ka_pid_set *seen, kill_counts *res)
{
    ka_pid *pids = NULL;
    size_t count = 0, i;
    const ka_pid self = ka_proc_self();
    int st;

    st = ka_proc_list(&pids, &count);
    if (st != KA_OK)
        return st;

    for (i = 0; i < count; ++i) {
        ka_proc *p = NULL;

        if (pids[i] == self || pid_set_has(seen, pids[i]))
            continue;
        /* Not openable (exited, no rights): it cannot be matched. */
        if (open_best(pids[i], &p) != KA_OK)
            continue;

        if (match_process(sc, p) == KA_MATCH) {
            ++res->matched;
            if (pid_set_add(seen, pids[i]) != KA_OK) {
                ka_proc_close(&p);
                ka_proc_list_free(&pids);
                return KA_ERR_NO_MEMORY;
            }
            count_kill(res, kill_one(p));
        }
        ka_proc_close(&p);
    }
    ka_proc_list_free(&pids);
    return KA_OK;
}

/* ------------------------------------------------------------- the API */

int kill_process_from_path(const char *path)
{
    kill_counts res;
    ka_target t;
    ka_scan sc;
    ka_pid_set seen = { NULL, 0, 0 };
    size_t matched_before;
    int pass;
    int st;

    memset(&res, 0, sizeof(res));
    st = target_init(path, &t);
    if (st != KA_OK)
        return st;

    memset(&sc, 0, sizeof(sc));
    sc.t = &t;
#if defined(_WIN32)
    rundll_init(&sc.rundll);
#endif

    /* Rescan while new matches appear (children started meanwhile). */
    for (pass = 0; pass < KILL_MAX_PASSES; ++pass) {
        matched_before = res.matched;
        st = scan_once(&sc, &seen, &res);
        if (st != KA_OK || res.matched == matched_before)
            break;
    }

#if defined(_WIN32)
    rundll_free(&sc.rundll);
#endif
    free(seen.items);
    ka_path_free(&t.canon);

    return (st != KA_OK) ? st : final_status(&res);
}
