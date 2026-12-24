/*
 * minikillapp.c - see minikillapp.h.
 *
 * Self-contained: no ka_* modules, no <error.h>. The path is assumed
 * canonical, so there is no resolution here - only "list processes, compare
 * each image path to the target, kill the matches".
 *
 * Style note: this module contains no string literals. Every constant byte
 * string is an explicit array of character constants (e.g.
 * { '/', 'p', 'r', 'o', 'c', '\0' }); paths that embed a number are built
 * byte by byte. Char and wide-char constants ('x', L'x') are used freely.
 *
 * Coding rules: C99, no goto (each helper frees what it allocates), buffer
 * sizes checked, data read from other processes treated as untrusted.
 */
#if !defined(_WIN32)
#  define _GNU_SOURCE 1   /* syscall(), pidfd */
#endif

#if defined(_WIN32)
#  ifndef WIN32_LEAN_AND_MEAN
#    define WIN32_LEAN_AND_MEAN
#  endif
#  ifndef _WIN32_WINNT
#    define _WIN32_WINNT 0x0600   /* QueryFullProcessImageNameW */
#  endif
#  include <windows.h>
#  include <tlhelp32.h>
#else
#  include <dirent.h>
#  include <errno.h>
#  include <poll.h>
#  include <signal.h>
#  include <sys/stat.h>
#  include <sys/syscall.h>
#  include <sys/types.h>
#  include <unistd.h>
#endif

#include <stddef.h>
#include <stdlib.h>
#include <string.h>

#include "minikillapp.h"

#define MK_KILL_WAIT_MS 5000   /* wait for each killed process to exit */

/* Outcome counters of one call; they decide the return value. */
typedef struct mk_counts {
    size_t killed;
    size_t failed;
    int    first_error;   /* code of the first failure, MK_OK if none */
} mk_counts;

static void mk_count(mk_counts *c, int st)
{
    if (st == MK_OK) {
        ++c->killed;
    } else {
        ++c->failed;
        if (c->first_error == MK_OK)
            c->first_error = st;
    }
}

static int mk_final(const mk_counts *c)
{
    if (c->failed == 0)
        return MK_OK;
    return (c->killed > 0) ? MK_ERR_PARTIAL : c->first_error;
}

#if defined(_WIN32)
/* ========================================================= Windows */

/* UTF-8 -> freshly allocated UTF-16. *out_len is the length in wchar_t,
   terminator excluded. Rejects invalid UTF-8. */
static int utf8_to_wide(const char *s, wchar_t **out, size_t *out_len)
{
    wchar_t *w;
    int n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s, -1, NULL, 0);

    if (n <= 0)
        return MK_ERR_INVALID;      /* not valid UTF-8, or empty */
    w = (wchar_t *)malloc((size_t)n * sizeof(*w));
    if (w == NULL)
        return MK_ERR_NO_MEMORY;
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s, -1, w, n) != n) {
        free(w);
        return MK_ERR_INVALID;
    }
    *out = w;
    *out_len = (size_t)n - 1;
    return MK_OK;
}

/* "C:\", "C:/" or bare "C:" - a root that would match the whole volume. */
static int is_windows_root(const wchar_t *t, size_t len)
{
    if (len == 2 && t[1] == L':')
        return 1;
    if (len == 3 && t[1] == L':' && (t[2] == L'\\' || t[2] == L'/'))
        return 1;
    return 0;
}

/* Full Win32 image path of an open process, freshly allocated. */
static int proc_image_path(HANDLE h, wchar_t **out, size_t *out_len)
{
    DWORD size = MAX_PATH;

    for (;;) {
        wchar_t *buf = (wchar_t *)malloc((size_t)size * sizeof(*buf));
        DWORD len = size;

        if (buf == NULL)
            return MK_ERR_NO_MEMORY;
        if (QueryFullProcessImageNameW(h, 0, buf, &len)) {
            buf[len] = L'\0';       /* len < size: room for the terminator */
            *out = buf;
            *out_len = (size_t)len;
            return MK_OK;
        }
        free(buf);
        if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || size >= 32768u)
            return MK_ERR_SYSTEM;
        size *= 2u;
    }
}

/* 1 if the process is marked critical (killing it bugchecks Windows).
   IsProcessCritical is Windows 8.1+, looked up so Windows 7 still runs. */
static int is_critical(HANDLE h)
{
    static const wchar_t dll[] = {
        L'k', L'e', L'r', L'n', L'e', L'l', L'3', L'2', L'.', L'd', L'l', L'l', L'\0'
    };
    static const char fn[] = {
        'I', 's', 'P', 'r', 'o', 'c', 'e', 's', 's', 'C', 'r', 'i', 't', 'i', 'c', 'a', 'l', '\0'
    };
    typedef BOOL (WINAPI *is_critical_fn)(HANDLE, PBOOL);
    HMODULE k32 = GetModuleHandleW(dll);
    is_critical_fn fp = (k32 == NULL) ? NULL
        : (is_critical_fn)(void (*)(void))GetProcAddress(k32, fn);
    BOOL crit = FALSE;

    return (fp != NULL && fp(h, &crit) && crit) ? 1 : 0;
}

static int image_matches(const wchar_t *image, size_t ilen,
                         const wchar_t *target, size_t tlen, int is_dir)
{
    if (is_dir) {
        if (ilen <= tlen || image[tlen] != L'\\')
            return 0;
        return CompareStringOrdinal(image, (int)tlen, target, (int)tlen, TRUE) == CSTR_EQUAL;
    }
    return ilen == tlen
        && CompareStringOrdinal(image, (int)ilen, target, (int)tlen, TRUE) == CSTR_EQUAL;
}

static int proc_kill(HANDLE h)
{
    if (WaitForSingleObject(h, 0) == WAIT_OBJECT_0)
        return MK_OK;                        /* already gone */
    if (!TerminateProcess(h, 1)) {
        if (WaitForSingleObject(h, 0) == WAIT_OBJECT_0)
            return MK_OK;                    /* exited on its own meanwhile */
        return (GetLastError() == ERROR_ACCESS_DENIED) ? MK_ERR_ACCESS : MK_ERR_SYSTEM;
    }
    switch (WaitForSingleObject(h, MK_KILL_WAIT_MS)) {
    case WAIT_OBJECT_0: return MK_OK;
    case WAIT_TIMEOUT:  return MK_ERR_TIMEOUT;
    default:            return MK_ERR_SYSTEM;
    }
}

int kill_process_from_path(const char *path)
{
    wchar_t *target = NULL;
    size_t   tlen = 0;
    DWORD    attrs;
    int      is_dir;
    HANDLE   snap;
    PROCESSENTRY32W pe;
    BOOL     more;
    DWORD    self = GetCurrentProcessId();
    mk_counts res = { 0, 0, MK_OK };
    int      st;

    if (path == NULL || path[0] == '\0')
        return MK_ERR_INVALID;
    st = utf8_to_wide(path, &target, &tlen);
    if (st != MK_OK)
        return st;

    attrs = GetFileAttributesW(target);
    is_dir = (attrs != INVALID_FILE_ATTRIBUTES) && (attrs & FILE_ATTRIBUTE_DIRECTORY);
    if (is_dir && is_windows_root(target, tlen)) {
        free(target);
        return MK_ERR_INVALID;
    }

    snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) {
        free(target);
        return MK_ERR_SYSTEM;
    }

    pe.dwSize = (DWORD)sizeof(pe);
    for (more = Process32FirstW(snap, &pe); more; more = Process32NextW(snap, &pe)) {
        DWORD   pid = pe.th32ProcessID;
        HANDLE  h;
        int     can_kill;
        wchar_t *image = NULL;
        size_t  ilen = 0;

        if (pid == 0 || pid == 4 || pid == self)
            continue;

        /* Open with terminate rights if allowed, else query-only so a
           match we cannot kill is still reported. */
        h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE | PROCESS_TERMINATE,
                        FALSE, pid);
        can_kill = (h != NULL);
        if (h == NULL)
            h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, pid);
        if (h == NULL)
            continue;               /* exited, or no rights to inspect */

        if (proc_image_path(h, &image, &ilen) == MK_OK
            && image_matches(image, ilen, target, tlen, is_dir)
            && !is_critical(h)) {
            mk_count(&res, can_kill ? proc_kill(h) : MK_ERR_ACCESS);
        }
        free(image);
        CloseHandle(h);
    }
    CloseHandle(snap);
    free(target);
    return mk_final(&res);
}

#else
/* =========================================================== Linux */

/* -DMK_HAVE_PIDFD=0 forces the kill() fallback. */
#if !defined(MK_HAVE_PIDFD)
#  if defined(SYS_pidfd_open) && defined(SYS_pidfd_send_signal)
#    define MK_HAVE_PIDFD 1
#  else
#    define MK_HAVE_PIDFD 0
#  endif
#endif

/* Maps errno of a kill to a code; a vanished process counts as killed. */
static int signal_errno(int e)
{
    if (e == ESRCH)
        return MK_OK;
    if (e == EPERM || e == EACCES)
        return MK_ERR_ACCESS;
    return MK_ERR_SYSTEM;
}

/* unsigned -> decimal digits (no NUL); returns the number of digits. */
static size_t u_to_dec(unsigned long v, char *out)
{
    char   tmp[20];
    size_t n = 0, i;

    if (v == 0) {
        out[0] = '0';
        return 1;
    }
    while (v != 0) {
        tmp[n++] = (char)('0' + (int)(v % 10u));
        v /= 10u;
    }
    for (i = 0; i < n; ++i)
        out[i] = tmp[n - 1 - i];
    return n;
}

/* Builds "/proc/<pid>/exe" into buf without any string literal. */
static int build_proc_exe(unsigned long pid, char *buf, size_t size)
{
    static const char pre[] = { '/', 'p', 'r', 'o', 'c', '/', '\0' };
    static const char suf[] = { '/', 'e', 'x', 'e', '\0' };
    const size_t pl = sizeof(pre) - 1;   /* 6 */
    const size_t sl = sizeof(suf) - 1;   /* 4 */
    char   num[20];
    size_t dl = u_to_dec(pid, num);

    if (pl + dl + sl + 1 > size)
        return MK_ERR_SYSTEM;
    memcpy(buf, pre, pl);
    memcpy(buf + pl, num, dl);
    memcpy(buf + pl + dl, suf, sl);
    buf[pl + dl + sl] = '\0';
    return MK_OK;
}

/* The kernel appends " (deleted)" to a readlink of an unlinked image.
   Trim it so the still-known path can be matched. */
static size_t strip_deleted(char *buf, size_t len)
{
    static const char suf[] = {
        ' ', '(', 'd', 'e', 'l', 'e', 't', 'e', 'd', ')', '\0'
    };
    const size_t sl = sizeof(suf) - 1;

    if (len > sl && memcmp(buf + len - sl, suf, sl) == 0) {
        len -= sl;
        buf[len] = '\0';
    }
    return len;
}

/* readlink("/proc/<pid>/exe") into a fresh buffer. */
static int proc_exe_link(unsigned long pid, char **out, size_t *out_len)
{
    char   link[64];
    size_t size = 256;
    int    st = build_proc_exe(pid, link, sizeof(link));

    if (st != MK_OK)
        return st;
    for (;;) {
        char   *buf = (char *)malloc(size);
        ssize_t n;

        if (buf == NULL)
            return MK_ERR_NO_MEMORY;
        n = readlink(link, buf, size);
        if (n < 0) {
            free(buf);
            return MK_ERR_SYSTEM;     /* kernel thread / gone: ENOENT */
        }
        if ((size_t)n < size) {
            size_t len = (size_t)n;
            buf[len] = '\0';
            *out = buf;
            *out_len = strip_deleted(buf, len);
            return MK_OK;
        }
        free(buf);
        if (size >= ((size_t)1 << 20))
            return MK_ERR_SYSTEM;
        size *= 2;
    }
}

static int image_matches(const char *image, size_t ilen,
                         const char *target, size_t tlen, int is_dir)
{
    if (is_dir)
        return ilen > tlen && image[tlen] == '/' && memcmp(image, target, tlen) == 0;
    return ilen == tlen && memcmp(image, target, tlen) == 0;
}

/* SIGKILL via pidfd when the kernel has it (race-free), else kill(). */
static int proc_kill(unsigned long pid)
{
#if MK_HAVE_PIDFD
    long fd = syscall(SYS_pidfd_open, (pid_t)pid, 0u);

    if (fd >= 0) {
        struct pollfd pfd;
        long rc = syscall(SYS_pidfd_send_signal, fd, SIGKILL, (void *)0, 0u);
        int  pr;

        if (rc != 0) {
            int e = errno;
            (void)close((int)fd);
            return signal_errno(e);
        }
        pfd.fd = (int)fd;
        pfd.events = POLLIN;         /* readable once the process has exited */
        pfd.revents = 0;
        do {
            pr = poll(&pfd, 1, MK_KILL_WAIT_MS);
        } while (pr < 0 && errno == EINTR);
        (void)close((int)fd);
        if (pr > 0)
            return MK_OK;
        return (pr == 0) ? MK_ERR_TIMEOUT : MK_ERR_SYSTEM;
    }
    if (errno != ENOSYS)
        return signal_errno(errno);  /* ESRCH -> already gone */
    /* ENOSYS: fall back to kill(). */
#endif
    if (kill((pid_t)pid, SIGKILL) != 0)
        return signal_errno(errno);
    return MK_OK;
}

int kill_process_from_path(const char *path)
{
    static const char procdir[] = { '/', 'p', 'r', 'o', 'c', '\0' };
    struct stat   stt;
    int           is_dir;
    size_t        tlen;
    DIR          *d;
    struct dirent *e;
    unsigned long self = (unsigned long)getpid();
    mk_counts     res = { 0, 0, MK_OK };

    if (path == NULL || path[0] == '\0')
        return MK_ERR_INVALID;
    tlen = strlen(path);
    is_dir = (stat(path, &stt) == 0) && S_ISDIR(stt.st_mode);
    if (is_dir && tlen == 1 && path[0] == '/')      /* "/" : whole machine */
        return MK_ERR_INVALID;

    d = opendir(procdir);
    if (d == NULL)
        return MK_ERR_SYSTEM;

    while ((e = readdir(d)) != NULL) {
        const char   *c = e->d_name;
        unsigned long pid = 0;
        int           numeric = (*c != '\0');
        char         *image = NULL;
        size_t        ilen = 0;

        for (; numeric && *c != '\0'; ++c) {
            if (*c < '0' || *c > '9')
                numeric = 0;
            else
                pid = pid * 10u + (unsigned long)(*c - '0');
        }
        if (!numeric || pid <= 1 || pid == self)
            continue;

        if (proc_exe_link(pid, &image, &ilen) != MK_OK)
            continue;                       /* kernel thread, or exited */
        if (image_matches(image, ilen, path, tlen, is_dir))
            mk_count(&res, proc_kill(pid));
        free(image);
    }
    (void)closedir(d);
    return mk_final(&res);
}

#endif /* _WIN32 */
