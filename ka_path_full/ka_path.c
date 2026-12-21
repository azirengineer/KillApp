/*
 * ka_path.c - see ka_path.h.
 *
 * Part 1: strict UTF-8 <-> wchar_t conversion (ka_utf8_*).
 *   Windows: MultiByteToWideChar / WideCharToMultiByte in strict mode
 *            (MB_ERR_INVALID_CHARS / WC_ERR_INVALID_CHARS).
 *   Linux  : there is no such API and wchar_t is UTF-32, so a small strict
 *            codec is used instead.
 *   Either way this part adds what the OS API does not do by itself:
 *   NULL / length checks against KA_UTF8_MAX_LEN, rejection of a NUL inside
 *   counted input, and a terminated, exactly-sized result.
 *   KA_UTF8_FORCE_PORTABLE (testing only) selects the portable codec on
 *   Windows too, so both implementations can be compared there.
 *   KA_PATH_NO_UTF8 leaves Part 1 out, for a program that already links
 *   another ka_utf8.c (see ka_path.h, "Using it next to ka_utf8").
 *
 * Part 2: paths (ka_path_*).
 *
 * Secure-coding rules applied (SEI CERT C / CWE):
 *   - every public string is length-checked before use (CWE-770);
 *   - every size computation is overflow-checked (INT30-C, MEM07-C);
 *   - every allocation and OS call result is checked (ERR33-C, MEM32-C);
 *   - errno is cleared before the calls whose errno is inspected (ERR30-C);
 *   - retry loops are bounded;
 *   - encoding conversions are strict, never lossy (CWE-176);
 *   - Windows device / namespace / network paths are never opened
 *     (CWE-67, CWE-41, CWE-522);
 *   - comparison fails closed;
 *   - no goto: every helper frees what it allocated before returning an
 *     error, callers free on a single exit; freed pointers are cleared
 *     (MEM01-C).
 */

/* Feature-test macros must come before any system header. */
#if !defined(_WIN32) && !defined(_XOPEN_SOURCE)
#define _XOPEN_SOURCE 700 /* POSIX.1-2008 + XSI: getcwd, realpath(path, NULL) */
#endif

#include "ka_path.h"

/* windows.h first: the SDK expects it before the CRT headers
   (otherwise /analyze reports C28301 in winnt.h). */
#if defined(_WIN32)
#  ifndef WIN32_LEAN_AND_MEAN
#    define WIN32_LEAN_AND_MEAN
#  endif
#  if !defined(_WIN32_WINNT) || _WIN32_WINNT < 0x0601
#    undef _WIN32_WINNT
#    define _WIN32_WINNT 0x0601 /* Win7+: SetThreadErrorMode, WC_ERR_INVALID_CHARS */
#  endif
#  include <windows.h>
#  include <winnetwk.h>   /* WNetGetConnectionW (not in WIN32_LEAN_AND_MEAN) */
#  if defined(_MSC_VER)
#    pragma comment(lib, "mpr.lib")
#  endif
#endif

#include <limits.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#if !defined(_WIN32)
#  include <errno.h>
#  include <fcntl.h>      /* openat, O_DIRECTORY, O_CLOEXEC */
#  include <sys/stat.h>
#  include <unistd.h>
#endif

/* ######################################################################## */
/* Part 1: UTF-8 <-> wchar_t                                                */
/* ######################################################################## */

#if !defined(KA_PATH_NO_UTF8)

#if defined(_WIN32) && !defined(KA_UTF8_FORCE_PORTABLE)
#  define KA_UTF8_USE_WINAPI 1
#else
#  define KA_UTF8_USE_WINAPI 0
#endif

/* Lengths fit an int (Win32 API) and "units + terminator" never overflows. */
typedef char ka_check_max_len[
    ((size_t)KA_UTF8_MAX_LEN < (size_t)INT32_MAX / 8) ? 1 : -1];

/* Implemented per platform below. Arguments are already validated:
   pointers usable, len <= KA_UTF8_MAX_LEN, no NUL among the len units. */
static int platform_to_wide(const char *s, size_t len, wchar_t **out);
static int platform_from_wide(const wchar_t *w, size_t len, char **out);
static int platform_validate(const char *s, size_t len);

#define MAX_CODE_POINT 0x10FFFFu

static int is_surrogate(uint32_t cp)
{
    return cp >= 0xD800u && cp <= 0xDFFFu;
}

/*
 * Decodes one code point from s (avail >= 1 bytes, s[0] != 0).
 * Returns the bytes consumed (1..4), or 0 if the sequence is invalid:
 * bad lead byte, missing/bad continuation, overlong, surrogate, > U+10FFFF.
 * Continuation bytes are read one at a time and the scan stops at the
 * first byte that is not one, so a NUL terminator is never read past.
 */
static size_t utf8_decode(const unsigned char *s, size_t avail, uint32_t *cp)
{
    const unsigned char c = s[0];
    uint32_t v;
    uint32_t min;
    size_t n;
    size_t k;

    if (c < 0x80u) {
        *cp = c;
        return 1;
    }
    if (c >= 0xC2u && c <= 0xDFu) {        /* C0, C1 would be overlong */
        n = 2; v = c & 0x1Fu; min = 0x80u;
    } else if (c >= 0xE0u && c <= 0xEFu) {
        n = 3; v = c & 0x0Fu; min = 0x800u;
    } else if (c >= 0xF0u && c <= 0xF4u) { /* F5.. would be > U+10FFFF */
        n = 4; v = c & 0x07u; min = 0x10000u;
    } else {
        return 0;                          /* continuation or invalid */
    }
    if (n > avail)
        return 0;                          /* truncated sequence */

    for (k = 1; k < n; ++k) {
        if ((s[k] & 0xC0u) != 0x80u)
            return 0;
        v = (v << 6) | (uint32_t)(s[k] & 0x3Fu);
    }
    if (v < min || v > MAX_CODE_POINT || is_surrogate(v))
        return 0;

    *cp = v;
    return n;
}

#if KA_UTF8_USE_WINAPI
/* ======================================================================== */
/* Windows: Win32 converters                                                */
/* ======================================================================== */

static int win_conversion_error(void)
{
    return GetLastError() == ERROR_NO_UNICODE_TRANSLATION ? KA_ERR_ENCODING
                                                          : KA_ERR_SYSTEM;
}

static int platform_to_wide(const char *s, size_t len, wchar_t **out)
{
    wchar_t *w;
    int n = 0;

    /* A zero length is an error for the API: handle "" here. */
    if (len > 0) {
        n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s, (int)len, NULL, 0);
        if (n <= 0)
            return win_conversion_error();
    }

    /* n <= len: a UTF-8 byte never yields more than one UTF-16 unit. */
    w = (wchar_t *)malloc(((size_t)n + 1) * sizeof(*w));
    if (w == NULL)
        return KA_ERR_NO_MEMORY;

    if (n > 0
        && MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s, (int)len, w, n) != n) {
        free(w);
        return win_conversion_error();
    }
    w[n] = L'\0';

    *out = w;
    return KA_OK;
}

static int platform_from_wide(const wchar_t *w, size_t len, char **out)
{
    char *s;
    int n = 0;

    if (len > 0) {
        n = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, w, (int)len,
                                NULL, 0, NULL, NULL);
        if (n <= 0)
            return win_conversion_error();
        if ((size_t)n > (size_t)KA_UTF8_MAX_LEN)
            return KA_ERR_TOO_LONG;
    }

    s = (char *)malloc((size_t)n + 1);
    if (s == NULL)
        return KA_ERR_NO_MEMORY;

    if (n > 0
        && WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, w, (int)len,
                               s, n, NULL, NULL) != n) {
        free(s);
        return win_conversion_error();
    }
    s[n] = '\0';

    *out = s;
    return KA_OK;
}

static int platform_validate(const char *s, size_t len)
{
    /* Measuring pass only: nothing is written or allocated. */
    if (len == 0)
        return KA_OK;
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s, (int)len, NULL, 0) <= 0)
        return win_conversion_error();
    return KA_OK;
}

#else
/* ======================================================================== */
/* Portable strict codec (Linux)                                            */
/* ======================================================================== */

/* wchar_t flavour: UTF-16 code units or UTF-32 code points. */
#if WCHAR_MAX <= 0xFFFF
#  define KA_WCHAR_IS_UTF16 1
#else
#  define KA_WCHAR_IS_UTF16 0
#endif

typedef char ka_check_wchar_size[
    (KA_WCHAR_IS_UTF16 ? sizeof(wchar_t) == 2 : sizeof(wchar_t) >= 4) ? 1 : -1];

static size_t utf8_encoded_len(uint32_t cp)
{
    return cp < 0x80u ? 1 : cp < 0x800u ? 2 : cp < 0x10000u ? 3 : 4;
}

/* cp must be a valid scalar value; returns the bytes written. */
static size_t utf8_encode(uint32_t cp, unsigned char *b)
{
    if (cp < 0x80u) {
        b[0] = (unsigned char)cp;
        return 1;
    }
    if (cp < 0x800u) {
        b[0] = (unsigned char)(0xC0u | (cp >> 6));
        b[1] = (unsigned char)(0x80u | (cp & 0x3Fu));
        return 2;
    }
    if (cp < 0x10000u) {
        b[0] = (unsigned char)(0xE0u | (cp >> 12));
        b[1] = (unsigned char)(0x80u | ((cp >> 6) & 0x3Fu));
        b[2] = (unsigned char)(0x80u | (cp & 0x3Fu));
        return 3;
    }
    b[0] = (unsigned char)(0xF0u | (cp >> 18));
    b[1] = (unsigned char)(0x80u | ((cp >> 12) & 0x3Fu));
    b[2] = (unsigned char)(0x80u | ((cp >> 6) & 0x3Fu));
    b[3] = (unsigned char)(0x80u | (cp & 0x3Fu));
    return 4;
}

/*
 * Decodes one code point from w (avail >= 1 units, w[0] != 0).
 * Returns the units consumed (1, or 2 for a UTF-16 surrogate pair), or 0
 * if invalid.
 */
static size_t wide_decode(const wchar_t *w, size_t avail, uint32_t *cp)
{
#if KA_WCHAR_IS_UTF16
    const uint32_t hi = (uint32_t)(uint16_t)w[0];
    uint32_t lo;

    if (hi >= 0xD800u && hi <= 0xDBFFu) {
        if (avail < 2)
            return 0;                      /* high surrogate at the end */
        lo = (uint32_t)(uint16_t)w[1];
        if (lo < 0xDC00u || lo > 0xDFFFu)
            return 0;                      /* not followed by a low one */
        *cp = 0x10000u + ((hi - 0xD800u) << 10) + (lo - 0xDC00u);
        return 2;
    }
    if (is_surrogate(hi))
        return 0;                          /* lone low surrogate */
    *cp = hi;
    return 1;
#else
    /* long long: valid whether wchar_t is signed or unsigned. */
    const long long v = (long long)w[0];

    (void)avail;
    if (v < 0 || v > (long long)MAX_CODE_POINT || is_surrogate((uint32_t)v))
        return 0;
    *cp = (uint32_t)v;
    return 1;
#endif
}

static size_t wide_encoded_len(uint32_t cp)
{
#if KA_WCHAR_IS_UTF16
    return cp >= 0x10000u ? 2 : 1;
#else
    (void)cp;
    return 1;
#endif
}

/* cp must be a valid scalar value; returns the units written. */
static size_t wide_encode(uint32_t cp, wchar_t *w)
{
#if KA_WCHAR_IS_UTF16
    if (cp >= 0x10000u) {
        cp -= 0x10000u;
        w[0] = (wchar_t)(0xD800u + (cp >> 10));
        w[1] = (wchar_t)(0xDC00u + (cp & 0x3FFu));
        return 2;
    }
#endif
    w[0] = (wchar_t)cp;
    return 1;
}

/* Two passes: validate and measure, then write an exactly-sized buffer. */
static int platform_to_wide(const char *s, size_t len, wchar_t **out)
{
    const unsigned char *u = (const unsigned char *)s;
    wchar_t *w;
    size_t units = 0;
    size_t i = 0;
    size_t j = 0;
    size_t n;
    uint32_t cp;

    while (i < len) {                      /* units <= len: bounded */
        n = utf8_decode(u + i, len - i, &cp);
        if (n == 0)
            return KA_ERR_ENCODING;
        units += wide_encoded_len(cp);
        i += n;
    }

    w = (wchar_t *)malloc((units + 1) * sizeof(*w));
    if (w == NULL)
        return KA_ERR_NO_MEMORY;

    for (i = 0; i < len; i += n) {
        n = utf8_decode(u + i, len - i, &cp);
        j += wide_encode(cp, w + j);
    }
    w[j] = L'\0';

    *out = w;
    return KA_OK;
}

static int platform_from_wide(const wchar_t *w, size_t len, char **out)
{
    unsigned char *b;
    size_t bytes = 0;
    size_t i = 0;
    size_t j = 0;
    size_t n;
    uint32_t cp;

    while (i < len) {
        n = wide_decode(w + i, len - i, &cp);
        if (n == 0)
            return KA_ERR_ENCODING;
        bytes += utf8_encoded_len(cp);
        if (bytes > (size_t)KA_UTF8_MAX_LEN)
            return KA_ERR_TOO_LONG;
        i += n;
    }

    b = (unsigned char *)malloc(bytes + 1);
    if (b == NULL)
        return KA_ERR_NO_MEMORY;

    for (i = 0; i < len; i += n) {
        n = wide_decode(w + i, len - i, &cp);
        j += utf8_encode(cp, b + j);
    }
    b[j] = 0u;

    *out = (char *)b;
    return KA_OK;
}

static int platform_validate(const char *s, size_t len)
{
    const unsigned char *u = (const unsigned char *)s;
    size_t i = 0;
    size_t n;
    uint32_t cp;

    while (i < len) {
        n = utf8_decode(u + i, len - i, &cp);
        if (n == 0)
            return KA_ERR_ENCODING;
        i += n;
    }
    return KA_OK;
}

#endif /* KA_UTF8_USE_WINAPI */

/* ======================================================================== */
/* Public API: argument checks shared by both implementations               */
/* ======================================================================== */

static int utf8_bounded_strlen(const char *s, size_t *len)
{
    size_t i;

    for (i = 0; i <= (size_t)KA_UTF8_MAX_LEN; ++i) {
        if (s[i] == '\0') {
            *len = i;
            return KA_OK;
        }
    }
    return KA_ERR_TOO_LONG;
}

static int utf8_bounded_wcslen(const wchar_t *w, size_t *len)
{
    size_t i;

    for (i = 0; i <= (size_t)KA_UTF8_MAX_LEN; ++i) {
        if (w[i] == L'\0') {
            *len = i;
            return KA_OK;
        }
    }
    return KA_ERR_TOO_LONG;
}

int ka_utf8_to_wide_n(const char *s, size_t len, wchar_t **out)
{
    if (out == NULL)
        return KA_ERR_INVALID_ARG;
    *out = NULL;
    if (s == NULL && len != 0)
        return KA_ERR_INVALID_ARG;
    if (len > (size_t)KA_UTF8_MAX_LEN)
        return KA_ERR_TOO_LONG;
    /* The Win32 API would convert an embedded NUL like any character. */
    if (len != 0 && memchr(s, '\0', len) != NULL)
        return KA_ERR_INVALID_ARG;
    return platform_to_wide(s, len, out);
}

int ka_utf8_to_wide(const char *s, wchar_t **out)
{
    size_t len;
    int st;

    if (out == NULL)
        return KA_ERR_INVALID_ARG;
    *out = NULL;
    if (s == NULL)
        return KA_ERR_INVALID_ARG;
    st = utf8_bounded_strlen(s, &len);
    if (st != KA_OK)
        return st;
    return platform_to_wide(s, len, out);
}

int ka_utf8_from_wide_n(const wchar_t *w, size_t len, char **out)
{
    if (out == NULL)
        return KA_ERR_INVALID_ARG;
    *out = NULL;
    if (w == NULL && len != 0)
        return KA_ERR_INVALID_ARG;
    if (len > (size_t)KA_UTF8_MAX_LEN)
        return KA_ERR_TOO_LONG;
    if (len != 0 && wmemchr(w, L'\0', len) != NULL)
        return KA_ERR_INVALID_ARG;
    return platform_from_wide(w, len, out);
}

int ka_utf8_from_wide(const wchar_t *w, char **out)
{
    size_t len;
    int st;

    if (out == NULL)
        return KA_ERR_INVALID_ARG;
    *out = NULL;
    if (w == NULL)
        return KA_ERR_INVALID_ARG;
    st = utf8_bounded_wcslen(w, &len);
    if (st != KA_OK)
        return st;
    return platform_from_wide(w, len, out);
}

int ka_utf8_validate(const char *s)
{
    size_t len;
    int st;

    if (s == NULL)
        return KA_ERR_INVALID_ARG;
    st = utf8_bounded_strlen(s, &len);
    if (st != KA_OK)
        return st;
    return platform_validate(s, len);
}

/*
 * Code points that must not reach a log line as is: C0/C1 controls and
 * DEL (terminal escape sequences, forged line breaks), Unicode line and
 * paragraph separators, and bidirectional overrides/isolates that make a
 * line display in another order than it is stored ("Trojan Source").
 */
static int is_unsafe_for_display(uint32_t cp)
{
    return cp < 0x20u
        || (cp >= 0x7Fu && cp <= 0x9Fu)
        || cp == 0x2028u || cp == 0x2029u
        || (cp >= 0x202Au && cp <= 0x202Eu)
        || (cp >= 0x2066u && cp <= 0x2069u);
}

int ka_utf8_sanitize(char *dst, size_t size, const char *src)
{
    const unsigned char *u = (const unsigned char *)src;
    size_t i = 0;
    size_t j = 0;
    size_t n;
    size_t k;
    uint32_t cp;

    if (dst == NULL || size == 0)
        return KA_ERR_INVALID_ARG;
    dst[0] = '\0';
    if (src == NULL)
        return KA_ERR_INVALID_ARG;

    /* src is read only as far as dst can hold, so it needs no length. */
    while (u[i] != 0u) {
        n = utf8_decode(u + i, 4, &cp);    /* stops at the terminator */
        if (n == 0 || is_unsafe_for_display(cp)) {
            if (j + 1 >= size)
                break;
            dst[j++] = '?';
            i += (n == 0) ? 1 : n;         /* invalid: skip one byte */
            continue;
        }
        if (j + n >= size)
            break;                         /* never split a character */
        for (k = 0; k < n; ++k)
            dst[j++] = (char)u[i + k];
        i += n;
    }
    dst[j] = '\0';
    return u[i] != 0u ? KA_ERR_TOO_LONG : KA_OK;
}

void ka_utf8_free(char **s)
{
    if (s != NULL) {
        free(*s);
        *s = NULL;
    }
}

void ka_wide_free(wchar_t **w)
{
    if (w != NULL) {
        free(*w);
        *w = NULL;
    }
}

#endif /* !KA_PATH_NO_UTF8 */

/* ######################################################################## */
/* Part 2: paths                                                            */
/* ######################################################################## */

/* KA_PATH_MAX_LEN must fit an int (Win32 length arguments) with room for +1. */
typedef char ka_static_assert_max_len[(KA_PATH_MAX_LEN > 0 && KA_PATH_MAX_LEN < INT_MAX / 4) ? 1 : -1];

/* Upper bound on "size changed, ask again" loops around OS calls. */
#define KA_MAX_RETRIES 4

/* ------------------------------------------------------------------------ */
/* Common helpers                                                           */
/* ------------------------------------------------------------------------ */

/* Length of s, reading at most KA_PATH_MAX_LEN + 1 bytes. */
static int bounded_len(const char *s, size_t *len)
{
    size_t i;

    for (i = 0; i <= (size_t)KA_PATH_MAX_LEN; ++i) {
        if (s[i] == '\0') {
            *len = i;
            return KA_PATH_OK;
        }
    }
    return KA_PATH_ETOOLONG;
}

/* Validates a path argument: not NULL, not empty, not too long. */
static int check_path_arg(const char *path, size_t *len)
{
    int st;

    *len = 0;
    if (path == NULL)
        return KA_PATH_EINVAL;
    st = bounded_len(path, len);
    if (st != KA_PATH_OK)
        return st;
    return *len == 0 ? KA_PATH_EINVAL : KA_PATH_OK;
}

void ka_path_free(char **path)
{
    if (path != NULL) {
        free(*path);
        *path = NULL;
    }
}

const char *ka_path_strerror(int status)
{
    switch (status) {
    case KA_PATH_EINVAL:       return "invalid argument (NULL, empty or forbidden characters)";
    case KA_PATH_ETOOLONG:     return "path too long";
    case KA_PATH_EUNSUPPORTED: return "device or namespace path not supported";
    default:                   return ka_err_str(status); /* shared wording */
    }
}

static int is_sep(char c)
{
#if defined(_WIN32)
    return c == '\\' || c == '/';
#else
    return c == '/';
#endif
}

const char *ka_path_basename(const char *path)
{
    size_t i;
    size_t base = 0;

    if (path == NULL)
        return NULL;

    for (i = 0; path[i] != '\0'; ++i) {
        if (i >= (size_t)KA_PATH_MAX_LEN)
            return NULL;
#if defined(_WIN32)
        if (is_sep(path[i]) || path[i] == ':')
#else
        if (is_sep(path[i]))
#endif
            base = i + 1;
    }
    return path + base;
}

#if defined(_WIN32)
/* ======================================================================== */
/* Windows                                                                  */
/* ======================================================================== */

/* malloc(count * elem) with overflow check; NULL on overflow or failure. */
static void *alloc_array(size_t count, size_t elem)
{
    if (count == 0 || elem == 0 || count > SIZE_MAX / elem)
        return NULL;
    return malloc(count * elem);
}

static int wis_sep(wchar_t c)
{
    return c == L'\\' || c == L'/';
}

static int wis_drive_letter(wchar_t c)
{
    return (c >= L'A' && c <= L'Z') || (c >= L'a' && c <= L'z');
}

/* Strict UTF-8 -> UTF-16, see Part 1. len was checked by the caller. */
static int to_wide(const char *s, size_t len, wchar_t **out)
{
    return ka_utf8_to_wide_n(s, len, out);
}

/*
 * UTF-16 -> strict UTF-8, see Part 1 (never lossy: an unpaired surrogate
 * is an error, so two different files cannot produce the same string).
 * The result must also respect this module's own KA_PATH_MAX_LEN.
 */
static int to_utf8(const wchar_t *w, char **out)
{
    size_t len;
    int st = ka_utf8_from_wide(w, out);

    if (st == KA_OK && bounded_len(*out, &len) != KA_OK) {
        ka_utf8_free(out);
        return KA_PATH_ETOOLONG;
    }
    return st;
}

/* Characters 1..31 are invalid in Win32 file names. */
static int has_control_chars(const wchar_t *w)
{
    for (; *w != L'\0'; ++w) {
        if (*w < 0x20)
            return 1;
    }
    return 0;
}

/* "\\.\..." or "\\?\..." : Win32 device / NT namespace, never a plain file. */
static int is_device_path(const wchar_t *p)
{
    return wis_sep(p[0]) && wis_sep(p[1])
        && (p[2] == L'.' || p[2] == L'?')
        && (p[3] == L'\0' || wis_sep(p[3]));
}

/* "\\server\share..." that is not a device path. */
static int is_unc_path(const wchar_t *p)
{
    return wis_sep(p[0]) && wis_sep(p[1]) && !is_device_path(p);
}

/*
 * "\\?\C:\x" -> "C:\x", "\\?\UNC\srv\share" -> "\\srv\share" (in place).
 * Anything else under "\\?\" (Volume{GUID}, GLOBALROOT...) is left as is and
 * later refused by is_device_path().
 */
static void strip_long_prefix(wchar_t *p)
{
    const size_t len = wcslen(p);

    if (len >= 8 && wcsncmp(p, L"\\\\?\\UNC\\", 8) == 0) {
        memmove(p + 2, p + 8, (len - 8 + 1) * sizeof(*p)); /* keep "\\" */
    } else if (len >= 6 && wcsncmp(p, L"\\\\?\\", 4) == 0
               && wis_drive_letter(p[4]) && p[5] == L':') {
        memmove(p, p + 4, (len - 4 + 1) * sizeof(*p));
    }
}

/* Length of the root that must never be trimmed: "C:\" or "\\srv\share". */
static size_t root_len(const wchar_t *p, size_t len)
{
    size_t i;
    int seps = 0;

    if (len >= 3 && wis_drive_letter(p[0]) && p[1] == L':' && wis_sep(p[2]))
        return 3;

    if (len >= 2 && wis_sep(p[0]) && wis_sep(p[1])) {
        for (i = 2; i < len; ++i) {
            if (wis_sep(p[i]) && ++seps == 2)
                return i;
        }
        return len;
    }
    return 0;
}

static void trim_trailing_seps(wchar_t *p)
{
    size_t len = wcslen(p);
    const size_t root = root_len(p, len);

    while (len > root && wis_sep(p[len - 1]))
        p[--len] = L'\0';
}

/*
 * GetFullPathNameW: makes the path absolute against the current directory
 * (or the per-drive directory for "X:foo"), resolves "." / "..", and turns
 * '/' into '\'. Pure string work: no file system or network access.
 */
static int full_path(const wchar_t *in, wchar_t **out)
{
    DWORD size;
    DWORD len;
    wchar_t *buf;
    int tries;

    *out = NULL;
    size = GetFullPathNameW(in, 0, NULL, NULL);
    for (tries = 0; size != 0 && tries < KA_MAX_RETRIES; ++tries) {
        buf = (wchar_t *)alloc_array((size_t)size, sizeof(*buf));
        if (buf == NULL)
            return KA_PATH_ENOMEM;
        len = GetFullPathNameW(in, size, buf, NULL);
        if (len != 0 && len < size) {
            *out = buf;
            return KA_PATH_OK;
        }
        free(buf);
        size = len; /* 0: failure; otherwise cwd changed and grew: retry */
    }
    return KA_PATH_ESYSTEM;
}

/*
 * Reserved DOS device names (CON, PRN, AUX, NUL, COM0-9, LPT0-9 and the
 * superscript-digit variants, CONIN$, CONOUT$), with or without extension
 * and trailing dots/spaces. Recent Windows no longer rewrites "C:\x\CON" to
 * "\\.\CON" in GetFullPathNameW, so the last component is checked here to
 * make sure such a path is never opened (opening COM1 would grab the port).
 */
static int is_reserved_device_name(const wchar_t *path)
{
    static const wchar_t *const fixed[] = {
        L"CON", L"PRN", L"AUX", L"NUL", L"CONIN$", L"CONOUT$"
    };
    const wchar_t *name = path;
    const wchar_t *p;
    size_t len = 0;
    size_t i;
    wchar_t d;

    /* path is a full path: its only drive colon is followed by '\', so a
       later ':' introduces a stream ("aux:x") and is not a separator. */
    for (p = path; *p != L'\0'; ++p) {
        if (wis_sep(*p))
            name = p + 1;
    }
    /* Stem: up to the first '.' or ':' (stream), trailing spaces removed. */
    while (name[len] != L'\0' && name[len] != L'.' && name[len] != L':')
        ++len;
    while (len > 0 && name[len - 1] == L' ')
        --len;

    for (i = 0; i < sizeof(fixed) / sizeof(fixed[0]); ++i) {
        if (CompareStringOrdinal(name, (int)len, fixed[i], -1, TRUE) == CSTR_EQUAL)
            return 1;
    }
    if (len == 4
        && (CompareStringOrdinal(name, 3, L"COM", 3, TRUE) == CSTR_EQUAL
            || CompareStringOrdinal(name, 3, L"LPT", 3, TRUE) == CSTR_EQUAL)) {
        d = name[3];
        if ((d >= L'0' && d <= L'9') || d == 0x00B9 || d == 0x00B2 || d == 0x00B3)
            return 1;
    }
    return 0;
}

/*
 * Only local volumes are opened. Network paths are skipped so a path
 * argument can never trigger SMB authentication (credential leak) or a hang
 * on an unreachable server; unknown drives are skipped as well.
 */
static int fs_access_allowed(const wchar_t *full)
{
    wchar_t root[4];

    if (!(wis_drive_letter(full[0]) && full[1] == L':' && full[2] == L'\\'))
        return 0; /* UNC or anything else */

    root[0] = full[0];
    root[1] = L':';
    root[2] = L'\\';
    root[3] = L'\0';

    switch (GetDriveTypeW(root)) {
    case DRIVE_FIXED:
    case DRIVE_REMOVABLE:
    case DRIVE_CDROM:
    case DRIVE_RAMDISK:
        return 1;
    default: /* DRIVE_REMOTE, DRIVE_UNKNOWN, DRIVE_NO_ROOT_DIR */
        return 0;
    }
}

/*
 * Paths of MAX_PATH characters or more can only be opened with the "\\?\"
 * prefix unless the process is long-path aware. Returns a newly allocated
 * prefixed copy for such a local drive path, or NULL when the path is
 * short enough (or memory is short: the open then fails like a missing
 * file and the lexical form is kept).
 */
static wchar_t *long_form_alloc(const wchar_t *full)
{
    const size_t len = wcslen(full);
    wchar_t *p;

    if (len < MAX_PATH - 12 || !wis_drive_letter(full[0]) || full[1] != L':')
        return NULL;
    p = (wchar_t *)alloc_array(len + 5, sizeof(*p));
    if (p == NULL)
        return NULL;
    memcpy(p, L"\\\\?\\", 4 * sizeof(*p));
    memcpy(p + 4, full, (len + 1) * sizeof(*p));
    return p;
}

/*
 * Opens a local file or directory for queries only.
 * Zero access rights: works on running executables and directories.
 * SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION: should the target ever
 * be a pipe server, it cannot impersonate this process. Anything that is
 * not a disk file is closed and refused.
 */
static HANDLE open_local(const wchar_t *full)
{
    wchar_t *lf = long_form_alloc(full);
    HANDLE h;

    h = CreateFileW(lf != NULL ? lf : full, 0,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    NULL, OPEN_EXISTING,
                    FILE_FLAG_BACKUP_SEMANTICS | SECURITY_SQOS_PRESENT
                        | SECURITY_IDENTIFICATION,
                    NULL);
    free(lf);
    if (h != INVALID_HANDLE_VALUE && GetFileType(h) != FILE_TYPE_DISK) {
        CloseHandle(h);
        SetLastError(ERROR_INVALID_HANDLE);
        h = INVALID_HANDLE_VALUE;
    }
    return h;
}

/* Real on-disk name through an open handle. */
static int final_path(const wchar_t *full, wchar_t **out)
{
    const DWORD name_flags = FILE_NAME_NORMALIZED | VOLUME_NAME_DOS;
    HANDLE h;
    DWORD size;
    DWORD len;
    wchar_t *buf = NULL;
    int st = KA_PATH_ESYSTEM;
    int tries;

    *out = NULL;

    h = open_local(full);
    if (h == INVALID_HANDLE_VALUE)
        return KA_PATH_ESYSTEM;

    size = GetFinalPathNameByHandleW(h, NULL, 0, name_flags);
    for (tries = 0; size != 0 && tries < KA_MAX_RETRIES; ++tries) {
        buf = (wchar_t *)alloc_array((size_t)size, sizeof(*buf));
        if (buf == NULL) {
            st = KA_PATH_ENOMEM;
            break;
        }
        len = GetFinalPathNameByHandleW(h, buf, size, name_flags);
        if (len != 0 && len < size) {
            st = KA_PATH_OK;
            break;
        }
        free(buf);
        buf = NULL;
        size = len;
    }
    CloseHandle(h);

    if (st == KA_PATH_OK)
        *out = buf;
    return st;
}

/* Expands 8.3 names when the handle route failed (e.g. access denied). */
static int long_path(const wchar_t *full, wchar_t **out)
{
    wchar_t *lf = long_form_alloc(full);
    const wchar_t *in = (lf != NULL) ? lf : full;
    DWORD size;
    DWORD len;
    wchar_t *buf;
    int st = KA_PATH_ESYSTEM;
    int tries;

    *out = NULL;
    size = GetLongPathNameW(in, NULL, 0);
    for (tries = 0; size != 0 && tries < KA_MAX_RETRIES; ++tries) {
        buf = (wchar_t *)alloc_array((size_t)size, sizeof(*buf));
        if (buf == NULL) {
            st = KA_PATH_ENOMEM;
            break;
        }
        len = GetLongPathNameW(in, buf, size);
        if (len != 0 && len < size) {
            *out = buf;            /* "\\?\" kept: stripped by the caller */
            st = KA_PATH_OK;
            break;
        }
        free(buf);
        size = len;
    }
    free(lf);
    return st;
}

/*
 * Mapped network drive "Z:\x" -> "\\server\share\x", so that a path given
 * either way compares equal. WNetGetConnectionW reads the local redirector
 * state; it does not contact the server. Returns KA_PATH_OK with *full
 * unchanged when the drive is not a mapped network drive.
 */
static int remote_drive_to_unc(wchar_t **full)
{
    wchar_t drive[3];
    wchar_t remote[1024];
    DWORD rlen = (DWORD)(sizeof(remote) / sizeof(remote[0]));
    DWORD rc;
    size_t lr, lt;
    wchar_t *unc;

    if (!(wis_drive_letter((*full)[0]) && (*full)[1] == L':'))
        return KA_PATH_OK;
    drive[0] = (*full)[0];
    drive[1] = L':';
    drive[2] = L'\0';

    rc = WNetGetConnectionW(drive, remote, &rlen);
    if ((rc != NO_ERROR && rc != ERROR_CONNECTION_UNAVAIL)
        || !(wis_sep(remote[0]) && wis_sep(remote[1])))
        return KA_PATH_OK;
    remote[(sizeof(remote) / sizeof(remote[0])) - 1] = L'\0';

    lr = wcslen(remote);
    lt = wcslen(*full + 2);                 /* rest after "Z:" */
    unc = (wchar_t *)alloc_array(lr + lt + 1, sizeof(*unc));
    if (unc == NULL)
        return KA_PATH_ENOMEM;
    memcpy(unc, remote, lr * sizeof(*unc));
    memcpy(unc + lr, *full + 2, (lt + 1) * sizeof(*unc));
    free(*full);
    *full = unc;
    return KA_PATH_OK;
}

/* Strict wide copy of the input: no control characters, "\\?\" prefix
   dropped (so ".." is normalized like any other path), no device path. */
static int prepare_input(const char *path, size_t len, wchar_t **out)
{
    wchar_t *w = NULL;
    int st;

    *out = NULL;
    st = to_wide(path, len, &w);
    if (st != KA_PATH_OK)
        return st;

    if (has_control_chars(w)) {
        st = KA_PATH_EINVAL;
    } else {
        strip_long_prefix(w);
        if (is_device_path(w))
            st = KA_PATH_EUNSUPPORTED;
    }

    if (st != KA_PATH_OK) {
        free(w);
        return st;
    }
    *out = w;
    return KA_PATH_OK;
}

/* Absolute lexical path. Reserved names (CON, NUL, COM1, ...) come back
   from GetFullPathNameW as "\\.\NAME" and are refused here. */
static int lexical_path(const wchar_t *in, wchar_t **out)
{
    wchar_t *full = NULL;
    int st;

    *out = NULL;
    st = full_path(in, &full);
    if (st != KA_PATH_OK)
        return st;

    if (is_device_path(full)) {
        free(full);
        return KA_PATH_EUNSUPPORTED;
    }
    *out = full;
    return KA_PATH_OK;
}

/*
 * Replaces *full with the on-disk name if the file exists on a local
 * volume. A missing file, a network path or a reserved name keeps the
 * lexical form; only running out of memory is an error.
 */
static int canonicalize(wchar_t **full)
{
    wchar_t *real = NULL;
    DWORD old_mode = 0;
    BOOL mode_set;
    int st;

    if (wis_drive_letter((*full)[0]) && (*full)[1] == L':') {
        wchar_t root[4] = { (*full)[0], L':', L'\\', L'\0' };
        if (GetDriveTypeW(root) == DRIVE_REMOTE)
            return remote_drive_to_unc(full); /* never opened */
    }
    if (is_unc_path(*full) || is_reserved_device_name(*full)
        || !fs_access_allowed(*full))
        return KA_PATH_OK;

    /* No "insert a disk" dialog for an empty removable drive. */
    mode_set = SetThreadErrorMode(SEM_FAILCRITICALERRORS
                                  | SEM_NOOPENFILEERRORBOX, &old_mode);
    st = final_path(*full, &real);
    if (st != KA_PATH_OK && st != KA_PATH_ENOMEM)
        st = long_path(*full, &real);
    if (mode_set)
        (void)SetThreadErrorMode(old_mode, NULL);

    if (st == KA_PATH_ENOMEM)
        return st;
    if (st != KA_PATH_OK)
        return KA_PATH_OK;            /* file does not exist: keep lexical */

    strip_long_prefix(real);
    if (is_device_path(real)) {
        /* A volume without a drive letter has no DOS name: keep the
           lexical form rather than return a namespace path. */
        free(real);
    } else {
        free(*full);
        *full = real;
    }
    return KA_PATH_OK;
}

/*
 * Each step frees what it allocated when it fails, so this function needs
 * no goto: it runs the steps while the status is OK and frees the two
 * buffers it owns on its single exit.
 */
static int resolve_wide(const char *path, int canonical, wchar_t **out)
{
    wchar_t *wpath = NULL;
    wchar_t *full = NULL;
    size_t len = 0;
    int st;

    *out = NULL;
    st = check_path_arg(path, &len);
    if (st == KA_PATH_OK)
        st = prepare_input(path, len, &wpath);
    if (st == KA_PATH_OK)
        st = lexical_path(wpath, &full);
    if (st == KA_PATH_OK && canonical)
        st = canonicalize(&full);
    free(wpath);

    if (st != KA_PATH_OK) {
        free(full);
        return st;
    }
    trim_trailing_seps(full);
    *out = full;
    return KA_PATH_OK;
}

static int resolve(const char *path, char **out, int canonical)
{
    wchar_t *full = NULL;
    int st;

    if (out == NULL)
        return KA_PATH_EINVAL;
    *out = NULL;

    st = resolve_wide(path, canonical, &full);
    if (st == KA_PATH_OK)
        st = to_utf8(full, out);      /* leaves *out NULL on failure */
    free(full);
    return st;
}

/* FILE_ID_INFO / FileIdInfo (Windows 8+), declared here so that the
   module still builds and runs with _WIN32_WINNT 0x0601. */
typedef struct ka_file_id_info {
    ULONGLONG VolumeSerialNumber;
    BYTE      Identifier[16];
} ka_file_id_info;
#define KA_FILE_ID_INFO_CLASS 18

int ka_path_file_id(const char *path, ka_file_id *out)
{
    wchar_t *full = NULL;
    ka_file_id_info fid;
    BY_HANDLE_FILE_INFORMATION bh;
    HANDLE h;
    DWORD old_mode = 0;
    BOOL mode_set;
    int st;

    if (out == NULL)
        return KA_PATH_EINVAL;
    memset(out, 0, sizeof(*out));

    st = resolve_wide(path, 1, &full);
    if (st != KA_PATH_OK)
        return st;

    /* Same rule as canonicalization: network, device and reserved names
       are never opened. */
    if (is_unc_path(full) || is_reserved_device_name(full) || !fs_access_allowed(full)) {
        free(full);
        return KA_ERR_UNSUPPORTED;
    }

    mode_set = SetThreadErrorMode(SEM_FAILCRITICALERRORS
                                  | SEM_NOOPENFILEERRORBOX, &old_mode);
    h = open_local(full);
    if (h == INVALID_HANDLE_VALUE) {
        st = ka_err_from_os(ka_os_error_last());
        if (st == KA_OK)
            st = KA_PATH_ESYSTEM;
    } else {
        if (GetFileInformationByHandleEx(h, (FILE_INFO_BY_HANDLE_CLASS)KA_FILE_ID_INFO_CLASS,
                                         &fid, (DWORD)sizeof(fid))) {
            out->volume = fid.VolumeSerialNumber;
            memcpy(out->file, fid.Identifier, sizeof(out->file));
        } else if (GetFileInformationByHandle(h, &bh)) {
            /* Windows 7 / file systems without 128-bit IDs. */
            ULONGLONG idx = ((ULONGLONG)bh.nFileIndexHigh << 32) | bh.nFileIndexLow;
            out->volume = bh.dwVolumeSerialNumber;
            memcpy(out->file, &idx, sizeof(idx));
        } else {
            st = KA_PATH_ESYSTEM;
        }
        CloseHandle(h);
    }
    if (mode_set)
        (void)SetThreadErrorMode(old_mode, NULL);

    free(full);
    return st;
}

int ka_path_is_absolute(const char *path)
{
    if (path == NULL)
        return 0;
    if (((path[0] >= 'A' && path[0] <= 'Z') || (path[0] >= 'a' && path[0] <= 'z'))
        && path[1] == ':' && is_sep(path[2]))
        return 1;
    return is_sep(path[0]) && is_sep(path[1]);
}

int ka_path_equal(const char *a, const char *b)
{
    wchar_t *wa = NULL;
    wchar_t *wb = NULL;
    size_t la, lb;
    int eq = 0;

    if (check_path_arg(a, &la) != KA_PATH_OK || check_path_arg(b, &lb) != KA_PATH_OK)
        return 0;

    /* Fail closed: an unconvertible string is never "equal". */
    if (to_wide(a, la, &wa) == KA_PATH_OK && to_wide(b, lb, &wb) == KA_PATH_OK) {
        /* Ordinal, case-insensitive: the same rule NTFS uses for names. */
        eq = CompareStringOrdinal(wa, -1, wb, -1, TRUE) == CSTR_EQUAL;
    }
    free(wa);
    free(wb);
    return eq;
}

int ka_path_is_under(const char *parent, const char *child)
{
    wchar_t *wp = NULL;
    wchar_t *wc = NULL;
    size_t lp, lc;
    int under = 0;

    if (check_path_arg(parent, &lp) != KA_PATH_OK || check_path_arg(child, &lc) != KA_PATH_OK)
        return 0;

    if (to_wide(parent, lp, &wp) == KA_PATH_OK && to_wide(child, lc, &wc) == KA_PATH_OK) {
        size_t np = wcslen(wp);
        size_t nc = wcslen(wc);
        /* "C:\" ends with a separator; "C:\dir" needs one after it. */
        int ends_sep = np > 0 && wis_sep(wp[np - 1]);
        if (np > 0 && nc > np && (ends_sep || wis_sep(wc[np]))
            && np <= (size_t)INT_MAX)
            under = CompareStringOrdinal(wc, (int)np, wp, (int)np, TRUE) == CSTR_EQUAL;
    }
    free(wp);
    free(wc);
    return under;
}

int ka_path_is_dir(const char *path)
{
    wchar_t *full = NULL;
    wchar_t *lf;
    DWORD attr = INVALID_FILE_ATTRIBUTES;
    DWORD old_mode = 0;
    BOOL mode_set;

    if (resolve_wide(path, 0, &full) != KA_PATH_OK)
        return 0;
    if (!is_unc_path(full) && !is_reserved_device_name(full) && fs_access_allowed(full)) {
        mode_set = SetThreadErrorMode(SEM_FAILCRITICALERRORS
                                      | SEM_NOOPENFILEERRORBOX, &old_mode);
        lf = long_form_alloc(full);
        attr = GetFileAttributesW(lf != NULL ? lf : full);
        free(lf);
        if (mode_set)
            (void)SetThreadErrorMode(old_mode, NULL);
    }
    free(full);
    return attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY) != 0;
}

#else
/* ======================================================================== */
/* Linux / POSIX                                                            */
/* ======================================================================== */

/* Takes ownership of s: hands it to *out if short enough, else frees it. */
static int px_finish(char *s, char **out)
{
    size_t len;

    if (bounded_len(s, &len) != KA_PATH_OK) {
        free(s);
        return KA_PATH_ETOOLONG;
    }
    *out = s;
    return KA_PATH_OK;
}

/* Newly allocated cwd; buffer never grows past KA_PATH_MAX_LEN + 1. */
static int px_getcwd(char **out)
{
    const size_t cap = (size_t)KA_PATH_MAX_LEN + 1;
    size_t size = 256;
    char *buf;
    int err;

    *out = NULL;
    for (;;) {
        buf = (char *)malloc(size);
        if (buf == NULL)
            return KA_PATH_ENOMEM;

        errno = 0;
        if (getcwd(buf, size) != NULL) {
            *out = buf;
            return KA_PATH_OK;
        }
        err = errno;                /* free() must not hide it */
        free(buf);
        errno = err;

        if (err != ERANGE)
            return KA_PATH_ESYSTEM; /* e.g. cwd deleted (ENOENT), EACCES */
        if (size >= cap)
            return KA_PATH_ETOOLONG;
        size = (size > cap / 2) ? cap : size * 2;
    }
}

/* Absolute path, not yet normalized: "<cwd>/<path>" or a copy of path. */
static int px_make_absolute(const char *path, size_t lp, char **out)
{
    char *cwd = NULL;
    char *buf;
    size_t lc;
    int st;

    *out = NULL;

    if (path[0] != '/') {
        st = px_getcwd(&cwd);
        if (st != KA_PATH_OK)
            return st;
        lc = strlen(cwd); /* bounded by px_getcwd */
    } else {
        lc = 0;
    }

    if (lp > SIZE_MAX - 2 || lc > SIZE_MAX - 2 - lp) {
        free(cwd);
        return KA_PATH_ETOOLONG;
    }

    buf = (char *)malloc(lc + 1 + lp + 1);
    if (buf == NULL) {
        free(cwd);
        return KA_PATH_ENOMEM;
    }

    if (cwd != NULL) {
        memcpy(buf, cwd, lc);
        buf[lc] = '/';
        memcpy(buf + lc + 1, path, lp + 1);
        free(cwd);
    } else {
        memcpy(buf, path, lp + 1);
    }

    *out = buf;
    return KA_PATH_OK;
}

/*
 * In-place lexical normalization of an absolute path: drops "." and empty
 * components, applies ".." (never above "/"), no trailing '/'.
 * Invariant w <= r: the write position never passes the read position.
 */
static void px_normalize(char *p)
{
    size_t r = 0; /* read index  */
    size_t w = 1; /* write index, p[0] is '/' */
    size_t start, len;

    if (p == NULL || p[0] != '/')
        return;

    while (p[r] != '\0') {
        while (p[r] == '/')
            ++r;
        if (p[r] == '\0')
            break;

        start = r;
        while (p[r] != '\0' && p[r] != '/')
            ++r;
        len = r - start;

        if (len == 1 && p[start] == '.')
            continue;
        if (len == 2 && p[start] == '.' && p[start + 1] == '.') {
            while (w > 1 && p[w - 1] != '/')
                --w;
            if (w > 1)
                --w;
            continue;
        }
        if (w > 1)
            p[w++] = '/';
        memmove(p + w, p + start, len);
        w += len;
    }
    p[w] = '\0';
}

/*
 * The file does not exist: resolve its parent directory instead and append
 * the last component, so a symlinked directory still matches.
 * norm must already be normalized; on any failure *out stays NULL.
 */
static int px_realpath_parent(const char *norm, char **out)
{
    const char *name = strrchr(norm, '/');
    char *dir;
    char *rdir;
    char *buf;
    size_t ld, ln;

    *out = NULL;
    if (name == NULL || name == norm) /* "/" or "/x": nothing to resolve */
        return KA_PATH_ESYSTEM;

    ld = (size_t)(name - norm);
    dir = (char *)malloc(ld + 1);
    if (dir == NULL)
        return KA_PATH_ENOMEM;
    memcpy(dir, norm, ld);
    dir[ld] = '\0';

    errno = 0;
    rdir = realpath(dir, NULL);
    free(dir);
    if (rdir == NULL)
        return errno == ENOMEM ? KA_PATH_ENOMEM : KA_PATH_ESYSTEM;

    ++name; /* skip '/' */
    ld = strlen(rdir); /* realpath result is at most PATH_MAX */
    ln = strlen(name); /* bounded: name is inside norm */
    if (ln > SIZE_MAX - 2 || ld > SIZE_MAX - 2 - ln) {
        free(rdir);
        return KA_PATH_ETOOLONG;
    }

    buf = (char *)malloc(ld + 1 + ln + 1);
    if (buf == NULL) {
        free(rdir);
        return KA_PATH_ENOMEM;
    }
    memcpy(buf, rdir, ld);
    if (ld == 1) {          /* rdir is "/" */
        memcpy(buf + 1, name, ln + 1);
    } else {
        buf[ld] = '/';
        memcpy(buf + ld + 1, name, ln + 1);
    }
    free(rdir);

    *out = buf;
    return KA_PATH_OK;
}

static int resolve(const char *path, char **out, int canonical)
{
    char *abs = NULL;
    char *real = NULL;
    size_t len;
    int st;

    if (out == NULL)
        return KA_PATH_EINVAL;
    *out = NULL;

    st = check_path_arg(path, &len);
    if (st != KA_PATH_OK)
        return st;

    st = px_make_absolute(path, len, &abs);
    if (st != KA_PATH_OK)
        return st;

    if (canonical) {
        /* realpath() on the raw path: ".." must follow symlinks as the
           kernel does, which lexical normalization cannot know about.
           realpath only stats and reads links; it never opens the file. */
        errno = 0;
        real = realpath(abs, NULL);
        if (real != NULL) {
            free(abs);
            return px_finish(real, out);
        }
        if (errno == ENOMEM) {
            free(abs);
            return KA_PATH_ENOMEM;
        }
    }

    px_normalize(abs);

    if (canonical) {
        /* Missing file: resolve its parent directory instead. */
        st = px_realpath_parent(abs, &real);
        if (st == KA_PATH_ENOMEM) {
            free(abs);
            return st;
        }
        if (st == KA_PATH_OK) {
            free(abs);
            abs = real;
        }
    }

    return px_finish(abs, out);
}

/*
 * stat() for a path longer than PATH_MAX: walks it one directory at a time
 * with openat(), so that no single call sees more than one component.
 * Symlinks and ".." are still followed by the kernel, as stat() would.
 */
static int px_stat_long(char *abs, struct stat *st)
{
    char *comp = abs + 1;     /* abs starts with '/' */
    char *next;
    int dirfd;
    int fd;
    int rc;
    int err;

    dirfd = open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dirfd < 0)
        return -1;

    for (;;) {
        while (*comp == '/')
            ++comp;
        next = strchr(comp, '/');
        while (next != NULL && next[1] == '/')
            ++next;               /* "a//b": treat as one separator */
        if (next == NULL || next[1] == '\0')
            break;                /* comp is the last component */
        *next = '\0';
        fd = openat(dirfd, comp, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        *next = '/';
        err = errno;
        (void)close(dirfd);
        if (fd < 0) {
            errno = err;
            return -1;
        }
        dirfd = fd;
        comp = next + 1;
    }

    if (*comp == '\0')
        rc = fstat(dirfd, st);    /* path ended with '/' */
    else
        rc = fstatat(dirfd, comp, st, 0);
    err = errno;
    (void)close(dirfd);
    errno = err;
    return rc;
}

int ka_path_file_id(const char *path, ka_file_id *out)
{
    struct stat sb;
    char *abs = NULL;
    size_t len;
    int st;
    int rc;

    if (out == NULL)
        return KA_PATH_EINVAL;
    memset(out, 0, sizeof(*out));

    st = check_path_arg(path, &len);
    if (st != KA_PATH_OK)
        return st;

    /* Raw absolute path, NOT lexically normalized: ".." after a symlink
       must be resolved by the kernel. stat() follows symlinks, including
       /proc/<pid>/exe, which works even for a deleted executable. */
    st = px_make_absolute(path, len, &abs);
    if (st != KA_PATH_OK)
        return st;

    errno = 0;
    rc = stat(abs, &sb);
    if (rc != 0 && errno == ENAMETOOLONG)
        rc = px_stat_long(abs, &sb);
    if (rc != 0) {
        st = ka_err_from_os(ka_os_error_last());
        free(abs);
        return st == KA_OK ? KA_PATH_ESYSTEM : st;
    }
    free(abs);

    out->volume = (unsigned long long)sb.st_dev;
    memcpy(out->file, &sb.st_ino,
           sizeof(sb.st_ino) < sizeof(out->file) ? sizeof(sb.st_ino) : sizeof(out->file));
    return KA_PATH_OK;
}

int ka_path_is_absolute(const char *path)
{
    return path != NULL && path[0] == '/';
}

int ka_path_equal(const char *a, const char *b)
{
    size_t la, lb;

    if (check_path_arg(a, &la) != KA_PATH_OK || check_path_arg(b, &lb) != KA_PATH_OK)
        return 0;
    return la == lb && memcmp(a, b, la) == 0;
}

int ka_path_is_under(const char *parent, const char *child)
{
    size_t lp, lc;

    if (check_path_arg(parent, &lp) != KA_PATH_OK || check_path_arg(child, &lc) != KA_PATH_OK)
        return 0;
    if (lc <= lp || memcmp(parent, child, lp) != 0)
        return 0;
    return parent[lp - 1] == '/' || child[lp] == '/';
}

int ka_path_is_dir(const char *path)
{
    struct stat sb;
    char *abs = NULL;
    size_t len;
    int rc;

    if (check_path_arg(path, &len) != KA_PATH_OK
        || px_make_absolute(path, len, &abs) != KA_PATH_OK)
        return 0;
    rc = stat(abs, &sb);
    if (rc != 0 && errno == ENAMETOOLONG)
        rc = px_stat_long(abs, &sb);
    free(abs);
    return rc == 0 && S_ISDIR(sb.st_mode);
}

#endif /* platform */

/* ------------------------------------------------------------------------ */
/* Public entry points                                                      */
/* ------------------------------------------------------------------------ */

int ka_path_absolute(const char *path, char **out)
{
    return resolve(path, out, 0);
}

int ka_path_canonical(const char *path, char **out)
{
    return resolve(path, out, 1);
}

int ka_file_id_equal(const ka_file_id *a, const ka_file_id *b)
{
    if (a == NULL || b == NULL)
        return 0;
    return a->volume == b->volume && memcmp(a->file, b->file, sizeof(a->file)) == 0;
}
