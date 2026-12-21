/*
 * ka_utf8.c - see ka_utf8.h.
 *
 * Windows: MultiByteToWideChar / WideCharToMultiByte in strict mode
 *          (MB_ERR_INVALID_CHARS / WC_ERR_INVALID_CHARS).
 * Linux  : there is no such API and wchar_t is UTF-32, so a small strict
 *          codec is used instead.
 *
 * Either way this file adds what the OS API does not do by itself:
 * NULL / length checks against KA_UTF8_MAX_LEN, rejection of a NUL inside
 * counted input, and a terminated, exactly-sized result.
 */

#include "ka_utf8.h"

/* windows.h first: the SDK expects it before the CRT headers
   (otherwise /analyze reports C28301 in winnt.h). */
#if defined(_WIN32)
#  define KA_UTF8_USE_WINAPI 1
#  ifndef WIN32_LEAN_AND_MEAN
#    define WIN32_LEAN_AND_MEAN
#  endif
#  if !defined(_WIN32_WINNT) || _WIN32_WINNT < 0x0600
#    undef _WIN32_WINNT
#    define _WIN32_WINNT 0x0600 /* Vista+: WC_ERR_INVALID_CHARS */
#  endif
#  include <windows.h>
#else
#  define KA_UTF8_USE_WINAPI 0
#endif

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

/* Lengths fit an int (Win32 API) and "units + terminator" never overflows. */
typedef char ka_check_max_len[
    ((size_t)KA_UTF8_MAX_LEN < (size_t)INT32_MAX / 8) ? 1 : -1];

/* Implemented per platform below. Arguments are already validated:
   pointers usable, len <= KA_UTF8_MAX_LEN, no NUL among the len units. */
static int platform_to_wide(const char *s, size_t len, wchar_t **out);
static int platform_from_wide(const wchar_t *w, size_t len, char **out);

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

#define MAX_CODE_POINT 0x10FFFFu

/* U+D800..U+DFFF are reserved for UTF-16 and are not characters. */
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

#endif /* KA_UTF8_USE_WINAPI */

/* ======================================================================== */
/* Public API: argument checks shared by both implementations               */
/* ======================================================================== */

static int bounded_wcslen(const wchar_t *w, size_t *len)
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
    st = bounded_wcslen(w, &len);
    if (st != KA_OK)
        return st;
    return platform_from_wide(w, len, out);
}

void ka_utf8_free(char **s)
{
    if (s != NULL) {
        free(*s);
        *s = NULL;
    }
}

