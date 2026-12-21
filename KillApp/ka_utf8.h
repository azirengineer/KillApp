/*
 * ka_utf8.h - strict UTF-8 <-> wchar_t conversion, C99, Windows / Linux.
 *
 * wchar_t is UTF-16 on Windows and UTF-32 on Linux; both are handled.
 *   Windows: MultiByteToWideChar / WideCharToMultiByte with
 *            MB_ERR_INVALID_CHARS / WC_ERR_INVALID_CHARS.
 *   Linux  : no equivalent API (and iconv/mbstowcs depend on the locale),
 *            so a small strict codec is used.
 * Both give the same results (checked by a differential test), and neither
 * depends on the locale or the ANSI code page.
 *
 * Strictness (RFC 3629 / Unicode 15, never "best effort")
 *   - UTF-8 input: overlong forms, encoded surrogates (U+D800..U+DFFF),
 *     code points above U+10FFFF, invalid or truncated sequences are
 *     rejected with KA_ERR_ENCODING.
 *   - wchar_t input: unpaired UTF-16 surrogates, negative or > U+10FFFF
 *     UTF-32 values are rejected with KA_ERR_ENCODING.
 *   - Nothing is ever replaced by U+FFFD or '?': a lossy conversion could
 *     make two different names produce the same string (CWE-176).
 *   - Counted input (the _n functions) containing a NUL is rejected with
 *     KA_ERR_INVALID_ARG: the C string produced would silently end early
 *     (CWE-158).
 *
 * Conventions
 *   - Return KA_OK (0) or a ka_err_code (ka_error.h). On failure *out is
 *     always NULL.
 *   - Inputs and outputs are limited to KA_UTF8_MAX_LEN units (bytes for
 *     UTF-8, wchar_t for wide), terminator excluded: KA_ERR_TOO_LONG
 *     otherwise. The limit covers any Windows string (32767 UTF-16 units
 *     -> at most 98301 UTF-8 bytes), so every result is a valid input of
 *     the reverse conversion.
 *   - Results are allocated: release UTF-8 with ka_utf8_free() (which also
 *     clears the caller's pointer), wide strings with free().
 *   - No global state: thread-safe.
 *
 * Example (Windows entry point, see also ka_path.h):
 *
 *     int wmain(int argc, wchar_t **argv)
 *     {
 *         char *arg = NULL;
 *         int st;
 *
 *         if (argc != 2)
 *             return 2;
 *         st = ka_utf8_from_wide(argv[1], &arg);
 *         if (st != KA_OK) {
 *             fprintf(stderr, "argument: %s\n", ka_err_str(st));
 *             return st;
 *         }
 *         ... use arg (UTF-8) ...
 *         ka_utf8_free(&arg);
 *         return 0;
 *     }
 */
#ifndef KA_UTF8_H
#define KA_UTF8_H

#include <stddef.h>
#include "ka_error.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Longest string accepted or produced, in units, terminator excluded. */
#define KA_UTF8_MAX_LEN 131071

/* NUL-terminated wchar_t string -> newly allocated UTF-8. */
int ka_utf8_from_wide(const wchar_t *w, char **out);

/* len wchar_t units (no terminator needed) -> newly allocated UTF-8.
   w may be NULL only if len is 0 (result: ""). */
int ka_utf8_from_wide_n(const wchar_t *w, size_t len, char **out);

/* len bytes of UTF-8 (no terminator needed) -> newly allocated wchar_t
   string. s may be NULL only if len is 0 (result: L""). */
int ka_utf8_to_wide_n(const char *s, size_t len, wchar_t **out);

/* Releases a UTF-8 result and sets the pointer to NULL. NULL is allowed. */
void ka_utf8_free(char **s);

#ifdef __cplusplus
}
#endif

#endif /* KA_UTF8_H */
