/*
 * ka_path.h - cross-platform (Windows / Linux) path handling and strict
 * UTF-8 <-> wchar_t conversion, C99.
 *
 * Turns a user-supplied path (relative or absolute) into a form that can be
 * compared against the image path of running processes, and converts
 * strings between UTF-8 and wchar_t (section "UTF-8 conversion" below).
 *
 * Files: ka_path.h, ka_path.c, plus ka_error.h / ka_error.c (status codes).
 * Windows: link mpr.lib (done by #pragma with MSVC).
 *
 * Using it next to ka_utf8
 *   The UTF-8 functions here are the ones of the former ka_utf8.h / .c.
 *   - Headers: ka_utf8.h and ka_path.h can be included together, in any
 *     order. The declarations ka_utf8.h also has are inside its include
 *     guard (KA_UTF8_H), so each is seen once; the others are only here.
 *   - Link: if the program also compiles a ka_utf8.c, build ka_path.c with
 *     -DKA_PATH_NO_UTF8 (/DKA_PATH_NO_UTF8): the UTF-8 code is then left
 *     out of ka_path.c, so no function is defined twice. Otherwise do not
 *     compile ka_utf8.c at all: ka_path.c already defines everything.
 *
 * Conventions
 *   - Every string in and out of this module is UTF-8, NUL-terminated and at
 *     most KA_PATH_MAX_LEN bytes long (terminator excluded). Longer input is
 *     rejected with KA_PATH_ETOOLONG, and so is a result that would be longer.
 *   - Functions that produce a path allocate it; release it with
 *     ka_path_free(), which also clears the caller's pointer.
 *   - Functions returning int return KA_PATH_OK (0) on success. On failure
 *     the output pointer is always set to NULL.
 *   - A relative path is resolved against the current working directory of
 *     the calling process. On Windows a drive-relative path such as "D:foo"
 *     uses the per-drive current directory kept in the process environment
 *     (the hidden "=D:" variable), exactly as the Win32 API does.
 *
 * Security notes
 *   - Windows input must be valid UTF-8; there is no ANSI fallback. argv[] of
 *     a plain main() is in the ANSI code page and has already gone through
 *     "best-fit" mapping (e.g. U+FF3C FULLWIDTH REVERSE SOLIDUS -> '\'), which
 *     can turn a harmless-looking name into a traversal. Read arguments with
 *     wmain()/GetCommandLineW() and convert them with
 *     WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, ...).
 *   - Windows: device and namespace paths ("\\.\...", "\\?\GLOBALROOT...",
 *     a bare reserved name such as NUL) and control characters are refused.
 *     A path whose last component is a reserved name ("C:\x\COM1.txt") is
 *     returned in lexical form only and never opened.
 *     UNC and mapped network paths are only normalized as strings; the module
 *     never opens them, so no SMB authentication or named-pipe connection can
 *     be triggered from a path argument.
 *   - ka_path_equal() fails closed: any error compares as "not equal".
 *   - Resolution is a snapshot. The file system can change before the result
 *     is used (TOCTOU); do not treat a match as proof of file identity.
 *   - Relative paths depend on the process-wide current directory. Do not
 *     change it from another thread while these functions run.
 */

/*
 * Usage
 * =====
 *
 * 1) Resolve a user path. Always check the status; on failure the output
 *    is already NULL, so there is nothing to free.
 *
 *     #include <stdio.h>
 *     #include <stdlib.h>
 *     #include "ka_path.h"
 *
 *     static int print_canonical(const char *user_path)
 *     {
 *         char *path = NULL;
 *         int st = ka_path_canonical(user_path, &path);
 *
 *         if (st != KA_PATH_OK) {
 *             fprintf(stderr, "invalid path: %s\n", ka_path_strerror(st));
 *             return st;
 *         }
 *         printf("%s\n", path);
 *         ka_path_free(&path);    // path is NULL again
 *         return KA_PATH_OK;
 *     }
 *
 *    Results, with C:\Windows\System32 (Windows) or /home/u (Linux) as the
 *    current directory:
 *
 *      input                        ka_path_canonical()
 *      ---------------------------  ---------------------------------------
 *      notepad.exe                  C:\Windows\System32\notepad.exe
 *      ..\System32\.\NOTEPAD.EXE    C:\Windows\System32\notepad.exe
 *      C:\PROGRA~1                  C:\Program Files
 *      \\?\C:\Windows\              C:\Windows
 *      C:\missing\app.exe           C:\missing\app.exe     (not on disk: OK)
 *      \\.\pipe\x , NUL             KA_PATH_EUNSUPPORTED
 *      bin/../app                   /home/u/app             (Linux)
 *      /usr/bin/python3             /usr/bin/python3.N      (symlink resolved)
 *
 *    ka_path_absolute() gives the same results without touching the disk:
 *    no symlink, 8.3 name or letter-case resolution
 *    ("C:\PROGRA~1" stays "C:\PROGRA~1").
 *
 * 2) Match running processes. Canonicalize the target once, canonicalize
 *    every process image path the same way, then compare. Any error means
 *    "no match": never kill on doubt.
 *
 *     // image: path of a process executable as reported by the OS, in
 *     // UTF-8 (QueryFullProcessImageNameW + conversion on Windows,
 *     // readlink("/proc/<pid>/exe") on Linux).
 *     static int process_matches(const char *target, const char *image)
 *     {
 *         char *img = NULL;
 *         int match = 0;
 *
 *         if (ka_path_canonical(image, &img) == KA_PATH_OK) {
 *             match = ka_path_equal(target, img);
 *             ka_path_free(&img);
 *         }
 *         return match;
 *     }
 *
 *     // Name check only (case-insensitive on Windows). Also check the
 *     // directory (System32 / SysWOW64) if an impostor must be excluded.
 *     static int is_rundll32(const char *image)
 *     {
 *         const char *name = ka_path_basename(image);
 *         return name != NULL && ka_path_equal(name, "rundll32.exe");
 *     }
 *
 * 3) Program entry. On Windows read the arguments as UTF-16 (wmain) and
 *    convert them with ka_utf8_from_wide() (below, strict); do not pass
 *    argv[] of main(), which is ANSI and already best-fit mapped. On Linux
 *    argv[] is used as is. (MinGW needs -municode to accept wmain.)
 *
 *     #ifdef _WIN32
 *     int wmain(int argc, wchar_t **argv)
 *     {
 *         char *arg = NULL;
 *         int st;
 *
 *         if (argc != 2)
 *             return 2;
 *         st = ka_utf8_from_wide(argv[1], &arg);
 *         if (st != KA_OK) {
 *             fprintf(stderr, "invalid argument: %s\n", ka_err_str(st));
 *             return st;
 *         }
 *         st = print_canonical(arg);
 *         ka_utf8_free(&arg);
 *         return st;
 *     }
 *     #else
 *     int main(int argc, char **argv)
 *     {
 *         return (argc == 2) ? print_canonical(argv[1]) : 2;
 *     }
 *     #endif
 */
#ifndef KA_PATH_H
#define KA_PATH_H

#include <stddef.h>   /* size_t, wchar_t */
#include "ka_error.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ======================================================================== */
/* UTF-8 conversion                                                         */
/* ======================================================================== */
/*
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
 *   - Return KA_OK (0) or a KA_ERR_* code (ka_error.h). On failure *out is
 *     always NULL.
 *   - Inputs and outputs are limited to KA_UTF8_MAX_LEN units (bytes for
 *     UTF-8, wchar_t for wide), terminator excluded: KA_ERR_TOO_LONG
 *     otherwise. The limit covers any Windows string (32767 UTF-16 units
 *     -> at most 98301 UTF-8 bytes), so every result is a valid input of
 *     the reverse conversion.
 *   - Results are allocated; release them with ka_utf8_free() /
 *     ka_wide_free(), which also clear the caller's pointer.
 *   - No global state: thread-safe.
 */

/* Same guard as ka_utf8.h: if it was included already, these
   declarations are not repeated (and the other way round). */
#ifndef KA_UTF8_H
#define KA_UTF8_H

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

#endif /* KA_UTF8_H */

/* NUL-terminated UTF-8 -> newly allocated wchar_t string. */
int ka_utf8_to_wide(const char *s, wchar_t **out);

/* KA_OK if s is valid UTF-8 within the limit; KA_ERR_INVALID_ARG (NULL),
   KA_ERR_TOO_LONG or KA_ERR_ENCODING otherwise. Nothing is allocated. */
int ka_utf8_validate(const char *s);

/*
 * Copies src into dst as one printable line, for logs and messages
 * (CWE-117): control characters (C0, DEL, C1), Unicode line separators,
 * bidirectional overrides and invalid UTF-8 bytes each become '?'; valid
 * UTF-8 is kept. If it does not fit, the copy is cut on a character
 * boundary. dst is always NUL-terminated when size > 0; src is read only
 * as far as dst can hold.
 * Display only: lossy by design, never compare or open the result.
 * Returns KA_OK, KA_ERR_TOO_LONG if cut, KA_ERR_INVALID_ARG if dst or src
 * is NULL or size is 0.
 */
int ka_utf8_sanitize(char *dst, size_t size, const char *src);

/* Releases a wide result and sets the pointer to NULL. NULL is allowed. */
void ka_wide_free(wchar_t **w);

/* ======================================================================== */
/* Paths                                                                    */
/* ======================================================================== */

/* Longest string, in bytes without the terminator, accepted or returned. */
#define KA_PATH_MAX_LEN 32767

/*
 * Status codes of this module. They are the shared KA_* codes
 * (ka_error.h), so a status can be returned as is by any caller.
 */
typedef enum ka_path_status {
    KA_PATH_OK           = KA_OK,
    KA_PATH_EINVAL       = KA_ERR_INVALID_ARG, /* NULL, empty, forbidden chars */
    KA_PATH_ETOOLONG     = KA_ERR_TOO_LONG,    /* > KA_PATH_MAX_LEN            */
    KA_PATH_ENOMEM       = KA_ERR_NO_MEMORY,   /* allocation failed            */
    KA_PATH_EENCODING    = KA_ERR_ENCODING,    /* not valid UTF-8 / UTF-16     */
    KA_PATH_EUNSUPPORTED = KA_ERR_UNSUPPORTED, /* Windows device/namespace path*/
    KA_PATH_ESYSTEM      = KA_ERR_SYSTEM       /* getcwd, GetFullPathNameW...  */
} ka_path_status;

/*
 * Returns 1 if path is absolute, 0 otherwise (also for NULL).
 *   Linux  : starts with '/'.
 *   Windows: "X:\..." / "X:/..." or UNC "\\server\share...".
 *            "\foo" (root of current drive) and "X:foo" are NOT absolute.
 * Purely syntactic: an absolute path can still be refused by the functions
 * below (e.g. a device path).
 */
int ka_path_is_absolute(const char *path);

/*
 * Makes path absolute and normalizes it lexically, without touching the
 * file system: resolves "." and "..", collapses repeated separators,
 * removes trailing separators (except on a root), and on Windows converts
 * '/' to '\' and drops a "\\?\" prefix. The file does not need to exist.
 */
int ka_path_absolute(const char *path, char **out);

/*
 * Like ka_path_absolute(), then, if the file exists on a local volume, asks
 * the OS for its real name: symlinks / junctions are resolved and, on
 * Windows, 8.3 short names and letter case are replaced by the on-disk long
 * name. If the file does not exist, or is on a network path (Windows), the
 * lexical result is returned (still KA_PATH_OK), because a running process
 * may have an image that was deleted or moved.
 *
 * This is the form to use when matching against running processes; pass
 * process image paths through it too so both sides are comparable.
 */
int ka_path_canonical(const char *path, char **out);

/*
 * Compares two paths as the platform's file system does:
 * case-insensitive (ordinal) on Windows, byte-exact on Linux.
 * Intended for paths already produced by ka_path_canonical() or
 * ka_path_absolute(); no normalization is done here.
 * Returns 1 if equal; 0 if different or on any error (NULL, too long,
 * invalid encoding, out of memory).
 */
int ka_path_equal(const char *a, const char *b);

/*
 * Returns a pointer inside path to its last component ("notepad.exe" for
 * "C:\Windows\notepad.exe"), or "" if path ends with a separator.
 * Returns NULL if path is NULL or longer than KA_PATH_MAX_LEN.
 * Separators: '/' on Linux; '\', '/' and the drive colon on Windows.
 */
const char *ka_path_basename(const char *path);

/*
 * 1 if child lies strictly inside directory parent ("C:\App" contains
 * "C:\App\bin\x.exe" but not "C:\Apple\x.exe" nor "C:\App" itself).
 * Pure string test with the case rule of ka_path_equal(): pass canonical
 * paths. 0 on any invalid argument (fail closed).
 */
int ka_path_is_under(const char *parent, const char *child);

/*
 * 1 if path names an existing directory (symlinks followed), 0 otherwise or
 * on error. Windows: network, device and reserved paths are not queried
 * (0).
 */
int ka_path_is_dir(const char *path);

/*
 * File identity: two paths name the same file if and only if their IDs are
 * equal. This is what process matching should rely on, because comparing
 * strings cannot see hard links, subst drives, mount points, short names,
 * or tell apart two files whose names differ only by case in a
 * case-sensitive directory.
 *   Windows: volume serial number + 128-bit file ID (FileIdInfo; on
 *            Windows 7 the 64-bit file index).
 *   Linux  : st_dev + st_ino.
 */
typedef struct ka_file_id {
    unsigned long long volume;
    unsigned char      file[16];
} ka_file_id;

/*
 * Identity of the file path names (symlinks followed).
 *   Windows: resolved like ka_path_canonical(); network paths, device paths
 *            and reserved names are never opened -> KA_ERR_UNSUPPORTED.
 *   Linux  : stat(); also works on /proc/<pid>/exe of a deleted executable,
 *            and on paths longer than PATH_MAX.
 * Returns KA_OK, KA_ERR_NOT_FOUND, KA_ERR_ACCESS_DENIED, ... On failure *out
 * is zeroed.
 */
int ka_path_file_id(const char *path, ka_file_id *out);

/* 1 if both IDs name the same file, 0 otherwise (also for NULL). */
int ka_file_id_equal(const ka_file_id *a, const ka_file_id *b);

/*
 * Notes on behaviour that is deliberate:
 *   - Alternate data streams ("C:\x\file.txt:evil.dll") are accepted and
 *     kept: rundll32 can load a DLL from a stream, so such a path must be
 *     usable as a target. A stream has the file ID of its file.
 *   - No Unicode normalization (NFC/NFD) is applied: NTFS and ext4 store
 *     names as given, so normalizing could match a different file.
 *   - Windows paths of MAX_PATH characters or more are opened with the
 *     "\\?\" prefix. The current directory itself is still limited to
 *     MAX_PATH unless the program is long-path aware (manifest + registry).
 *   - A mapped network drive is turned into its UNC form ("Z:\x" ->
 *     "\\server\share\x") without contacting the server.
 */

/*
 * Releases a string returned by this module and sets *path to NULL, so the
 * caller keeps no dangling pointer. path and *path may be NULL.
 */
void ka_path_free(char **path);

/* Human-readable text for a ka_path_status value, worded for paths
   (e.g. "path too long"). Other codes get ka_err_str(). Never NULL. */
const char *ka_path_strerror(int status);

#ifdef __cplusplus
}
#endif

#endif /* KA_PATH_H */
