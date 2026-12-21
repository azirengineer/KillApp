/*
 * killapp.h - public API of KillApp (C99, Windows / Linux).
 *
 *     #include "killapp.h"
 *
 *     if (kill_process_from_path("C:\\Tools\\bad.exe") != 0)
 *         ... some process could not be killed (details are logged) ...
 */
#ifndef KILLAPP_H
#define KILLAPP_H

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Kills every process running from `path`:
 *   - path is a file: processes whose executable is that file, and on
 *     Windows rundll32 processes running that file as a DLL;
 *   - path is a directory: processes (and rundll32 DLLs) located anywhere
 *     under it.
 * `path` is UTF-8, absolute or relative to the current directory.
 *
 * Returns 0 when complete: every matching process was killed, or none was
 * running. Otherwise a non-zero KA_ERR_* code (ka_error.h), for example
 *    1  KA_ERR_INVALID_ARG    NULL / empty path, or a filesystem root
 *    8  KA_ERR_ACCESS_DENIED  a matching process could not be killed
 *   10  KA_ERR_PARTIAL        some processes killed, some not
 *
 * The caller itself and system-critical processes are never killed.
 * Nothing is printed: the return value is the only report.
 */
int kill_process_from_path(const char *path);

#ifdef __cplusplus
}
#endif

#endif /* KILLAPP_H */
