/*
 * minikillapp.h - minimal "kill by path" plugin (C99, Windows / Linux).
 *
 * A stripped-down sibling of KillApp. It keeps the same single entry point
 *
 *     int kill_process_from_path(const char *path);
 *
 * but assumes `path` is ALREADY CANONICAL: absolute, normalized, with the
 * separators and letter case the operating system itself reports for a
 * running process image ('\' on Windows, '/' on Linux). The caller has done
 * that work, so this module does no path resolution and depends on nothing
 * else - no ka_path, no ka_utf8, no ka_error. Drop the two files
 * (minikillapp.h / minikillapp.c) into any project and it builds.
 *
 * What it does
 *   - path is a file: kills every process whose own executable image is that
 *     exact file.
 *   - path is a directory: kills every process whose image lies under it
 *     (any depth). A filesystem root ("C:\", "C:", "/") is refused, because
 *     it would match the whole machine.
 *   Matching is by image path only: unlike KillApp it does NOT inspect
 *   rundll32 DLL arguments, loaded modules or file identity (hard links,
 *   subst, short names). It is meant for the common "that program, by its
 *   canonical path" case.
 *
 * What it never kills
 *   - the calling process itself;
 *   - Windows: PID 0, PID 4 (System) and processes marked critical
 *     (IsProcessCritical, when available) - killing one bugchecks the box;
 *   - Linux: PID 0 and PID 1 (init).
 *
 * Comparison rule
 *   - Windows: case-insensitive, ordinal (CompareStringOrdinal).
 *   - Linux  : byte-exact.
 *   Pass `path` in exactly the form the OS uses, since no normalization is
 *   applied here.
 *
 * Encoding
 *   `path` is UTF-8. On Windows it is converted to UTF-16 once and rejected
 *   if it is not valid UTF-8 (MB_ERR_INVALID_CHARS); argv[] of a plain
 *   main() is ANSI and already best-fit mapped, so convert from the wide
 *   command line before calling this.
 *
 * Return value (0 = fully done)
 *     MK_OK          every matching process was killed, or none was running
 *     MK_ERR_INVALID NULL / empty path, or a filesystem root
 *     MK_ERR_NO_MEMORY  allocation failed
 *     MK_ERR_SYSTEM  an OS call failed (enumeration, kill, ...)
 *     MK_ERR_ACCESS  a matching process could not be opened/terminated
 *     MK_ERR_TIMEOUT a killed process did not exit within the wait
 *     MK_ERR_PARTIAL some matches were killed, some were not
 *   Nothing is printed: the return value is the only report.
 *
 * Deliberate limitations (this is the "mini" build)
 *   - One pass: processes spawned while the kill is running are not chased.
 *   - A match that cannot be opened with terminate rights is reported as
 *     MK_ERR_ACCESS, not silently skipped.
 *   - Linux without pidfd (kernels before 5.3) uses kill(); a microscopic
 *     PID-reuse window exists between the image check and the signal.
 */
#ifndef MINIKILLAPP_H
#define MINIKILLAPP_H

#ifdef __cplusplus
extern "C" {
#endif

enum {
    MK_OK          = 0,
    MK_ERR_INVALID = 1,
    MK_ERR_NO_MEMORY = 2,
    MK_ERR_SYSTEM  = 3,
    MK_ERR_ACCESS  = 4,
    MK_ERR_TIMEOUT = 5,
    MK_ERR_PARTIAL = 6
};

int kill_process_from_path(const char *path);

#ifdef __cplusplus
}
#endif

#endif /* MINIKILLAPP_H */
