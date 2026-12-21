/*
 * ka_error.h - error codes shared by all ka_* modules (C99).
 *
 * Every function returns KA_OK (0) or one of the codes below:
 *
 *     int st = ka_path_canonical(path, &out);
 *     if (st != KA_OK)
 *         printf("error %d: %s\n", st, ka_err_str(st));
 */
#ifndef KA_ERROR_H
#define KA_ERROR_H

#ifdef __cplusplus
extern "C" {
#endif

/* Values are stable: append new codes before KA_ERR_CODE_COUNT. */
enum {
    KA_OK                = 0,
    KA_ERR_INVALID_ARG   = 1,  /* NULL, empty or forbidden input           */
    KA_ERR_TOO_LONG      = 2,  /* input or result exceeds a limit          */
    KA_ERR_NO_MEMORY     = 3,  /* allocation failed                        */
    KA_ERR_ENCODING      = 4,  /* invalid UTF-8 / UTF-16                   */
    KA_ERR_UNSUPPORTED   = 5,  /* refused kind of input (e.g. device path) */
    KA_ERR_SYSTEM        = 6,  /* other OS error                           */
    KA_ERR_NOT_FOUND     = 7,  /* file or process does not exist           */
    KA_ERR_ACCESS_DENIED = 8,  /* not enough rights                        */
    KA_ERR_TIMEOUT       = 9,  /* did not finish in time                   */
    KA_ERR_PARTIAL       = 10, /* done for some items only                 */
    KA_ERR_INTERNAL      = 11, /* bug: unexpected state                    */
    KA_ERR_CODE_COUNT          /* not a code: number of codes              */
};

/* Short English text, e.g. "access denied". Never NULL. */
const char *ka_err_str(int code);

/* GetLastError() on Windows, errno elsewhere: call it right after the
   failing call. */
unsigned long ka_os_error_last(void);

/* OS error -> closest KA_* code (0 -> KA_OK, unknown -> KA_ERR_SYSTEM). */
int ka_err_from_os(unsigned long os_error);

#ifdef __cplusplus
}
#endif

#endif /* KA_ERROR_H */
