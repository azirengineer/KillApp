/*
 * ka_error.c - see ka_error.h.
 */
#if defined(_WIN32)
#  ifndef WIN32_LEAN_AND_MEAN
#    define WIN32_LEAN_AND_MEAN
#  endif
#  include <windows.h>
#else
#  include <errno.h>
#  include <limits.h>
#endif

#include "ka_error.h"

static const char *const code_names[] = {
    "success",                    /* KA_OK                */
    "invalid argument",           /* KA_ERR_INVALID_ARG   */
    "too long",                   /* KA_ERR_TOO_LONG      */
    "out of memory",              /* KA_ERR_NO_MEMORY     */
    "invalid character encoding", /* KA_ERR_ENCODING      */
    "not supported",              /* KA_ERR_UNSUPPORTED   */
    "operating system error",     /* KA_ERR_SYSTEM        */
    "not found",                  /* KA_ERR_NOT_FOUND     */
    "access denied",              /* KA_ERR_ACCESS_DENIED */
    "timed out",                  /* KA_ERR_TIMEOUT       */
    "partially completed",        /* KA_ERR_PARTIAL       */
    "internal error"              /* KA_ERR_INTERNAL      */
};

const char *ka_err_str(int code)
{
    if (code < 0 || code >= KA_ERR_CODE_COUNT)
        return "unknown error";
    return code_names[code];
}

unsigned long ka_os_error_last(void)
{
#if defined(_WIN32)
    return (unsigned long)GetLastError();
#else
    return errno < 0 ? 0UL : (unsigned long)errno;
#endif
}

int ka_err_from_os(unsigned long e)
{
#if defined(_WIN32)
    switch (e) {
    case ERROR_SUCCESS:
        return KA_OK;
    case ERROR_FILE_NOT_FOUND:
    case ERROR_PATH_NOT_FOUND:
    case ERROR_NOT_FOUND:
    case ERROR_INVALID_DRIVE:
        return KA_ERR_NOT_FOUND;
    case ERROR_ACCESS_DENIED:
    case ERROR_PRIVILEGE_NOT_HELD:
        return KA_ERR_ACCESS_DENIED;
    case ERROR_NOT_ENOUGH_MEMORY:
    case ERROR_OUTOFMEMORY:
        return KA_ERR_NO_MEMORY;
    case ERROR_FILENAME_EXCED_RANGE:
    case ERROR_BUFFER_OVERFLOW:
    case ERROR_INSUFFICIENT_BUFFER:
        return KA_ERR_TOO_LONG;
    case WAIT_TIMEOUT:
    case ERROR_TIMEOUT:
        return KA_ERR_TIMEOUT;
    case ERROR_NO_UNICODE_TRANSLATION:
        return KA_ERR_ENCODING;
    case ERROR_NOT_SUPPORTED:
        return KA_ERR_UNSUPPORTED;
    case ERROR_INVALID_PARAMETER:
    case ERROR_INVALID_NAME:
        return KA_ERR_INVALID_ARG;
    default:
        return KA_ERR_SYSTEM;
    }
#else
    /* if-chain, not switch: ENOTSUP == EOPNOTSUPP on Linux. */
    if (e == 0UL)
        return KA_OK;
    if (e > (unsigned long)INT_MAX)
        return KA_ERR_SYSTEM;
    if (e == ENOENT || e == ESRCH || e == ENOTDIR)
        return KA_ERR_NOT_FOUND;
    if (e == EACCES || e == EPERM)
        return KA_ERR_ACCESS_DENIED;
    if (e == ENOMEM)
        return KA_ERR_NO_MEMORY;
    if (e == ENAMETOOLONG || e == ERANGE)
        return KA_ERR_TOO_LONG;
    if (e == ETIMEDOUT)
        return KA_ERR_TIMEOUT;
    if (e == EILSEQ)
        return KA_ERR_ENCODING;
    if (e == ENOTSUP || e == EOPNOTSUPP)
        return KA_ERR_UNSUPPORTED;
    if (e == EINVAL)
        return KA_ERR_INVALID_ARG;
    return KA_ERR_SYSTEM;
#endif
}
