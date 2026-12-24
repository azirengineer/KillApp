#ifndef GET_PROC_ADDRESS_PTR_H
#define GET_PROC_ADDRESS_PTR_H

#include <windows.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Searches loaded modules in the current process for a case-sensitive export
 * name. Returns NULL if the export cannot be resolved. The caller must prevent
 * the owning module from being unloaded while using the returned address.
 */
FARPROC GetProcAddressPtr(LPCSTR name);

#ifdef __cplusplus
}
#endif

#endif
