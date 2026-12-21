/*
 * main.c - example of kill_process_from_path().
 *
 *     example C:\Tools\app.exe      kill every process running app.exe
 *     example C:\Tools\evil.dll     kill every rundll32 running evil.dll
 *     example C:\Tools              kill everything running from C:\Tools
 *
 * Note: the path is UTF-8. On Windows argv uses the ANSI code page, so
 * this example is only correct for ASCII paths; convert from the wide
 * command line (CommandLineToArgvW + ka_utf8_from_wide) for others.
 */
#include <stdio.h>

#include "killapp.h"
#include "ka_error.h"   /* only for ka_err_str() */

int main(int argc, char **argv)
{
    int st;

    if (argc != 2) {
        printf("usage: %s <path>\n", argv[0]);
        return 1;
    }

    st = kill_process_from_path(argv[1]);
    if (st == 0)
        printf("done\n");
    else
        printf("not complete: error %d (%s)\n", st, ka_err_str(st));
    return st;
}
