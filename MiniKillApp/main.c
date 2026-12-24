/*
 * main.c - example of kill_process_from_path() (MiniKillApp).
 *
 *     mini_example C:\Tools\app.exe   kill every process running app.exe
 *     mini_example C:\Tools           kill everything running from C:\Tools
 *
 * The path must already be canonical (see minikillapp.h). The exit code is
 * the only report, so this demo keeps to it and prints nothing - which also
 * keeps the whole module/demo free of string literals.
 *
 * Note: on Windows argv[] is ANSI; for non-ASCII paths read the wide command
 * line (CommandLineToArgvW) and convert to UTF-8 before calling.
 */
#include "minikillapp.h"

int main(int argc, char **argv)
{
    if (argc != 2)
        return MK_ERR_INVALID;
    return kill_process_from_path(argv[1]);
}
