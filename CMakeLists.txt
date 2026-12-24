# KillApp - C99, Windows / Linux.
# 3.15+: MSVC no longer gets /W3 by default, so our /W4 is not overridden.
cmake_minimum_required(VERSION 3.15)

project(KillApp C)

add_subdirectory(KillApp)
add_subdirectory(MiniKillApp)
