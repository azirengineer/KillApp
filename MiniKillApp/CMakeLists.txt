# MiniKillApp - minimal "kill by canonical path" plugin. C99, no extensions.
set(CMAKE_C_STANDARD 99)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

# Warnings and hardening (same policy as KillApp).
if(MSVC)
  add_compile_options(/W4 /sdl /guard:cf /utf-8)
  add_link_options(/guard:cf /DYNAMICBASE /NXCOMPAT)
else()
  add_compile_options(-Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion
                      -Wshadow -Wformat=2 -Wvla -fstack-protector-strong)
  if(CMAKE_BUILD_TYPE STREQUAL "Release")
    add_compile_options(-U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2)
  endif()
  if(NOT WIN32)
    add_link_options(-Wl,-z,relro -Wl,-z,now -Wl,-z,noexecstack)
  endif()
endif()

# The plugin: one self-contained translation unit, no extra libraries.
# (Windows: CompareStringOrdinal / Toolhelp / IsProcessCritical are all in
#  kernel32, which is linked by default.)
add_library(minikillapp STATIC minikillapp.c)
target_include_directories(minikillapp PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})

# Example of kill_process_from_path().
add_executable(mini_example main.c)
target_link_libraries(mini_example minikillapp)
