# C99, no compiler extensions.
set(CMAKE_C_STANDARD 99)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

# Warnings and hardening.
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

# Library: the API (killapp.h, killapp.c) and the modules it uses.
add_library(ka_core STATIC
  killapp.c
  ka_path.c
  ka_utf8.c
  ka_error.c)
target_include_directories(ka_core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
if(WIN32)
  target_link_libraries(ka_core psapi advapi32 mpr)
endif()

# Example of kill_process_from_path()
add_executable(example main.c)
target_link_libraries(example ka_core)
