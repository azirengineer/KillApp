# ka_path: path handling + UTF-8 conversion (C99, Windows / Linux).
# Use it from another project with:  add_subdirectory(ka_path_full)
#                                    target_link_libraries(app ka_path)
cmake_minimum_required(VERSION 3.15)
project(ka_path C)

add_library(ka_path STATIC ka_path.c ka_error.c)
target_include_directories(ka_path PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
set_target_properties(ka_path PROPERTIES C_STANDARD 99 C_STANDARD_REQUIRED ON)

if(WIN32)
  target_link_libraries(ka_path PUBLIC mpr)
endif()
