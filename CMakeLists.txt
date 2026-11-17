cmake_minimum_required(VERSION 3.20)
project(tokenwatch VERSION 0.1.0 LANGUAGES C)

if(NOT MSVC)
  message(FATAL_ERROR "TokenWatch requires MSVC (Visual Studio Build Tools).")
endif()

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

add_executable(tokenwatch
  src/main.c
  src/etw.c
  src/paths.c
  src/rules.c
  src/proc.c
  src/detect.c
  src/alert.c
  src/decoy.c
  src/procguard.c
)

target_compile_definitions(tokenwatch PRIVATE
  UNICODE _UNICODE WIN32_LEAN_AND_MEAN
  TW_VERSION=L"${PROJECT_VERSION}"
)
target_compile_options(tokenwatch PRIVATE /W4 /WX /utf-8)
target_link_libraries(tokenwatch PRIVATE advapi32 tdh shell32 user32 wintrust)
