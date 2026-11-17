cmake_minimum_required(VERSION 3.20)
project(tokenwatch VERSION 0.1.0 LANGUAGES C)

if(NOT MSVC)
  message(FATAL_ERROR "TokenWatch requires MSVC (Visual Studio Build Tools).")
endif()

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
add_compile_definitions(UNICODE _UNICODE WIN32_LEAN_AND_MEAN)
add_compile_options(/W4 /WX /utf-8)

# ETW-independent logic, shared by the tool and the unit tests.
add_library(twcore STATIC
  src/paths.c
  src/rules.c
  src/detect.c
)

add_executable(tokenwatch
  src/main.c
  src/etw.c
  src/proc.c
  src/alert.c
  src/decoy.c
  src/procguard.c
)
target_compile_definitions(tokenwatch PRIVATE TW_VERSION=L"${PROJECT_VERSION}")
target_link_libraries(tokenwatch PRIVATE twcore advapi32 tdh shell32 user32 wintrust)

add_executable(fake_reader tools/fake_reader.c)

enable_testing()
add_executable(test_paths tests/test_paths.c)
target_link_libraries(test_paths PRIVATE twcore)
add_test(NAME test_paths COMMAND test_paths)
add_executable(test_detect tests/test_detect.c)
target_link_libraries(test_detect PRIVATE twcore)
add_test(NAME test_detect COMMAND test_detect)
