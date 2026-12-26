cmake_minimum_required(VERSION 3.20)
project(tokenwatch VERSION 0.1.0 LANGUAGES C CXX RC)

if(NOT MSVC)
  message(FATAL_ERROR "TokenWatch requires MSVC (Visual Studio Build Tools).")
endif()

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
add_compile_definitions(UNICODE _UNICODE WIN32_LEAN_AND_MEAN)
# Static CRT: with /DEPENDENTLOADFLAG:0x800 (System32 only) the exe would otherwise need the
# VC++ redistributable installed, and a vcruntime140.dll next to it is a planting target.
set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
add_compile_options(/W4 /WX /utf-8)
# d2d.cpp is the only C++ file: no C++ exceptions or RTTI (no C++ runtime beyond vcruntime).
# The defaults are removed so the per-file /EHs-c- /GR- do not trigger D9025 override warnings.
string(REPLACE "/EHsc" "" CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS}")
string(REPLACE "/GR" "" CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS}")
set_source_files_properties(src/d2d.cpp PROPERTIES COMPILE_OPTIONS "/EHs-c-;/GR-")

# ETW-independent logic, shared by the tool and the unit tests.
add_library(twcore STATIC
  src/paths.c
  src/rules.c
  src/detect.c
  src/alert.c
  src/decoy.c
  src/history.c
  src/status.c
  src/dllguard.c
  src/lang.c
)
target_link_libraries(twcore PUBLIC advapi32 shell32 user32 ole32)

add_executable(tokenwatch
  src/main.c
  src/autostart.c
  src/etw.c
  src/proc.c
  src/procguard.c
  src/dllcheck.c
  src/trustroot.c
  src/ui.c
  src/ui_alerts.c
  src/ui_history.c
  src/ui_rules.c
  src/ui_about.c
  src/ui_status.c
  src/theme.c
  src/d2d.cpp
  src/ui.rc
  src/tokenwatch.manifest
)
target_compile_definitions(tokenwatch PRIVATE TW_VERSION=L"${PROJECT_VERSION}")
# A window app (no console window); wmain stays the entry point.
set_target_properties(tokenwatch PROPERTIES WIN32_EXECUTABLE TRUE)
# The UAC level comes from src/tokenwatch.manifest; the linker's own (asInvoker) would clash.
target_link_options(tokenwatch PRIVATE /ENTRY:wmainCRTStartup /MANIFESTUAC:NO)
# Imports load from System32 only (0x800 = LOAD_LIBRARY_SEARCH_SYSTEM32): the elevated exe
# may sit in a user-writable folder (Downloads), where a planted tdh.dll would run as admin.
target_link_options(tokenwatch PRIVATE /DEPENDENTLOADFLAG:0x800)
target_link_libraries(tokenwatch PRIVATE twcore advapi32 tdh wintrust crypt32 bcrypt comctl32 ole32 oleaut32 taskschd d2d1 dwmapi uxtheme)

add_executable(fake_reader tools/fake_reader.c)
add_library(tw_test_dll SHARED tools/tw_test_dll.c)
add_executable(dll_loader tools/dll_loader.c)
add_executable(flood_probe tools/flood_probe.c)

enable_testing()
foreach(t test_paths test_detect test_alert test_decoy test_rules test_history test_status test_dllguard test_lang)
  add_executable(${t} tests/${t}.c)
  target_link_libraries(${t} PRIVATE twcore)
  add_test(NAME ${t} COMMAND ${t})
endforeach()

# proc.c needs WinVerifyTrust (and trustroot.c the certificate store API), so it is not part of twcore.
add_executable(test_proc tests/test_proc.c src/proc.c src/procguard.c src/trustroot.c src/dllcheck.c)
target_link_libraries(test_proc PRIVATE twcore wintrust crypt32 bcrypt)
add_dependencies(test_proc fake_reader) # test_proc runs a copy of it
add_test(NAME test_proc COMMAND test_proc)

# dllcheck.c needs WinVerifyTrust, the catalog API and CNG, so it is not part of twcore.
add_executable(test_dllcheck tests/test_dllcheck.c src/dllcheck.c src/trustroot.c)
target_link_libraries(test_dllcheck PRIVATE twcore wintrust crypt32 bcrypt)
add_test(NAME test_dllcheck COMMAND test_dllcheck)

# autostart.c needs the Task Scheduler COM API and dllcheck_writable. The test never creates a task.
add_executable(test_autostart tests/test_autostart.c src/autostart.c src/dllcheck.c src/trustroot.c)
target_link_libraries(test_autostart PRIVATE twcore wintrust crypt32 bcrypt ole32 oleaut32 taskschd)
add_test(NAME test_autostart COMMAND test_autostart)

# theme.c (+ its C++ Direct2D wrapper) needs Direct2D, DWM and uxtheme, so it is not part of twcore.
add_executable(test_theme tests/test_theme.c src/theme.c src/d2d.cpp)
target_link_libraries(test_theme PRIVATE twcore d2d1 dwmapi uxtheme)
add_test(NAME test_theme COMMAND test_theme)
