cmake_minimum_required(VERSION 3.22.1)
project(hma_process_guard LANGUAGES C CXX ASM)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)
include_directories(fuse)

include(FetchContent)
set(CMAKE_ASM_FLAGS "${CMAKE_ASM_FLAGS} -x assembler-with-cpp")
set(DOBBY_DEBUG OFF CACHE BOOL "" FORCE)
set(DOBBY_BUILD_TEST OFF CACHE BOOL "" FORCE)
set(DOBBY_BUILD_EXAMPLE OFF CACHE BOOL "" FORCE)
set(DOBBY_GENERATE_SHARED OFF CACHE BOOL "" FORCE)
set(Plugin.SymbolResolver OFF CACHE BOOL "" FORCE)
set(Plugin.ImportTableReplace OFF CACHE BOOL "" FORCE)
set(Plugin.Android.BionicLinkerUtil OFF CACHE BOOL "" FORCE)
FetchContent_Declare(dobby
    URL https://codeload.github.com/LSPosed/Dobby/tar.gz/c1da0315d7a2069bde2ab432e45d4ab6df91237a
    URL_HASH SHA256=01f43f6fae12dab056aa6b9675ebd0b42b39cd1d1572c4922b7f9e400bb31c11
)
FetchContent_MakeAvailable(dobby)
set_target_properties(dobby PROPERTIES EXCLUDE_FROM_ALL TRUE)

add_subdirectory(fuse/elf_parser)
add_subdirectory(fuse/maps_scan)
add_library(hma_fuse STATIC
    fuse/fusefixer.cpp
    fuse/path_policy.cpp
    fuse/path_normalization.cpp
    fuse/unicode_names.cpp
)
target_include_directories(hma_fuse PUBLIC fuse)
target_link_libraries(hma_fuse PUBLIC elf_parser maps_scan log)

add_library(hma_process_guard SHARED process_guard.cpp fuse/media_provider.cpp)
target_compile_features(hma_process_guard PRIVATE cxx_std_20)
target_compile_options(hma_process_guard PRIVATE -Wall -Wextra -Werror -fvisibility=hidden)
target_link_options(hma_process_guard PRIVATE -Wl,-z,max-page-size=16384 -Wl,--exclude-libs,ALL)
target_link_libraries(hma_process_guard PRIVATE hma_fuse dobby log dl)

option(HMA_BUILD_FUSE_TESTS "Build isolated Android FUSE integration tests" OFF)
if(HMA_BUILD_FUSE_TESTS)
    set(HMA_TESTS "${CMAKE_CURRENT_SOURCE_DIR}/../../../tests/fuse")
    add_library(hma_fuse_test_base SHARED "${HMA_TESTS}/fake_base.cpp")
    add_library(hma_fuse_test_daemon SHARED "${HMA_TESTS}/fake_fuse.cpp")
    set_target_properties(hma_fuse_test_daemon PROPERTIES OUTPUT_NAME fuse_jni)
    target_link_libraries(hma_fuse_test_daemon PRIVATE hma_fuse_test_base)
    target_compile_options(hma_fuse_test_daemon PRIVATE -O0 -fno-builtin -fno-inline)
    add_library(hma_fuse_test_renamechild_daemon SHARED "${HMA_TESTS}/fake_fuse.cpp")
    set_target_properties(hma_fuse_test_renamechild_daemon PROPERTIES
        OUTPUT_NAME fuse_jni LIBRARY_OUTPUT_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/rename-child")
    target_compile_definitions(hma_fuse_test_renamechild_daemon PRIVATE HMA_FIXTURE_RENAME_CHILD_ONLY)
    target_link_libraries(hma_fuse_test_renamechild_daemon PRIVATE hma_fuse_test_base)
    target_compile_options(hma_fuse_test_renamechild_daemon PRIVATE -O0 -fno-builtin -fno-inline)
    add_executable(hma_fuse_tests "${HMA_TESTS}/native_tests.cpp")
    target_compile_definitions(hma_fuse_tests PRIVATE FUSEFIXER_HOOK_TESTS NDEBUG)
    target_link_libraries(hma_fuse_tests PRIVATE hma_fuse dobby dl)
endif()
