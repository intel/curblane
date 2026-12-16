# libFuzzer targets (README.md). The tree is configured with `-fsanitize=address,fuzzer-no-link`, so the library is
# instrumented too. With clang, `-fsanitize=fuzzer` brings libFuzzer and its main; with clang-cl the runtimes are
# linked by name (CMAKE_EXE_LINKER_FLAGS, README.md) and the target has its own main, which runs libFuzzer's driver.
if(NOT CMAKE_CXX_COMPILER_ID STREQUAL "Clang")
    message(FATAL_ERROR "CURBLANE_BUILD_FUZZERS needs clang or clang-cl")
endif()

foreach(fuzzer shell wrap)
    add_executable(curblane-fuzz-${fuzzer} fuzz_${fuzzer}.cpp)
    target_link_libraries(curblane-fuzz-${fuzzer} PRIVATE curblane::curblane)
    curblane_apply_hardening(curblane-fuzz-${fuzzer} TEST)
    if(CMAKE_CXX_COMPILER_FRONTEND_VARIANT STREQUAL "MSVC")
        target_compile_definitions(curblane-fuzz-${fuzzer} PRIVATE CURBLANE_FUZZ_OWN_MAIN)
    else()
        target_compile_options(curblane-fuzz-${fuzzer} PRIVATE -fsanitize=fuzzer)
        target_link_options(curblane-fuzz-${fuzzer} PRIVATE -fsanitize=fuzzer,address)
    endif()
endforeach()
