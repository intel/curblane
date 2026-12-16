# Copyright (C) 2026 Intel Corporation
# SPDX-License-Identifier: Apache-2.0
#
# Verifies two packaging modes that the default standalone build does not cover:
#   1. Custom CMAKE_INSTALL_INCLUDEDIR with vendored nlohmann/json.
#   2. External nlohmann_json package (CURBLANE_USES_VENDORED_JSON=OFF),
#      confirming find_package(curblane REQUIRED) invokes find_dependency and
#      succeeds when the external package is on CMAKE_PREFIX_PATH.
#
# Usage:
#   cmake -DSRC=<repo> -DWORK=<temp-dir> -DCONFIG=Release [-DGENERATOR=...] [-DPLATFORM=x64] -P scripts/check-install-modes.cmake

if(NOT SRC)
    get_filename_component(SRC "${CMAKE_CURRENT_LIST_DIR}/.." ABSOLUTE)
endif()
if(NOT WORK)
    set(WORK "${SRC}/build-install-modes")
endif()
if(NOT CONFIG)
    set(CONFIG "Release")
endif()

file(REMOVE_RECURSE "${WORK}")
file(MAKE_DIRECTORY "${WORK}")

function(_run)
    execute_process(COMMAND ${ARGN} RESULT_VARIABLE rc OUTPUT_VARIABLE out ERROR_VARIABLE err)
    if(NOT rc EQUAL 0)
        message(FATAL_ERROR "${ARGN} failed (${rc}):\n${out}\n${err}")
    endif()
endfunction()

set(_gen_args "")
if(GENERATOR)
    list(APPEND _gen_args -G "${GENERATOR}")
endif()
if(PLATFORM)
    list(APPEND _gen_args -A "${PLATFORM}")
endif()
set(_cfg_type_arg "")
if(NOT GENERATOR MATCHES "Visual Studio|Xcode|Multi-Config")
    set(_cfg_type_arg "-DCMAKE_BUILD_TYPE=${CONFIG}")
endif()

# ---------------------------------------------------------------------------
# Mode 1: Custom CMAKE_INSTALL_INCLUDEDIR with vendored nlohmann/json
# ---------------------------------------------------------------------------
message(STATUS "check-install-modes [1/2]: custom CMAKE_INSTALL_INCLUDEDIR + vendored JSON")
set(_m1_bld "${WORK}/m1-build")
_run("${CMAKE_COMMAND}" -S "${SRC}" -B "${_m1_bld}" ${_gen_args} ${_cfg_type_arg}
    -DCURBLANE_INSTALL=ON
    -DCURBLANE_BUILD_SERVER=OFF
    -DCURBLANE_BUILD_TESTS=OFF
    -DCURBLANE_BUILD_CORE_TESTS=OFF
    -DCURBLANE_BUILD_SERVER_TESTS=OFF
    -DCURBLANE_BUILD_ADAPTER_TESTS=OFF
    -DCMAKE_INSTALL_INCLUDEDIR=include/curblane-custom)
_run("${CMAKE_COMMAND}" --build "${_m1_bld}" --config "${CONFIG}" --parallel)
_run("${CMAKE_COMMAND}"
    "-DSRC=${SRC}/tests/install"
    "-DWORK=${WORK}/m1-check"
    "-DOUTER_SRC=${SRC}"
    "-DOUTER_BLD=${_m1_bld}"
    -DEXPECT_MEMORY=ON
    "-DCONFIG=${CONFIG}"
    "-DGENERATOR=${GENERATOR}"
    "-DPLATFORM=${PLATFORM}"
    -P "${SRC}/tests/install/run.cmake")

if(NOT EXISTS "${WORK}/m1-check/relocated/include/curblane-custom/curblane/guardrail_engine.h")
    message(FATAL_ERROR "Mode 1 failed: headers were not installed under custom CMAKE_INSTALL_INCLUDEDIR")
endif()
if(EXISTS "${WORK}/m1-check/relocated/include/curblane/guardrail_engine.h")
    message(FATAL_ERROR "Mode 1 failed: headers also leaked into default include/curblane")
endif()

# ---------------------------------------------------------------------------
# Mode 2: External nlohmann_json package (CURBLANE_USES_VENDORED_JSON=OFF)
# ---------------------------------------------------------------------------
message(STATUS "check-install-modes [2/2]: external nlohmann_json package")
set(_ext_json "${WORK}/ext-json-prefix")
file(MAKE_DIRECTORY "${_ext_json}/include/nlohmann" "${_ext_json}/lib/cmake/nlohmann_json")
file(COPY "${SRC}/third_party/nlohmann_json/nlohmann/" DESTINATION "${_ext_json}/include/nlohmann")
file(WRITE "${_ext_json}/lib/cmake/nlohmann_json/nlohmann_jsonConfig.cmake"
"if(NOT TARGET nlohmann_json::nlohmann_json)\n"
"    add_library(nlohmann_json::nlohmann_json INTERFACE IMPORTED)\n"
"    get_filename_component(_pfx \"\${CMAKE_CURRENT_LIST_DIR}/../../..\" ABSOLUTE)\n"
"    set_target_properties(nlohmann_json::nlohmann_json PROPERTIES\n"
"        INTERFACE_INCLUDE_DIRECTORIES \"\${_pfx}/include\")\n"
"endif()\n")

set(_inject "${WORK}/inject-ext-json.cmake")
file(WRITE "${_inject}" "find_package(nlohmann_json REQUIRED CONFIG)\n")

set(_m2_bld "${WORK}/m2-build")
_run("${CMAKE_COMMAND}" -S "${SRC}" -B "${_m2_bld}" ${_gen_args} ${_cfg_type_arg}
    "-DCMAKE_PREFIX_PATH=${_ext_json}"
    "-DCMAKE_PROJECT_TOP_LEVEL_INCLUDES=${_inject}"
    -DCURBLANE_INSTALL=ON
    -DCURBLANE_BUILD_SERVER=OFF
    -DCURBLANE_BUILD_TESTS=OFF
    -DCURBLANE_BUILD_CORE_TESTS=OFF
    -DCURBLANE_BUILD_SERVER_TESTS=OFF
    -DCURBLANE_BUILD_ADAPTER_TESTS=OFF)
_run("${CMAKE_COMMAND}" --build "${_m2_bld}" --config "${CONFIG}" --parallel)
_run("${CMAKE_COMMAND}"
    "-DSRC=${SRC}/tests/install"
    "-DWORK=${WORK}/m2-check"
    "-DOUTER_SRC=${SRC}"
    "-DOUTER_BLD=${_m2_bld}"
    "-DEXTRA_NLOHMANN_DIR=${_ext_json}/lib/cmake/nlohmann_json"
    -DEXPECT_MEMORY=ON
    "-DCONFIG=${CONFIG}"
    "-DGENERATOR=${GENERATOR}"
    "-DPLATFORM=${PLATFORM}"
    -P "${SRC}/tests/install/run.cmake")

if(EXISTS "${WORK}/m2-check/relocated/include/nlohmann/json.hpp")
    message(FATAL_ERROR "Mode 2 failed: vendored nlohmann headers should not be installed when using external JSON")
endif()

# Verify external-JSON curblaneConfig.cmake genuinely requires nlohmann_json when it is absent.
execute_process(
    COMMAND "${CMAKE_COMMAND}"
        -S "${SRC}/tests/install"
        -B "${WORK}/m2-missing-json"
        ${_gen_args}
        "-DCMAKE_PREFIX_PATH=${WORK}/m2-check/relocated"
    RESULT_VARIABLE _missing_rc
    OUTPUT_QUIET ERROR_QUIET
)
if(_missing_rc EQUAL 0)
    message(FATAL_ERROR "Mode 2 failed: external-JSON package configured without nlohmann_json on CMAKE_PREFIX_PATH")
endif()

file(REMOVE_RECURSE "${WORK}")
message(STATUS "check-install-modes: all packaging modes passed")
