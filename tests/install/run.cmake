# Copyright (C) 2026 Intel Corporation
# SPDX-License-Identifier: Apache-2.0
#
# Installs curblane from an existing build tree into a staging prefix, relocates
# the prefix to a new path, verifies exported CMake files contain no source or
# build-tree paths, configures/builds/runs tests/install/CMakeLists.txt via
# find_package(curblane REQUIRED) without system package search paths, and fails
# on any mismatch.

file(REMOVE_RECURSE "${WORK}")
file(MAKE_DIRECTORY "${WORK}")

set(_stage "${WORK}/stage")
set(_prefix "${WORK}/relocated")
set(_bld "${WORK}/consumer-build")

function(_run)
    execute_process(COMMAND ${ARGN} RESULT_VARIABLE rc OUTPUT_VARIABLE out ERROR_VARIABLE err)
    if(NOT rc EQUAL 0)
        message(FATAL_ERROR "${ARGN} failed (${rc}):\n${out}\n${err}")
    endif()
endfunction()

# 1. Install the already-built outer tree into _stage.
set(_install_args --install "${OUTER_BLD}" --prefix "${_stage}")
if(CONFIG)
    list(APPEND _install_args --config "${CONFIG}")
endif()
_run("${CMAKE_COMMAND}" ${_install_args})

# 2. Relocate the installed tree to prove relocatability.
file(RENAME "${_stage}" "${_prefix}")

# 3. Verify exported CMake files embed no source-tree or build-tree paths.
file(GLOB_RECURSE _cmake_files "${_prefix}/*.cmake")
if(NOT _cmake_files)
    message(FATAL_ERROR "install-package violated: no CMake package files installed under ${_prefix}")
endif()
file(TO_CMAKE_PATH "${OUTER_SRC}" _src_norm)
file(TO_CMAKE_PATH "${OUTER_BLD}" _bld_norm)
foreach(_f ${_cmake_files})
    file(READ "${_f}" _body)
    string(FIND "${_body}" "${_src_norm}" _has_src)
    string(FIND "${_body}" "${_bld_norm}" _has_bld)
    if(NOT _has_src EQUAL -1 OR NOT _has_bld EQUAL -1)
        message(FATAL_ERROR "install-package violated: ${_f} embeds source/build path")
    endif()
endforeach()

# 4. Configure, build, and execute the standalone find_package consumer.
set(_cfg_args
    -S "${SRC}"
    -B "${_bld}"
    "-DCMAKE_PREFIX_PATH=${_prefix}"
    "-DEXPECT_MEMORY=${EXPECT_MEMORY}"
)
if(EXTRA_NLOHMANN_DIR)
    list(APPEND _cfg_args "-Dnlohmann_json_DIR=${EXTRA_NLOHMANN_DIR}")
endif()
if(GENERATOR)
    list(APPEND _cfg_args -G "${GENERATOR}")
endif()
if(CONFIG AND NOT GENERATOR MATCHES "Visual Studio|Xcode|Multi-Config")
    list(APPEND _cfg_args "-DCMAKE_BUILD_TYPE=${CONFIG}")
endif()
if(PLATFORM)
    list(APPEND _cfg_args -A "${PLATFORM}")
endif()
_run("${CMAKE_COMMAND}" ${_cfg_args})

set(_build_args --build "${_bld}" --target consumer --parallel)
if(CONFIG)
    list(APPEND _build_args --config "${CONFIG}")
endif()
_run("${CMAKE_COMMAND}" ${_build_args})

set(_exe "")
foreach(_cand
    "${_bld}/${CONFIG}/consumer.exe"
    "${_bld}/${CONFIG}/consumer"
    "${_bld}/consumer.exe"
    "${_bld}/consumer"
)
    if(EXISTS "${_cand}")
        set(_exe "${_cand}")
        break()
    endif()
endforeach()
if(NOT _exe)
    message(FATAL_ERROR "install-package violated: consumer binary not found under ${_bld}")
endif()
_run("${_exe}")

message(STATUS "install-package contract holds (${_prefix})")
