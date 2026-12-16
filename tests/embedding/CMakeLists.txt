# Copyright (C) 2026 Intel Corporation
# SPDX-License-Identifier: Apache-2.0
#
# A stand-in for a host project that embeds curblane.
# Configuring it FAILS if embedding pulls in anything beyond the Core target. Run by CTest as
# `embedding-contract` (tests/CMakeLists.txt). See docs/embedding.md.
cmake_minimum_required(VERSION 3.20)
project(curblane_embedding_check LANGUAGES CXX)

# The host picks its own MSVC runtime; curblane must follow it, not override it.
set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")

# No curblane option is set here: what is proven is what an embedded build does by DEFAULT. (A host
# that wants to be explicit may still set CURBLANE_BUILD_SERVER / _TESTS to OFF.)
# A host that chose no build type (some CMake versions and generators default to one, which would hide the check below).
if(NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE "" CACHE STRING "" FORCE)
endif()
set(_host_build_type "${CMAKE_BUILD_TYPE}")   # checked after curblane is added (6 below)
set(_host_had_pie_cache FALSE)
if(DEFINED CACHE{CMAKE_CXX_LINK_PIE_SUPPORTED} OR DEFINED CACHE{CMAKE_CXX_LINK_NO_PIE_SUPPORTED})
    set(_host_had_pie_cache TRUE)
endif()
add_subdirectory(${CURBLANE_SOURCE_DIR} curblane EXCLUDE_FROM_ALL)

add_executable(host main.cpp)
target_link_libraries(host PRIVATE curblane::curblane)

# --- the contract ----------------------------------------------------------------------------
function(_fail msg)
    message(FATAL_ERROR "embedding contract violated: ${msg}")
endfunction()

# 1. Nothing optional was created, whatever its option defaults.
foreach(t curblane-server curblane_server_handlers curblane_memory curblane::memory curblane_models curblane::models
          curblane-tests curblane-server-tests curblane-models-tests GTest::gtest gtest)
    if(TARGET ${t})
        _fail("target '${t}' exists in an embedded build")
    endif()
endforeach()

# 2. Every curblane option an embedded build can leave on is off by default (nothing was set above).
foreach(o CURBLANE_BUILD_SERVER CURBLANE_BUILD_MODELS CURBLANE_BUILD_MEMORY CURBLANE_BUILD_TESTS CURBLANE_INSTALL
          CURBLANE_BUILD_CORE_TESTS CURBLANE_BUILD_SERVER_TESTS CURBLANE_BUILD_MODELS_TESTS CURBLANE_BUILD_ADAPTER_TESTS)
    if(${o})
        _fail("${o} defaults ON when embedded")
    endif()
endforeach()

# 3. No tests registered, no install rules written into the host's install tree.
get_property(_tests DIRECTORY ${CMAKE_BINARY_DIR}/curblane PROPERTY TESTS)
if(_tests)
    _fail("tests were registered: ${_tests}")
endif()
# (install rules are checked after generate, by tests/embedding/run.cmake)

# 4. Core links nothing but the JSON header target.
get_target_property(_libs curblane LINK_LIBRARIES)
foreach(l ${_libs})
    if(NOT l MATCHES "nlohmann_json")
        _fail("curblane::curblane links '${l}'")
    endif()
endforeach()

# 5. The host's MSVC runtime reached the Core target.
if(MSVC)
    get_target_property(_rt curblane MSVC_RUNTIME_LIBRARY)
    if(NOT _rt STREQUAL CMAKE_MSVC_RUNTIME_LIBRARY)
        _fail("MSVC_RUNTIME_LIBRARY is '${_rt}', the host asked for '${CMAKE_MSVC_RUNTIME_LIBRARY}'")
    endif()
endif()

# 6. The host's build type is the host's. Adding curblane must not change CMAKE_BUILD_TYPE (forcing Release into the
# cache would build the host's own code with -O3 -DNDEBUG).
if(NOT CMAKE_CONFIGURATION_TYPES AND NOT "${CMAKE_BUILD_TYPE}" STREQUAL "${_host_build_type}")
    _fail("CMAKE_BUILD_TYPE was '${_host_build_type}' and is '${CMAKE_BUILD_TYPE}': curblane set a build type for the host")
endif()

# 7. No cache variable was written that CMake reads for every target: check_pie_supported() writes the PIE ones, and
#    with them the host's own executables change how they link (a PIE host that sets
#    CMAKE_POSITION_INDEPENDENT_CODE OFF gets -no-pie, one that sets it ON gets -pie).
if(NOT _host_had_pie_cache AND (DEFINED CACHE{CMAKE_CXX_LINK_PIE_SUPPORTED} OR DEFINED CACHE{CMAKE_CXX_LINK_NO_PIE_SUPPORTED}))
    _fail("curblane wrote CMAKE_CXX_LINK_PIE_SUPPORTED / CMAKE_CXX_LINK_NO_PIE_SUPPORTED into the host's cache")
endif()
