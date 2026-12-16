# Copyright (C) 2026 Intel Corporation
# SPDX-License-Identifier: Apache-2.0
#
# Standalone consumer project that consumes an installed (and relocated) curblane
# package via find_package(curblane REQUIRED). Driven by tests/install/run.cmake.
cmake_minimum_required(VERSION 3.20)
project(curblane_install_consumer LANGUAGES CXX)

option(EXPECT_MEMORY "Assert curblane::memory is exported and link it" OFF)

# Disable system search paths only after project() has located the compiler and
# build tool, so find_package(curblane) and any transitive find_dependency()
# cannot silently pick up host-installed packages.
set(CMAKE_FIND_USE_SYSTEM_ENVIRONMENT_PATH OFF)
set(CMAKE_FIND_USE_CMAKE_SYSTEM_PATH OFF)
set(CMAKE_FIND_USE_PACKAGE_REGISTRY OFF)
set(CMAKE_FIND_USE_SYSTEM_PACKAGE_REGISTRY OFF)

find_package(curblane REQUIRED CONFIG)

if(NOT TARGET curblane::curblane)
    message(FATAL_ERROR "install-package violated: curblane::curblane target missing")
endif()

add_executable(consumer main.cpp)
target_link_libraries(consumer PRIVATE curblane::curblane)

if(EXPECT_MEMORY)
    if(NOT TARGET curblane::memory)
        message(FATAL_ERROR "install-package violated: curblane::memory target missing")
    endif()
    target_link_libraries(consumer PRIVATE curblane::memory)
    target_compile_definitions(consumer PRIVATE CURBLANE_EXPECT_MEMORY=1)
endif()
