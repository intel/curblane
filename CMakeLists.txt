# Copyright (C) 2026 Intel Corporation
# SPDX-License-Identifier: Apache-2.0
#
# curblane - the provenance-first guardrail engine (3 checkpoints, 5 verdicts,
# JSON policy). A dependency-free STATIC library: nlohmann/json only.
#

cmake_minimum_required(VERSION 3.20)
project(curblane LANGUAGES CXX VERSION 0.1.0)

# ---------------------------------------------------------------------------
# Semantic Guardrails
#   curblane          - the guardrail engine, a standalone STATIC library
#   curblane-server   - a small cpp-httplib server exposing /v1/guardrails/*
#   curblane-tests    - gtest unit + endpoint tests
#
# The core library + server depend on nothing but a vendored nlohmann/json and
# (server only) a vendored cpp-httplib. No NASM or OpenVINO is required.
# ---------------------------------------------------------------------------

set(CURBLANE_IS_TOP_LEVEL OFF)
if(CMAKE_CURRENT_SOURCE_DIR STREQUAL CMAKE_SOURCE_DIR)
    set(CURBLANE_IS_TOP_LEVEL ON)
endif()

# Top-level C++ standard default. Embedded, curblane::curblane requires at least
# C++20 via PUBLIC target_compile_features without overriding a host's newer standard.
if(CURBLANE_IS_TOP_LEVEL)
    set(CMAKE_CXX_STANDARD 20)
    set(CMAKE_CXX_STANDARD_REQUIRED ON)
endif()
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

# A default build type for a top-level build only. Embedded, the build type belongs to the host: forcing Release into
# the cache here would change how the host's own code is built (-O3 -DNDEBUG) (docs/embedding.md).
if(CURBLANE_IS_TOP_LEVEL AND NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE Release CACHE STRING "" FORCE)
endif()

# Intel C/C++ compiler flag standard (warnings, CFI/CET, stack protection, PIE, RELRO, ...).
# PRIVATE flags of curblane's own targets: no header, ABI or behaviour change (docs/embedding.md).
include(${CMAKE_CURRENT_SOURCE_DIR}/cmake/IntelHardening.cmake)

# Build contract (docs/embedding.md). Embedded (add_subdirectory / FetchContent) the only thing built is
# the Core target curblane::curblane: every option below defaults OFF, and no option changes Core.
# Standalone, everything defaults ON.
option(CURBLANE_BUILD_SERVER "Build the curblane HTTP server"        ${CURBLANE_IS_TOP_LEVEL})
option(CURBLANE_INSTALL      "Generate install and export rules"     ${CURBLANE_IS_TOP_LEVEL})
option(CURBLANE_BUILD_MODELS "Build curblane::models, the HTTP clients for the model checks (the server needs them)" ${CURBLANE_IS_TOP_LEVEL})
option(CURBLANE_BUILD_MEMORY "Build curblane::memory, the host side of a privacy-preserving long-term memory (needs the PII detector and stand-ins)" ${CURBLANE_IS_TOP_LEVEL})

# Checks that can be left out of curblane::curblane. ON in every build, so the
# default Core is the same embedded or standalone. What was built is in the generated curblane/features.h.
option(CURBLANE_WITH_CONTENT_LIMITS    "content-flood, output-size, context-budget, refusal-review" ON)
option(CURBLANE_WITH_PROMPT_INJECTION  "The prompt-injection check"                                ON)
option(CURBLANE_WITH_TOOL_SCHEMA       "The tool-schema check and its JSON Schema validator"       ON)
option(CURBLANE_WITH_OUTPUT_INJECTION  "The output-injection check"                                ON)
option(CURBLANE_WITH_SEMANTIC          "The semantic check (a host-wired classifier)"              ON)
option(CURBLANE_WITH_ALIGNMENT         "The alignment check (a host-wired judge)"                  ON)
option(CURBLANE_WITH_PII               "The PII detector and the pii check (exfil then scans less)" ON)
option(CURBLANE_WITH_PII_NATIONAL_IDS  "The detector's table of national, tax and health numbers"  ON)
option(CURBLANE_WITH_PII_CUSTOM        "Identifiers a policy defines (checks.pii.identifiers)"      ON)
option(CURBLANE_WITH_PII_SUBSTITUTION  "Stand-ins for PII (the surrogate operator, substitute)"     ON)
option(CURBLANE_WITH_SECRETS           "The credential scanner exfil uses (scanSecrets)"           ON)
option(CURBLANE_WITH_SHELL_CLASSIFIER  "The shell-command classifier, program specs, command-review" ON)
option(CURBLANE_WITH_POWERSHELL        "The classifier's PowerShell and cmd.exe readers"           ON)
option(CURBLANE_WITH_CODE_CLASSIFIER   "The classifier's reader for code given to interpreters"    ON)
option(CURBLANE_WITH_JUDGE             "The model-judge checks: topic-control, grounding, command-review" ON)
option(CURBLANE_WITH_ACTION_CHECKS     "destructive, exfil, tool-gate, provenance, tool-scope, decisions and the approval options" ON)

# One switch per test group, so a group's tests are never registered because of another group's switch.
# CURBLANE_BUILD_TESTS is the compatibility umbrella and means Core tests only.
option(CURBLANE_BUILD_TESTS            "Build the Core unit tests (umbrella: Core only)"   ${CURBLANE_IS_TOP_LEVEL})
option(CURBLANE_BUILD_CORE_TESTS       "Core library unit tests (needs GoogleTest)"        ${CURBLANE_BUILD_TESTS})
option(CURBLANE_BUILD_SERVER_TESTS     "HTTP server tests (needs CURBLANE_BUILD_SERVER)"   ${CURBLANE_IS_TOP_LEVEL})
option(CURBLANE_BUILD_MODELS_TESTS     "curblane::models tests (needs CURBLANE_BUILD_MODELS)" ${CURBLANE_IS_TOP_LEVEL})
option(CURBLANE_BUILD_ADAPTER_TESTS    "Python and JS adapter tests (needs python3/node)"  ${CURBLANE_IS_TOP_LEVEL})
option(CURBLANE_REQUIRE_TEST_RUNTIMES  "Fail configure if python3/node needed by enabled tests is missing" OFF)

# The server asks its models through curblane::models, so building the server builds it.
if(CURBLANE_BUILD_SERVER AND NOT CURBLANE_BUILD_MODELS)
    message(STATUS "curblane: CURBLANE_BUILD_SERVER builds curblane::models too")
    set(CURBLANE_BUILD_MODELS ON)
endif()

if(CURBLANE_BUILD_MODELS_TESTS AND NOT CURBLANE_BUILD_MODELS)
    message(FATAL_ERROR "CURBLANE_BUILD_MODELS_TESTS=ON needs CURBLANE_BUILD_MODELS=ON "
                        "(refusing to silently skip the tests)")
endif()

if(CURBLANE_BUILD_SERVER_TESTS AND NOT CURBLANE_BUILD_SERVER)
    message(FATAL_ERROR "CURBLANE_BUILD_SERVER_TESTS=ON needs CURBLANE_BUILD_SERVER=ON "
                        "(refusing to silently skip the tests)")
endif()

# CMake's FetchContent extract-then-rename step fails intermittently with
# "Permission denied" on a Windows drive mounted into WSL (drvfs/9p). When the
# build tree is on such a mount, stage ALL FetchContent deps (googletest)
# on the Linux-native filesystem. Overridable on the command line.
if(NOT DEFINED CACHE{FETCHCONTENT_BASE_DIR} AND CMAKE_BINARY_DIR MATCHES "^/mnt/[a-z]/")
    set(FETCHCONTENT_BASE_DIR "$ENV{HOME}/.cache/curblane/_deps"
        CACHE PATH "off-mount FetchContent staging (drvfs rename workaround)" FORCE)
    message(STATUS "curblane: build tree is on a Windows mount; "
                   "staging FetchContent under ${FETCHCONTENT_BASE_DIR}")
endif()

# --- nlohmann/json: reuse the parent's target if present, else vendored header
set(_curblane_install_incdir "include")
if(CURBLANE_INSTALL)
    include(GNUInstallDirs)
    set(_curblane_install_incdir "${CMAKE_INSTALL_INCLUDEDIR}")
endif()

if(NOT TARGET nlohmann_json::nlohmann_json)
    add_library(curblane_json INTERFACE)
    target_include_directories(curblane_json INTERFACE
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/third_party/nlohmann_json>
        $<INSTALL_INTERFACE:${_curblane_install_incdir}>)
    add_library(nlohmann_json::nlohmann_json ALIAS curblane_json)
    set(CURBLANE_USES_VENDORED_JSON ON)
    message(STATUS "curblane: using vendored nlohmann/json (third_party/nlohmann_json)")
else()
    set(CURBLANE_USES_VENDORED_JSON OFF)
    message(STATUS "curblane: using parent-provided nlohmann_json::nlohmann_json")
endif()

add_subdirectory(src/curblane)

if(CURBLANE_BUILD_MODELS)
    add_subdirectory(src/models)
endif()

if(CURBLANE_BUILD_SERVER)
    add_subdirectory(src/server)
endif()

if(CURBLANE_BUILD_MEMORY AND CURBLANE_WITH_PII AND CURBLANE_WITH_PII_SUBSTITUTION)
    add_subdirectory(src/memory)
endif()

if(CURBLANE_BUILD_CORE_TESTS OR CURBLANE_BUILD_SERVER_TESTS OR CURBLANE_BUILD_MODELS_TESTS
   OR CURBLANE_BUILD_ADAPTER_TESTS)
    enable_testing()
    add_subdirectory(tests)
endif()

# libFuzzer targets (tests/fuzz/README.md): clang or clang-cl only, the whole tree built with AddressSanitizer.
option(CURBLANE_BUILD_FUZZERS "Build the libFuzzer targets (needs clang)" OFF)
if(CURBLANE_BUILD_FUZZERS)
    if(NOT CURBLANE_WITH_SHELL_CLASSIFIER)
        message(FATAL_ERROR "CURBLANE_BUILD_FUZZERS fuzzes the shell classifier: it needs CURBLANE_WITH_SHELL_CLASSIFIER")
    endif()
    add_subdirectory(tests/fuzz)
endif()

