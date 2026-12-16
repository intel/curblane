# Copyright (C) 2026 Intel Corporation
# SPDX-License-Identifier: Apache-2.0
# curblane::models: the clients that ask a model service for a verdict over HTTP (include/curblane/models/). The
# semantic classifier, the alignment judge, the model judge and the entity recogniser, each built with the check it
# serves. curblane-server uses them, and an application that embeds curblane can link them instead of writing its own.
# Core (curblane::curblane) stays free of them: this target adds cpp-httplib and the platform's socket library.
find_package(Threads REQUIRED)

# models.cpp reads the config and builds the clients a build has; each client is built with the check it serves.
add_library(curblane_models STATIC models.cpp)
if(CURBLANE_WITH_SEMANTIC)
    target_sources(curblane_models PRIVATE semantic_http.cpp)
endif()
if(CURBLANE_WITH_PII)
    target_sources(curblane_models PRIVATE entity_http.cpp)
endif()
if(CURBLANE_WITH_ALIGNMENT)
    target_sources(curblane_models PRIVATE alignment_http.cpp)
endif()
if(CURBLANE_WITH_JUDGE)
    target_sources(curblane_models PRIVATE judge_http.cpp)
endif()

target_link_libraries(curblane_models PUBLIC curblane::curblane Threads::Threads)
if(WIN32)
    target_link_libraries(curblane_models PUBLIC ws2_32)
endif()
# src/common (env.h, json_limits.h, httplib_include.h) and cpp-httplib are used inside the target only: no public
# header includes them.
target_include_directories(curblane_models PRIVATE ${PROJECT_SOURCE_DIR}/src ${CMAKE_CURRENT_SOURCE_DIR})
target_include_directories(curblane_models SYSTEM PRIVATE ${PROJECT_SOURCE_DIR}/third_party/httplib)
set_target_properties(curblane_models PROPERTIES EXPORT_NAME models POSITION_INDEPENDENT_CODE ON)
add_library(curblane::models ALIAS curblane_models)
curblane_apply_hardening(curblane_models)

if(CURBLANE_INSTALL)
    include(GNUInstallDirs)
    install(TARGETS curblane_models EXPORT curblaneTargets ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR})
endif()
