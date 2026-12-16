# Copyright (C) 2026 Intel Corporation
# SPDX-License-Identifier: Apache-2.0

add_library(curblane STATIC
    guardrail_engine.cpp
    policy.cpp
    checks_restore.cpp
    checks_action.cpp
    checks_judge.cpp
    hidden_text.cpp
    entity_types.cpp
    entity_substitution.cpp
    alignment.cpp
    session.cpp
    safe_regex.cpp   # json_schema (tool-schema) and the customer rules of prompt-injection both use it
)
add_library(curblane::curblane ALIAS curblane)
curblane_apply_hardening(curblane)

# The checks that can be left out (CURBLANE_WITH_<MODULE>, top-level CMakeLists.txt), and their sources.
set(CURBLANE_MODULE_SOURCES_CONTENT_LIMITS   checks_content.cpp)
set(CURBLANE_MODULE_SOURCES_PROMPT_INJECTION checks_injection.cpp)
set(CURBLANE_MODULE_SOURCES_TOOL_SCHEMA      checks_tool_schema.cpp json_schema.cpp)
set(CURBLANE_MODULE_SOURCES_OUTPUT_INJECTION checks_output_injection.cpp)
set(CURBLANE_MODULE_SOURCES_SEMANTIC         semantic_check.cpp)
set(CURBLANE_MODULE_SOURCES_ALIGNMENT        checks_alignment.cpp)
set(CURBLANE_MODULE_SOURCES_PII              checks_pii.cpp contextual.cpp pii.cpp pii_checks.cpp pii_scan.cpp pii_network.cpp pii_devices.cpp pii_address.cpp)
set(CURBLANE_MODULE_SOURCES_PII_NATIONAL_IDS pii_ids.cpp)
set(CURBLANE_MODULE_SOURCES_PII_CUSTOM       pii_custom.cpp pii_regex.cpp)
set(CURBLANE_MODULE_SOURCES_PII_SUBSTITUTION pii_surrogate.cpp)
set(CURBLANE_MODULE_SOURCES_SECRETS          secret_scan.cpp)
# command-review asks the judge about what the classifier found, by the destructive check's rules: built with all three (below)
set(CURBLANE_MODULE_SOURCES_SHELL_CLASSIFIER shell_parse.cpp shell_classify.cpp program_spec.cpp command_notes.cpp
                                             ${CMAKE_CURRENT_BINARY_DIR}/generated/program_files.cpp)
set(CURBLANE_MODULE_SOURCES_POWERSHELL       shell_powershell.cpp)
set(CURBLANE_MODULE_SOURCES_CODE_CLASSIFIER  code_classify.cpp)
set(CURBLANE_MODULE_SOURCES_JUDGE            checks_judge.cpp)
set(CURBLANE_MODULE_SOURCES_ACTION_CHECKS    checks_action.cpp checks_scope.cpp)
# the parts of a module, off whenever it is
foreach(part PII_NATIONAL_IDS PII_CUSTOM PII_SUBSTITUTION)
    set(CURBLANE_MODULE_PARENT_${part} PII)
endforeach()
foreach(part POWERSHELL CODE_CLASSIFIER)
    set(CURBLANE_MODULE_PARENT_${part} SHELL_CLASSIFIER)
endforeach()
foreach(module CONTENT_LIMITS PROMPT_INJECTION TOOL_SCHEMA OUTPUT_INJECTION SEMANTIC ALIGNMENT PII PII_NATIONAL_IDS
               PII_CUSTOM PII_SUBSTITUTION SECRETS SHELL_CLASSIFIER POWERSHELL CODE_CLASSIFIER JUDGE ACTION_CHECKS)
    set(_curblane_on ${CURBLANE_WITH_${module}})
    set(_curblane_why "CURBLANE_WITH_${module}=OFF")
    set(_curblane_parent ${CURBLANE_MODULE_PARENT_${module}})
    if(_curblane_parent AND NOT CURBLANE_WITH_${_curblane_parent})
        set(_curblane_on OFF)
        set(_curblane_why "part of ${_curblane_parent}, which is OFF")
    endif()
    if(_curblane_on)
        set(CURBLANE_HAS_${module} 1)
        target_sources(curblane PRIVATE ${CURBLANE_MODULE_SOURCES_${module}})
    else()
        set(CURBLANE_HAS_${module} 0)
        message(STATUS "curblane: built without ${module} (${_curblane_why})")
    endif()
endforeach()
if(CURBLANE_HAS_SHELL_CLASSIFIER AND CURBLANE_HAS_JUDGE AND CURBLANE_HAS_ACTION_CHECKS)
    target_sources(curblane PRIVATE checks_command_review.cpp)
endif()
# curblane/features.h: what this build includes, for the library and for the host that includes its headers.
configure_file(
    ${PROJECT_SOURCE_DIR}/include/curblane/features.h.in
    ${CMAKE_CURRENT_BINARY_DIR}/generated/curblane/features.h
    @ONLY
)

# What the shell classifier knows about programs (docs/plan-program-specs.md): the data files, embedded at build time.
if(CURBLANE_HAS_SHELL_CLASSIFIER)
    file(GLOB CURBLANE_PROGRAM_FILES CONFIGURE_DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/programs/*.json)
    list(SORT CURBLANE_PROGRAM_FILES)
    add_custom_command(
        OUTPUT ${CMAKE_CURRENT_BINARY_DIR}/generated/program_files.cpp
        COMMAND ${CMAKE_COMMAND} -DOUT=${CMAKE_CURRENT_BINARY_DIR}/generated/program_files.cpp -DSYMBOL=kProgramFiles
                "-DFILES=${CURBLANE_PROGRAM_FILES}" -P ${PROJECT_SOURCE_DIR}/cmake/EmbedFiles.cmake
        DEPENDS ${CURBLANE_PROGRAM_FILES} ${PROJECT_SOURCE_DIR}/cmake/EmbedFiles.cmake
        COMMENT "Embedding the shell classifier's program specs"
        VERBATIM
    )
endif()
target_include_directories(curblane PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})

# curblane/version.h — single source of truth for the version + wire-schema
# version, generated from PROJECT_VERSION.
configure_file(
    ${PROJECT_SOURCE_DIR}/include/curblane/version.h.in
    ${CMAKE_CURRENT_BINARY_DIR}/generated/curblane/version.h
    @ONLY
)

target_include_directories(curblane PUBLIC
    $<BUILD_INTERFACE:${PROJECT_SOURCE_DIR}/include>
    $<BUILD_INTERFACE:${CMAKE_CURRENT_BINARY_DIR}/generated>
    $<INSTALL_INTERFACE:${_curblane_install_incdir}>
)
target_link_libraries(curblane PUBLIC nlohmann_json::nlohmann_json)
target_compile_features(curblane PUBLIC cxx_std_20)

set_target_properties(curblane PROPERTIES
    OUTPUT_NAME curblane
    POSITION_INDEPENDENT_CODE ON
)

# --- install / export so a downstream project can find_package(curblane) ---
# Off when curblane is embedded (CURBLANE_INSTALL): the host project owns its own install tree.
if(CURBLANE_INSTALL)
    include(GNUInstallDirs)
    include(CMakePackageConfigHelpers)

    install(TARGETS curblane EXPORT curblaneTargets
        ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
        LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
    )
    install(DIRECTORY ${PROJECT_SOURCE_DIR}/include/curblane
        DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}
        PATTERN "*.in" EXCLUDE
    )
    install(FILES ${CMAKE_CURRENT_BINARY_DIR}/generated/curblane/version.h
                  ${CMAKE_CURRENT_BINARY_DIR}/generated/curblane/features.h
        DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/curblane
    )
    if(TARGET curblane_json)
        install(TARGETS curblane_json EXPORT curblaneTargets)
        install(DIRECTORY ${PROJECT_SOURCE_DIR}/third_party/nlohmann_json/nlohmann
            DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}
        )
    endif()
    install(FILES ${PROJECT_SOURCE_DIR}/config/guardrail-policy.json
        DESTINATION ${CMAKE_INSTALL_DATADIR}/curblane
    )

    install(EXPORT curblaneTargets
        FILE curblaneTargets.cmake
        NAMESPACE curblane::
        DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/curblane
    )
    configure_package_config_file(
        ${PROJECT_SOURCE_DIR}/cmake/curblaneConfig.cmake.in
        ${CMAKE_CURRENT_BINARY_DIR}/curblaneConfig.cmake
        INSTALL_DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/curblane
    )
    write_basic_package_version_file(
        ${CMAKE_CURRENT_BINARY_DIR}/curblaneConfigVersion.cmake
        VERSION ${PROJECT_VERSION}
        COMPATIBILITY SameMajorVersion
    )
    install(FILES
        ${CMAKE_CURRENT_BINARY_DIR}/curblaneConfig.cmake
        ${CMAKE_CURRENT_BINARY_DIR}/curblaneConfigVersion.cmake
        DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/curblane
    )
endif()
