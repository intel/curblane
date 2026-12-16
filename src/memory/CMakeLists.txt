# Copyright (C) 2026 Intel Corporation
# SPDX-License-Identifier: Apache-2.0
# curblane::memory: the host's side of keeping personal data out of an assistant's long-term memory (include/curblane/memory.h).
# Optional, built on top of curblane::curblane, and it adds no dependency: the list is kept as a small JSON file.
add_library(curblane_memory STATIC memory.cpp)
target_link_libraries(curblane_memory PUBLIC curblane::curblane)
set_target_properties(curblane_memory PROPERTIES EXPORT_NAME memory)
add_library(curblane::memory ALIAS curblane_memory)
curblane_apply_hardening(curblane_memory)

if(CURBLANE_INSTALL)
    include(GNUInstallDirs)
    install(TARGETS curblane_memory EXPORT curblaneTargets ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR})
endif()
