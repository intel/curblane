include(GNUInstallDirs)
find_package(Threads REQUIRED)

# Endpoint logic + the optional HTTP semantic-classifier adapter. Split from
# main.cpp so tests can drive it without opening a listening socket. (The
# semantic adapter is an outbound HTTP *client* — it pulls in cpp-httplib.)
add_library(curblane_server_handlers STATIC
    handlers.cpp
    conversation_signals.cpp
)
# each model adapter serves one module, and is built with it
if(CURBLANE_WITH_SEMANTIC)
    target_sources(curblane_server_handlers PRIVATE semantic_http.cpp)
endif()
if(CURBLANE_WITH_PII)
    target_sources(curblane_server_handlers PRIVATE entity_http.cpp)
endif()
if(CURBLANE_WITH_ALIGNMENT)
    target_sources(curblane_server_handlers PRIVATE alignment_http.cpp)
endif()
if(CURBLANE_WITH_JUDGE)
    target_sources(curblane_server_handlers PRIVATE judge_http.cpp)
endif()
target_link_libraries(curblane_server_handlers PUBLIC curblane::curblane Threads::Threads)
target_include_directories(curblane_server_handlers SYSTEM PUBLIC
    ${PROJECT_SOURCE_DIR}/third_party/httplib
)
if(WIN32)
    target_link_libraries(curblane_server_handlers PUBLIC ws2_32)
endif()
add_library(curblane::server_handlers ALIAS curblane_server_handlers)
curblane_apply_hardening(curblane_server_handlers)

add_executable(curblane-server main.cpp)
target_link_libraries(curblane-server PRIVATE curblane::server_handlers)
target_include_directories(curblane-server PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
curblane_apply_hardening(curblane-server)

if(CURBLANE_INSTALL)
    install(TARGETS curblane-server RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
endif()
