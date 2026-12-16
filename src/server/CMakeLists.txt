include(GNUInstallDirs)
find_package(Threads REQUIRED)

# Endpoint logic. Split from main.cpp so tests can drive it without opening a listening socket. The model clients
# it is wired to are in curblane::models (src/models).
add_library(curblane_server_handlers STATIC
    handlers.cpp
    conversation_signals.cpp
)
target_link_libraries(curblane_server_handlers PUBLIC curblane::curblane curblane::models Threads::Threads)
target_include_directories(curblane_server_handlers PRIVATE ${PROJECT_SOURCE_DIR}/src)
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
target_include_directories(curblane-server PRIVATE ${CMAKE_CURRENT_SOURCE_DIR} ${PROJECT_SOURCE_DIR}/src)
curblane_apply_hardening(curblane-server)

if(CURBLANE_INSTALL)
    install(TARGETS curblane-server RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
endif()
