if(CURBLANE_BUILD_CORE_TESTS OR CURBLANE_BUILD_SERVER_TESTS)
include(FetchContent)
# (FETCHCONTENT_BASE_DIR is redirected off a Windows mount in the top-level
# CMakeLists.txt — the drvfs rename workaround.)

# GoogleTest. Vendored-offline builds can point GTEST at a local checkout via
# -DFETCHCONTENT_SOURCE_DIR_GOOGLETEST=/path/to/googletest.
FetchContent_Declare(
    googletest
    URL https://github.com/google/googletest/archive/refs/tags/v1.18.0.tar.gz
    URL_HASH SHA256=6e3191c1455468b3fc35a417fb565c1c5071aee1b7e7f85e30cf48a98d37d8b5
    DOWNLOAD_EXTRACT_TIMESTAMP ON
)
# Follow the host's MSVC runtime choice; default to the DLL runtime only when it has made none.
if(NOT DEFINED CMAKE_MSVC_RUNTIME_LIBRARY OR CMAKE_MSVC_RUNTIME_LIBRARY MATCHES "DLL")
    set(gtest_force_shared_crt ON CACHE BOOL "" FORCE)
endif()
set(INSTALL_GTEST OFF CACHE BOOL "" FORCE)
set(BUILD_GMOCK OFF CACHE BOOL "" FORCE)
FetchContent_MakeAvailable(googletest)

include(GoogleTest)
endif()

# --- Core: the engine, the policy, the semantic seam. Needs nothing but the Core target. ---
if(CURBLANE_BUILD_CORE_TESTS)
    add_executable(curblane-tests
        test_guardrail_engine.cpp
        test_audit_sink.cpp
        test_action_verifier.cpp
        test_policy_lint.cpp
        test_policy_strictness.cpp
        test_verdict_composition.cpp
        test_input_handling.cpp
        test_wrapper_tags.cpp
        test_fix_review.cpp
        test_review_open_items.cpp
        test_scanner_review.cpp
        test_substitution.cpp
        test_session.cpp
        test_session_budget.cpp
        test_alignment.cpp
        test_judge.cpp
        test_robustness.cpp
        test_audit_and_strict.cpp
    )
    # The test files of a check this build may leave out (CURBLANE_WITH_<MODULE>); tests in the other files skip
    # themselves when the check they need is not built.
    if(CURBLANE_WITH_SEMANTIC)
        target_sources(curblane-tests PRIVATE test_semantic_check.cpp)
    endif()
    # the matcher is part of the core (prompt-injection's own rules use it as well as tool-schema)
    target_sources(curblane-tests PRIVATE test_safe_regex.cpp)
    if(CURBLANE_WITH_TOOL_SCHEMA)
        target_sources(curblane-tests PRIVATE test_tool_schema.cpp)
    endif()
    if(CURBLANE_WITH_PROMPT_INJECTION)
        target_sources(curblane-tests PRIVATE test_injection_patterns.cpp)
    endif()
    if(CURBLANE_WITH_OUTPUT_INJECTION)
        target_sources(curblane-tests PRIVATE test_output_injection.cpp)
    endif()
    if(CURBLANE_WITH_PII)
        target_sources(curblane-tests PRIVATE test_pii.cpp test_entities.cpp test_entity_check.cpp
            test_pii_languages.cpp)
        if(CURBLANE_WITH_PII_NATIONAL_IDS)
            target_sources(curblane-tests PRIVATE test_pii_ids.cpp test_region.cpp)
        endif()
        if(CURBLANE_WITH_PII_CUSTOM)
            target_sources(curblane-tests PRIVATE test_custom_identifiers.cpp test_pii_fuzz.cpp test_presidio_shapes.cpp)
        endif()
    endif()
    if(CURBLANE_WITH_SECRETS)
        target_sources(curblane-tests PRIVATE test_secrets.cpp)
    endif()
    if(CURBLANE_WITH_SHELL_CLASSIFIER)
        target_sources(curblane-tests PRIVATE test_shell_parse.cpp test_shell_classify.cpp test_command_notes.cpp
            test_program_specs.cpp test_shell_reader_differentials.cpp)
        if(CURBLANE_WITH_POWERSHELL)
            target_sources(curblane-tests PRIVATE test_shell_powershell_differentials.cpp)
        endif()
        if(CURBLANE_WITH_CODE_CLASSIFIER)
            target_sources(curblane-tests PRIVATE test_code_classify.cpp)
        endif()
    endif()
    # test_pii.cpp checks the validators in src/curblane/pii_internal.h directly
    target_include_directories(curblane-tests PRIVATE ${PROJECT_SOURCE_DIR}/src/curblane)
    # test_policy_lint.cpp lints the shipped and example policies in the source tree
    target_compile_definitions(curblane-tests PRIVATE CURBLANE_SOURCE_DIR="${PROJECT_SOURCE_DIR}")
    target_link_libraries(curblane-tests PRIVATE curblane::curblane GTest::gtest GTest::gtest_main)
    gtest_discover_tests(curblane-tests DISCOVERY_TIMEOUT 120)

    # a probe the identifier oracle test drives (tests/ids_oracle.py): is this value valid as this type?
    if(CURBLANE_WITH_PII AND CURBLANE_WITH_PII_NATIONAL_IDS)
        add_executable(curblane-ids-probe ids_probe.cpp)
        target_link_libraries(curblane-ids-probe PRIVATE curblane::curblane)
    endif()

    # The README's embedding example, built and run so it cannot drift from the API. It shows stand-ins, so it runs
    # only in a build with the PII detector and its stand-ins.
    add_executable(curblane-quickstart ${PROJECT_SOURCE_DIR}/examples/quickstart.cpp)
    target_link_libraries(curblane-quickstart PRIVATE curblane::curblane)
    if(CURBLANE_WITH_PII AND CURBLANE_WITH_PII_SUBSTITUTION)
        add_test(NAME example.quickstart COMMAND curblane-quickstart)
    endif()

    # Throughput of the PII detector (not a test): build/tests/Release/curblane-pii-bench [megabytes]
    if(CURBLANE_WITH_PII)
        add_executable(curblane-pii-bench pii_bench.cpp)
        target_link_libraries(curblane-pii-bench PRIVATE curblane::curblane)
        # The detector's spans over JSON lines (curblane-eval/pii/benchmark.py runs it): build/tests/Release/curblane-pii-spans [pack ...]
        add_executable(curblane-pii-spans pii_spans_cli.cpp)
        target_link_libraries(curblane-pii-spans PRIVATE curblane::curblane)
    endif()
    # Cost of the whole engine per check and on adversarial inputs: build/tests/Release/curblane-engine-bench
    add_executable(curblane-engine-bench engine_bench.cpp)
    target_link_libraries(curblane-engine-bench PRIVATE curblane::curblane)
    # The shell-command classifier over JSON lines (curblane-eval/shell/score.py runs it): build/tests/Release/curblane-shell-classify
    if(CURBLANE_WITH_SHELL_CLASSIFIER)
        add_executable(curblane-shell-classify shell_classify_cli.cpp)
        target_link_libraries(curblane-shell-classify PRIVATE curblane::curblane)
        # What the bash reader found, for the differential test against real bash (curblane-eval/shell/differential/)
        add_executable(curblane-shell-parse shell_parse_cli.cpp)
        target_link_libraries(curblane-shell-parse PRIVATE curblane::curblane)
    endif()
endif()

# --- Consumer compatibility: run a consumer's own tests of this engine against the current source.
# A host that embeds curblane usually keeps tests that pin the behaviour it
# relies on, written against the public API. Point CURBLANE_CONSUMER_TESTS at
# such sources (a ;-list) and they are built against THIS source tree instead of the version the consumer pins; every
# behavioural difference a version bump would cause shows up as a failing test, before the bump. Optional: off unless
# given. CURBLANE_CONSUMER_TESTS_WORKDIR is the directory they run in, for tests that read the consumer's own files
# (its shipped policy). See tests/compat/README.md.
set(CURBLANE_CONSUMER_TESTS "" CACHE STRING "A consumer's own test sources (;-list) to build against this engine")
set(CURBLANE_CONSUMER_TESTS_WORKDIR "" CACHE PATH "Working directory for the consumer's tests")
if(CURBLANE_BUILD_CORE_TESTS AND CURBLANE_CONSUMER_TESTS)
    add_executable(curblane-consumer-tests ${CURBLANE_CONSUMER_TESTS})
    target_link_libraries(curblane-consumer-tests PRIVATE curblane::curblane GTest::gtest GTest::gtest_main)
    if(NOT CURBLANE_CONSUMER_TESTS_WORKDIR)
        set(CURBLANE_CONSUMER_TESTS_WORKDIR ${CMAKE_CURRENT_BINARY_DIR})
    endif()
    gtest_discover_tests(curblane-consumer-tests TEST_PREFIX consumer.
                         WORKING_DIRECTORY ${CURBLANE_CONSUMER_TESTS_WORKDIR})
endif()

# --- Embedding contract: a stand-in host project embeds curblane; configure/build fails if anything
# beyond the Core target comes along (no server, no tests, no install rules, host's MSVC runtime kept).
if(CURBLANE_BUILD_CORE_TESTS)
    set(_emb ${CMAKE_CURRENT_BINARY_DIR}/embedding-host)
    # The stand-in host is configured with the same module switches as this build: a tree with files stripped out (the
    # no-PII branch) cannot configure with the defaults, and the contract is about what an embedded build of THIS tree does.
    set(_emb_modules "")
    foreach(_m CONTENT_LIMITS PROMPT_INJECTION TOOL_SCHEMA OUTPUT_INJECTION SEMANTIC ALIGNMENT PII PII_NATIONAL_IDS
               PII_CUSTOM PII_SUBSTITUTION SECRETS SHELL_CLASSIFIER POWERSHELL CODE_CLASSIFIER JUDGE ACTION_CHECKS)
        list(APPEND _emb_modules -DCURBLANE_WITH_${_m}=${CURBLANE_WITH_${_m}})
    endforeach()
    add_test(NAME embedding-contract
        COMMAND ${CMAKE_COMMAND}
            -DSRC=${CMAKE_CURRENT_SOURCE_DIR}/embedding -DBLD=${_emb}
            -DCURBLANE_SOURCE_DIR=${PROJECT_SOURCE_DIR}
            ${_emb_modules}
            -DCONFIG=$<CONFIG> -DGENERATOR=${CMAKE_GENERATOR}
            -P ${CMAKE_CURRENT_SOURCE_DIR}/embedding/run.cmake)
endif()

# --- HTTP server (a Supported component): its own executable, its own switch. ---
if(CURBLANE_BUILD_SERVER_TESTS)
    add_executable(curblane-server-tests
        test_server_handlers.cpp
        test_conversation_signals.cpp
        test_server_review.cpp
    )
    if(CURBLANE_WITH_SEMANTIC)
        target_sources(curblane-server-tests PRIVATE test_semantic_http.cpp)
    endif()
    if(CURBLANE_WITH_PII)
        target_sources(curblane-server-tests PRIVATE test_entity_http.cpp)
    endif()
    if(CURBLANE_WITH_ALIGNMENT)
        target_sources(curblane-server-tests PRIVATE test_alignment_http.cpp)
    endif()
    if(CURBLANE_WITH_JUDGE)
        target_sources(curblane-server-tests PRIVATE test_judge_http.cpp)
    endif()
    target_include_directories(curblane-server-tests PRIVATE ${PROJECT_SOURCE_DIR}/src)
    target_link_libraries(curblane-server-tests PRIVATE
        curblane::curblane curblane::server_handlers GTest::gtest GTest::gtest_main)
    gtest_discover_tests(curblane-server-tests DISCOVERY_TIMEOUT 120)

    # The same span tool, with `--ner-url`: the detector asks a model service the way curblane-server does (curblane-eval/pii/benchmark.py --seam)
    if(CURBLANE_WITH_PII)
        add_executable(curblane-pii-spans-ner pii_spans_cli.cpp)
        target_compile_definitions(curblane-pii-spans-ner PRIVATE CURBLANE_SPANS_WITH_NER)
        target_include_directories(curblane-pii-spans-ner PRIVATE ${PROJECT_SOURCE_DIR}/src)
        target_link_libraries(curblane-pii-spans-ner PRIVATE curblane::curblane curblane::server_handlers)
    endif()
endif()

find_program(CURBLANE_PYTHON3 NAMES python3 python)
if(CURBLANE_BUILD_ADAPTER_TESTS AND NOT CURBLANE_PYTHON3)
    message(WARNING "python3 not found: the adapter tests are NOT registered (they will not run)")
endif()

# The Python gateway adapters (adapters/) — stdlib-only unittest, no third-party deps.
if(CURBLANE_PYTHON3 AND CURBLANE_BUILD_ADAPTER_TESTS)
    add_test(NAME adapters-gateway
             COMMAND ${CURBLANE_PYTHON3} -m unittest discover -s ${PROJECT_SOURCE_DIR}/adapters -p "test_*.py"
             WORKING_DIRECTORY ${PROJECT_SOURCE_DIR}/adapters)
    # the reference entity service (adapters/ner/): the other end of curblane-server --ner-url
    add_test(NAME adapters-ner
             COMMAND ${CURBLANE_PYTHON3} -m unittest discover -s ${PROJECT_SOURCE_DIR}/adapters/ner -p "test_*.py"
             WORKING_DIRECTORY ${PROJECT_SOURCE_DIR}/adapters/ner)
    # curblane-server --config: the model services, their tokens and the server's own, read from one file
    if(TARGET curblane-server)
        add_test(NAME server-config
                 COMMAND ${CURBLANE_PYTHON3} ${PROJECT_SOURCE_DIR}/tests/server_config_test.py $<TARGET_FILE:curblane-server>
                 WORKING_DIRECTORY ${PROJECT_SOURCE_DIR}/tests)
    endif()
    # the pip-installable Python client (clients/python/)
    add_test(NAME client-python
             COMMAND ${CURBLANE_PYTHON3} -m unittest discover -s ${PROJECT_SOURCE_DIR}/clients/python/tests -p "test_*.py"
             WORKING_DIRECTORY ${PROJECT_SOURCE_DIR}/clients/python)
endif()

# The JS reference for a UI that swaps stand-ins for the real values (adapters/js/): node's built-in test runner,
# no packages. Skipped (with a warning) when node is not installed.
find_program(CURBLANE_NODE NAMES node)
if(CURBLANE_BUILD_ADAPTER_TESTS)
    if(CURBLANE_NODE)
        add_test(NAME adapters-js-standin
                 COMMAND ${CURBLANE_NODE} --test ${PROJECT_SOURCE_DIR}/adapters/js/standin_stream.test.mjs
                 WORKING_DIRECTORY ${PROJECT_SOURCE_DIR}/adapters/js)
    else()
        message(WARNING "node not found: the JS adapter test is NOT registered (it will not run)")
    endif()
endif()

# The TypeScript client (examples/typescript/): node runs the .ts files itself from 22.18 (type stripping), so the test needs
# no compiler or packages. Skipped when node is older or missing.
if(CURBLANE_BUILD_ADAPTER_TESTS AND CURBLANE_NODE)
    execute_process(COMMAND ${CURBLANE_NODE} --version OUTPUT_VARIABLE _curblane_node_version OUTPUT_STRIP_TRAILING_WHITESPACE)
    string(REGEX REPLACE "^v" "" _curblane_node_version "${_curblane_node_version}")
    if(_curblane_node_version VERSION_GREATER_EQUAL "22.18")
        add_test(NAME examples-typescript
                 COMMAND ${CURBLANE_NODE} --test ${PROJECT_SOURCE_DIR}/examples/typescript/curblane.test.ts
                 WORKING_DIRECTORY ${PROJECT_SOURCE_DIR}/examples/typescript)
    else()
        message(WARNING "node ${_curblane_node_version} is older than 22.18: the TypeScript example test is NOT registered (it will not run)")
    endif()
endif()

# These tests POST to 127.0.0.1. A corporate proxy env (http_proxy set by
# WSL's auto-detection, no_proxy not) makes urllib route localhost through
# the proxy, which 403s — force the bypass regardless of the caller's shell.
foreach(_t adapters-gateway adapters-ner examples-typescript server-config)
    if(TEST ${_t})
        set_tests_properties(${_t}
            PROPERTIES ENVIRONMENT "NO_PROXY=localhost,127.0.0.1,::1;no_proxy=localhost,127.0.0.1,::1")
    endif()
endforeach()

# Test code gets the same warning level, but never -Werror or /sdl.
foreach(_t curblane-tests curblane-ids-probe curblane-quickstart curblane-pii-bench curblane-engine-bench
           curblane-consumer-tests curblane-server-tests
           curblane-pii-spans curblane-pii-spans-ner curblane-shell-classify curblane-shell-parse)
    if(TARGET ${_t})
        curblane_apply_hardening(${_t} TEST)
    endif()
endforeach()
