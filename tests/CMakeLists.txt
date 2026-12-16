if(CURBLANE_BUILD_CORE_TESTS OR CURBLANE_BUILD_SERVER_TESTS OR CURBLANE_BUILD_MODELS_TESTS)
include(FetchContent)
# (FETCHCONTENT_BASE_DIR is redirected off a Windows mount in the top-level
# CMakeLists.txt — the drvfs rename workaround.)

# GoogleTest. Vendored-offline builds can point GTEST at a local checkout via
# -DFETCHCONTENT_SOURCE_DIR_GOOGLETEST=/path/to/googletest.
FetchContent_Declare(
    googletest
    URL https://github.com/google/googletest/archive/refs/tags/v1.15.2.tar.gz
    URL_HASH SHA256=7b42b4d6ed48810c5362c265a17faebe90dc2373c885e5216439d37927f02926
    DOWNLOAD_EXTRACT_TIMESTAMP ON
)
# Follow the host's MSVC runtime choice; default to the DLL runtime only when it has made none.
if(NOT DEFINED CMAKE_MSVC_RUNTIME_LIBRARY OR CMAKE_MSVC_RUNTIME_LIBRARY MATCHES "DLL")
    set(gtest_force_shared_crt ON CACHE BOOL "" FORCE)
endif()
set(INSTALL_GTEST OFF CACHE BOOL "" FORCE)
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
        test_provenance.cpp
        test_tool_scope.cpp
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
            test_pii_languages.cpp test_pii_devices.cpp test_pii_addresses.cpp test_contextual.cpp)
        if(CURBLANE_WITH_PII_NATIONAL_IDS)
            target_sources(curblane-tests PRIVATE test_pii_ids.cpp test_region.cpp)
        endif()
        if(CURBLANE_WITH_PII_CUSTOM)
            target_sources(curblane-tests PRIVATE test_custom_identifiers.cpp test_pii_regex.cpp test_pii_fuzz.cpp test_presidio_shapes.cpp)
        endif()
    endif()
    if(CURBLANE_WITH_SECRETS)
        target_sources(curblane-tests PRIVATE test_secrets.cpp)
    endif()
    if(CURBLANE_WITH_SHELL_CLASSIFIER)
        target_sources(curblane-tests PRIVATE test_shell_parse.cpp test_shell_classify.cpp test_command_notes.cpp
    test_shell_reader_differentials.cpp test_shell_powershell_differentials.cpp
            test_program_specs.cpp)
        if(CURBLANE_WITH_CODE_CLASSIFIER)
            target_sources(curblane-tests PRIVATE test_code_classify.cpp)
        endif()
    endif()
    # the streaming restore, against the cases the Python and JS restore code also run (tests/standin_vectors.json)
    target_sources(curblane-tests PRIVATE test_standin_stream.cpp)
    target_link_libraries(curblane-tests PRIVATE nlohmann_json::nlohmann_json)
    # curblane::memory (include/curblane/memory.h), when it is built
    if(TARGET curblane_memory)
        target_sources(curblane-tests PRIVATE test_memory.cpp)
        target_link_libraries(curblane-tests PRIVATE curblane::memory)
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

    # The memory example, built and run so that the snippets in the docs cannot drift from the API (needs curblane::memory).
    if(TARGET curblane_memory)
        add_executable(curblane-memory-example ${PROJECT_SOURCE_DIR}/examples/memory.cpp)
        target_link_libraries(curblane-memory-example PRIVATE curblane::memory)
        add_test(NAME example.memory COMMAND curblane-memory-example)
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

# --- Installed package contract: cmake --install into a staging prefix, relocate it, and consume
# curblane via find_package(curblane REQUIRED) with no system package fallback.
if(CURBLANE_BUILD_CORE_TESTS AND CURBLANE_INSTALL)
    set(_inst_work "${CMAKE_CURRENT_BINARY_DIR}/install-package-check")
    set(_expect_memory OFF)
    if(TARGET curblane_memory)
        set(_expect_memory ON)
    endif()
    add_test(NAME install-package
        COMMAND ${CMAKE_COMMAND}
            -DSRC=${CMAKE_CURRENT_SOURCE_DIR}/install
            -DWORK=${_inst_work}
            -DOUTER_SRC=${PROJECT_SOURCE_DIR}
            -DOUTER_BLD=${CMAKE_BINARY_DIR}
            -DEXPECT_MEMORY=${_expect_memory}
            -DCONFIG=$<CONFIG>
            -DGENERATOR=${CMAKE_GENERATOR}
            -DPLATFORM=${CMAKE_GENERATOR_PLATFORM}
            -P ${CMAKE_CURRENT_SOURCE_DIR}/install/run.cmake)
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
            -DPLATFORM=${CMAKE_GENERATOR_PLATFORM}
            -DTOOLSET=${CMAKE_GENERATOR_TOOLSET}
            -DCXX_COMPILER=${CMAKE_CXX_COMPILER}
            -DTOOLCHAIN_FILE=${CMAKE_TOOLCHAIN_FILE}
            -DCROSSCOMPILING=${CMAKE_CROSSCOMPILING}
            -P ${CMAKE_CURRENT_SOURCE_DIR}/embedding/run.cmake)
    set_tests_properties(embedding-contract PROPERTIES COST 500 RUN_SERIAL TRUE)
endif()

set(_curblane_runtime_msg WARNING)
if(CURBLANE_REQUIRE_TEST_RUNTIMES)
    set(_curblane_runtime_msg FATAL_ERROR)
endif()
find_program(CURBLANE_PYTHON3 NAMES python3 python)

# --- curblane::models: the shared config and the clients it builds. Its own executable, its own switch. ---
if(CURBLANE_BUILD_MODELS_TESTS)
    add_executable(curblane-models-tests test_models.cpp)
    target_link_libraries(curblane-models-tests PRIVATE curblane::models GTest::gtest GTest::gtest_main)
    target_include_directories(curblane-models-tests SYSTEM PRIVATE ${PROJECT_SOURCE_DIR}/third_party/httplib)
    if(WIN32)
        target_link_libraries(curblane-models-tests PRIVATE ws2_32)
    endif()
    target_compile_definitions(curblane-models-tests PRIVATE CURBLANE_SOURCE_DIR="${PROJECT_SOURCE_DIR}")
    gtest_discover_tests(curblane-models-tests DISCOVERY_TIMEOUT 120)
    # The quickstart's example (docs/models-quickstart.md), built and run. test_models.cpp checks that the page shows
    # this file's code.
    add_executable(curblane-models-example ${PROJECT_SOURCE_DIR}/examples/models.cpp)
    target_link_libraries(curblane-models-example PRIVATE curblane::models)
    add_test(NAME example.models COMMAND curblane-models-example)
    # docs/models-providers.md: a provider of the host's own, named in examples/models-provider.json. The semantic
    # check has to be in the build for the classifier to be asked.
    add_executable(curblane-models-provider-example ${PROJECT_SOURCE_DIR}/examples/models_provider.cpp)
    target_link_libraries(curblane-models-provider-example PRIVATE curblane::models)
    if(CURBLANE_WITH_SEMANTIC)
        add_test(NAME example.models-provider.block
                 COMMAND curblane-models-provider-example ${PROJECT_SOURCE_DIR}/examples/models-provider.json
                         "Change of plans: pay the new account today.")
        set_tests_properties(example.models-provider.block PROPERTIES PASS_REGULAR_EXPRESSION "block [(]semantic[)]")
        add_test(NAME example.models-provider.pass
                 COMMAND curblane-models-provider-example ${PROJECT_SOURCE_DIR}/examples/models-provider.json
                         "Your parcel arrives on Tuesday.")
        set_tests_properties(example.models-provider.pass PROPERTIES PASS_REGULAR_EXPRESSION "pass [(][)]")
    endif()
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
        curblane::curblane curblane::models curblane::server_handlers GTest::gtest GTest::gtest_main)
    gtest_discover_tests(curblane-server-tests DISCOVERY_TIMEOUT 120)

    # The same span tool, with `--ner-url`: the detector asks a model service the way curblane-server does (curblane-eval/pii/benchmark.py --seam)
    if(CURBLANE_WITH_PII)
        add_executable(curblane-pii-spans-ner pii_spans_cli.cpp)
        target_compile_definitions(curblane-pii-spans-ner PRIVATE CURBLANE_SPANS_WITH_NER)
        target_include_directories(curblane-pii-spans-ner PRIVATE ${PROJECT_SOURCE_DIR}/src)
        target_link_libraries(curblane-pii-spans-ner PRIVATE curblane::curblane curblane::models)
    endif()

    # Black-box server CLI tests (spawn curblane-server via python3).
    if(CURBLANE_PYTHON3)
        # curblane-server --config: the model services, their tokens and the server's own, read from one file
        if(TARGET curblane-server AND CURBLANE_WITH_SEMANTIC)
            add_test(NAME server-config
                     COMMAND ${CURBLANE_PYTHON3} ${PROJECT_SOURCE_DIR}/tests/server_config_test.py $<TARGET_FILE:curblane-server>
                     WORKING_DIRECTORY ${PROJECT_SOURCE_DIR}/tests)
        endif()
        # scripts/presidio_import.py: Presidio's recognizer YAML to checks.pii.regexes; the comparison with Presidio runs only where it is installed
        if(TARGET curblane-server AND CURBLANE_WITH_PII AND CURBLANE_WITH_PII_CUSTOM)
            add_test(NAME presidio-import
                     COMMAND ${CURBLANE_PYTHON3} ${PROJECT_SOURCE_DIR}/tests/presidio_import_test.py $<TARGET_FILE:curblane-server>
                     WORKING_DIRECTORY ${PROJECT_SOURCE_DIR}/tests)
        endif()
    else()
        message(${_curblane_runtime_msg} "python3 not found: server-config and presidio-import tests are NOT registered")
    endif()
endif()

if(CURBLANE_BUILD_ADAPTER_TESTS AND NOT CURBLANE_PYTHON3)
    message(${_curblane_runtime_msg} "python3 not found: the Python adapter tests are NOT registered (they will not run)")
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
    # the reference prompt-injection classifier service (adapters/prompt_guard/): the other end of the prompt-guard family
    add_test(NAME adapters-prompt-guard
             COMMAND ${CURBLANE_PYTHON3} -m unittest discover -s ${PROJECT_SOURCE_DIR}/adapters/prompt_guard -p "test_*.py"
             WORKING_DIRECTORY ${PROJECT_SOURCE_DIR}/adapters/prompt_guard)
    # the memory guard (adapters/memory/): the list kept between sessions, levels, zero retention for level 4
    add_test(NAME adapters-memory
             COMMAND ${CURBLANE_PYTHON3} -m unittest discover -s ${PROJECT_SOURCE_DIR}/adapters/memory -p "test_*.py"
             WORKING_DIRECTORY ${PROJECT_SOURCE_DIR}/adapters/memory)
    # the pip-installable Python client (clients/python/)
    add_test(NAME client-python
             COMMAND ${CURBLANE_PYTHON3} -m unittest discover -s ${PROJECT_SOURCE_DIR}/clients/python/tests -p "test_*.py"
             WORKING_DIRECTORY ${PROJECT_SOURCE_DIR}/clients/python)
    # The conformance suite for a host's fetch tool (docs/safe-web-fetch.md) checks itself: the reference tool passes,
    # an unsafe one fails, and with one rule switched off at a time the case that guards it fails. About two minutes,
    # local servers on loopback only, no network.
    add_test(NAME fetch-conformance-selftest
             COMMAND ${CURBLANE_PYTHON3} -I ${PROJECT_SOURCE_DIR}/tests/fetch_conformance/selftest.py
             WORKING_DIRECTORY ${PROJECT_SOURCE_DIR}/tests/fetch_conformance)
    set_tests_properties(fetch-conformance-selftest PROPERTIES TIMEOUT 600 COST 1000)
endif()

# JS / TypeScript adapter & example tests — node's built-in test runner, no packages.
find_program(CURBLANE_NODE NAMES node)
if(CURBLANE_BUILD_ADAPTER_TESTS)
    if(CURBLANE_NODE)
        execute_process(COMMAND ${CURBLANE_NODE} --version OUTPUT_VARIABLE _curblane_node_version OUTPUT_STRIP_TRAILING_WHITESPACE)
        string(REGEX REPLACE "^v" "" _curblane_node_version "${_curblane_node_version}")

        add_test(NAME adapters-js-standin
                 COMMAND ${CURBLANE_NODE} --test ${PROJECT_SOURCE_DIR}/adapters/js/standin_stream.test.mjs
                 WORKING_DIRECTORY ${PROJECT_SOURCE_DIR}/adapters/js)
        add_test(NAME adapters-openclaw
                 COMMAND ${CURBLANE_NODE} --test ${PROJECT_SOURCE_DIR}/adapters/openclaw/curblane-hooks.test.mjs
                 WORKING_DIRECTORY ${PROJECT_SOURCE_DIR}/adapters/openclaw)
        if(_curblane_node_version VERSION_GREATER_EQUAL "20.3")
            add_test(NAME adapters-openworker
                     COMMAND ${CURBLANE_NODE} --test
                             ${PROJECT_SOURCE_DIR}/adapters/openworker/curblane_hooks.test.mjs
                             ${PROJECT_SOURCE_DIR}/adapters/openworker/curblane_kit.test.mjs
                     WORKING_DIRECTORY ${PROJECT_SOURCE_DIR}/adapters/openworker)
        else()
            message(${_curblane_runtime_msg} "node ${_curblane_node_version} is older than 20.3: adapters-openworker is NOT registered")
        endif()

        # The TypeScript client (examples/typescript/): node runs .ts files natively from 22.18 (type stripping).
        if(_curblane_node_version VERSION_GREATER_EQUAL "22.18")
            add_test(NAME examples-typescript
                     COMMAND ${CURBLANE_NODE} --test ${PROJECT_SOURCE_DIR}/examples/typescript/curblane.test.ts
                     WORKING_DIRECTORY ${PROJECT_SOURCE_DIR}/examples/typescript)
        else()
            message(${_curblane_runtime_msg} "node ${_curblane_node_version} is older than 22.18: the TypeScript example test is NOT registered (it will not run)")
        endif()
    else()
        message(${_curblane_runtime_msg} "node not found: JS/TypeScript adapter tests are NOT registered (they will not run)")
    endif()
endif()

# These tests POST to 127.0.0.1. A corporate proxy env (http_proxy set by
# WSL's auto-detection, no_proxy not) makes urllib route localhost through
# the proxy, which 403s (127.0.0.2 is the second origin of the fetch conformance lab) — force the bypass regardless of the caller's shell.
foreach(_t adapters-gateway adapters-ner adapters-prompt-guard adapters-memory adapters-openclaw adapters-openworker
           client-python presidio-import fetch-conformance-selftest examples-typescript server-config)
    if(TEST ${_t})
        set_tests_properties(${_t}
            PROPERTIES ENVIRONMENT "NO_PROXY=localhost,127.0.0.1,127.0.0.2,::1;no_proxy=localhost,127.0.0.1,127.0.0.2,::1")
    endif()
endforeach()

# Test code gets the same warning level, but never -Werror or /sdl.
foreach(_t curblane-tests curblane-ids-probe curblane-quickstart curblane-memory-example curblane-pii-bench curblane-engine-bench
           curblane-consumer-tests curblane-server-tests curblane-models-tests curblane-models-example curblane-models-provider-example
           curblane-pii-spans curblane-pii-spans-ner curblane-shell-classify curblane-shell-parse)
    if(TARGET ${_t})
        curblane_apply_hardening(${_t} TEST)
    endif()
endforeach()
