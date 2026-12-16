# Intel C/C++ compiler flag standard (Intel Secure Coding Standards 2026.Q2.0,
# "C & C++ Compiler Flag Standards") for curblane.
#
# Provides curblane_apply_hardening(<target> [TEST] [NO_NODLOPEN]), which adds
# the flags of the standard to one target. It is called on every library and
# executable this project builds. TEST marks test code: warnings
# at the same level but never errors, and no /sdl (tests call getenv and the like). Static libraries get
# the compile flags only; link flags go to executables and shared libraries.
#
# Compilers: MSVC (also ICX and clang-cl on Windows) and GCC / Clang / ICX on
# Linux. Debug builds get the "Debug" column of the standard, every other
# configuration the "Release" column.
#
# Where this file differs from the standard, the reason is next to the flag and
# in AGENTS.md ("Compiler flags"):
#   - _FORTIFY_SOURCE=3 is only defined with optimisation (glibc warns without
#     -O, and -Werror would turn that into an error).
#   - -fsanitize=cfi is off (CURBLANE_CFI): it needs -flto and -fvisibility=hidden in
#     every linked object, and the standard itself says not to use it on libraries.
#   - Spectre mitigations are options (CURBLANE_SPECTRE_MITIGATIONS): the standard
#     says they cost a lot and do not fit all software. On GCC they conflict with
#     -fcf-protection=full, so branch-only CET is used when they are on.
#   - -Werror / /WX is on for a top-level build only; embedded in another
#     project a newer compiler there must not break this project's warnings.
#     For the same reason /Qspectre defaults ON for a top-level MSVC build only: it needs the
#     "Spectre-mitigated libs" Visual Studio component, which a host should not have to install.
#
# Check a built binary on Windows with winchecksec (ASLR, DEP, CFG, GS, CET) and
# on Linux with `checksec --file=<bin>` or `readelf -lW <bin>` (GNU_RELRO, BIND_NOW,
# GNU_STACK without the E flag, PIE).

include_guard(GLOBAL)

option(CURBLANE_HARDEN "Apply the Intel C/C++ compiler flag standard to curblane targets" ON)

set(_curblane_top_level OFF)
if(CMAKE_SOURCE_DIR STREQUAL PROJECT_SOURCE_DIR)
    set(_curblane_top_level ON)
endif()
option(CURBLANE_WARNINGS_AS_ERRORS
       "Non-Debug builds: treat warnings as errors (-Werror, /WX). Default: ON for a top-level build"
       ${_curblane_top_level})

set(_curblane_spectre_default OFF)
if(MSVC AND _curblane_top_level)
    set(_curblane_spectre_default ON)
endif()
option(CURBLANE_SPECTRE_MITIGATIONS
       "Spectre mitigations (/Qspectre; GCC thunks / Clang retpoline). MSVC needs the VS 'Spectre-mitigated libs' component"
       ${_curblane_spectre_default})
option(CURBLANE_CFI "Clang/ICX -fsanitize=cfi with -flto (every linked object must be built the same way)" OFF)

# An option or a compiler that cannot be honoured is said, not skipped: the cache would show a protection the build lacks.
if(NOT CURBLANE_HARDEN)
    message(WARNING "CURBLANE_HARDEN is OFF: none of the compiler flags of the Intel standard are applied (AGENTS.md)")
elseif(NOT MSVC AND NOT CMAKE_CXX_COMPILER_ID MATCHES "^(GNU|Clang|IntelLLVM)$")
    message(WARNING "curblane: no hardening flags are defined for the ${CMAKE_CXX_COMPILER_ID} compiler; none are applied")
endif()
if(CURBLANE_CFI AND (MSVC OR NOT CMAKE_CXX_COMPILER_ID MATCHES "^(Clang|IntelLLVM)$"))
    message(WARNING "CURBLANE_CFI is ON, but -fsanitize=cfi is applied with Clang and ICX on Linux only: it is ignored here")
endif()
if(CURBLANE_SPECTRE_MITIGATIONS AND MSVC AND CMAKE_CXX_COMPILER_ID STREQUAL "Clang")
    message(STATUS "curblane: /Qspectre is not passed to clang-cl, so CURBLANE_SPECTRE_MITIGATIONS has no effect here")
endif()

# -pie is passed to our own executables below, as a link option of each. check_pie_supported() is not called: it writes
# cache variables (CMAKE_CXX_LINK_PIE_SUPPORTED and the NO_PIE one) that CMake reads for every target of the build, so
# an embedding host's own executables would change how they link (a fixed-address executable where the host's was a PIE).
function(curblane_apply_hardening target)
    if(NOT CURBLANE_HARDEN)
        return()
    endif()
    cmake_parse_arguments(_AH "TEST;NO_NODLOPEN" "" "" ${ARGN})

    get_target_property(_type ${target} TYPE)
    if(_type STREQUAL "INTERFACE_LIBRARY")
        return()
    endif()
    set(_links FALSE)
    if(_type STREQUAL "EXECUTABLE" OR _type STREQUAL "SHARED_LIBRARY" OR _type STREQUAL "MODULE_LIBRARY")
        set(_links TRUE)
    endif()

    set(_release "$<NOT:$<CONFIG:Debug>>")
    set(_werror "$<AND:${_release},$<BOOL:${CURBLANE_WARNINGS_AS_ERRORS}>,$<NOT:$<BOOL:${_AH_TEST}>>>")

    # PIC for every target (-fPIC), -fPIE for executables (CMake, from POSITION_INDEPENDENT_CODE), and -pie at link
    # for our own executables (below): CMake does not pass -pie unless check_pie_supported() was called.
    set_property(TARGET ${target} PROPERTY POSITION_INDEPENDENT_CODE ON)

    # ---------------------------------------------------------------- MSVC
    if(MSVC)
        # Warnings: /W4 always, /WX outside Debug. /GS stack cookies and
        # /guard:cf Control Flow Guard; /sdl adds the SDL checks of the standard.
        # /external:W0 keeps third_party headers (SYSTEM include directories) out of the warnings.
        target_compile_options(${target} PRIVATE
            /W4 /GS /guard:cf /external:W0
            $<${_werror}:/WX>)
        if(NOT _AH_TEST)
            target_compile_options(${target} PRIVATE /sdl)
        endif()
        if(CMAKE_CXX_COMPILER_ID STREQUAL "IntelLLVM")
            target_compile_options(${target} PRIVATE /Qcf-protection:full)
        endif()
        if(CURBLANE_SPECTRE_MITIGATIONS AND NOT CMAKE_CXX_COMPILER_ID STREQUAL "Clang")
            target_compile_options(${target} PRIVATE /Qspectre)
        endif()
        if(_links)
            # ASLR, DEP, CFG table; high-entropy ASLR on 64-bit targets only (the linker refuses it on x86); the CET
            # shadow stack on x86 and x64 only. /LTCG is not passed: no object is compiled with /GL (the static library
            # would then need /LTCG from every host that links it), so the linker answered "no code generation required".
            target_link_options(${target} PRIVATE /DYNAMICBASE /NXCOMPAT /guard:cf)
            if(CMAKE_SIZEOF_VOID_P EQUAL 8)
                target_link_options(${target} PRIVATE /HIGHENTROPYVA)
            endif()
            if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(AMD64|x86|X86|x64|i[3-6]86)$")
                target_link_options(${target} PRIVATE /CETCOMPAT)
            endif()
        endif()
        return()
    endif()

    # ------------------------------------------------- GCC / Clang / ICX
    if(NOT CMAKE_CXX_COMPILER_ID MATCHES "^(GNU|Clang|IntelLLVM)$")
        return()
    endif()
    set(_x86 FALSE)
    if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|AMD64|amd64|i[3-6]86)$")
        set(_x86 TRUE)
    endif()
    set(_spectre ${CURBLANE_SPECTRE_MITIGATIONS})

    target_compile_options(${target} PRIVATE
        -Wall -Wextra -Wformat -Wformat-security
        -fstack-protector-strong
        $<${_release}:-Wconversion>
        $<${_release}:-Wimplicit-fallthrough>
        $<${_release}:-Werror=format-security>
        $<${_release}:-fstack-clash-protection>
        $<${_werror}:-Werror>)
    # A distribution compiler may predefine _FORTIFY_SOURCE=2 / 3; ours must win,
    # so -U comes first (both are options: definitions are placed before options).
    target_compile_options(${target} PRIVATE
        -D_GLIBCXX_ASSERTIONS
        $<${_release}:-U_FORTIFY_SOURCE>
        $<${_release}:-D_FORTIFY_SOURCE=3>)

    if(_x86)
        if(_spectre)
            if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
                # -fcf-protection=full conflicts with the thunks (standard, "Control
                # Flow Integrity" note): branch tracking only.
                target_compile_options(${target} PRIVATE -fcf-protection=branch
                    -mfunction-return=thunk -mindirect-branch=thunk -mindirect-branch-register)
            else()
                # Retpolines replace indirect branches, which IBT (branch) would
                # instrument: keep the shadow stack (return) only.
                target_compile_options(${target} PRIVATE -fcf-protection=return -mretpoline)
            endif()
        else()
            target_compile_options(${target} PRIVATE -fcf-protection=full)
        endif()
    endif()

    if(CURBLANE_CFI AND NOT CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
        target_compile_options(${target} PRIVATE -flto -fvisibility=hidden -fsanitize=cfi)
        target_link_options(${target} PRIVATE -flto -fsanitize=cfi)
    endif()

    if(_type STREQUAL "EXECUTABLE" AND NOT CMAKE_SYSTEM_NAME STREQUAL "Windows")
        target_link_options(${target} PRIVATE -pie)
    endif()

    if(_links AND CMAKE_SYSTEM_NAME STREQUAL "Linux")
        target_link_options(${target} PRIVATE
            "$<${_release}:-Wl,-z,noexecstack>"
            "$<${_release}:-Wl,-z,relro,-z,now>")
        if(NOT _AH_NO_NODLOPEN AND _type STREQUAL "SHARED_LIBRARY")
            target_link_options(${target} PRIVATE "$<${_release}:-Wl,-z,nodlopen>")
        endif()
    endif()
endfunction()
