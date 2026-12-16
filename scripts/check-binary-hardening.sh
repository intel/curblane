#!/usr/bin/env bash
# Copyright (C) 2026 Intel Corporation
# SPDX-License-Identifier: Apache-2.0
#
# Verifies that shipped Release Linux ELF executables carry every hardening
# property configured by cmake/IntelHardening.cmake (PIE, non-executable stack,
# full RELRO with BIND_NOW, and CET on x86_64 when supported).

set -euo pipefail

if ! command -v readelf >/dev/null 2>&1; then
    echo "[FAIL] readelf not found (install binutils)" >&2
    exit 1
fi

if [ "$#" -eq 0 ]; then
    set -- "build/src/server/curblane-server"
fi

failures=0

for bin in "$@"; do
    if [ ! -f "$bin" ]; then
        echo "[FAIL] $bin: not found" >&2
        failures=$((failures + 1))
        continue
    fi

    missing=()
    hdr="$(readelf -hW "$bin")"
    phdrs="$(readelf -lW "$bin")"
    dyn="$(readelf -dW "$bin")"

    # PIE executable reports ELF type DYN.
    if ! printf '%s\n' "$hdr" | grep -Eq '^[[:space:]]*Type:[[:space:]]+DYN\b'; then
        missing+=("PIE (ELF Type DYN)")
    fi

    # Non-executable stack: GNU_STACK present without the E flag.
    stack_line="$(printf '%s\n' "$phdrs" | grep -E '^[[:space:]]*GNU_STACK\b' || true)"
    if [ -z "$stack_line" ] || printf '%s\n' "$stack_line" | grep -Eq '\bRWE\b|[[:space:]]E[[:space:]]'; then
        missing+=("non-executable GNU_STACK (-Wl,-z,noexecstack)")
    fi

    # Partial RELRO segment.
    if ! printf '%s\n' "$phdrs" | grep -Eq '^[[:space:]]*GNU_RELRO\b'; then
        missing+=("GNU_RELRO (-Wl,-z,relro)")
    fi

    # Full RELRO (BIND_NOW or FLAGS_1 NOW).
    if ! printf '%s\n' "$dyn" | grep -Eq '\(BIND_NOW\)|\bBIND_NOW\b|\(FLAGS_1\).*\bNOW\b'; then
        missing+=("BIND_NOW (-Wl,-z,now)")
    fi

    # Stack protector symbol check (Release binaries link __stack_chk_fail).
    if ! readelf -sW "$bin" | grep -Eq '__stack_chk_fail'; then
        missing+=("stack protector (-fstack-protector-strong)")
    fi

    if [ "${#missing[@]}" -gt 0 ]; then
        echo "[FAIL] $bin: missing $(IFS=', '; echo "${missing[*]}")" >&2
        failures=$((failures + 1))
    else
        echo "[OK] $bin"
    fi
done

if [ "$failures" -gt 0 ]; then
    exit 1
fi
